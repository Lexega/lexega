// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The state one point of a script's paths holds: the session, the texts its
//! variables may hold, the routines in force, the settings of the open
//! transaction, and how two paths join.

use crate::context_fold::bodies::{BodyChangeKind, BodyKind, Identity, Replaces, Starts, Unkeyed};
use crate::context_fold::hooks::RunsAt;
use crate::context_fold::in_force::{
    joined_in_force, CallResolution, InForce, RoutineKey, RoutinePlace,
};
use crate::context_fold::keys::{
    rule_identity, rule_key, BodyId, PathKeys, PrincipalId, RuleId, RuleKey, StaticKeys, TableId,
    TextSets, TextsId, VarId,
};
use crate::context_fold::namespace::{
    same_name, NamespaceSet, PartSet, RoutineNamespace, SetScope, UserChange,
};
use crate::context_fold::objects::{apply_properties, NetworkRuleLeft, PropertyChangeKind};
use crate::context_fold::steps::{JobOf, TextPlace};
use crate::context_fold::touches::{weaker_rights, Leaves, RoutineTouches};
use crate::context_fold::variables::VariableScope;
use crate::{dialect, driver, facts, ir, IdentKey};

/// The most texts one SQL text spliced from two or more variables, each
/// holding several, is read as: a bound on the work, the product of their
/// counts. Past it, the text is computed and not known. A variable's own
/// texts have no bound: the script's literals bound them.
pub(super) const SPLICED_TEXT_CHOICES: usize = 64;

/// The one text `texts` hold: none where two differ or one is not known.
pub(super) fn one_text(mut texts: impl Iterator<Item = Option<String>>) -> Option<String> {
    let first = texts.next()??;
    texts
        .all(|text| text.as_ref() == Some(&first))
        .then_some(first)
}

/// The states a script's paths carry ([`ContextDomain`]): before and after
/// each statement in each context, the context each span is written in,
/// what each text a variable may hold reads as, and the keys the paths met.
pub(crate) struct PathsRead {
    pub(super) states: driver::PathStates<ContextState>,
    pub(super) index: driver::PathIndex,
    /// The one text each set of texts holds, by its id; none where its
    /// texts differ or one is not known.
    pub(super) texts: Vec<Option<String>>,
    pub(super) keys: PathKeys,
    /// What each call of each statement, by its step, may run of the
    /// script's routines ([`ContextDomain::resolve_call`]).
    pub(super) calls: std::collections::BTreeMap<usize, Vec<CallResolution>>,
    /// The same of each statement of each text a statement runs, by the
    /// running statement's step and the text, then by the statement's step
    /// in the text's fold ([`ContextDomain::text_calls`]).
    pub(super) text_calls: TextCallResolutions,
    /// How the walk read each call of each statement, by its step: once for
    /// each way a settled path reached it.
    pub(super) readings: std::collections::BTreeMap<usize, Vec<CallReadings>>,
    /// The texts each statement whose text is read along the paths runs,
    /// by its step, over every path that reaches it; `None` where a path
    /// holds one not known.
    pub(super) run_texts: RunTexts,
    /// The routines the triggers and rules SQL text put in force run at each
    /// statement, by its step: at its own writes and at those of SQL text it
    /// runs.
    pub(super) text_fired:
        std::collections::BTreeMap<usize, std::collections::BTreeSet<RoutinePlace>>,
}

/// [`PathsRead::run_texts`].
pub(super) type RunTexts =
    std::collections::BTreeMap<usize, Option<Vec<Vec<ir::dynamic_sql::TextPiece>>>>;

/// The ways the walk read one call ([`PathsRead::readings`]).
pub(crate) type CallReadings = std::collections::BTreeSet<facts::CallReading>;

/// What each call of each statement of each text a statement runs may run,
/// by the running statement's step and the text ([`PathsRead::text_calls`]).
pub(super) type TextCallResolutions = std::collections::BTreeMap<
    (usize, TextPlace),
    std::collections::BTreeMap<usize, Vec<CallResolution>>,
>;

/// Where the paths of a script find the definition each call of each
/// statement of SQL text it runs runs, and how they read the call, by the
/// statement's step in the text's fold ([`ScriptContextFold::caller_calls`]).
pub(crate) type CallerCalls =
    std::collections::BTreeMap<usize, Vec<(facts::RoutineDefinition, CallReadings)>>;

impl std::fmt::Debug for PathsRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathsRead")
            .field("positions", &self.states.positions().len())
            .field("completed", &self.states.completed())
            .field("texts", &self.texts)
            .finish()
    }
}

/// The session's role and namespace on a path.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct PathSession {
    pub(super) role: Option<facts::IdentName>,
    /// `None` where nothing set it.
    pub(super) db: Option<PartSet<facts::IdentName>>,
    /// `To(None)`: no schema, from a reset of the search path.
    pub(super) schema: Option<PartSet<Option<facts::IdentName>>>,
    /// The schemas a search path set lists, searched while no schema is set.
    pub(super) search_path: Option<Vec<facts::IdentName>>,
    /// Whether a search path set names the session's user.
    pub(super) user_path: Option<bool>,
    /// Whether a statement on the path set the database, the schema.
    pub(super) db_set: bool,
    pub(super) schema_set: bool,
    /// Whether a statement on the path changed the session's user.
    user_changed: bool,
}

impl PathSession {
    /// This session in the namespace `own`, a routine's name, writes: each
    /// part the name writes, the others this session's.
    pub(super) fn in_namespace(&self, own: &RoutineNamespace) -> Self {
        let mut session = self.clone();
        if let Some(db) = &own.db {
            session.db = Some(db.clone());
            session.db_set = true;
        }
        if let Some(schema) = &own.schema {
            session.schema = Some(match schema {
                PartSet::To(schema) => PartSet::To(Some(schema.clone())),
                PartSet::Unknown => PartSet::Unknown,
            });
            session.schema_set = true;
        }
        session
    }

    /// The session the run starts the script in: each part it names, else
    /// unknown where it says so.
    pub(super) fn starting(start: &ir::SessionContext) -> Self {
        let unknown = |part| start.unknown.contains(&part);
        let db = match (&start.db, unknown(ir::SessionPart::Database)) {
            (Some(db), _) => Some(PartSet::To(facts::IdentName::plain_as(
                db,
                crate::dialect::NameKind::Relation,
            ))),
            (None, true) => Some(PartSet::Unknown),
            (None, false) => None,
        };
        let schema = match (&start.schema, unknown(ir::SessionPart::Schema)) {
            (Some(schema), _) => Some(PartSet::To(Some(facts::IdentName::plain_as(
                schema,
                crate::dialect::NameKind::Relation,
            )))),
            (None, true) => Some(PartSet::Unknown),
            (None, false) => None,
        };
        Self {
            db,
            schema,
            ..Self::default()
        }
    }

    /// `set` in force, the database and schema a `USE` read at its
    /// statement sets given by `used`.
    fn apply(&mut self, set: &NamespaceSet, used: Option<UsedNamespace>) {
        match &set.role {
            Some(PartSet::To(role)) => self.role = Some(role.clone()),
            // A role the run does not know.
            Some(PartSet::Unknown) => self.role = None,
            None => {}
        }
        let (used_db, used_schema) = used.unwrap_or((None, None));
        if let Some(db) = set.db.clone().or(used_db) {
            self.db = Some(db);
            self.db_set = true;
        }
        if let Some(schema) = set.schema.clone().or(used_schema) {
            self.schema = Some(schema);
            self.schema_set = true;
        }
        if let Some(path) = &set.search_path {
            self.search_path = Some(path.clone());
        }
        if let Some(user) = set.user_path {
            self.user_path = Some(user);
            // A path naming the user, set after the user changed, names
            // the new user's schema.
            if user && self.user_changed {
                self.forget(&[ir::SessionPart::Schema]);
            }
        }
        if set.user.is_some() {
            self.change_user();
        }
    }

    /// The path `from` holds: its schema, the schemas it searches and
    /// whether it names the user.
    fn take_path(&mut self, from: &PathSession) {
        self.schema = from.schema.clone();
        self.search_path = from.search_path.clone();
        self.user_path = from.user_path;
        self.schema_set = from.schema_set;
    }

    /// The session's user changed: the schema is not known where the path
    /// takes it from the user, one naming the user or the dialect's own,
    /// which no statement replaced (T-SQL's is the user's default schema;
    /// PostgreSQL's names `"$user"`).
    fn change_user(&mut self) {
        self.user_changed = true;
        let follows = match self.user_path {
            Some(names_user) => names_user,
            None => !self.schema_set,
        };
        if follows {
            self.forget(&[ir::SessionPart::Schema]);
        }
    }

    /// Whether `part` is already not known here, as a statement set it.
    fn forgot(&self, part: ir::SessionPart) -> bool {
        match part {
            ir::SessionPart::Database => self.db_set && part_unknown(&self.db),
            ir::SessionPart::Schema => self.schema_set && part_unknown(&self.schema),
        }
    }

    /// `parts` unknown from here.
    fn forget(&mut self, parts: &[ir::SessionPart]) {
        for part in parts {
            match part {
                ir::SessionPart::Database => {
                    self.db = Some(PartSet::Unknown);
                    self.db_set = true;
                }
                ir::SessionPart::Schema => {
                    self.schema = Some(PartSet::Unknown);
                    self.schema_set = true;
                }
            }
        }
    }

    /// What either path may hold: a part the two hold alike, else unknown.
    fn join(&self, other: &Self) -> Self {
        let role = match (&self.role, &other.role) {
            (Some(a), Some(b)) if same_name(a, b) => Some(a.clone()),
            (Some(_) | None, Some(_) | None) => None,
        };
        let paths_alike = self.search_path.as_deref().map(names_of)
            == other.search_path.as_deref().map(names_of)
            && self.user_path == other.user_path;
        let schema = match paths_alike {
            true => join_part(&self.schema, &other.schema, |a, b| match (a, b) {
                (Some(a), Some(b)) => same_name(a, b),
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            }),
            false => Some(PartSet::Unknown),
        };
        Self {
            role,
            db: join_part(&self.db, &other.db, same_name),
            schema,
            search_path: self.search_path.clone().filter(|_| paths_alike),
            user_path: self.user_path.filter(|_| paths_alike),
            db_set: self.db_set || other.db_set,
            schema_set: self.schema_set || other.schema_set,
            user_changed: self.user_changed || other.user_changed,
        }
    }
}

/// The database and schema a `USE` read at its statement sets.
pub(super) type UsedNamespace = (
    Option<PartSet<facts::IdentName>>,
    Option<PartSet<Option<facts::IdentName>>>,
);

/// Each name as the session holds it.
fn names_of(names: &[facts::IdentName]) -> Vec<(&str, &str)> {
    names
        .iter()
        .map(|name| (name.raw.as_str(), name.normalized.as_str()))
        .collect()
}

/// A part either path may set: the value the two set alike, else unknown.
fn join_part<T: Clone>(
    a: &Option<PartSet<T>>,
    b: &Option<PartSet<T>>,
    alike: impl Fn(&T, &T) -> bool,
) -> Option<PartSet<T>> {
    match (a, b) {
        (None, None) => None,
        (Some(PartSet::To(x)), Some(PartSet::To(y))) if alike(x, y) => Some(PartSet::To(x.clone())),
        (
            Some(PartSet::To(_) | PartSet::Unknown) | None,
            Some(PartSet::To(_) | PartSet::Unknown),
        )
        | (Some(PartSet::To(_) | PartSet::Unknown), None) => Some(PartSet::Unknown),
    }
}

/// Whether a part's value is not known.
pub(super) fn part_unknown<T>(part: &Option<PartSet<T>>) -> bool {
    match part {
        Some(PartSet::Unknown) => true,
        Some(PartSet::To(_)) | None => false,
    }
}

/// The texts a variable may hold on a path: a set ([`TextSets`]), or none
/// known.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum PathTexts {
    Held(TextsId),
    Unknown,
}

/// The routines a body that runs with no call runs, in order.
pub(super) type Routines = std::sync::Arc<[RoutinePlace]>;

/// A body SQL text put in force to run with no call
/// ([`PathContext::text_bodies`]): its kind, whether it runs in a session
/// of its own, the tables it is on, as the session filled each (moved where
/// one is renamed, gone where one is dropped), and what it runs at.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct TextBodyIn {
    pub(super) kind: BodyKind,
    pub(super) apart: bool,
    pub(super) on: std::collections::BTreeSet<RuleKey>,
    pub(super) runs_at: std::sync::Arc<RunsAt>,
    /// Every path to here holds it, on one table: a write into it runs it
    /// on every path.
    pub(super) surely: bool,
}

/// A trigger or a rule a statement put in force, as a path holds it
/// ([`PathContext::hooks`]): the tables it is on, as the session filled
/// each where it was put in force, moved where one is renamed and gone
/// where one is dropped (none for a database's or the server's trigger),
/// what it runs at, and, of one that runs a function it names, the
/// function objects its name bound where it was put in force: it runs
/// those, through renames and `CREATE OR REPLACE` of them.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct HookIn {
    pub(super) on: std::collections::BTreeSet<RuleKey>,
    pub(super) runs_at: std::sync::Arc<RunsAt>,
    pub(super) binding: Option<std::sync::Arc<crate::context_fold::FunctionBinding>>,
    /// Every path to here holds it, running, on one table: a write into it
    /// runs it on every path.
    pub(super) surely: bool,
    /// Where the dialect fires triggers in the order they were created
    /// ([`dialect::TriggerOrder::Created`]), the triggers it activates after;
    /// one neither follows the other on every path runs in either order.
    pub(super) follows: im::OrdSet<BodyId>,
}

/// Where a trigger defined now goes among those in force, where the dialect
/// fires them in the order they were created ([`HookIn::follows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HookPlace {
    /// After every trigger in force on its tables.
    Last,
    /// Right after the trigger the id names.
    Follows(BodyId),
    /// Right before it.
    Precedes(BodyId),
    /// Next to a trigger the run does not hold apart: after none.
    NotKnown,
}

impl HookIn {
    /// Whether `other` runs on the same tables at the same write events
    /// and timing.
    pub(super) fn same_slot(&self, other: &Self) -> bool {
        match (&*self.runs_at, &*other.runs_at) {
            (
                RunsAt::Writes { events, timing, .. },
                RunsAt::Writes {
                    events: other_events,
                    timing: other_timing,
                    ..
                },
            ) => self.on == other.on && events == other_events && timing == other_timing,
            (
                RunsAt::Writes { .. } | RunsAt::Definitions(_) | RunsAt::NotWritten,
                RunsAt::Writes { .. } | RunsAt::Definitions(_) | RunsAt::NotWritten,
            ) => false,
        }
    }

    /// What either of two paths holds: on either's tables, at either's
    /// events, bound to either's functions, after the triggers either
    /// path's follows.
    fn join(&self, other: &Self) -> Self {
        let on: std::collections::BTreeSet<RuleKey> = self.on.union(&other.on).cloned().collect();
        Self {
            surely: self.surely && other.surely && on.len() <= 1,
            follows: match self.follows == other.follows {
                true => self.follows.clone(),
                false => self.follows.clone().union(other.follows.clone()),
            },
            on,
            runs_at: match self.runs_at == other.runs_at {
                true => std::sync::Arc::clone(&self.runs_at),
                false => std::sync::Arc::new(self.runs_at.join(&other.runs_at)),
            },
            binding: match (&self.binding, &other.binding) {
                (Some(a), Some(b)) if a == b => Some(std::sync::Arc::clone(a)),
                (Some(a), Some(b)) => Some(std::sync::Arc::new(a.joined(b))),
                (Some(one), None) | (None, Some(one)) => Some(std::sync::Arc::clone(one)),
                (None, None) => None,
            },
        }
    }
}

/// A table whose rows are rows of another, as a path holds it
/// ([`PathContext::links`]): a partition of its parent, or a child that
/// inherits it, each named as the session filled it where the statement
/// linking them ran.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TableLink {
    pub(super) child: RuleKey,
    pub(super) parent: RuleKey,
    pub(super) partition: bool,
}

/// `on`, the tables a hook is on, after the table `from` moves to `to`
/// (dropped where `None`): a table named as `from` is, each part filled
/// alike, moves; one that may be `from` stays, and may also be `to`.
fn moved_tables(
    on: &std::collections::BTreeSet<RuleKey>,
    from: &RuleKey,
    to: Option<&RuleKey>,
) -> std::collections::BTreeSet<RuleKey> {
    let mut now = std::collections::BTreeSet::new();
    for table in on {
        let same = table == from;
        let may = rule_identity(table).partial_match(&rule_identity(from));
        if !same {
            now.insert(table.clone());
        }
        if same || may {
            if let Some(to) = to {
                now.insert(to.clone());
            }
        }
    }
    now
}

pub(super) fn routines_union(a: &Routines, b: &Routines) -> Routines {
    let all: std::collections::BTreeSet<RoutinePlace> = a.iter().chain(b.iter()).copied().collect();
    all.into_iter().collect()
}

/// Whether a context is the script's own or a routine's body read where it
/// is defined.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Before {
    /// The script's own statements, a block run where it is written.
    #[default]
    Seen,
    /// A routine's body read where it is defined: it starts from what the
    /// script shows there, no statement seen changing it before a call;
    /// its calls also run the routines the script puts in force later
    /// under their names.
    NotSeen,
}

/// What the end of the open transaction does to the settings made for it
/// alone ([`LocalSets`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalEnd {
    /// They end: the session's setting holds again.
    Reverts,
    /// One may last for the session (`set_config` whose `is_local` is not
    /// written as a literal): either holds.
    Either,
}

/// The session as it stands without the settings made for the open
/// transaction alone (PostgreSQL `SET LOCAL`), which hold until it ends.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LocalSets {
    session: std::sync::Arc<PathSession>,
    end: LocalEnd,
}

/// What a routine's `SET search_path` clause entered from, given back where
/// the routine returns ([`PathContext::clauses`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ClauseLayer {
    /// The caller's session and settings for its transaction alone.
    session: std::sync::Arc<PathSession>,
    local: Option<LocalSets>,
    /// Whether a plain `SET` of the path ran since, which outlasts the
    /// routine's return.
    since: PathSince,
}

/// Whether a plain `SET` of the path ran inside a routine's `SET` clause
/// ([`ClauseLayer`]), ordered by how surely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PathSince {
    None,
    /// On some paths, or by a statement that may set it for the session.
    Maybe,
    Set,
}

impl PathSince {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (PathSince::None, PathSince::None) => PathSince::None,
            (PathSince::Set, PathSince::Set) => PathSince::Set,
            (PathSince::None, PathSince::Maybe | PathSince::Set)
            | (PathSince::Set, PathSince::None | PathSince::Maybe)
            | (PathSince::Maybe, PathSince::None | PathSince::Maybe | PathSince::Set) => {
                PathSince::Maybe
            }
        }
    }
}

/// What a routine's `SET search_path` clause sets the path to as its body
/// runs ([`PathContext::enter_clause`]).
pub(super) enum ClauseValue<'a> {
    /// The path it lists.
    Listed(&'a NamespaceSet),
    /// `FROM CURRENT`: the path of the session the routine was created in,
    /// where the paths know it.
    Current(Option<&'a PathSession>),
}

/// The settings for the transaction alone either of two paths holds, each
/// its session and its own such settings.
fn joined_locals(
    a: (&std::sync::Arc<PathSession>, &Option<LocalSets>),
    b: (&std::sync::Arc<PathSession>, &Option<LocalSets>),
) -> Option<LocalSets> {
    fn back<'p>(
        (session, local): (&'p std::sync::Arc<PathSession>, &'p Option<LocalSets>),
    ) -> (&'p std::sync::Arc<PathSession>, LocalEnd) {
        match local {
            Some(local) => (&local.session, local.end),
            None => (session, LocalEnd::Reverts),
        }
    }
    match (a.1, b.1) {
        (None, None) => None,
        (Some(_), Some(_) | None) | (None, Some(_)) => {
            let ((a, a_end), (b, b_end)) = (back(a), back(b));
            Some(LocalSets {
                session: joined_session(a, b),
                end: match (a_end, b_end) {
                    (LocalEnd::Reverts, LocalEnd::Reverts) => LocalEnd::Reverts,
                    (LocalEnd::Either, LocalEnd::Reverts | LocalEnd::Either)
                    | (LocalEnd::Reverts, LocalEnd::Either) => LocalEnd::Either,
                },
            })
        }
    }
}

/// The state one point of a script's paths holds of its context
/// ([`ContextDomain`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct PathContext {
    pub(super) session: std::sync::Arc<PathSession>,
    /// Where settings made for the open transaction alone hold, the session
    /// its end gives back.
    pub(super) local: Option<LocalSets>,
    /// The session at the start of each statement holding a routine's body
    /// that a path ran, by where it starts: what a body run in its
    /// routine's own namespace reads, and what tells the statements that
    /// may run after a definition ([`LaterRoutines`]).
    pub(super) owners: im::OrdMap<u32, std::sync::Arc<PathSession>>,
    pub(super) variables: im::OrdMap<VarId, PathTexts>,
    /// What the statements before leave each network rule as.
    pub(super) network_rules: im::OrdMap<RuleId, NetworkRuleLeft>,
    /// The principal each name stands for after the statements before;
    /// `None` where it is dropped or not known.
    pub(super) principals: im::OrdMap<PrincipalId, Option<ir::privilege_plan::CreatedPrincipal>>,
    /// The properties the statements before set on each table.
    pub(super) properties: im::OrdMap<TableId, std::sync::Arc<[facts::SettingFacts]>>,
    /// The bodies that run with no call in force (triggers, rules, tasks,
    /// alerts, events), each with the routines it runs.
    pub(super) running: im::OrdMap<BodyId, Routines>,
    /// Those disabled or suspended.
    pub(super) stopped: im::OrdMap<BodyId, Routines>,
    /// Whether the objects the statements before the context left are known.
    pub(super) before: Before,
    /// What a body that runs with no call in force that the paths cannot
    /// hold apart (past `u32::MAX` identities, or put in force by SQL text)
    /// may change, not known after every statement.
    pub(super) unkeyed: Unkeyed,
    /// The routines whose bodies SQL text put in force to run with no call
    /// ([`TextBodyIn`]): a trigger's or a rule's runs at a write into a
    /// table it is on; a scheduled body's runs are not the script's.
    pub(super) text_bodies: im::OrdMap<RoutinePlace, TextBodyIn>,
    /// The tables each trigger or rule in force, by its id, is on, and what
    /// it runs at ([`HookIn`]).
    pub(super) hooks: im::OrdMap<BodyId, HookIn>,
    /// The tables whose rows are rows of another ([`TableLink`]).
    pub(super) links: im::OrdSet<TableLink>,
    /// The script's procedures and functions in force, by identity.
    pub(super) routines: im::OrdMap<RoutineKey, InForce>,
    /// The child jobs that may be running, by whose they are: what they
    /// may change is not known after every statement, until the `AWAIT`
    /// that waits for them or the end of the outermost statement holding
    /// them.
    pub(super) jobs: im::OrdMap<JobOf, RunningJob>,
    /// What each routine, by its place, leaves its callers where an `ALTER
    /// … EXECUTE AS` changed its rights; its definition's elsewhere.
    pub(super) rights: im::OrdMap<RoutinePlace, Leaves>,
    /// The `SET` clauses of the routines running, the innermost last.
    pub(super) clauses: Vec<ClauseLayer>,
    /// The routine running runs with its owner's rights, or was called,
    /// directly or not, by one that does: so does every routine it calls.
    pub(super) as_owner: bool,
}

/// A child job that may be running ([`PathContext::jobs`]).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct RunningJob {
    /// The routines its calls may run.
    pub(super) routines: Routines,
    pub(super) end: JobEnd,
    /// What the statements run since it began may change, its own calls
    /// apart: a part of it the `AWAIT` does not take from its end.
    pub(super) since: std::sync::Arc<RoutineTouches>,
}

/// What a child job leaves where it ends ([`RunningJob::end`]).
#[derive(Debug, Clone, PartialEq)]
pub(super) enum JobEnd {
    /// Its statement runs now: its end is the state after it.
    Starting,
    /// The state its calls end in, from the state its statement began in.
    Ended(std::sync::Arc<PathContext>),
    /// Not one job's, or not one path's.
    NotKnown,
}

impl RunningJob {
    /// A job of `routines` its statement starts now.
    pub(super) fn starting(routines: Routines) -> Self {
        Self {
            routines,
            end: JobEnd::Starting,
            since: std::sync::Arc::default(),
        }
    }

    /// `self` and `other`, the jobs one place holds, held as one: its end
    /// not known.
    pub(super) fn with(&self, other: Option<&Self>) -> Self {
        Self {
            routines: routines_union_of(other.map(|other| &other.routines), &self.routines),
            end: JobEnd::NotKnown,
            since: std::sync::Arc::default(),
        }
    }
}

/// What a job either path holds may leave: both paths' ends joined; on a
/// path that holds none, nothing a job left.
fn joined_jobs(
    a: Option<&RunningJob>,
    b: Option<&RunningJob>,
    sets: &TextSets,
) -> Option<RunningJob> {
    let (a, b) = match (a, b) {
        (Some(a), Some(b)) => (a, b),
        (Some(one), None) | (None, Some(one)) => {
            return Some(RunningJob {
                end: JobEnd::NotKnown,
                ..one.clone()
            })
        }
        (None, None) => return None,
    };
    let end = match (&a.end, &b.end) {
        (JobEnd::Ended(a), JobEnd::Ended(b)) => JobEnd::Ended(std::sync::Arc::new(a.join(b, sets))),
        (JobEnd::Starting, JobEnd::Starting) => JobEnd::Starting,
        (JobEnd::Ended(_), JobEnd::Starting | JobEnd::NotKnown)
        | (JobEnd::Starting, JobEnd::Ended(_) | JobEnd::NotKnown)
        | (JobEnd::NotKnown, JobEnd::Ended(_) | JobEnd::Starting | JobEnd::NotKnown) => {
            JobEnd::NotKnown
        }
    };
    let mut since = (*a.since).clone();
    since.absorb(&b.since);
    Some(RunningJob {
        routines: routines_union(&a.routines, &b.routines),
        end,
        since: std::sync::Arc::new(since),
    })
}

/// Two sessions joined, sharing one where they are alike.
pub(super) fn joined_session(
    a: &std::sync::Arc<PathSession>,
    b: &std::sync::Arc<PathSession>,
) -> std::sync::Arc<PathSession> {
    match a == b {
        true => std::sync::Arc::clone(a),
        false => std::sync::Arc::new(a.join(b)),
    }
}

impl PathContext {
    /// This state's session, settings, variables, jobs and clauses, with
    /// the objects, routines and bodies of `ended`, a state a body that
    /// changes objects alone ran to from it.
    pub(super) fn with_objects_of(&self, ended: &Self) -> Self {
        Self {
            session: self.session.clone(),
            local: self.local.clone(),
            variables: self.variables.clone(),
            jobs: self.jobs.clone(),
            clauses: self.clauses.clone(),
            as_owner: self.as_owner,
            before: self.before,
            ..ended.clone()
        }
    }

    /// What either path may hold, the texts of its variables joined in
    /// `sets`.
    pub(super) fn join(&self, other: &Self, sets: &TextSets) -> Self {
        Self {
            session: joined_session(&self.session, &other.session),
            local: self.joined_local(other),
            owners: join_map(&self.owners, &other.owners, |a, b| match (a, b) {
                (Some(a), Some(b)) => Some(joined_session(a, b)),
                (Some(one), None) | (None, Some(one)) => Some(std::sync::Arc::clone(one)),
                (None, None) => None,
            }),
            variables: join_map(&self.variables, &other.variables, |a, b| {
                Some(sets.join(a, b))
            }),
            network_rules: self.joined_rules(&other.network_rules),
            principals: join_map(&self.principals, &other.principals, |_, _| Some(None)),
            properties: self.joined_properties(&other.properties),
            running: join_map(&self.running, &other.running, joined_routines),
            stopped: join_map(&self.stopped, &other.stopped, joined_routines),
            before: match (self.before, other.before) {
                (Before::Seen, Before::Seen) => Before::Seen,
                (Before::NotSeen, Before::Seen | Before::NotSeen)
                | (Before::Seen, Before::NotSeen) => Before::NotSeen,
            },
            unkeyed: self.unkeyed.max(other.unkeyed),
            // A body one path holds and another does not runs on the first
            // alone.
            text_bodies: join_map(&self.text_bodies, &other.text_bodies, |a, b| match (a, b) {
                (Some(a), Some(b)) => {
                    let on: std::collections::BTreeSet<RuleKey> =
                        a.on.union(&b.on).cloned().collect();
                    Some(TextBodyIn {
                        surely: a.surely && b.surely && on.len() <= 1,
                        on,
                        runs_at: match a.runs_at == b.runs_at {
                            true => std::sync::Arc::clone(&a.runs_at),
                            false => std::sync::Arc::new(a.runs_at.join(&b.runs_at)),
                        },
                        ..a.clone()
                    })
                }
                (Some(one), None) | (None, Some(one)) => Some(TextBodyIn {
                    surely: false,
                    ..one.clone()
                }),
                (None, None) => None,
            }),
            hooks: self.joined_hooks(other),
            links: match self.links == other.links {
                true => self.links.clone(),
                false => self.links.clone().union(other.links.clone()),
            },
            routines: join_map(&self.routines, &other.routines, joined_in_force),
            jobs: join_map(&self.jobs, &other.jobs, |a, b| joined_jobs(a, b, sets)),
            rights: join_map(&self.rights, &other.rights, |a, b| {
                Some(match (a, b) {
                    (Some(a), Some(b)) => weaker_rights(*a, *b),
                    (Some(_), None) | (None, Some(_)) | (None, None) => Leaves::All,
                })
            }),
            clauses: self.joined_clauses(other),
            as_owner: self.as_owner || other.as_owner,
        }
    }

    /// This state, `base` changed by one run, with what `other`, `base`
    /// changed by another, changes too: each part only one of them changes
    /// holds what that one leaves; one both change, either's. A part of the
    /// session, or a session variable, a run sets (`touched`: what the runs
    /// that made this state, and the run that made `other`, set) is one it
    /// changes, set back to the value it held or not.
    pub(super) fn with_changes_of(
        &self,
        base: &Self,
        other: &Self,
        touched: (&RoutineTouches, &RoutineTouches),
        sets: &TextSets,
    ) -> Self {
        let sets_session = |touches: &RoutineTouches| {
            !touches.parts.is_empty() || touches.role || touches.user.is_some()
        };
        let (mine_sets, theirs_sets) = (sets_session(touched.0), sets_session(touched.1));
        let (mine_vars, theirs_vars) = (&touched.0.session, &touched.1.session);
        if other == base && !theirs_sets && theirs_vars.is_empty() {
            return self.clone();
        }
        if self == base && !mine_sets && mine_vars.is_empty() {
            return other.clone();
        }
        let joined = self.join(other, sets);
        fn pick<T: Clone + PartialEq>(
            base: &T,
            mine: &T,
            theirs: &T,
            joined: &T,
            set: (bool, bool),
        ) -> T {
            match (theirs == base && !set.1, mine == base && !set.0) {
                (true, _) => mine.clone(),
                (false, true) => theirs.clone(),
                (false, false) => joined.clone(),
            }
        }
        fn each<K: Ord + Clone, V: Clone + PartialEq>(
            base: &im::OrdMap<K, V>,
            mine: &im::OrdMap<K, V>,
            theirs: &im::OrdMap<K, V>,
            joined: &im::OrdMap<K, V>,
            set: impl Fn(&K) -> (bool, bool),
        ) -> im::OrdMap<K, V> {
            let keys: std::collections::BTreeSet<&K> = base
                .keys()
                .chain(mine.keys())
                .chain(theirs.keys())
                .collect();
            let mut out = im::OrdMap::new();
            for key in keys {
                let held = pick(
                    &base.get(key),
                    &mine.get(key),
                    &theirs.get(key),
                    &joined.get(key),
                    set(key),
                );
                if let Some(held) = held {
                    out.insert(key.clone(), held.clone());
                }
            }
            out
        }
        // Any other part changes where its value does.
        fn none<K>(_: &K) -> (bool, bool) {
            (false, false)
        }
        let unset = (false, false);
        let session = (mine_sets, theirs_sets);
        Self {
            session: pick(
                &base.session,
                &self.session,
                &other.session,
                &joined.session,
                session,
            ),
            local: pick(
                &base.local,
                &self.local,
                &other.local,
                &joined.local,
                session,
            ),
            owners: each(
                &base.owners,
                &self.owners,
                &other.owners,
                &joined.owners,
                none,
            ),
            variables: each(
                &base.variables,
                &self.variables,
                &other.variables,
                &joined.variables,
                |id| (mine_vars.contains(id), theirs_vars.contains(id)),
            ),
            network_rules: each(
                &base.network_rules,
                &self.network_rules,
                &other.network_rules,
                &joined.network_rules,
                none,
            ),
            principals: each(
                &base.principals,
                &self.principals,
                &other.principals,
                &joined.principals,
                none,
            ),
            properties: each(
                &base.properties,
                &self.properties,
                &other.properties,
                &joined.properties,
                none,
            ),
            running: each(
                &base.running,
                &self.running,
                &other.running,
                &joined.running,
                none,
            ),
            stopped: each(
                &base.stopped,
                &self.stopped,
                &other.stopped,
                &joined.stopped,
                none,
            ),
            before: pick(
                &base.before,
                &self.before,
                &other.before,
                &joined.before,
                unset,
            ),
            unkeyed: pick(
                &base.unkeyed,
                &self.unkeyed,
                &other.unkeyed,
                &joined.unkeyed,
                unset,
            ),
            text_bodies: each(
                &base.text_bodies,
                &self.text_bodies,
                &other.text_bodies,
                &joined.text_bodies,
                none,
            ),
            hooks: each(&base.hooks, &self.hooks, &other.hooks, &joined.hooks, none),
            links: pick(&base.links, &self.links, &other.links, &joined.links, unset),
            routines: each(
                &base.routines,
                &self.routines,
                &other.routines,
                &joined.routines,
                none,
            ),
            jobs: each(&base.jobs, &self.jobs, &other.jobs, &joined.jobs, none),
            rights: each(
                &base.rights,
                &self.rights,
                &other.rights,
                &joined.rights,
                none,
            ),
            clauses: pick(
                &base.clauses,
                &self.clauses,
                &other.clauses,
                &joined.clauses,
                unset,
            ),
            as_owner: pick(
                &base.as_owner,
                &self.as_owner,
                &other.as_owner,
                &joined.as_owner,
                unset,
            ),
        }
    }

    /// The triggers and rules either path holds: one held, or running, on
    /// one path alone runs on that path alone ([`HookIn::surely`]).
    fn joined_hooks(&self, other: &Self) -> im::OrdMap<BodyId, HookIn> {
        if self.hooks == other.hooks && self.running == other.running {
            return self.hooks.clone();
        }
        let mut hooks = join_map(&self.hooks, &other.hooks, |a, b| match (a, b) {
            (Some(a), Some(b)) => Some(a.join(b)),
            (Some(one), None) | (None, Some(one)) => Some(HookIn {
                surely: false,
                ..one.clone()
            }),
            (None, None) => None,
        });
        let unlike: Vec<BodyId> = hooks
            .iter()
            .filter(|(id, hook)| {
                hook.surely && self.running.contains_key(*id) != other.running.contains_key(*id)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in unlike {
            if let Some(hook) = hooks.get_mut(&id) {
                hook.surely = false;
            }
        }
        hooks
    }

    /// The session either path's transaction end gives back, where one of
    /// them holds settings for its transaction alone.
    fn joined_local(&self, other: &Self) -> Option<LocalSets> {
        joined_locals((&self.session, &self.local), (&other.session, &other.local))
    }

    /// The `SET` clauses either path is in, layer by layer.
    fn joined_clauses(&self, other: &Self) -> Vec<ClauseLayer> {
        self.clauses
            .iter()
            .zip(&other.clauses)
            .map(|(a, b)| ClauseLayer {
                session: joined_session(&a.session, &b.session),
                local: joined_locals((&a.session, &a.local), (&b.session, &b.local)),
                since: a.since.join(b.since),
            })
            .collect()
    }

    /// A plain `SET` of the path, `since` how surely, outlasts the return of
    /// every routine whose `SET` clause is running.
    fn path_set(&mut self, since: PathSince) {
        for layer in &mut self.clauses {
            layer.since = layer.since.max(since);
        }
    }

    /// A routine whose `SET search_path` clause sets the path to `value`
    /// begins: the caller's session and settings are kept to give back.
    pub(super) fn enter_clause(&mut self, value: ClauseValue<'_>) {
        let layer = ClauseLayer {
            session: std::sync::Arc::clone(&self.session),
            local: self.local.clone(),
            since: PathSince::None,
        };
        let session = std::sync::Arc::make_mut(&mut self.session);
        match value {
            ClauseValue::Listed(set) => session.apply(set, None),
            ClauseValue::Current(Some(created)) => session.take_path(created),
            ClauseValue::Current(None) => session.forget(&[ir::SessionPart::Schema]),
        }
        self.clauses.push(layer);
    }

    /// A routine's body returns to `caller`, run in a session that keeps
    /// `kept` of its changes, `user` the change of user it may make: where
    /// the namespace does not last (T-SQL, where the caller's database,
    /// settings and execution context hold again), the session is the
    /// caller's, the user's change made again where it lasts (`SETUSER`);
    /// an `EXECUTE AS` in the body ends with it.
    pub(super) fn returned_to(
        &mut self,
        caller: &PathContext,
        kept: dialect::SessionChangesKept,
        user: Option<UserChange>,
    ) {
        if kept.keeps_namespace() {
            return;
        }
        let changed = self.session.user_changed && !caller.session.user_changed;
        let lasts = user.is_some_and(|change| change.lasts(kept));
        self.session = std::sync::Arc::clone(&caller.session);
        self.local = caller.local.clone();
        if changed && lasts {
            self.change_user();
        }
    }

    /// A routine that ran as another user returns: the user, and the path
    /// that follows it, are `caller`'s again.
    pub(super) fn end_user_change(&mut self, caller: &PathSession) {
        let session = std::sync::Arc::make_mut(&mut self.session);
        session.take_path(caller);
        session.user_changed = caller.user_changed;
    }

    /// The routine of the innermost `SET` clause returns: the path is the
    /// caller's again, in the session and in what its transaction's end
    /// gives back, unless a plain `SET` of it ran since; either where one
    /// may have.
    pub(super) fn leave_clause(&mut self) {
        let Some(layer) = self.clauses.pop() else {
            return;
        };
        let back = layer
            .local
            .as_ref()
            .map_or(&layer.session, |local| &local.session);
        let restored = |now: &std::sync::Arc<PathSession>, caller: &PathSession| {
            let mut given = (**now).clone();
            given.take_path(caller);
            std::sync::Arc::new(given)
        };
        match layer.since {
            PathSince::Set => {}
            PathSince::None => {
                self.session = restored(&self.session, &layer.session);
                if let Some(local) = &mut self.local {
                    local.session = restored(&local.session, back);
                }
            }
            PathSince::Maybe => {
                self.session =
                    joined_session(&self.session, &restored(&self.session, &layer.session));
                if let Some(local) = &mut self.local {
                    local.session = joined_session(&local.session, &restored(&local.session, back));
                }
            }
        }
    }

    fn joined_rules(
        &self,
        other: &im::OrdMap<RuleId, NetworkRuleLeft>,
    ) -> im::OrdMap<RuleId, NetworkRuleLeft> {
        join_map(&self.network_rules, other, |_, _| {
            Some(NetworkRuleLeft::Unsettled)
        })
    }

    fn joined_properties(
        &self,
        other: &im::OrdMap<TableId, std::sync::Arc<[facts::SettingFacts]>>,
    ) -> im::OrdMap<TableId, std::sync::Arc<[facts::SettingFacts]>> {
        join_map(&self.properties, other, |_, _| None)
    }

    /// `set` in force, `used` what a `USE` read at its statement sets: for
    /// the session, or for the open transaction alone as `scope` says.
    pub(super) fn set_namespace(
        &mut self,
        set: &NamespaceSet,
        used: Option<UsedNamespace>,
        scope: SetScope,
    ) {
        if set.schema.is_some() || set.search_path.is_some() || set.user_path.is_some() {
            match scope {
                SetScope::Session => self.path_set(PathSince::Set),
                SetScope::NotKnown => self.path_set(PathSince::Maybe),
                SetScope::Transaction => {}
            }
        }
        match scope {
            // What the session holds after the transaction too.
            SetScope::Session => {
                if let Some(local) = &mut self.local {
                    std::sync::Arc::make_mut(&mut local.session).apply(set, used.clone());
                }
            }
            SetScope::Transaction | SetScope::NotKnown => {
                let end = match scope {
                    SetScope::NotKnown => LocalEnd::Either,
                    SetScope::Session | SetScope::Transaction => LocalEnd::Reverts,
                };
                match &mut self.local {
                    Some(local) => {
                        local.end = match (local.end, end) {
                            (LocalEnd::Reverts, LocalEnd::Reverts) => LocalEnd::Reverts,
                            (LocalEnd::Either, LocalEnd::Reverts | LocalEnd::Either)
                            | (LocalEnd::Reverts, LocalEnd::Either) => LocalEnd::Either,
                        }
                    }
                    None => {
                        self.local = Some(LocalSets {
                            session: std::sync::Arc::clone(&self.session),
                            end,
                        })
                    }
                }
            }
        }
        std::sync::Arc::make_mut(&mut self.session).apply(set, used);
    }

    /// The open transaction ended: the settings made for it alone end, as
    /// `end` says, or as they say where `end` reverts.
    pub(super) fn end_transaction(&mut self, end: LocalEnd) {
        let Some(local) = self.local.take() else {
            return;
        };
        self.session = match (local.end, end) {
            (LocalEnd::Reverts, LocalEnd::Reverts) => local.session,
            (LocalEnd::Either, LocalEnd::Reverts | LocalEnd::Either)
            | (LocalEnd::Reverts, LocalEnd::Either) => {
                joined_session(&self.session, &local.session)
            }
        };
    }

    /// The session, with `parts` not known; also in the session the open
    /// transaction's end gives back, as what changed them may outlast it.
    pub(super) fn forget_parts(&mut self, parts: &[ir::SessionPart]) {
        // What changed the path may have been a plain `SET`.
        if parts.contains(&ir::SessionPart::Schema) {
            self.path_set(PathSince::Maybe);
        }
        if parts.iter().any(|part| !self.session.forgot(*part)) {
            std::sync::Arc::make_mut(&mut self.session).forget(parts);
        }
        if let Some(local) = &mut self.local {
            if parts.iter().any(|part| !local.session.forgot(*part)) {
                std::sync::Arc::make_mut(&mut local.session).forget(parts);
            }
        }
    }

    /// The session's user may have changed, for the session: in both
    /// sessions, as [`Self::forget_parts`].
    pub(super) fn change_user(&mut self) {
        let changed = |session: &mut std::sync::Arc<PathSession>| {
            let mut after = (**session).clone();
            after.change_user();
            if after != **session {
                *session = std::sync::Arc::new(after);
            }
        };
        changed(&mut self.session);
        if let Some(local) = &mut self.local {
            changed(&mut local.session);
        }
    }

    /// The session's role not known, in both sessions as
    /// [`Self::forget_parts`].
    fn forget_role(&mut self) {
        if self.session.role.is_some() {
            std::sync::Arc::make_mut(&mut self.session).role = None;
        }
        if let Some(local) = &mut self.local {
            if local.session.role.is_some() {
                std::sync::Arc::make_mut(&mut local.session).role = None;
            }
        }
    }

    /// The variable `id` not known, where it is known here.
    pub(super) fn forget_variable(&mut self, id: VarId) {
        if self.variables.get(&id) != Some(&PathTexts::Unknown) {
            self.variables.insert(id, PathTexts::Unknown);
        }
    }

    /// What `touches` names of the namespace, the role, the user, the
    /// session variables and the objects, as `end` holds it: a job that
    /// changes them ended there.
    pub(super) fn take_touched(&mut self, keys: &PathKeys, end: &Self, touches: &RoutineTouches) {
        let take = |session: &mut std::sync::Arc<PathSession>, from: &PathSession| {
            let mut now = (**session).clone();
            for part in &touches.parts {
                match part {
                    ir::SessionPart::Database => {
                        now.db = from.db.clone();
                        now.db_set = from.db_set;
                    }
                    ir::SessionPart::Schema => now.take_path(from),
                }
            }
            if touches.role {
                now.role = from.role.clone();
            }
            if touches.user.is_some() {
                now.user_changed = from.user_changed;
            }
            if now != **session {
                *session = std::sync::Arc::new(now);
            }
        };
        take(&mut self.session, &end.session);
        // What the open transaction's end gives back of them: a plain `SET`
        // made since lasts past it ("Once the surrounding transaction is
        // committed, the effects will persist until the end of the session,
        // unless overridden by another SET", PostgreSQL `SET`), a `SET
        // LOCAL` ends with it.
        if let Some(local) = &mut self.local {
            let lasting = end
                .local
                .as_ref()
                .map_or(&end.session, |ended| &ended.session);
            take(&mut local.session, lasting);
        }
        for id in &touches.session {
            match end.variables.get(id) {
                Some(texts) => self.variables.insert(*id, *texts),
                None => self.variables.remove(id),
            };
        }
        let rule_named = |id: &RuleId| {
            keys.rules
                .key(id.0)
                .is_some_and(|key| touches.rules.contains(&key.2))
        };
        let rules: Vec<RuleId> = self
            .network_rules
            .keys()
            .chain(end.network_rules.keys())
            .copied()
            .filter(rule_named)
            .collect();
        for id in rules {
            match end.network_rules.get(&id) {
                Some(left) => self.network_rules.insert(id, left.clone()),
                None => self.network_rules.remove(&id),
            };
        }
        for id in &touches.principals {
            match end.principals.get(id) {
                Some(left) => self.principals.insert(*id, *left),
                None => self.principals.remove(id),
            };
        }
        let table_named = |id: &TableId| {
            keys.tables
                .key(id.0)
                .is_some_and(|key| touches.tables.contains(&key.name))
        };
        let tables: Vec<TableId> = self
            .properties
            .keys()
            .chain(end.properties.keys())
            .copied()
            .filter(table_named)
            .collect();
        for id in tables {
            match end.properties.get(&id) {
                Some(set) => self.properties.insert(id, std::sync::Arc::clone(set)),
                None => self.properties.remove(&id),
            };
        }
    }

    /// What a body run past a boundary that keeps `kept` of its changes to
    /// the session may change, `touches`, not known: its session variables,
    /// the network rules, principals and table properties it names, and of
    /// its namespace parts and change of user what `kept` keeps.
    pub(super) fn forget_touched(
        &mut self,
        keys: &PathKeys,
        touches: &RoutineTouches,
        kept: dialect::SessionChangesKept,
    ) {
        self.forget_uncovered(keys, touches, Some(kept));
        self.run_routines(touches);
    }

    /// What `touches` may change, not known: of the session, what `kept`
    /// keeps (`None`: nothing), and the network rules, principals and
    /// table properties it names.
    pub(super) fn forget_uncovered(
        &mut self,
        keys: &PathKeys,
        touches: &RoutineTouches,
        kept: Option<dialect::SessionChangesKept>,
    ) {
        self.forget_session_touched(touches, kept);
        let rules: Vec<RuleId> = self
            .network_rules
            .iter()
            .filter(|(_, left)| **left != NetworkRuleLeft::Unsettled)
            .map(|(id, _)| *id)
            .filter(|id| {
                keys.rules
                    .key(id.0)
                    .is_some_and(|key| touches.rules.contains(&key.2))
            })
            .collect();
        for id in rules {
            self.network_rules.insert(id, NetworkRuleLeft::Unsettled);
        }
        for id in &touches.principals {
            if self.principals.get(id) != Some(&None) {
                self.principals.insert(*id, None);
            }
        }
        let tables: Vec<TableId> = self
            .properties
            .keys()
            .copied()
            .filter(|id| {
                keys.tables
                    .key(id.0)
                    .is_some_and(|key| touches.tables.contains(&key.name))
            })
            .collect();
        for id in tables {
            self.properties.remove(&id);
        }
    }

    /// What of the session `touches` may change not known, as `kept`
    /// keeps it (`None`: nothing): its namespace parts, role, change of
    /// user and session variables.
    fn forget_session_touched(
        &mut self,
        touches: &RoutineTouches,
        kept: Option<dialect::SessionChangesKept>,
    ) {
        if let Some(kept) = kept {
            if kept.keeps_namespace() {
                self.forget_parts(&touches.parts);
                if touches.role {
                    self.forget_role();
                }
            }
            if touches.user.is_some_and(|change| change.lasts(kept)) {
                self.change_user();
            }
            for id in &touches.session {
                if self.variables.contains_key(id) {
                    self.forget_variable(*id);
                }
            }
        }
    }

    /// The objects a routine's body may change, `touches`, not known: the
    /// network rules, principals and table properties it names. A body run
    /// in a session of its own changes no more of the script's.
    pub(super) fn forget_objects(&mut self, keys: &PathKeys, touches: &RoutineTouches) {
        self.forget_uncovered(keys, touches, None);
        self.run_routines(touches);
    }

    /// What a run of a routine whose body may change `touches` does to the
    /// routines in force and the bodies that run with no call.
    fn run_routines(&mut self, touches: &RoutineTouches) {
        // A body the routine puts in force stays in force after it.
        self.unkeyed = self.unkeyed.max(touches.in_force);
        // So does a routine it defines, where it did; one it drops may be
        // gone. A plain `CREATE` of one standing on every path is refused.
        for (key, place, replaces) in &touches.defines {
            let entry = match (self.routines.get(key), replaces) {
                (Some(standing), Replaces::Nothing) if !standing.absent => continue,
                (Some(standing), Replaces::Nothing) => InForce {
                    routines: routines_union(&standing.routines, &[*place].into_iter().collect()),
                    absent: standing.absent,
                    replaced: std::sync::Arc::clone(&standing.replaced),
                },
                (Some(standing), Replaces::ThatInForce) => InForce {
                    routines: routines_union(&standing.routines, &[*place].into_iter().collect()),
                    absent: standing.absent,
                    replaced: routines_union(&standing.replaced, &standing.routines),
                },
                (None, Replaces::Nothing | Replaces::ThatInForce) => InForce {
                    routines: [*place].into_iter().collect(),
                    absent: true,
                    replaced: std::iter::empty().collect(),
                },
            };
            self.routines.insert(key.clone(), entry);
        }
        for (from, to) in &touches.renames {
            let moved: Vec<(RoutineKey, InForce)> = self
                .routines
                .iter()
                .filter(|(key, _)| key.name.name == *from)
                .map(|(key, entry)| (key.clone(), entry.clone()))
                .collect();
            // Moved to a name not read, it answers no name the run knows.
            for (key, entry) in moved {
                if let Some(name) = to.of(&key.name) {
                    self.move_in(RoutineKey { name, ..key }, entry, false);
                }
            }
        }
        // A routine whose rights the run may change may leave its callers
        // anything.
        let altered: Vec<RoutinePlace> = self
            .routines
            .iter()
            .filter(|(key, _)| touches.rights_changed.contains(&key.name.name))
            .flat_map(|(_, entry)| entry.routines.iter().copied())
            .collect();
        for place in altered {
            self.rights.insert(place, Leaves::All);
        }
        self.routines_may_go(|key| {
            touches.drops.contains(&key.name.name)
                || touches
                    .renames
                    .iter()
                    .any(|(from, _)| *from == key.name.name)
        });
    }

    /// `entry`, the definitions a rename moves, in force under `key`: in
    /// place of any there where the rename `surely` moved them, else
    /// either, and either may hold none where one may.
    pub(super) fn move_in(&mut self, key: RoutineKey, entry: InForce, surely: bool) {
        let now = match (surely, self.routines.get(&key)) {
            (true, _) => entry,
            (false, None) => InForce {
                absent: true,
                ..entry
            },
            (false, Some(standing)) => InForce {
                routines: routines_union(&standing.routines, &entry.routines),
                absent: standing.absent || entry.absent,
                replaced: routines_union(&standing.replaced, &entry.replaced),
            },
        };
        self.routines.insert(key, now);
    }

    /// Every routine in force `doomed` picks may be gone.
    pub(super) fn routines_may_go(&mut self, doomed: impl Fn(&RoutineKey) -> bool) {
        let picked: Vec<RoutineKey> = self
            .routines
            .iter()
            .filter(|(key, entry)| !entry.absent && doomed(key))
            .map(|(key, _)| key.clone())
            .collect();
        for key in picked {
            if let Some(entry) = self.routines.get(&key).cloned() {
                self.routines.insert(
                    key,
                    InForce {
                        absent: true,
                        ..entry
                    },
                );
            }
        }
    }

    /// The network rule `id`, named `name`, left as `left`: a rule it may
    /// name but does not surely name is not known after it.
    pub(super) fn land_rule(
        &mut self,
        keys: &PathKeys,
        id: RuleId,
        name: &facts::reasoning::TableIdentity,
        left: &NetworkRuleLeft,
    ) {
        let others: Vec<RuleId> = self
            .network_rules
            .iter()
            .filter(|(other, standing)| {
                **other != id
                    && **standing != NetworkRuleLeft::Unsettled
                    && keys
                        .rules
                        .key(other.0)
                        .is_some_and(|key| rule_identity(key).partial_match(name))
            })
            .map(|(other, _)| *other)
            .collect();
        for other in others {
            self.network_rules.insert(other, NetworkRuleLeft::Unsettled);
        }
        let now = match left {
            // `IF NOT EXISTS`: a rule standing before stays as it is.
            NetworkRuleLeft::IfAbsent(mode) => match self.network_rules.get(&id) {
                Some(NetworkRuleLeft::Mode(standing)) => NetworkRuleLeft::Mode(standing.clone()),
                Some(NetworkRuleLeft::Dropped) => NetworkRuleLeft::Mode(mode.clone()),
                Some(NetworkRuleLeft::IfAbsent(first)) => NetworkRuleLeft::IfAbsent(first.clone()),
                Some(NetworkRuleLeft::Unsettled) => NetworkRuleLeft::Unsettled,
                None => NetworkRuleLeft::IfAbsent(mode.clone()),
            },
            NetworkRuleLeft::Mode(_) | NetworkRuleLeft::Dropped | NetworkRuleLeft::Unsettled => {
                left.clone()
            }
        };
        if self.network_rules.get(&id) != Some(&now) {
            self.network_rules.insert(id, now);
        }
    }

    /// `change` made to the properties of the table `id`; `to` the table a
    /// rename gives.
    pub(super) fn change_properties(
        &mut self,
        id: TableId,
        change: &PropertyChangeKind,
        to: Option<TableId>,
    ) {
        match change {
            PropertyChangeKind::Replace(properties) => {
                let mut table = Vec::new();
                apply_properties(&mut table, properties);
                self.properties.insert(id, table.into());
            }
            PropertyChangeKind::Update(properties) => {
                let mut table: Vec<facts::SettingFacts> = self
                    .properties
                    .get(&id)
                    .map(|standing| standing.to_vec())
                    .unwrap_or_default();
                apply_properties(&mut table, properties);
                self.properties.insert(id, table.into());
            }
            PropertyChangeKind::Clear => {
                self.properties.remove(&id);
            }
            PropertyChangeKind::Rename { .. } => {
                let moved = self.properties.remove(&id);
                if let Some(to) = to {
                    match moved {
                        Some(properties) => self.properties.insert(to, properties),
                        None => self.properties.remove(&to),
                    };
                }
            }
        }
    }

    /// `routines` added to what the body `id` runs where it is `running`
    /// or stopped; in place of what it ran where `replaces` holds.
    fn give_body(&mut self, id: BodyId, routines: Routines, place: Place, replaces: bool) {
        let into = match place {
            Place::Running => &mut self.running,
            Place::Stopped => &mut self.stopped,
        };
        let now = match (replaces, into.get(&id)) {
            (false, Some(standing)) => routines_union(standing, &routines),
            (true, Some(_)) | (false | true, None) => routines,
        };
        into.insert(id, now);
    }

    /// Each trigger and rule on the table `from`, as the session filled
    /// it, on `to` after a rename, or gone where the table is dropped
    /// (`None`) ([`moved_tables`]), and each link of the table with it
    /// ([`Self::move_hook_tables`]).
    pub(super) fn move_hooks(&mut self, from: &RuleKey, to: Option<&RuleKey>) {
        self.move_hook_tables(|table| {
            let one = std::iter::once(table.clone()).collect();
            moved_tables(&one, from, to).into_iter().collect()
        });
    }

    /// Each trigger and rule on a table a schema or a database holds, and
    /// each link of such a table, as `change` takes or moves it: gone where
    /// the namespace is dropped or replaced, on the table's new name where
    /// it is renamed or swapped. Only a table surely in it moves.
    pub(super) fn move_namespace_hooks(&mut self, change: &crate::catalog::NamespaceChange) {
        use crate::catalog::NamespaceChange;
        self.move_hook_tables(|table| {
            let identity = rule_identity(table);
            match change {
                NamespaceChange::Dropped(namespace) => match namespace.holds_table(&identity) {
                    true => Vec::new(),
                    false => vec![table.clone()],
                },
                NamespaceChange::Moved { from, to } => match from.holds_table(&identity) {
                    true => vec![rule_key(&to.moved_table(&identity))],
                    false => vec![table.clone()],
                },
                NamespaceChange::Swapped(a, b) => {
                    match (a.holds_table(&identity), b.holds_table(&identity)) {
                        (true, _) => vec![rule_key(&b.moved_table(&identity))],
                        (false, true) => vec![rule_key(&a.moved_table(&identity))],
                        (false, false) => vec![table.clone()],
                    }
                }
            }
        });
    }

    /// Each table a trigger or a rule in force, a body SQL text put in
    /// force, or a link is on, as `moved` places it after a statement: the
    /// tables it may be (none where it is gone). A trigger, rule or body
    /// left on no table is no longer in force; a link one of whose tables
    /// is gone ends.
    fn move_hook_tables(&mut self, moved: impl Fn(&RuleKey) -> Vec<RuleKey>) {
        if self.hooks.is_empty() && self.text_bodies.is_empty() && self.links.is_empty() {
            return;
        }
        let placed = |on: &std::collections::BTreeSet<RuleKey>| {
            on.iter()
                .flat_map(&moved)
                .collect::<std::collections::BTreeSet<RuleKey>>()
        };
        let hooks: Vec<(BodyId, HookIn)> = self
            .hooks
            .iter()
            .filter(|(_, hook)| !hook.on.is_empty())
            .filter_map(|(id, hook)| {
                let on = placed(&hook.on);
                (on != hook.on).then(|| {
                    let surely = hook.surely && on.len() <= 1;
                    (
                        *id,
                        HookIn {
                            on,
                            surely,
                            ..hook.clone()
                        },
                    )
                })
            })
            .collect();
        for (id, hook) in hooks {
            match hook.on.is_empty() {
                true => {
                    self.hooks.remove(&id);
                    self.running.remove(&id);
                    self.stopped.remove(&id);
                }
                false => {
                    self.hooks.insert(id, hook);
                }
            }
        }
        let texts: Vec<(RoutinePlace, TextBodyIn)> = self
            .text_bodies
            .iter()
            .filter(|(_, body)| !body.on.is_empty())
            .filter_map(|(place, body)| {
                let on = placed(&body.on);
                (on != body.on).then(|| {
                    let surely = body.surely && on.len() <= 1;
                    (
                        *place,
                        TextBodyIn {
                            on,
                            surely,
                            ..body.clone()
                        },
                    )
                })
            })
            .collect();
        for (place, body) in texts {
            match body.on.is_empty() {
                true => {
                    self.text_bodies.remove(&place);
                }
                false => {
                    self.text_bodies.insert(place, body);
                }
            }
        }
        if self.links.is_empty() {
            return;
        }
        let mut links = im::OrdSet::new();
        for link in &self.links {
            for child in moved(&link.child) {
                for parent in moved(&link.parent) {
                    links.insert(TableLink {
                        child: child.clone(),
                        parent,
                        partition: link.partition,
                    });
                }
            }
        }
        if links != self.links {
            self.links = links;
        }
    }

    /// `child`'s rows rows of `parent` from here on, a partition of it
    /// where `partition`; or, where `linked` is false, no longer.
    pub(super) fn link_tables(
        &mut self,
        child: RuleKey,
        parent: RuleKey,
        partition: bool,
        linked: bool,
    ) {
        match linked {
            true => {
                self.links.insert(TableLink {
                    child,
                    parent,
                    partition,
                });
            }
            false => {
                for partition in [true, false] {
                    self.links.remove(&TableLink {
                        child: child.clone(),
                        parent: parent.clone(),
                        partition,
                    });
                }
            }
        }
    }

    /// Every trigger in force on the table `table`, as the session filled
    /// it, enabled where `enabled`, else disabled (`ALTER TABLE … ENABLE |
    /// DISABLE TRIGGER ALL`, T-SQL `ENABLE | DISABLE TRIGGER ALL ON`): those
    /// on a table that may be another are left as they are.
    pub(super) fn table_triggers(&mut self, keys: &PathKeys, table: &RuleKey, enabled: bool) {
        let on: Vec<BodyId> = self
            .hooks
            .iter()
            .filter(|(id, hook)| {
                hook.on.contains(table)
                    && keys
                        .bodies
                        .key(id.0)
                        .is_some_and(|key| key.kind == BodyKind::Trigger)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in on {
            match enabled {
                true => {
                    if let Some(routines) = self.stopped.remove(&id) {
                        self.give_body(id, routines, Place::Running, false);
                    }
                }
                false => {
                    if let Some(routines) = self.running.remove(&id) {
                        self.give_body(id, routines, Place::Stopped, false);
                    }
                }
            }
        }
    }

    /// Every trigger in force of the scope `on` (a T-SQL `ON DATABASE`
    /// trigger of the database `database`, or an `ON ALL SERVER` one),
    /// enabled where `enabled`, else disabled (T-SQL `ENABLE | DISABLE
    /// TRIGGER ALL ON DATABASE | ALL SERVER`).
    pub(super) fn scope_triggers(
        &mut self,
        keys: &PathKeys,
        on: &crate::context_fold::bodies::KeyOn,
        database: Option<&IdentKey>,
        enabled: bool,
    ) {
        let ids: Vec<BodyId> = self
            .running
            .keys()
            .chain(self.stopped.keys())
            .copied()
            .filter(|id| {
                keys.bodies.key(id.0).is_some_and(|key| {
                    key.kind == BodyKind::Trigger
                        && key.on == *on
                        && key.name.0.as_ref() == database
                })
            })
            .collect();
        for id in ids {
            let (from, to) = match enabled {
                true => (&mut self.stopped, Place::Running),
                false => (&mut self.running, Place::Stopped),
            };
            if let Some(routines) = from.remove(&id) {
                self.give_body(id, routines, to, false);
            }
        }
    }

    /// The body `id` in force no longer, where it is: its database is
    /// dropped.
    pub(super) fn end_body(&mut self, id: BodyId) {
        self.hooks.remove(&id);
        self.running.remove(&id);
        self.stopped.remove(&id);
    }

    /// The database trigger `id`, its database now `database`: it runs at
    /// the statements run there.
    pub(super) fn hook_in_database(&mut self, id: BodyId, database: IdentKey) {
        let Some(hook) = self.hooks.get(&id) else {
            return;
        };
        let runs_at = match &*hook.runs_at {
            RunsAt::Definitions(events) => RunsAt::Definitions(
                events.in_database(crate::context_fold::hooks::DatabaseIs::Named(database)),
            ),
            RunsAt::Writes { .. } | RunsAt::NotWritten => return,
        };
        let moved = HookIn {
            runs_at: std::sync::Arc::new(runs_at),
            ..hook.clone()
        };
        self.hooks.insert(id, moved);
    }

    /// The body `id`, named by an identity that is `identity`, changed as
    /// `change` says; `keys` the identities the paths met. One it defines
    /// is on the tables and runs at what `hook` says.
    pub(super) fn change_body(
        &mut self,
        keys: &PathKeys,
        id: BodyId,
        identity: Identity,
        change: &BodyChangeKind,
        hook: Option<HookIn>,
        place: Option<HookPlace>,
    ) {
        let routines_of = |runs: &[RoutinePlace]| -> Routines { runs.iter().copied().collect() };
        // Only an identity that surely names one body replaces, ends or
        // stops it.
        let sure = match identity {
            Identity::Complete => true,
            Identity::Partial => false,
        };
        match change {
            BodyChangeKind::Define {
                runs,
                starts,
                replaces,
            } => {
                let replaces = sure
                    && match replaces {
                        Replaces::ThatInForce => true,
                        Replaces::Nothing => false,
                    };
                if replaces {
                    self.running.remove(&id);
                    self.stopped.remove(&id);
                    self.hooks.remove(&id);
                }
                if let Some(hook) = hook {
                    let now = match self.hooks.get(&id) {
                        Some(standing) => standing.join(&hook),
                        None => hook,
                    };
                    self.hooks.insert(id, now);
                    if let Some(place) = place {
                        self.place_hook(id, place);
                    }
                }
                let place = match starts {
                    Starts::Running => Place::Running,
                    Starts::Stopped => Place::Stopped,
                };
                self.give_body(id, routines_of(runs), place, false);
            }
            BodyChangeKind::Rebody { runs } => {
                let place = match self.stopped.contains_key(&id) {
                    true => Place::Stopped,
                    false => Place::Running,
                };
                self.give_body(id, routines_of(runs), place, sure);
            }
            BodyChangeKind::Drop => {
                if sure {
                    self.running.remove(&id);
                    self.stopped.remove(&id);
                    if self.hooks.remove(&id).is_some() {
                        self.unfollow(id);
                    }
                }
            }
            // Moved by the walk, which knows its new key
            // ([`Self::rename_body`]).
            BodyChangeKind::Rename { .. } => {}
            BodyChangeKind::Stop => {
                if sure {
                    if let Some(routines) = self.running.remove(&id) {
                        self.give_body(id, routines, Place::Stopped, false);
                    }
                }
            }
            // Every stopped body the statement may name may run again.
            BodyChangeKind::Start => {
                let Some(target) = keys.bodies.key(id.0) else {
                    return;
                };
                let started: Vec<BodyId> = self
                    .stopped
                    .keys()
                    .copied()
                    .filter(|other| {
                        keys.bodies
                            .key(other.0)
                            .is_some_and(|key| key.may_name(target))
                    })
                    .collect();
                for other in started {
                    if let Some(routines) = self.stopped.remove(&other) {
                        self.give_body(other, routines, Place::Running, false);
                    }
                }
            }
        }
    }

    /// The body `from` in force under the identity `to` instead: what it
    /// runs, whether it runs, and the tables it is on.
    pub(super) fn rename_body(&mut self, from: BodyId, to: BodyId) {
        if from == to {
            return;
        }
        if let Some(routines) = self.running.remove(&from) {
            self.running.insert(to, routines);
        }
        if let Some(routines) = self.stopped.remove(&from) {
            self.stopped.insert(to, routines);
        }
        if let Some(hook) = self.hooks.remove(&from) {
            self.hooks.insert(to, hook);
            self.refollow(&[(from, to)]);
        }
    }

    /// The trigger `id`, defined now, placed among those in force as
    /// `place` says ([`HookIn::follows`]): last, after every one on its
    /// tables; right after another, after what that one follows and before
    /// what follows it; right before another, after what that one follows
    /// and before it and what follows it; next to one not held apart, after
    /// none.
    fn place_hook(&mut self, id: BodyId, place: HookPlace) {
        // Defined anew, it follows none and none follows it yet.
        self.unfollow(id);
        let Some(hook) = self.hooks.get(&id) else {
            return;
        };
        let anchor = match place {
            HookPlace::Follows(other) | HookPlace::Precedes(other) if other != id => self
                .hooks
                .get(&other)
                .map(|held| (other, held.follows.clone())),
            HookPlace::Follows(_)
            | HookPlace::Precedes(_)
            | HookPlace::Last
            | HookPlace::NotKnown => None,
        };
        let follows: im::OrdSet<BodyId> = match (place, &anchor) {
            (HookPlace::Last, _) => self
                .hooks
                .iter()
                .filter(|(other, held)| {
                    **other != id && held.on.iter().any(|t| hook.on.contains(t))
                })
                .map(|(other, _)| *other)
                .collect(),
            (HookPlace::Follows(_), Some((other, before))) => before.update(*other),
            (HookPlace::Precedes(_), Some((_, before))) => before.clone(),
            (HookPlace::Follows(_) | HookPlace::Precedes(_), None) | (HookPlace::NotKnown, _) => {
                im::OrdSet::new()
            }
        };
        // What ran after its place now runs after it too.
        if let Some((other, _)) = anchor {
            let precedes = match place {
                HookPlace::Precedes(_) => true,
                HookPlace::Follows(_) | HookPlace::Last | HookPlace::NotKnown => false,
            };
            let after: Vec<BodyId> = self
                .hooks
                .iter()
                .filter(|(held, hook)| {
                    **held != id && (hook.follows.contains(&other) || (precedes && **held == other))
                })
                .map(|(held, _)| *held)
                .collect();
            for held in after {
                if let Some(hook) = self.hooks.get_mut(&held) {
                    hook.follows.insert(id);
                }
            }
        }
        if let Some(hook) = self.hooks.get_mut(&id) {
            hook.follows = follows;
        }
    }

    /// No trigger follows `id` any longer: it is gone, or defined anew.
    fn unfollow(&mut self, id: BodyId) {
        let following: Vec<BodyId> = self
            .hooks
            .iter()
            .filter(|(_, hook)| hook.follows.contains(&id))
            .map(|(held, _)| *held)
            .collect();
        for held in following {
            if let Some(hook) = self.hooks.get_mut(&held) {
                hook.follows.remove(&id);
            }
        }
    }

    /// The triggers following one of `moves`' bodies follow it under its new
    /// identity.
    fn refollow(&mut self, moves: &[(BodyId, BodyId)]) {
        let following: Vec<BodyId> = self
            .hooks
            .iter()
            .filter(|(_, hook)| moves.iter().any(|(from, _)| hook.follows.contains(from)))
            .map(|(held, _)| *held)
            .collect();
        for held in following {
            if let Some(hook) = self.hooks.get_mut(&held) {
                let follows = hook
                    .follows
                    .iter()
                    .map(|body| {
                        moves
                            .iter()
                            .find(|(from, _)| from == body)
                            .map_or(*body, |(_, to)| *to)
                    })
                    .collect();
                hook.follows = follows;
            }
        }
    }

    /// Each body `moves` names under its new identity, all at once.
    pub(super) fn rename_bodies(&mut self, moves: &[(BodyId, BodyId)]) {
        if moves.is_empty() {
            return;
        }
        let taken: Vec<_> = moves
            .iter()
            .map(|(from, to)| {
                (
                    *to,
                    self.running.remove(from),
                    self.stopped.remove(from),
                    self.hooks.remove(from),
                )
            })
            .collect();
        for (to, running, stopped, hook) in taken {
            if let Some(routines) = running {
                self.running.insert(to, routines);
            }
            if let Some(routines) = stopped {
                self.stopped.insert(to, routines);
            }
            if let Some(hook) = hook {
                self.hooks.insert(to, hook);
            }
        }
        self.refollow(moves);
    }

    /// Every stopped body of `kind` running again.
    pub(super) fn start_all(&mut self, keys: &PathKeys, kind: BodyKind) {
        let started: Vec<BodyId> = self
            .stopped
            .keys()
            .copied()
            .filter(|id| keys.bodies.key(id.0).is_some_and(|key| key.kind == kind))
            .collect();
        for id in started {
            if let Some(routines) = self.stopped.remove(&id) {
                self.give_body(id, routines, Place::Running, false);
            }
        }
    }

    /// This state with what a rollback to `before` leaves of it: the
    /// session's settings and session variables as `rollback` says; its
    /// objects either `before`'s or its own.
    pub(super) fn rolled_back_to(
        &self,
        keys: &StaticKeys,
        sets: &TextSets,
        before: &Self,
        rollback: dialect::SessionRollback,
    ) -> Self {
        let (session, local, variables) = match rollback {
            // The role is read both ways: no engine was seen keep it.
            dialect::SessionRollback::Kept => (
                std::sync::Arc::new(PathSession {
                    role: joined_role(&self.session.role, &before.session.role),
                    ..(*self.session).clone()
                }),
                self.local.clone(),
                self.variables.clone(),
            ),
            dialect::SessionRollback::Undone => (
                std::sync::Arc::clone(&before.session),
                before.local.clone(),
                self.session_variables_from(keys, &before.variables, |_, then| then.copied()),
            ),
            dialect::SessionRollback::NotStated => (
                joined_session(&self.session, &before.session),
                self.joined_local(before),
                self.session_variables_from(keys, &before.variables, |now, then| {
                    Some(sets.join(now, then))
                }),
            ),
        };
        Self {
            session,
            local,
            variables,
            network_rules: self.joined_rules(&before.network_rules),
            principals: join_map(&self.principals, &before.principals, |_, _| Some(None)),
            properties: self.joined_properties(&before.properties),
            routines: join_map(&self.routines, &before.routines, joined_in_force),
            ..self.clone()
        }
    }

    /// The variables, each session variable as `pick` makes of its texts
    /// here and in `then`; none where it gives none.
    fn session_variables_from(
        &self,
        keys: &StaticKeys,
        then: &im::OrdMap<VarId, PathTexts>,
        pick: impl Fn(Option<&PathTexts>, Option<&PathTexts>) -> Option<PathTexts>,
    ) -> im::OrdMap<VarId, PathTexts> {
        let session = |id: &VarId| {
            keys.variables
                .key(id.0)
                .is_some_and(|(scope, _)| *scope == VariableScope::Session)
        };
        let mut out = self.variables.clone();
        let ids: std::collections::BTreeSet<VarId> = self
            .variables
            .keys()
            .chain(then.keys())
            .copied()
            .filter(|id| session(id))
            .collect();
        for id in ids {
            let now = self.variables.get(&id);
            if now == then.get(&id) {
                continue;
            }
            match pick(now, then.get(&id)) {
                Some(texts) => out.insert(id, texts),
                None => out.remove(&id),
            };
        }
        out
    }
}

/// Where a body that runs with no call is kept.
#[derive(Debug, Clone, Copy)]
enum Place {
    Running,
    Stopped,
}

/// The role either of two sessions holds: one they hold alike, else none.
fn joined_role(
    a: &Option<facts::IdentName>,
    b: &Option<facts::IdentName>,
) -> Option<facts::IdentName> {
    match (a, b) {
        (Some(a), Some(b)) if same_name(a, b) => Some(a.clone()),
        (Some(_) | None, Some(_) | None) => None,
    }
}

/// `b`, with what `a` holds where it holds any.
pub(super) fn routines_union_of(a: Option<&Routines>, b: &Routines) -> Routines {
    joined_routines(a, Some(b)).unwrap_or_else(|| std::sync::Arc::clone(b))
}

/// What the routines of a body either path runs: those of both.
fn joined_routines(a: Option<&Routines>, b: Option<&Routines>) -> Option<Routines> {
    match (a, b) {
        (Some(a), Some(b)) => Some(routines_union(a, b)),
        (Some(one), None) | (None, Some(one)) => Some(std::sync::Arc::clone(one)),
        (None, None) => None,
    }
}

/// `a` and `b` joined: each entry the two hold alike kept, any other what
/// `unlike` makes of the two (none where `None`).
fn join_map<K: Ord + Clone, V: Clone + PartialEq>(
    a: &im::OrdMap<K, V>,
    b: &im::OrdMap<K, V>,
    unlike: impl Fn(Option<&V>, Option<&V>) -> Option<V>,
) -> im::OrdMap<K, V> {
    if a == b {
        return a.clone();
    }
    let mut out = im::OrdMap::new();
    for (key, value) in a.iter() {
        let other = b.get(key);
        let joined = match other {
            Some(other) if other == value => Some(value.clone()),
            Some(_) | None => unlike(Some(value), other),
        };
        if let Some(joined) = joined {
            out.insert(key.clone(), joined);
        }
    }
    for (key, value) in b.iter().filter(|(key, _)| !a.contains_key(key)) {
        if let Some(joined) = unlike(None, Some(value)) {
            out.insert(key.clone(), joined);
        }
    }
    out
}

/// The state at one point of a script's paths: `None` on no path.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct ContextState(pub(super) Option<PathContext>);
