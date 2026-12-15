// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! One walk of a script's paths for state that depends on the order
//! statements run in. [`run`] hands a [`ScriptDomain`] each statement in
//! the order it may run, in phases ([`Phase`]); forks at branches and joins
//! their ends; repeats a loop until the state at its head settles; sends
//! each exit to its target; starts a handler from every state its guarded
//! body may fail at; and opens the contexts a domain asks for (a routine's
//! definition, a call, a trigger or rule firing, dynamic SQL, a prepared
//! statement, an anonymous block). It records the state before and after
//! every statement of every context ([`PathStates`]).
//!
//! The driver names no analysis and holds no analysis state: a domain owns
//! its state and decides what a step does to it, how states join, and which
//! contexts a site opens. The driver's own per-path state is the
//! transaction a path is in.

mod children;
mod contexts;
mod index;
mod paths;

use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::ast::{AstExpr, AstScript, AstStmt};
use crate::dialect::{Dialect, DynamicSqlVariables};

pub use children::Phase;
pub use contexts::BodyEffect;
pub(crate) use contexts::{mode_rights, Rights};
pub use contexts::{ContextInfo, ContextTree};
pub use index::PathIndex;

/// A context of a script: where the statements of a body run. The script
/// itself is [`ContextId::ROOT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContextId(pub(crate) u32);

impl ContextId {
    /// The script's own context.
    pub const ROOT: ContextId = ContextId(0);
}

/// A statement in a context: the context, and the statement's index in the
/// flatten order with nested values of the source the context reads (the
/// order the per-statement evaluation enumerates). The index names a
/// statement; the order statements run in comes from the path rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Position {
    pub context: ContextId,
    pub index: usize,
}

/// A place inside a statement where a context may open: a function call, a
/// trigger firing, a `MERGE` action; ordinal 0 is the statement itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Site {
    pub at: Position,
    pub ordinal: u32,
}

/// Which pass over a loop, handler or jump region a step belongs to. A
/// domain records only in [`Round::Settled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Round {
    /// A pass that measures the state a region settles at; the number is
    /// the pass's index in its innermost region.
    Measuring(u32),
    /// The pass whose states are kept.
    Settled,
}

/// One step of a statement, in a phase.
pub struct Step<'a> {
    pub stmt: &'a AstStmt,
    pub phase: Phase,
    pub at: Position,
    /// The kind of the context the statement runs in; `None` for the
    /// script.
    pub context: Option<ContextKind>,
    pub round: Round,
    /// The work budget is spent, counting work not yet charged to a step;
    /// once true it stays true for the rest of the walk. At a transfer the
    /// walk is then already marked incomplete, and loops widen at once and
    /// contexts are summarised from there; at `contexts_at` it may be true
    /// before that, from bookkeeping the next transfer charges. A domain
    /// whose state grows with the statements it passes widens what it adds.
    pub past_budget: bool,
    /// The step lies after an exit, on no path: its state is the state at
    /// the exit as if the exit fell through.
    pub assumed: bool,
    /// The text the statement's spans index.
    pub text: &'a str,
    /// Which text that is.
    pub text_of: TextOf,
    /// Whether a transaction is open on the paths reaching the step.
    pub transaction: Transaction,
    /// Lookups into the states earlier passes recorded.
    pub reads: &'a Reads<'a>,
}

/// Whether a transaction is open where a step runs: one a `BEGIN`, a
/// dialect's implicit start or a caller's opened, not ended since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transaction {
    /// On every path reaching it.
    Open,
    /// On none.
    Outside,
    /// On some.
    Either,
}

/// What a statement does to the transaction it runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransactionEnd {
    /// It ends it: `COMMIT`, a `ROLLBACK` to its start.
    Ends,
    /// It may end it: a T-SQL `ROLLBACK` of a name that may be a savepoint's.
    MayEnd,
    /// It does not.
    Not,
}

/// What `stmt` does to the transaction it runs in.
pub(crate) fn transaction_end(stmt: &AstStmt) -> TransactionEnd {
    use paths::{Shape, TxChange};
    match paths::shape(stmt) {
        Shape::Transaction(TxChange::Commit { .. }) => TransactionEnd::Ends,
        Shape::Transaction(TxChange::Rollback { to, .. }) => match to {
            crate::ast::AstRollbackTarget::Start => TransactionEnd::Ends,
            crate::ast::AstRollbackTarget::Savepoint { .. } => TransactionEnd::Not,
            crate::ast::AstRollbackTarget::Named { .. }
            | crate::ast::AstRollbackTarget::Variable { .. } => TransactionEnd::MayEnd,
        },
        Shape::Transaction(TxChange::Begin | TxChange::Savepoint(_) | TxChange::Release(_))
        | Shape::Plain(_)
        | Shape::Setting(..)
        | Shape::Procedure(_)
        | Shape::Conditional(_)
        | Shape::Loop(_)
        | Shape::Block(_)
        | Shape::TryCatch
        | Shape::DeclareHandler(_)
        | Shape::Exit(_)
        | Shape::Label(_)
        | Shape::BatchEnd
        | Shape::Prepare => TransactionEnd::Not,
    }
}

/// The text a step's statement is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextOf {
    /// The script's own.
    Script,
    /// SQL text a statement runs, read as statements of its own.
    Own,
}

/// Typed lookups into the [`PathStates`] of the passes run before this one,
/// each recorded in the read set of the step that makes it.
pub struct Reads<'a> {
    earlier: &'a [&'a dyn Any],
    log: &'a RefCell<im::OrdSet<(usize, Position)>>,
}

impl<'a> Reads<'a> {
    /// The state pass `pass` recorded before `at`, where that pass's states
    /// are of type `S`.
    pub fn before<S: 'static>(&self, pass: usize, at: Position) -> Option<&'a S> {
        self.log.borrow_mut().insert((pass, at));
        let states: &'a PathStates<S> = self.earlier.get(pass)?.downcast_ref()?;
        states.before(at)
    }

    /// The state pass `pass` recorded after `at`.
    pub fn after<S: 'static>(&self, pass: usize, at: Position) -> Option<&'a S> {
        self.log.borrow_mut().insert((pass, at));
        let states: &'a PathStates<S> = self.earlier.get(pass)?.downcast_ref()?;
        states.after(at)
    }
}

/// A condition on an edge: a branch's, a loop's, an `EXIT WHEN`'s.
pub struct Guard<'a> {
    pub at: Position,
    pub stmt: &'a AstStmt,
    pub condition: &'a AstExpr,
    /// A simple `CASE`'s operand, which each `WHEN` value is compared with.
    pub operand: Option<&'a AstExpr>,
    pub text: &'a str,
}

/// The script a run walks.
pub struct Script<'a> {
    pub ast: &'a AstScript,
    pub text: &'a str,
    pub dialect: &'a dyn Dialect,
}

/// What [`ScriptDomain::entry`] is given: the script about to run. What
/// earlier scripts left is the domain's own state.
pub struct Carried<'a> {
    pub script: &'a Script<'a>,
}

/// What kind of context a body runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContextKind {
    /// A routine's body where it is defined: its changes reach its own
    /// later statements only.
    Definition,
    /// A routine's body run by a call.
    Call,
    /// A trigger's body run by a write.
    Trigger,
    /// A rule's commands run by a write.
    Rule,
    /// SQL text a statement runs.
    Dynamic,
    /// A prepared statement run by an `EXECUTE`.
    Prepared,
    /// A `DO` block, run where it is written.
    Anonymous,
}

/// Where a context opens relative to its step's own effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timing {
    /// Before the step's effect: a `BEFORE` trigger.
    Before,
    /// In place of the step's effect: an `INSTEAD OF` trigger.
    InsteadOf,
    /// After the step's effect: a call, an `AFTER` trigger, dynamic SQL.
    After,
}

/// The statements a context runs, with the text their spans index.
#[derive(Debug)]
pub struct OwnBody {
    pub script: AstScript,
    pub text: String,
}

/// Where the statements of a requested context are.
#[derive(Debug, Clone)]
pub enum BodySource {
    /// The routine bodies of the statement at `holder`: a procedure's,
    /// function's, trigger's, event's, task's, `DO` block's.
    Routine { holder: Position },
    /// The statement a `PREPARE … AS` at `holder` holds.
    Prepared { holder: Position },
    /// Statements with their own text: dynamic SQL read from its text.
    Own(Arc<OwnBody>),
}

/// A context a domain asks the driver to open at a step.
#[derive(Debug, Clone)]
pub struct ContextRequest {
    pub kind: ContextKind,
    /// The site in the step's statement; requests at one site with one
    /// timing are alternatives, whose ends join.
    pub ordinal: u32,
    pub timing: Timing,
    /// The definition a call resolves to.
    pub callee: Option<Position>,
    /// `None` where no body is here: the step gets
    /// [`ScriptDomain::summarised_call`].
    pub body: Option<BodySource>,
    /// When the site runs among the step's others, and how often.
    pub order: SiteOrder,
}

/// How many times a site's contexts run in one run of its statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SiteRuns {
    /// Once.
    Once,
    /// Once or not at all: a call under a condition, `CASE`, `COALESCE`.
    MayNotRun,
    /// Any number of times: a call evaluated for each row a query reads.
    PerRow,
}

/// Where a site runs among the other sites of its step with its timing
/// ([`ContextRequest::order`]): after every site within it, as a call runs
/// after the calls in its arguments; sites within one site, or within
/// none, run in an order no vendor states, so every order is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SiteOrder {
    pub runs: SiteRuns,
    /// The ordinal of the site whose call holds this one in an argument.
    pub within: Option<u32>,
}

impl SiteOrder {
    /// A site that runs once, within none.
    pub const ONCE: SiteOrder = SiteOrder {
        runs: SiteRuns::Once,
        within: None,
    };
}

/// What a body sees of the variables where it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Its own declarations and parameters: a routine's, a trigger's.
    Own,
    /// A scope of its own, opened where it is written: a `DO` block.
    Fresh,
    /// SQL text a statement runs, by the dialect's rule.
    Dynamic(DynamicSqlVariables),
}

/// A context being entered or left.
pub struct ContextEntry<'a> {
    pub id: ContextId,
    pub kind: ContextKind,
    pub site: Site,
    /// The kind of the context its site is in; `None` for the script.
    pub within: Option<ContextKind>,
    pub site_stmt: &'a AstStmt,
    /// The text `site_stmt` is written in.
    pub site_text: &'a str,
    pub callee: Option<Position>,
    pub visibility: Visibility,
    /// The body's top-level statements.
    pub body: &'a [&'a AstStmt],
    /// The text the body's spans index.
    pub text: &'a str,
}

/// How a context's body ends.
#[derive(Debug, Clone)]
pub struct ContextEnd<S> {
    /// Its normal end, joined with every `RETURN`; `None` where no path
    /// ends normally.
    pub normal: Option<S>,
    /// Every state a statement of it may fail at, its explicit raises
    /// included: what the caller's nearest handler starts from.
    pub raised: Option<S>,
}

/// Why a site runs no body for a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Summary {
    /// No body is here: code the run does not read (a routine nothing the
    /// run reads defines, SQL text not read), which changes nothing.
    NoBody,
    /// Past the stack the walk may nest contexts on.
    PastDepth,
    /// Past the work budget.
    PastBudget,
    /// A call of a body the walk is in further out (direct or mutual
    /// recursion): not walked again; the walker gives what it leaves, as
    /// the cycle's walk settles at its outermost body.
    Cycle,
}

/// How a settled pass ran a context's body ([`PathStates::body_runs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BodyRun {
    /// Its statements were walked.
    Walked,
    /// Past the bound on nested contexts: [`Summary::PastDepth`].
    PastDepth,
    /// Past the work budget: [`Summary::PastBudget`].
    PastBudget,
}

/// A call or firing that runs no body for a domain.
pub struct CallSite<'a> {
    pub site: Site,
    pub stmt: &'a AstStmt,
    /// The text `stmt` is written in, and which.
    pub text: &'a str,
    pub text_of: TextOf,
    pub kind: ContextKind,
    pub callee: Option<Position>,
    /// The text of the body not run, where it has its own: SQL text.
    pub body: Option<&'a str>,
    pub why: Summary,
}

/// What one order-dependent state does along a script's paths.
pub trait ScriptDomain {
    type State: Clone;
    /// The state at the script's start.
    fn entry(&self, before: &Carried<'_>) -> Self::State;
    /// The state on no path: the identity of `join`.
    fn bottom(&self) -> Self::State;
    /// One step of a statement, in a phase. Where `step.past_budget`, what
    /// it adds is widened, so the state stops growing with the script: the
    /// driver widens loops and contexts, but straight-line code passes no
    /// widening point.
    fn transfer(&mut self, state: &mut Self::State, step: &Step<'_>);
    /// The contexts this site opens, given the state before it. Only the
    /// domains that own discovery return any; the default is none.
    fn contexts_at(&self, state: &Self::State, step: &Step<'_>) -> Vec<ContextRequest> {
        let _ = (state, step);
        Vec::new()
    }
    /// The state on the edge where a guard holds (or not).
    fn assume(&self, state: &Self::State, guard: &Guard<'_>, holds: bool) -> Self::State;
    fn join(&self, a: &Self::State, b: &Self::State) -> Self::State;
    fn same(&self, a: &Self::State, b: &Self::State) -> bool;
    /// No smaller than either argument; the chain of widened states settles.
    /// Past the round bound the driver widens a loop's head by what each
    /// pass brings back to it until that changes nothing, so the head it
    /// keeps is one the body maps into itself.
    fn widen(&self, previous: &Self::State, next: Self::State) -> Self::State;
    /// What a rollback to `before` leaves of `after`.
    ///
    /// Both join every path that reaches them. The result must hold, for
    /// every path of `after`, what the rollback leaves of it for each path
    /// of `before` it extends, and it must grow, never shrink, as either
    /// argument grows. A path of `after` that extends no path of `before`
    /// owes the result nothing: where the transaction `before` was in may
    /// have ended since (an earlier rollback took the state back past it),
    /// the driver keeps `after` as it is on those paths itself. So a domain
    /// that does not track paths restores from `before` what a rollback
    /// undoes and keeps the rest of `after`, and need not tell the two apart.
    fn rolled_back(&self, before: &Self::State, after: &Self::State) -> Self::State;
    /// `start`, a transaction's start, with the changes made between `from`
    /// and `to` kept: changes a rollback to `start` no longer undoes (a
    /// transaction committed inside the one begun at `start`, a MySQL
    /// temporary table).
    ///
    /// `start`, `from` and `to` each join every path that reaches them. The
    /// result must hold, for every path of `to`, the path of `start` it
    /// extends with every change it made since the path of `from` it
    /// extends; and it must grow, never shrink, as any argument grows (so
    /// it may never subtract the joined `from` from the joined `to`): the
    /// driver passes joined states. A domain that does not track paths
    /// meets this with `join(start, to)`.
    fn kept(&self, start: &Self::State, from: &Self::State, to: &Self::State) -> Self::State;
    fn enter(&self, outside: &Self::State, context: &ContextEntry<'_>) -> Self::State;
    /// The state after the site, from the end of the context's body. Called
    /// with the body's end for the path that continues after the site, and,
    /// where the body may fail, again with `normal: None` and the states it
    /// may fail at, for the caller's nearest handler. Not called for a
    /// [`ContextKind::Definition`] context, whose changes stay in its body.
    fn leave(
        &self,
        outside: &Self::State,
        end: &ContextEnd<Self::State>,
        context: &ContextEntry<'_>,
    ) -> Self::State;
    /// The end of a [`ContextKind::Definition`] context's body, each time it
    /// is walked, its `normal` end alone: what a domain reads of the body
    /// where a call of it runs no context. Its changes reach nothing after
    /// the site. The default reads nothing.
    fn defined(&mut self, end: &ContextEnd<Self::State>, context: &ContextEntry<'_>) {
        let _ = (end, context);
    }
    /// A call or firing with no context for this domain: no body here,
    /// past a bound, or unresolved.
    fn summarised_call(&mut self, outside: &Self::State, call: &CallSite<'_>) -> Self::State;
    /// The routine bodies, by the statements holding them, that the
    /// script's statement at `index` runs as a call (a `CALL`, an `EXEC`, a
    /// `DO` block's own), as the domain resolved them where it read the
    /// statement: none for a call no routine of the run answers; `None`
    /// where the domain does not say. A body not walked reads them for what
    /// they do to the transaction. The default says nothing.
    fn callees(&self, index: usize) -> Option<Vec<Position>> {
        let _ = index;
        None
    }

    /// The routines a call at `site` the step summarises with no body
    /// ([`Summary::NoBody`]) may run, where the request named none: each
    /// the script holds by the statement holding its body, else what its
    /// body, read where the run is not, does ([`Callee`]); `None` where the
    /// domain does not say. The default says nothing.
    fn site_callees(&self, site: Site) -> Option<Vec<Callee>> {
        let _ = site;
        None
    }

    /// Whether what each routine of the script does to the transaction is
    /// carried to a script run after it ([`PathStates::routine_effect`]).
    /// The default carries nothing.
    fn carries_routines(&self) -> bool {
        false
    }
}

/// A routine a call run with no body walked may run
/// ([`ScriptDomain::site_callees`]).
#[derive(Debug, Clone, Copy)]
pub enum Callee {
    /// The script's, by the statement holding its body.
    Body(Position),
    /// Read where the run is not: what its body does to the transaction.
    Read(BodyEffect),
}

/// The statements a context recorded, by index, and its sites with their
/// states.
pub(super) type OwnRecords<S> = (Vec<(usize, Recorded<S>)>, Vec<(Site, S)>);

/// What a run recorded of one statement in one context.
#[derive(Debug, Clone)]
pub struct Recorded<S> {
    pub before: S,
    pub after: S,
    /// The statement lies after an exit, on no path.
    pub assumed: bool,
}

/// The states a run recorded: before and after each statement of each
/// context, before each site where a context opened, and what the script
/// leaves.
#[derive(Debug, Clone)]
pub struct PathStates<S> {
    statements: HashMap<Position, Recorded<S>>,
    sites: HashMap<Site, S>,
    /// The contexts that hold records of their own ([`Self::has_own`]).
    owned: HashSet<ContextId>,
    /// A context whose body a memoised walk of another stands for: one that
    /// holds no records of its own ([`Self::has_own`]).
    aliases: HashMap<ContextId, ContextId>,
    /// How the settled passes ran each context's body.
    bodies: HashMap<ContextId, std::collections::BTreeSet<BodyRun>>,
    completed: Option<S>,
    incomplete: bool,
    /// What each routine whose body the script holds does to the
    /// transaction, by the statement holding it, where the domain carries
    /// routines ([`ScriptDomain::carries_routines`]).
    routine_effects: HashMap<Position, BodyEffect>,
}

impl<S> PathStates<S> {
    fn new() -> Self {
        PathStates {
            statements: HashMap::new(),
            sites: HashMap::new(),
            owned: HashSet::new(),
            aliases: HashMap::new(),
            bodies: HashMap::new(),
            completed: None,
            incomplete: false,
            routine_effects: HashMap::new(),
        }
    }

    /// What the routine whose body the statement at `holder` holds does to
    /// the transaction ([`BodyEffect`]); `None` where it was not read.
    pub fn routine_effect(&self, holder: Position) -> Option<BodyEffect> {
        self.routine_effects.get(&holder).copied()
    }

    /// How the settled passes ran the body of the context `id`; none where
    /// none opened it or it has no body to run.
    pub fn body_runs(&self, id: ContextId) -> impl Iterator<Item = BodyRun> + '_ {
        self.bodies.get(&id).into_iter().flatten().copied()
    }

    /// Record how a settled pass ran the body of the context `id`.
    fn body_ran(&mut self, id: ContextId, run: BodyRun) {
        self.bodies.entry(id).or_default().insert(run);
    }

    fn resolve(&self, at: Position) -> Position {
        Position {
            context: self.resolve_context(at.context),
            index: at.index,
        }
    }

    /// The context whose records `id`'s are: itself, or the walk its
    /// aliases lead to. The chain holds no cycle; where a walk recorded
    /// nothing (an empty body), it may be two long. It is followed at most
    /// as many steps as there are aliases.
    pub(super) fn resolve_context(&self, id: ContextId) -> ContextId {
        let mut context = id;
        for _ in 0..self.aliases.len() {
            match self.aliases.get(&context) {
                Some(&walked) => context = walked,
                None => break,
            }
        }
        context
    }

    /// Whether the context `id` holds records of its own.
    pub(super) fn has_own(&self, id: ContextId) -> bool {
        self.owned.contains(&id)
    }

    /// The statements and sites recorded of the context `id`, its own.
    pub(super) fn own_records(&self, id: ContextId) -> OwnRecords<S>
    where
        S: Clone,
    {
        if !self.owned.contains(&id) {
            return (Vec::new(), Vec::new());
        }
        let statements = self
            .statements
            .iter()
            .filter(|(at, _)| at.context == id)
            .map(|(at, recorded)| (at.index, recorded.clone()))
            .collect();
        let sites = self
            .sites
            .iter()
            .filter(|(site, _)| site.at.context == id)
            .map(|(site, state)| (*site, state.clone()))
            .collect();
        (statements, sites)
    }

    /// `recorded` as the record of the statement at `at`; where one is
    /// recorded there, what `join` makes of the two.
    pub(super) fn record_statement(
        &mut self,
        at: Position,
        recorded: Recorded<S>,
        join: impl FnOnce(Recorded<S>, Recorded<S>) -> Recorded<S>,
    ) {
        match self.statements.remove(&at) {
            Some(old) => {
                self.statements.insert(at, join(old, recorded));
            }
            None => {
                self.statements.insert(at, recorded);
                self.owned.insert(at.context);
            }
        }
    }

    /// `state` as the state recorded at `site`; where one is recorded
    /// there, what `join` makes of the two.
    pub(super) fn record_site(&mut self, site: Site, state: S, join: impl FnOnce(&S, &S) -> S) {
        match self.sites.remove(&site) {
            Some(old) => {
                self.sites.insert(site, join(&old, &state));
            }
            None => {
                self.sites.insert(site, state);
                self.owned.insert(site.at.context);
            }
        }
    }

    /// What was recorded of the statement at `at`.
    pub fn recorded(&self, at: Position) -> Option<&Recorded<S>> {
        self.statements.get(&self.resolve(at))
    }

    /// The state before the statement at `at`.
    pub fn before(&self, at: Position) -> Option<&S> {
        self.recorded(at).map(|r| &r.before)
    }

    /// The state after the statement at `at`.
    pub fn after(&self, at: Position) -> Option<&S> {
        self.recorded(at).map(|r| &r.after)
    }

    /// Whether the statement at `at` lies after an exit, on no path.
    pub fn assumed(&self, at: Position) -> Option<bool> {
        self.recorded(at).map(|r| r.assumed)
    }

    /// The state before the contexts opened at `site`.
    pub fn site(&self, site: Site) -> Option<&S> {
        let at = self.resolve(site.at);
        self.sites.get(&Site {
            at,
            ordinal: site.ordinal,
        })
    }

    /// Every position recorded, in order; an aliased context's positions
    /// are not listed apart from the context walked.
    pub fn positions(&self) -> Vec<Position> {
        let mut out: Vec<Position> = self.statements.keys().copied().collect();
        out.sort();
        out
    }

    /// What the script leaves on the paths that ran to its end: the state at
    /// its end joined with its top-level `RETURN`s; where none does, the
    /// state its statements on no path are read to. An error after which the
    /// batch stops, where no handler catches it (a raise, an error a dialect
    /// rule raises, a statement that fails), ends the run, and its path is
    /// not here. An error after which the server goes on
    /// (T-SQL `RAISERROR` of severity 11 to 19 where no `TRY` is open, error
    /// 266 where no handler is open, `ROLLBACK TRAN` to a name of neither a
    /// savepoint nor the transaction) is followed as it goes on; one that may
    /// raise or go on (T-SQL `RAISERROR` of severity 20 or more or of a
    /// variable's, a warning's `SIGNAL` outside MySQL, a rollback to a
    /// savepoint the path may not hold where the dialect does not say what
    /// it does), both.
    pub fn completed(&self) -> Option<&S> {
        self.completed.as_ref()
    }

    /// Whether a bound cut the walk short: a loop widened past the work
    /// budget, a context summarised past a bound, a body nested past the
    /// walk's depth.
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
}

/// The rights the procedure `stmt` defines runs with where a call runs it;
/// `None` where `stmt` defines no procedure.
pub(crate) fn procedure_rights(stmt: &AstStmt) -> Option<Rights> {
    paths::shape(stmt)
        .procedure()
        .map(|procedure| contexts::rights(ContextKind::Call, Some(procedure)))
}

/// Whether `stmt` creates, changes or removes an object, a temporary table
/// among them, or grants or revokes access: where a database's or the
/// server's trigger, or an event trigger, runs.
pub(crate) fn changes_definitions(stmt: &AstStmt) -> bool {
    use paths::{Shape, TxClass};
    let class = match paths::shape(stmt) {
        Shape::Plain(class) | Shape::Setting(class, _) => class,
        Shape::Procedure(_) => return true,
        Shape::Conditional(_)
        | Shape::Loop(_)
        | Shape::Block(_)
        | Shape::TryCatch
        | Shape::DeclareHandler(_)
        | Shape::Exit(_)
        | Shape::Label(_)
        | Shape::BatchEnd
        | Shape::Transaction(_)
        | Shape::Prepare => return false,
    };
    match class {
        TxClass::Definition | TxClass::Temporary | TxClass::Access => true,
        TxClass::Truncate
        | TxClass::Runs
        | TxClass::Invokes
        | TxClass::Unknown
        | TxClass::Data
        | TxClass::Alone => false,
    }
}

/// Walks `script` for `domain`: every statement of the script and of every
/// context the tree holds or a step asks for, in the order the path rules
/// give. `tree` keeps the contexts every pass found, for the passes after;
/// `earlier` holds the [`PathStates`] of the passes before, which a step
/// reads through [`Reads`]. What the script leaves the next is its completed
/// run ([`PathStates::completed`]): where an error ends the run is not read.
pub fn run<'a, D: ScriptDomain>(
    domain: &'a mut D,
    script: &'a Script<'a>,
    tree: &'a mut ContextTree,
    earlier: &'a [&'a dyn Any],
) -> PathStates<D::State> {
    paths::Walker::new(domain, script.dialect, tree, earlier).run(script)
}
