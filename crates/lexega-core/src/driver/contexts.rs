// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The contexts of a script: found in walk order, from the state of the
//! domain that discovers them at their site ([`ScriptDomain::contexts_at`]),
//! kept in one tree that only grows, so a later pass walks every context an
//! earlier pass or round found. A context is entered from the state before
//! its site and its end gives the state after; a definition's changes stay
//! in its body. A context opened past the work budget is summarised; a call
//! of a body whose walk is open further out (recursion) is a cycle, whose
//! walk is run at its outermost body until it settles, as a loop's is
//! ([`ChainLink`]); one whose entering state, body and reads repeat an
//! earlier walk reuses that walk.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use crate::ast::{AstCreateProcedureStmt, AstStmt, BodyRole, ExecuteAsMode};

use super::children::{FlatTable, Phase};
use super::paths::{
    atomic, bodies_of, counts_meet, held, nonatomic, shape, AbortSetting, Fails, Flow, Frame,
    ListKind, Loose, Own, Raised, Source, Tx, TxPath, Walker, ROUNDS,
};
use super::{
    BodyRun, BodySource, CallSite, ContextEnd, ContextEntry, ContextId, ContextKind,
    ContextRequest, OwnBody, Position, ScriptDomain, Site, SiteOrder, Summary, Timing, Visibility,
};
use crate::dialect::{
    EndBelowCall, ErrorInTransaction, InTransaction, NestedBegin, RaisedEnd, RoutineTransactions,
    TriggerTransaction,
};

/// The source a context's statements are in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum SourceId {
    /// The script's text.
    Root,
    /// A body with its own text, by its index in the tree.
    Own(usize),
}

/// Where a context's statements are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum NodeBody {
    /// The script itself.
    Script,
    Routine {
        holder: Position,
    },
    Prepared {
        holder: Position,
    },
    Own(usize),
    /// No body here: the site is summarised.
    Absent,
}

/// Whether `body`, in `table`, is a trigger's.
fn trigger_body(body: NodeBody, table: &FlatTable<'_>) -> bool {
    use crate::ast::BodyHolder as Held;
    let holder = match body {
        NodeBody::Routine { holder } => holder,
        NodeBody::Script | NodeBody::Prepared { .. } | NodeBody::Own(_) | NodeBody::Absent => {
            return false
        }
    };
    match table.stmt(holder.index).and_then(AstStmt::body_holder) {
        Some(Held::Trigger { .. }) => true,
        Some(
            Held::Procedure { .. }
            | Held::Function { .. }
            | Held::Event { .. }
            | Held::Task { .. }
            | Held::Pipe { .. }
            | Held::Rule { .. }
            | Held::Block
            | Held::Handler
            | Held::If
            | Held::Case
            | Held::While
            | Held::For
            | Held::Loop
            | Held::Repeat
            | Held::TryCatch
            | Held::PipeChain
            | Held::DoBlock
            | Held::Flow
            | Held::AlteredTask
            | Held::Alert
            | Held::StatementQuery
            | Held::InsertExec,
        )
        | None => false,
    }
}

#[derive(Debug, Clone)]
pub(super) struct Node {
    parent: Option<ContextId>,
    site: Option<Site>,
    phase: Phase,
    timing: Timing,
    kind: Option<ContextKind>,
    callee: Option<Position>,
    body: NodeBody,
    depth: u32,
}

/// What makes two requests one context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Identity {
    site: Site,
    phase: Phase,
    timing: Timing,
    kind: ContextKind,
    callee: Option<Position>,
    body: NodeBody,
}

/// A context opened at a step.
#[derive(Debug, Clone, Copy)]
pub(super) struct Opened {
    pub(super) id: ContextId,
    pub(super) site: Site,
    pub(super) timing: Timing,
}

/// What a context is: where it opened, what kind, and what it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextInfo {
    /// The context its site is in; `None` for the script.
    pub parent: Option<ContextId>,
    pub site: Option<Site>,
    /// `None` for the script.
    pub kind: Option<ContextKind>,
    pub callee: Option<Position>,
    /// The statement whose routine body, or prepared statement, it runs.
    pub holder: Option<Position>,
    /// Whether a body is here to walk.
    pub has_body: bool,
}

/// Every context found in a script, by every pass and every round.
#[derive(Debug)]
pub struct ContextTree {
    nodes: Vec<Node>,
    /// The contexts opened inside each, by its index, in the order found.
    children: Vec<Vec<ContextId>>,
    own: Vec<Arc<OwnBody>>,
    /// The index in `own` of each body a request named, by the body's
    /// address: SQL text of two literals is two bodies, whatever it reads.
    own_by_body: HashMap<usize, usize>,
    identities: HashMap<Identity, ContextId>,
    at_step: HashMap<(Position, Phase), Vec<ContextId>>,
    /// When each site runs among its step's others ([`SiteOrder`]).
    orders: HashMap<Site, SiteOrder>,
    /// Steps transferred by every pass over the script.
    pub(super) work: u64,
}

impl Default for ContextTree {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextTree {
    /// A tree holding the script's own context alone.
    pub fn new() -> Self {
        ContextTree {
            nodes: vec![Node {
                parent: None,
                site: None,
                phase: Phase::Before,
                timing: Timing::After,
                kind: None,
                callee: None,
                body: NodeBody::Script,
                depth: 0,
            }],
            children: vec![Vec::new()],
            own: Vec::new(),
            own_by_body: HashMap::new(),
            identities: HashMap::new(),
            at_step: HashMap::new(),
            orders: HashMap::new(),
            work: 0,
        }
    }

    /// What the context `id` is.
    pub fn info(&self, id: ContextId) -> Option<ContextInfo> {
        let node = self.node(id)?;
        let holder = match node.body {
            NodeBody::Routine { holder } | NodeBody::Prepared { holder } => Some(holder),
            NodeBody::Script | NodeBody::Own(_) | NodeBody::Absent => None,
        };
        let has_body = match node.body {
            NodeBody::Script
            | NodeBody::Routine { .. }
            | NodeBody::Prepared { .. }
            | NodeBody::Own(_) => true,
            NodeBody::Absent => false,
        };
        Some(ContextInfo {
            parent: node.parent,
            site: node.site,
            kind: node.kind,
            callee: node.callee,
            holder,
            has_body,
        })
    }

    /// Every context, in the order found, the script's first.
    pub fn contexts(&self) -> Vec<(ContextId, ContextInfo)> {
        (0..self.nodes.len())
            .filter_map(|i| {
                let id = ContextId(u32::try_from(i).ok()?);
                Some((id, self.info(id)?))
            })
            .collect()
    }

    /// The text of the body the context `id` runs, where it has its own.
    pub fn own_text(&self, id: ContextId) -> Option<&str> {
        match self.node(id)?.body {
            NodeBody::Own(k) => self.own.get(k).map(|own| own.text.as_str()),
            NodeBody::Script
            | NodeBody::Routine { .. }
            | NodeBody::Prepared { .. }
            | NodeBody::Absent => None,
        }
    }

    pub(super) fn node(&self, id: ContextId) -> Option<&Node> {
        self.nodes.get(id.0 as usize)
    }

    pub(super) fn own(&self, k: usize) -> Option<Arc<OwnBody>> {
        self.own.get(k).cloned()
    }

    /// The context a request names, added where it is new.
    pub(super) fn register(&mut self, at: Position, phase: Phase, request: ContextRequest) {
        let body = match request.body {
            None => NodeBody::Absent,
            Some(BodySource::Routine { holder }) => NodeBody::Routine { holder },
            Some(BodySource::Prepared { holder }) => NodeBody::Prepared { holder },
            Some(BodySource::Own(own)) => {
                let address = Arc::as_ptr(&own).addr();
                let k = match self.own_by_body.get(&address) {
                    Some(&k) => k,
                    None => {
                        let k = self.own.len();
                        self.own_by_body.insert(address, k);
                        self.own.push(own);
                        k
                    }
                };
                NodeBody::Own(k)
            }
        };
        let site = Site {
            at,
            ordinal: request.ordinal,
        };
        // A site's requests agree on where it runs; how often joins.
        let order = match self.orders.get(&site) {
            Some(seen) => SiteOrder {
                runs: seen.runs.max(request.order.runs),
                within: seen.within.or(request.order.within),
            },
            None => request.order,
        };
        self.orders.insert(site, order);
        self.add(
            site,
            phase,
            request.timing,
            request.kind,
            request.callee,
            body,
        );
    }

    /// The context of this identity: the one found before, or a new one.
    fn add(
        &mut self,
        site: Site,
        phase: Phase,
        timing: Timing,
        kind: ContextKind,
        callee: Option<Position>,
        body: NodeBody,
    ) -> Option<ContextId> {
        let identity = Identity {
            site,
            phase,
            timing,
            kind,
            callee,
            body,
        };
        if let Some(&id) = self.identities.get(&identity) {
            return Some(id);
        }
        let id = ContextId(u32::try_from(self.nodes.len()).ok()?);
        let depth = self.node(site.at.context).map_or(0, |parent| parent.depth) + 1;
        self.nodes.push(Node {
            parent: Some(site.at.context),
            site: Some(site),
            phase,
            timing,
            kind: Some(kind),
            callee,
            body,
            depth,
        });
        self.children.push(Vec::new());
        if let Some(siblings) = self.children.get_mut(site.at.context.0 as usize) {
            siblings.push(id);
        }
        self.identities.insert(identity, id);
        self.at_step.entry((site.at, phase)).or_default().push(id);
        Some(id)
    }

    /// When the site runs among its step's others.
    pub(super) fn order(&self, site: Site) -> SiteOrder {
        self.orders.get(&site).copied().unwrap_or(SiteOrder::ONCE)
    }

    /// Whether a context opens at any step of the statement at `at`.
    pub(super) fn opened_at(&self, at: Position) -> bool {
        [Phase::Values, Phase::Before, Phase::HolderEnd, Phase::After]
            .iter()
            .any(|&phase| self.at_step.contains_key(&(at, phase)))
    }

    /// Whether `id` is `ancestor` or a context opened inside it.
    pub(super) fn within(&self, id: ContextId, ancestor: ContextId) -> bool {
        let mut at = Some(id);
        // A context's parent was found before it: the chain ends.
        while let Some(context) = at {
            if context == ancestor {
                return true;
            }
            at = self.node(context).and_then(|node| node.parent);
        }
        false
    }

    /// The contexts opened inside `from`, found again inside `to`, a context
    /// walking the same body: each pair as (inside `to`, inside `from`).
    pub(super) fn mirror(&mut self, from: ContextId, to: ContextId) -> Vec<(ContextId, ContextId)> {
        let mut pairs = Vec::new();
        let mut work = vec![(from, to)];
        while let Some((old_parent, new_parent)) = work.pop() {
            let children: Vec<(ContextId, Node)> = self
                .children
                .get(old_parent.0 as usize)
                .into_iter()
                .flatten()
                .filter_map(|&id| Some((id, self.node(id)?.clone())))
                .collect();
            for (old, node) in children {
                let (Some(site), Some(kind)) = (node.site, node.kind) else {
                    continue;
                };
                let site = Site {
                    at: Position {
                        context: new_parent,
                        index: site.at.index,
                    },
                    ordinal: site.ordinal,
                };
                if let Some(new) =
                    self.add(site, node.phase, node.timing, kind, node.callee, node.body)
                {
                    pairs.push((new, old));
                    work.push((old, new));
                }
            }
        }
        pairs
    }

    /// The contexts that open at a step.
    pub(super) fn at(&self, at: Position, phase: Phase) -> Vec<Opened> {
        self.at_step
            .get(&(at, phase))
            .into_iter()
            .flatten()
            .filter_map(|&id| {
                let node = self.node(id)?;
                Some(Opened {
                    id,
                    site: node.site?,
                    timing: node.timing,
                })
            })
            .collect()
    }

    /// The source a body's statements are in.
    pub(super) fn source_of(&self, body: NodeBody) -> Option<SourceId> {
        let mut body = body;
        // A holder's context is one found before it: the chain ends.
        loop {
            match body {
                NodeBody::Script => return Some(SourceId::Root),
                NodeBody::Own(k) => return Some(SourceId::Own(k)),
                NodeBody::Absent => return None,
                NodeBody::Routine { holder } | NodeBody::Prepared { holder } => {
                    body = self.node(holder.context)?.body;
                }
            }
        }
    }
}

/// A walk of a context kept for reuse.
/// A body whose walk is open ([`Walker::chain`]): a call of it further in
/// is a cycle, which does not walk it again ([`Walker::cycle_call`]).
pub(super) struct ChainLink<S> {
    key: (ContextKind, NodeBody),
    /// What the cycle's calls entered it with, joined.
    entered: Option<S>,
    /// What its walk has ended with so far, joined: what a cycle's call
    /// leaves; `None` while no path through it ends.
    ended: Option<S>,
    /// A cycle's call read it in this pass.
    met: bool,
    /// Its walk read the end of a cycle further out before it settled.
    provisional: bool,
}

impl<S> ChainLink<S> {
    fn new(key: (ContextKind, NodeBody)) -> Self {
        ChainLink {
            key,
            entered: None,
            ended: None,
            met: false,
            provisional: false,
        }
    }
}

struct MemoEntry<S> {
    entering: Flow<S>,
    /// The body's [`Frame::locked`] and [`Frame::ending`].
    locks: (Fails, Fails),
    /// The undoing blocks open around its site.
    blocks: u32,
    reads: im::OrdSet<(usize, Position)>,
    ended: Ended<S>,
    context: ContextId,
    settled: bool,
}

/// The walks of contexts, by kind and body.
pub(super) struct Memo<S> {
    entries: HashMap<(ContextKind, NodeBody), Vec<MemoEntry<S>>>,
}

impl<S> Default for Memo<S> {
    fn default() -> Self {
        Memo {
            entries: HashMap::new(),
        }
    }
}

/// What a routine a call runs with no context does to the transaction and
/// the abort setting ([`BodyEffect`]), and whether it is a Redshift
/// `NONATOMIC` procedure, whose statements commit as its caller's would.
#[derive(Debug, Clone, Copy)]
struct CalleeEffect {
    effect: BodyEffect,
    nonatomic: bool,
}

/// What a routine's body does to the transaction and the abort setting,
/// read from its statements as written, for a call that runs no context for
/// it (`Walker::summarise`): whether one of them ends, or may end, a
/// transaction (a `COMMIT`, a statement the engine commits at, a call of a
/// body read elsewhere), sets the abort setting, or is written to raise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyEffect {
    ends: bool,
    sets_abort: bool,
    raises: bool,
}

impl BodyEffect {
    /// Of a body the run does not read that a call runs where the run is
    /// not where it is read: what it does to the transaction is not known,
    /// and only that.
    pub fn not_read() -> Self {
        Self {
            ends: true,
            ..Self::default()
        }
    }

    /// What this or `other` does.
    fn absorb(&mut self, other: Self) {
        self.ends |= other.ends;
        self.sets_abort |= other.sets_abort;
        self.raises |= other.raises;
    }
}

/// How a context's body ended.
#[derive(Clone)]
struct Ended<S> {
    /// Its end and its `RETURN`s.
    normal: Option<Flow<S>>,
    /// Every state a step may fail at, its raises included, one flow per
    /// transaction.
    failed: Vec<Flow<S>>,
    /// Its raises no handler in it catches, one flow per transaction.
    raised: Vec<Flow<S>>,
}

impl<'a, D: ScriptDomain> Walker<'a, D> {
    /// The context `id`, opened at the statement `index` of `src` from
    /// `outside`: the state after the site. `began` is the state the
    /// statement began from.
    pub(super) fn open_context(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        id: ContextId,
        began: &D::State,
        outside: Flow<D::State>,
    ) -> Flow<D::State> {
        let Some(node) = self.tree.node(id).cloned() else {
            return outside;
        };
        let (Some(kind), Some(site), Some(site_stmt)) =
            (node.kind, node.site, src.table.stmt(index))
        else {
            return outside;
        };
        let summary = match node.body {
            NodeBody::Absent | NodeBody::Script => Some(Summary::NoBody),
            NodeBody::Routine { .. } | NodeBody::Prepared { .. } | NodeBody::Own(_) => {
                match self.exhausted {
                    true => Some(Summary::PastBudget),
                    false => None,
                }
            }
        };
        let source = self.tree.source_of(node.body);
        let (summary, source) = match (summary, source) {
            (None, Some(source)) => (None, source),
            (Some(why), _) => (Some(why), SourceId::Root),
            (None, None) => (Some(Summary::NoBody), SourceId::Root),
        };
        if let Some(why) = summary {
            let run = match why {
                Summary::NoBody | Summary::Cycle => None,
                Summary::PastDepth => Some(BodyRun::PastDepth),
                Summary::PastBudget => Some(BodyRun::PastBudget),
            };
            if let Some(run) = run.filter(|_| self.measuring == 0) {
                self.records.body_ran(id, run);
            }
            let own = match node.body {
                NodeBody::Own(k) => self.tree.own(k),
                NodeBody::Script
                | NodeBody::Routine { .. }
                | NodeBody::Prepared { .. }
                | NodeBody::Absent => None,
            };
            let call = CallSite {
                site,
                stmt: site_stmt,
                text: src.text,
                text_of: src.of,
                kind,
                callee: node.callee,
                body: own.as_deref().map(|own| own.text.as_str()),
                why,
            };
            // A call run with no body walked, of a routine the script
            // writes, reads what its statements do to the transaction.
            let effects = match why {
                Summary::NoBody => match node.callee {
                    Some(holder) => self
                        .callee_effect(NodeBody::Routine { holder })
                        .map(|one| vec![one]),
                    // A call that may run several routines, or one read
                    // where the run is not: what each of them does.
                    None => self
                        .domain
                        .site_callees(site)
                        .and_then(|callees| self.callee_effects(&callees)),
                },
                Summary::PastDepth | Summary::PastBudget | Summary::Cycle => {
                    self.callee_effect(node.body).map(|one| vec![one])
                }
            };
            return self.summarise(f, call, outside, effects, node.depth);
        }
        let opening = Opening {
            id,
            kind,
            site,
            site_of: src.of,
            callee: node.callee,
            body: node.body,
            depth: node.depth,
        };
        match source {
            SourceId::Root => {
                let Some(root) = self.root.as_ref().map(Rc::clone) else {
                    return outside;
                };
                self.walk_context(f, (site_stmt, src.text), &opening, &root, began, outside)
            }
            SourceId::Own(k) => {
                let Some(own) = self.tree.own(k) else {
                    return outside;
                };
                let body = Source {
                    table: FlatTable::new(&own.script.stmts),
                    text: &own.text,
                    of: super::TextOf::Own,
                };
                self.walk_context(f, (site_stmt, src.text), &opening, &body, began, outside)
            }
        }
    }

    /// The call `opening` of the body whose walk is the chain's link `head`,
    /// open further out: a cycle, not walked again. What it enters with,
    /// `inner`, joins what enters the cycle's head; it leaves what the
    /// head's walk has ended with so far (none while no path through it
    /// ends), as the call's end would ([`ScriptDomain::leave`]), and its
    /// transaction and failures as a body not walked ([`Summary::Cycle`]).
    /// The walks open inside the head read an end that may still grow.
    #[allow(clippy::too_many_arguments)] // the walk's own context, as `walk_context` takes it
    fn cycle_call(
        &mut self,
        f: &mut Frame<D::State>,
        head: usize,
        opening: &Opening,
        site: (&AstStmt, &str),
        body_src: &Source<'_>,
        entry: &ContextEntry<'_>,
        inner: &Flow<D::State>,
        outside: Flow<D::State>,
    ) -> Flow<D::State> {
        if self.measuring == 0 {
            self.records.body_ran(opening.id, BodyRun::Walked);
        }
        let entered = match self.chain.get(head).and_then(|link| link.entered.as_ref()) {
            Some(entered) => self.domain.join(entered, &inner.state),
            None => inner.state.clone(),
        };
        for link in self.chain.iter_mut().skip(head + 1) {
            link.provisional = true;
        }
        let left = match self.chain.get_mut(head) {
            Some(link) => {
                link.met = true;
                link.entered = Some(entered);
                link.ended.clone()
            }
            None => None,
        };
        let own = match body_src.of {
            super::TextOf::Own => Some(body_src.text),
            super::TextOf::Script => None,
        };
        let call = CallSite {
            site: opening.site,
            stmt: site.0,
            text: site.1,
            text_of: opening.site_of,
            kind: opening.kind,
            callee: opening.callee,
            body: own,
            why: Summary::Cycle,
        };
        let effects = self.callee_effect(opening.body).map(|one| vec![one]);
        let summarised = self.summarise(f, call, outside.clone(), effects, opening.depth);
        let state = match left {
            Some(end) => self.domain.leave(
                &outside.state,
                &ContextEnd {
                    normal: Some(end),
                    raised: None,
                },
                entry,
            ),
            None => self.domain.bottom(),
        };
        Flow {
            state,
            ..summarised
        }
    }

    /// Whether the walk of the body last on the chain, a pass from
    /// `entering` that ended with `ended`, settled its cycle: no call of it
    /// further in ran, or what they entered with joined into `entering`,
    /// and `ended` joined into what they left, change neither; joins past
    /// [`ROUNDS`] passes are widened. Else both grow for another pass.
    fn cycle_settled(
        &mut self,
        entering: &mut Flow<D::State>,
        ended: &Ended<D::State>,
        rounds: &mut u32,
    ) -> bool {
        let Some(link) = self.chain.last_mut() else {
            return true;
        };
        if !link.met {
            return true;
        }
        link.met = false;
        let entered = link.entered.take();
        let left = link.ended.clone();
        *rounds += 1;
        let widen = *rounds >= ROUNDS;
        let grown = |this: &Self, previous: &D::State, next: &D::State| {
            let joined = this.domain.join(previous, next);
            match widen {
                true => this.domain.widen(previous, joined),
                false => joined,
            }
        };
        let state = match &entered {
            Some(entered) => grown(self, &entering.state, entered),
            None => entering.state.clone(),
        };
        let end = match (&left, &ended.normal) {
            (Some(left), Some(now)) => Some(grown(self, left, &now.state)),
            (None, Some(now)) => Some(now.state.clone()),
            (left, None) => left.clone(),
        };
        let settled = self.domain.same(&state, &entering.state)
            && match (&end, &left) {
                (Some(now), Some(before)) => self.domain.same(now, before),
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            };
        entering.state = state;
        if let Some(link) = self.chain.last_mut() {
            link.ended = end;
        }
        settled
    }

    /// What each of `callees` does to the transaction and the abort setting
    /// ([`CalleeEffect`]); `None` where they are none, or one is not found.
    fn callee_effects(&self, callees: &[super::Callee]) -> Option<Vec<CalleeEffect>> {
        if callees.is_empty() {
            return None;
        }
        callees
            .iter()
            .map(|callee| match callee {
                super::Callee::Body(holder) => {
                    self.callee_effect(NodeBody::Routine { holder: *holder })
                }
                // Carried: its body is not here to say how it runs.
                super::Callee::Read(effect) => Some(CalleeEffect {
                    effect: *effect,
                    nonatomic: false,
                }),
            })
            .collect()
    }

    /// What the body `body`, a routine's, does to the transaction and the
    /// abort setting, and how it runs ([`CalleeEffect`]).
    fn callee_effect(&self, body: NodeBody) -> Option<CalleeEffect> {
        let effect = self.body_effect_of(body)?;
        let holder_stmt = match body {
            NodeBody::Routine { holder } => match self.tree.source_of(body) {
                Some(SourceId::Root) => self
                    .root
                    .as_ref()
                    .and_then(|root| root.table.stmt(holder.index)),
                Some(SourceId::Own(_)) | None => None,
            },
            NodeBody::Script | NodeBody::Prepared { .. } | NodeBody::Own(_) | NodeBody::Absent => {
                None
            }
        };
        let nonatomic = holder_stmt
            .and_then(|stmt| shape(stmt).procedure())
            .is_some_and(nonatomic);
        Some(CalleeEffect { effect, nonatomic })
    }

    /// What each routine whose body the script itself holds does to the
    /// transaction and the abort setting ([`BodyEffect`]), by the statement
    /// defining it: what a routine carried to a script run after this one
    /// does there ([`ScriptDomain::carries_routines`]).
    pub(super) fn routine_effects(&self) -> HashMap<Position, BodyEffect> {
        let mut out = HashMap::new();
        let Some(root) = self.root.as_ref() else {
            return out;
        };
        for index in 0..root.table.len() {
            let holder = Position {
                context: ContextId::ROOT,
                index,
            };
            let holds_body = held(&root.table, index)
                .is_some_and(|held| !bodies_of(&held, BodyRole::Routine).is_empty());
            if !holds_body {
                continue;
            }
            if let Some(effect) = self.body_effect_of(NodeBody::Routine { holder }) {
                out.insert(holder, effect);
            }
        }
        out
    }

    /// What the body `node` runs, a routine's, does to the transaction and
    /// the abort setting, read from its statements ([`BodyEffect`]); `None`
    /// for another body, or one not found.
    fn body_effect_of(&self, body: NodeBody) -> Option<BodyEffect> {
        let mut read = std::collections::BTreeSet::new();
        self.body_effect_in(body, &mut read)
    }

    /// [`Self::body_effect_of`], `read` the routine bodies read so far, by
    /// their holders: one read again adds nothing.
    fn body_effect_in(
        &self,
        body: NodeBody,
        read: &mut std::collections::BTreeSet<usize>,
    ) -> Option<BodyEffect> {
        let NodeBody::Routine { holder } = body else {
            return None;
        };
        let list_of = |table: &FlatTable<'_>| {
            held(table, holder.index)
                .map(|held| bodies_of(&held, BodyRole::Routine))
                .unwrap_or_default()
        };
        match self.tree.source_of(body)? {
            SourceId::Root => {
                if !read.insert(holder.index) {
                    return Some(BodyEffect::default());
                }
                let root = self.root.as_ref()?;
                let list = list_of(&root.table);
                Some(self.body_effect(&root.table, &list, Some(read)))
            }
            SourceId::Own(k) => {
                let own = self.tree.own(k)?;
                let table = FlatTable::new(&own.script.stmts);
                let list = list_of(&table);
                Some(self.body_effect(&table, &list, None))
            }
        }
    }

    /// What the statements `list` of `table`, a routine's body, and those
    /// their blocks hold do to the transaction ([`BodyEffect`]), as each is
    /// written: a routine one defines runs where it is called, not here. A
    /// call the domain resolves, in the script's own table (`read`, the
    /// bodies read so far), does what the bodies it runs do; one it does not
    /// may end the transaction.
    fn body_effect(
        &self,
        table: &FlatTable<'_>,
        list: &[usize],
        mut read: Option<&mut std::collections::BTreeSet<usize>>,
    ) -> BodyEffect {
        let mut effect = BodyEffect::default();
        let mut pending: Vec<usize> = list.to_vec();
        while let Some(at) = pending.pop() {
            let Some(stmt) = table.stmt(at) else {
                continue;
            };
            let ends = |class| self.effect(class, false) != InTransaction::PartOfIt;
            match shape(stmt) {
                super::paths::Shape::Plain(
                    class @ (super::paths::TxClass::Invokes | super::paths::TxClass::Runs),
                ) => {
                    let callees = read
                        .as_deref_mut()
                        .and_then(|read| Some((self.domain.callees(at)?, read)));
                    match callees {
                        Some((callees, read)) => {
                            for holder in callees {
                                let body = NodeBody::Routine { holder };
                                match self.body_effect_in(body, read) {
                                    Some(called) => effect.absorb(called),
                                    None => effect.ends = true,
                                }
                            }
                        }
                        None => effect.ends |= ends(class),
                    }
                }
                super::paths::Shape::Plain(class) => effect.ends |= ends(class),
                super::paths::Shape::Setting(class, _) => {
                    effect.ends |= ends(class);
                    effect.sets_abort = true;
                }
                super::paths::Shape::Transaction(change) => match change {
                    super::paths::TxChange::Begin
                    | super::paths::TxChange::Commit { .. }
                    | super::paths::TxChange::Rollback { .. } => effect.ends = true,
                    super::paths::TxChange::Savepoint(_) | super::paths::TxChange::Release(_) => {}
                },
                super::paths::Shape::Exit(exit) => match exit {
                    super::paths::Exit::Raise
                    | super::paths::Exit::MayRaise
                    | super::paths::Exit::Condition(_)
                    | super::paths::Exit::RaiseAgain => effect.raises = true,
                    super::paths::Exit::Break { .. }
                    | super::paths::Exit::Continue { .. }
                    | super::paths::Exit::Return
                    | super::paths::Exit::RaiseCaught
                    | super::paths::Exit::Goto(_) => {}
                },
                super::paths::Shape::Procedure(_)
                | super::paths::Shape::Conditional(_)
                | super::paths::Shape::Loop(_)
                | super::paths::Shape::Block(_)
                | super::paths::Shape::TryCatch
                | super::paths::Shape::DeclareHandler(_)
                | super::paths::Shape::Label(_)
                | super::paths::Shape::BatchEnd
                | super::paths::Shape::Prepare => {}
            }
            for (role, stmts) in held(table, at).map(|held| held.bodies).unwrap_or_default() {
                if role != BodyRole::Routine {
                    pending.extend(stmts);
                }
            }
        }
        effect
    }

    fn summarise(
        &mut self,
        f: &mut Frame<D::State>,
        call: CallSite<'_>,
        outside: Flow<D::State>,
        effects: Option<Vec<CalleeEffect>>,
        depth: u32,
    ) -> Flow<D::State> {
        let why = call.why;
        let effect = effects.as_ref().map(|effects| {
            effects.iter().fold(BodyEffect::default(), |mut all, one| {
                all.absorb(one.effect);
                all
            })
        });
        match (why, effect) {
            // Code the run does not read changes nothing: not the
            // transaction, nor the abort setting.
            (Summary::NoBody, None) => {
                return Flow {
                    state: self.domain.summarised_call(&outside.state, &call),
                    ..outside
                }
            }
            (Summary::NoBody, Some(_)) => {}
            (Summary::PastDepth | Summary::PastBudget, _) => self.records.incomplete = true,
            // A cycle settles: nothing of it is left unread.
            (Summary::Cycle, _) => {}
        }
        // A body read where it is defined does not run there: as its walk,
        // its summary leaves the definition's flow as it was.
        match call.kind {
            ContextKind::Definition => {
                return Flow {
                    state: self.domain.summarised_call(&outside.state, &call),
                    ..outside
                }
            }
            ContextKind::Call
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous => {}
        }
        // A body not walked commits the transaction, and fails where it
        // cannot, only where one of its statements may end one, each
        // routine it may run in the scope its body would start in at nesting
        // depth `depth`, joined; with no statements read, it may.
        let (tx, failed) = match effects.as_deref() {
            Some(effects @ [_, ..]) => {
                let mut tx = Vec::new();
                let mut failed = Vec::new();
                // Back in the caller's scope.
                let back = |paths: Tx<D::State>| -> Tx<D::State> {
                    paths
                        .into_iter()
                        .map(|path| match (&path.outer, path.opened_by(depth)) {
                            (Some(caller), true) => (**caller).clone(),
                            (Some(_), false) | (None, true | false) => path,
                        })
                        .collect()
                };
                for one in effects {
                    let mode = self.routine_mode(call.kind, one.nonatomic);
                    let inner = self.scope_in(mode, outside.tx.clone(), &outside.state, depth);
                    let in_transaction = match one.effect.ends {
                        false => InTransaction::PartOfIt,
                        true => InTransaction::NotStated,
                    };
                    let (ran, fails) = self.commits(
                        in_transaction,
                        inner,
                        f.locked,
                        &outside.state,
                        &outside.state,
                    );
                    tx = self.join_tx(tx, back(ran));
                    failed.extend(back(fails));
                }
                (tx, failed)
            }
            Some([]) | None => self.commits(
                InTransaction::NotStated,
                outside.tx.clone(),
                f.locked,
                &outside.state,
                &outside.state,
            ),
        };
        // What the body sets is not known where a statement of it sets the
        // setting, and a statement in it may fail after it set it.
        let abort = match effect.map(|effect| effect.sets_abort) {
            Some(false) => outside.abort,
            Some(true) | None => {
                self.setting_after(call.kind, None, outside.abort, AbortSetting::NotKnown)
            }
        };
        if abort != outside.abort {
            self.failing(
                f,
                &Flow {
                    abort,
                    ..outside.clone()
                },
            );
        }
        if !failed.is_empty() {
            let raised = Flow {
                state: outside.state.clone(),
                tx: failed,
                assumed: outside.assumed,
                abort,
            };
            self.raise(f, raised, Raised::Failure);
        }
        // A statement of it written to raise raises from the call.
        if effect.is_some_and(|effect| effect.raises) {
            let raised = Flow {
                state: outside.state.clone(),
                tx: tx.clone(),
                assumed: outside.assumed,
                abort,
            };
            self.raise(f, raised, Raised::Written);
        }
        Flow {
            state: self.domain.summarised_call(&outside.state, &call),
            tx,
            assumed: outside.assumed,
            abort,
        }
    }

    /// The context `opening`, at the statement `site` (with the text it is
    /// written in), whose body is in `body_src`, walked from `outside`.
    fn walk_context(
        &mut self,
        f: &mut Frame<D::State>,
        site: (&AstStmt, &str),
        opening: &Opening,
        body_src: &Source<'_>,
        began: &D::State,
        outside: Flow<D::State>,
    ) -> Flow<D::State> {
        let (site_stmt, site_text) = site;
        // T-SQL: a trigger runs in the firing statement's transaction. The
        // paths with one open at the statement and those with none, where
        // the statement begins its own, end differently: each is walked
        // apart. Read where it is defined, its body runs in one too
        // ("@@TRANCOUNT is incremented by one when entering a trigger, even
        // when in autocommit mode. The system treats a trigger as an implied
        // inner transaction."; "The trigger and the statement that fires it
        // are treated as a single transaction, which can be rolled back from
        // within the trigger.").
        let firing = match self.flow.trigger_transaction {
            TriggerTransaction::Statements => true,
            TriggerTransaction::NotStated => false,
        };
        let statements = match opening.kind {
            ContextKind::Trigger => firing,
            ContextKind::Definition => firing && trigger_body(opening.body, &body_src.table),
            ContextKind::Call
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous => false,
        };
        let within = outside.tx.iter().filter(|p| p.in_transaction()).count();
        if statements && within > 0 && within < outside.tx.len() {
            let (open, none) = outside
                .tx
                .iter()
                .cloned()
                .partition(|p: &TxPath<D::State>| p.in_transaction());
            let open = Flow {
                tx: open,
                ..outside.clone()
            };
            let none = Flow {
                tx: none,
                ..outside
            };
            let after = self.walk_context(f, site, opening, body_src, began, open);
            let alone = self.walk_context(f, site, opening, body_src, began, none);
            return self.join2(after, Some(alone));
        }
        let own_statement = statements && within == 0;
        let table = &body_src.table;
        let (list, region, procedure) = match opening.body {
            NodeBody::Routine { holder } => {
                let h = holder.index;
                let list = held(table, h)
                    .map(|held| bodies_of(&held, BodyRole::Routine))
                    .unwrap_or_default();
                let procedure = table.stmt(h).and_then(|stmt| shape(stmt).procedure());
                (list, h + 1..table.end(h), procedure)
            }
            NodeBody::Prepared { holder } => {
                let h = holder.index;
                let list = held(table, h).map(|held| held.values).unwrap_or_default();
                (list, h + 1..table.end(h), None)
            }
            NodeBody::Own(_) => (table.roots().to_vec(), 0..table.len(), None),
            NodeBody::Script | NodeBody::Absent => return outside,
        };
        let runs_nonatomic = procedure.is_some_and(nonatomic);
        let stmts: Vec<&AstStmt> = list.iter().filter_map(|&i| table.stmt(i)).collect();
        let visibility = match opening.kind {
            ContextKind::Definition
            | ContextKind::Call
            | ContextKind::Trigger
            | ContextKind::Rule => Visibility::Own,
            ContextKind::Anonymous => Visibility::Fresh,
            ContextKind::Dynamic | ContextKind::Prepared => {
                Visibility::Dynamic(self.flow.dynamic_sql_variables)
            }
        };
        let entry = ContextEntry {
            id: opening.id,
            kind: opening.kind,
            site: opening.site,
            within: self
                .tree
                .node(opening.site.at.context)
                .and_then(|node| node.kind),
            site_stmt,
            site_text,
            callee: opening.callee,
            visibility,
            body: &stmts,
            text: body_src.text,
        };
        let state = self.domain.enter(&outside.state, &entry);
        let entry_state = state.clone();
        let mode = self.routine_mode(opening.kind, runs_nonatomic);
        let depth = opening.depth;
        // A body read where it is defined starts in the transaction the
        // script shows there, as any other body starts in its site's.
        let callers = self.tx_into(&outside.tx, &entry);
        let abort = self.setting_in(opening.kind, procedure, outside.abort);
        // The firing statement's own transaction began before its effect.
        let callers = if own_statement {
            let start = self.domain.enter(began, &entry);
            callers
                .into_iter()
                .map(|path| TxPath {
                    own: Own::Open {
                        start: start.clone(),
                        depth: 1,
                        savepoints: Vec::new(),
                        loose: Loose::default(),
                    },
                    ..path
                })
                .collect()
        } else {
            callers
        };
        let tx = self.scope_in(mode, callers, &state, depth);
        // The starts of blocks the paths went out of are nothing to the body.
        let blocks = self.blocks;
        let inner = self.unmarked(
            Flow {
                state,
                tx,
                assumed: outside.assumed,
                abort,
            },
            blocks,
        );
        let locks = self.locks(f, opening.kind, shape(site_stmt).invokes(), procedure);
        let settled = self.measuring == 0;
        let key = (opening.kind, opening.body);
        // A body whose walk is open further out (direct or mutual
        // recursion): a cycle, settled at its outermost body.
        let cycle = match opening.kind {
            ContextKind::Definition => None,
            ContextKind::Call
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous => self.chain.iter().rposition(|link| link.key == key),
        };
        if let Some(head) = cycle {
            let site = (site_stmt, site_text);
            return self.cycle_call(f, head, opening, site, body_src, &entry, &inner, outside);
        }
        let ended = match self.recall(key, &inner, (locks, blocks), settled, opening.id) {
            Some((ended, walked)) => {
                if settled {
                    self.records.body_ran(opening.id, BodyRun::Walked);
                }
                if settled && walked != opening.id {
                    self.stand_for(opening.id, walked);
                    for (new, old) in self.tree.mirror(walked, opening.id) {
                        self.stand_for(new, old);
                    }
                }
                ended
            }
            None => {
                let Some(_frame) = crate::ir::lower::enter_nested() else {
                    if settled {
                        self.records.body_ran(opening.id, BodyRun::PastDepth);
                    }
                    let own = match body_src.of {
                        super::TextOf::Own => Some(body_src.text),
                        super::TextOf::Script => None,
                    };
                    let call = CallSite {
                        site: opening.site,
                        stmt: site_stmt,
                        text: site_text,
                        text_of: opening.site_of,
                        kind: opening.kind,
                        callee: opening.callee,
                        body: own,
                        why: Summary::PastDepth,
                    };
                    let effects = self.callee_effect(opening.body).map(|one| vec![one]);
                    return self.summarise(f, call, outside, effects, opening.depth);
                };
                if settled {
                    self.own_walk(opening.id);
                    self.records.body_ran(opening.id, BodyRun::Walked);
                }
                // Run again while a call of it further in (recursion) reads an
                // end or an entry that grows ([`Self::cycle_settled`]).
                self.chain.push(ChainLink::new(key));
                let mut entering = inner.clone();
                let mut rounds = 0;
                let (ended, reads) = loop {
                    let outer_log = self.log.replace(im::OrdSet::new());
                    let mut frame =
                        Frame::new(opening.id, false, body_src, region.clone(), runs_nonatomic);
                    (frame.locked, frame.ending) = locks;
                    // A body read where it is defined: only its end is read.
                    frame.reaches_caller = match opening.kind {
                        ContextKind::Definition => false,
                        ContextKind::Call
                        | ContextKind::Trigger
                        | ContextKind::Rule
                        | ContextKind::Dynamic
                        | ContextKind::Prepared
                        | ContextKind::Anonymous => true,
                    };
                    let end = self.walk_list(
                        &mut frame,
                        body_src,
                        &list,
                        entering.clone(),
                        ListKind::Inner,
                    );
                    // The starts of the body's own blocks end with it.
                    let mut raised = Vec::new();
                    for flow in std::mem::take(&mut frame.raised) {
                        let flow = self.unmarked(flow, blocks);
                        self.group(&mut raised, flow);
                    }
                    let ended = Ended {
                        normal: self
                            .join(Some(end), frame.returns.take())
                            .map(|normal| self.unmarked(normal, blocks)),
                        failed: {
                            let mut failed = Vec::new();
                            for flow in std::mem::take(&mut frame.prefixes) {
                                let flow = self.unmarked(flow, blocks);
                                self.group(&mut failed, flow);
                            }
                            for raised in &raised {
                                self.group(&mut failed, raised.clone());
                            }
                            failed
                        },
                        raised,
                    };
                    let reads = self.log.replace(im::OrdSet::new());
                    *self.log.borrow_mut() = outer_log.union(reads.clone());
                    if self.cycle_settled(&mut entering, &ended, &mut rounds) {
                        break (ended, reads);
                    }
                };
                // A walk that read the end of a cycle further out before it
                // settled stands for no later walk.
                let provisional = self.chain.pop().is_some_and(|link| link.provisional);
                if !provisional {
                    self.memo.entries.entry(key).or_default().push(MemoEntry {
                        entering: inner,
                        locks,
                        blocks,
                        reads,
                        ended: ended.clone(),
                        context: opening.id,
                        settled,
                    });
                }
                ended
            }
        };
        match opening.kind {
            // Its changes reach its own later statements only: the domain
            // reads its end for the calls of it no context runs.
            ContextKind::Definition => {
                let end = ContextEnd {
                    normal: ended.normal.as_ref().map(|normal| normal.state.clone()),
                    raised: None,
                };
                self.domain.defined(&end, &entry);
                return outside;
            }
            ContextKind::Call
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous => {}
        }
        let failure = Failure {
            depth,
            kind: opening.kind,
            entered: &entry_state,
            handled: self.handled(f),
            own_statement,
        };
        // The caller's state where the body may fail, for its handlers; and
        // where it raises, the raise goes on from the site. Each leaves the
        // body in the transaction it was in there, with what the failure
        // rolls back undone, and the setting the caller goes on with.
        let map_failed = |failed: &Flow<D::State>| Flow {
            state: self.domain.leave(
                &outside.state,
                &ContextEnd {
                    normal: None,
                    raised: Some(failed.state.clone()),
                },
                &entry,
            ),
            tx: self.tx_out(depth, &outside, &failed.tx, &entry),
            assumed: outside.assumed || failed.assumed,
            abort: self.setting_after(opening.kind, procedure, outside.abort, failed.abort),
        };
        let mut raised_states = Vec::new();
        for failed in &ended.failed {
            for failed in self.raised_end(&failure, failed) {
                raised_states.push(failed.state.clone());
                self.failed_at(f, map_failed(&failed));
            }
        }
        for raised in &ended.raised {
            for raised in self.raised_end(&failure, raised) {
                self.raise(f, map_failed(&raised), Raised::Written);
            }
        }
        let Some(normal) = ended.normal else {
            // No path ends normally: what follows the site is assumed.
            return outside.into_assumed();
        };
        // A transaction the body began in a scope of its own and left open
        // is rolled back, and the call fails (Snowflake: "If a transaction is
        // started inside a stored procedure and is still active when the
        // stored procedure finishes, an error occurs and the transaction is
        // rolled back"). A body that ran in its caller's transaction leaves
        // it to the caller; a chained one's last transaction commits.
        let mut going = Vec::new();
        let mut fails_at_end = Vec::new();
        for path in &normal.tx {
            match (&path.own, path.opened_by(depth), path.chained) {
                (Own::Open { start, .. }, true, false) => self.group(
                    &mut fails_at_end,
                    Flow {
                        state: self.domain.rolled_back(start, &normal.state),
                        tx: vec![TxPath {
                            own: Own::Outside,
                            ..path.clone()
                        }],
                        assumed: normal.assumed,
                        abort: normal.abort,
                    },
                ),
                (Own::Open { .. }, true, true)
                | (Own::Open { .. }, false, true | false)
                | (Own::Outside, true | false, true | false) => going.push(path.clone()),
            }
        }
        // T-SQL: a trigger that returns with no transaction open ended the
        // one it ran in, and the firing statement raises error 3609 ("The
        // transaction ended in the trigger. The batch has been aborted.").
        if statements {
            let (open, ended): (Vec<_>, Vec<_>) =
                going.into_iter().partition(|path| path.in_transaction());
            going = open;
            if !ended.is_empty() {
                self.group(
                    &mut fails_at_end,
                    Flow {
                        state: normal.state.clone(),
                        tx: ended,
                        assumed: normal.assumed,
                        abort: normal.abort,
                    },
                );
            }
        }
        for failed in &fails_at_end {
            for failed in self.raised_end(&failure, failed) {
                raised_states.push(failed.state.clone());
                self.raise(f, map_failed(&failed), Raised::Written);
            }
        }
        // A statement that began its own transaction commits a level of
        // what is open at its end.
        if own_statement {
            going = going
                .into_iter()
                .flat_map(|path| self.committed(path, &normal.state))
                .collect();
        }
        if going.is_empty() {
            return outside.into_assumed();
        }
        let normal = Flow {
            tx: going,
            ..normal
        };
        let end = ContextEnd {
            normal: Some(normal.state.clone()),
            raised: self.join_states(&raised_states),
        };
        let tx = self.tx_out(depth, &outside, &normal.tx, &entry);
        let after = Flow {
            state: self.domain.leave(&outside.state, &end, &entry),
            tx,
            assumed: outside.assumed || normal.assumed,
            abort: self.setting_after(opening.kind, procedure, outside.abort, normal.abort),
        };
        self.count_checked(f, opening.kind, &outside.tx, after)
    }

    /// Whether ending a transaction fails in a body opened at a site of the
    /// caller's body `f`, and whether its `COMMIT` and `ROLLBACK` do: where
    /// they fail in the caller's body, inside its exception block, below a
    /// statement other than `CALL` or `DO` (PostgreSQL: "Transaction control
    /// is only possible in CALL or DO invocations from the top level or
    /// nested CALL or DO invocations without any other intervening command"),
    /// in a routine whose options keep it from it, and, for `COMMIT` and
    /// `ROLLBACK`, in dynamic SQL (Redshift: "you can't run COMMIT or
    /// ROLLBACK using dynamic SQL").
    fn locks(
        &self,
        f: &Frame<D::State>,
        kind: ContextKind,
        invokes: bool,
        procedure: Option<&AstCreateProcedureStmt>,
    ) -> (Fails, Fails) {
        let own = procedure.map_or(Fails::No, |p| atomic(p, self.flow.atomic_routines));
        let (below, dynamic) = match kind {
            // Its caller is not known; a call from a transaction block is
            // one of the readings its paths take.
            ContextKind::Definition => return (own, own),
            ContextKind::Call | ContextKind::Anonymous => (!invokes, false),
            ContextKind::Trigger | ContextKind::Rule => (true, false),
            ContextKind::Dynamic | ContextKind::Prepared => (true, true),
        };
        // What a routine called from a body whose `COMMIT` fails does is
        // not stated where the rest of that body may end the transaction.
        let mut locked = own
            .max(f.locked)
            .max(f.ending.min(Fails::Maybe))
            .max(self.subtransaction(f));
        if below {
            locked = locked.max(match self.flow.end_below_call {
                EndBelowCall::Fails => Fails::Surely,
                // "you can run TRUNCATE using dynamic SQL".
                EndBelowCall::FailsInDynamicSql if dynamic => Fails::No,
                EndBelowCall::FailsInDynamicSql | EndBelowCall::NotStated => Fails::Maybe,
                EndBelowCall::Ends => Fails::No,
            });
        }
        // A Redshift `NONATOMIC` procedure ends a transaction it runs in;
        // what it does inside a body that cannot is not stated.
        if procedure.is_some_and(nonatomic) {
            locked = locked.min(Fails::Maybe);
        }
        let ending = if dynamic {
            locked.max(match self.flow.end_below_call {
                EndBelowCall::Fails | EndBelowCall::FailsInDynamicSql => Fails::Surely,
                EndBelowCall::NotStated => Fails::Maybe,
                EndBelowCall::Ends => Fails::No,
            })
        } else {
            locked
        };
        (locked, ending)
    }

    /// T-SQL: a procedure or dynamic batch that returns at another
    /// `@@TRANCOUNT` than it was run at raises error 266 at the site
    /// ("Transaction count after EXECUTE indicates a mismatching number of
    /// BEGIN and COMMIT statements"), which a handler open there catches;
    /// with none, the batch goes on.
    fn count_checked(
        &self,
        f: &mut Frame<D::State>,
        kind: ContextKind,
        called_at: &Tx<D::State>,
        after: Flow<D::State>,
    ) -> Flow<D::State> {
        let counted = match self.flow.nested_begin {
            NestedBegin::Counted => true,
            NestedBegin::Ignored | NestedBegin::CommitsPending | NestedBegin::NotStated => false,
        };
        let call = match kind {
            ContextKind::Call | ContextKind::Dynamic => true,
            ContextKind::Definition
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Prepared
            | ContextKind::Anonymous => false,
        };
        if !counted || !call || !self.handled(f) {
            return after;
        }
        let mut going = Vec::new();
        let mut raising = Vec::new();
        for path in &after.tx {
            let count = path.count();
            let matches_one = called_at.iter().any(|p| counts_meet(p.count(), count).0);
            let matches_all = called_at.iter().all(|p| counts_meet(p.count(), count).1);
            if !matches_all {
                raising.push(path.clone());
            }
            if matches_one {
                going.push(path.clone());
            }
        }
        if raising.is_empty() {
            return after;
        }
        self.raise(
            f,
            Flow {
                state: after.state.clone(),
                tx: raising.clone(),
                assumed: after.assumed,
                abort: after.abort,
            },
            Raised::Written,
        );
        if going.is_empty() {
            Flow {
                tx: raising,
                ..after
            }
            .into_assumed()
        } else {
            Flow { tx: going, ..after }
        }
    }

    /// A body's state and transactions where it ends by a raise it does
    /// not handle, one flow per reading. By the dialect, the transaction its
    /// own scope began is rolled back (Snowflake: "If the exception is not
    /// handled … the open transaction is implicitly rolled back"), or the
    /// transaction it ran in (Redshift: "If any error is encountered while
    /// running a stored procedure, all changes made in the current
    /// transaction are rolled back"), where a handler of the caller's is
    /// open also not, since what that handler finds is not stated. Then, at
    /// a call, what the failed `CALL` changed is rolled back (Snowflake: "When
    /// a DML statement or CALL statement in a transaction fails, the changes
    /// made by that failed statement are rolled back"; outside a transaction,
    /// not stated).
    fn raised_end(
        &self,
        failure: &Failure<'_, D::State>,
        failed: &Flow<D::State>,
    ) -> Vec<Flow<D::State>> {
        let mut out = Vec::new();
        for path in &failed.tx {
            let opened = path.opened_by(failure.depth);
            let mut reaches = Vec::new();
            if failure.own_statement {
                // A statement that fails rolls back the transaction it
                // began for itself (checked on SQL Server 2022).
                reaches.push(Some(Reach::Current));
            } else {
                match self.flow.raised_end {
                    RaisedEnd::OwnRolledBack => reaches.push(opened.then_some(Reach::Own)),
                    RaisedEnd::CurrentRolledBack => {
                        reaches.push(Some(Reach::Current));
                        if failure.handled {
                            reaches.push(None);
                        }
                    }
                    RaisedEnd::Unchanged => reaches.push(None),
                    RaisedEnd::NotStated => {
                        reaches.push(None);
                        reaches.push(opened.then_some(Reach::Own));
                        reaches.push(Some(Reach::Current));
                    }
                }
            }
            for reach in reaches {
                let (state, path) = reach
                    .and_then(|reach| self.undo_raised(path, &failed.state, reach))
                    .unwrap_or_else(|| (failed.state.clone(), path.clone()));
                for state in self.call_rolled_back(failure, &path, opened, state) {
                    self.group(
                        &mut out,
                        Flow {
                            state,
                            tx: vec![path.clone()],
                            assumed: failed.assumed,
                            abort: failed.abort,
                        },
                    );
                }
            }
        }
        out
    }

    /// The states a failed call leaves of `state` on `path`: what the call
    /// changed undone where the dialect rolls back a failed `CALL`.
    fn call_rolled_back(
        &self,
        failure: &Failure<'_, D::State>,
        path: &TxPath<D::State>,
        opened: bool,
        state: D::State,
    ) -> Vec<D::State> {
        let call = match failure.kind {
            ContextKind::Call => true,
            ContextKind::Definition
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous => false,
        };
        if !call {
            return vec![state];
        }
        let (caller_in_transaction, entered) = match (&path.outer, opened) {
            (Some(caller), true) => (
                caller.in_transaction(),
                path.entered.as_ref().unwrap_or(failure.entered),
            ),
            (Some(_) | None, true | false) => (path.in_transaction(), failure.entered),
        };
        let undone = self.domain.rolled_back(entered, &state);
        match self.flow.error_in_transaction {
            ErrorInTransaction::TransactionAbortOnError if caller_in_transaction => vec![undone],
            ErrorInTransaction::TransactionAbortOnError | ErrorInTransaction::NotStated => {
                vec![state, undone]
            }
            ErrorInTransaction::Aborted | ErrorInTransaction::XactAbort => vec![state],
        }
    }

    /// The abort setting a body opened by `kind` runs with, `outside` the
    /// caller's.
    fn setting_in(
        &self,
        kind: ContextKind,
        procedure: Option<&AstCreateProcedureStmt>,
        outside: AbortSetting,
    ) -> AbortSetting {
        match kind {
            // Its caller is not known.
            ContextKind::Definition => AbortSetting::NotKnown,
            // T-SQL: "ON is the default setting in a trigger" (checked on SQL
            // Server 2022).
            ContextKind::Trigger => match self.flow.error_in_transaction {
                ErrorInTransaction::XactAbort
                | ErrorInTransaction::Aborted
                | ErrorInTransaction::NotStated => AbortSetting::On,
                ErrorInTransaction::TransactionAbortOnError => AbortSetting::NotKnown,
            },
            ContextKind::Call
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous => match self.flow.error_in_transaction {
                ErrorInTransaction::XactAbort
                | ErrorInTransaction::Aborted
                | ErrorInTransaction::NotStated => outside,
                // Snowflake: a caller's rights procedure "Can view, set, and
                // unset the caller's session parameters"; "for an owner's
                // rights stored procedure, the values from the caller's
                // session are used only for the following parameters",
                // `TRANSACTION_ABORT_ON_ERROR` among them; other bodies are
                // not stated.
                ErrorInTransaction::TransactionAbortOnError => match rights(kind, procedure) {
                    Rights::Callers | Rights::Owners => outside,
                    Rights::NotKnown => AbortSetting::NotKnown,
                },
            },
        }
    }

    /// The abort setting the caller goes on with after a body opened by
    /// `kind` that ended with `ended`, `outside` the caller's before it.
    pub(super) fn setting_after(
        &self,
        kind: ContextKind,
        procedure: Option<&AstCreateProcedureStmt>,
        outside: AbortSetting,
        ended: AbortSetting,
    ) -> AbortSetting {
        match self.flow.error_in_transaction {
            // T-SQL: a procedure's or a dynamic batch's `SET` is undone when
            // it returns (checked on SQL Server 2022).
            ErrorInTransaction::XactAbort
            | ErrorInTransaction::Aborted
            | ErrorInTransaction::NotStated => outside,
            // Snowflake: an owner's rights procedure "Cannot set or unset
            // any of the caller's session parameters"; what a caller's
            // rights one changes "can persist after the end of the CALL".
            ErrorInTransaction::TransactionAbortOnError => match rights(kind, procedure) {
                Rights::Owners => outside,
                Rights::Callers | Rights::NotKnown => outside.join(ended),
            },
        }
    }

    /// `path` with the transaction a raise rolls back undone at `now`: its
    /// own scope's, or with `Reach::Current` the innermost one open around
    /// it; `None` where there is none.
    pub(super) fn undo_raised(
        &self,
        path: &TxPath<D::State>,
        now: &D::State,
        reach: Reach,
    ) -> Option<(D::State, TxPath<D::State>)> {
        match &path.own {
            Own::Open { start, .. } => {
                let undone = self.domain.rolled_back(start, now);
                let own = if path.chained {
                    Own::Open {
                        start: undone.clone(),
                        depth: 1,
                        savepoints: Vec::new(),
                        loose: Loose::default(),
                    }
                } else {
                    Own::Outside
                };
                Some((
                    undone,
                    TxPath {
                        own,
                        ..path.clone()
                    },
                ))
            }
            Own::Outside => match (reach, &path.outer) {
                (Reach::Current, Some(outer)) => {
                    let (undone, outer) = self.undo_raised(outer, now, reach)?;
                    Some((
                        undone,
                        TxPath {
                            outer: Some(Box::new(outer)),
                            ..path.clone()
                        },
                    ))
                }
                (Reach::Own, Some(_) | None) | (Reach::Current, None) => None,
            },
        }
    }

    /// The context `id`, whose body a memoised walk of `walked` stands for
    /// in a settled pass: where `id` holds records of its own (its walk, or
    /// a walk that stood for it, earlier in the pass, as at another order of
    /// a statement's sites or another pass of a loop), `walked`'s joined
    /// into them; else `walked`'s are its own. An alias so points at a
    /// context aliased to none.
    fn stand_for(&mut self, id: ContextId, walked: ContextId) {
        self.own_walk(id);
        let walked = self.records.resolve_context(walked);
        if walked == id {
            return;
        }
        match self.records.has_own(id) {
            true => self.join_records(id, walked),
            false => {
                self.records.aliases.insert(id, walked);
            }
        }
    }

    /// The context `id`, walked in a settled pass: where a walk of another
    /// stood for it, that walk's records become its own first.
    fn own_walk(&mut self, id: ContextId) {
        if let Some(walked) = self.records.aliases.remove(&id) {
            let walked = self.records.resolve_context(walked);
            if walked != id {
                self.join_records(id, walked);
            }
        }
    }

    /// The records of the context `from` joined into `into`'s own: its
    /// statements', its sites', how it ran its body.
    fn join_records(&mut self, into: ContextId, from: ContextId) {
        let (statements, sites) = self.records.own_records(from);
        for (index, recorded) in statements {
            let at = Position {
                context: into,
                index,
            };
            self.record(at, recorded.before, recorded.after, recorded.assumed);
        }
        for (site, state) in sites {
            let site = Site {
                at: Position {
                    context: into,
                    index: site.at.index,
                },
                ordinal: site.ordinal,
            };
            self.record_site(site, state);
        }
        let runs: Vec<BodyRun> = self.records.body_runs(from).collect();
        for run in runs {
            self.records.body_ran(into, run);
        }
    }

    /// An earlier walk of a body from the same entering state, whose reads
    /// name no statement of its context or of a context opened inside it:
    /// its ends, and the context it walked; `own`'s walk where one is, so a
    /// context walked again (another pass of a loop, another order of a
    /// statement's sites) stands for itself.
    fn recall(
        &self,
        key: (ContextKind, NodeBody),
        inner: &Flow<D::State>,
        (locks, blocks): ((Fails, Fails), u32),
        settled: bool,
        own: ContextId,
    ) -> Option<(Ended<D::State>, ContextId)> {
        let entries = self.memo.entries.get(&key)?;
        let fits = |e: &&MemoEntry<D::State>| {
            (e.settled || !settled)
                && e.locks == locks
                && e.blocks == blocks
                && self.same(&e.entering, inner)
                && !e
                    .reads
                    .iter()
                    .any(|(_, at)| self.tree.within(at.context, e.context))
        };
        entries
            .iter()
            .filter(fits)
            .find(|e| e.context == own)
            .or_else(|| entries.iter().find(fits))
            .map(|e| (e.ended.clone(), e.context))
    }

    /// How a body of this kind takes part in its caller's transaction.
    fn routine_mode(&self, kind: ContextKind, nonatomic: bool) -> RoutineTransactions {
        match kind {
            ContextKind::Definition | ContextKind::Call | ContextKind::Anonymous => {
                match self.flow.routine_transactions {
                    // A Redshift NONATOMIC procedure's statements commit one
                    // by one, as its caller's would.
                    RoutineTransactions::Chained if nonatomic => RoutineTransactions::Shared,
                    mode @ (RoutineTransactions::Shared
                    | RoutineTransactions::Scoped
                    | RoutineTransactions::Chained
                    | RoutineTransactions::NotStated) => mode,
                }
            }
            ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared => RoutineTransactions::Shared,
        }
    }

    /// The transactions a body at nesting depth `depth` starts in, from its
    /// caller's, `start` the body's first state. Where the dialect does not
    /// state how, it takes each reading.
    fn scope_in(
        &self,
        mode: RoutineTransactions,
        callers: Tx<D::State>,
        start: &D::State,
        depth: u32,
    ) -> Tx<D::State> {
        let mut paths = Vec::new();
        for caller in callers {
            let scope = |own: Own<D::State>, chained: bool| TxPath {
                own,
                outer: Some(Box::new(caller.clone())),
                chained,
                scope: depth,
                entered: Some(start.clone()),
            };
            // In its caller's transaction.
            let shared = caller.clone();
            // A scope of its own, whose `BEGIN` starts a transaction apart.
            let scoped = scope(Own::Outside, false);
            // Run in no transaction: one of its own, ended and started again
            // by its `COMMIT` and `ROLLBACK`. Called from a routine's such
            // transaction: that one ("A nested call to another procedure …
            // operates within the context of the same transaction as the
            // caller"). Inside a transaction block, at any depth: that one,
            // which it cannot end.
            let chained = match &caller.own {
                Own::Outside if !caller.open_around() => scope(
                    Own::Open {
                        start: start.clone(),
                        depth: 1,
                        savepoints: Vec::new(),
                        loose: Loose::default(),
                    },
                    true,
                ),
                Own::Open { .. } if caller.chained => caller.clone(),
                Own::Outside | Own::Open { .. } => scope(Own::Outside, true),
            };
            match mode {
                RoutineTransactions::Shared => paths.push(shared),
                RoutineTransactions::Scoped => paths.push(scoped),
                RoutineTransactions::Chained => paths.push(chained),
                RoutineTransactions::NotStated => {
                    paths.push(shared);
                    paths.push(scoped);
                    paths.push(chained);
                }
            }
        }
        self.join_tx(Vec::new(), paths)
    }

    /// `path` with each state mapped by `map`.
    fn map_path(
        &self,
        path: &TxPath<D::State>,
        map: &dyn Fn(&D::State) -> D::State,
    ) -> TxPath<D::State> {
        let own = match &path.own {
            Own::Outside => Own::Outside,
            Own::Open {
                start,
                depth,
                savepoints,
                loose,
            } => Own::Open {
                start: map(start),
                depth: *depth,
                savepoints: savepoints
                    .iter()
                    .map(|(name, set)| (name.clone(), map(set)))
                    .collect(),
                loose: *loose,
            },
        };
        TxPath {
            own,
            outer: path
                .outer
                .as_ref()
                .map(|outer| Box::new(self.map_path(outer, map))),
            chained: path.chained,
            scope: path.scope,
            entered: path.entered.as_ref().map(map),
        }
    }

    /// The caller's transactions as the body sees them.
    fn tx_into(&self, tx: &Tx<D::State>, entry: &ContextEntry<'_>) -> Tx<D::State> {
        let into = |state: &D::State| self.domain.enter(state, entry);
        tx.iter().map(|path| self.map_path(path, &into)).collect()
    }

    /// The transactions a body's end leaves `tx` in, as the caller sees
    /// them: where the body at nesting depth `depth` opened a scope of its
    /// own, the caller's transaction it held; where it ran in its caller's,
    /// that one.
    fn tx_out(
        &self,
        depth: u32,
        outside: &Flow<D::State>,
        tx: &Tx<D::State>,
        entry: &ContextEntry<'_>,
    ) -> Tx<D::State> {
        let out = |state: &D::State| {
            self.domain.leave(
                &outside.state,
                &ContextEnd {
                    normal: Some(state.clone()),
                    raised: None,
                },
                entry,
            )
        };
        let mapped = tx
            .iter()
            .map(|path| match (&path.outer, path.opened_by(depth)) {
                (Some(caller), true) => self.map_path(caller, &out),
                (Some(_), false) | (None, true | false) => self.map_path(path, &out),
            })
            .collect();
        self.join_tx(Vec::new(), mapped)
    }
}

/// A context about to be walked.
struct Opening {
    id: ContextId,
    kind: ContextKind,
    site: Site,
    /// The text its site's statement is written in.
    site_of: super::TextOf,
    callee: Option<Position>,
    body: NodeBody,
    /// Its nesting depth: the script is 0.
    depth: u32,
}

/// A body's failure, as its caller takes it.
struct Failure<'f, S> {
    depth: u32,
    kind: ContextKind,
    /// The body's first state.
    entered: &'f S,
    /// A handler is open at the site.
    handled: bool,
    /// The body ran in a transaction the firing statement began for itself.
    own_statement: bool,
}

/// How far a raise that ends a body rolls back.
#[derive(Clone, Copy)]
pub(super) enum Reach {
    /// The transaction the body's own scope began.
    Own,
    /// The innermost transaction open, the caller's where the body began
    /// none.
    Current,
}

/// The rights a Snowflake body runs with. As far as its abort setting goes,
/// both run with the caller's; only a caller's rights one may change it.
pub(crate) enum Rights {
    /// A caller's rights procedure.
    Callers,
    /// An owner's rights procedure.
    Owners,
    /// Either.
    NotKnown,
}

/// Snowflake: "If `EXECUTE AS ...` isn't specified, the procedure runs as an
/// owner's rights stored procedure"; `RESTRICTED CALLER` runs "as a caller's
/// rights procedure". A procedure whose header is read in part may name
/// either.
pub(super) fn rights(kind: ContextKind, procedure: Option<&AstCreateProcedureStmt>) -> Rights {
    let procedure = match (kind, procedure) {
        (ContextKind::Call, Some(procedure)) => procedure,
        (ContextKind::Call, None)
        | (
            ContextKind::Definition
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous,
            Some(_) | None,
        ) => return Rights::NotKnown,
    };
    match &procedure.execute_as_mode {
        Some(mode) => mode_rights(mode),
        None if procedure.header_unread.is_empty() => Rights::Owners,
        None => Rights::NotKnown,
    }
}

/// The rights `EXECUTE AS mode` gives a procedure, written in its `CREATE`
/// or an `ALTER PROCEDURE`.
pub(crate) fn mode_rights(mode: &ExecuteAsMode) -> Rights {
    match mode {
        ExecuteAsMode::Caller | ExecuteAsMode::RestrictedCaller => Rights::Callers,
        ExecuteAsMode::Owner => Rights::Owners,
        ExecuteAsMode::Creator | ExecuteAsMode::User { .. } => Rights::NotKnown,
    }
}
