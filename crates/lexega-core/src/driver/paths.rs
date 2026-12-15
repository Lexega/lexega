// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The path rules: the order statements run in, forks and joins, loops to a
//! settled head, exits and their targets, statements after an exit (walked
//! as assumed), handlers and the states they start from, and the
//! transaction each path is in.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::ast::{
    AstAlterSession, AstAlterSessionAction, AstBlockStmt, AstChain, AstConditionClass,
    AstCreateProcedureStmt, AstDeclareHandlerStmt, AstDiscardTarget, AstExpr,
    AstHandlerConditionKind, AstLabel, AstMssqlSetOptionKind, AstMssqlSetOptionValue,
    AstRaiseLevel, AstReturnKind, AstRollbackTarget, AstRoutineCharacteristicKind,
    AstSavepointAction, AstSessionParameter, AstSettingValueKind, AstStmt, AstTablePersistence,
    BodyRole, ExceptionHandlerType, ExecuteAsMode,
};
use crate::dialect::{
    AtomicRoutines, ChainOutside, Dialect, ErrorInTransaction, ExceptionBlockChanges,
    InTransaction, LoopQueryRuns, MissingSavepoint, NestedBegin, RaisedWarning, ScriptFlow,
    ScriptReturn,
};
use crate::ir::{normalize_identifier_as, NameKind};
use crate::lexer::Span;

use super::children::{children, ChildKind, FlatTable, Phase};
use super::contexts::{ContextTree, Memo, Reach};
use super::{
    Carried, ContextId, ContextKind, Guard, PathStates, Position, Reads, Round, Script,
    ScriptDomain, Site, SiteRuns, Step,
};

/// Passes over a loop, a handler that resumes, or a jump region before its
/// state is widened.
pub(super) const ROUNDS: u32 = 8;

/// The most sibling sites run in every order; past it, any order of any of
/// them, to a fixpoint ([`Walker::run_sites`]).
const SIBLING_ORDERS: usize = 4;

/// The sites one step opens contexts at, with the sites within each
/// ([`Walker::open_all`]).
struct SiteForest<'s, 'o, S> {
    src: &'o Source<'s>,
    index: usize,
    at: Position,
    opened: &'o [super::contexts::Opened],
    began: &'o S,
    children: &'o HashMap<u32, Vec<u32>>,
}

/// Every order of `group`.
fn orders(group: &[u32]) -> Vec<Vec<u32>> {
    match group {
        [] => vec![Vec::new()],
        [_, ..] => (0..group.len())
            .flat_map(|first| {
                let rest: Vec<u32> = group
                    .iter()
                    .enumerate()
                    .filter(|(k, _)| *k != first)
                    .map(|(_, ordinal)| *ordinal)
                    .collect();
                orders(&rest).into_iter().map(move |mut order| {
                    order.insert(0, group[first]);
                    order
                })
            })
            .collect(),
    }
}
/// Steps transferred, with the bookkeeping that keeps a flow's transactions
/// apart, over every pass and context, before loops widen at once, contexts
/// are summarised and transactions join.
pub(super) const WORK_BUDGET: u64 = 250_000;

/// The transaction one path is in, in the scope of the routine walked.
#[derive(Clone)]
pub(super) struct TxPath<S> {
    pub(super) own: Own<S>,
    /// The transaction of the scope that ran this one, where this scope
    /// cannot end it: a Snowflake procedure's caller's, a PostgreSQL
    /// procedure's caller's.
    pub(super) outer: Option<Box<TxPath<S>>>,
    /// Ending this scope's transaction starts another at once.
    pub(super) chained: bool,
    /// The nesting depth of the context whose body opened this scope: the
    /// script's is 0.
    pub(super) scope: u32,
    /// Where the body that opened this scope began, with what it has
    /// committed since kept.
    pub(super) entered: Option<S>,
}

/// The transaction a scope began.
#[derive(Clone)]
pub(super) enum Own<S> {
    Outside,
    /// Open since `start`, `depth` levels deep (T-SQL counts a nested
    /// `BEGIN`), with the savepoints set in it, the latest last.
    Open {
        start: S,
        depth: u32,
        savepoints: Vec<(Mark, S)>,
        /// What a widening left of `depth` and `savepoints`.
        loose: Loose,
    },
}

/// What a widening that merged paths left of a transaction's depth and
/// savepoints: each path's depth and savepoints, which a loop may grow
/// without bound, are held by one.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Loose {
    /// The transaction is `depth` levels deep or more.
    pub(super) deeper: bool,
    /// Each savepoint listed may be gone, may hide earlier ones of its name
    /// whose states it joins, and they stand in an order not known.
    pub(super) savepoints: bool,
}

/// The starts of an undoing block a path may hold: one in each scope that
/// lists it, the innermost first, to the first scope that surely holds it.
/// A widening's loose savepoints may hold one or not.
pub(super) struct BlockStarts<'a, S> {
    pub(super) starts: Vec<&'a S>,
    /// The path may hold none: its transaction may have begun since.
    pub(super) none: bool,
}

/// A point a transaction can be rolled back to.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Mark {
    /// A `SAVEPOINT`, by its name as the dialect folds it.
    Named(String),
    /// The start of a block whose handlers undo its changes, by the number
    /// of such blocks open around it. It goes with its transaction: a path
    /// that still holds it is in the transaction the block began in.
    Block(u32),
}

impl<S> TxPath<S> {
    /// No transaction, in the scope of a context at nesting depth `scope`.
    pub(super) fn outside(scope: u32) -> Self {
        TxPath {
            own: Own::Outside,
            outer: None,
            chained: false,
            scope,
            entered: None,
        }
    }

    /// Whether this scope was opened by the body of the context at nesting
    /// depth `depth`, rather than being its caller's.
    pub(super) fn opened_by(&self, depth: u32) -> bool {
        self.scope == depth && self.outer.is_some()
    }

    /// Whether a transaction is open in this scope or one around it.
    pub(super) fn in_transaction(&self) -> bool {
        match self.own {
            Own::Open { .. } => true,
            Own::Outside => self.open_around(),
        }
    }

    /// Whether a transaction a scope around this one began is open: one
    /// this scope cannot end.
    pub(super) fn open_around(&self) -> bool {
        let mut outer = self.outer.as_deref();
        while let Some(path) = outer {
            match path.own {
                Own::Open { .. } => return true,
                Own::Outside => outer = path.outer.as_deref(),
            }
        }
        false
    }

    /// The `@@TRANCOUNT` this scope's transaction stands at, and whether it
    /// may stand higher.
    pub(super) fn count(&self) -> (u32, bool) {
        match self.own {
            Own::Outside => (0, false),
            Own::Open { depth, loose, .. } => (depth, loose.deeper),
        }
    }

    /// Sets the start of the undoing block `level` in the innermost open
    /// transaction, in place of any block start at that level or deeper
    /// left by a path that went out of its block; `false` where none is open.
    pub(super) fn mark_block(&mut self, level: u32, state: &S) -> bool
    where
        S: Clone,
    {
        self.unmark_blocks(level);
        let mut scope = Some(self);
        while let Some(path) = scope {
            match &mut path.own {
                Own::Open { savepoints, .. } => {
                    savepoints.push((Mark::Block(level), state.clone()));
                    return true;
                }
                Own::Outside => scope = path.outer.as_deref_mut(),
            }
        }
        false
    }

    /// Drops the block starts at `level` and deeper.
    pub(super) fn unmark_blocks(&mut self, level: u32) {
        let mut scope = Some(self);
        while let Some(path) = scope {
            match &mut path.own {
                Own::Open { savepoints, .. } => savepoints.retain(|(mark, _)| match mark {
                    Mark::Named(_) => true,
                    Mark::Block(at) => *at < level,
                }),
                Own::Outside => {}
            }
            scope = path.outer.as_deref_mut();
        }
    }

    /// The starts of the undoing block `level` the path may hold, where the
    /// transaction it was set in is still open.
    pub(super) fn block_starts(&self, level: u32) -> BlockStarts<'_, S> {
        let mut starts = Vec::new();
        let mut scope = Some(self);
        while let Some(path) = scope {
            match &path.own {
                Own::Open {
                    savepoints, loose, ..
                } => {
                    let found = savepoints.iter().find_map(|(mark, state)| match mark {
                        Mark::Block(at) if *at == level => Some(state),
                        Mark::Block(_) | Mark::Named(_) => None,
                    });
                    match (found, loose.savepoints) {
                        (Some(start), false) => {
                            starts.push(start);
                            return BlockStarts {
                                starts,
                                none: false,
                            };
                        }
                        (Some(start), true) => starts.push(start),
                        (None, false | true) => {}
                    }
                }
                Own::Outside => {}
            }
            scope = path.outer.as_deref();
        }
        BlockStarts { starts, none: true }
    }
}

/// Whether two `@@TRANCOUNT`s, each a count and whether it may stand
/// higher, may be equal, and whether they surely are.
pub(super) fn counts_meet(a: (u32, bool), b: (u32, bool)) -> (bool, bool) {
    let may = match (a, b) {
        ((x, false), (y, false)) => x == y,
        ((x, true), (y, false)) => y >= x,
        ((x, false), (y, true)) => x >= y,
        ((_, true), (_, true)) => true,
    };
    let surely = match (a, b) {
        ((x, false), (y, false)) => x == y,
        ((_, true), (_, false | true)) | ((_, false), (_, true)) => false,
    };
    (may, surely)
}

/// Whether a statement fails on a path: where it does, it raises with
/// nothing changed, and where it surely does, the path goes no further.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Fails {
    No,
    Maybe,
    Surely,
}

/// The transactions the paths a flow joins may be in; never empty.
pub(super) type Tx<S> = Vec<TxPath<S>>;

/// Joins the states two paths end in.
pub(super) type Combine<'c, S> = dyn Fn(&S, &S) -> S + 'c;

/// One pass of a loop from its head: what it brings back to the head, and
/// the state after the loop.
pub(super) type LoopPass<'p, W, S> =
    dyn FnMut(&mut W, &mut Frame<S>, Flow<S>) -> (Option<Flow<S>>, Flow<S>) + 'p;

/// Whether a transaction is open on the paths of `tx`.
pub(super) fn transaction_at<S>(tx: &Tx<S>) -> super::Transaction {
    let open = tx.iter().filter(|path| path.in_transaction()).count();
    match (open, tx.len() - open) {
        (0, _) => super::Transaction::Outside,
        (_, 0) => super::Transaction::Open,
        (_, _) => super::Transaction::Either,
    }
}

/// The setting that decides whether an error aborts the whole transaction,
/// on a flow's paths: T-SQL's `XACT_ABORT`, Snowflake's
/// `TRANSACTION_ABORT_ON_ERROR`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum AbortSetting {
    Off,
    On,
    /// Either: paths that join disagree, or the caller is not known.
    NotKnown,
}

impl AbortSetting {
    pub(super) fn join(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            AbortSetting::NotKnown
        }
    }
}

/// One path's state: the domain's, the transaction, whether it lies after
/// an exit (assumed), and the abort setting.
#[derive(Clone)]
pub(super) struct Flow<S> {
    pub(super) state: S,
    pub(super) tx: Tx<S>,
    pub(super) assumed: bool,
    pub(super) abort: AbortSetting,
}

impl<S> Flow<S> {
    pub(super) fn into_assumed(self) -> Self {
        Flow {
            assumed: true,
            ..self
        }
    }
}

/// A source's statements and their text.
pub(super) struct Source<'s> {
    pub(super) table: FlatTable<'s>,
    pub(super) text: &'s str,
    pub(super) of: super::TextOf,
}

/// Where an exit goes.
pub(super) enum Target<S> {
    Loop {
        /// Its label, as the dialect folds it.
        label: Option<String>,
        breaks: Option<Flow<S>>,
        continues: Option<Flow<S>>,
    },
    /// A block a labeled `LEAVE` may leave.
    Block {
        label: Option<String>,
        leaves: Option<Flow<S>>,
    },
    /// A guarded body: every state a step of it may fail at, one flow per
    /// transaction, with the body's changes undone where the dialect undoes
    /// them.
    Handler {
        trace: Vec<Flow<S>>,
        undo: Option<Undo<S>>,
    },
    /// A top-level statement of the script: a `RETURN` inside it may end it.
    Top { exits: Option<Flow<S>> },
    /// The rest of the batch: a top-level `RETURN` skips to the next batch,
    /// or to the script's end (`exits`). An error no handler catches ends
    /// the run: its path reaches neither a later batch nor the end.
    Batch { exits: Option<Flow<S>> },
}

/// What the end of a batch has received: [`Target::Batch`]'s exits.
pub(super) type BatchSlots<S> = Option<Flow<S>>;

/// The flow at a statement of a list holding a label, and what the end of
/// the batch had received there.
pub(super) type Entry<S> = (Flow<S>, BatchSlots<S>);

/// A guarded body whose handlers start from its changes undone.
pub(super) struct Undo<S> {
    /// The state the body began from.
    start: S,
    /// The number of such bodies open around it.
    level: u32,
    /// A path began it in no transaction: nothing holds its start for it.
    bare: bool,
    /// Whether the changes are undone is not stated: the handlers also
    /// start from them kept.
    keeps: bool,
}

/// What raised an error, as far as it decides what the error leaves of the
/// open transaction.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Raised {
    /// A statement written to raise an error a handler can catch (`THROW`,
    /// `RAISERROR` of severity 11 to 19, `RAISE`, `SIGNAL`), an error the
    /// engine raises at a known severity, or a callee's raise where it
    /// reaches the caller.
    Written,
    /// A statement that fails as it runs, or a raise whose severity is not
    /// known: how severe the error is is not known.
    Failure,
}

/// A resuming handler's end, joined after each statement of the body it
/// guards (the flatten range `from..to`).
pub(super) struct Injection<S> {
    from: usize,
    to: usize,
    flow: Flow<S>,
}

/// One context's walk.
pub(super) struct Frame<S> {
    pub(super) context: ContextId,
    root: bool,
    targets: Vec<Target<S>>,
    pub(super) returns: Option<Flow<S>>,
    /// Every state a step may fail at, for a caller's handler; not kept
    /// for the script itself.
    pub(super) prefixes: Vec<Flow<S>>,
    /// Raises no handler here catches, one flow per transaction.
    pub(super) raised: Vec<Flow<S>>,
    /// Forward `GOTO`s, by the label's index.
    pending: HashMap<usize, Flow<S>>,
    /// Backward `GOTO`s not yet taken back to their label.
    back: Vec<(usize, Flow<S>)>,
    injections: Vec<Injection<S>>,
    /// `DECLARE … HANDLER`s whose action a block runs from its guarded
    /// body's states.
    deferred: HashSet<usize>,
    /// `GOTO` labels by batch and name, routine bodies left out.
    labels: HashMap<(usize, String), usize>,
    /// The script's top-level `GO` separators, in order.
    batches: Vec<usize>,
    /// A Redshift `NONATOMIC` procedure: its handlers keep the changes.
    nonatomic: bool,
    /// The class of the condition each `DECLARE … HANDLER` action running
    /// handles, innermost last, where its typed conditions decide it.
    handling: Vec<Option<AstConditionClass>>,
    /// Whether ending the transaction fails in this body: a `COMMIT`, a
    /// `ROLLBACK` or a statement that commits. Routines it calls inherit it.
    pub(super) locked: Fails,
    /// Whether a `COMMIT` or `ROLLBACK` written in this body fails: at
    /// least `locked`.
    pub(super) ending: Fails,
    /// What its body may fail at or raise reaches a caller: false for a
    /// routine's body read where it is defined, whose end alone is read.
    pub(super) reaches_caller: bool,
}

impl<S> Frame<S> {
    pub(super) fn new(
        context: ContextId,
        root: bool,
        src: &Source<'_>,
        region: std::ops::Range<usize>,
        nonatomic: bool,
    ) -> Self {
        let mut labels = HashMap::new();
        let mut batches = Vec::new();
        let mut skip_to = region.start;
        for index in region {
            let Some(stmt) = src.table.stmt(index) else {
                continue;
            };
            if index < skip_to {
                continue;
            }
            let shape = shape(stmt);
            if shape.ends_batch() && src.table.parent(index).is_none() {
                batches.push(index);
            }
            if let Some(written) = shape.label().and_then(|name| span_text(src.text, name)) {
                labels
                    .entry((batches.len(), fold(written)))
                    .or_insert(index);
            }
            // A routine body's labels are its own.
            if stmt.bodies().iter().any(|b| is_routine(b.role)) {
                skip_to = src.table.end(index);
            }
        }
        Frame {
            context,
            root,
            targets: Vec::new(),
            returns: None,
            prefixes: Vec::new(),
            raised: Vec::new(),
            pending: HashMap::new(),
            back: Vec::new(),
            injections: Vec::new(),
            deferred: HashSet::new(),
            labels,
            batches,
            nonatomic,
            handling: Vec::new(),
            locked: Fails::No,
            ending: Fails::No,
            reaches_caller: true,
        }
    }

    /// The batch the statement at `index` is in.
    fn batch_of(&self, index: usize) -> usize {
        self.batches.partition_point(|&go| go < index)
    }
}

/// Whether a body is a routine's, run where a context opens it.
pub(super) fn is_routine(role: BodyRole) -> bool {
    match role {
        BodyRole::Routine => true,
        BodyRole::Declarations
        | BodyRole::Block
        | BodyRole::Pipe
        | BodyRole::Branch
        | BodyRole::Else
        | BodyRole::Loop
        | BodyRole::LoopQuery
        | BodyRole::Catch
        | BodyRole::ExceptionHandler
        | BodyRole::HandlerAction
        | BodyRole::InsertExec
        | BodyRole::Query => false,
    }
}

fn span_text(text: &str, span: Span) -> Option<&str> {
    text.get(span.start as usize..span.end as usize)
}

/// A label or savepoint name as the dialect folds it.
fn fold(written: &str) -> String {
    normalize_identifier_as(written, NameKind::Relation)
}

/// Whether a list is the script's top level, each statement a [`Target::Top`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ListKind {
    Top,
    Inner,
}

/// One branch's condition.
pub(crate) struct Branch<'a> {
    condition: &'a AstExpr,
    operand: Option<&'a AstExpr>,
}

pub(crate) enum LoopKind<'a> {
    While(&'a AstExpr),
    /// `REPEAT … UNTIL`: the condition is read after each pass.
    Repeat(&'a AstExpr),
    /// `LOOP … END LOOP`: left by its exits only.
    Bare,
    /// `FOR`, `FOREACH`: its query, where it has one, is a `LoopQuery` body.
    For,
}

pub(crate) struct LoopShape<'a> {
    kind: LoopKind<'a>,
    label: Option<AstLabel>,
}

pub(crate) enum Exit<'a> {
    /// `BREAK`, `EXIT`, `LEAVE`; `when` is PL/pgSQL's `EXIT WHEN`.
    Break {
        label: Option<AstLabel>,
        when: Option<&'a AstExpr>,
    },
    /// `CONTINUE`, `ITERATE`.
    Continue {
        label: Option<AstLabel>,
        when: Option<&'a AstExpr>,
    },
    Return,
    /// A statement that raises an error whenever it runs.
    Raise,
    /// T-SQL `RAISERROR` of severity 11 to 19: it reaches an open `CATCH`,
    /// and outside one the batch goes on.
    RaiseCaught,
    /// A statement that may raise or go on, at a severity not known: both
    /// follow.
    MayRaise,
    /// `SIGNAL` of a SQLSTATE of this class, where one is written.
    Condition(Option<AstConditionClass>),
    /// `RESIGNAL`: the condition being handled, raised again.
    RaiseAgain,
    Goto(Span),
}

#[derive(Clone, Copy)]
pub(crate) enum TxChange {
    Begin,
    /// `chain`: whether `AND CHAIN` begins a new transaction as this one
    /// ends.
    Commit {
        chain: AstChain,
    },
    Rollback {
        to: AstRollbackTarget,
        chain: AstChain,
    },
    Savepoint(Span),
    Release(Span),
}

/// What a statement holding no path rule does to an open transaction.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxClass {
    /// It creates, changes or removes an object.
    Definition,
    /// It creates or drops a temporary table.
    Temporary,
    Truncate,
    /// `GRANT`, `REVOKE`, `DENY`.
    Access,
    /// It runs a body: where a context opens at it, the body's statements
    /// decide; where none does, it may commit.
    Runs,
    /// `CALL` or `DO`: it runs a body as [`TxClass::Runs`] does, with no
    /// other statement between the caller and it.
    Invokes,
    /// Whether it commits is not known.
    Unknown,
    /// Part of the transaction.
    Data,
    /// It fails inside a transaction, changing nothing: PostgreSQL's
    /// `DISCARD ALL` ("cannot run inside a transaction block", and "cannot
    /// be executed from a function", whose body runs in one; checked on
    /// PostgreSQL 16).
    Alone,
}

/// What the path rules read of a statement.
pub(crate) enum Shape<'a> {
    /// Its bodies, if any, run in place in the order written; a routine
    /// body runs where a context opens it.
    Plain(TxClass),
    Procedure(&'a AstCreateProcedureStmt),
    Conditional(Vec<Branch<'a>>),
    Loop(LoopShape<'a>),
    Block(&'a AstBlockStmt),
    TryCatch,
    DeclareHandler(&'a AstDeclareHandlerStmt),
    Exit(Exit<'a>),
    /// A T-SQL `GOTO` label.
    Label(Span),
    /// T-SQL `GO`.
    BatchEnd,
    Transaction(TxChange),
    /// `PREPARE … AS`: the statement it holds runs where an `EXECUTE` opens
    /// its context.
    Prepare,
    /// A statement of a class that sets the abort setting: T-SQL `SET
    /// XACT_ABORT`, Snowflake `ALTER SESSION { SET | UNSET }
    /// TRANSACTION_ABORT_ON_ERROR`.
    Setting(TxClass, AbortSetting),
}

/// The shape of `stmt`.
pub(crate) fn shape(stmt: &AstStmt) -> Shape<'_> {
    match stmt {
        AstStmt::If(i) => Shape::Conditional(
            i.branches
                .iter()
                .map(|b| Branch {
                    condition: &b.condition,
                    operand: None,
                })
                .collect(),
        ),
        AstStmt::CaseStmt(c) => Shape::Conditional(
            c.branches
                .iter()
                .map(|b| Branch {
                    condition: &b.condition,
                    operand: c.operand.as_deref(),
                })
                .collect(),
        ),
        AstStmt::MssqlIf(i) => Shape::Conditional(vec![Branch {
            condition: &i.condition,
            operand: None,
        }]),
        AstStmt::While(w) => Shape::Loop(LoopShape {
            kind: LoopKind::While(&w.condition),
            label: w.label,
        }),
        // T-SQL's BREAK and CONTINUE name no label.
        AstStmt::MssqlWhile(w) => Shape::Loop(LoopShape {
            kind: LoopKind::While(&w.condition),
            label: None,
        }),
        AstStmt::Repeat(r) => Shape::Loop(LoopShape {
            kind: LoopKind::Repeat(&r.until_condition),
            label: r.label,
        }),
        AstStmt::Loop(l) => Shape::Loop(LoopShape {
            kind: LoopKind::Bare,
            label: l.label,
        }),
        AstStmt::For(f) => Shape::Loop(LoopShape {
            kind: LoopKind::For,
            label: f.label,
        }),
        AstStmt::ForEach(f) => Shape::Loop(LoopShape {
            kind: LoopKind::For,
            label: f.label,
        }),
        AstStmt::Block(b) => Shape::Block(b),
        AstStmt::MssqlTryCatch(_) => Shape::TryCatch,
        AstStmt::DeclareHandler(h) => Shape::DeclareHandler(h),
        AstStmt::Break {
            label, condition, ..
        } => Shape::Exit(Exit::Break {
            label: *label,
            when: condition.as_deref(),
        }),
        AstStmt::Continue {
            label, condition, ..
        } => Shape::Exit(Exit::Continue {
            label: *label,
            when: condition.as_deref(),
        }),
        // `RETURN NEXT` and `RETURN QUERY` add rows and go on.
        AstStmt::Return { kind, .. } => match kind {
            AstReturnKind::Return => Shape::Exit(Exit::Return),
            AstReturnKind::Next { .. } | AstReturnKind::Query { .. } => Shape::Plain(TxClass::Data),
        },
        // Snowflake's and BigQuery's RAISE, a bare re-raise and PL/pgSQL's
        // default level raise; PL/pgSQL's other levels only report.
        AstStmt::Raise { level, .. } => match level {
            None | Some(AstRaiseLevel::Exception) => Shape::Exit(Exit::Raise),
            Some(
                AstRaiseLevel::Debug
                | AstRaiseLevel::Log
                | AstRaiseLevel::Info
                | AstRaiseLevel::Notice
                | AstRaiseLevel::Warning,
            ) => Shape::Plain(TxClass::Data),
        },
        AstStmt::MssqlThrow(_) => Shape::Exit(Exit::Raise),
        // Severity 10 or lower only reports; 11 to 19 reaches CATCH. 20 and
        // above ends the session where a sysadmin writes `WITH LOG`, and
        // else fails with error 2754, of severity 16, which honours
        // `XACT_ABORT`: off, the batch goes on with the transaction as it
        // was; on, outside TRY the batch ends and the transaction is rolled
        // back, inside one the CATCH finds it uncommittable (checked on SQL
        // Server 2022): which, the statement's severity does not say, so it
        // is read as a raise of a severity not known, as one a variable
        // holds is.
        AstStmt::MssqlRaiserror(r) => match r.severity {
            Some(11..=19) => Shape::Exit(Exit::RaiseCaught),
            Some(0..=10) => Shape::Plain(TxClass::Data),
            Some(20..) | None => Shape::Exit(Exit::MayRaise),
        },
        AstStmt::Signal {
            condition_class, ..
        } => Shape::Exit(Exit::Condition(*condition_class)),
        AstStmt::Resignal { .. } => Shape::Exit(Exit::RaiseAgain),
        AstStmt::MssqlGoto(g) => Shape::Exit(Exit::Goto(g.label_span)),
        AstStmt::MssqlLabel(l) => Shape::Label(l.label_name_span),
        AstStmt::GoBatchSeparator { .. } => Shape::BatchEnd,
        AstStmt::BeginTransaction { .. } => Shape::Transaction(TxChange::Begin),
        AstStmt::Commit { chain, .. } => Shape::Transaction(TxChange::Commit { chain: *chain }),
        AstStmt::Rollback { to, chain, .. } => Shape::Transaction(TxChange::Rollback {
            to: *to,
            chain: *chain,
        }),
        AstStmt::Savepoint(s) => match s.action {
            AstSavepointAction::Set => Shape::Transaction(TxChange::Savepoint(s.name.span)),
            AstSavepointAction::Release => Shape::Transaction(TxChange::Release(s.name.span)),
        },
        AstStmt::PgPrepare(p) => match p.from_expr {
            None => Shape::Prepare,
            Some(_) => Shape::Plain(TxClass::Data),
        },
        AstStmt::CreateProcedure(p) => Shape::Procedure(p),
        AstStmt::CreateTable(t) => match t.persistence {
            Some(AstTablePersistence::Temporary | AstTablePersistence::Volatile) => {
                Shape::Plain(TxClass::Temporary)
            }
            Some(AstTablePersistence::Transient | AstTablePersistence::Unlogged) | None => {
                Shape::Plain(TxClass::Definition)
            }
        },
        AstStmt::Drop(d) => Shape::Plain(if d.temporary {
            TxClass::Temporary
        } else {
            TxClass::Definition
        }),
        // It commits only into tables of one storage engine, which the
        // statement does not name.
        AstStmt::MysqlLoadData(_) => Shape::Plain(TxClass::Unknown),
        // `SET XACT_ABORT` stays in the transaction (checked on SQL Server
        // 2022: `@@TRANCOUNT` 1 after it); whether other settings commit is
        // not known.
        AstStmt::MssqlSetOption(o) => {
            let sets_xact_abort = std::iter::once(&o.option_kind)
                .chain(&o.further_kinds)
                .any(|&kind| is_xact_abort(kind));
            if sets_xact_abort {
                Shape::Setting(
                    TxClass::Data,
                    match o.value {
                        AstMssqlSetOptionValue::On => AbortSetting::On,
                        AstMssqlSetOptionValue::Off => AbortSetting::Off,
                        AstMssqlSetOptionValue::NumericLiteral
                        | AstMssqlSetOptionValue::Identifier
                        | AstMssqlSetOptionValue::Unparsed => AbortSetting::NotKnown,
                    },
                )
            } else {
                Shape::Plain(TxClass::Unknown)
            }
        }
        // Statements that create, change or remove an object.
        AstStmt::AlterAccount(_)
        | AstStmt::AlterAggregationPolicy(_)
        | AstStmt::AlterAlert(_)
        | AstStmt::AlterApiIntegration(_)
        | AstStmt::AlterApplication(_)
        | AstStmt::AlterApplicationPackage(_)
        | AstStmt::AlterAuthenticationPolicy(_)
        | AstStmt::AlterCatalog(_)
        | AstStmt::AlterCatalogIntegration(_)
        | AstStmt::AlterComputePool(_)
        | AstStmt::AlterConnection(_)
        | AstStmt::AlterContact(_)
        | AstStmt::AlterCortexSearchService(_)
        | AstStmt::AlterDatabase(_)
        | AstStmt::AlterDatashare(_)
        | AstStmt::AlterDomain(_)
        | AstStmt::AlterDynamicTable(_)
        | AstStmt::AlterEvent(_)
        | AstStmt::AlterExternalAccessIntegration(_)
        | AstStmt::AlterExternalLocation(_)
        | AstStmt::AlterFailoverGroup(_)
        | AstStmt::AlterFileFormat(_)
        | AstStmt::AlterForeignServer(_)
        | AstStmt::AlterFunction(_)
        | AstStmt::AlterGitRepository(_)
        | AstStmt::AlterImageRepository(_)
        | AstStmt::AlterIndex(_)
        | AstStmt::AlterJoinPolicy(_)
        | AstStmt::AlterListing(_)
        | AstStmt::AlterMaskingPolicy(_)
        | AstStmt::AlterMaterializedView(_)
        | AstStmt::AlterNetworkPolicy(_)
        | AstStmt::AlterNetworkRule(_)
        | AstStmt::AlterNotebook(_)
        | AstStmt::AlterNotificationIntegration(_)
        | AstStmt::AlterPasswordPolicy(_)
        | AstStmt::AlterPgPolicy(_)
        | AstStmt::AlterPgTrigger(_)
        | AstStmt::AlterPipe(_)
        | AstStmt::AlterPrincipal(_)
        | AstStmt::AlterProcedure(_)
        | AstStmt::AlterProjectionPolicy(_)
        | AstStmt::AlterReplicationGroup(_)
        | AstStmt::AlterResourceMonitor(_)
        | AstStmt::AlterRowAccessPolicy(_)
        | AstStmt::AlterSchema(_)
        | AstStmt::AlterSecret(_)
        | AstStmt::AlterSecurityIntegration(_)
        | AstStmt::AlterSemanticView(_)
        | AstStmt::AlterSequence(_)
        | AstStmt::AlterService(_)
        | AstStmt::AlterSessionPolicy(_)
        | AstStmt::AlterShare(_)
        | AstStmt::AlterSnapshot(_)
        | AstStmt::AlterStage(_)
        | AstStmt::AlterStorageCredential(_)
        | AstStmt::AlterStorageIntegration(_)
        | AstStmt::AlterStream(_)
        | AstStmt::AlterStreamlit(_)
        | AstStmt::AlterTable(_)
        | AstStmt::AlterTag(_)
        | AstStmt::AlterTask(_)
        | AstStmt::AlterType(_)
        | AstStmt::AlterUser(_)
        | AstStmt::AlterUserMapping(_)
        | AstStmt::AlterView(_)
        | AstStmt::AlterVolume(_)
        | AstStmt::AlterWarehouse(_)
        | AstStmt::BqAlterModel(_)
        | AstStmt::BqAlterVectorIndex(_)
        | AstStmt::BqCreateModel(_)
        | AstStmt::BqCreateSearchIndex(_)
        | AstStmt::BqCreateSnapshotTable(_)
        | AstStmt::BqCreateVectorIndex(_)
        | AstStmt::BqDropModel(_)
        | AstStmt::BqDropSearchIndex(_)
        | AstStmt::BqDropSnapshotTable(_)
        | AstStmt::BqDropVectorIndex(_)
        | AstStmt::CommentOn(_)
        | AstStmt::CreateAccount(_)
        | AstStmt::CreateAggregationPolicy(_)
        | AstStmt::CreateAlert(_)
        | AstStmt::CreateApiIntegration(_)
        | AstStmt::CreateApplication(_)
        | AstStmt::CreateApplicationPackage(_)
        | AstStmt::CreateAuthenticationPolicy(_)
        | AstStmt::CreateCatalog(_)
        | AstStmt::CreateCatalogIntegration(_)
        | AstStmt::CreateComputePool(_)
        | AstStmt::CreateConnection(_)
        | AstStmt::CreateContact(_)
        | AstStmt::CreateCortexSearchService(_)
        | AstStmt::CreateDataMetricFunction(_)
        | AstStmt::CreateDatabase(_)
        | AstStmt::CreateDatashare(_)
        | AstStmt::CreateDomain(_)
        | AstStmt::CreateDynamicTable(_)
        | AstStmt::CreateEvent(_)
        | AstStmt::CreateExtension(_)
        | AstStmt::CreateExternalAccessIntegration(_)
        | AstStmt::CreateExternalFunction(_)
        | AstStmt::CreateExternalLocation(_)
        | AstStmt::CreateExternalMcpServer(_)
        | AstStmt::CreateExternalSchema(_)
        | AstStmt::CreateExternalTable(_)
        | AstStmt::CreateFileFormat(_)
        | AstStmt::CreateFlow(_)
        | AstStmt::CreateForeignServer(_)
        | AstStmt::CreateForeignTable(_)
        | AstStmt::CreateFunction(_)
        | AstStmt::CreateGitRepository(_)
        | AstStmt::CreateImageRepository(_)
        | AstStmt::CreateIndex(_)
        | AstStmt::CreateJoinPolicy(_)
        | AstStmt::CreateListing(_)
        | AstStmt::CreateManagedAccount(_)
        | AstStmt::CreateMaskingPolicy(_)
        | AstStmt::CreateMcpServer(_)
        | AstStmt::CreateMssqlTrigger(_)
        | AstStmt::CreateMysqlTrigger(_)
        | AstStmt::CreateNetworkPolicy(_)
        | AstStmt::CreateNetworkRule(_)
        | AstStmt::CreateNotebook(_)
        | AstStmt::CreateNotificationIntegration(_)
        | AstStmt::CreatePasswordPolicy(_)
        | AstStmt::CreatePgPolicy(_)
        | AstStmt::CreatePgTrigger(_)
        | AstStmt::PgCreateEventTrigger(_)
        | AstStmt::CreatePipe(_)
        | AstStmt::CreatePrincipal(_)
        | AstStmt::CreateProjectionPolicy(_)
        | AstStmt::CreateReplicationFailoverGroup(_)
        | AstStmt::CreateResourceMonitor(_)
        | AstStmt::CreateRowAccessPolicy(_)
        | AstStmt::CreateSchema(_)
        | AstStmt::CreateSecret(_)
        | AstStmt::CreateSecurityIntegration(_)
        | AstStmt::CreateSemanticView(_)
        | AstStmt::CreateSequence(_)
        | AstStmt::CreateService(_)
        | AstStmt::CreateSessionPolicy(_)
        | AstStmt::CreateShare(_)
        | AstStmt::CreateSnapshot(_)
        | AstStmt::CreateStage(_)
        | AstStmt::CreateStorageCredential(_)
        | AstStmt::CreateStorageIntegration(_)
        | AstStmt::CreateStream(_)
        | AstStmt::CreateStreamlit(_)
        | AstStmt::CreateSynonym(_)
        | AstStmt::CreateTableFunction(_)
        | AstStmt::CreateTag(_)
        | AstStmt::CreateTask(_)
        | AstStmt::CreateType(_)
        | AstStmt::CreateUserMapping(_)
        | AstStmt::CreateView(_)
        | AstStmt::CreateVolume(_)
        | AstStmt::CreateWarehouse(_)
        | AstStmt::DropAggregationPolicy(_)
        | AstStmt::DropAllRowAccessPolicies(_)
        | AstStmt::DropApiIntegration(_)
        | AstStmt::DropAuthenticationPolicy(_)
        | AstStmt::DropCatalog(_)
        | AstStmt::DropConnection(_)
        | AstStmt::DropDatabase(_)
        | AstStmt::DropDomain(_)
        | AstStmt::DropExternalAccessIntegration(_)
        | AstStmt::DropExternalLocation(_)
        | AstStmt::DropJoinPolicy(_)
        | AstStmt::DropMaskingPolicy(_)
        | AstStmt::DropMssqlTrigger(_)
        | AstStmt::DropNetworkPolicy(_)
        | AstStmt::DropNotificationIntegration(_)
        | AstStmt::DropPasswordPolicy(_)
        | AstStmt::DropPgPolicy(_)
        | AstStmt::DropPgTrigger(_)
        | AstStmt::DropPipe(_)
        | AstStmt::DropPrincipal(_)
        | AstStmt::DropProjectionPolicy(_)
        | AstStmt::DropRowAccessPolicy(_)
        | AstStmt::DropSchema(_)
        | AstStmt::DropSessionPolicy(_)
        | AstStmt::DropStorageCredential(_)
        | AstStmt::DropStorageIntegration(_)
        | AstStmt::DropStream(_)
        | AstStmt::DropTask(_)
        | AstStmt::DropUserMapping(_)
        | AstStmt::DropVolume(_)
        | AstStmt::DropWarehouse(_)
        | AstStmt::ImportForeignSchema(_)
        | AstStmt::MssqlAddSignature(_)
        | AstStmt::MssqlAlterExternalDataSource(_)
        | AstStmt::MssqlAlterExternalModel(_)
        | AstStmt::MssqlAlterServerConfiguration(_)
        | AstStmt::MssqlAlterServiceMasterKey(_)
        | AstStmt::MssqlAssembly(_)
        | AstStmt::MssqlAuditDdl(_)
        | AstStmt::MssqlCreateExternalDataSource(_)
        | AstStmt::MssqlCreateExternalModel(_)
        | AstStmt::MssqlCreateRule(_)
        | AstStmt::MssqlCreateVectorIndex(_)
        | AstStmt::MssqlDropExternalModel(_)
        | AstStmt::MssqlEventDdl(_)
        | AstStmt::MssqlKeyManagement(_)
        | AstStmt::MssqlSecurityObjectDdl(_)
        | AstStmt::MssqlSecurityPolicy(_)
        | AstStmt::MssqlTriggerState(_)
        | AstStmt::MysqlCreateLoadableFunction(_)
        | AstStmt::MysqlRenameTable(_)
        | AstStmt::PgAlterRule(_)
        | AstStmt::PgAlterSystem(_)
        | AstStmt::PgAlterTableTriggerState(_)
        | AstStmt::PgAlterTablespace(_)
        | AstStmt::PgCreateAggregate(_)
        | AstStmt::PgCreateOperator(_)
        | AstStmt::PgCreateRule(_)
        | AstStmt::PgCreateTablespace(_)
        | AstStmt::PgDropExtension(_)
        | AstStmt::PgAlterExtension(_)
        | AstStmt::PgDropIndex(_)
        | AstStmt::PgDropOwned(_)
        | AstStmt::PgDropRule(_)
        | AstStmt::PgDropSequence(_)
        | AstStmt::PgDropTablespace(_)
        | AstStmt::PgDropType(_)
        | AstStmt::CreateStatistics(_)
        | AstStmt::DropStatistics(_)
        | AstStmt::AlterStatistics(_)
        | AstStmt::PgPublication(_)
        | AstStmt::PgReassignOwned(_)
        | AstStmt::PgSubscription(_)
        | AstStmt::UndropDatabase(_)
        | AstStmt::UndropSchema(_)
        | AstStmt::UndropTable(_)
        | AstStmt::UndropTag(_)
        | AstStmt::UndropType(_) => Shape::Plain(TxClass::Definition),
        // TRUNCATE.
        AstStmt::Truncate(_) => Shape::Plain(TxClass::Truncate),
        // Privileges.
        AstStmt::AlterAuthorization(_)
        | AstStmt::Deny(_)
        | AstStmt::Grant(_)
        | AstStmt::MssqlSetuser(_)
        | AstStmt::PgAlterDefaultPrivileges(_)
        | AstStmt::Revoke(_) => Shape::Plain(TxClass::Access),
        AstStmt::Call { .. } | AstStmt::DoBlock(_) => Shape::Plain(TxClass::Invokes),
        // Statements that run a body: a call, dynamic SQL, a prepared statement.
        AstStmt::ExecuteImmediate { .. }
        | AstStmt::ExecuteImmediateFrom(_)
        | AstStmt::MssqlExec(_)
        | AstStmt::PgExecute(_) => Shape::Plain(TxClass::Runs),
        // Whether a session setting commits is not known.
        AstStmt::AlterSession(s) => match abort_on_error(s) {
            Some(setting) => Shape::Setting(TxClass::Unknown, setting),
            None => Shape::Plain(TxClass::Unknown),
        },
        AstStmt::PgDiscard(d) => Shape::Plain(match d.target {
            AstDiscardTarget::All => TxClass::Alone,
            AstDiscardTarget::Plans | AstDiscardTarget::Sequences | AstDiscardTarget::Temporary => {
                TxClass::Unknown
            }
        }),
        // Text not read changes nothing: part of the transaction.
        AstStmt::ClauseFragment { .. }
        | AstStmt::Error { .. }
        | AstStmt::JinjaConditionalStmt(_)
        | AstStmt::JinjaPlaceholder { .. }
        | AstStmt::OpaqueContent { .. } => Shape::Plain(TxClass::Data),
        // Session and server settings, maintenance and client commands: whether they commit is not known.
        AstStmt::AnalyzeStmt(_)
        | AstStmt::UpdateStatistics(_)
        | AstStmt::CacheTable(_)
        | AstStmt::DbxCommand(_)
        | AstStmt::MssqlBackup(_)
        | AstStmt::MssqlDbcc(_)
        | AstStmt::MssqlKeyBackup(_)
        | AstStmt::MssqlRestore(_)
        | AstStmt::MssqlServerCommand { .. }
        | AstStmt::MysqlAdmin(_)
        | AstStmt::MysqlSet(_)
        | AstStmt::MysqlUnlockTables(_)
        | AstStmt::Optimize(_)
        | AstStmt::PgCluster(_)
        | AstStmt::PgLockTable(_)
        | AstStmt::PsqlGexec(_)
        | AstStmt::Reconfigure { .. }
        | AstStmt::Refresh(_)
        | AstStmt::Reindex(_)
        | AstStmt::RepairTable(_)
        | AstStmt::Restore(_)
        | AstStmt::SqlcmdCommand { .. }
        | AstStmt::StageFileCommand(_)
        | AstStmt::UncacheTable(_)
        | AstStmt::Vacuum(_) => Shape::Plain(TxClass::Unknown),
        // Queries, writes and scripting statements: part of the transaction.
        AstStmt::Assign { .. }
        | AstStmt::Async { .. }
        | AstStmt::Await { .. }
        | AstStmt::BqAssert(_)
        | AstStmt::BqExportData(_)
        | AstStmt::BqExportModel(_)
        | AstStmt::BqLoadData(_)
        | AstStmt::Cancel { .. }
        | AstStmt::CloseCursor { .. }
        | AstStmt::CopyIntoLocation { .. }
        | AstStmt::CopyIntoTable { .. }
        | AstStmt::Declare { .. }
        | AstStmt::DeclareCondition { .. }
        | AstStmt::DeclareCursor { .. }
        | AstStmt::DeclareTable { .. }
        | AstStmt::Delete(_)
        | AstStmt::Describe(_)
        | AstStmt::DescribeHistory(_)
        | AstStmt::ExecuteTask(_)
        | AstStmt::Explain(_)
        | AstStmt::FetchCursor { .. }
        | AstStmt::GetDiagnostics { .. }
        | AstStmt::Insert(_)
        | AstStmt::Let { .. }
        | AstStmt::LetCursor { .. }
        | AstStmt::Merge(_)
        | AstStmt::MssqlBulkInsert(_)
        | AstStmt::MssqlExecuteAs(_)
        | AstStmt::MssqlPrint(_)
        | AstStmt::MssqlRevert { .. }
        | AstStmt::MssqlWaitfor(_)
        | AstStmt::MssqlReceive(_)
        | AstStmt::MultiInsert(_)
        | AstStmt::MysqlDo(_)
        | AstStmt::Null { .. }
        | AstStmt::OpenCursor { .. }
        | AstStmt::Perform(_)
        | AstStmt::PgCopy(_)
        | AstStmt::PgDeallocate(_)
        | AstStmt::PgListen(_)
        | AstStmt::PgNotify(_)
        | AstStmt::PgSet(_)
        | AstStmt::PgUnlisten(_)
        | AstStmt::PipeChain { .. }
        | AstStmt::PipeQuery(_)
        | AstStmt::RedshiftCopy { .. }
        | AstStmt::ReplaceInto(_)
        | AstStmt::Select(_)
        | AstStmt::SetSelect(_)
        | AstStmt::SetVariable { .. }
        | AstStmt::Show(_)
        | AstStmt::Unload { .. }
        | AstStmt::Update(_)
        | AstStmt::Use(_)
        | AstStmt::ValuesQuery(_) => Shape::Plain(TxClass::Data),
    }
}

impl<'a> Shape<'a> {
    /// The name of a `GOTO` label.
    fn label(&self) -> Option<Span> {
        match self {
            Shape::Label(name) => Some(*name),
            Shape::Plain(_)
            | Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::BatchEnd
            | Shape::Transaction(_)
            | Shape::Prepare
            | Shape::Setting(..) => None,
        }
    }

    /// A `DECLARE … HANDLER`.
    fn handler(&self) -> Option<&'a AstDeclareHandlerStmt> {
        match self {
            Shape::DeclareHandler(handler) => Some(handler),
            Shape::Plain(_)
            | Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::BatchEnd
            | Shape::Transaction(_)
            | Shape::Prepare
            | Shape::Setting(..) => None,
        }
    }

    /// T-SQL `GO`.
    fn ends_batch(&self) -> bool {
        match self {
            Shape::BatchEnd => true,
            Shape::Plain(_)
            | Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::Transaction(_)
            | Shape::Prepare
            | Shape::Setting(..) => false,
        }
    }

    /// A procedure's definition.
    pub(super) fn procedure(&self) -> Option<&'a AstCreateProcedureStmt> {
        match self {
            Shape::Procedure(procedure) => Some(procedure),
            Shape::Plain(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::BatchEnd
            | Shape::Transaction(_)
            | Shape::Prepare
            | Shape::Setting(..) => None,
        }
    }

    /// `CALL` or `DO`.
    pub(super) fn invokes(&self) -> bool {
        match self {
            Shape::Plain(class) | Shape::Setting(class, _) => match class {
                TxClass::Invokes => true,
                TxClass::Definition
                | TxClass::Temporary
                | TxClass::Truncate
                | TxClass::Access
                | TxClass::Runs
                | TxClass::Unknown
                | TxClass::Data
                | TxClass::Alone => false,
            },
            Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::BatchEnd
            | Shape::Transaction(_)
            | Shape::Prepare => false,
        }
    }

    /// The abort setting the statement gives.
    fn setting(&self) -> Option<AbortSetting> {
        match self {
            Shape::Setting(_, setting) => Some(*setting),
            Shape::Plain(_)
            | Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::BatchEnd
            | Shape::Transaction(_)
            | Shape::Prepare => None,
        }
    }
}

/// What an `ALTER SESSION` sets `TRANSACTION_ABORT_ON_ERROR` to, where it
/// names it: `UNSET` gives back the user's or the account's value, not
/// known here; a value other than `TRUE` or `FALSE` is not known.
fn abort_on_error(s: &AstAlterSession) -> Option<AbortSetting> {
    match &s.action {
        AstAlterSessionAction::Set { params, .. } => params
            .iter()
            .filter_map(|p| match p.parameter {
                AstSessionParameter::TransactionAbortOnError => Some(match p.value_kind {
                    AstSettingValueKind::Boolean(true) => AbortSetting::On,
                    AstSettingValueKind::Boolean(false) => AbortSetting::Off,
                    AstSettingValueKind::String
                    | AstSettingValueKind::Number
                    | AstSettingValueKind::Null
                    | AstSettingValueKind::Name
                    | AstSettingValueKind::List
                    | AstSettingValueKind::Other => AbortSetting::NotKnown,
                }),
                AstSessionParameter::Other => None,
            })
            .reduce(AbortSetting::join),
        AstAlterSessionAction::Unset { params, .. } => params
            .iter()
            .filter_map(|p| match p.parameter {
                AstSessionParameter::TransactionAbortOnError => Some(AbortSetting::NotKnown),
                AstSessionParameter::Other => None,
            })
            .reduce(AbortSetting::join),
    }
}

fn is_xact_abort(kind: AstMssqlSetOptionKind) -> bool {
    match kind {
        AstMssqlSetOptionKind::XactAbort => true,
        AstMssqlSetOptionKind::IdentityInsert
        | AstMssqlSetOptionKind::NoCount
        | AstMssqlSetOptionKind::AnsiNulls
        | AstMssqlSetOptionKind::QuotedIdentifier
        | AstMssqlSetOptionKind::ArithAbort
        | AstMssqlSetOptionKind::ConcatNullYieldsNull
        | AstMssqlSetOptionKind::LockTimeout
        | AstMssqlSetOptionKind::DeadlockPriority
        | AstMssqlSetOptionKind::RowCount
        | AstMssqlSetOptionKind::TransactionIsolationLevel
        | AstMssqlSetOptionKind::Other => false,
    }
}

/// Whether a procedure's options keep it from ending a transaction, in its
/// body and in every routine it calls: PostgreSQL, "If a `SET` clause is
/// attached to a procedure, then that procedure cannot execute transaction
/// control statements", and the same for `SECURITY DEFINER`; Redshift, "If
/// the stored procedure is created with `SET config` options, it can't issue
/// a COMMIT, ROLLBACK, or TRUNCATE statement".
pub(super) fn atomic(procedure: &AstCreateProcedureStmt, rule: AtomicRoutines) -> Fails {
    let mut set = procedure.search_path.is_some();
    let mut definer = false;
    for c in &procedure.characteristics {
        match c.kind {
            AstRoutineCharacteristicKind::Setting { .. } => set = true,
            AstRoutineCharacteristicKind::Security { mode, .. } => match mode {
                ExecuteAsMode::Owner => definer = true,
                ExecuteAsMode::Caller
                | ExecuteAsMode::RestrictedCaller
                | ExecuteAsMode::Creator
                | ExecuteAsMode::User { .. } => {}
            },
            AstRoutineCharacteristicKind::Nonatomic
            | AstRoutineCharacteristicKind::Comment { .. }
            | AstRoutineCharacteristicKind::Language(_)
            | AstRoutineCharacteristicKind::Deterministic
            | AstRoutineCharacteristicKind::NotDeterministic
            | AstRoutineCharacteristicKind::ContainsSql
            | AstRoutineCharacteristicKind::NoSql
            | AstRoutineCharacteristicKind::ReadsSqlData
            | AstRoutineCharacteristicKind::ModifiesSqlData
            | AstRoutineCharacteristicKind::Volatility(_)
            | AstRoutineCharacteristicKind::Leakproof
            | AstRoutineCharacteristicKind::NotLeakproof
            | AstRoutineCharacteristicKind::NullInput(_)
            | AstRoutineCharacteristicKind::Parallel(_)
            | AstRoutineCharacteristicKind::Cost { .. }
            | AstRoutineCharacteristicKind::Rows { .. }
            | AstRoutineCharacteristicKind::Support { .. }
            | AstRoutineCharacteristicKind::Window
            | AstRoutineCharacteristicKind::Transform { .. }
            | AstRoutineCharacteristicKind::Reset { .. }
            | AstRoutineCharacteristicKind::DefaultCollation { .. }
            | AstRoutineCharacteristicKind::CopyGrants
            | AstRoutineCharacteristicKind::Memoizable
            | AstRoutineCharacteristicKind::Property { .. }
            | AstRoutineCharacteristicKind::Secrets { .. }
            | AstRoutineCharacteristicKind::Credentials { .. }
            | AstRoutineCharacteristicKind::Environment { .. }
            | AstRoutineCharacteristicKind::ParameterStylePandas
            | AstRoutineCharacteristicKind::Options { .. }
            | AstRoutineCharacteristicKind::WithConnection { .. }
            | AstRoutineCharacteristicKind::Order { .. }
            | AstRoutineCharacteristicKind::Encryption
            | AstRoutineCharacteristicKind::Recompile
            | AstRoutineCharacteristicKind::SchemaBinding
            | AstRoutineCharacteristicKind::NativeCompilation
            | AstRoutineCharacteristicKind::Inline { .. }
            | AstRoutineCharacteristicKind::ForReplication => {}
        }
    }
    match rule {
        AtomicRoutines::SetOrSecurityDefiner if set || definer => Fails::Surely,
        AtomicRoutines::SetOptions if set => Fails::Surely,
        AtomicRoutines::NotStated if set || definer => Fails::Maybe,
        AtomicRoutines::SetOrSecurityDefiner
        | AtomicRoutines::SetOptions
        | AtomicRoutines::NotStated => Fails::No,
    }
}

/// Whether a procedure's characteristics make it `NONATOMIC`.
pub(super) fn nonatomic(procedure: &AstCreateProcedureStmt) -> bool {
    procedure.characteristics.iter().any(|c| match c.kind {
        AstRoutineCharacteristicKind::Nonatomic => true,
        AstRoutineCharacteristicKind::Security { .. }
        | AstRoutineCharacteristicKind::Comment { .. }
        | AstRoutineCharacteristicKind::Language(_)
        | AstRoutineCharacteristicKind::Deterministic
        | AstRoutineCharacteristicKind::NotDeterministic
        | AstRoutineCharacteristicKind::ContainsSql
        | AstRoutineCharacteristicKind::NoSql
        | AstRoutineCharacteristicKind::ReadsSqlData
        | AstRoutineCharacteristicKind::ModifiesSqlData
        | AstRoutineCharacteristicKind::Volatility(_)
        | AstRoutineCharacteristicKind::Leakproof
        | AstRoutineCharacteristicKind::NotLeakproof
        | AstRoutineCharacteristicKind::NullInput(_)
        | AstRoutineCharacteristicKind::Parallel(_)
        | AstRoutineCharacteristicKind::Cost { .. }
        | AstRoutineCharacteristicKind::Rows { .. }
        | AstRoutineCharacteristicKind::Support { .. }
        | AstRoutineCharacteristicKind::Window
        | AstRoutineCharacteristicKind::Transform { .. }
        | AstRoutineCharacteristicKind::Setting { .. }
        | AstRoutineCharacteristicKind::Reset { .. }
        | AstRoutineCharacteristicKind::DefaultCollation { .. }
        | AstRoutineCharacteristicKind::CopyGrants
        | AstRoutineCharacteristicKind::Memoizable
        | AstRoutineCharacteristicKind::Property { .. }
        | AstRoutineCharacteristicKind::Secrets { .. }
        | AstRoutineCharacteristicKind::Credentials { .. }
        | AstRoutineCharacteristicKind::Environment { .. }
        | AstRoutineCharacteristicKind::ParameterStylePandas
        | AstRoutineCharacteristicKind::Options { .. }
        | AstRoutineCharacteristicKind::WithConnection { .. }
        | AstRoutineCharacteristicKind::Order { .. }
        | AstRoutineCharacteristicKind::Encryption
        | AstRoutineCharacteristicKind::Recompile
        | AstRoutineCharacteristicKind::SchemaBinding
        | AstRoutineCharacteristicKind::NativeCompilation
        | AstRoutineCharacteristicKind::Inline { .. }
        | AstRoutineCharacteristicKind::ForReplication => false,
    })
}

/// A statement's bodies by role, and its nested values.
pub(super) struct Held {
    pub(super) bodies: Vec<(BodyRole, Vec<usize>)>,
    pub(super) values: Vec<usize>,
}

pub(super) fn held(table: &FlatTable<'_>, at: usize) -> Option<Held> {
    let mut out = Held {
        bodies: Vec::new(),
        values: Vec::new(),
    };
    for child in children(table, at)? {
        match child.kind {
            ChildKind::Body(role) => out.bodies.push((role, child.stmts)),
            ChildKind::Value => out.values.extend(child.stmts),
        }
    }
    Some(out)
}

/// The statements of `holder`'s bodies of `role`.
pub(super) fn bodies_of(held: &Held, role: BodyRole) -> Vec<usize> {
    held.bodies
        .iter()
        .filter(|(r, _)| *r == role)
        .flat_map(|(_, stmts)| stmts.iter().copied())
        .collect()
}

/// Walks one domain over a script and the contexts it opens.
pub(crate) struct Walker<'a, D: ScriptDomain> {
    pub(super) domain: &'a mut D,
    pub(super) flow: ScriptFlow,
    pub(super) tree: &'a mut ContextTree,
    earlier: &'a [&'a dyn Any],
    pub(super) log: RefCell<im::OrdSet<(usize, Position)>>,
    pub(super) records: PathStates<D::State>,
    pub(super) exhausted: bool,
    /// Work spent since the last step was transferred: comparisons of
    /// transactions and the rollbacks an error's readings take.
    spent: Cell<u64>,
    /// Past the budget, transactions were joined.
    widened: Cell<bool>,
    /// Regions around the current step in a measuring pass.
    pub(super) measuring: u32,
    round: u32,
    pub(super) memo: Memo<D::State>,
    pub(super) root: Option<Rc<Source<'a>>>,
    /// The undoing blocks open around the current step, over every context.
    pub(super) blocks: u32,
    /// The bodies whose walks are open, outermost first: a call of one of
    /// them is a cycle ([`super::contexts::ChainLink`]).
    pub(super) chain: Vec<super::contexts::ChainLink<D::State>>,
}

impl<'a, D: ScriptDomain> Walker<'a, D> {
    pub(super) fn new(
        domain: &'a mut D,
        dialect: &'a dyn Dialect,
        tree: &'a mut ContextTree,
        earlier: &'a [&'a dyn Any],
    ) -> Self {
        Walker {
            domain,
            flow: dialect.script_flow(),
            tree,
            earlier,
            log: RefCell::new(im::OrdSet::new()),
            records: PathStates::new(),
            exhausted: false,
            spent: Cell::new(0),
            widened: Cell::new(false),
            measuring: 0,
            round: 0,
            memo: Memo::default(),
            root: None,
            blocks: 0,
            chain: Vec::new(),
        }
    }

    /// The run's records.
    pub(super) fn run(mut self, script: &'a Script<'a>) -> PathStates<D::State> {
        let root = Rc::new(Source {
            table: FlatTable::new(&script.ast.stmts),
            text: script.text,
            of: super::TextOf::Script,
        });
        self.root = Some(Rc::clone(&root));
        let state = self.domain.entry(&Carried { script });
        let abort = match self.flow.error_in_transaction {
            // "OFF is the default setting in a T-SQL statement".
            ErrorInTransaction::XactAbort => AbortSetting::Off,
            // The account or the user may have set it.
            ErrorInTransaction::TransactionAbortOnError => AbortSetting::NotKnown,
            // Read by neither.
            ErrorInTransaction::Aborted | ErrorInTransaction::NotStated => AbortSetting::Off,
        };
        let flow = Flow {
            state,
            tx: vec![TxPath::outside(0)],
            assumed: false,
            abort,
        };
        let mut frame = Frame::new(ContextId::ROOT, true, &root, 0..root.table.len(), false);
        frame.targets.push(Target::Batch { exits: None });
        let tops = root.table.roots().to_vec();
        let end = self.walk_list(&mut frame, &root, &tops, flow, ListKind::Top);
        let batch = match frame.targets.pop() {
            Some(Target::Batch { exits }) => exits,
            Some(
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Handler { .. }
                | Target::Top { .. },
            )
            | None => None,
        };
        // A raise no handler catches in the script ends the run: none is
        // left in `frame.raised`.
        let completed = self.join(Some(end), batch);
        let completed = self.join(completed, frame.returns.take());
        self.records.completed = completed.map(|f| f.state);
        // What was spent after the last step: the walk is incomplete only
        // where it joined transactions for it.
        self.tree.work = self.tree.work.saturating_add(self.spent.take());
        if self.widened.get() {
            self.records.incomplete = true;
        }
        if self.domain.carries_routines() {
            self.records.routine_effects = self.routine_effects();
        }
        self.records
    }

    // ---- work budget ------------------------------------------------------

    /// Counts `steps` and the work spent since against the budget; past it,
    /// the walk is incomplete.
    fn charge(&mut self, steps: u64) {
        let spent = self.spent.take();
        self.tree.work = self.tree.work.saturating_add(steps).saturating_add(spent);
        if self.tree.work > WORK_BUDGET && !self.exhausted {
            self.exhausted = true;
            self.records.incomplete = true;
        }
    }

    /// Spends `units` of the budget on bookkeeping, counted at the next
    /// step.
    pub(super) fn spend(&self, units: u64) {
        self.spent.set(self.spent.get().saturating_add(units));
    }

    /// Whether the budget is spent, what is not yet counted included.
    pub(super) fn past_budget(&self) -> bool {
        self.exhausted || self.tree.work.saturating_add(self.spent.get()) > WORK_BUDGET
    }

    // ---- flows ------------------------------------------------------------

    pub(super) fn join(
        &self,
        a: Option<Flow<D::State>>,
        b: Option<Flow<D::State>>,
    ) -> Option<Flow<D::State>> {
        match (a, b) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(match (a.assumed, b.assumed) {
                // An assumed state never joins a live one.
                (false, true) => a,
                (true, false) => b,
                (false, false) | (true, true) => Flow {
                    state: self.domain.join(&a.state, &b.state),
                    tx: self.join_tx(a.tx, b.tx),
                    assumed: a.assumed,
                    abort: a.abort.join(b.abort),
                },
            }),
        }
    }

    pub(super) fn join2(&self, a: Flow<D::State>, b: Option<Flow<D::State>>) -> Flow<D::State> {
        match self.join(Some(a.clone()), b) {
            Some(joined) => joined,
            None => a,
        }
    }

    /// Whether two paths are in the same transaction.
    fn same_path(&self, a: &TxPath<D::State>, b: &TxPath<D::State>) -> bool {
        let own = match (&a.own, &b.own) {
            (Own::Outside, Own::Outside) => true,
            (
                Own::Open {
                    start: a,
                    depth: da,
                    savepoints: sa,
                    loose: la,
                },
                Own::Open {
                    start: b,
                    depth: db,
                    savepoints: sb,
                    loose: lb,
                },
            ) => {
                da == db
                    && la == lb
                    && sa.len() == sb.len()
                    && self.domain.same(a, b)
                    && sa
                        .iter()
                        .zip(sb)
                        .all(|((na, xa), (nb, xb))| na == nb && self.domain.same(xa, xb))
            }
            (Own::Outside, Own::Open { .. }) | (Own::Open { .. }, Own::Outside) => false,
        };
        own && a.chained == b.chained
            && a.scope == b.scope
            && match (&a.entered, &b.entered) {
                (None, None) => true,
                (Some(x), Some(y)) => self.domain.same(x, y),
                (None, Some(_)) | (Some(_), None) => false,
            }
            && match (&a.outer, &b.outer) {
                (None, None) => true,
                (Some(x), Some(y)) => self.same_path(x, y),
                (None, Some(_)) | (Some(_), None) => false,
            }
    }

    /// The transactions of either flow's paths, each once. Past the budget,
    /// paths that differ only in their states join into one.
    pub(super) fn join_tx(&self, mut a: Tx<D::State>, b: Tx<D::State>) -> Tx<D::State> {
        for path in b {
            self.spend(a.len() as u64);
            if a.iter().any(|known| self.same_path(known, &path)) {
                continue;
            }
            if self.past_budget() {
                let widened = a
                    .iter()
                    .enumerate()
                    .find_map(|(at, known)| Some((at, self.widened_path(known, &path)?)));
                if let Some((at, widened)) = widened {
                    a[at] = widened;
                    self.widened.set(true);
                    continue;
                }
            }
            a.push(path);
        }
        a
    }

    /// Two paths that differ at most in their states, as one: each start,
    /// savepoint and entry state joined, a rollback to which holds each
    /// rollback to either. `None` where they differ otherwise.
    fn widened_path(&self, a: &TxPath<D::State>, b: &TxPath<D::State>) -> Option<TxPath<D::State>> {
        if !self.alike(a, b) {
            return None;
        }
        let own = match (&a.own, &b.own) {
            (
                Own::Open {
                    start: xa,
                    depth,
                    savepoints: sa,
                    loose,
                },
                Own::Open {
                    start: xb,
                    savepoints: sb,
                    ..
                },
            ) => Own::Open {
                start: self.domain.join(xa, xb),
                depth: *depth,
                savepoints: sa
                    .iter()
                    .zip(sb)
                    .map(|((mark, x), (_, y))| (mark.clone(), self.domain.join(x, y)))
                    .collect(),
                loose: *loose,
            },
            (Own::Outside, Own::Outside) => Own::Outside,
            (Own::Outside, Own::Open { .. }) | (Own::Open { .. }, Own::Outside) => return None,
        };
        let entered = match (&a.entered, &b.entered) {
            (None, None) => None,
            (Some(x), Some(y)) => Some(self.domain.join(x, y)),
            (Some(_), None) | (None, Some(_)) => return None,
        };
        let outer = match (&a.outer, &b.outer) {
            (None, None) => None,
            (Some(x), Some(y)) => Some(Box::new(self.widened_path(x, y)?)),
            (Some(_), None) | (None, Some(_)) => return None,
        };
        Some(TxPath {
            own,
            outer,
            chained: a.chained,
            scope: a.scope,
            entered,
        })
    }

    /// Whether two paths differ at most in their states, checked before any
    /// state is joined.
    fn alike(&self, a: &TxPath<D::State>, b: &TxPath<D::State>) -> bool {
        let own = match (&a.own, &b.own) {
            (Own::Outside, Own::Outside) => true,
            (
                Own::Open {
                    depth: da,
                    savepoints: sa,
                    loose: la,
                    ..
                },
                Own::Open {
                    depth: db,
                    savepoints: sb,
                    loose: lb,
                    ..
                },
            ) => {
                da == db
                    && la == lb
                    && sa.len() == sb.len()
                    && sa.iter().zip(sb).all(|(x, y)| x.0 == y.0)
            }
            (Own::Outside, Own::Open { .. }) | (Own::Open { .. }, Own::Outside) => false,
        };
        own && a.chained == b.chained
            && a.scope == b.scope
            && a.entered.is_some() == b.entered.is_some()
            && match (&a.outer, &b.outer) {
                (None, None) => true,
                (Some(x), Some(y)) => self.alike(x, y),
                (None, Some(_)) | (Some(_), None) => false,
            }
    }

    /// `previous` widened by `next`: the paths of each merged where they are
    /// alike in all but their states, depth and savepoints, each merged path
    /// of `next` widening the one of `previous` (its states by the domain's
    /// `widen`, its depth and savepoints loose where they differ). Such kinds
    /// of path are finitely many, a merged path's depth only falls, and its
    /// marks are the script's names and blocks, so the chain of widened
    /// transactions settles where the domain's states do.
    fn widen_tx(&self, previous: &Tx<D::State>, next: Tx<D::State>) -> Tx<D::State> {
        let join = |a: &D::State, b: &D::State| self.domain.join(a, b);
        let widen = |a: &D::State, b: &D::State| self.domain.widen(a, b.clone());
        let mut out = self.kin_merged(previous.iter().cloned(), &join);
        for path in self.kin_merged(next.into_iter(), &join) {
            self.merge_into(&mut out, path, &widen);
        }
        out
    }

    /// `path` merged into the one of `paths` it is kin to by `combine`, or
    /// added.
    fn merge_into(
        &self,
        paths: &mut Tx<D::State>,
        path: TxPath<D::State>,
        combine: &Combine<'_, D::State>,
    ) {
        self.spend(paths.len() as u64);
        let found = paths
            .iter()
            .enumerate()
            .find_map(|(at, known)| Some((at, merged(known, &path, combine)?)));
        match found {
            Some((at, one)) => paths[at] = one,
            None => paths.push(path),
        }
    }

    /// `paths` with each set of kin merged into one by `combine`.
    fn kin_merged(
        &self,
        paths: impl Iterator<Item = TxPath<D::State>>,
        combine: &Combine<'_, D::State>,
    ) -> Tx<D::State> {
        let mut out: Tx<D::State> = Vec::new();
        for path in paths {
            self.merge_into(&mut out, path, combine);
        }
        out
    }

    pub(super) fn same_tx(&self, a: &Tx<D::State>, b: &Tx<D::State>) -> bool {
        a.iter().all(|p| b.iter().any(|q| self.same_path(p, q)))
            && b.iter().all(|q| a.iter().any(|p| self.same_path(p, q)))
    }

    pub(super) fn same(&self, a: &Flow<D::State>, b: &Flow<D::State>) -> bool {
        a.assumed == b.assumed
            && a.abort == b.abort
            && self.domain.same(&a.state, &b.state)
            && self.same_tx(&a.tx, &b.tx)
    }

    fn same_opt(&self, a: &Option<Flow<D::State>>, b: &Option<Flow<D::State>>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => self.same(a, b),
            (None, Some(_)) | (Some(_), None) => false,
        }
    }

    fn widen(&self, previous: &Flow<D::State>, next: Flow<D::State>) -> Flow<D::State> {
        let tx = self.widen_tx(&previous.tx, next.tx);
        Flow {
            state: self.domain.widen(&previous.state, next.state),
            tx,
            assumed: next.assumed && previous.assumed,
            abort: previous.abort.join(next.abort),
        }
    }

    fn widen_opt(
        &self,
        previous: Option<Flow<D::State>>,
        next: Option<Flow<D::State>>,
    ) -> Option<Flow<D::State>> {
        match (previous, next) {
            (Some(previous), Some(next)) => Some(self.widen(&previous, next)),
            (None, x) | (x, None) => x,
        }
    }

    fn round(&self) -> Round {
        if self.measuring > 0 {
            Round::Measuring(self.round)
        } else {
            Round::Settled
        }
    }

    /// A state a step may fail at: each reading of what the failure leaves
    /// of the open transaction joins the handlers' starts, here or in a
    /// caller.
    pub(super) fn failing(&self, f: &mut Frame<D::State>, at: &Flow<D::State>) {
        // In the script with no handler open, the failure ends the run.
        if self.stops(f) {
            return;
        }
        for flow in self.erred(f, at.clone(), Raised::Failure, true) {
            self.trace(f, &flow);
        }
    }

    /// Whether a failure here stops its path: in the script, or in a body
    /// whose failures reach no caller, with no handler open.
    fn stops(&self, f: &Frame<D::State>) -> bool {
        (f.root || !f.reaches_caller) && !self.handled(f)
    }

    /// A state a body opened at the statement in `f` may fail at, as the
    /// caller takes it: an open handler starts from it. In the script with
    /// none open, the failure ends the run. Every other path reads the
    /// statement as run.
    pub(super) fn failed_at(&self, f: &mut Frame<D::State>, at: Flow<D::State>) {
        if !self.stops(f) {
            self.trace(f, &at);
        }
    }

    /// Joins `at`, a state an error is raised from, into every open
    /// handler's start and the context's states for its caller's handler.
    pub(super) fn trace(&self, f: &mut Frame<D::State>, at: &Flow<D::State>) {
        let mut traces = Vec::new();
        for target in f.targets.iter_mut() {
            match target {
                Target::Handler { trace, undo } => traces.push((trace, undo.as_ref())),
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Top { .. }
                | Target::Batch { .. } => {}
            }
        }
        for (trace, undo) in traces {
            match undo {
                Some(undo) => {
                    for failed in self.undone(undo, at) {
                        self.group(trace, failed);
                    }
                }
                None => self.group(trace, at.clone()),
            }
        }
        if !f.root && f.reaches_caller {
            self.group(&mut f.prefixes, at.clone());
        }
    }

    /// `at` as a handler that undoes its block finds it, one flow per path.
    /// A path still in the transaction the block began in is rolled back to
    /// the block's start. One whose transaction ended since (an error or a
    /// callee's raise rolled it back, or the body ended it) holds nothing of
    /// that start to go back to: it stays as it is. One that began the block
    /// in no transaction cannot be told from that: both. A path a widening
    /// merged may hold the start, in one scope or another, or none: each.
    /// Where the dialect does not state that the block undoes them, `at` as
    /// it is too.
    fn undone(&self, undo: &Undo<D::State>, at: &Flow<D::State>) -> Vec<Flow<D::State>> {
        let mut out = Vec::new();
        if undo.keeps {
            self.group(&mut out, at.clone());
        }
        for path in &at.tx {
            self.spend(1);
            let found = path.block_starts(undo.level);
            let mut states: Vec<D::State> = found
                .starts
                .iter()
                .map(|start| self.domain.rolled_back(start, &at.state))
                .collect();
            if found.none {
                states.push(at.state.clone());
                if undo.bare {
                    states.push(self.domain.rolled_back(&undo.start, &at.state));
                }
            }
            let state = self
                .join_states(&states)
                .unwrap_or_else(|| at.state.clone());
            self.group(
                &mut out,
                Flow {
                    state,
                    tx: vec![path.clone()],
                    assumed: at.assumed,
                    abort: at.abort,
                },
            );
        }
        out
    }

    /// `flow` with the starts of the undoing blocks at `level` and deeper
    /// dropped from its paths.
    pub(super) fn unmarked(&self, mut flow: Flow<D::State>, level: u32) -> Flow<D::State> {
        for path in &mut flow.tx {
            path.unmark_blocks(level);
        }
        flow.tx = self.join_tx(Vec::new(), flow.tx);
        flow
    }

    /// Joins `flow` into the flow of `groups` in the same transactions, under
    /// the same setting and as live or assumed, or adds it as a group of its
    /// own: states join only where their transactions and the setting an
    /// error is read under agree. Past the budget, it joins the first group
    /// as live or assumed, transactions, setting and all.
    pub(super) fn group(&self, groups: &mut Vec<Flow<D::State>>, flow: Flow<D::State>) {
        self.spend(groups.len() as u64);
        let past = self.past_budget();
        match groups.iter_mut().find(|g| {
            g.assumed == flow.assumed
                && (past || (g.abort == flow.abort && self.same_tx(&g.tx, &flow.tx)))
        }) {
            Some(g) => {
                g.state = self.domain.join(&g.state, &flow.state);
                g.abort = g.abort.join(flow.abort);
                if past && !self.same_tx(&g.tx, &flow.tx) {
                    self.widened.set(true);
                    let tx = std::mem::take(&mut g.tx);
                    g.tx = self.join_tx(tx, flow.tx);
                }
            }
            None => groups.push(flow),
        }
    }

    /// The groups a path reaches: the live ones where any is live.
    pub(super) fn reached(&self, groups: Vec<Flow<D::State>>) -> Vec<Flow<D::State>> {
        if groups.iter().any(|g| !g.assumed) {
            groups.into_iter().filter(|g| !g.assumed).collect()
        } else {
            groups
        }
    }

    /// Records the state at `site`: where a settled pass reaches it more
    /// than once, the join.
    pub(super) fn record_site(&mut self, site: Site, state: D::State) {
        let domain = &self.domain;
        self.records
            .record_site(site, state, |old, now| domain.join(old, now));
    }

    /// Records a statement's states. A statement a settled pass reaches more
    /// than once (a handler run from each transaction its body may fail in)
    /// gets the join; a live record stands over an assumed one.
    pub(super) fn record(
        &mut self,
        at: Position,
        before: D::State,
        after: D::State,
        assumed: bool,
    ) {
        let recorded = super::Recorded {
            before,
            after,
            assumed,
        };
        let domain = &self.domain;
        self.records
            .record_statement(at, recorded, |old, now| match (old.assumed, now.assumed) {
                (false, true) => old,
                (true, false) => now,
                (false, false) | (true, true) => super::Recorded {
                    before: domain.join(&old.before, &now.before),
                    after: domain.join(&old.after, &now.after),
                    assumed: now.assumed,
                },
            });
    }

    // ---- steps ------------------------------------------------------------

    fn assume(
        &self,
        f: &Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        branch: &Branch<'_>,
        flow: &Flow<D::State>,
        holds: bool,
    ) -> Flow<D::State> {
        let Some(stmt) = src.table.stmt(index) else {
            return flow.clone();
        };
        let guard = Guard {
            at: Position {
                context: f.context,
                index,
            },
            stmt,
            condition: branch.condition,
            operand: branch.operand,
            text: src.text,
        };
        Flow {
            state: self.domain.assume(&flow.state, &guard, holds),
            tx: flow.tx.clone(),
            assumed: flow.assumed,
            abort: flow.abort,
        }
    }

    /// One step of the statement at `index`: the contexts it opens before,
    /// in place of and after its effect, and its effect.
    pub(super) fn step(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        phase: Phase,
        cur: &mut Flow<D::State>,
    ) {
        let Some(stmt) = src.table.stmt(index) else {
            return;
        };
        let at = Position {
            context: f.context,
            index,
        };
        self.failing(f, cur);
        let round = self.round();
        let requests = {
            let reads = Reads {
                earlier: self.earlier,
                log: &self.log,
            };
            let step = Step {
                stmt,
                phase,
                at,
                context: self.tree.info(at.context).and_then(|info| info.kind),
                round,
                past_budget: self.past_budget(),
                assumed: cur.assumed,
                text: src.text,
                text_of: src.of,
                transaction: transaction_at(&cur.tx),
                reads: &reads,
            };
            self.domain.contexts_at(&cur.state, &step)
        };
        for request in requests {
            self.tree.register(at, phase, request);
        }
        let opened = self.tree.at(at, phase);
        if opened.is_empty() {
            self.transfer(stmt, src, at, phase, cur);
            return;
        }
        // A settled pass may reach a site more than once (a handler run for
        // each transaction its body may fail in): its record joins them.
        if self.measuring == 0 {
            for site in opened.iter().map(|o| o.site) {
                self.record_site(site, cur.state.clone());
            }
        }
        // The state the statement began from, before its effect and the
        // contexts it opens.
        let began = cur.state.clone();
        let (mut before, mut instead, mut after) = (Vec::new(), Vec::new(), Vec::new());
        for o in opened {
            match o.timing {
                super::Timing::Before => before.push(o),
                super::Timing::InsteadOf => instead.push(o),
                super::Timing::After => after.push(o),
            }
        }
        *cur = self.open_all(f, src, index, &before, &began, cur.clone());
        if instead.is_empty() {
            self.transfer(stmt, src, at, phase, cur);
        } else {
            *cur = self.open_all(f, src, index, &instead, &began, cur.clone());
        }
        *cur = self.open_all(f, src, index, &after, &began, cur.clone());
    }

    fn transfer(
        &mut self,
        stmt: &AstStmt,
        src: &Source<'_>,
        at: Position,
        phase: Phase,
        cur: &mut Flow<D::State>,
    ) {
        self.charge(1);
        let reads = Reads {
            earlier: self.earlier,
            log: &self.log,
        };
        let step = Step {
            stmt,
            phase,
            at,
            context: self.tree.info(at.context).and_then(|info| info.kind),
            round: self.round(),
            past_budget: self.past_budget(),
            assumed: cur.assumed,
            text: src.text,
            text_of: src.of,
            transaction: transaction_at(&cur.tx),
            reads: &reads,
        };
        self.domain.transfer(&mut cur.state, &step);
    }

    /// The contexts `opened` at one step, in site order ([`SiteOrder`]):
    /// each site after the sites within it, sites within one site in every
    /// order, their ends joined. Those at one site are alternatives, each
    /// from the same state, and their ends join.
    fn open_all(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        opened: &[super::contexts::Opened],
        began: &D::State,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let mut sites: Vec<u32> = opened.iter().map(|o| o.site.ordinal).collect();
        sites.sort_unstable();
        sites.dedup();
        let at = Position {
            context: f.context,
            index,
        };
        // A site within one no context opens at runs among the outermost.
        let within = |this: &Self, ordinal: u32| {
            this.tree
                .order(Site { at, ordinal })
                .within
                .filter(|holder| sites.contains(holder))
        };
        let outermost: Vec<u32> = sites
            .iter()
            .copied()
            .filter(|&ordinal| within(self, ordinal).is_none())
            .collect();
        let children: HashMap<u32, Vec<u32>> =
            sites.iter().fold(HashMap::new(), |mut children, &ordinal| {
                if let Some(holder) = within(self, ordinal) {
                    children.entry(holder).or_default().push(ordinal);
                }
                children
            });
        let order = SiteForest {
            src,
            index,
            at,
            opened,
            began,
            children: &children,
        };
        self.run_sites(f, &order, &outermost, cur)
    }

    /// The sites `group`, siblings, in every order, their ends joined; past
    /// [`SIBLING_ORDERS`] siblings, each pass runs any one of them until the
    /// state settles, and the ends are each sibling run last from the
    /// settled state, never that state itself.
    fn run_sites(
        &mut self,
        f: &mut Frame<D::State>,
        forest: &SiteForest<'_, '_, D::State>,
        group: &[u32],
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        match group {
            [] => return cur,
            [one] => return self.run_site(f, forest, *one, cur),
            [_, _, ..] => {}
        }
        if group.len() > SIBLING_ORDERS {
            return self.fixpoint(f, cur, &mut |this, f, head| {
                let mut back = None;
                for &ordinal in group {
                    let end = this.run_site(f, forest, ordinal, head.clone());
                    back = this.join(back, Some(end));
                }
                let exits = back.clone().unwrap_or(head);
                (back, exits)
            });
        }
        let mut out = None;
        for order in orders(group) {
            let mut flow = cur.clone();
            for ordinal in order {
                flow = self.run_site(f, forest, ordinal, flow);
            }
            out = self.join(out, Some(flow));
        }
        out.unwrap_or(cur)
    }

    /// The site `ordinal`, each run after the sites within it, as often as
    /// it runs.
    fn run_site(
        &mut self,
        f: &mut Frame<D::State>,
        forest: &SiteForest<'_, '_, D::State>,
        ordinal: u32,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let site = Site {
            at: forest.at,
            ordinal,
        };
        match self.tree.order(site).runs {
            SiteRuns::Once => self.run_site_once(f, forest, ordinal, cur),
            SiteRuns::MayNotRun => {
                let ran = self.run_site_once(f, forest, ordinal, cur.clone());
                self.join2(cur, Some(ran))
            }
            // A loop at the site: zero or more runs.
            SiteRuns::PerRow => self.fixpoint(f, cur, &mut |this, f, head| {
                let end = this.run_site_once(f, forest, ordinal, head.clone());
                let exits = this.join2(head, Some(end.clone()));
                (Some(end), exits)
            }),
        }
    }

    /// One run of the site `ordinal`: the sites within it, then its own.
    fn run_site_once(
        &mut self,
        f: &mut Frame<D::State>,
        forest: &SiteForest<'_, '_, D::State>,
        ordinal: u32,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let inner = forest.children.get(&ordinal).cloned().unwrap_or_default();
        let cur = self.run_sites(f, forest, &inner, cur);
        self.open_site(f, forest, ordinal, cur)
    }

    /// One run of the site `ordinal`: its contexts, alternatives, each from
    /// `cur`, their ends joined.
    fn open_site(
        &mut self,
        f: &mut Frame<D::State>,
        forest: &SiteForest<'_, '_, D::State>,
        ordinal: u32,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let mut out = None;
        for o in forest.opened.iter().filter(|o| o.site.ordinal == ordinal) {
            let end =
                self.open_context(f, forest.src, forest.index, o.id, forest.began, cur.clone());
            out = self.join(out, Some(end));
        }
        out.unwrap_or(cur)
    }

    // ---- lists ------------------------------------------------------------

    /// The statements `list` in order from `entry`. In a context with
    /// `GOTO` labels, measuring passes take each backward `GOTO` whose label
    /// one of them holds back to it until the states it brings settle, and
    /// one more pass from the start, with those states at their labels, is
    /// the pass kept.
    pub(super) fn walk_list(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        list: &[usize],
        entry: Flow<D::State>,
        kind: ListKind,
    ) -> Flow<D::State> {
        // Only a list holding a label can take a jump back to it.
        let span = match (list.first(), list.last()) {
            (Some(&first), Some(&last)) => first..src.table.end(last),
            (None, _) | (_, None) => 0..0,
        };
        let keep = f.labels.values().any(|label| span.contains(label));
        let mut entries: Vec<Option<Entry<D::State>>> = vec![None; list.len()];
        if !keep {
            return self.walk_from(f, src, list, 0, entry, &mut entries, keep, kind);
        }
        // A jump into the list from before it reaches its label on every
        // walk of the list that passes the label.
        let into = self.pending_in(f, span);
        // What the batch's end received before the list: each pass starts
        // from it, so what a pass sends past a `GO` reaches no other pass.
        let batch = self.batch_slots(f);
        let holder = |label: usize| {
            list.iter()
                .position(|&s| s <= label && label < src.table.end(s))
        };
        let mut delivered: HashMap<usize, Flow<D::State>> = HashMap::new();
        let saved = self.round;
        let mut round = 0;
        self.measuring += 1;
        self.round = round;
        self.pend(f, into.iter().cloned());
        self.walk_from(f, src, list, 0, entry.clone(), &mut entries, keep, kind);
        loop {
            let widening = round + 1 >= ROUNDS || self.exhausted;
            let Some(from) = self.land(f, &holder, &mut delivered, widening) else {
                break;
            };
            if widening {
                break;
            }
            let Some((start, at_start)) = entries.get(from).cloned().flatten() else {
                break;
            };
            self.set_batch_slots(f, at_start);
            round += 1;
            self.round = round;
            let passed = |label: &usize| holder(*label).is_some_and(|k| k >= from);
            self.pend(f, into.iter().filter(|(label, _)| passed(label)).cloned());
            self.pend(
                f,
                delivered.iter().map(|(label, jump)| (*label, jump.clone())),
            );
            self.walk_from(f, src, list, from, start, &mut entries, keep, kind);
        }
        self.measuring -= 1;
        self.round = saved;
        // The settled pass, run again from the states at the labels widened
        // further while the jumps it takes back to them bring what they do
        // not hold.
        loop {
            self.pend(f, into.iter().cloned());
            self.pend(
                f,
                delivered.iter().map(|(label, jump)| (*label, jump.clone())),
            );
            self.set_batch_slots(f, batch.clone());
            let flow = self.walk_from(f, src, list, 0, entry.clone(), &mut entries, keep, kind);
            if self.land(f, &holder, &mut delivered, true).is_none() {
                return flow;
            }
        }
    }

    /// What the end of the batch `f` walks has received.
    fn batch_slots(&self, f: &Frame<D::State>) -> BatchSlots<D::State> {
        for target in &f.targets {
            match target {
                Target::Batch { exits } => return exits.clone(),
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Handler { .. }
                | Target::Top { .. } => {}
            }
        }
        None
    }

    fn set_batch_slots(&self, f: &mut Frame<D::State>, slots: BatchSlots<D::State>) {
        for target in f.targets.iter_mut() {
            match target {
                Target::Batch { exits } => {
                    *exits = slots;
                    return;
                }
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Handler { .. }
                | Target::Top { .. } => {}
            }
        }
    }

    fn walk_from(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        list: &[usize],
        from: usize,
        mut flow: Flow<D::State>,
        entries: &mut [Option<Entry<D::State>>],
        keep: bool,
        kind: ListKind,
    ) -> Flow<D::State> {
        for (k, &index) in list.iter().enumerate().skip(from) {
            if keep {
                let batch = self.batch_slots(f);
                if let Some(slot) = entries.get_mut(k) {
                    *slot = Some((flow.clone(), batch));
                }
            }
            match kind {
                ListKind::Top => {
                    f.targets.push(Target::Top { exits: None });
                    flow = self.walk_stmt(f, src, index, flow);
                    let exits = match f.targets.pop() {
                        Some(Target::Top { exits }) => exits,
                        Some(
                            Target::Loop { .. }
                            | Target::Block { .. }
                            | Target::Handler { .. }
                            | Target::Batch { .. },
                        )
                        | None => None,
                    };
                    flow = self.join2(flow, exits);
                }
                ListKind::Inner => flow = self.walk_stmt(f, src, index, flow),
            }
            for injection in &f.injections {
                if injection.from <= index && index < injection.to {
                    flow = self.join2(flow, Some(injection.flow.clone()));
                }
            }
        }
        flow
    }

    // ---- statements -------------------------------------------------------

    pub(super) fn walk_stmt(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        mut cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let Some(stmt) = src.table.stmt(index) else {
            return cur;
        };
        if let Some(jump) = f.pending.remove(&index) {
            cur = self.join2(cur, Some(jump));
        }
        let at = Position {
            context: f.context,
            index,
        };
        let recorded = (self.measuring == 0).then(|| (cur.state.clone(), cur.assumed));
        let shape = shape(stmt);
        // The paths a statement fails on, and the state it raises from: the
        // flow's as the statement began.
        let mut failed: Tx<D::State> = Vec::new();
        let mut raised_from: Option<D::State> = None;
        let began_assumed = cur.assumed;
        // The setting a failure is read under: a statement that fails sets
        // nothing, but statements it runs that the walk does not see may.
        let mut raise_abort = cur.abort;
        // A body nested deeper than the stack lets the analysis walk is not
        // read; nor one the flatten order did not descend into.
        let frame = crate::ir::lower::enter_nested();
        let held = match frame {
            Some(_) => held(&src.table, index),
            None => None,
        };
        let held = match held {
            Some(held) => held,
            None => {
                if !src.table.kids(index).is_empty() || !stmt.bodies().is_empty() {
                    self.records.incomplete = true;
                }
                Held {
                    bodies: Vec::new(),
                    values: Vec::new(),
                }
            }
        };
        let values_in_place = match shape {
            Shape::Prepare => false,
            Shape::Plain(_)
            | Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::BatchEnd
            | Shape::Transaction(_)
            | Shape::Setting(..) => true,
        };
        if values_in_place && !held.values.is_empty() {
            self.step(f, src, index, Phase::Values, &mut cur);
            for &value in &held.values {
                cur = self.walk_stmt(f, src, value, cur);
            }
        }
        cur = match &shape {
            Shape::Conditional(branches) => {
                self.step(f, src, index, Phase::Before, &mut cur);
                self.walk_conditional(f, src, index, branches, &held, cur)
            }
            Shape::Loop(l) => self.walk_loop(f, src, index, l, &held, cur),
            Shape::Block(block) => {
                self.step(f, src, index, Phase::Before, &mut cur);
                self.walk_block(f, src, block, &held, cur)
            }
            Shape::TryCatch => {
                self.step(f, src, index, Phase::Before, &mut cur);
                self.walk_try(f, src, &held, cur)
            }
            Shape::Transaction(change) => {
                let before = cur.state.clone();
                self.step(f, src, index, Phase::Before, &mut cur);
                let (after, failing) = self.transaction(f, src, *change, cur);
                failed = failing;
                raised_from = Some(before);
                after
            }
            Shape::Plain(class) | Shape::Setting(class, _) => {
                // A statement no rollback undoes, or one that may fail,
                // needs the state before it; whether a context opens at it
                // is known after its step.
                let needs_before = [false, true].into_iter().any(|opened| {
                    let effect = self.effect(*class, opened);
                    effect == InTransaction::OutsideIt || self.may_fail(effect, &cur.tx, f.locked)
                }) || cur.tx.iter().any(|path| refuses(*class, path));
                let before = needs_before.then(|| cur.state.clone());
                // It may run statements the walk does not see, and fail after
                // them: whether a context opens is known after its step.
                let began = (self.unseen_setting(*class, false, cur.abort) != cur.abort)
                    .then(|| cur.clone());
                self.step(f, src, index, Phase::Before, &mut cur);
                let opened = self.tree.opened_at(at);
                if let Some(began) = began {
                    let unseen = self.unseen_setting(*class, opened, began.abort);
                    if unseen != began.abort {
                        raise_abort = unseen;
                        self.failing(
                            f,
                            &Flow {
                                abort: unseen,
                                ..began
                            },
                        );
                    }
                }
                let effect = self.effect(*class, opened);
                let (tx, refused) = self.refused(*class, std::mem::take(&mut cur.tx));
                let (next, mut failing) = self.commits(
                    effect,
                    tx,
                    f.locked,
                    before.as_ref().unwrap_or(&cur.state),
                    &cur.state,
                );
                failing.extend(refused);
                cur = self.going_on(cur, next, &failing);
                cur.abort = match shape.setting() {
                    Some(setting) => setting,
                    None => self.unseen_setting(*class, opened, cur.abort),
                };
                failed = failing;
                raised_from = before;
                self.walk_in_place(f, src, index, &held, cur)
            }
            Shape::Procedure(_) => {
                let effect = self.effect(TxClass::Definition, false);
                let before = self
                    .may_fail(effect, &cur.tx, f.locked)
                    .then(|| cur.state.clone());
                self.step(f, src, index, Phase::Before, &mut cur);
                let tx = std::mem::take(&mut cur.tx);
                let (next, failing) = self.commits(effect, tx, f.locked, &cur.state, &cur.state);
                cur = self.going_on(cur, next, &failing);
                failed = failing;
                raised_from = before;
                self.walk_in_place(f, src, index, &held, cur)
            }
            Shape::DeclareHandler(_)
            | Shape::Exit(_)
            | Shape::Label(_)
            | Shape::BatchEnd
            | Shape::Prepare => {
                self.step(f, src, index, Phase::Before, &mut cur);
                self.walk_in_place(f, src, index, &held, cur)
            }
        };
        if !held.bodies.is_empty() {
            self.step(f, src, index, Phase::HolderEnd, &mut cur);
        }
        self.step(f, src, index, Phase::After, &mut cur);
        if let Some((before, assumed)) = recorded {
            self.record(at, before, cur.state.clone(), assumed);
        }
        if !failed.is_empty() {
            let raised = Flow {
                state: raised_from.unwrap_or_else(|| cur.state.clone()),
                tx: failed,
                assumed: began_assumed,
                abort: raise_abort,
            };
            self.raise(f, raised, Raised::Failure);
        }
        match &shape {
            Shape::Exit(exit) => self.exit(f, src, index, exit, cur),
            Shape::BatchEnd => {
                let exits = self.take_batch(f);
                self.join2(cur, exits)
            }
            Shape::Plain(_)
            | Shape::Procedure(_)
            | Shape::Conditional(_)
            | Shape::Loop(_)
            | Shape::Block(_)
            | Shape::TryCatch
            | Shape::DeclareHandler(_)
            | Shape::Label(_)
            | Shape::Transaction(_)
            | Shape::Prepare
            | Shape::Setting(..) => cur,
        }
    }

    /// The bodies of a statement whose shape adds no path rule, in order.
    fn walk_in_place(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        held: &Held,
        mut cur: Flow<D::State>,
    ) -> Flow<D::State> {
        for (role, stmts) in &held.bodies {
            match role {
                BodyRole::Declarations
                | BodyRole::Block
                | BodyRole::Pipe
                | BodyRole::Query
                | BodyRole::InsertExec => {
                    cur = self.walk_list(f, src, stmts, cur, ListKind::Inner);
                }
                // Runs where a context opens it.
                BodyRole::Routine => {}
                // A block that guards with the handler runs its action; one
                // no block guards with never runs: its statements are read
                // as assumed.
                BodyRole::HandlerAction => {
                    if !f.deferred.contains(&index) {
                        let _ = self.walk_list(
                            f,
                            src,
                            stmts,
                            cur.clone().into_assumed(),
                            ListKind::Inner,
                        );
                    }
                }
                // Only statements with a shape of their own hold these.
                BodyRole::Branch
                | BodyRole::Else
                | BodyRole::Loop
                | BodyRole::LoopQuery
                | BodyRole::Catch
                | BodyRole::ExceptionHandler => {
                    cur = self.walk_list(f, src, stmts, cur, ListKind::Inner);
                }
            }
        }
        cur
    }

    fn walk_conditional(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        branches: &[Branch<'_>],
        held: &Held,
        before: Flow<D::State>,
    ) -> Flow<D::State> {
        // Each alternative starts from the state before, through the guards
        // before it failing and its own holding.
        let mut rest = before.clone();
        let mut guards = branches.iter();
        let mut out = None;
        for (role, stmts) in &held.bodies {
            match role {
                BodyRole::Branch => {
                    let start = match guards.next() {
                        Some(guard) => {
                            let start = self.assume(f, src, index, guard, &rest, true);
                            rest = self.assume(f, src, index, guard, &rest, false);
                            start
                        }
                        None => rest.clone(),
                    };
                    let end = self.walk_list(f, src, stmts, start, ListKind::Inner);
                    out = self.join(out, Some(end));
                }
                BodyRole::Else => {
                    let end = self.walk_list(f, src, stmts, rest.clone(), ListKind::Inner);
                    out = self.join(out, Some(end));
                }
                // A conditional holds branches only.
                BodyRole::Declarations
                | BodyRole::Block
                | BodyRole::Pipe
                | BodyRole::Query
                | BodyRole::InsertExec
                | BodyRole::Loop
                | BodyRole::LoopQuery
                | BodyRole::Catch
                | BodyRole::ExceptionHandler
                | BodyRole::HandlerAction
                | BodyRole::Routine => {}
            }
        }
        out.unwrap_or(before)
    }

    fn walk_loop(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        shape: &LoopShape<'_>,
        held: &Held,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let body = bodies_of(held, BodyRole::Loop);
        let query = held
            .bodies
            .iter()
            .any(|(role, _)| *role == BodyRole::LoopQuery)
            .then(|| bodies_of(held, BodyRole::LoopQuery));
        // Whether a source is a Delta table is the catalog's to say, not the
        // script's: a query that may read another source runs every pass.
        let per_pass = match self.flow.loop_query {
            LoopQueryRuns::OnceAtStart => false,
            LoopQueryRuns::OnceForDelta | LoopQueryRuns::NotStated => true,
        };
        let mut start = cur;
        match shape.kind {
            // Their conditions are read at each pass.
            LoopKind::While(_) | LoopKind::Repeat(_) => {}
            LoopKind::Bare | LoopKind::For => self.step(f, src, index, Phase::Before, &mut start),
        }
        let query_per_pass = match &query {
            Some(q) if !per_pass => {
                start = self.walk_list(f, src, q, start, ListKind::Inner);
                None
            }
            Some(q) => Some(q.as_slice()),
            None => None,
        };
        // A jump into the body reaches its label on every pass.
        let into = self.pending_in(f, index + 1..src.table.end(index));
        self.fixpoint(f, start, &mut |this, f, head| {
            this.pend(f, into.iter().cloned());
            this.loop_pass(f, src, index, shape, &body, query_per_pass, head)
        })
    }

    /// A loop from `start`: `pass` from each head gives what it brings back
    /// to the head and the state after the loop. Measuring passes join what
    /// comes back into the head until it settles, widening past [`ROUNDS`];
    /// the settled pass from that head gives the state after.
    fn fixpoint(
        &mut self,
        f: &mut Frame<D::State>,
        start: Flow<D::State>,
        pass: &mut LoopPass<'_, Self, D::State>,
    ) -> Flow<D::State> {
        let saved = self.round;
        let mut head = start.clone();
        let mut round = 0;
        let mut widened = false;
        self.measuring += 1;
        loop {
            self.round = round;
            let (back, _) = pass(self, f, head.clone());
            let next = self.join2(start.clone(), back);
            if self.same(&next, &head) {
                break;
            }
            round += 1;
            if round >= ROUNDS || self.exhausted {
                head = self.widen(&head, next);
                widened = true;
                break;
            }
            head = next;
        }
        self.measuring -= 1;
        self.round = saved;
        // A widened head holds what the body brings back to it only once
        // widening it by that changes nothing: the settled pass, run again
        // from the head widened further until then, checks it.
        loop {
            let (back, exits) = pass(self, f, head.clone());
            if !widened {
                return exits;
            }
            let next = self.join2(start.clone(), back);
            let grown = self.widen(&head, next);
            if self.same(&grown, &head) {
                return exits;
            }
            head = grown;
        }
    }

    /// The jumps held at labels in `range`, taken out of `f.pending`: a
    /// walk that passes their labels more than once holds them again before
    /// each.
    fn pending_in(
        &self,
        f: &mut Frame<D::State>,
        range: std::ops::Range<usize>,
    ) -> Vec<(usize, Flow<D::State>)> {
        let labels: Vec<usize> = f
            .pending
            .keys()
            .copied()
            .filter(|label| range.contains(label))
            .collect();
        labels
            .into_iter()
            .filter_map(|label| Some((label, f.pending.remove(&label)?)))
            .collect()
    }

    /// `jumps` held at their labels, each joined with any held there.
    fn pend(
        &self,
        f: &mut Frame<D::State>,
        jumps: impl IntoIterator<Item = (usize, Flow<D::State>)>,
    ) {
        for (label, jump) in jumps {
            if let Some(pending) = self.join(f.pending.remove(&label), Some(jump)) {
                f.pending.insert(label, pending);
            }
        }
    }

    /// The jumps back to a label of the list, taken from `f.back`, each
    /// joined into what `delivered` holds at its label (widened where
    /// `widening`): the least position `holder` gives a label whose state
    /// grew, `None` where none did.
    fn land(
        &self,
        f: &mut Frame<D::State>,
        holder: &dyn Fn(usize) -> Option<usize>,
        delivered: &mut HashMap<usize, Flow<D::State>>,
        widening: bool,
    ) -> Option<usize> {
        let mut landed = Vec::new();
        f.back.retain(|(label, jump)| match holder(*label) {
            Some(k) => {
                landed.push((*label, k, jump.clone()));
                false
            }
            None => true,
        });
        let mut restart: Option<usize> = None;
        for (label, k, jump) in landed {
            let previous = delivered.get(&label).cloned();
            let Some(merged) = self.join(previous.clone(), Some(jump)) else {
                continue;
            };
            let grown = match previous {
                Some(previous) if widening => {
                    let grown = self.widen(&previous, merged);
                    if self.same(&grown, &previous) {
                        continue;
                    }
                    grown
                }
                Some(previous) => {
                    if self.same(&previous, &merged) {
                        continue;
                    }
                    merged
                }
                None => merged,
            };
            delivered.insert(label, grown);
            restart = Some(restart.map_or(k, |r| r.min(k)));
        }
        restart
    }

    /// One pass of a loop from `head`: the state its back edge brings to
    /// the head, and the state after the loop.
    fn loop_pass(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        shape: &LoopShape<'_>,
        body: &[usize],
        query: Option<&[usize]>,
        head: Flow<D::State>,
    ) -> (Option<Flow<D::State>>, Flow<D::State>) {
        f.targets.push(Target::Loop {
            label: shape
                .label
                .and_then(|l| span_text(src.text, l.name))
                .map(fold),
            breaks: None,
            continues: None,
        });
        let mut leaving = None;
        let entry = match &shape.kind {
            LoopKind::While(condition) => {
                let mut tested = head.clone();
                self.step(f, src, index, Phase::Before, &mut tested);
                let guard = Branch {
                    condition,
                    operand: None,
                };
                leaving = Some(self.assume(f, src, index, &guard, &tested, false));
                self.assume(f, src, index, &guard, &tested, true)
            }
            LoopKind::Repeat(_) | LoopKind::Bare => head.clone(),
            LoopKind::For => {
                let read = match query {
                    Some(q) => self.walk_list(f, src, q, head.clone(), ListKind::Inner),
                    None => head.clone(),
                };
                leaving = Some(read.clone());
                read
            }
        };
        let end = self.walk_list(f, src, body, entry, ListKind::Inner);
        let (breaks, continues) = match f.targets.pop() {
            Some(Target::Loop {
                breaks, continues, ..
            }) => (breaks, continues),
            Some(
                Target::Block { .. }
                | Target::Handler { .. }
                | Target::Top { .. }
                | Target::Batch { .. },
            )
            | None => (None, None),
        };
        let back = self.join2(end, continues);
        let back = match &shape.kind {
            LoopKind::Repeat(until) => {
                let mut tested = back;
                self.step(f, src, index, Phase::Before, &mut tested);
                let guard = Branch {
                    condition: until,
                    operand: None,
                };
                leaving = Some(self.assume(f, src, index, &guard, &tested, true));
                Some(self.assume(f, src, index, &guard, &tested, false))
            }
            LoopKind::While(_) | LoopKind::Bare | LoopKind::For => Some(back),
        };
        let exits = match self.join(leaving, breaks) {
            Some(exits) => exits,
            // A loop no exit leaves: what follows is on no path.
            None => head.into_assumed(),
        };
        (back, exits)
    }

    fn walk_block(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        block: &AstBlockStmt,
        held: &Held,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        f.targets.push(Target::Block {
            label: block
                .label
                .and_then(|l| span_text(src.text, l.name))
                .map(fold),
            leaves: None,
        });
        let decls = bodies_of(held, BodyRole::Declarations);
        let body = bodies_of(held, BodyRole::Block);
        let handlers: Vec<(Vec<usize>, bool)> = held
            .bodies
            .iter()
            .filter(|(role, _)| *role == BodyRole::ExceptionHandler)
            .zip(block.exception.iter().flat_map(|e| &e.handlers))
            .map(|((_, stmts), handler)| (stmts.clone(), resumes(&handler.handler_type)))
            .collect();
        // The handlers a `DECLARE … HANDLER` among its statements declares.
        let mut declared: Vec<Declared> = Vec::new();
        // A resuming handler resumes after a statement it guards: those
        // after its declaration.
        let mut resume_from = body.first().copied().unwrap_or(0);
        for &s in decls.iter().chain(&body) {
            let handler = src.table.stmt(s).and_then(|stmt| shape(stmt).handler());
            if let (Some(handler), Some(action)) = (handler, self::held(&src.table, s)) {
                declared.push(Declared {
                    action: bodies_of(&action, BodyRole::HandlerAction),
                    resumes: resumes(&handler.handler_type),
                    class: handled_class(handler),
                });
                f.deferred.insert(s);
                resume_from = resume_from.max(src.table.end(s));
            }
        }
        let cur = self.walk_list(f, src, &decls, cur, ListKind::Inner);
        let after = if handlers.is_empty() && declared.is_empty() {
            self.walk_list(f, src, &body, cur, ListKind::Inner)
        } else {
            let (undo, keeps, rethrows) = if handlers.is_empty() {
                (false, false, false)
            } else {
                match self.flow.exception_block {
                    ExceptionBlockChanges::Kept => (false, false, false),
                    ExceptionBlockChanges::RolledBack => (true, false, false),
                    ExceptionBlockChanges::RolledBackAndRaisedAgain => {
                        (!f.nonatomic, false, !f.nonatomic)
                    }
                    // BigQuery: "the remainder of the block is skipped and the
                    // statements in the EXCEPTION clause are executed";
                    // whether its changes are undone is not stated.
                    ExceptionBlockChanges::NotStated => (true, true, false),
                }
            };
            let guarded = Guarded {
                body: &body,
                handlers: &handlers,
                declared: &declared,
                resume_from,
                undo,
                keeps,
                rethrows,
            };
            self.walk_guarded(f, src, &guarded, cur)
        };
        let leaves = match f.targets.pop() {
            Some(Target::Block { leaves, .. }) => leaves,
            Some(
                Target::Loop { .. }
                | Target::Handler { .. }
                | Target::Top { .. }
                | Target::Batch { .. },
            )
            | None => None,
        };
        self.join2(after, leaves)
    }

    fn walk_try(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        held: &Held,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let body = bodies_of(held, BodyRole::Block);
        let catch = bodies_of(held, BodyRole::Catch);
        let handlers = vec![(catch, false)];
        let guarded = Guarded {
            body: &body,
            handlers: &handlers,
            declared: &[],
            resume_from: body.first().copied().unwrap_or(0),
            undo: false,
            keeps: false,
            rethrows: false,
        };
        self.walk_guarded(f, src, &guarded, cur)
    }

    /// A guarded body and its handlers, to a settled state where a handler
    /// resumes after the failing statement.
    fn walk_guarded(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        guarded: &Guarded<'_>,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        let resumes = guarded.handlers.iter().any(|(_, resumes)| *resumes)
            || guarded.declared.iter().any(|d| d.resumes);
        let mut injected: Option<Flow<D::State>> = None;
        let mut widened = false;
        if resumes {
            let saved = self.round;
            let mut round = 0;
            self.measuring += 1;
            loop {
                self.round = round;
                let (_, resumed) =
                    self.guarded_pass(f, src, guarded, cur.clone(), injected.clone());
                let next = self.join(injected.clone(), resumed);
                if self.same_opt(&next, &injected) {
                    break;
                }
                round += 1;
                if round >= ROUNDS || self.exhausted {
                    injected = self.widen_opt(injected, next);
                    widened = true;
                    break;
                }
                injected = next;
            }
            self.measuring -= 1;
            self.round = saved;
        }
        // As a loop's: the settled pass checks that the widened resumption
        // holds what the handlers bring back to it.
        loop {
            let (after, resumed) =
                self.guarded_pass(f, src, guarded, cur.clone(), injected.clone());
            if !widened {
                return after;
            }
            let next = self.join(injected.clone(), resumed);
            let grown = self.widen_opt(injected.clone(), next);
            if self.same_opt(&grown, &injected) {
                return after;
            }
            injected = grown;
        }
    }

    /// One pass over a guarded body and its handlers: the state after it,
    /// and the joined end of the handlers that resume.
    fn guarded_pass(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        guarded: &Guarded<'_>,
        cur: Flow<D::State>,
        injected: Option<Flow<D::State>>,
    ) -> (Flow<D::State>, Option<Flow<D::State>>) {
        // The body's start is kept in each path's open transaction, to be
        // rolled back to while that transaction lasts.
        let level = self.blocks;
        let mut entry = cur.clone();
        let undo = guarded.undo.then(|| {
            let mut bare = false;
            for path in &mut entry.tx {
                bare |= !path.mark_block(level, &cur.state);
            }
            Undo {
                start: cur.state.clone(),
                level,
                bare,
                keeps: guarded.keeps,
            }
        });
        if guarded.undo {
            self.blocks += 1;
        }
        f.targets.push(Target::Handler {
            trace: Vec::new(),
            undo,
        });
        let injecting = match (&injected, guarded.body.first(), guarded.body.last()) {
            (Some(flow), Some(&first), Some(&last)) => {
                f.injections.push(Injection {
                    from: first.max(guarded.resume_from),
                    to: src.table.end(last),
                    flow: flow.clone(),
                });
                true
            }
            (None, _, _) | (Some(_), None, _) | (Some(_), _, None) => false,
        };
        let end = self.walk_list(f, src, guarded.body, entry, ListKind::Inner);
        if injecting {
            f.injections.pop();
        }
        let trace = match f.targets.pop() {
            Some(Target::Handler { trace, .. }) => trace,
            Some(
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Top { .. }
                | Target::Batch { .. },
            )
            | None => Vec::new(),
        };
        // Past the body, its start is nothing to go back to.
        let (end, trace) = if guarded.undo {
            self.blocks -= 1;
            let mut starts = Vec::new();
            for flow in trace {
                let flow = self.unmarked(flow, level);
                self.group(&mut starts, flow);
            }
            (self.unmarked(end, level), starts)
        } else {
            (end, trace)
        };
        // Each handler runs from each transaction its body may fail in. A
        // body no step of which may fail: its handlers are on no path.
        let mut starts = self.reached(trace);
        if starts.is_empty() {
            starts.push(cur.into_assumed());
        }
        let mut after = end;
        let mut resumed = None;
        for start in &starts {
            for (stmts, resumes) in guarded.handlers {
                let ended = self.walk_list(f, src, stmts, start.clone(), ListKind::Inner);
                if *resumes {
                    resumed = self.join(resumed, Some(ended));
                } else if guarded.rethrows {
                    self.raise(f, ended, Raised::Written);
                } else {
                    after = self.join2(after, Some(ended));
                }
            }
            for declared in guarded.declared {
                f.handling.push(declared.class);
                let ended =
                    self.walk_list(f, src, &declared.action, start.clone(), ListKind::Inner);
                f.handling.pop();
                if declared.resumes {
                    resumed = self.join(resumed, Some(ended));
                } else {
                    after = self.join2(after, Some(ended));
                }
            }
        }
        (after, resumed)
    }

    // ---- exits ------------------------------------------------------------

    fn exit(
        &mut self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        exit: &Exit<'_>,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        match exit {
            Exit::Break { label, when } => {
                let (leaving, staying) = self.split(f, src, index, *when, cur.clone());
                if self.deliver(f, src, *label, false, leaving) {
                    staying
                } else {
                    cur
                }
            }
            Exit::Continue { label, when } => {
                let (leaving, staying) = self.split(f, src, index, *when, cur.clone());
                if self.deliver(f, src, *label, true, leaving) {
                    staying
                } else {
                    cur
                }
            }
            Exit::Return => {
                if !f.root {
                    f.returns = self.join(f.returns.take(), Some(cur.clone()));
                } else if src.table.parent(index).is_none() {
                    self.to_batch(f, cur.clone());
                } else {
                    match self.flow.script_return {
                        ScriptReturn::EndsBatch => self.to_batch(f, cur.clone()),
                        ScriptReturn::EndsStatement => self.to_top(f, cur.clone()),
                        ScriptReturn::NotStated => {
                            self.to_batch(f, cur.clone());
                            self.to_top(f, cur.clone());
                        }
                    }
                }
                cur.into_assumed()
            }
            Exit::Raise => {
                self.raise(f, cur.clone(), Raised::Written);
                cur.into_assumed()
            }
            Exit::RaiseCaught => {
                if self.handled(f) {
                    self.raise(f, cur.clone(), Raised::Written);
                    cur.into_assumed()
                } else {
                    cur
                }
            }
            Exit::MayRaise => {
                self.raise(f, cur.clone(), Raised::Failure);
                cur
            }
            Exit::Condition(class) => self.raise_condition(f, *class, cur),
            // The class of the condition a handler handles, where its typed
            // conditions say it.
            Exit::RaiseAgain => {
                let class = f.handling.last().copied().flatten();
                self.raise_condition(f, class, cur)
            }
            Exit::Goto(label) => {
                let name = span_text(src.text, *label).map(fold);
                let batch = f.batch_of(index);
                match name.and_then(|name| f.labels.get(&(batch, name)).copied()) {
                    Some(target) if target > index => {
                        if let Some(pending) =
                            self.join(f.pending.remove(&target), Some(cur.clone()))
                        {
                            f.pending.insert(target, pending);
                        }
                        cur.into_assumed()
                    }
                    Some(target) => {
                        f.back.push((target, cur.clone()));
                        cur.into_assumed()
                    }
                    // No label of that name in the batch: the batch does not
                    // compile, and the jump is not taken.
                    None => cur,
                }
            }
        }
    }

    /// A condition of `class` raised: a warning goes on where the dialect
    /// says so; a class not known may raise or go on.
    fn raise_condition(
        &self,
        f: &mut Frame<D::State>,
        class: Option<AstConditionClass>,
        cur: Flow<D::State>,
    ) -> Flow<D::State> {
        match class {
            Some(AstConditionClass::NotFound | AstConditionClass::Exception) => {
                self.raise(f, cur.clone(), Raised::Written);
                cur.into_assumed()
            }
            Some(AstConditionClass::Warning) => match self.flow.raised_warning {
                RaisedWarning::GoesOn => cur,
                RaisedWarning::NotStated => {
                    self.raise(f, cur.clone(), Raised::Written);
                    cur
                }
            },
            None => {
                self.raise(f, cur.clone(), Raised::Written);
                cur
            }
        }
    }

    /// Whether a handler is open in the context.
    pub(super) fn handled(&self, f: &Frame<D::State>) -> bool {
        f.targets.iter().any(|t| match t {
            Target::Handler { .. } => true,
            Target::Loop { .. }
            | Target::Block { .. }
            | Target::Top { .. }
            | Target::Batch { .. } => false,
        })
    }

    fn to_top(&self, f: &mut Frame<D::State>, flow: Flow<D::State>) {
        for target in f.targets.iter_mut().rev() {
            match target {
                Target::Top { exits } => {
                    *exits = self.join(exits.take(), Some(flow));
                    return;
                }
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Handler { .. }
                | Target::Batch { .. } => {}
            }
        }
    }

    /// The flow leaving by an exit and the flow going on: with PL/pgSQL's
    /// `WHEN`, the edges where its condition holds and where it does not;
    /// without, the whole flow leaves and what follows is assumed.
    fn split(
        &self,
        f: &Frame<D::State>,
        src: &Source<'_>,
        index: usize,
        when: Option<&AstExpr>,
        cur: Flow<D::State>,
    ) -> (Flow<D::State>, Flow<D::State>) {
        match when {
            Some(condition) => {
                let guard = Branch {
                    condition,
                    operand: None,
                };
                (
                    self.assume(f, src, index, &guard, &cur, true),
                    self.assume(f, src, index, &guard, &cur, false),
                )
            }
            None => (cur.clone(), cur.into_assumed()),
        }
    }

    /// Delivers a `BREAK` / `LEAVE` (or, `again`, a `CONTINUE` / `ITERATE`)
    /// to its target: the innermost loop, or the loop (or, leaving, the
    /// block) of the label it names. `false` where no target is around it.
    fn deliver(
        &self,
        f: &mut Frame<D::State>,
        src: &Source<'_>,
        label: Option<AstLabel>,
        again: bool,
        flow: Flow<D::State>,
    ) -> bool {
        let wanted = label.and_then(|l| span_text(src.text, l.name)).map(fold);
        let target = f.targets.iter().rposition(|t| match (t, &wanted) {
            (Target::Loop { .. }, None) => true,
            (Target::Loop { label, .. }, Some(name)) => label.as_ref() == Some(name),
            (Target::Block { label, .. }, Some(name)) => !again && label.as_ref() == Some(name),
            (Target::Block { .. }, None)
            | (Target::Handler { .. } | Target::Top { .. } | Target::Batch { .. }, _) => false,
        });
        let Some(target) = target else {
            return false;
        };
        let joined = |slot: &mut Option<Flow<D::State>>| {
            *slot = self.join(slot.take(), Some(flow.clone()));
        };
        match f.targets.get_mut(target) {
            Some(Target::Loop {
                breaks, continues, ..
            }) => {
                if again {
                    joined(continues)
                } else {
                    joined(breaks)
                }
            }
            Some(Target::Block { leaves, .. }) => joined(leaves),
            Some(Target::Handler { .. } | Target::Top { .. } | Target::Batch { .. }) | None => {}
        }
        true
    }

    /// A raise: a handler open here catches it (its start already holds the
    /// state); otherwise it leaves the context, or, in the script, ends the
    /// run.
    pub(super) fn raise(&self, f: &mut Frame<D::State>, flow: Flow<D::State>, raised: Raised) {
        if self.stops(f) {
            return;
        }
        let caught = self.handled(f);
        for flow in self.erred(f, flow, raised, caught) {
            self.trace(f, &flow);
            if !caught {
                self.group(&mut f.raised, flow);
            }
        }
    }

    /// What an error raised on `flow` leaves of the open transaction, one
    /// flow per reading; `caught` where a handler catches it.
    fn erred(
        &self,
        f: &Frame<D::State>,
        flow: Flow<D::State>,
        raised: Raised,
        caught: bool,
    ) -> Vec<Flow<D::State>> {
        let uncaught_at_top = f.root && !caught;
        let (stays, rolls_back) = match self.flow.error_in_transaction {
            // T-SQL: "When SET XACT_ABORT is ON, if a Transact-SQL statement
            // raises a run-time error, the entire transaction is terminated
            // and rolled back"; in a TRY, the CATCH finds it uncommittable
            // with its changes, rolled back at the batch's end. With it off,
            // a `THROW` or `RAISERROR` leaves the transaction; a statement
            // that fails may not: "Depending upon the severity of the error,
            // the entire transaction may be rolled back even when SET
            // XACT_ABORT is OFF" (each checked on SQL Server 2022).
            ErrorInTransaction::XactAbort => match (flow.abort, raised, caught) {
                (AbortSetting::Off, Raised::Written, true | false) => (true, false),
                (AbortSetting::Off, Raised::Failure, true | false) => (true, true),
                (AbortSetting::On, Raised::Written | Raised::Failure, false) => (false, true),
                (AbortSetting::On, Raised::Written | Raised::Failure, true)
                | (AbortSetting::NotKnown, Raised::Written | Raised::Failure, true | false) => {
                    (true, true)
                }
            },
            // PostgreSQL: once it leaves every handler, "current transaction
            // is aborted, commands ignored until end of transaction block".
            ErrorInTransaction::Aborted => (!uncaught_at_top, uncaught_at_top),
            // Snowflake: with `TRANSACTION_ABORT_ON_ERROR` TRUE, "The
            // non-autocommit transaction is aborted" where a statement
            // "returns with an error"; with FALSE, "the changes made by that
            // failed statement are rolled back". Checked on Snowflake: with
            // TRUE a failing statement rolls the transaction back and later
            // statements run outside it; a `RAISE` leaves it. A callee's
            // raise, read alike, is not checked: both.
            ErrorInTransaction::TransactionAbortOnError => match (flow.abort, raised) {
                (AbortSetting::Off, Raised::Written | Raised::Failure) => (true, false),
                (AbortSetting::On, Raised::Failure) => (false, true),
                (AbortSetting::On, Raised::Written)
                | (AbortSetting::NotKnown, Raised::Written | Raised::Failure) => (true, true),
            },
            // Where it leaves a routine, the routine's raised end decides.
            ErrorInTransaction::NotStated => (true, caught || uncaught_at_top),
        };
        let mut out = Vec::new();
        if rolls_back {
            for path in &flow.tx {
                self.spend(1);
                // A path in no transaction is as it stays.
                let (state, path) = match self.undo_raised(path, &flow.state, Reach::Current) {
                    Some(undone) => undone,
                    None if stays => continue,
                    None => (flow.state.clone(), path.clone()),
                };
                self.group(
                    &mut out,
                    Flow {
                        state,
                        tx: vec![path],
                        assumed: flow.assumed,
                        abort: flow.abort,
                    },
                );
            }
        }
        if stays {
            self.group(&mut out, flow);
        }
        out
    }

    fn to_batch(&self, f: &mut Frame<D::State>, flow: Flow<D::State>) {
        for target in f.targets.iter_mut() {
            match target {
                Target::Batch { exits } => {
                    *exits = self.join(exits.take(), Some(flow));
                    return;
                }
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Handler { .. }
                | Target::Top { .. } => {}
            }
        }
    }

    fn take_batch(&self, f: &mut Frame<D::State>) -> Option<Flow<D::State>> {
        for target in f.targets.iter_mut() {
            match target {
                Target::Batch { exits } => return exits.take(),
                Target::Loop { .. }
                | Target::Block { .. }
                | Target::Handler { .. }
                | Target::Top { .. } => {}
            }
        }
        None
    }

    // ---- transactions -----------------------------------------------------

    /// A transaction statement on each path, and the paths it fails on.
    fn transaction(
        &self,
        f: &Frame<D::State>,
        src: &Source<'_>,
        change: TxChange,
        mut cur: Flow<D::State>,
    ) -> (Flow<D::State>, Tx<D::State>) {
        let (ends, chain) = match change {
            TxChange::Commit { chain } | TxChange::Rollback { chain, .. } => (true, chain),
            TxChange::Begin | TxChange::Savepoint(_) | TxChange::Release(_) => {
                (false, AstChain::Unstated)
            }
        };
        let inside = if ends {
            self.subtransaction(f)
        } else {
            Fails::No
        };
        let mut paths = Vec::new();
        let mut failed = Vec::new();
        for path in std::mem::take(&mut cur.tx) {
            // A transaction begun in a scope around this one: this scope
            // cannot end it. Where none is open, what the statement does is
            // not stated.
            let apart = match (&path.own, &path.outer) {
                (Own::Outside, Some(_)) if path.open_around() => Fails::Surely,
                (Own::Outside, Some(_)) => Fails::Maybe,
                (Own::Outside, None) | (Own::Open { .. }, Some(_) | None) => Fails::No,
            };
            // `AND CHAIN` where no transaction is open.
            let unchained = match (chain, path.in_transaction()) {
                (AstChain::Chain, false) => match self.flow.chain_outside {
                    ChainOutside::Raises => Fails::Surely,
                    ChainOutside::NotStated => Fails::Maybe,
                },
                (AstChain::Chain, true)
                | (AstChain::NoChain | AstChain::Unstated, true | false) => Fails::No,
            };
            // A rollback to a savepoint the path may not hold, or in a
            // dialect without the statement.
            let missing = match change {
                TxChange::Rollback {
                    to: AstRollbackTarget::Savepoint { name },
                    ..
                } => self.missing_savepoint(src, name, &path),
                TxChange::Rollback {
                    to:
                        AstRollbackTarget::Start
                        | AstRollbackTarget::Named { .. }
                        | AstRollbackTarget::Variable { .. },
                    ..
                }
                | TxChange::Begin
                | TxChange::Commit { .. }
                | TxChange::Savepoint(_)
                | TxChange::Release(_) => Fails::No,
            };
            let fails = if ends {
                apart.max(inside).max(f.ending).max(unchained).max(missing)
            } else {
                Fails::No
            };
            match fails {
                Fails::No => paths.push(path),
                Fails::Maybe => {
                    failed.push(path.clone());
                    paths.push(path);
                }
                Fails::Surely => failed.push(path),
            }
        }
        let mut next: Tx<D::State> = Vec::new();
        match change {
            TxChange::Begin => {
                for path in paths {
                    let fresh = |path: &TxPath<D::State>| TxPath {
                        own: Own::Open {
                            start: cur.state.clone(),
                            depth: 1,
                            savepoints: Vec::new(),
                            loose: Loose::default(),
                        },
                        ..path.clone()
                    };
                    match &path.own {
                        Own::Outside => next.push(fresh(&path)),
                        Own::Open {
                            start,
                            depth,
                            savepoints,
                            loose,
                        } => match self.flow.nested_begin {
                            NestedBegin::Ignored => next.push(path.clone()),
                            NestedBegin::Counted => next.push(TxPath {
                                own: Own::Open {
                                    start: start.clone(),
                                    depth: depth.saturating_add(1),
                                    savepoints: savepoints.clone(),
                                    loose: *loose,
                                },
                                ..path.clone()
                            }),
                            NestedBegin::CommitsPending => next.push(fresh(&path)),
                            NestedBegin::NotStated => {
                                next.push(fresh(&path));
                                next.push(path);
                            }
                        },
                    }
                }
            }
            TxChange::Commit { chain } => {
                for path in paths {
                    let had = has_own(&path);
                    let after = self.committed(path, &cur.state);
                    chained(chain, had, after, &cur.state, &mut next);
                }
            }
            TxChange::Rollback { to, chain } => {
                // Each path's state after the rollback; the flow's is their
                // join.
                let mut states: Vec<D::State> = Vec::new();
                let mut ended = Vec::new();
                let goes_on = self.missing_goes_on();
                for path in paths {
                    let had = has_own(&path);
                    let mut after = Vec::new();
                    self.roll_back(src, to, path, &cur.state, goes_on, &mut states, &mut after);
                    ended.push((had, after));
                }
                if let Some(joined) = self.join_states(&states) {
                    cur.state = joined;
                }
                for (had, after) in ended {
                    chained(chain, had, after, &cur.state, &mut next);
                }
            }
            TxChange::Savepoint(name) => {
                let name = span_text(src.text, name).map(fold);
                for path in paths {
                    next.push(match (path.own, &name) {
                        (
                            Own::Open {
                                start,
                                depth,
                                mut savepoints,
                                loose,
                            },
                            Some(name),
                        ) => {
                            let mark = Mark::Named(name.clone());
                            // Loose, a mark is held once, its states joined.
                            let held = savepoints
                                .iter_mut()
                                .find(|(known, _)| loose.savepoints && *known == mark);
                            match held {
                                Some((_, set)) => *set = self.domain.join(set, &cur.state),
                                None => savepoints.push((mark, cur.state.clone())),
                            }
                            TxPath {
                                own: Own::Open {
                                    start,
                                    depth,
                                    savepoints,
                                    loose,
                                },
                                outer: path.outer,
                                chained: path.chained,
                                scope: path.scope,
                                entered: path.entered,
                            }
                        }
                        (own, Some(_) | None) => TxPath {
                            own,
                            outer: path.outer,
                            chained: path.chained,
                            scope: path.scope,
                            entered: path.entered,
                        },
                    });
                }
            }
            TxChange::Release(name) => {
                let name = span_text(src.text, name).map(fold);
                for path in paths {
                    let own = match path.own {
                        Own::Open {
                            start,
                            depth,
                            mut savepoints,
                            loose,
                        } => {
                            // It and every savepoint set after it go; a
                            // block's start stays. Loose, it may hide an
                            // earlier one of its name, or be gone: all stay.
                            let at = named_at(&savepoints, name.as_deref())
                                .filter(|_| !loose.savepoints);
                            if let Some(at) = at {
                                let mut set = 0;
                                savepoints.retain(|(mark, _)| {
                                    set += 1;
                                    set <= at
                                        || match mark {
                                            Mark::Block(_) => true,
                                            Mark::Named(_) => false,
                                        }
                                });
                            }
                            Own::Open {
                                start,
                                depth,
                                savepoints,
                                loose,
                            }
                        }
                        Own::Outside => Own::Outside,
                    };
                    next.push(TxPath { own, ..path });
                }
            }
        }
        let next = self.join_tx(Vec::new(), next);
        let cur = self.going_on(cur, next, &failed);
        (cur, failed)
    }

    /// The flow going on past a statement, `next` the transactions of the
    /// paths it does not surely fail on: where there are none, it goes on
    /// assumed.
    fn going_on(
        &self,
        cur: Flow<D::State>,
        next: Tx<D::State>,
        failed: &Tx<D::State>,
    ) -> Flow<D::State> {
        if next.is_empty() {
            Flow {
                tx: failed.clone(),
                ..cur
            }
            .into_assumed()
        } else {
            Flow { tx: next, ..cur }
        }
    }

    /// The abort setting after a statement of `class` that may run
    /// statements the walk does not see: a body no context opened at it may
    /// set what a body may. Code the run does not read opens a context with
    /// no body, which changes nothing.
    fn unseen_setting(&self, class: TxClass, opened: bool, abort: AbortSetting) -> AbortSetting {
        let unseen = |kind| self.setting_after(kind, None, abort, AbortSetting::NotKnown);
        match class {
            TxClass::Runs if !opened => unseen(ContextKind::Dynamic),
            TxClass::Invokes if !opened => unseen(ContextKind::Call),
            TxClass::Runs
            | TxClass::Invokes
            | TxClass::Definition
            | TxClass::Temporary
            | TxClass::Truncate
            | TxClass::Access
            | TxClass::Unknown
            | TxClass::Data
            | TxClass::Alone => abort,
        }
    }

    /// Whether ending a transaction fails here, inside a block whose
    /// exception section makes it a subtransaction: PostgreSQL's raises
    /// ("cannot commit while a subtransaction is active"); where the block
    /// rolls back for another reason, it is not stated.
    pub(super) fn subtransaction(&self, f: &Frame<D::State>) -> Fails {
        let undoing = f.targets.iter().any(|t| match t {
            Target::Handler { undo, .. } => undo.is_some(),
            Target::Loop { .. }
            | Target::Block { .. }
            | Target::Top { .. }
            | Target::Batch { .. } => false,
        });
        if !undoing {
            return Fails::No;
        }
        match self.flow.exception_block {
            ExceptionBlockChanges::RolledBack => Fails::Surely,
            ExceptionBlockChanges::RolledBackAndRaisedAgain => Fails::Maybe,
            ExceptionBlockChanges::Kept | ExceptionBlockChanges::NotStated => Fails::No,
        }
    }

    pub(super) fn join_states(&self, states: &[D::State]) -> Option<D::State> {
        let (first, rest) = states.split_first()?;
        Some(
            rest.iter()
                .fold(first.clone(), |joined, s| self.domain.join(&joined, s)),
        )
    }

    /// `path` after a `COMMIT` at `now`: one level of its scope's
    /// transaction ends, the transaction where it is the outermost; where
    /// it may stand deeper than one level, either.
    pub(super) fn committed(&self, path: TxPath<D::State>, now: &D::State) -> Tx<D::State> {
        match path.own {
            // A nested level ends; nothing commits yet.
            Own::Open {
                start,
                depth: depth @ 2..,
                savepoints,
                loose,
            } => vec![TxPath {
                own: Own::Open {
                    start,
                    depth: depth - 1,
                    savepoints,
                    loose,
                },
                ..path
            }],
            Own::Open { loose, .. } if loose.deeper => {
                let staying = path.clone();
                vec![self.ended(path, now), staying]
            }
            Own::Open { .. } => vec![self.ended(path, now)],
            // No transaction of this scope's: nothing to commit, and one
            // begun in another scope this scope cannot end.
            Own::Outside => vec![path],
        }
    }

    /// A path whose scope's transaction commits at `now`: what it did stays
    /// past the enclosing transactions' rollbacks, and a chained scope opens
    /// another at once.
    fn ended(&self, path: TxPath<D::State>, now: &D::State) -> TxPath<D::State> {
        let (outer, entered) = match (&path.own, path.outer, path.entered) {
            (Own::Open { start, .. }, outer, entered) => (
                outer.map(|outer| Box::new(self.keep(*outer, start, now))),
                entered.map(|entered| self.domain.kept(&entered, start, now)),
            ),
            (Own::Outside, outer, entered) => (outer, entered),
        };
        let own = if path.chained {
            Own::Open {
                start: now.clone(),
                depth: 1,
                savepoints: Vec::new(),
                loose: Loose::default(),
            }
        } else {
            Own::Outside
        };
        TxPath {
            own,
            outer,
            chained: path.chained,
            scope: path.scope,
            entered,
        }
    }

    /// `path` with the changes made between `from` and `to` kept past the
    /// rollbacks of every transaction in it.
    fn keep(&self, path: TxPath<D::State>, from: &D::State, to: &D::State) -> TxPath<D::State> {
        let own = match path.own {
            Own::Open {
                start,
                depth,
                savepoints,
                loose,
            } => Own::Open {
                start: self.domain.kept(&start, from, to),
                depth,
                savepoints: savepoints
                    .into_iter()
                    .map(|(name, set)| {
                        let kept = self.domain.kept(&set, from, to);
                        (name, kept)
                    })
                    .collect(),
                loose,
            },
            Own::Outside => Own::Outside,
        };
        TxPath {
            own,
            outer: path
                .outer
                .map(|outer| Box::new(self.keep(*outer, from, to))),
            chained: path.chained,
            scope: path.scope,
            entered: path
                .entered
                .map(|entered| self.domain.kept(&entered, from, to)),
        }
    }

    /// Whether a rollback to the savepoint `name` fails on `path`: surely
    /// where the dialect has no such statement, or raises and the path holds
    /// no savepoint of that name; maybe where a widening's loose savepoints
    /// hold one that may be gone, or the dialect does not say.
    fn missing_savepoint(&self, src: &Source<'_>, name: Span, path: &TxPath<D::State>) -> Fails {
        let name = span_text(src.text, name).map(fold);
        let held = match &path.own {
            Own::Open {
                savepoints, loose, ..
            } => named_at(savepoints, name.as_deref()).map(|_| !loose.savepoints),
            Own::Outside => None,
        };
        match (self.flow.missing_savepoint, held) {
            (MissingSavepoint::Rejected, Some(true | false) | None)
            | (MissingSavepoint::Raises, None) => Fails::Surely,
            (MissingSavepoint::Raises | MissingSavepoint::NotStated, Some(true)) => Fails::No,
            (MissingSavepoint::Raises | MissingSavepoint::NotStated, Some(false))
            | (MissingSavepoint::NotStated, None) => Fails::Maybe,
        }
    }

    /// Whether a path that may not hold the savepoint a rollback names also
    /// goes on with nothing changed: only where the dialect does not say.
    fn missing_goes_on(&self) -> bool {
        match self.flow.missing_savepoint {
            MissingSavepoint::NotStated => true,
            MissingSavepoint::Raises | MissingSavepoint::Rejected => false,
        }
    }

    /// One path's rollback: the state it leaves of `now`, and the path's
    /// transaction after it. A savepoint the path may not hold leaves it as
    /// it is where `missing_goes_on`; elsewhere that reading is the path's
    /// failure ([`Self::missing_savepoint`]).
    #[allow(clippy::too_many_arguments)] // one path's rollback and the two lists it adds to
    fn roll_back(
        &self,
        src: &Source<'_>,
        to: AstRollbackTarget,
        path: TxPath<D::State>,
        now: &D::State,
        missing_goes_on: bool,
        states: &mut Vec<D::State>,
        next: &mut Tx<D::State>,
    ) {
        let (start, depth, savepoints, loose) = match &path.own {
            Own::Open {
                start,
                depth,
                savepoints,
                loose,
            } => (start.clone(), *depth, savepoints.clone(), *loose),
            // No transaction of this scope's: nothing to undo, and one begun
            // in another scope this scope cannot end.
            Own::Outside => {
                states.push(now.clone());
                next.push(path);
                return;
            }
        };
        let to_start = |states: &mut Vec<D::State>, next: &mut Tx<D::State>| {
            let undone = self.domain.rolled_back(&start, now);
            // A chained scope opens another transaction at once.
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
            states.push(undone);
            next.push(TxPath {
                own,
                ..path.clone()
            });
        };
        // To the savepoint `at`: the savepoint stays, those after it go;
        // loose, whose are after it is not known, so all stay.
        let to_savepoint = |at: usize, states: &mut Vec<D::State>, next: &mut Tx<D::State>| {
            let mut kept = savepoints.clone();
            if !loose.savepoints {
                kept.truncate(at + 1);
            }
            if let Some((_, set)) = kept.get(at) {
                states.push(self.domain.rolled_back(set, now));
            }
            next.push(TxPath {
                own: Own::Open {
                    start: start.clone(),
                    depth,
                    savepoints: kept,
                    loose,
                },
                ..path.clone()
            });
        };
        let named = |name: Span| {
            let name = span_text(src.text, name).map(fold);
            named_at(&savepoints, name.as_deref())
        };
        // The statement fails and nothing changes.
        let unchanged = |states: &mut Vec<D::State>, next: &mut Tx<D::State>| {
            states.push(now.clone());
            next.push(path.clone());
        };
        // Loose, a savepoint listed may be gone: the statement may fail too,
        // and a T-SQL name may be the start's.
        match to {
            AstRollbackTarget::Start => to_start(states, next),
            AstRollbackTarget::Savepoint { name } => match named(name) {
                Some(at) => {
                    to_savepoint(at, states, next);
                    if loose.savepoints && missing_goes_on {
                        unchanged(states, next);
                    }
                }
                None => {
                    if missing_goes_on {
                        unchanged(states, next);
                    }
                }
            },
            // T-SQL: a savepoint of that name; else the outermost
            // transaction's name, to the start, or no name of either, which
            // fails with the transaction open. Transaction names are not
            // tracked: both.
            AstRollbackTarget::Named { name } => match named(name) {
                Some(at) => {
                    to_savepoint(at, states, next);
                    if loose.savepoints {
                        to_start(states, next);
                        unchanged(states, next);
                    }
                }
                None => {
                    to_start(states, next);
                    unchanged(states, next);
                }
            },
            // A name a variable holds: any savepoint, the start, or neither.
            AstRollbackTarget::Variable { .. } => {
                for at in 0..savepoints.len() {
                    to_savepoint(at, states, next);
                }
                to_start(states, next);
                unchanged(states, next);
            }
        }
    }

    /// What a statement of `class` does to the transaction; `opened` where
    /// a context opened at it, whose body decided for it.
    pub(super) fn effect(&self, class: TxClass, opened: bool) -> InTransaction {
        match class {
            TxClass::Definition => self.flow.definition_in_transaction,
            TxClass::Temporary => self.flow.temporary_in_transaction,
            TxClass::Truncate => self.flow.truncate_in_transaction,
            TxClass::Access => self.flow.access_in_transaction,
            TxClass::Runs | TxClass::Invokes if opened => InTransaction::PartOfIt,
            TxClass::Runs | TxClass::Invokes | TxClass::Unknown => InTransaction::NotStated,
            TxClass::Data | TxClass::Alone => InTransaction::PartOfIt,
        }
    }

    /// The paths of `tx` a statement of `class` cannot run on, and the rest.
    fn refused(&self, class: TxClass, tx: Tx<D::State>) -> (Tx<D::State>, Tx<D::State>) {
        tx.into_iter().partition(|path| !refuses(class, path))
    }

    /// Whether a statement with `effect` may fail on any of `tx`'s paths,
    /// in a body where ending the transaction fails as `locked` says.
    fn may_fail(&self, effect: InTransaction, tx: &Tx<D::State>, locked: Fails) -> bool {
        match effect {
            InTransaction::CommitsIt | InTransaction::NotStated => tx.iter().any(|path| {
                path.open_around()
                    || match path.own {
                        Own::Open { .. } => locked != Fails::No,
                        Own::Outside => false,
                    }
            }),
            InTransaction::PartOfIt | InTransaction::OutsideIt => false,
        }
    }

    /// The transactions after a statement with `effect` on it, `before`
    /// and `now` the states around it, and the paths it fails on. One that
    /// commits fails where a scope around this one has a transaction open
    /// (Snowflake: "Modifying a transaction that has started at a different
    /// scope is not allowed"; Redshift: "TRUNCATE cannot be invoked from a
    /// procedure that is executing in an atomic context"); one that may
    /// commit may fail there. In a body where ending the transaction fails
    /// (`locked`), one that ends this scope's fails as `locked` says.
    pub(super) fn commits(
        &self,
        effect: InTransaction,
        tx: Tx<D::State>,
        locked: Fails,
        before: &D::State,
        now: &D::State,
    ) -> (Tx<D::State>, Tx<D::State>) {
        let mut next = Vec::new();
        let mut failed = Vec::new();
        for path in tx {
            match (effect, &path.own) {
                (InTransaction::PartOfIt, Own::Outside | Own::Open { .. }) => next.push(path),
                (InTransaction::CommitsIt, Own::Outside) if path.open_around() => failed.push(path),
                (InTransaction::CommitsIt, Own::Outside) => next.push(path),
                (InTransaction::CommitsIt, Own::Open { .. }) => match locked {
                    Fails::No => next.push(self.ended(path, now)),
                    Fails::Maybe => {
                        failed.push(path.clone());
                        next.push(self.ended(path, now));
                    }
                    Fails::Surely => failed.push(path),
                },
                (InTransaction::OutsideIt, Own::Outside | Own::Open { .. }) => {
                    next.push(self.keep(path, before, now))
                }
                (InTransaction::NotStated, Own::Outside) => {
                    if path.open_around() {
                        failed.push(path.clone());
                    }
                    next.push(path);
                }
                // It may commit, failing as `locked` says, or not.
                (InTransaction::NotStated, Own::Open { .. }) => {
                    match locked {
                        Fails::No => next.push(self.ended(path.clone(), now)),
                        Fails::Maybe => {
                            failed.push(path.clone());
                            next.push(self.ended(path.clone(), now));
                        }
                        Fails::Surely => failed.push(path.clone()),
                    }
                    next.push(path);
                }
            }
        }
        (self.join_tx(Vec::new(), next), failed)
    }
}

/// Two paths alike in all but their states, depth and savepoints, as one,
/// their states by `combine`: the lower depth, `or more` where they differ;
/// their savepoints joined mark by mark where both list the same marks, else
/// loose, one entry per mark. `None` where they differ otherwise.
fn merged<S: Clone>(
    a: &TxPath<S>,
    b: &TxPath<S>,
    combine: &dyn Fn(&S, &S) -> S,
) -> Option<TxPath<S>> {
    if a.chained != b.chained || a.scope != b.scope {
        return None;
    }
    let own = match (&a.own, &b.own) {
        (Own::Outside, Own::Outside) => Own::Outside,
        (
            Own::Open {
                start: xa,
                depth: da,
                savepoints: sa,
                loose: la,
            },
            Own::Open {
                start: xb,
                depth: db,
                savepoints: sb,
                loose: lb,
            },
        ) => {
            let same_marks = !la.savepoints
                && !lb.savepoints
                && sa.len() == sb.len()
                && sa.iter().zip(sb).all(|(x, y)| x.0 == y.0);
            let savepoints = match same_marks {
                true => sa
                    .iter()
                    .zip(sb)
                    .map(|((mark, x), (_, y))| (mark.clone(), combine(x, y)))
                    .collect(),
                false => {
                    let mut out: Vec<(Mark, S)> = Vec::new();
                    for (mark, set) in sa.iter().chain(sb) {
                        match out.iter_mut().find(|(known, _)| known == mark) {
                            Some((_, held)) => *held = combine(held, set),
                            None => out.push((mark.clone(), set.clone())),
                        }
                    }
                    out
                }
            };
            Own::Open {
                start: combine(xa, xb),
                depth: (*da).min(*db),
                savepoints,
                loose: Loose {
                    deeper: la.deeper || lb.deeper || da != db,
                    savepoints: !same_marks,
                },
            }
        }
        (Own::Outside, Own::Open { .. }) | (Own::Open { .. }, Own::Outside) => return None,
    };
    let outer = match (&a.outer, &b.outer) {
        (Some(x), Some(y)) => Some(Box::new(merged(x, y, combine)?)),
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => return None,
    };
    let entered = match (&a.entered, &b.entered) {
        (Some(x), Some(y)) => Some(combine(x, y)),
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => return None,
    };
    Some(TxPath {
        own,
        outer,
        chained: a.chained,
        scope: a.scope,
        entered,
    })
}

/// Whether `path`'s scope has a transaction of its own open.
fn has_own<S>(path: &TxPath<S>) -> bool {
    match path.own {
        Own::Open { .. } => true,
        Own::Outside => false,
    }
}

/// Into `next`, the paths `after` that a transaction's end leaves of one
/// path, with a transaction begun at `now` where `chain` is `AND CHAIN`:
/// where the path's own one ended (`had`); where none was open, which goes
/// on only where the dialect does not state that it raises, both with one
/// begun and with none.
fn chained<S: Clone>(chain: AstChain, had: bool, after: Tx<S>, now: &S, next: &mut Tx<S>) {
    match chain {
        AstChain::Chain => {}
        AstChain::NoChain | AstChain::Unstated => {
            next.extend(after);
            return;
        }
    }
    for path in after {
        if !had {
            next.push(path.clone());
        }
        next.push(match path.own {
            Own::Outside => TxPath {
                own: Own::Open {
                    start: now.clone(),
                    depth: 1,
                    savepoints: Vec::new(),
                    loose: Loose::default(),
                },
                ..path
            },
            Own::Open { .. } => path,
        });
    }
}

/// Whether a statement of `class` cannot run on `path`.
fn refuses<S>(class: TxClass, path: &TxPath<S>) -> bool {
    match class {
        TxClass::Alone => path.in_transaction(),
        TxClass::Definition
        | TxClass::Temporary
        | TxClass::Truncate
        | TxClass::Access
        | TxClass::Runs
        | TxClass::Invokes
        | TxClass::Unknown
        | TxClass::Data => false,
    }
}

/// The latest savepoint of `name` among `savepoints`.
fn named_at<S>(savepoints: &[(Mark, S)], name: Option<&str>) -> Option<usize> {
    let name = name?;
    savepoints.iter().rposition(|(mark, _)| match mark {
        Mark::Named(set) => set == name,
        Mark::Block(_) => false,
    })
}

/// A `DECLARE … HANDLER` a block guards with.
struct Declared {
    action: Vec<usize>,
    /// It resumes after the failing statement.
    resumes: bool,
    /// The class of the conditions it handles, where its typed conditions
    /// are all of one.
    class: Option<AstConditionClass>,
}

/// The class of the conditions a handler handles, where its conditions are
/// all of one class it names by kind.
fn handled_class(handler: &AstDeclareHandlerStmt) -> Option<AstConditionClass> {
    let mut class = None;
    for condition in &handler.conditions {
        let this = match condition.kind {
            AstHandlerConditionKind::SqlException => AstConditionClass::Exception,
            AstHandlerConditionKind::SqlWarning => AstConditionClass::Warning,
            AstHandlerConditionKind::NotFound => AstConditionClass::NotFound,
            AstHandlerConditionKind::SqlState { .. }
            | AstHandlerConditionKind::NamedCondition { .. } => return None,
        };
        match class {
            Some(seen) if seen != this => return None,
            Some(_) | None => class = Some(this),
        }
    }
    class
}

/// A body some handlers guard.
struct Guarded<'g> {
    body: &'g [usize],
    /// The `EXCEPTION` section's or `CATCH`'s handlers, each with whether it
    /// resumes after the failing statement.
    handlers: &'g [(Vec<usize>, bool)],
    /// The actions of the `DECLARE … HANDLER`s among its statements.
    declared: &'g [Declared],
    /// The first statement a resuming handler resumes after.
    resume_from: usize,
    /// The handlers start from the body's changes undone.
    undo: bool,
    /// With `undo`, they also start from them kept.
    keeps: bool,
    /// The error is raised again once a handler ends.
    rethrows: bool,
}

fn resumes(kind: &ExceptionHandlerType) -> bool {
    match kind {
        ExceptionHandlerType::Continue => true,
        ExceptionHandlerType::Simple | ExceptionHandlerType::Exit => false,
    }
}
