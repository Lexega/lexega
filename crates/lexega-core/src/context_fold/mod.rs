// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The script-context fold: the session, names and values in force at each
//! statement of a script, and how they are read along
//! the script's paths.

#[doc(hidden)]
pub mod bodies;
#[doc(hidden)]
pub mod held_texts;
#[doc(hidden)]
pub mod hooks;
#[doc(hidden)]
pub mod in_force;
#[doc(hidden)]
pub mod keys;
#[doc(hidden)]
pub mod namespace;
#[doc(hidden)]
pub mod objects;
#[doc(hidden)]
pub mod prepass;
#[doc(hidden)]
pub mod read;
#[doc(hidden)]
pub mod session;
pub(crate) mod straight_line;
pub use prepass::ScriptPrepass;
#[doc(hidden)]
pub mod settle;
#[doc(hidden)]
pub mod steps;
#[doc(hidden)]
pub mod text_effects;
#[doc(hidden)]
pub mod text_flows;
#[doc(hidden)]
pub mod touches;
#[doc(hidden)]
pub mod variables;

pub use crate::context_fold::in_force::RoutinePlace;
use crate::context_fold::variables::VariableScope;
use crate::{ast, facts, IdentKey};

/// A statement of a script at any depth: the
/// statement that holds it, the body it holds statements in, and the keys
/// of the parameters of the procedure or function it creates.
#[derive(Debug, Clone)]
pub struct FoldStatement {
    pub parent: Option<usize>,
    /// The body of its holder that holds it may not run it
    /// ([`body_may_skip`]).
    pub may_skip: bool,
    /// Which of its holder's bodies holds it ([`body_places`]).
    in_body: Option<usize>,
    body: Option<facts::EnclosingKind>,
    parameters: Vec<IdentKey>,
    /// Where the variables it names live.
    scope: VariableScope,
}

/// Which of a script's statements, each named by where it starts, ran where
/// another does.
pub(super) struct StatementOrder<'a> {
    statements: &'a [FoldStatement],
    /// The innermost statement that starts at each place.
    by_start: std::collections::BTreeMap<u32, usize>,
}

impl<'a> StatementOrder<'a> {
    pub(super) fn of(
        statements: &'a [FoldStatement],
        statement_at: &std::collections::BTreeMap<(u32, u32), usize>,
    ) -> Self {
        let mut by_start = std::collections::BTreeMap::new();
        // The shortest of those that start at one place comes first.
        for ((start, _), &at) in statement_at {
            by_start.entry(*start).or_insert(at);
        }
        Self {
            statements,
            by_start,
        }
    }

    /// The statement that starts at `start` and those that hold it, from the
    /// innermost.
    fn holders(&self, start: u32) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(self.by_start.get(&start).copied(), |&at| {
            self.statements.get(at)?.parent
        })
    }

    /// Whether the statement at `earlier`, written before the one at `later`,
    /// ran wherever that one runs: no branch, loop or handler it is in may be
    /// skipped on the way there, but one that holds both.
    pub(super) fn surely_ran(&self, earlier: u32, later: u32) -> bool {
        let body = |at: usize| {
            let held = self.statements.get(at)?;
            Some((held.parent?, held.in_body?))
        };
        let around: Vec<usize> = self.holders(later).collect();
        self.holders(earlier)
            .take_while(|at| !around.contains(at))
            .all(|at| {
                self.statements.get(at).is_some_and(|held| !held.may_skip)
                    || body(at).is_some_and(|own| around.iter().any(|&at| body(at) == Some(own)))
            })
    }

    /// The innermost loop that holds both the statement at `a` and the one at
    /// `b`.
    pub(super) fn loop_around(&self, a: u32, b: u32) -> Option<usize> {
        use facts::script_context::ControlFlowKind;
        let around: Vec<usize> = self.holders(b).collect();
        self.holders(a)
            .filter(|at| around.contains(at))
            .find(
                |&at| match self.statements.get(at).and_then(|held| held.body.as_ref()) {
                    Some(facts::EnclosingKind::ControlFlow { flow_kind }) => match flow_kind {
                        ControlFlowKind::While
                        | ControlFlowKind::For
                        | ControlFlowKind::Loop
                        | ControlFlowKind::Repeat => true,
                        ControlFlowKind::If | ControlFlowKind::Case | ControlFlowKind::TryCatch => {
                            false
                        }
                    },
                    Some(
                        facts::EnclosingKind::Procedure { .. }
                        | facts::EnclosingKind::Function { .. }
                        | facts::EnclosingKind::Trigger { .. }
                        | facts::EnclosingKind::Event { .. }
                        | facts::EnclosingKind::Task { .. }
                        | facts::EnclosingKind::Pipe { .. }
                        | facts::EnclosingKind::Rule { .. }
                        | facts::EnclosingKind::Block
                        | facts::EnclosingKind::Handler,
                    )
                    | None => false,
                },
            )
    }

    /// Whether the statement at `start` is in the one `holder` places.
    pub(super) fn is_in(&self, start: u32, holder: usize) -> bool {
        self.holders(start).any(|at| at == holder)
    }
}

/// The body that holds each statement the bodies of `holders` hold, by the
/// statement's address: its place among its holder's bodies, and its role.
fn body_places<'s>(
    holders: impl Iterator<Item = &'s ast::AstStmt>,
) -> std::collections::HashMap<*const ast::AstStmt, (usize, ast::BodyRole)> {
    let mut places = std::collections::HashMap::new();
    for holder in holders {
        for (place, body) in holder.bodies().iter().enumerate() {
            for held in body.stmts {
                places.insert(std::ptr::from_ref(held), (place, body.role));
            }
        }
    }
    places
}

/// Whether a body of the role `role` may not run where its holder runs: a
/// branch or an `ELSE`, a loop's body, a handler's, a `CATCH` block's. A
/// block's own statements, a `TRY` block's, a `DO` block's and the statements
/// a statement runs as part of itself run.
pub(super) fn body_may_skip(role: ast::BodyRole) -> bool {
    match role {
        ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction => true,
        ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::Routine
        | ast::BodyRole::InsertExec
        | ast::BodyRole::Query => false,
    }
}
