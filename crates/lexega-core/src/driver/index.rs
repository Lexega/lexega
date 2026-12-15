// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! From a span of the script's text to the statement that holds it, in the
//! context where that statement is written: the script for a top-level
//! statement, a definition context for a routine's body, an anonymous
//! context for a `DO` block's. Each statement of the script's text is
//! written in exactly one of these.

use std::collections::HashMap;

use crate::ast::{AstScript, BodyRole};
use crate::lexer::Span;

use super::children::{children, ChildKind, FlatTable};
use super::{ContextId, ContextKind, ContextTree, Position};

/// The innermost statement holding a span of the script's text.
pub struct PathIndex {
    spans: Vec<Span>,
    kids: Vec<Siblings>,
    roots: Siblings,
    written: Vec<ContextId>,
}

/// Statements one holds, or the script's top-level ones, in their order,
/// with the furthest any of each prefix ends and the earliest any of each
/// suffix starts: a statement's span may hold a sibling's before it.
struct Siblings {
    list: Vec<usize>,
    reach: Vec<u32>,
    low: Vec<u32>,
}

impl PathIndex {
    /// The index of `script` with the contexts `tree` holds.
    pub fn new(script: &AstScript, tree: &ContextTree) -> Self {
        let table = FlatTable::new(&script.stmts);
        // The definition or anonymous context opened for a holder's routine
        // body, by the context the holder is written in.
        let mut opened: HashMap<Position, ContextId> = HashMap::new();
        for (id, info) in tree.contexts() {
            let (Some(kind), Some(holder)) = (info.kind, info.holder) else {
                continue;
            };
            let writes = match kind {
                ContextKind::Definition | ContextKind::Anonymous => true,
                ContextKind::Call
                | ContextKind::Trigger
                | ContextKind::Rule
                | ContextKind::Dynamic
                | ContextKind::Prepared => false,
            };
            if writes && tree.own_text(holder.context).is_none() {
                opened.entry(holder).or_insert(id);
            }
        }
        let mut written = vec![ContextId::ROOT; table.len()];
        // Preorder: a holder's context is known before its children's.
        for parent in 0..table.len() {
            let outer = written[parent];
            for &kid in table.kids(parent) {
                written[kid] = outer;
            }
            let holder = Position {
                context: outer,
                index: parent,
            };
            let Some(&id) = opened.get(&holder) else {
                continue;
            };
            for child in children(&table, parent).unwrap_or_default() {
                let routine = match child.kind {
                    ChildKind::Body(role) => match role {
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
                    },
                    ChildKind::Value => false,
                };
                if routine {
                    for &stmt in &child.stmts {
                        written[stmt] = id;
                    }
                }
            }
        }
        let spans: Vec<Span> = (0..table.len())
            .filter_map(|i| table.stmt(i).map(|stmt| stmt.span()))
            .collect();
        let siblings = |list: Vec<usize>| {
            let span = |i: usize| spans.get(i).copied().unwrap_or_default();
            let reach = list
                .iter()
                .scan(0u32, |furthest, &i| {
                    *furthest = (*furthest).max(span(i).end);
                    Some(*furthest)
                })
                .collect();
            let mut low: Vec<u32> = list
                .iter()
                .rev()
                .scan(u32::MAX, |earliest, &i| {
                    *earliest = (*earliest).min(span(i).start);
                    Some(*earliest)
                })
                .collect();
            low.reverse();
            Siblings { list, reach, low }
        };
        let kids = (0..table.len())
            .map(|i| siblings(table.kids(i).to_vec()))
            .collect();
        let roots = siblings(table.roots().to_vec());
        PathIndex {
            spans,
            kids,
            roots,
            written,
        }
    }

    /// The innermost statement whose span holds `span`, where any does.
    pub fn innermost(&self, span: Span) -> Option<Position> {
        self.holders(span).pop()
    }

    /// Every statement whose span holds `span`, outermost first, each in
    /// the context where it is written.
    pub fn holders(&self, span: Span) -> Vec<Position> {
        let mut out = Vec::new();
        let mut next = self.holding(&self.roots, span);
        while let Some(at) = next {
            out.push(self.position(at));
            next = self.kids.get(at).and_then(|kids| self.holding(kids, span));
        }
        out
    }

    /// The first of `siblings`, in their order, whose span holds `span`:
    /// none before the first to reach its end, none after the last to start
    /// at or before its start.
    fn holding(&self, siblings: &Siblings, span: Span) -> Option<usize> {
        let first = siblings.reach.partition_point(|&end| end < span.end);
        for (k, &i) in siblings.list.iter().enumerate().skip(first) {
            if siblings.low.get(k).is_some_and(|&low| low > span.start) {
                return None;
            }
            if self
                .spans
                .get(i)
                .is_some_and(|s| s.start <= span.start && span.end <= s.end)
            {
                return Some(i);
            }
        }
        None
    }

    /// The top-level statement of the script before the first to end past
    /// `offset`.
    pub fn preceding(&self, offset: u32) -> Option<Position> {
        let reached = self.roots.reach.partition_point(|&end| end <= offset);
        let &last = self.roots.list.get(reached.checked_sub(1)?)?;
        Some(self.position(last))
    }

    fn position(&self, index: usize) -> Position {
        Position {
            context: self.written.get(index).copied().unwrap_or(ContextId::ROOT),
            index,
        }
    }
}
