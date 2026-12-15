// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The driver's own enumeration of what a statement holds: its bodies, each
//! with its role, and the nested values the flatten order adds beside them
//! (a scalar query an assignment takes, a CETAS query, a writing CTE). A
//! statement is handed to a domain in phases, in the order they run:
//! [`Phase::Values`], [`Phase::Before`], its bodies by the path rules,
//! [`Phase::HolderEnd`], [`Phase::After`].

use crate::ast::{AstStmt, BodyRole};

/// Where a step stands in its statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Phase {
    /// Before the statement's nested values run: a scalar subquery, the
    /// value of `RETURN (SELECT …)`, a CETAS query, a writing CTE.
    Values,
    /// The statement's own effect up to its bodies: a condition, the whole
    /// effect of a statement that holds no body.
    Before,
    /// Its effect after its bodies: `INSERT … EXEC`'s write.
    HolderEnd,
    /// The state the next statement sees.
    After,
}

/// What a child of a statement is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildKind {
    /// One of its bodies.
    Body(BodyRole),
    /// A statement one of its values holds.
    Value,
}

/// A body or a nested value of a statement: its statements, by index in
/// the flatten order of the source.
#[derive(Debug, Clone)]
pub(crate) struct Child {
    pub(crate) kind: ChildKind,
    pub(crate) stmts: Vec<usize>,
}

/// A source's statements in the flatten order with nested values, each
/// with the statement holding it, the statements it holds directly, and
/// where its subtree ends.
pub(crate) struct FlatTable<'s> {
    entries: Vec<(&'s AstStmt, Option<usize>)>,
    kids: Vec<Vec<usize>>,
    ends: Vec<usize>,
    roots: Vec<usize>,
}

impl<'s> FlatTable<'s> {
    /// The table of `stmts`, a script's or a body's top-level statements,
    /// in the order the per-statement evaluation enumerates them.
    pub(crate) fn new(stmts: &'s [AstStmt]) -> Self {
        let mut entries = Vec::new();
        for stmt in stmts {
            crate::flatten::flatten_statement_tree(stmt, None, &mut entries);
        }
        let mut kids = vec![Vec::new(); entries.len()];
        let mut roots = Vec::new();
        for (index, &(_, parent)) in entries.iter().enumerate() {
            match parent {
                Some(parent) => kids[parent].push(index),
                None => roots.push(index),
            }
        }
        // Preorder: a subtree ends where its last descendant's does.
        let mut ends: Vec<usize> = (0..entries.len()).map(|index| index + 1).collect();
        for index in (0..entries.len()).rev() {
            if let Some(&last) = kids[index].last() {
                ends[index] = ends[last];
            }
        }
        FlatTable {
            entries,
            kids,
            ends,
            roots,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn stmt(&self, index: usize) -> Option<&'s AstStmt> {
        self.entries.get(index).map(|&(stmt, _)| stmt)
    }

    pub(crate) fn parent(&self, index: usize) -> Option<usize> {
        self.entries.get(index).and_then(|&(_, parent)| parent)
    }

    pub(crate) fn kids(&self, index: usize) -> &[usize] {
        self.kids.get(index).map_or(&[], Vec::as_slice)
    }

    /// The index after the last statement of `index`'s subtree.
    pub(crate) fn end(&self, index: usize) -> usize {
        self.ends.get(index).copied().unwrap_or(index + 1)
    }

    /// The top-level statements, in order.
    pub(crate) fn roots(&self) -> &[usize] {
        &self.roots
    }
}

/// The bodies of the statement at `at`, in the order [`AstStmt::bodies`]
/// gives them, then each nested value the flatten order holds beside them.
/// `None` where the table holds none of its bodies' statements although it
/// has some: the flatten order did not descend that deep, so the driver
/// reads it as a statement with no children.
pub(crate) fn children(table: &FlatTable<'_>, at: usize) -> Option<Vec<Child>> {
    let stmt = table.stmt(at)?;
    let kids = table.kids(at);
    let mut next = 0;
    let mut out = Vec::new();
    for body in stmt.bodies() {
        let mut stmts = Vec::with_capacity(body.stmts.len());
        for held in body.stmts {
            let kid = *kids.get(next)?;
            if !table.stmt(kid).is_some_and(|s| std::ptr::eq(s, held)) {
                return None;
            }
            stmts.push(kid);
            next += 1;
        }
        out.push(Child {
            kind: ChildKind::Body(body.role),
            stmts,
        });
    }
    out.extend(kids.iter().skip(next).map(|&kid| Child {
        kind: ChildKind::Value,
        stmts: vec![kid],
    }));
    Some(out)
}
