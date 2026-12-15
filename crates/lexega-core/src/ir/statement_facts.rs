// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `StatementFacts` — non-relational sibling tier to [`RelPlan`](crate::ir::plan::RelPlan).
//!
//! Carries facts about a statement that do not change the
//! relational shape but must survive to consumers (locking,
//! output formatting, variable assignment targets, dialect
//! extension clauses, embedded Jinja statement fragments).
//! Putting them on [`RelPlan`](crate::ir::plan::RelPlan) would conflate "what tuples does
//! this plan describe?" with "what happens to the tuples after
//! the plan?".
//!
//! The struct is default-empty. Each field holds a SELECT-clause
//! feature that would otherwise reach `RelPlan::Opaque`.
//!
//! ## Closed-enum discipline
//!
//! `LockStrength`, `WaitPolicy`, `OutputFormat`, and
//! `SelectAsKind` are closed. A new dialect's locking
//! flavor or output format is a new variant —
//! no `String` payloads, no `_ =>` arms.

use crate::ast::NodeId;
use crate::lexer::Span;

/// Non-relational facts about a single statement, carried
/// alongside its [`super::plan::RelPlan`].
///
/// All fields default to their empty / `None` value.
#[derive(Debug, Clone, Default)]
pub struct StatementFacts {
    /// MySQL `SELECT … INTO OUTFILE / DUMPFILE` server-side
    /// file export. At most one per statement (grammar).
    pub file_export: Option<FileExportFact>,

    /// Embedded clause-level Jinja statement fragments
    /// (`{% if cond %} WHERE … {% endif %}` and similar).
    /// Each entry records the AST `NodeId` so consumers can
    /// look up the original fragment AST node, and the span
    /// of the entire Jinja block for diagnostics.
    pub jinja_fragments: Vec<JinjaFragmentRef>,

    /// The names of temporary tables and table variables the statement
    /// reads or writes, as written (T-SQL `#t`, `##t`, `@t`): the session
    /// holds them.
    pub session_tables: Vec<Span>,

    /// Each table the statement names under an alias: the span of the
    /// table's name and of the alias (`FROM orders AS o`, `UPDATE orders
    /// o`).
    pub table_aliases: Vec<(Span, Span)>,

    /// The integers lowering reads as column positions (`GROUP BY 1`, an
    /// integer key of a pipe `AGGREGATE`): no value, so a report prints
    /// them.
    pub positions: Vec<Span>,
}

impl StatementFacts {
    /// Construct a default-empty `StatementFacts`. Equivalent
    /// to [`Default::default`] — provided as a named
    /// constructor so call sites read clearly.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns `true` when no field has been populated. Used
    /// by consumers that want to skip facts entirely on
    /// statements where lowering had nothing non-relational
    /// to record.
    pub fn is_empty(&self) -> bool {
        let StatementFacts {
            file_export,
            jinja_fragments,
            session_tables,
            table_aliases,
            positions,
        } = self;
        file_export.is_none()
            && jinja_fragments.is_empty()
            && session_tables.is_empty()
            && table_aliases.is_empty()
            && positions.is_empty()
    }
}

/// MySQL `SELECT … INTO OUTFILE 'file'` / `INTO DUMPFILE 'file'` —
/// server-side file export of the result set.
#[derive(Debug, Clone, PartialEq)]
pub struct FileExportFact {
    pub kind: FileExportKind,
    /// File-path string literal as written, including quotes.
    pub file_path: String,
    /// Where the file path is written.
    pub file_span: Span,
    /// Span covering the whole INTO clause.
    pub span: Span,
}

/// File-export target form. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileExportKind {
    /// `INTO OUTFILE` — formatted text export with optional
    /// CHARACTER SET / FIELDS / LINES options.
    Outfile,
    /// `INTO DUMPFILE` — single-row raw binary export.
    Dumpfile,
}

/// Reference to an embedded Jinja statement fragment. Carries
/// the AST `NodeId` so consumers can look up the full fragment
/// (statement, elif/else branches, delimiters) on demand.
#[derive(Debug, Clone)]
pub struct JinjaFragmentRef {
    /// AST node id of the originating
    /// [`crate::ast::JinjaStatementFragment`].
    pub node_id: NodeId,
    /// Span covering the entire `{% … %} … {% end… %}` block.
    pub span: Span,
}
