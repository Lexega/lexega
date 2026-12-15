// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The cursor a statement declares: `DECLARE c CURSOR … FOR query`, T-SQL's
//! `SET @c = CURSOR … FOR query`, Snowflake's `LET c CURSOR FOR query`. The
//! query lowers as the statement's query; this plan holds the rest.

use crate::ast::types::{AstCursorBinding, AstCursorOption, AstCursorUpdatability, AstIdentifier};
use crate::ast::NodeId;
use crate::lexer::token::Span;

/// What the name a cursor declaration writes names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorHolder {
    /// The cursor itself: `DECLARE c CURSOR`, `LET c CURSOR`.
    Name,
    /// A cursor variable the statement assigns the cursor to: T-SQL's
    /// `SET @c = CURSOR`.
    Variable,
}

/// What a positioned `UPDATE` or `DELETE` through a cursor may change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorUpdatabilityPlan {
    /// `FOR READ ONLY`: nothing.
    ReadOnly,
    /// `FOR UPDATE [OF column, …]`: each column listed, where written;
    /// every column where none is.
    Update { columns: Vec<Span> },
}

/// The cursor a statement declares, its query aside.
#[derive(Debug, Clone)]
pub struct CursorPlan {
    pub node_id: NodeId,
    pub span: Span,
    /// The cursor's name, or the cursor variable's, where written.
    pub name: Span,
    pub holder: CursorHolder,
    /// Each option written, in order.
    pub options: Vec<AstCursorOption>,
    pub updatability: Option<CursorUpdatabilityPlan>,
}

/// The cursor a `DECLARE … CURSOR` or a T-SQL `SET @c = CURSOR` declares.
pub fn lower_declare_cursor_to_cursor_plan(
    node_id: NodeId,
    span: Span,
    binding: &AstCursorBinding,
    cursor_name: &AstIdentifier,
    options: &[AstCursorOption],
    updatability: Option<&AstCursorUpdatability>,
) -> CursorPlan {
    CursorPlan {
        node_id,
        span,
        name: cursor_name.span,
        holder: match binding {
            AstCursorBinding::Declared { .. } => CursorHolder::Name,
            AstCursorBinding::Assigned { .. } => CursorHolder::Variable,
        },
        options: options.to_vec(),
        updatability: updatability.map(|clause| match clause {
            AstCursorUpdatability::ReadOnly { .. } => CursorUpdatabilityPlan::ReadOnly,
            AstCursorUpdatability::Update { columns, .. } => CursorUpdatabilityPlan::Update {
                columns: columns.iter().map(|column| column.span).collect(),
            },
        }),
    }
}

/// The cursor a Snowflake `LET c CURSOR FOR …` declares: no options, no
/// updatability clause.
pub fn lower_let_cursor_to_cursor_plan(
    node_id: NodeId,
    span: Span,
    cursor_name: &AstIdentifier,
) -> CursorPlan {
    CursorPlan {
        node_id,
        span,
        name: cursor_name.span,
        holder: CursorHolder::Name,
        options: Vec::new(),
        updatability: None,
    }
}
