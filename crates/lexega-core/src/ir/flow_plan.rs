// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for a Databricks pipeline flow: `CREATE FLOW … AS
//! {AUTO CDC | APPLY CHANGES | INSERT} [ONCE] INTO …`, the statement
//! `APPLY CHANGES INTO …` and a streaming table's `FLOW` clause. Holds the
//! table the flow writes, the relation a change flow reads, and a change
//! flow's options.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AstCreateFlow, AstExpr, AstFlowMode, AstFlowSource, AstFlowStorage, AstStmt, AstTableFlow,
    AstTableFlowKind, NodeId,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct FlowPlan {
    pub action: FlowAction,
    pub mode: FlowMode,
    /// `ONCE` is written: the flow runs one time.
    pub once: bool,
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    /// The flow's name; `None` for `APPLY CHANGES INTO` and a streaming
    /// table's `FLOW` clause, which name none.
    pub name: Option<super::ddl_plan::DdlTarget>,
    /// The table the flow writes.
    pub target: Option<super::ddl_plan::DdlTarget>,
    /// The relation a change flow reads by name.
    pub source: Option<super::ddl_plan::DdlTarget>,
    /// A change flow reads the query of `FROM SNAPSHOT (…)`.
    pub from_snapshot: bool,
    /// The columns of `KEYS (…)`, as written, and where.
    pub keys: Vec<(String, Span)>,
    /// The expression of `SEQUENCE BY`, as written, and where.
    pub sequence_by: Option<(String, Span)>,
    /// The number of `STORED AS SCD TYPE <n>`.
    pub scd_type: Option<u8>,
    /// `APPLY AS DELETE WHEN` is written.
    pub apply_as_delete: bool,
    /// `APPLY AS TRUNCATE WHEN` is written.
    pub apply_as_truncate: bool,
    /// `IGNORE NULL UPDATES` is written.
    pub ignore_null_updates: bool,
    pub node_id: NodeId,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowAction {
    Create,
}

/// What a flow does with its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowMode {
    /// `AUTO CDC [ONCE] INTO`
    AutoCdc,
    /// `APPLY CHANGES INTO`
    ApplyChanges,
    /// `INSERT [ONCE] INTO … BY NAME`
    Insert,
}

pub fn lower_create_flow_to_flow_plan(s: &AstCreateFlow, source: &str) -> FlowPlan {
    let named = |name: Option<&crate::ast::AstObjectRef>| {
        name.and_then(|name| super::lower_ddl::target_from_name(name, source))
    };
    let (mode, once, target, changes) = match &s.mode {
        AstFlowMode::AutoCdc { once, changes } => (
            FlowMode::AutoCdc,
            *once,
            changes.target.as_ref(),
            Some(&**changes),
        ),
        AstFlowMode::ApplyChanges(changes) => (
            FlowMode::ApplyChanges,
            false,
            changes.target.as_ref(),
            Some(&**changes),
        ),
        AstFlowMode::Insert(insert) => {
            let insert = inserted(insert);
            (
                FlowMode::Insert,
                insert.is_some_and(|insert| insert.once_span.is_some()),
                insert.and_then(|insert| insert.target_table.as_ref()),
                None,
            )
        }
    };
    flow_plan(
        FlowWritten {
            mode,
            once,
            disposition: CreateDisposition::of(s.or_clause, false),
            name: named(s.name.as_ref()),
            target: named(target),
            changes,
            node_id: s.node_id,
            span: s.span,
        },
        source,
    )
}

/// The flow a Databricks streaming table's `FLOW` clause defines: it writes
/// the table, `target`, and has no name.
pub(crate) fn lower_table_flow_to_flow_plan(
    flow: &AstTableFlow,
    target: Option<super::ddl_plan::DdlTarget>,
    disposition: CreateDisposition,
    node_id: NodeId,
    source: &str,
) -> FlowPlan {
    let (mode, once, changes) = match &flow.kind {
        AstTableFlowKind::AutoCdc { once, changes } => (FlowMode::AutoCdc, *once, Some(&**changes)),
        AstTableFlowKind::Insert { once, .. } => (FlowMode::Insert, *once, None),
    };
    flow_plan(
        FlowWritten {
            mode,
            once,
            disposition,
            name: None,
            target,
            changes,
            node_id,
            span: flow.span,
        },
        source,
    )
}

/// What a flow's statement writes of it, before its change clauses are
/// read.
struct FlowWritten<'a> {
    mode: FlowMode,
    once: bool,
    disposition: CreateDisposition,
    name: Option<super::ddl_plan::DdlTarget>,
    target: Option<super::ddl_plan::DdlTarget>,
    changes: Option<&'a crate::ast::AstFlowChanges>,
    node_id: NodeId,
    span: Span,
}

fn flow_plan(flow: FlowWritten<'_>, source: &str) -> FlowPlan {
    let written = |span: Span| {
        source
            .get(span.start as usize..span.end as usize)
            .unwrap_or("")
    };
    let named = |name: Option<&crate::ast::AstObjectRef>| {
        name.and_then(|name| super::lower_ddl::target_from_name(name, source))
    };
    let FlowWritten {
        mode,
        once,
        disposition,
        name,
        target,
        changes,
        node_id,
        span,
    } = flow;
    let relation = changes.and_then(|changes| match &changes.source {
        AstFlowSource::Relation(name) => name.as_ref(),
        AstFlowSource::StreamCall(_) | AstFlowSource::Snapshot { .. } => None,
    });
    let from_snapshot = changes.is_some_and(|changes| match &changes.source {
        AstFlowSource::Relation(_) | AstFlowSource::StreamCall(_) => false,
        AstFlowSource::Snapshot { .. } => true,
    });
    let options = changes.map(|changes| &changes.options);
    FlowPlan {
        action: FlowAction::Create,
        mode,
        once,
        disposition,
        name,
        target,
        source: named(relation),
        from_snapshot,
        keys: changes
            .map(|changes| changes.keys.as_slice())
            .unwrap_or_default()
            .iter()
            .map(|key| (written(key.span).trim_matches('`').to_string(), key.span))
            .collect(),
        sequence_by: options
            .and_then(|options| options.sequence_by.as_deref())
            .map(AstExpr::span)
            .map(|span| (written(span).to_string(), span)),
        scd_type: options
            .and_then(|options| options.stored_as)
            .and_then(|stored| match stored {
                AstFlowStorage::ScdType(number) => written(number).trim().parse().ok(),
                AstFlowStorage::Bitemporal => None,
            }),
        apply_as_delete: options.is_some_and(|options| options.apply_as_delete.is_some()),
        apply_as_truncate: options.is_some_and(|options| options.apply_as_truncate.is_some()),
        ignore_null_updates: options.is_some_and(|options| options.ignore_null_updates.is_some()),
        node_id,
        span,
    }
}

/// The insert an insert flow runs, where its statement parsed as one.
fn inserted(stmt: &AstStmt) -> Option<&crate::ast::AstInsert> {
    if let AstStmt::Insert(insert) = stmt {
        return Some(insert);
    }
    None
}
