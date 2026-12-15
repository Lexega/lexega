// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for `CREATE / ALTER / DROP CONNECTION` (Databricks
//! Unity Catalog foreign-connection lifecycle).
//!
//! Sibling-tier fact analogous to [`super::CatalogPlan`]: typed
//! projection of the AST that downstream
//! `derive_facts_from_connection_plan` folds into a public
//! `StatementFacts.ddl.connection` carrier.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    types::AlterConnectionAction, AstAlterConnection, AstCreateConnection, AstDropConnection,
    NodeId,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct ConnectionPlan {
    pub action: ConnectionAction,
    pub target: Option<ConnectionTarget>,
    pub options: ConnectionOptions,
    /// True when the CREATE statement carries `TYPE <connector>`.
    pub type_present: bool,
    /// True when the CREATE statement carries `OPTIONS (…)`.
    pub options_present: bool,
    /// The entries of the CREATE statement's `OPTIONS (…)`, in order.
    pub(crate) settings: Vec<super::table_plan::IrTableProperty>,
    /// True when the CREATE statement carries `COMMENT '<text>'`.
    pub comment_present: bool,
    /// True for Snowflake `CREATE CONNECTION … AS REPLICA OF <src>` — an
    /// inbound replica of a connection in another account.
    pub is_replica: bool,
    /// Typed list of `ALTER CONNECTION` action variants in source order.
    /// Empty on `Create` and `Drop`.
    pub(crate) actions: Vec<IrConnectionAlterAction>,
    /// The principal `ALTER CONNECTION … [SET] OWNER TO <principal>` makes
    /// the connection's owner; `None` for any other statement.
    pub(crate) new_owner: Option<super::privilege_plan::PrivilegeGrantee>,
    /// The name `RENAME TO` gives the object.
    pub renamed_to: Option<ConnectionTarget>,
    pub node_id: NodeId,
    pub span: Span,
}

/// IR-internal mirror of [`crate::ast::types::AlterConnectionAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrConnectionAlterAction {
    OwnerTo,
    RenameTo,
    Options,
    EnableFailover,
    DisableFailover,
    Primary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionAction {
    Create,
    Alter,
    Drop,
}

#[derive(Debug, Clone)]
pub struct ConnectionTarget {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
}

pub fn lower_create_connection_to_connection_plan(
    s: &AstCreateConnection,
    source: &str,
) -> ConnectionPlan {
    ConnectionPlan {
        renamed_to: None,
        action: ConnectionAction::Create,
        target: Some(target_from_span(source, s.connection_name_span)),
        options: ConnectionOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists),
            if_exists: false,
        },
        type_present: s.type_span.is_some(),
        options_present: s.options_span.is_some(),
        settings: s
            .options
            .iter()
            .map(|entry| {
                super::table_plan::table_property(
                    source,
                    entry.key_span,
                    entry.value.as_ref(),
                    entry.value_span,
                    false,
                )
            })
            .collect(),
        comment_present: s.comment_keyword_span.is_some(),
        is_replica: s.replica_of_span.is_some(),
        actions: Vec::new(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_alter_connection_to_connection_plan(
    s: &AstAlterConnection,
    source: &str,
) -> ConnectionPlan {
    let action = classify_alter_action(&s.action);
    // The entries an `OPTIONS (…)` sets.
    let settings = match &s.action {
        AlterConnectionAction::Options { options, .. } => options
            .iter()
            .map(|entry| {
                super::table_plan::table_property(
                    source,
                    entry.key_span,
                    entry.value.as_ref(),
                    entry.value_span,
                    false,
                )
            })
            .collect(),
        AlterConnectionAction::OwnerTo { .. }
        | AlterConnectionAction::RenameTo { .. }
        | AlterConnectionAction::EnableFailover { .. }
        | AlterConnectionAction::DisableFailover { .. }
        | AlterConnectionAction::Primary { .. } => Vec::new(),
    };
    ConnectionPlan {
        renamed_to: match &s.action {
            AlterConnectionAction::RenameTo { new_name_span, .. } => {
                Some(target_from_span(source, *new_name_span))
            }
            AlterConnectionAction::OwnerTo { .. }
            | AlterConnectionAction::Options { .. }
            | AlterConnectionAction::EnableFailover { .. }
            | AlterConnectionAction::DisableFailover { .. }
            | AlterConnectionAction::Primary { .. } => None,
        },
        action: ConnectionAction::Alter,
        target: Some(target_from_span(source, s.connection_name_span)),
        options: ConnectionOptions::default(),
        type_present: false,
        options_present: false,
        settings,
        comment_present: false,
        is_replica: false,
        actions: vec![action],
        new_owner: match &s.action {
            AlterConnectionAction::OwnerTo {
                owner_name_span, ..
            } => Some(super::privilege_plan::unqualified_grantee(*owner_name_span)),
            AlterConnectionAction::RenameTo { .. }
            | AlterConnectionAction::Options { .. }
            | AlterConnectionAction::EnableFailover { .. }
            | AlterConnectionAction::DisableFailover { .. }
            | AlterConnectionAction::Primary { .. } => None,
        },
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_drop_connection_to_connection_plan(
    s: &AstDropConnection,
    source: &str,
) -> ConnectionPlan {
    ConnectionPlan {
        renamed_to: None,
        action: ConnectionAction::Drop,
        target: Some(target_from_span(source, s.connection_name_span)),
        options: ConnectionOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists,
        },
        type_present: false,
        options_present: false,
        settings: Vec::new(),
        comment_present: false,
        is_replica: false,
        actions: Vec::new(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

fn classify_alter_action(action: &AlterConnectionAction) -> IrConnectionAlterAction {
    match action {
        AlterConnectionAction::OwnerTo { .. } => IrConnectionAlterAction::OwnerTo,
        AlterConnectionAction::RenameTo { .. } => IrConnectionAlterAction::RenameTo,
        AlterConnectionAction::Options { .. } => IrConnectionAlterAction::Options,
        AlterConnectionAction::EnableFailover { .. } => IrConnectionAlterAction::EnableFailover,
        AlterConnectionAction::DisableFailover { .. } => IrConnectionAlterAction::DisableFailover,
        AlterConnectionAction::Primary { .. } => IrConnectionAlterAction::Primary,
    }
}

fn target_from_span(source: &str, span: Span) -> ConnectionTarget {
    let raw = source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
        .trim();
    ConnectionTarget {
        name: raw.to_string(),
        span,
    }
}
