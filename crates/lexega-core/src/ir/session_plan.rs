// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The plan of a statement that sets, resets or shows session parameters:
//! Snowflake `ALTER SESSION { SET | UNSET }`, and `SET` / `RESET` as
//! PostgreSQL, Databricks and Redshift write them. Names and values are read
//! from the source here; the facts stay source-free.

use crate::ast::{
    AstAlterSession, AstAlterSessionAction, AstPgSet, AstSettingValueKind, NodeId, PgSetKind,
};
use crate::facts::ddl::SettingValueKind;
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct SessionPlan {
    pub action: SessionAction,
    /// Each parameter named, in order.
    pub parameters: Vec<SessionParamIr>,
    /// Every parameter: `RESET ALL`, `RESET` alone, `SET` alone, `SET -v`.
    pub all: bool,
    pub node_id: NodeId,
    pub span: Span,
}

/// What a session statement does to its parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAction {
    Set,
    /// Back to the default.
    Reset,
    /// The value shown, none changed.
    Show,
}

/// A parameter a session statement names.
#[derive(Debug, Clone)]
pub struct SessionParamIr {
    /// The name as written, each run of whitespace in it one space.
    pub name: String,
    pub name_span: Span,
    /// The value given; none for a reset or a show.
    pub value: Option<SessionValueIr>,
}

/// A value a session statement gives a parameter.
#[derive(Debug, Clone)]
pub struct SessionValueIr {
    /// As written; a string literal's value for a string, a boolean
    /// upper-cased (`TRUE`) as SQL compares one in any case.
    pub text: String,
    pub span: Span,
    pub kind: SettingValueKind,
}

/// Lower a typed [`AstAlterSession`] into a [`SessionPlan`].
pub fn lower_alter_session_to_session_plan(s: &AstAlterSession, source: &str) -> SessionPlan {
    let (action, parameters) = match &s.action {
        AstAlterSessionAction::Set { params, .. } => (
            SessionAction::Set,
            params
                .iter()
                .map(|p| SessionParamIr {
                    name: name_text(source, p.name_span),
                    name_span: p.name_span,
                    value: Some(value(source, p.value_span, p.value_kind)),
                })
                .collect(),
        ),
        AstAlterSessionAction::Unset { params, .. } => (
            SessionAction::Reset,
            params
                .iter()
                .map(|p| SessionParamIr {
                    name: name_text(source, p.name_span),
                    name_span: p.name_span,
                    value: None,
                })
                .collect(),
        ),
    };
    SessionPlan {
        action,
        parameters,
        all: false,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstPgSet`] (`SET` / `RESET`) into a [`SessionPlan`].
pub fn lower_pg_set_to_session_plan(s: &AstPgSet, source: &str) -> SessionPlan {
    let action = match s.kind {
        PgSetKind::SetRole
        | PgSetKind::SetSessionAuthorization
        | PgSetKind::SetSearchPath
        | PgSetKind::SetParameter => SessionAction::Set,
        PgSetKind::ResetRole
        | PgSetKind::ResetSessionAuthorization
        | PgSetKind::ResetSearchPath
        | PgSetKind::ResetParameter
        | PgSetKind::ResetAll => SessionAction::Reset,
        PgSetKind::ShowParameter => SessionAction::Show,
    };
    let parameters = s
        .parameter
        .map(|name_span| SessionParamIr {
            name: name_text(source, name_span),
            name_span,
            value: s.value.map(|given| value(source, given.span, given.kind)),
        })
        .into_iter()
        .collect();
    SessionPlan {
        action,
        parameters,
        all: s.parameter.is_none(),
        node_id: s.node_id,
        span: s.span,
    }
}

fn name_text(source: &str, span: Span) -> String {
    span_text(source, span)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn value(source: &str, span: Span, kind: AstSettingValueKind) -> SessionValueIr {
    let kind = lower_value_kind(kind);
    let text = super::span_extract::literal_value_or_text(span_text(source, span));
    SessionValueIr { text, span, kind }
}

pub(crate) fn lower_value_kind(k: AstSettingValueKind) -> SettingValueKind {
    match k {
        AstSettingValueKind::String => SettingValueKind::String,
        AstSettingValueKind::Number => SettingValueKind::Number,
        AstSettingValueKind::Boolean(_) => SettingValueKind::Boolean,
        AstSettingValueKind::Null => SettingValueKind::Null,
        AstSettingValueKind::Name => SettingValueKind::Name,
        AstSettingValueKind::List | AstSettingValueKind::Other => SettingValueKind::Other,
    }
}

fn span_text(source: &str, span: Span) -> &str {
    source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
}
