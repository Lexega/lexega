// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for Snowflake `ALTER ACCOUNT SET / UNSET <param>`.
//!
//! Account-level parameters govern account-wide security posture
//! (data-unload restrictions, account network policy, key rotation,
//! retention). This carrier resolves the parameter names and values from
//! the source so the facts stay source-free. The AUTHENTICATION POLICY
//! attachment slice is handled by [`super::PolicyAttachmentPlan`]; this
//! plan covers only the generic `SET/UNSET` parameter forms.

use crate::ast::{AstAccountPolicyKind, AstAlterAccount, AstAlterAccountActionKind, NodeId};
use crate::ir::utils::slice_span;
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct AccountPlan {
    /// The account an organization administrator alters; `None` for the
    /// current account.
    pub account_name: Option<Span>,
    pub parameters_set: Vec<AccountParameterIr>,
    pub parameters_unset: Vec<AccountParameterIr>,
    /// `RENAME TO <new_name>`.
    pub renamed_to: Option<Span>,
    /// `RENAME TO … SAVE_OLD_URL = { TRUE | FALSE }`.
    pub save_old_url: Option<bool>,
    /// `DROP OLD [ORGANIZATION] URL`.
    pub dropped_old_url: Option<AccountUrlIr>,
    pub node_id: NodeId,
    pub span: Span,
}

/// Which of an account's URLs `DROP OLD … URL` drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountUrlIr {
    Account,
    Organization,
}

#[derive(Debug, Clone)]
pub struct AccountParameterIr {
    /// Parameter name (upper-cased).
    pub name: String,
    /// Where the name is written; `None` for a bare policy word.
    pub name_span: Option<Span>,
    /// Value text as written, unquoted; empty for UNSET.
    pub value: String,
    /// Where the value is written; `None` for UNSET.
    pub value_span: Option<Span>,
}

/// Lower a generic `ALTER ACCOUNT SET/UNSET` into an [`AccountPlan`].
/// Returns `None` for the AUTHENTICATION POLICY attachment actions (those
/// flow through [`super::PolicyAttachmentPlan`]).
pub fn lower_alter_account_params_to_plan(
    s: &AstAlterAccount,
    source: &str,
) -> Option<AccountPlan> {
    match &s.action.kind {
        AstAlterAccountActionKind::Set { properties, .. } => {
            let parameters_set = properties
                .iter()
                .map(|p| AccountParameterIr {
                    name: upper(source, Some(p.name_span)),
                    name_span: Some(p.name_span),
                    value: written(source, p.value_span),
                    value_span: p.value_span,
                })
                .collect();
            Some(AccountPlan {
                parameters_set,
                ..AccountPlan::empty(s)
            })
        }
        AstAlterAccountActionKind::SetPolicy { kind, policy } => {
            let word = match kind {
                AstAccountPolicyKind::Password => "PASSWORD",
                AstAccountPolicyKind::Session => "SESSION",
                AstAccountPolicyKind::Packages => "PACKAGES",
            };
            let bare = |name: String| AccountParameterIr {
                name,
                name_span: None,
                value: String::new(),
                value_span: None,
            };
            Some(AccountPlan {
                parameters_set: vec![
                    bare(word.to_string()),
                    bare("POLICY".to_string()),
                    bare(upper(source, Some(policy.span))),
                ],
                ..AccountPlan::empty(s)
            })
        }
        AstAlterAccountActionKind::Unset {
            property_name_spans,
            ..
        } => {
            let parameters_unset = property_name_spans
                .iter()
                .map(|sp| AccountParameterIr {
                    name: upper(source, Some(*sp)),
                    name_span: Some(*sp),
                    value: String::new(),
                    value_span: None,
                })
                .collect();
            Some(AccountPlan {
                parameters_unset,
                ..AccountPlan::empty(s)
            })
        }
        AstAlterAccountActionKind::RenameTo {
            new_name,
            save_old_url,
            ..
        } => Some(AccountPlan {
            renamed_to: Some(new_name.span),
            save_old_url: save_old_url.map(|value| upper(source, Some(value)) == "TRUE"),
            ..AccountPlan::empty(s)
        }),
        AstAlterAccountActionKind::DropOldUrl {
            organization_span, ..
        } => Some(AccountPlan {
            dropped_old_url: Some(match organization_span {
                Some(_) => AccountUrlIr::Organization,
                None => AccountUrlIr::Account,
            }),
            ..AccountPlan::empty(s)
        }),
        AstAlterAccountActionKind::SetAuthenticationPolicy { .. }
        | AstAlterAccountActionKind::UnsetAuthenticationPolicy { .. } => None,
    }
}

impl AccountPlan {
    /// The plan of `s` that changes nothing yet.
    fn empty(s: &AstAlterAccount) -> Self {
        Self {
            account_name: s.account_name.as_ref().map(|name| name.span),
            parameters_set: Vec::new(),
            parameters_unset: Vec::new(),
            renamed_to: None,
            save_old_url: None,
            dropped_old_url: None,
            node_id: s.node_id,
            span: s.span,
        }
    }
}

/// Slice a span, trim, strip a trailing list comma (the shared property
/// value scanner includes the separator when a property is followed by
/// another), read a string literal's value, and upper-case.
fn upper(source: &str, span: Option<Span>) -> String {
    written(source, span).to_ascii_uppercase()
}

/// The text at `span` as [`upper`] reads it, with its case kept.
fn written(source: &str, span: Option<Span>) -> String {
    span.and_then(|sp| slice_span(source, sp))
        .map(|t| crate::ir::span_extract::literal_value_or_text(t.trim().trim_end_matches(',')))
        .unwrap_or_default()
}
