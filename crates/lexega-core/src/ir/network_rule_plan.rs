// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for Snowflake `CREATE / ALTER / DROP NETWORK RULE`.
//!
//! Sibling-tier carrier analogous to [`super::SecretPlan`]: typed
//! projection of the AST that `derive_facts_from_network_rule_plan`
//! folds into the public `StatementFacts.ddl.network_rule` carrier.
//!
//! The VALUE_LIST entries are the actual network destinations/origins
//! (hosts, IPs, VPC endpoint ids) — the primitives that network
//! policies and external-access integrations reference by rule name.
//! Editing a rule changes network posture without touching any policy,
//! so the typed values are the exposure surface. Which destinations
//! are acceptable is YAML policy.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AstAlterNetworkRule, AstAlterNetworkRuleActionKind, AstCreateNetworkRule, AstDrop,
    AstObjectProperty, NodeId,
};
use crate::ir::utils::slice_span;
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct NetworkRulePlan {
    pub action: NetworkRuleAction,
    pub target: Option<NetworkRuleTarget>,
    pub options: NetworkRuleOptions,
    /// `TYPE = <value>` (upper-cased), e.g. `IPV4`, `HOST_PORT`,
    /// `AWSVPCEID`, `COMPUTE_POOL`.
    pub rule_type: Option<String>,
    /// `MODE = <value>` (upper-cased): `INGRESS`, `INTERNAL_STAGE`,
    /// `SNOWFLAKE_MANAGED_STORAGE_VOLUME`, `EGRESS`.
    pub mode: Option<String>,
    /// `VALUE_LIST = (…)` entries, unquoted and trimmed.
    /// Each `VALUE_LIST` entry, dequoted, and where it is written.
    pub value_list: Vec<(String, Span)>,
    /// A `VALUE_LIST` assignment was present (CREATE or ALTER SET).
    pub had_set_value_list: bool,
    /// Other property names written by `ALTER … SET` (upper-cased;
    /// VALUE_LIST and MODE, which have slots of their own, excluded), or
    /// by `CREATE` beside TYPE, MODE, VALUE_LIST and COMMENT.
    pub set_property_names: Vec<String>,
    /// Property names removed by `ALTER … UNSET` (upper-cased).
    pub unset_property_names: Vec<String>,
    pub node_id: NodeId,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkRuleAction {
    Create,
    Alter,
    Drop,
}

/// How a statement gives its network rule a `MODE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRuleModeGiven {
    /// `MODE = <value>` written (upper-cased).
    Written(String),
    /// A `CREATE` that writes no `MODE`: Snowflake's default, `INGRESS`.
    Default,
}

impl NetworkRuleModeGiven {
    /// The `MODE` given, upper-cased.
    pub fn mode(&self) -> &str {
        match self {
            Self::Written(mode) => mode,
            Self::Default => "INGRESS",
        }
    }
}

/// Where the `MODE` of the network rule a statement acts on is known from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRuleModeKnown {
    /// The statement gives it.
    Given(NetworkRuleModeGiven),
    /// The statements before it in the script leave the rule with it.
    Earlier(String),
    /// Neither says.
    Unknown,
}

impl NetworkRulePlan {
    /// The `MODE` the statement gives its rule: the one it writes, else
    /// the default where it creates the rule. `None` for an `ALTER` that
    /// sets none and for a `DROP`.
    pub fn mode_given(&self) -> Option<NetworkRuleModeGiven> {
        match (&self.mode, self.action) {
            (Some(mode), NetworkRuleAction::Create | NetworkRuleAction::Alter) => {
                Some(NetworkRuleModeGiven::Written(mode.clone()))
            }
            (None, NetworkRuleAction::Create) => Some(NetworkRuleModeGiven::Default),
            (None, NetworkRuleAction::Alter | NetworkRuleAction::Drop)
            | (Some(_), NetworkRuleAction::Drop) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NetworkRuleTarget {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkRuleOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
}

/// Lower a typed [`AstCreateNetworkRule`] into a [`NetworkRulePlan`].
pub fn lower_create_network_rule_to_network_rule_plan(
    s: &AstCreateNetworkRule,
    source: &str,
) -> NetworkRulePlan {
    let mut plan = NetworkRulePlan {
        action: NetworkRuleAction::Create,
        target: Some(target_from_span(source, s.name_span)),
        options: NetworkRuleOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
            if_exists: false,
        },
        rule_type: upper_text(source, s.type_value_span),
        mode: upper_text(source, s.mode_value_span),
        value_list: s
            .properties
            .iter()
            .find(|prop| prop.value_span.is_some() && prop.value_span == s.value_list_span)
            .map(|prop| value_list(source, prop))
            .unwrap_or_default(),
        had_set_value_list: s.value_list_span.is_some(),
        set_property_names: Vec::new(),
        unset_property_names: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    };
    fold_other_properties(&mut plan, &s.properties, source);
    plan
}

/// Lower a typed [`AstAlterNetworkRule`] into a [`NetworkRulePlan`].
///
/// Closed-enum exhaustive `match` over [`AstAlterNetworkRuleActionKind`].
pub fn lower_alter_network_rule_to_network_rule_plan(
    s: &AstAlterNetworkRule,
    source: &str,
) -> NetworkRulePlan {
    let mut plan = NetworkRulePlan {
        action: NetworkRuleAction::Alter,
        target: Some(target_from_span(source, s.name_span)),
        options: NetworkRuleOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
        },
        rule_type: None,
        mode: None,
        value_list: Vec::new(),
        had_set_value_list: false,
        set_property_names: Vec::new(),
        unset_property_names: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    };
    match &s.action.kind {
        AstAlterNetworkRuleActionKind::Set { properties, .. } => {
            for prop in properties {
                let Some(name) = slice_span(source, prop.name_span) else {
                    continue;
                };
                let name = name.trim().to_ascii_uppercase();
                match name.as_str() {
                    "VALUE_LIST" => {
                        plan.had_set_value_list = true;
                        plan.value_list = value_list(source, prop);
                    }
                    "MODE" => {
                        plan.mode = prop
                            .value_span
                            .and_then(|sp| slice_span(source, sp))
                            .map(|t| t.trim().to_ascii_uppercase());
                    }
                    _ => plan.set_property_names.push(name),
                }
            }
        }
        AstAlterNetworkRuleActionKind::Unset {
            property_name_spans,
            ..
        } => {
            plan.unset_property_names = property_name_spans
                .iter()
                .filter_map(|sp| slice_span(source, *sp))
                .map(|n| n.trim().to_ascii_uppercase())
                .collect();
        }
    }
    plan
}

/// Lower a generic [`AstDrop`] whose object type is NETWORK RULE.
/// The caller gates on the object type.
pub fn lower_drop_network_rule_to_network_rule_plan(s: &AstDrop, source: &str) -> NetworkRulePlan {
    NetworkRulePlan {
        action: NetworkRuleAction::Drop,
        target: s
            .target_name
            .as_ref()
            .map(|name| target_from_span(source, name.span)),
        options: NetworkRuleOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
        },
        rule_type: None,
        mode: None,
        value_list: Vec::new(),
        had_set_value_list: false,
        set_property_names: Vec::new(),
        unset_property_names: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// CREATE-body properties other than the four with dedicated slots.
fn fold_other_properties(plan: &mut NetworkRulePlan, properties: &[AstObjectProperty], src: &str) {
    for prop in properties {
        let Some(name) = slice_span(src, prop.name_span) else {
            continue;
        };
        let name = name.trim().to_ascii_uppercase();
        if !matches!(name.as_str(), "TYPE" | "MODE" | "VALUE_LIST" | "COMMENT") {
            plan.set_property_names.push(name);
        }
    }
}

/// Split a parenthesized literal list (`('a', 'b')`) into the values of
/// its entries.
/// Each entry of a `VALUE_LIST` property's list, dequoted, with where it
/// is written.
fn value_list(source: &str, prop: &crate::ast::AstObjectProperty) -> Vec<(String, Span)> {
    prop.items
        .iter()
        .filter_map(|&item| {
            let value = crate::ir::span_extract::literal_value_or_text(slice_span(source, item)?);
            (!value.is_empty()).then_some((value, item))
        })
        .collect()
}

fn upper_text(source: &str, span: Option<Span>) -> Option<String> {
    span.and_then(|sp| slice_span(source, sp))
        .map(|t| t.trim().to_ascii_uppercase())
}

fn target_from_span(source: &str, span: Span) -> NetworkRuleTarget {
    NetworkRuleTarget {
        name: slice_span(source, span).unwrap_or("").trim().to_string(),
        span,
    }
}
