// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Finding output type.
//!
//! Every finding has the uniform shape
//! `{ rule_id, rule_origin, evidence, source_span, risk_level, message }`;
//! `rule_id` is the sole rule-level identifier.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::facts::RiskLevel;
use crate::lexer::token::Span;

/// A finding fires when a rule's predicate matches a statement's facts.
/// Carries the rule id, the matching evidence, the source span, and the
/// rendered message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct Finding {
    pub rule_id: String,
    /// Where the rule was defined.
    pub rule_origin: RuleOrigin,
    pub evidence: FindingEvidence,
    pub source_span: Option<Span>,
    pub risk_level: RiskLevel,
    pub message: String,
    /// Populated when running with `--explain-findings`; omitted otherwise.
    pub explanation: Option<RuleExplanation>,
    /// The message with every name in its folded form, where a rule's
    /// template rendered it ([`FoldedMessage`]); `None` for a finding no
    /// rule rendered. Never serialized.
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub folded_message: Option<FoldedMessage>,
}

/// Two findings are equal as they serialize: the folded message, which is
/// never serialized, is no part of it.
impl PartialEq for Finding {
    fn eq(&self, other: &Self) -> bool {
        let Finding {
            rule_id,
            rule_origin,
            evidence,
            source_span,
            risk_level,
            message,
            explanation,
            folded_message: _,
        } = self;
        *rule_id == other.rule_id
            && *rule_origin == other.rule_origin
            && *evidence == other.evidence
            && *source_span == other.source_span
            && *risk_level == other.risk_level
            && *message == other.message
            && *explanation == other.explanation
    }
}

/// Where a rule was defined: the built-in corpus, or a rule file the user
/// gives. A rule the file touches is the file's: one it defines, one it
/// redefines under a built-in's id, and a built-in whose level, message or
/// `enabled` it overrides. A built-in rule that only reads a list the file
/// extends or replaces stays built-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuleOrigin {
    BuiltIn,
    Custom,
}

/// A finding's message rendered by the same template with every name in
/// its folded form: an identifier by its `normalized`, a table by its
/// `canonical`. Two analyses compare a finding by it, so a name spelled
/// another way changes no finding. Never printed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FoldedMessage(String);

impl FoldedMessage {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Evidence the predicate gathered while matching. For predicates with
/// no relational quantifiers, `witnesses` is empty (the match was
/// purely on properties). For predicates with `exists` / `each` /
/// `count` quantifiers, each entry carries a path + serialized
/// sub-fact.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FindingEvidence {
    pub witnesses: Vec<FactWitness>,
}

/// One witness — a sub-fact that satisfied a relational quantifier.
///
/// Schema-stable customer surface. Engine-internal evaluation state
/// (quantifier-origin tagging, intermediate match bookkeeping) lives
/// on and is never
/// promoted across the public boundary, so the generated JSON
/// schema for `Finding.evidence.witnesses[*]` stays the contract
/// customer rule-authoring tooling builds against.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FactWitness {
    /// Dotted path on `StatementFacts` that the witness was found at,
    /// e.g. `"query.scopes.0.joins.2"`.
    pub path: String,
    /// Serialized sub-fact as JSON.
    pub value: serde_json::Value,
}

/// Optional debug payload for `--explain-findings` mode.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RuleExplanation {
    pub matched_paths: Vec<String>,
    pub unmatched_paths: Vec<String>,
}

/// How many findings a rule raises when it matches a statement.
///
/// A rule that sets no `emission` raises `per_witness` when its
/// `triggers` use `each:` anywhere, inside `all_of`, `any_of`, `not`,
/// `exists`, `all`, `none` or another `each:`. Any other rule raises
/// `once`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EmissionMode {
    /// One finding per matching statement. The finding is placed at the
    /// first item the match found, or at the statement when that item
    /// has no place. Every item the match found is its evidence. The
    /// default for a rule whose `triggers` use no `each:`.
    #[default]
    Once,
    /// One finding per item an `each:` matches, placed at that item, or at
    /// the statement when that item has no place.
    /// When one `each:` is inside another, the inner one's items are the
    /// findings. Items found by `exists` or `all` are evidence only. A
    /// match with no `each:` item, such as an `each:` under `not` or
    /// `none`, raises one finding, placed as under `once`. The default for
    /// a rule whose `triggers` use `each:`.
    PerWitness,
}
