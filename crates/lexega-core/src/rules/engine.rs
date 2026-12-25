// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Rule evaluation engine.
//!
//! Per-statement flow: `derive_facts → evaluate_rules → drop facts`.
//! Each rule's compiled predicate runs against `StatementFacts`;
//! matches become `Finding` records.

use sha2::{Digest, Sha256};

use crate::facts::secrets::{PrintedAt, QuotingStrings};
use crate::facts::{FactValue, RiskLevel, StatementFacts};
use crate::lexer::token::Span;

use super::compile::{CompiledPredicate, EvalResult, WitnessCandidate};
use super::finding::{
    EmissionMode, FactWitness, Finding, FindingEvidence, FoldedMessage, RuleExplanation, RuleOrigin,
};
use super::lists::ValueLists;

/// A loaded, compiled rule. Cloneable; shares the underlying predicate
/// closure across clones via `Arc` (inside `CompiledPredicate`).
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    /// Where the rule was defined.
    pub origin: RuleOrigin,
    /// Deprecated identifiers this rule was previously published under.
    /// Output (reports, SARIF, decision artifacts) always uses the
    /// current `id`; policies and exceptions that still reference a
    /// former id resolve to this rule via `canonical_rule_id`. Empty for
    /// the vast majority of rules.
    pub former_ids: Vec<String>,
    pub description: String,
    pub risk_level: RiskLevel,
    pub enabled: bool,
    pub triggers: CompiledPredicate,
    /// Identifies what `triggers` was compiled from.
    pub triggers_digest: TriggersDigest,
    pub message_template: Option<MessageTemplate>,
    pub emission: EmissionMode,
    /// When `true`, the analyzer's deduplication pass keeps each
    /// emitted finding as its own entry instead of merging findings from
    /// the same rule. Customer-facing compliance/review rules that
    /// produce per-occurrence artifacts (`SNW-UNKNOWN`) set this; most
    /// rules leave it `false` so dedup collapses duplicates.
    pub per_statement: bool,
}

/// SHA-256 of a rule's `triggers` as authored, whatever the file format
/// and the order of its keys, and of the lists it was compiled against
/// where it names one. Two rules with one digest match the same statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TriggersDigest([u8; 32]);

impl TriggersDigest {
    /// The digest of `triggers`, compiled against `lists` if it names one.
    pub fn of(triggers: &serde_json::Value, lists: Option<&ValueLists>) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(sorted_keys(triggers).to_string().as_bytes());
        if let Some(lists) = lists {
            hasher.update([0]);
            hasher.update(lists.as_json().to_string().as_bytes());
        }
        Self(hasher.finalize().into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// `value` with the keys of every object in sorted order.
fn sorted_keys(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(fields) => {
            let mut sorted: Vec<(&String, &Value)> = fields.iter().collect();
            sorted.sort_by_key(|(key, _)| *key);
            Value::Object(
                sorted
                    .into_iter()
                    .map(|(key, field)| (key.clone(), sorted_keys(field)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted_keys).collect()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => value.clone(),
    }
}

/// Message template — a string with `{path.to.field}` interpolation
/// slots; other text in braces prints as written. Simple
/// literal-replacement renderer (no path validation against the schema).
#[derive(Debug, Clone)]
pub struct MessageTemplate {
    pub raw: String,
}

impl MessageTemplate {
    pub fn new(raw: impl Into<String>) -> Self {
        Self { raw: raw.into() }
    }

    /// Whether the template writes a slot the engine fills from the facts
    /// (`is_slot_path`): its message then names what the statement holds.
    pub fn has_slots(&self) -> bool {
        let mut rest = self.raw.as_str();
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            if after
                .find('}')
                .is_some_and(|close| slot_of(&after[..close]).is_some())
            {
                return true;
            }
            rest = after;
        }
        false
    }

    /// Render the template against `StatementFacts` + an optional
    /// per-witness sub-fact (`witness.<sub-path>` interpolation source
    /// when in `per_witness` emission mode).
    pub fn render(&self, facts: FactValue<'_>, witness: Option<FactValue<'_>>) -> String {
        render_template(
            &self.raw,
            facts,
            witness,
            &Quoted::none(),
            NameForm::Written,
        )
    }
}

/// The strings of one statement's serialized facts that a report masks
/// ([`PrintedAt::quoting_strings`]), read the first time they are asked
/// for.
struct Quoted<'a> {
    read: Option<(PrintedAt<'a>, &'a StatementFacts, &'a serde_json::Value)>,
    strings: std::cell::OnceCell<QuotingStrings>,
}

impl<'a> Quoted<'a> {
    /// The strings of `facts`, serialized as `facts_value`, that a report
    /// printing them from `printed` masks; none where no report prints
    /// them.
    fn new(
        printed: Option<PrintedAt<'a>>,
        facts: &'a StatementFacts,
        facts_value: &'a serde_json::Value,
    ) -> Self {
        Self {
            read: printed.map(|printed| (printed, facts, facts_value)),
            strings: std::cell::OnceCell::new(),
        }
    }

    /// No string quotes a secret.
    fn none() -> Self {
        Self {
            read: None,
            strings: std::cell::OnceCell::new(),
        }
    }

    fn strings(&self) -> &QuotingStrings {
        self.strings.get_or_init(|| match self.read {
            Some((printed, facts, facts_value)) => printed.quoting_strings(facts, facts_value),
            None => QuotingStrings::default(),
        })
    }
}

/// Evaluate every rule against one statement's facts. Returns the
/// findings that fired (one per matching rule with `emission: once`,
/// or one per witness with `emission: per_witness`).
pub fn evaluate_rules(facts: &StatementFacts, rules: &[Rule]) -> Vec<Finding> {
    evaluate_rules_masking(facts, rules, None)
}

/// Whether `rule`'s predicate holds of one statement's facts, whatever the
/// rule's `enabled` state: the verdict another rule follows, which turning
/// the rule's own finding off does not turn off.
pub fn rule_holds(facts: &StatementFacts, rule: &Rule) -> bool {
    let facts_value = serde_json::to_value(facts).unwrap_or(serde_json::Value::Null);
    let present_mask = super::compile::facts_present_mask(&facts_value);
    match rule_matches(rule, &facts_value, facts.kind as usize, present_mask) {
        EvalResult::NoMatch => false,
        EvalResult::Match { .. } => true,
    }
}

/// What `rule`'s predicate says of one statement's facts, `facts_value`,
/// of the statement kind `kind_idx` with the fact families
/// `present_mask`: the statement-kind gate first (typed `facts.kind`, no
/// serialization), then the fact-family mask, either proving no match,
/// then the predicate. A rule's `root_mask` is a sound
/// over-approximation, so a disjoint intersection proves no match (see
/// `compile::predicate_root_mask`).
fn rule_matches<'v>(
    rule: &Rule,
    facts_value: &'v serde_json::Value,
    kind_idx: usize,
    present_mask: u32,
) -> EvalResult<'v> {
    if rule.triggers.kind_gate().skips(kind_idx) {
        return EvalResult::NoMatch;
    }
    let mask = rule.triggers.root_mask();
    if mask != 0 && mask & present_mask == 0 {
        return EvalResult::NoMatch;
    }
    rule.triggers.evaluate_value(facts_value)
}

/// [`evaluate_rules`], each value a message's `{path}` placeholder puts
/// in it printed as a report printing the facts from `printed` prints it:
/// the message's own text is never masked.
pub(crate) fn evaluate_rules_masking(
    facts: &StatementFacts,
    rules: &[Rule],
    printed: Option<PrintedAt<'_>>,
) -> Vec<Finding> {
    let facts_value = serde_json::to_value(facts).unwrap_or(serde_json::Value::Null);
    let quoted = Quoted::new(printed, facts, &facts_value);
    let present_mask = super::compile::facts_present_mask(&facts_value);
    let kind_idx = facts.kind as usize;
    let mut out = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        match rule_matches(rule, &facts_value, kind_idx, present_mask) {
            EvalResult::NoMatch => {}
            EvalResult::Match { witnesses } => {
                emit_for_match(rule, &facts_value, witnesses, None, &quoted, &mut out);
            }
        }
    }
    out
}

/// Per-rule explain-mode evaluation outcome. Produced by
/// [`evaluate_rules_with_explain`] for every enabled rule —
/// including the ones that didn't fire — so callers wiring
/// `--explain-findings` / verbose / trace mode can render rejection
/// reasons against the same surface they render matches.
#[derive(Debug, Clone)]
pub struct EvaluatedRule {
    pub rule_id: String,
    pub matched: bool,
    pub explanation: RuleExplanation,
    /// One finding per emission this rule produced (zero when
    /// `matched == false`, one when emission is `Once` and the rule
    /// matched, possibly many when emission is `PerWitness`).
    pub findings: Vec<Finding>,
}

/// Evaluate every rule with introspection enabled. Returns one
/// [`EvaluatedRule`] per enabled rule so the caller sees what fired
/// AND what didn't, with typed-then-rendered rejection paths on the
/// [`RuleExplanation`] surface.
///
/// This is the explain-mode counterpart to [`evaluate_rules`]. Hot
/// path callers should keep using [`evaluate_rules`]; this one runs
/// the explain trace under every rule and is intended for `--verbose`
/// / `--trace` / `--explain-findings` flows where extra evaluation
/// work is acceptable.
pub fn evaluate_rules_with_explain(facts: &StatementFacts, rules: &[Rule]) -> Vec<EvaluatedRule> {
    evaluate_rules_with_explain_masking(facts, rules, None)
}

/// [`evaluate_rules_with_explain`], each fact string an explanation
/// quotes and each value a message's `{path}` placeholder puts in it
/// printed as a report printing the facts from `printed` prints it: the
/// rule's own text is never masked.
pub(crate) fn evaluate_rules_with_explain_masking(
    facts: &StatementFacts,
    rules: &[Rule],
    printed: Option<PrintedAt<'_>>,
) -> Vec<EvaluatedRule> {
    let facts_value = serde_json::to_value(facts).unwrap_or(serde_json::Value::Null);
    let quoted = Quoted::new(printed, facts, &facts_value);
    let mut out = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let (result, explanation) = rule
            .triggers
            .evaluate_value_with_explain_masking(&facts_value, Some(quoted.strings()));
        let mut findings = Vec::new();
        let matched = match result {
            EvalResult::NoMatch => false,
            EvalResult::Match { witnesses } => {
                emit_for_match(
                    rule,
                    &facts_value,
                    witnesses,
                    Some(&explanation),
                    &quoted,
                    &mut findings,
                );
                true
            }
        };
        out.push(EvaluatedRule {
            rule_id: rule.id.clone(),
            matched,
            explanation,
            findings,
        });
    }
    out
}

fn emit_for_match(
    rule: &Rule,
    facts_value: &serde_json::Value,
    candidates: Vec<WitnessCandidate<'_>>,
    explanation: Option<&RuleExplanation>,
    quoted: &Quoted<'_>,
    out: &mut Vec<Finding>,
) {
    let facts = FactValue::of(facts_value);
    match rule.emission {
        EmissionMode::Once => {
            let first_value = candidates.first().map(|c| c.value);
            let (message, folded_message) = render_message(rule, facts, first_value, quoted);
            out.push(Finding {
                rule_id: rule.id.clone(),
                rule_origin: rule.origin,
                evidence: FindingEvidence {
                    witnesses: candidates.iter().map(project_witness).collect(),
                },
                source_span: finding_span(facts_value, candidates.first()),
                risk_level: rule.risk_level,
                message,
                explanation: explanation.cloned(),
                folded_message: Some(folded_message),
            });
        }
        EmissionMode::PerWitness => {
            // Per-witness emission fans out only on `each:`-tagged
            // candidates. Intermediate `exists:` quantifiers along
            // the predicate path also contribute candidates (so the
            // customer-facing `finding.evidence` renders the full
            // match trail), but they MUST NOT multiply the emission
            // count.
            //
            // Chained `each:` (e.g.
            // `query.scopes: each: window_functions: each: ...`)
            // tags both the outer and inner matches as
            // `from_each: true`. The finding the user must locate is
            // the *leaf* — the inner `each:` witness whose span
            // points at the specific window function, not the scope
            // that contains it. Filter candidates to leaf paths
            // (those whose path is not a prefix of any other
            // from_each candidate's path) so emission fires once per
            // leaf finding, not once per nesting level.
            //
            // If no `each:`-tagged candidate exists (rule shape
            // uses `exists:` only but is configured `per_witness`),
            // fall back to emitting one finding anchored at the
            // first collected candidate so the rule still fires.
            let from_each_paths: Vec<&str> = candidates
                .iter()
                .filter(|c| c.from_each)
                .map(|c| c.path.as_str())
                .collect();
            let each_candidates: Vec<&WitnessCandidate> = candidates
                .iter()
                .filter(|c| c.from_each && is_leaf_each_path(&c.path, &from_each_paths))
                .collect();
            if each_candidates.is_empty() {
                let anchor = candidates.first();
                let (message, folded_message) =
                    render_message(rule, facts, anchor.map(|c| c.value), quoted);
                out.push(Finding {
                    rule_id: rule.id.clone(),
                    rule_origin: rule.origin,
                    evidence: FindingEvidence {
                        witnesses: candidates.iter().map(project_witness).collect(),
                    },
                    source_span: finding_span(facts_value, anchor),
                    risk_level: rule.risk_level,
                    message,
                    explanation: explanation.cloned(),
                    folded_message: Some(folded_message),
                });
                return;
            }
            for candidate in each_candidates {
                let (message, folded_message) =
                    render_message(rule, facts, Some(candidate.value), quoted);
                out.push(Finding {
                    rule_id: rule.id.clone(),
                    rule_origin: rule.origin,
                    evidence: FindingEvidence {
                        witnesses: vec![project_witness(candidate)],
                    },
                    source_span: finding_span(facts_value, Some(candidate)),
                    risk_level: rule.risk_level,
                    message,
                    explanation: explanation.cloned(),
                    folded_message: Some(folded_message),
                });
            }
        }
    }
}

/// Is `path` a leaf among `all_each_paths` — i.e., does no other
/// path in the set start with `path` followed by a descent
/// separator (either `.` for array-index / field descent, or `@` for
/// the `any_of[N]` arm marker the compiler emits)?
///
/// Used by [`emit_for_match`]'s `PerWitness` branch to collapse
/// chained `each:` candidates onto their innermost finding. The
/// outer-scope `each:` and the inner finding-level `each:` both tag
/// their matches as `from_each: true`, but only the inner one points
/// at the specific bug span — the outer is context. Filtering to
/// paths with no longer-prefixed sibling drops the context candidates.
///
/// Both `.` AND `@` separators must be considered: when a rule uses
/// `each: ... any_of: [each: ...]` the compiler inserts `@any_of[N]`
/// directly after the parent path without a leading `.`, so checking
/// `.`-prefix alone wrongly treats the outer `each:` candidate as a
/// leaf and emits a duplicate finding anchored at its (outer) span.
fn is_leaf_each_path(path: &str, all_each_paths: &[&str]) -> bool {
    let dot_prefix = format!("{}.", path);
    let any_of_prefix = format!("{}@", path);
    !all_each_paths.iter().any(|other| {
        *other != path && (other.starts_with(&dot_prefix) || other.starts_with(&any_of_prefix))
    })
}

/// Project the engine-internal [`WitnessCandidate`] onto the public
/// schema-stable [`FactWitness`]. Drops engine-only bookkeeping
/// (`from_each`) so it never reaches the customer surface — the
/// boundary where internal evaluation state ends and the public
/// `Finding` payload begins.
fn project_witness(candidate: &WitnessCandidate<'_>) -> FactWitness {
    FactWitness {
        path: candidate.path.clone(),
        value: candidate.value.value().clone(),
    }
}

/// `rule`'s message for one match, as printed and with every name folded
/// ([`FoldedMessage`]): its template rendered in each [`NameForm`], else
/// its description.
fn render_message(
    rule: &Rule,
    facts: FactValue<'_>,
    witness: Option<FactValue<'_>>,
    quoted: &Quoted<'_>,
) -> (String, FoldedMessage) {
    let render = |form| match &rule.message_template {
        Some(tmpl) => render_template(&tmpl.raw, facts, witness, quoted, form),
        None => rule.description.clone(),
    };
    (
        render(NameForm::Written),
        FoldedMessage::new(render(NameForm::Folded)),
    )
}

/// How a rendered message spells each name it holds.
#[derive(Debug, Clone, Copy)]
enum NameForm {
    /// As the statement writes it: an identifier by its `raw`, a table by
    /// its `written`.
    Written,
    /// In its folded form: an identifier by its `normalized`, a table by
    /// its `canonical`.
    Folded,
}

/// The field of `fields`, a serialized name, that holds the folded form of
/// its field `key`, where `key` holds the name as written: an identifier's
/// `normalized` for its `raw`, a table's `canonical` for its `written`.
fn folded_field<'a>(
    fields: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    /// Each field that holds a name as written, with the field that holds
    /// its folded form. Any other field holds no name.
    const FOLDED: [(&str, &str); 2] = [("raw", "normalized"), ("written", "canonical")];
    FOLDED
        .iter()
        .find(|(written, _)| *written == key)
        .and_then(|(_, folded)| fields.get(*folded))
}

fn finding_span(
    facts_value: &serde_json::Value,
    first_candidate: Option<&WitnessCandidate<'_>>,
) -> Option<Span> {
    if let Some(c) = first_candidate {
        if let Some(sp) = extract_span(c.value.value()) {
            return Some(sp);
        }
    }
    extract_span(facts_value)
}

fn extract_span(v: &serde_json::Value) -> Option<Span> {
    let obj = v.as_object()?;
    let span_val = obj.get("source_span")?;
    if span_val.is_null() {
        return None;
    }
    let map = span_val.as_object()?;
    let start = map.get("start")?.as_u64()? as u32;
    let end = map.get("end")?.as_u64()? as u32;
    Some(Span { start, end })
}

// ─────────────────────────────────────────────────────────────────────
// Template rendering — `{path.to.field}` interpolation.
// ─────────────────────────────────────────────────────────────────────

/// `raw` with each slot (`{path}`, [`is_slot_path`]) replaced by the value
/// at `path`, masked where it quotes a secret ([`Quoted`]), each name it
/// holds spelled as `form` says. Any other text, braces included, prints
/// as written.
fn render_template(
    raw: &str,
    facts: FactValue<'_>,
    witness: Option<FactValue<'_>>,
    quoted: &Quoted<'_>,
    form: NameForm,
) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    // `{` and `}` are ASCII: every slice below lands on a char boundary.
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let slot = after.find('}').and_then(|close| {
            let text = &after[..close];
            slot_of(text).map(|slot| (text, slot))
        });
        match slot {
            Some((text, (path, fallback))) => {
                out.push_str(&rest[..open]);
                let value = render_value(resolve(facts, witness, path, form), quoted, form);
                match fallback.filter(|_| value.is_empty()) {
                    Some(fallback) => out.push_str(fallback),
                    None => out.push_str(&value),
                }
                rest = &after[text.len() + 1..];
            }
            None => {
                out.push_str(&rest[..=open]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The slot `text`, written between a message's `{` and the next `}`,
/// names: its path ([`is_slot_path`]) and, written `path|"text"`, the
/// text printed where the value is absent or empty. `None` for text that
/// is no slot, which prints as written.
fn slot_of(text: &str) -> Option<(&str, Option<&str>)> {
    match text.split_once('|') {
        Some((path, fallback)) => {
            let fallback = fallback.strip_prefix('"')?.strip_suffix('"')?;
            is_slot_path(path).then_some((path, Some(fallback)))
        }
        None => is_slot_path(text).then_some((text, None)),
    }
}

/// Whether `text`, written between a message's `{` and the next `}`, is a
/// slot's path: names joined by `.`, the first a letter or `_` followed by
/// letters, digits and `_`, each other one of those (a list's index, `0`).
fn is_slot_path(text: &str) -> bool {
    let word = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    let mut segments = text.split('.');
    let first_is_name = segments.next().is_some_and(|first| {
        word(first)
            && first
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
    });
    first_is_name && segments.all(word)
}

/// The value at `path`; a name's field spelled as written is read in the
/// form `form` says ([`folded_field`]).
fn resolve<'a>(
    facts: FactValue<'a>,
    witness: Option<FactValue<'a>>,
    path: &str,
    form: NameForm,
) -> Option<&'a serde_json::Value> {
    let mut segments = path.split('.');
    let head = segments.next()?;
    let mut current = if head == "witness" {
        witness?
    } else {
        facts.field(head)?
    };
    // The object holding `current`, with the field it is held under.
    let mut held: Option<(&serde_json::Map<String, serde_json::Value>, &str)> = None;
    for seg in segments {
        if let Ok(idx) = seg.parse::<usize>() {
            current = current.item(idx)?;
            held = None;
        } else {
            let fields = current.value().as_object()?;
            current = current.field(seg)?;
            held = Some((fields, seg));
        }
    }
    let current = current.value();
    Some(match (form, held) {
        (NameForm::Folded, Some((fields, key))) => folded_field(fields, key).unwrap_or(current),
        (NameForm::Written, _) | (NameForm::Folded, None) => current,
    })
}

fn render_value(v: Option<&serde_json::Value>, quoted: &Quoted<'_>, form: NameForm) -> String {
    match v {
        None => String::new(),
        Some(node @ serde_json::Value::String(s)) => {
            quoted.strings().masked(node).unwrap_or(s).to_string()
        }
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        Some(serde_json::Value::Null) => String::new(),
        Some(other) => display_text(other, quoted, form).unwrap_or_else(|| {
            serde_json::to_string(&quoted.strings().masked_value(other)).unwrap_or_default()
        }),
    }
}

/// A fact value as a reader names it, where it is a name: an identifier
/// by its text, a table as written, a column as `table.name`, a tag as
/// `key=value`, a variant holding one of those by what it holds, a list
/// by its items; each name spelled as `form` says. `None` for any other
/// shape.
fn display_text(value: &serde_json::Value, quoted: &Quoted<'_>, form: NameForm) -> Option<String> {
    use serde_json::Value;
    let text = |node: &Value| -> Option<String> {
        let shown = node.as_str()?;
        Some(quoted.strings().masked(node).unwrap_or(shown).to_string())
    };
    match value {
        Value::String(_) => text(value),
        Value::Array(items) => {
            let shown: Option<Vec<String>> = items
                .iter()
                .map(|item| display_text(item, quoted, form))
                .collect();
            Some(shown?.join(", "))
        }
        Value::Object(fields) => {
            let folded = |key: &str| match form {
                NameForm::Written => None,
                NameForm::Folded => folded_field(fields, key).and_then(text),
            };
            if let Some(written) = fields.get("written").and_then(text) {
                if let Some(folded) = folded("written") {
                    return Some(folded);
                }
                if !written.is_empty() {
                    return Some(written);
                }
                return fields.get("canonical").and_then(text);
            }
            if let Some(raw) = fields.get("raw") {
                return folded("raw").or_else(|| text(raw));
            }
            if let Some(name) = fields.get("name") {
                let name = display_text(name, quoted, form)?;
                let table = fields
                    .get("table")
                    .and_then(|table| display_text(table, quoted, form))
                    .filter(|table| !table.is_empty());
                return Some(match table {
                    Some(table) => format!("{table}.{name}"),
                    None => name,
                });
            }
            if let Some(key) = fields.get("key") {
                let key = display_text(key, quoted, form)?;
                return Some(
                    match fields
                        .get("value")
                        .and_then(|v| display_text(v, quoted, form))
                    {
                        Some(value) if !value.is_empty() => format!("{key}={value}"),
                        Some(_) | None => key,
                    },
                );
            }
            match fields.iter().next() {
                Some((_, held)) if fields.len() == 1 => display_text(held, quoted, form),
                Some(_) | None => None,
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

// ─────────────────────────────────────────────────────────────────────
// Used externally — re-export so callers see one engine surface.
// ─────────────────────────────────────────────────────────────────────

pub use super::finding::Finding as EngineFinding;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{AlgebraFacts, ScriptContext, StatementFacts, StatementKind};
    use crate::rules::compile::compile;
    use crate::rules::predicate::parse_predicate;

    fn empty_facts(kind: StatementKind) -> StatementFacts {
        StatementFacts {
            declare: None,
            call: None,
            kind,
            source_span: None,
            query: None,
            ddl: None,
            privilege: None,
            policy: None,
            integration: None,
            policy_attachment: None,
            use_stmt: None,
            pg_copy: None,

            mssql_backup: None,

            mssql_restore: None,
            mssql_dbcc: None,
            mssql_key_management: None,
            mssql_security_policy: None,
            mssql_key_backup: None,
            mssql_assembly: None,
            mssql_add_signature: None,
            mssql_service_master_key: None,
            pg_default_privileges: None,
            comment: None,
            handler: None,
            mssql_exec: None,
            impersonation: None,
            audit: None,
            security_object: None,
            execute_immediate_from: None,
            dynamic_sql_calls: Vec::new(),
            algebra: AlgebraFacts::default(),
            script_context: ScriptContext::default(),
            diff: None,
            locations: Vec::new(),
            nested_queries: Vec::new(),
        }
    }

    fn rule(id: &str, yaml: &str) -> Rule {
        let val: serde_json::Value = serde_yaml_ng::from_str(yaml).expect("yaml parses");
        let parsed = parse_predicate(&val).expect("predicate parses");
        let compiled = compile(&parsed).expect("predicate compiles");
        Rule {
            id: id.to_string(),
            origin: RuleOrigin::Custom,
            former_ids: Vec::new(),
            description: format!("test rule {}", id),
            risk_level: RiskLevel::High,
            enabled: true,
            triggers: compiled,
            triggers_digest: TriggersDigest::of(&val, None),
            message_template: None,
            emission: EmissionMode::Once,
            per_statement: false,
        }
    }

    #[test]
    fn rule_fires_on_match() {
        let facts = empty_facts(StatementKind::Grant);
        let r = rule("R1", "kind: grant");
        let findings = evaluate_rules(&facts, &[r]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "R1");
    }

    #[test]
    fn disabled_rule_does_not_fire() {
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("R1", "kind: grant");
        r.enabled = false;
        assert!(evaluate_rules(&facts, &[r]).is_empty());
    }

    #[test]
    fn rule_does_not_fire_on_mismatch() {
        let facts = empty_facts(StatementKind::Select);
        let r = rule("R1", "kind: grant");
        assert!(evaluate_rules(&facts, &[r]).is_empty());
    }

    #[test]
    fn template_renders_facts_path() {
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("R1", "kind: grant");
        r.message_template = Some(MessageTemplate::new("statement: {kind}"));
        let findings = evaluate_rules(&facts, &[r]);
        assert_eq!(findings[0].message, "statement: grant");
    }

    // Facts that hold no secret and no credential value print as they are
    // written: a message quoting them reads no masked copy of them.
    #[test]
    fn a_message_over_facts_holding_no_secret_reads_no_masked_copy() {
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("R1", "kind: grant");
        r.message_template = Some(MessageTemplate::new("statement: {kind}"));
        let copies = crate::facts::secrets::masked_copies_serialized();
        let findings = evaluate_rules(&facts, &[r]);
        assert_eq!(findings[0].message, "statement: grant");
        assert_eq!(crate::facts::secrets::masked_copies_serialized(), copies);
    }

    #[test]
    fn template_preserves_multibyte_utf8() {
        // Regression: literal runs were copied byte-by-byte as `char`,
        // Latin-1-re-encoding multi-byte UTF-8 (em-dash e2 80 94 became
        // the mojibake c3 a2 c2 80 c2 94).
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("R1", "kind: grant");
        let msg = "risk — “quoted” café";
        r.message_template = Some(MessageTemplate::new(msg));
        let findings = evaluate_rules(&facts, &[r]);
        assert_eq!(findings[0].message, msg);
    }

    #[test]
    fn template_preserves_utf8_around_placeholder() {
        // Multi-byte literals on both sides of a `{}` placeholder must
        // survive the literal-run flush byte-exact.
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("R1", "kind: grant");
        r.message_template = Some(MessageTemplate::new("café — {kind} — ☕"));
        let findings = evaluate_rules(&facts, &[r]);
        assert_eq!(findings[0].message, "café — grant — ☕");
    }

    #[test]
    fn text_in_braces_that_is_no_path_prints_as_written() {
        let facts = empty_facts(StatementKind::Grant);
        for msg in [
            "OPEN/CLOSE { MASTER KEY | SYMMETRIC KEY | ALL SYMMETRIC KEYS } ran.",
            "WITH { OLD | NEW }_PASSWORD = '...'.",
            "An object {} and {a b} and {.kind} and {kind.} and {0} and {kind",
        ] {
            let mut r = rule("R1", "kind: grant");
            r.message_template = Some(MessageTemplate::new(msg));
            let findings = evaluate_rules(&facts, &[r]);
            assert_eq!(findings[0].message, msg);
        }
    }

    #[test]
    fn a_slot_beside_literal_braces_is_filled() {
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("R1", "kind: grant");
        r.message_template = Some(MessageTemplate::new(
            "{ ENCRYPTION | DECRYPTION } in a {kind}: {x {kind}} {_absent.0.name}.",
        ));
        let findings = evaluate_rules(&facts, &[r]);
        assert_eq!(
            findings[0].message,
            "{ ENCRYPTION | DECRYPTION } in a grant: {x grant} ."
        );
    }

    #[test]
    fn a_slot_path_is_names_joined_by_dots() {
        for path in [
            "kind",
            "witness.column",
            "query.writes_table.0.table.canonical",
            "_x.y_2",
        ] {
            assert!(is_slot_path(path), "{path}");
        }
        for text in [
            "",
            " kind",
            "kind ",
            "0",
            "0.kind",
            "kind.",
            ".kind",
            "a..b",
            "a-b",
            " MASTER KEY | ALL KEYS ",
            "OLD | NEW",
        ] {
            assert!(!is_slot_path(text), "{text:?}");
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // Leaf-each filter
    // ─────────────────────────────────────────────────────────────────

    #[test]
    fn is_leaf_each_path_drops_prefix_paths() {
        // Chained each:: outer scope "query.scopes.0" is a prefix of
        // inner window "query.scopes.0.window_functions.0", so the
        // outer is dropped as context and the inner survives as a
        // leaf finding.
        let paths = vec![
            "query.scopes.0",
            "query.scopes.0.window_functions.0",
            "query.scopes.0.window_functions.1",
            "query.scopes.1",
            "query.scopes.1.window_functions.0",
        ];
        assert!(!is_leaf_each_path("query.scopes.0", &paths));
        assert!(!is_leaf_each_path("query.scopes.1", &paths));
        assert!(is_leaf_each_path(
            "query.scopes.0.window_functions.0",
            &paths
        ));
        assert!(is_leaf_each_path(
            "query.scopes.0.window_functions.1",
            &paths
        ));
        assert!(is_leaf_each_path(
            "query.scopes.1.window_functions.0",
            &paths
        ));
    }

    #[test]
    fn is_leaf_each_path_single_level_all_leaves() {
        let paths = vec!["diff.events.0", "diff.events.1", "diff.events.2"];
        for p in &paths {
            assert!(is_leaf_each_path(p, &paths));
        }
    }

    #[test]
    fn is_leaf_each_path_handles_prefix_collision() {
        // "x.10" is NOT a child of "x.1" (the separator check needs
        // the `.` to follow the prefix). Both are leaves.
        let paths = vec!["x.1", "x.10", "x.100"];
        for p in &paths {
            assert!(is_leaf_each_path(p, &paths));
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // Explain-mode end-to-end.
    // ─────────────────────────────────────────────────────────────────

    #[test]
    fn evaluate_rules_with_explain_reports_match_and_rejection() {
        let facts = empty_facts(StatementKind::Grant);
        let rules = vec![
            rule("MATCH", "kind: grant"),
            rule("REJECT", "kind: select"),
            rule("PATH_GONE", "query.has_where: false"),
        ];
        let results = evaluate_rules_with_explain(&facts, &rules);
        assert_eq!(results.len(), 3);

        let matched = results.iter().find(|r| r.rule_id == "MATCH").unwrap();
        assert!(matched.matched);
        assert_eq!(matched.findings.len(), 1);
        assert_eq!(matched.findings[0].rule_id, "MATCH");
        // Finding carries the explanation populated by the engine.
        assert!(matched.findings[0].explanation.is_some());

        let rejected = results.iter().find(|r| r.rule_id == "REJECT").unwrap();
        assert!(!rejected.matched);
        assert!(rejected.findings.is_empty());
        assert!(rejected
            .explanation
            .unmatched_paths
            .iter()
            .any(|e| e.contains("\"grant\"") && e.contains("\"select\"")));

        let path_gone = results.iter().find(|r| r.rule_id == "PATH_GONE").unwrap();
        assert!(!path_gone.matched);
        assert!(path_gone
            .explanation
            .unmatched_paths
            .iter()
            .any(|e| e.contains("path did not resolve")));
    }

    #[test]
    fn evaluate_rules_skips_disabled_in_explain_mode() {
        let facts = empty_facts(StatementKind::Grant);
        let mut r = rule("DISABLED", "kind: grant");
        r.enabled = false;
        let results = evaluate_rules_with_explain(&facts, &[r]);
        assert!(results.is_empty());
    }

    #[test]
    fn finding_explanation_only_populated_in_explain_mode() {
        let facts = empty_facts(StatementKind::Grant);
        let r = rule("X", "kind: grant");
        // Hot-path entry point never sets explanation.
        let findings = evaluate_rules(&facts, std::slice::from_ref(&r));
        assert_eq!(findings.len(), 1);
        assert!(findings[0].explanation.is_none());
        // Explain-mode entry point sets it.
        let results = evaluate_rules_with_explain(&facts, &[r]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].findings.len(), 1);
        assert!(results[0].findings[0].explanation.is_some());
    }

    /// Parity guarantee for the fact-family dispatch index: across the
    /// full builtin corpus over a broad statement battery, every rule
    /// the index SKIPS must genuinely be `NoMatch`. If this holds, the
    /// indexed hot path emits exactly the findings the unindexed path
    /// would — skipping never drops a finding.
    /// Collect real `StatementFacts` across fact families by running each
    /// family driver (with fact capture) over a broad statement battery.
    /// Shared by the family-mask and kind-gate dispatch parity tests so
    /// both attack the same corpus with no second-source drift.
    fn collect_battery_facts() -> Vec<StatementFacts> {
        let corpus = crate::rules::all_builtin_rules().expect("builtin corpus loads");

        // (sql, dialect-name) battery spanning the fact families. Each
        // family driver pushes the facts for the statements it handles.
        let battery: &[(&str, &str)] = &[
            // privilege
            ("GRANT ALL PRIVILEGES ON DATABASE db TO ROLE r", "snowflake"),
            ("GRANT SELECT ON t TO PUBLIC", "snowflake"),
            ("REVOKE OWNERSHIP ON TABLE t FROM ROLE r", "snowflake"),
            ("GRANT ROLE admin TO USER u", "snowflake"),
            // query
            ("SELECT * FROM t WHERE 1=1", "snowflake"),
            ("SELECT a, (SELECT max(x) FROM s WHERE s.id=t.id) FROM t", "snowflake"),
            ("INSERT INTO t SELECT * FROM staging", "snowflake"),
            ("UPDATE t SET a=1 WHERE b IS NULL", "snowflake"),
            ("DELETE FROM t", "snowflake"),
            (
                "MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE SET t.a=s.a",
                "snowflake",
            ),
            (
                "SELECT row_number() OVER (PARTITION BY a ORDER BY b) FROM t",
                "snowflake",
            ),
            // ddl: table / view / db / schema / warehouse
            ("CREATE TABLE t (a INT, b STRING)", "snowflake"),
            ("ALTER TABLE t ADD COLUMN c INT", "snowflake"),
            ("DROP TABLE t", "snowflake"),
            ("TRUNCATE TABLE t", "snowflake"),
            ("CREATE VIEW v AS SELECT * FROM t", "snowflake"),
            ("CREATE DATABASE d", "snowflake"),
            ("CREATE SCHEMA s", "snowflake"),
            ("CREATE WAREHOUSE w WITH WAREHOUSE_SIZE='XSMALL'", "snowflake"),
            ("CREATE STAGE st URL='s3://bucket/'", "snowflake"),
            ("CREATE STREAM strm ON TABLE t", "snowflake"),
            (
                "CREATE TASK tk WAREHOUSE=w SCHEDULE='1 minute' AS SELECT 1",
                "snowflake",
            ),
            // ddl: procedure / function with dynamic SQL inside
            (
                "CREATE PROCEDURE p() RETURNS STRING LANGUAGE SQL AS $$ BEGIN EXECUTE IMMEDIATE 'DROP TABLE ' || x; END $$",
                "snowflake",
            ),
            (
                "CREATE FUNCTION f(a INT) RETURNS INT AS $$ a+1 $$",
                "snowflake",
            ),
            // comment / use
            ("COMMENT ON TABLE t IS 'hi'", "snowflake"),
            ("USE ROLE accountadmin", "snowflake"),
            // policy
            (
                "CREATE MASKING POLICY m AS (v STRING) RETURNS STRING -> v",
                "snowflake",
            ),
            // mssql exec / dynamic sql
            ("EXEC xp_cmdshell 'dir'", "mssql"),
            ("EXEC sp_executesql @sql", "mssql"),
            (
                "CREATE PROCEDURE dbo.p @r NVARCHAR(200) AS BEGIN EXEC('SELECT '+@r); END",
                "mssql",
            ),
            // postgres copy
            ("COPY t FROM '/tmp/x.csv'", "postgresql"),
            // policy DDL + a bq model statement so the largest In-list kind
            // gates are exercised on a MATCHING kind, not only skipped.
            (
                "CREATE PASSWORD POLICY pp PASSWORD_MIN_LENGTH = 10",
                "snowflake",
            ),
            ("CREATE MODEL m OPTIONS(model_type='linear_reg') AS SELECT 1", "bigquery"),
        ];

        let mut all_facts: Vec<StatementFacts> = Vec::new();
        for (sql, dname) in battery {
            let dialect = crate::dialect::dialect_from_name(dname);
            let script = match &dialect {
                Some(d) => crate::parse_sql_with_dialect(sql, d.as_ref()),
                None => crate::parse_sql(sql),
            };
            let Ok(script) = script else { continue };
            // Run every family with a retaining fact sink: one record per
            // statement any family reads.
            let reasoning = crate::facts::reasoning::RecognitionOnly;
            let read_dialect = dialect.unwrap_or_else(crate::dialect::snowflake);
            let reader = crate::script_reader::reader_for(&reasoning);
            let state = reader.script_state(
                crate::dynamic_bodies::DynamicBodies::reading(
                    &read_dialect,
                    &crate::template::WithheldTexts::default(),
                    crate::dynamic_bodies::Keep {
                        masking: true,
                        ..crate::dynamic_bodies::Keep::default()
                    },
                    reader,
                ),
                crate::script_reader::ScriptRequest {
                    script: &script,
                    src: sql,
                    elsewhere: &reasoning,
                    start: crate::script_state::FoldStart::AsWritten,
                    functions: crate::script_state::FunctionCatalogs::Built(
                        crate::ir::CatalogDialect::from_dialect_name(dname),
                    ),
                    relations: crate::script_state::RelationInputs {
                        placeholders: &[],
                        holes: crate::template::TemplateHoles::default(),
                        dialect: read_dialect.as_ref(),
                        catalog: None,
                        models: None,
                        reasoning: &reasoning,
                        session_sql: &[],
                        run_columns: crate::script_state::RunColumns::NotWritten,
                    },
                    carried: None,
                },
            );
            let render = crate::template::RenderArtifacts::raw(sql.to_string());
            let mut metrics = crate::analyzer::MetricsCollector::new();
            let mut sink =
                crate::families::evaluate::StatementFactsSink::new(&mut metrics, &[], &[], true);
            let mut script_reasoning =
                state.reasoning(crate::script_state::ScriptReasoningInputs {
                    dialect_name: read_dialect.name(),
                    catalog: None,
                    model_catalog: None,
                });
            let _ = crate::families::evaluate_script_families(
                crate::families::ScriptRead {
                    script: &script,
                    render: &render,
                    fold: state.fold(),
                    dialect: read_dialect.as_ref(),
                    functions: state.functions(),
                    relations: state.relations(),
                    catalog: None,
                    model_catalog: None,
                    last: None,
                },
                corpus,
                &reasoning,
                script_reasoning.as_mut(),
                &mut sink,
                None,
                &crate::secrets::parsed_secrets(&script, sql, Some(read_dialect.as_ref())),
                &mut Vec::new(),
            );
            let retained = sink.finish().retained.unwrap_or_default();
            all_facts.extend(retained.into_iter().map(|facts| *facts));
        }
        all_facts
    }

    /// Parity guarantee for the fact-family dispatch mask: across the full
    /// builtin corpus over the battery, every rule the family mask SKIPS
    /// must genuinely be `NoMatch` — skipping never drops a finding.
    #[test]
    fn dispatch_index_never_skips_a_matching_rule() {
        let _folding = crate::ir::normalize::default_folding();
        use crate::rules::compile::facts_present_mask;

        let corpus = crate::rules::all_builtin_rules().expect("builtin corpus loads");
        let all_facts = collect_battery_facts();
        assert!(!all_facts.is_empty(), "battery collected no facts");

        let mut skips = 0usize;
        for facts in &all_facts {
            let value = serde_json::to_value(facts).unwrap_or(serde_json::Value::Null);
            let present = facts_present_mask(&value);
            for rule in corpus {
                if !rule.enabled {
                    continue;
                }
                let mask = rule.triggers.root_mask();
                if mask != 0 && mask & present == 0 {
                    skips += 1;
                    assert_eq!(
                        rule.triggers.evaluate_value(&value),
                        EvalResult::NoMatch,
                        "rule {} skipped by family mask but matches \
                         (root_mask={:#x} present_mask={:#x})",
                        rule.id,
                        mask,
                        present,
                    );
                }
            }
        }
        assert!(skips > 0, "battery exercised no family-mask skips");
    }

    /// Parity guarantee for the statement-kind dispatch gate: every rule
    /// the kind gate SKIPS for a statement must genuinely be `NoMatch` on
    /// it. This is the soundness invariant, pinned against the real corpus.
    #[test]
    fn kind_gate_never_skips_a_matching_rule() {
        let _folding = crate::ir::normalize::default_folding();
        let corpus = crate::rules::all_builtin_rules().expect("builtin corpus loads");
        let all_facts = collect_battery_facts();
        assert!(!all_facts.is_empty(), "battery collected no facts");

        let mut kind_skips = 0usize;
        for facts in &all_facts {
            let value = serde_json::to_value(facts).unwrap_or(serde_json::Value::Null);
            let kind_idx = facts.kind as usize;
            for rule in corpus {
                if !rule.enabled {
                    continue;
                }
                if rule.triggers.kind_gate().skips(kind_idx) {
                    kind_skips += 1;
                    assert_eq!(
                        rule.triggers.evaluate_value(&value),
                        EvalResult::NoMatch,
                        "rule {} skipped by kind gate but matches (kind={:?})",
                        rule.id,
                        facts.kind,
                    );
                }
            }
        }
        assert!(kind_skips > 0, "battery exercised no kind-gate skips");
    }

    /// The two dispatch indices must compose: a rule skipped by EITHER the
    /// family mask OR the kind gate (the hot-path skip predicate) must be
    /// `NoMatch` on that statement.
    #[test]
    fn combined_dispatch_skip_implies_no_match() {
        let _folding = crate::ir::normalize::default_folding();
        use crate::rules::compile::facts_present_mask;

        let corpus = crate::rules::all_builtin_rules().expect("builtin corpus loads");
        let all_facts = collect_battery_facts();

        for facts in &all_facts {
            let value = serde_json::to_value(facts).unwrap_or(serde_json::Value::Null);
            let present = facts_present_mask(&value);
            let kind_idx = facts.kind as usize;
            for rule in corpus {
                if !rule.enabled {
                    continue;
                }
                let mask = rule.triggers.root_mask();
                let family_skip = mask != 0 && mask & present == 0;
                let kind_skip = rule.triggers.kind_gate().skips(kind_idx);
                if family_skip || kind_skip {
                    assert_eq!(
                        rule.triggers.evaluate_value(&value),
                        EvalResult::NoMatch,
                        "rule {} skipped (family={family_skip} kind={kind_skip}) but matches",
                        rule.id,
                    );
                }
            }
        }
    }

    /// The kind gate must skip in the hot path but NOT in explain mode —
    /// explain must still evaluate every enabled rule so callers see why a
    /// non-firing rule didn't fire.
    #[test]
    fn kind_gate_skip_stays_out_of_explain_mode() {
        let facts = empty_facts(StatementKind::Select);
        // gate Only({Grant}) — skipped on a Select statement in the hot path.
        let r = rule("X", "kind: grant");

        assert!(
            evaluate_rules(&facts, std::slice::from_ref(&r)).is_empty(),
            "hot path must skip a kind-gated rule"
        );

        let evaluated = evaluate_rules_with_explain(&facts, std::slice::from_ref(&r));
        assert_eq!(
            evaluated.len(),
            1,
            "explain mode must still evaluate the kind-gated rule"
        );
        assert!(!evaluated[0].matched);
    }
}
