// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The per-statement sink the families' facts go to, and the evaluation of
//! the rule corpus on each statement's facts.

use crate::facts::reasoning::ScriptFold;
use crate::pipeline::comparison::{KeptStatements, StatementFactsAt};
use crate::{analyzer, ast, facts, lexer, rules};

/// Per-statement sink at the `evaluate_facts_into` seam.
///
/// Folds the summary ledger and body tallies incrementally instead of
/// retaining every `StatementFacts` for the whole script — the carrier
/// is ~24KB inline, so whole-stream retention made peak RSS scale with
/// statement count at a huge constant (~98MB for a 4000-statement
/// script before the fold). Masked carriers are retained only in trace
/// mode, whose explain surfaces render them per statement.
pub(crate) struct StatementFactsSink<'a> {
    metrics: &'a mut analyzer::MetricsCollector,
    body_regions: &'a [lexer::token::Span],
    defined_regions: &'a [lexer::token::Span],
    procedure_bodies_analyzed: usize,
    retained: Option<Vec<Box<facts::StatementFacts>>>,
    /// Each statement's facts as recorded, unmasked, and each rule finding
    /// with the statement it was raised on, in the order raised: kept only
    /// for a comparison.
    kept: Option<KeptStatements>,
    /// Span starts whose query lowering collapsed for a reason meaning
    /// findings were lost (`OpaqueReason::indicates_lost_analysis`).
    /// Drives the report's confidence level; the statement-coverage
    /// counts are parse-defined and deliberately untouched. Always on —
    /// confidence must not depend on trace mode.
    lost_analysis: std::collections::BTreeSet<u32>,
    /// Span starts of statements whose plan did not read text it was
    /// given: each is read in part.
    read_in_part: std::collections::BTreeSet<u32>,
}

impl<'a> StatementFactsSink<'a> {
    pub(crate) fn new(
        metrics: &'a mut analyzer::MetricsCollector,
        body_regions: &'a [lexer::token::Span],
        defined_regions: &'a [lexer::token::Span],
        retain: bool,
    ) -> Self {
        StatementFactsSink {
            metrics,
            body_regions,
            defined_regions,
            procedure_bodies_analyzed: 0,
            retained: if retain { Some(Vec::new()) } else { None },
            kept: None,
            lost_analysis: std::collections::BTreeSet::new(),
            read_in_part: std::collections::BTreeSet::new(),
        }
    }

    /// The sink, keeping each statement's facts and the statement of each
    /// rule finding.
    pub(crate) fn keeping_facts(mut self) -> Self {
        self.kept = Some((Vec::new(), Vec::new()));
        self
    }

    /// Whether the sink keeps facts for a comparison.
    pub(super) fn compares(&self) -> bool {
        self.kept.is_some()
    }

    /// Record `findings`, raised on the statement at `statement`.
    fn record_findings(&mut self, statement: lexer::token::Span, findings: &[rules::Finding]) {
        if let Some((_, raised)) = &mut self.kept {
            raised.extend(findings.iter().map(|finding| (statement, finding.clone())));
        }
    }

    /// Take what the sink kept: each statement's facts in the order
    /// recorded, and each rule finding with its statement in the order
    /// raised.
    pub(crate) fn take_kept(&mut self) -> Option<KeptStatements> {
        self.kept.take()
    }

    /// Record that the lowering of the statement at `span` read nothing of
    /// it ([`reads_nothing`]).
    pub(super) fn record_lost_analysis(&mut self, span: lexer::token::Span) {
        self.lost_analysis.insert(span.start);
    }

    /// Record that the plan of the statement at `span` did not read text
    /// it was given ([`DdlFamily::unread`]), or a query in the statement
    /// ([`holds_unread_query`]).
    pub(super) fn record_read_in_part(&mut self, span: lexer::token::Span) {
        self.read_in_part.insert(span.start);
    }

    /// Record that the DDL target of the statement at `span` is a
    /// session's own table or a stage, never asked of a catalog.
    pub(super) fn record_uncatalogued_ddl_target(&mut self, span: lexer::token::Span) {
        self.metrics.record_uncatalogued_ddl_target(span.start);
    }

    /// Record the facts of the statement at `statement`: fold the ledger
    /// entry and the procedure/function body tally, and keep them when
    /// the sink keeps facts. In retain (trace) mode also push the facts
    /// as a report prints them, each secret masked
    /// ([`facts::secrets::Secrets::printed`]); facts that cannot be
    /// masked are left out with a warning. The ledger reads only
    /// structural fields (kind / spans / table refs), never credential
    /// values, so it folds from the unmasked carrier.
    fn record(
        &mut self,
        statement: lexer::token::Span,
        facts: &facts::StatementFacts,
        fold: &dyn ScriptFold,
        secrets: &std::rc::Rc<facts::secrets::Secrets>,
        counted: bool,
    ) {
        self.metrics.populate_from_fact(
            facts,
            self.body_regions,
            self.defined_regions,
            fold.reading(),
            !counted,
        );
        if let Some((kept, _)) = &mut self.kept {
            let (database, schema) = fold.namespace_at(statement.start);
            kept.push(StatementFactsAt {
                statement,
                facts: facts.clone(),
                database: database.cloned(),
                schema: schema.cloned(),
            });
        }
        if let Some(ddl) = facts.ddl.as_ref().filter(|_| counted) {
            if let Some(proc_facts) = &ddl.procedure {
                if proc_facts.body.is_some() {
                    self.procedure_bodies_analyzed += 1;
                }
            }
            if let Some(fn_facts) = &ddl.function {
                if fn_facts.body.is_some() {
                    self.procedure_bodies_analyzed += 1;
                }
            }
        }
        if let Some(out) = &mut self.retained {
            match secrets.printed(facts) {
                Ok(printed) => out.push(Box::new(printed)),
                Err(e) => eprintln!(
                    "WARNING: a statement's facts are left out of the trace: a secret they quote could not be masked ({e})"
                ),
            }
        }
    }

    /// Consume the sink, ending its `&mut` ledger borrow: the
    /// procedure/function body tally, the retained (trace-mode only)
    /// masked carriers, the span starts whose findings were lost, and
    /// those of statements whose plan read them in part.
    pub(crate) fn finish(self) -> SinkTotals {
        SinkTotals {
            procedure_bodies_analyzed: self.procedure_bodies_analyzed,
            retained: self.retained,
            lost_analysis: self.lost_analysis,
            read_in_part: self.read_in_part,
        }
    }
}

/// The rule evaluation of each statement, as a trace keeps it.
pub(crate) struct RuleTrace {
    pub(crate) explanations: Vec<analyzer::StatementExplanation>,
    /// The explanations list the rules that did not match.
    pub(crate) rejected: bool,
}

/// What a [`StatementFactsSink`] gathered over a run.
pub(crate) struct SinkTotals {
    pub(crate) procedure_bodies_analyzed: usize,
    pub(crate) retained: Option<Vec<Box<facts::StatementFacts>>>,
    pub(crate) lost_analysis: std::collections::BTreeSet<u32>,
    pub(crate) read_in_part: std::collections::BTreeSet<u32>,
}

/// The facts the families of a run derive for one statement.
#[derive(Default)]
pub(crate) struct StatementReadings {
    /// What the privilege, DDL and policy-attachment families derive, in
    /// that order.
    pub(crate) families: Vec<facts::StatementFacts>,
    /// What the query family derives.
    pub(crate) query: Option<facts::StatementFacts>,
    /// A record for each text the statement's body, written in another
    /// language, runs.
    pub(super) inside: Vec<facts::StatementFacts>,
    /// The span of each literal the statement's walk finds to be a
    /// secret's value ([`facts::secrets::plan_secrets`]).
    pub(super) secrets: Vec<lexer::token::Span>,
}

impl StatementReadings {
    /// The statement's one fact record: the first family record, holding
    /// every carrier the others and the query record derive
    /// ([`facts::StatementFacts::absorb`]), so its kind is the kind that
    /// family reads; the query record alone where no other family reads
    /// the statement; none where none does. An `EXEC` of a procedure a
    /// variable names is one for each procedure the variable may name.
    fn into_records(self) -> Vec<facts::StatementFacts> {
        let StatementReadings {
            families,
            query,
            inside: _,
            secrets: _,
        } = self;
        if families.is_empty() {
            return query.into_iter().collect();
        }
        let mut records: Vec<facts::StatementFacts> = Vec::new();
        for facts in families.into_iter().chain(query) {
            let called = facts.mssql_exec.as_ref();
            // Facts that name no procedure are of each.
            let mut of_it: Vec<&mut facts::StatementFacts> = records
                .iter_mut()
                .filter(|record| {
                    called.is_none()
                        || record.mssql_exec.is_none()
                        || record.mssql_exec.as_ref() == called
                })
                .collect();
            let Some(last) = of_it.pop() else {
                records.push(facts);
                continue;
            };
            for record in of_it {
                record.absorb(facts.clone());
            }
            last.absorb(facts);
        }
        records
            .iter_mut()
            .for_each(facts::StatementFacts::complete_targets);
        records
    }
}

/// The findings [`evaluate_raised`] gives, without their statements.
pub(crate) fn evaluate_statements<'s, 'k>(
    flat: &[&'s ast::AstStmt],
    fold: &dyn ScriptFold,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    corpus: &[rules::Rule],
    sink: Option<&mut StatementFactsSink<'k>>,
    trace: Option<&mut RuleTrace>,
    read: impl FnMut(
        usize,
        &'s ast::AstStmt,
        Option<&mut StatementFactsSink<'k>>,
        &mut StatementReadings,
    ),
) -> Vec<rules::Finding> {
    evaluate_raised(flat, fold, secrets, corpus, sink, trace, read)
        .into_iter()
        .map(|(_, finding)| finding)
        .collect()
}

/// Evaluate `corpus` on the facts of each of `flat`, a script's flattened
/// statements: the findings, statement by statement, each with the span of
/// the statement it was raised on.
///
/// Each statement is one fact record, or one for each procedure a variable
/// names for it to call. `read` hands what every family it
/// reads derives for the statement at `position` to a
/// [`StatementReadings`], which makes them that record; the sink, the
/// trace and the rules see it once. No family evaluates or
/// records facts of its own. `secrets` takes the secrets each statement's
/// walk finds before its record is printed.
pub(super) fn evaluate_raised<'s, 'k>(
    flat: &[&'s ast::AstStmt],
    fold: &dyn ScriptFold,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    corpus: &[rules::Rule],
    mut sink: Option<&mut StatementFactsSink<'k>>,
    mut trace: Option<&mut RuleTrace>,
    mut read: impl FnMut(
        usize,
        &'s ast::AstStmt,
        Option<&mut StatementFactsSink<'k>>,
        &mut StatementReadings,
    ),
) -> Vec<(lexer::token::Span, rules::Finding)> {
    let mut findings = Vec::new();
    // The statement each of `findings` was raised on.
    let mut raised_on: Vec<lexer::token::Span> = Vec::new();
    // The statements holding the current one, each with the range of
    // `findings` it raised. `flat` lists a holder before what it holds, and
    // a held statement's span lies inside its holder's.
    let mut holders: Vec<(lexer::token::Span, std::ops::Range<usize>)> = Vec::new();
    for (position, &stmt) in flat.iter().enumerate() {
        let span = stmt.span();
        while holders
            .last()
            .is_some_and(|(holder, _)| !(holder.start <= span.start && span.end <= holder.end))
        {
            holders.pop();
        }
        let raised_from = findings.len();
        // The statement is read in each context that runs it, else where it
        // is written; the ledger counts it once.
        fold.read_in_each(span, &mut |first| {
            let mut readings = StatementReadings::default();
            read(position, stmt, sink.as_deref_mut(), &mut readings);
            secrets.add(&readings.secrets);
            let inside = std::mem::take(&mut readings.inside);
            let own = readings.into_records();
            for (at, facts) in own.iter().chain(&inside).enumerate() {
                evaluate_facts_into(
                    fold,
                    secrets,
                    facts,
                    corpus,
                    stmt.span(),
                    match at < own.len() {
                        true => stmt.span(),
                        false => facts.source_span.unwrap_or(stmt.span()),
                    },
                    &mut findings,
                    sink.as_deref_mut(),
                    trace.as_deref_mut(),
                    first && at == 0,
                );
            }
        });
        // Readings that give one finding at one place report it once.
        let mut seen: Vec<(String, Option<lexer::token::Span>, String)> = Vec::new();
        let mut kept = Vec::new();
        for finding in findings.split_off(raised_from) {
            let key = (
                finding.rule_id.clone(),
                finding.source_span,
                finding.message.clone(),
            );
            if !seen.contains(&key) {
                seen.push(key);
                kept.push(finding);
            }
        }
        findings.extend(kept);
        // A holder whose query runs what it holds (a data-modifying CTE)
        // has already judged it: the same finding at the same place is
        // reported once.
        let mut raised = findings.split_off(raised_from);
        raised.retain(|finding| {
            finding.source_span.is_none()
                || !holders.iter().any(|(_, range)| {
                    findings[range.clone()].iter().any(|held| {
                        held.rule_id == finding.rule_id
                            && held.source_span == finding.source_span
                            && held.message == finding.message
                    })
                })
        });
        raised_on.extend(std::iter::repeat_n(span, raised.len()));
        findings.extend(raised);
        holders.push((span, raised_from..findings.len()));
    }
    raised_on.into_iter().zip(findings).collect()
}

/// Single seam for v1 rule evaluation against a `StatementFacts`
/// snapshot, one statement's record ([`evaluate_statements`]).
///
/// Hot path (`trace_out: None`): runs `evaluate_rules` and appends
/// emitted findings into `findings_out`.
///
/// Explain path (`trace_out: Some(_)`): runs `evaluate_rules_with_explain`,
/// extracts the emitted `Finding`s from the per-rule results so the
/// hot-path return value (the finding stream) stays identical, and
/// pushes one `StatementExplanation` per statement onto `trace_out`.
///
/// `stmt_span` is the span of the statement (or sub-statement, e.g. a
/// nested `DECLARE HANDLER`) the facts derive from. Used purely for
/// the explain surface — passed through to `build_statement_explanation`.
/// `written_at` is where what they are of is written, in the statement or it:
/// the context the script gives them is that place's.
/// A message's placeholder values and an explanation's fact values are
/// printed as `secrets` prints the statement's facts.
fn evaluate_facts_into(
    fold: &dyn ScriptFold,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    facts: &facts::StatementFacts,
    rules_corpus: &[rules::Rule],
    stmt_span: lexer::token::Span,
    written_at: lexer::token::Span,
    findings_out: &mut Vec<rules::Finding>,
    mut facts_out: Option<&mut StatementFactsSink<'_>>,
    trace_out: Option<&mut RuleTrace>,
    counted: bool,
) {
    // Overlay this statement's folded session context (active role, …)
    // so rule predicates can compose it. No overlay (and no clone) when
    // no session state is in effect — the common no-`USE ROLE` case.
    let overlaid;
    let facts = {
        let mut ctx = fold.context_for(written_at);
        if written_at != stmt_span {
            ctx.enclosing = fold.bodies_of(stmt_span);
        }
        if ctx == facts::ScriptContext::default() {
            facts
        } else {
            let mut f = facts.clone();
            f.script_context = ctx;
            overlaid = f;
            &overlaid
        }
    };

    // Fold the facts into the optional sink before evaluating rules.
    // `analyze_risk_core` uses this to derive summary metrics
    // (tables_read / written / cross_schema / cross_database) from the
    // same per-statement fact stream the rule evaluators read. Any
    // carrier the sink retains (trace mode) is credential-masked: it
    // feeds report output (`statement_traces` / fact explanations),
    // which must never reproduce a secret value — evaluation below
    // still reads the unmasked `facts`. The rule explanations, whose
    // predicate paths quote compared values, print each value as that
    // carrier does.
    if let Some(sink) = facts_out.as_deref_mut() {
        sink.record(stmt_span, facts, fold, secrets, counted);
    }
    let raised_before = findings_out.len();
    match trace_out {
        Some(trace) => {
            let evaluated = rules::engine::evaluate_rules_with_explain_masking(
                facts,
                rules_corpus,
                Some(facts::secrets::PrintedAt { secrets }),
            );
            for e in &evaluated {
                findings_out.extend(e.findings.iter().cloned());
            }
            trace.explanations.push(build_statement_explanation(
                stmt_span,
                evaluated,
                trace.rejected,
            ));
        }
        None => {
            findings_out.extend(rules::engine::evaluate_rules_masking(
                facts,
                rules_corpus,
                Some(facts::secrets::PrintedAt { secrets }),
            ));
        }
    }
    if let Some(sink) = facts_out {
        sink.record_findings(stmt_span, &findings_out[raised_before..]);
    }
}

/// Build a v1-shape `StatementExplanation` from the engine's per-rule
/// explain results. Splits matched-vs-rejected and attaches each
/// rejected rule's `RuleExplanation` (rendered path strings). Its preview
/// is quoted once the report's masked text is known
/// ([`QuotedSource::statement_preview`]). `rejected`: list the rejected rules.
fn build_statement_explanation(
    stmt_span: lexer::token::Span,
    evaluated: Vec<rules::engine::EvaluatedRule>,
    rejected: bool,
) -> analyzer::StatementExplanation {
    let statement_preview = String::new();
    let mut matched_rules = Vec::new();
    let mut rejected_rules = Vec::new();
    for e in evaluated {
        if e.matched {
            matched_rules.push(e.rule_id);
        } else if rejected {
            rejected_rules.push(analyzer::RejectedRuleExplanation {
                rule_id: e.rule_id,
                explanation: e.explanation,
            });
        }
    }
    analyzer::StatementExplanation {
        source_span: Some(stmt_span),
        statement_preview,
        matched_rules,
        rejected_rules,
    }
}
