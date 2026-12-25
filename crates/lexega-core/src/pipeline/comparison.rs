// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What comparing two analyses of a script reads: each statement's facts and
//! the findings before they are folded into the report ([`ScriptAnalysis`]).

use crate::pipeline::report::{fold_findings, Placing, QuotedSource};
use crate::{analyzer, facts, lexer, rules, template};

/// One statement's facts as analysis derives them.
#[derive(Debug, Clone)]
pub struct StatementFactsAt {
    /// The span of the statement the facts were derived from.
    pub statement: lexer::token::Span,
    /// The facts, with the script context in force at the statement, as
    /// its rules were evaluated on them.
    pub facts: facts::StatementFacts,
    /// The database a bare name resolves under at the statement.
    pub database: Option<facts::IdentName>,
    /// The schema a bare name resolves under at the statement.
    pub schema: Option<facts::IdentName>,
}

/// An analysis of one script, with what comparing it with another reads:
/// the text analysed, the facts of each statement, and its findings
/// occurrence by occurrence, each with the statement it was raised on.
#[derive(Debug, Clone)]
pub struct ScriptAnalysis {
    /// The report, as the same analysis without a comparison gives it.
    pub report: analyzer::AnalysisReport,
    /// The text analysed, after the substitution pre-passes: every span of
    /// `statement_facts` indexes it as it reads ([`Self::text`]).
    pub render: template::RenderArtifacts,
    /// The text as the analysis read it, where `render`'s is not that.
    pub(super) as_read: Option<crate::ast::AsRead>,
    /// Each statement's facts, in the order its rules were evaluated on
    /// them. A statement read by more than one fact family has the facts of
    /// each.
    pub statement_facts: Vec<StatementFactsAt>,
    /// `render`'s text as a report prints it whole: each run of what the
    /// report masks printed as one mask whatever its length, every line
    /// kept. Its offsets are not `render`'s: quote a span of `render`'s
    /// text through [`Self::finding_preview`].
    pub masked_sql: String,
    /// The comments the lexer read in `render`'s text and in the SQL text
    /// it runs, which no preview quotes.
    pub(super) comment_spans: Vec<lexer::token::Span>,
    /// What the report masks of `render`'s text, each run printed as one
    /// mask.
    pub(super) masked_runs: Vec<lexer::token::Span>,
    pub(super) kept: KeptFindings,
}

impl ScriptAnalysis {
    /// The text every span of the analysis is of: `render`'s as it reads
    /// ([`crate::ast::AsRead`]).
    pub fn text(&self) -> &str {
        self.as_read
            .as_ref()
            .map_or(self.render.sql.as_str(), crate::ast::AsRead::text)
    }

    /// Place `evidence` at byte `offset` of `render`'s text as the report
    /// places a finding there: its line and column, the template line and
    /// the macro that wrote it where a template was rendered, and its place
    /// in `source_file`, the file the user wrote.
    pub fn place_evidence(
        &self,
        evidence: &mut analyzer::RiskEvidence,
        offset: usize,
        source_file: &str,
    ) {
        let lines = analyzer::LineIndex::new(&self.render.sql);
        Placing {
            text: &self.render.sql,
            lines: &lines,
            source_map: self.render.source_map.as_ref(),
            source_file: Some(source_file),
            as_read: self.as_read.as_ref(),
        }
        .place(evidence, offset);
    }

    /// The line of the file the user wrote (the template, else the text)
    /// that byte `offset` of `render`'s text is placed at.
    pub fn written_line(&self, offset: usize) -> usize {
        let lines = analyzer::LineIndex::new(&self.render.sql);
        Placing {
            text: &self.render.sql,
            lines: &lines,
            source_map: self.render.source_map.as_ref(),
            source_file: None,
            as_read: self.as_read.as_ref(),
        }
        .written(offset)
        .1
        .line
    }

    /// A finding's preview of the statement at `span` of `render`'s text,
    /// quoted as the report quotes it: masked, its comments left out.
    pub fn finding_preview(&self, span: lexer::token::Span) -> Option<String> {
        QuotedSource {
            text: &self.render.sql,
            comments: &self.comment_spans,
            masked: &self.masked_runs,
            stand_ins: &self.render.stand_ins,
            as_read: self.as_read.as_ref(),
        }
        .finding_preview(span)
    }

    /// The text at `span` of `render`'s text with each run of what the
    /// report masks of it printed as one mask, as its previews print it;
    /// every other character as written.
    pub fn masked_text(&self, span: lexer::token::Span) -> String {
        let span = self
            .as_read
            .as_ref()
            .map_or(span, |read| read.written(span));
        facts::secrets::masked_fixed(
            &self.render.sql,
            span.start as usize,
            span.end as usize,
            &self.masked_runs,
        )
        .into_owned()
    }
}

/// What a finding of a [`ScriptAnalysis`] was raised on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RaisedOn {
    /// The statement at this span of the analysed text.
    Statement(lexer::token::Span),
    /// The hook at this place of the model's
    /// [`template::RenderArtifacts::config_hooks`], which no span of the
    /// analysed text holds.
    Hook(usize),
}

/// The findings of an analysis before they are folded into its report, each
/// with what it was raised on, and the rules reported once per occurrence.
#[derive(Debug, Clone, Default)]
pub struct KeptFindings {
    pub(super) occurrences: Vec<(Vec<RaisedOn>, analyzer::RuleMatch)>,
    pub(super) per_statement_rules: std::collections::HashSet<String>,
}

/// What an analysis kept for a comparison: each statement's facts and the
/// findings before they are folded into the report.
pub(super) type KeptAnalysis = (Vec<StatementFactsAt>, KeptFindings);

/// What the facts sink keeps for a comparison: each statement's facts as
/// recorded, and each rule finding with the statement it was raised on.
pub(crate) type KeptStatements = (
    Vec<StatementFactsAt>,
    Vec<(lexer::token::Span, rules::Finding)>,
);

impl ScriptAnalysis {
    /// The report's findings and context raised on `raised_on`, folded as
    /// the report folds them. A rule finding is raised on the statement
    /// whose facts raised it; a finding of SQL a statement runs from a
    /// string, on that statement and on the innermost statement holding the
    /// string; a finding of a model's hook, on the hook.
    pub fn findings_of(
        &self,
        raised_on: &std::collections::HashSet<RaisedOn>,
    ) -> Vec<analyzer::RuleMatch> {
        let mut report = analyzer::AnalysisReport::new();
        report.findings = self
            .kept
            .occurrences
            .iter()
            .filter(|(on, _)| on.iter().any(|on| raised_on.contains(on)))
            .map(|(_, finding)| finding.clone())
            .collect();
        fold_findings(&mut report, &self.kept.per_statement_rules);
        report.findings
    }
}
