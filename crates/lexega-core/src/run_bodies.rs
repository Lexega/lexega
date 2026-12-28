// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The SQL text a script runs, analysed and placed in the script: each
//! literal a statement runs written whole where it runs it, for every
//! provider, and the text the provider's reasoning adds to it (the literals
//! a run's variable holds there, the text a run builds), each finding at
//! its line and column in the script's text.

use crate::analyzer::{self, LineIndex};
use crate::dynamic_bodies::DynamicBodies;
use crate::facts::reasoning::{
    DynamicBodyOutcome, Reading, ReadingScope, Reasoning, ScriptReasoning,
};
use crate::ir;
use crate::ir::dynamic_sql::{LiteralPlaces, TextPiece};
use crate::lexer::token::Span;
use crate::script_reader::{RunsFold, TextRun};

/// What the script holds around the SQL text it runs.
#[derive(Clone, Copy)]
pub struct Around<'a> {
    pub catalog: Option<&'a crate::catalog::CatalogIndex>,
    pub models: Option<&'a ir::model_catalog::ModelCatalog>,
    /// What the statements before leave the text the statement at a span
    /// runs, as they leave it a script run after them; `None` where none
    /// changed anything it holds.
    pub left: &'a dyn Fn(Span) -> Option<crate::run_scripts::CarriedRelations>,
}

impl<'a> Around<'a> {
    /// What the text the statement at `runner` of `fold`'s script runs is
    /// analysed beside.
    fn at(&self, fold: &dyn RunsFold, runner: Span) -> Beside<'a> {
        Beside {
            within: fold.prepass().bodies_holding(runner),
            catalog: self.catalog,
            models: self.models,
            left: (self.left)(runner),
        }
    }
}

/// What one text a script runs is analysed beside.
#[derive(Clone, Default)]
pub struct Beside<'a> {
    pub catalog: Option<&'a crate::catalog::CatalogIndex>,
    pub models: Option<&'a ir::model_catalog::ModelCatalog>,
    /// What the statements before the script runs it leave it.
    pub left: Option<crate::run_scripts::CarriedRelations>,
    /// The bodies that hold the statement running it, outermost first.
    pub within: Vec<crate::facts::EnclosingKind>,
}

/// What analysing one body gave: its findings, placed in the script's text
/// at the statement that runs it; the tables it reads and writes; what each
/// of its statements acts on; and its secrets.
#[derive(Debug, Clone, Default)]
pub struct BodyRead {
    pub findings: Vec<analyzer::RuleMatch>,
    pub tables_read: std::collections::HashSet<String>,
    pub tables_written: std::collections::HashSet<String>,
    /// What each statement of the body acts on.
    pub subjects: Vec<analyzer::StatementSubject>,
    /// The span in the script's text of each secret of the body, where the
    /// script writes its text.
    pub secrets: Vec<Span>,
    /// The span of each variable the script writes into the body's text
    /// where the text takes a secret.
    pub references: Vec<lexega_syntax::secrets::SecretPlace>,
    /// What of the body was not read, as its runner reports it
    /// ([`BodyRead::lifted_from`]).
    pub lifted: Vec<analyzer::RunUnread>,
    /// Each statement of the body with its facts, where the run keeps them,
    /// placed at its line of the script's text.
    pub traces: Vec<analyzer::StatementTrace>,
}

impl BodyRead {
    /// What of a body whose analysis is `report` was not read, as the
    /// statement running it reports it: each cause of SQL the body runs in
    /// turn, as written, and a statement of the body read in part or not
    /// analyzed as [`analyzer::RunUnread::BodyReadInPart`]. A body read not
    /// as written (`listed` false) also lifts the statements of it that did
    /// not parse, which no list of statements not parsed holds.
    pub fn lifted_from(
        report: &analyzer::AnalysisReport,
        listed: bool,
    ) -> Vec<analyzer::RunUnread> {
        let mut lifted = Vec::new();
        for incomplete in &report.incomplete {
            let mut own = incomplete.causes.is_empty();
            for cause in &incomplete.causes {
                match cause {
                    analyzer::IncompleteCause::RunNotRead { run } => lifted.push(*run),
                    analyzer::IncompleteCause::TemplateChoice { .. }
                    | analyzer::IncompleteCause::UnresolvedMacro
                    | analyzer::IncompleteCause::NameNotKnown
                    | analyzer::IncompleteCause::OwnTextKept => own = true,
                }
            }
            match incomplete.extent {
                analyzer::IncompleteExtent::NotAnalyzed => own = true,
                analyzer::IncompleteExtent::ReadInPart => {}
            }
            if own {
                lifted.push(analyzer::RunUnread::BodyReadInPart);
            }
        }
        if !listed && !report.skipped_details.is_empty() {
            lifted.push(analyzer::RunUnread::BodyReadInPart);
        }
        lifted.sort();
        lifted.dedup();
        lifted
    }

    /// Add what the body reads, writes and acts on to `outcome`, run by the
    /// statement at `runner`.
    fn merge_into(&self, runner: Span, outcome: &mut DynamicBodyOutcome) {
        outcome.tables_read.extend(self.tables_read.iter().cloned());
        outcome
            .tables_written
            .extend(self.tables_written.iter().cloned());
        outcome.subjects.extend(
            self.subjects
                .iter()
                .map(|subject| (runner, subject.clone())),
        );
        outcome.traces.extend(self.traces.iter().cloned());
    }
}

/// A run of SQL text: the statement that makes it, the pieces its text is
/// written as, and what runs it.
#[derive(Debug, Clone, Copy)]
pub struct RunAt<'p> {
    pub owner: Span,
    pub pieces: &'p [TextPiece],
    pub origin: RunOrigin,
    /// Where a reading along the paths fills the text, where each piece of
    /// it comes from ([`FilledText::parts`]).
    pub filled: Option<&'p [FilledPart]>,
}

/// A text a statement runs, as a reading along the paths reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilledText {
    /// The text, each variable's text spliced in where it is written.
    pub pieces: Vec<TextPiece>,
    /// The same text, part by part as it is built.
    pub parts: Vec<FilledPart>,
}

/// A part of a [`FilledText`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FilledPart {
    /// A piece written where the text is built: in the statement that runs
    /// it, or where the variable it runs whole is assigned.
    Own(TextPiece),
    /// The text a variable written there holds, spliced in.
    Spliced(Vec<TextPiece>),
}

/// What runs the text of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOrigin {
    /// The statement itself ([`ir::dynamic_sql::sql_run`]).
    Statement,
    /// A routine of the dialect the statement calls
    /// ([`crate::dialect::Dialect::system_routine`]), which runs the
    /// argument.
    SystemRoutine,
    /// The one routine the statement calls, defined in the run or, where
    /// the reasoning knows it, elsewhere, which runs whole the parameter
    /// the text is bound to: a parameter holds the text where it runs.
    BoundArgument,
}

/// Where a literal a run is given whole is read ([`RunOrigin::literal_at`]).
enum LiteralAt {
    /// Where it runs, which is where it is written.
    Run,
    /// At the call that binds it: the parameter holds it where it runs.
    Call,
}

impl RunOrigin {
    fn literal_at(self) -> LiteralAt {
        match self {
            RunOrigin::Statement | RunOrigin::SystemRoutine => LiteralAt::Run,
            RunOrigin::BoundArgument => LiteralAt::Call,
        }
    }
}

/// A text built from pieces the reasoning holds, to read
/// ([`ScriptReasoning::read_relay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelayHandle(pub usize);

/// Every text that may reach a run, as the reasoning finds it
/// ([`ScriptReasoning::run_answer`]).
#[derive(Debug, Clone, Default)]
pub struct RunAnswer {
    /// The span of each string literal that may reach it: the engine reads
    /// each.
    pub literals: Vec<Span>,
    /// Each text built from pieces that may reach it, read after every
    /// run's literals.
    pub relays: Vec<RelayHandle>,
    /// Why some other value that may reach it is not read, where one may.
    pub rest: Option<analyzer::RunUnread>,
}

/// Place `finding`, found in `inner`, the text of a body, in `script`, the
/// script's text: each evidence's rendered line and column, in the body's
/// text, taken to a byte of the body, to its source offset by `to_source`,
/// and back to a line and column of the script. Its place in the file is
/// left to the analysis of the script, which places it as any other; the
/// count the body's own analysis wrote into its message goes, for the
/// script's to count it again.
pub fn remap_body_finding(
    finding: &mut analyzer::RuleMatch,
    (script_lines, script): (&LineIndex, &str),
    (inner_lines, inner): (&LineIndex, &str),
    to_source: &dyn Fn(u32) -> u32,
) {
    let analyzer::RuleMatch::Analysis(found) = finding;
    found.message = analyzer::without_occurrences(&found.message).into_owned();
    found.findings_merged = None;
    let to_script = |line: usize, column: usize| -> (usize, usize) {
        let offset = inner_lines
            .offset_at(inner, line, column)
            .unwrap_or(inner.len());
        let at = script_lines.position(script, to_source(offset as u32) as usize);
        (at.line, at.column)
    };
    if let Some(line) = found.statement_line_number {
        found.statement_line_number = Some(to_script(line, 1).0);
    }
    for evidence in &mut found.evidence {
        let (line, column) = to_script(
            evidence.rendered_line_number.unwrap_or(1),
            evidence.rendered_column_number.unwrap_or(1),
        );
        evidence.rendered_line_number = Some(line);
        evidence.rendered_column_number = Some(column);
        // The body's own place is no place in the file.
        evidence.line_number = None;
        evidence.column_number = None;
        evidence.location = None;
        evidence.position = None;
    }
    if found.parent_context.is_none() {
        found.parent_context = Some("dynamic SQL body".to_string());
    }
}

/// The literal at `literal` of `script`, a literal the script runs whole
/// (written where it runs, `listed`, or held by a variable), analysed by
/// `bodies` with `reasoning` under `config`, its findings and secrets placed
/// in the literal; why not, where it was not read.
fn analyze_literal(
    bodies: &DynamicBodies,
    literal: Span,
    caller: Option<crate::script_reader::ReadingState>,
    reasoning: &dyn Reasoning,
    config: &analyzer::AnalysisConfig,
    script: (&LineIndex, &str),
    listed: bool,
    beside: Beside<'_>,
) -> Result<BodyRead, crate::dynamic_bodies::BodyNotRead> {
    let (report, decoded, map, inner_secrets) =
        bodies.analyze_literal(literal, caller, reasoning, config, beside)?;
    let places = LiteralPlaces::literal(literal, map);
    let mut secrets = Vec::new();
    for secret in &inner_secrets {
        places.map_back(*secret, &mut secrets);
    }
    let inner = LineIndex::new(decoded);
    // A byte past the body's content is placed at its end; with no map (an
    // `E'…'` escape string) a finding is placed at the literal's start.
    let to_source = |at: u32| match map.len() {
        0 => literal.start,
        len => literal.start + map[(at as usize).min(len - 1)],
    };
    // The body's findings and context entries alike: the report of the
    // script lists them apart again.
    // A literal written at its run is read as written: the statements of
    // it that do not parse are listed with the script's.
    let lifted = BodyRead::lifted_from(&report, listed);
    let traces = report
        .statement_traces
        .iter()
        .map(|trace| placed_trace(trace, script, (&inner, decoded), &to_source))
        .collect();
    let findings = report
        .findings
        .into_iter()
        .chain(report.context)
        .map(|mut finding| {
            remap_body_finding(&mut finding, script, (&inner, decoded), &to_source);
            finding
        })
        .collect();
    Ok(BodyRead {
        findings,
        tables_read: report.summary.tables_read_names,
        tables_written: report.summary.tables_written_names,
        subjects: report.subjects,
        secrets,
        references: Vec::new(),
        lifted,
        traces,
    })
}

/// `trace`, a statement of `inner`, the text of a body, placed in `script`
/// as [`remap_body_finding`] places a finding.
pub fn placed_trace(
    trace: &analyzer::StatementTrace,
    (script_lines, script): (&LineIndex, &str),
    (inner_lines, inner): (&LineIndex, &str),
    to_source: &dyn Fn(u32) -> u32,
) -> analyzer::StatementTrace {
    let offset = inner_lines
        .offset_at(inner, trace.line_number, 1)
        .unwrap_or(inner.len());
    let at = script_lines.position(script, to_source(offset as u32) as usize);
    analyzer::StatementTrace {
        line_number: at.line,
        in_sql_text: true,
        ..trace.clone()
    }
}

/// Whether `pieces` write a text whole from the script's own text: literals,
/// templates and verbatim values; no value not known, no variable, no text a
/// function rewrites, no choice and no break.
fn written_whole(pieces: &[TextPiece]) -> bool {
    !pieces.is_empty()
        && pieces.iter().all(|piece| match piece {
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. } => true,
            TextPiece::Variable { .. }
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => false,
        })
}

/// Note that the routine whose body holds the statement at `owner`, where
/// a procedure's or a function's does, runs text no reading reads.
fn note_routine_unread(
    fold: &dyn RunsFold,
    owner: Span,
    runs_unread: &mut std::collections::BTreeSet<(u32, u32)>,
) {
    if let Some(routine) = fold.prepass().called_body_of(owner) {
        runs_unread.insert((routine.start, routine.end));
    }
}

/// Enter [`analyzer::RunUnread::RoutineRunsUnread`] where a routine of
/// `runs_unread`, or one whose body calls such a routine at any depth, is
/// called outside every procedure's and function's body (a call inside one
/// passes it to that routine's callers), and at the statement creating
/// such a routine no call reaches.
fn enter_routine_runs_unread(
    fold: &dyn RunsFold,
    mut runs_unread: std::collections::BTreeSet<(u32, u32)>,
    outcome: &mut DynamicBodyOutcome,
) {
    let calls = fold.routine_calls();
    let key = |span: &Span| (span.start, span.end);
    loop {
        let mut grown = false;
        for (call, routine) in calls {
            if !runs_unread.contains(&key(routine)) {
                continue;
            }
            if let Some(caller) = fold.prepass().called_body_of(*call) {
                grown |= runs_unread.insert(key(&caller));
            }
        }
        if !grown {
            break;
        }
    }
    for (call, routine) in calls {
        if runs_unread.contains(&key(routine)) && fold.prepass().called_body_of(*call).is_none() {
            not_read_at(*call, analyzer::RunUnread::RoutineRunsUnread, outcome);
        }
    }
    for &(start, end) in &runs_unread {
        if !calls
            .iter()
            .any(|(_, routine)| key(routine) == (start, end))
        {
            not_read_at(
                Span { start, end },
                analyzer::RunUnread::RoutineRunsUnread,
                outcome,
            );
        }
    }
}

/// Why text written as `pieces` that an analysis does not follow is not
/// read: a variable holds it, or it is built from pieces.
pub(crate) fn not_followed(pieces: &[TextPiece]) -> analyzer::RunUnread {
    match ir::dynamic_sql::executed_variables(pieces).is_empty() {
        true => analyzer::RunUnread::BuiltTextNotFollowed,
        false => analyzer::RunUnread::HeldTextNotFollowed,
    }
}

/// Enter `cause` for the SQL the statement at `owner` runs.
#[doc(hidden)]
pub fn not_read_at(owner: Span, cause: analyzer::RunUnread, outcome: &mut DynamicBodyOutcome) {
    let causes = outcome
        .runs_not_read
        .entry((owner.start, owner.end))
        .or_default();
    if !causes.contains(&cause) {
        causes.push(cause);
        causes.sort();
    }
}

/// The cause a run whose body was not read reports, where it reports one:
/// none for a body already listed among the statements not parsed, or
/// holding no statement (data).
fn unread_cause(not_read: crate::dynamic_bodies::BodyNotRead) -> Option<analyzer::RunUnread> {
    use crate::dynamic_bodies::BodyNotRead as B;
    match not_read {
        B::NotParsed { listed: true } | B::NoStatement => None,
        B::NotParsed { listed: false } => Some(analyzer::RunUnread::NotParsed),
        B::PastBudget => Some(analyzer::RunUnread::PastBudget),
        B::PastDepth => Some(analyzer::RunUnread::PastDepth),
        B::NotDecoded => Some(analyzer::RunUnread::NotDecoded),
        B::NotMet => Some(analyzer::RunUnread::NotMet),
        B::AnalysisFailed => Some(analyzer::RunUnread::AnalysisFailed),
    }
}

/// The session SQL text run in the caller's session starts in: its
/// database, its schema, and the parts of them not known.
type StartSession = (Option<String>, Option<String>, Vec<ir::SessionPart>);

/// A literal's span, the session its text starts in, the bodies holding the
/// statement running it, and the run where the run's paths find its calls'
/// definitions or its relations.
type BodyReadKey = (
    (u32, u32),
    Option<StartSession>,
    Vec<crate::facts::EnclosingKind>,
    Option<TextRun>,
);

/// The session the SQL text the statement at `runner` runs starts in, in
/// the reading open now, where it runs in the caller's session.
fn start_session(fold: &dyn RunsFold, runner: Span) -> Option<StartSession> {
    fold.text_session_at(runner)
        .map(|session| (session.db, session.schema, session.unknown))
}

/// `config` started in `start`, where the text starts in a session of the
/// caller's.
fn started(
    config: &analyzer::AnalysisConfig,
    start: Option<StartSession>,
) -> Option<analyzer::AnalysisConfig> {
    start.map(|(db, schema, unknown)| analyzer::AnalysisConfig {
        session_db: db,
        session_schema: schema,
        session_unknown: unknown,
        ..config.clone()
    })
}

/// The SQL text `script`, of `src`, runs, analysed: first each literal a
/// statement runs written whole where it runs it, for every provider, in
/// statement order; then each literal `script_reasoning` finds a run's
/// variable holds, and each body it builds; then each again in every other
/// context that runs it ([`RunsFold::text_runs`]). Each body is analysed
/// once for each session it starts in, with the script's reasoning for it
/// ([`ScriptReasoning::for_run_text`]), else `reasoning`'s
/// ([`Reasoning::for_body`]); every statement reporting the findings of one
/// is charged to the budget, the literals written at their runs first, so
/// no reasoning reports fewer of them than another.
///
/// [`RunsFold::text_runs`]: crate::script_reader::RunsFold::text_runs
#[doc(hidden)]
pub fn analyze_run_bodies(
    src: &str,
    fold: &dyn RunsFold,
    bodies: &DynamicBodies,
    config: &analyzer::AnalysisConfig,
    reasoning: &dyn Reasoning,
    script_reasoning: &dyn ScriptReasoning,
    around: Around<'_>,
) -> DynamicBodyOutcome {
    let mut outcome = DynamicBodyOutcome::empty();
    // The routines whose own runs hold text no reading reads, each by the
    // span of the statement creating it.
    let mut runs_unread: std::collections::BTreeSet<(u32, u32)> = std::collections::BTreeSet::new();
    // Each run written as pieces, in statement order; each other run is
    // not read.
    let mut runs: Vec<(Span, &crate::context_fold::text_flows::WrittenRun)> = Vec::new();
    for run in fold.runs() {
        match &run.text {
            crate::context_fold::text_flows::ScriptRunText::Written(written) => {
                runs.push((run.owner, written))
            }
            crate::context_fold::text_flows::ScriptRunText::NotRead(cause) => {
                not_read_at(run.owner, *cause, &mut outcome);
                note_routine_unread(fold, run.owner, &mut runs_unread);
            }
            crate::context_fold::text_flows::ScriptRunText::Target(target) => {
                // Whether the routine is named by a value no reading knows.
                let not_known = match target {
                    // The caller's text: each call names the routine.
                    crate::context_fold::text_flows::TargetRun::Variable(Some(
                        crate::context_fold::text_flows::BodyText::Parameter,
                    )) => false,
                    crate::context_fold::text_flows::TargetRun::Variable(
                        Some(
                            crate::context_fold::text_flows::BodyText::FromData
                            | crate::context_fold::text_flows::BodyText::ValueOnly
                            | crate::context_fold::text_flows::BodyText::Held,
                        )
                        | None,
                    ) => true,
                    crate::context_fold::text_flows::TargetRun::Identifier { name } => {
                        let _values = fold.enter_statement(run.owner.start);
                        ir::utils::slice_span(src, *name)
                            .is_some_and(ir::utils::written_at_run_time)
                    }
                };
                if not_known {
                    not_read_at(run.owner, analyzer::RunUnread::TargetNotKnown, &mut outcome);
                    note_routine_unread(fold, run.owner, &mut runs_unread);
                }
            }
        }
    }
    if runs.is_empty() {
        enter_routine_runs_unread(fold, runs_unread, &mut outcome);
        return outcome;
    }
    let positions = LineIndex::new(src);
    let body_reasoning = script_reasoning
        .for_run_text()
        .unwrap_or_else(|| reasoning.for_body());
    let reported = Reported::default();
    // A body many runs run is analysed once for each session it starts in,
    // and once for each run whose paths find its calls' definitions.
    // Looked up, never iterated.
    let mut read: std::collections::HashMap<
        BodyReadKey,
        Result<BodyRead, crate::dynamic_bodies::BodyNotRead>,
    > = std::collections::HashMap::new();
    let mut report_run = |at: LiteralRun, outcome: &mut DynamicBodyOutcome| {
        let LiteralRun {
            owner: runner,
            literal,
            listed,
            run,
        } = at;
        // A body spends the budget of the routine that runs it.
        bodies.spend_for(fold, runner);
        let _reading = run.reading.map(|reading| ReadingScope::open(fold, reading));
        // Text run in the caller's session starts in the session in
        // force where it runs.
        let start = start_session(fold, run.runner);
        // Its calls answer as the paths to the run find them.
        let caller = fold.text_calls_at(run.runner, literal);
        let beside = around.at(fold, run.runner);
        let of_this_run = caller.is_some() || beside.left.is_some();
        let key = (
            (literal.start, literal.end),
            start.clone(),
            beside.within.clone(),
            of_this_run.then_some(run),
        );
        let found = read.entry(key).or_insert_with(|| {
            let started = started(config, start);
            analyze_literal(
                bodies,
                literal,
                caller,
                body_reasoning.as_ref(),
                started.as_ref().unwrap_or(config),
                (&positions, src),
                listed,
                beside,
            )
        });
        let found = match found.as_ref() {
            Ok(found) => found,
            Err(not_read) => {
                if let Some(cause) = unread_cause(*not_read) {
                    not_read_at(runner, cause, outcome);
                }
                return;
            }
        };
        outcome.secrets.extend_from_slice(&found.secrets);
        for &cause in &found.lifted {
            not_read_at(runner, cause, outcome);
        }
        if !bodies.charge_sink() {
            not_read_at(runner, analyzer::RunUnread::PastBudget, outcome);
        } else {
            found.merge_into(runner, outcome);
            outcome.findings.extend(
                reported
                    .new_of((runner, TextRead::Literal(literal)), &found.findings)
                    .map(|finding| (runner, finding.clone())),
            );
        }
    };
    // The first context that runs each text reads it before any reads it
    // again, so no body goes unread for one read twice.
    let mut again: Vec<LiteralRun> = Vec::new();
    let mut report = |owner: Span,
                      origin: RunOrigin,
                      literal: Span,
                      readings: &[Option<Reading>],
                      listed: bool,
                      outcome: &mut DynamicBodyOutcome| {
        let pieces = [TextPiece::Literal(literal)];
        let mut runs = runs_in(fold, readings, (owner, origin), &pieces, src)
            .into_iter()
            .map(|run| LiteralRun {
                owner,
                literal,
                listed,
                run,
            });
        if let Some(first) = runs.next() {
            report_run(first, outcome);
        }
        again.extend(runs);
    };
    // The literal each run writes whole where it runs it. A parameter
    // holds the text of a bound argument where it runs.
    for (runner, run) in &runs {
        if let ([TextPiece::Literal(literal)], LiteralAt::Run) =
            (run.pieces.as_slice(), run.origin.literal_at())
        {
            let readings = readings_at(fold, *runner);
            report(*runner, run.origin, *literal, &readings, true, &mut outcome);
        }
    }
    // Where the text of every other run comes from, decided from the text
    // alone, alike for every reasoning; then, where this reasoning follows
    // no text a variable holds or pieces build, the run is listed.
    let follows = reasoning.provides_analysis();
    // The runs the reasoning is asked about, and each literal a reading along
    // the paths reaches a run of text a call gave back with, with the readings
    // that run it.
    let mut asked: Vec<RunAt<'_>> = Vec::new();
    let mut walked: Vec<(Span, RunOrigin, Span, Vec<Option<Reading>>)> = Vec::new();
    for (runner, run) in &runs {
        let pieces = run.pieces.as_slice();
        // A lone literal a statement or a routine of the dialect runs is
        // read above; a parameter holds a bound argument's.
        if let ([TextPiece::Literal(_)], LiteralAt::Run) = (pieces, run.origin.literal_at()) {
            continue;
        }
        match run.body_text {
            // The caller's text: each call runs it.
            Some(crate::context_fold::text_flows::BodyText::Parameter) => continue,
            // A row a query returns: the caller's in a body its callers
            // run, a value not known where it stands.
            Some(crate::context_fold::text_flows::BodyText::FromData) => {
                match fold.prepass().in_called_body(*runner) {
                    true => note_routine_unread(fold, *runner, &mut runs_unread),
                    false => not_read_at(*runner, analyzer::RunUnread::ValueNotKnown, &mut outcome),
                }
                continue;
            }
            Some(crate::context_fold::text_flows::BodyText::ValueOnly) => {
                not_read_at(*runner, analyzer::RunUnread::ValueNotKnown, &mut outcome);
                continue;
            }
            Some(crate::context_fold::text_flows::BodyText::Held) | None => {}
        }
        if !pieces.is_empty() && pieces.iter().all(TextPiece::is_value) {
            not_read_at(*runner, analyzer::RunUnread::ValueNotKnown, &mut outcome);
            continue;
        }
        if follows {
            asked.push(RunAt {
                owner: *runner,
                pieces,
                origin: run.origin,
                filled: None,
            });
            continue;
        }
        // A variable a call may give its text back holds, where it runs,
        // what a reading along the paths reaches the run with.
        if run.given_back {
            let mut literals: std::collections::BTreeMap<(u32, u32), Vec<Option<Reading>>> =
                std::collections::BTreeMap::new();
            let mut all = true;
            for reading in readings_at(fold, *runner) {
                let _open = reading.map(|reading| ReadingScope::open(fold, reading));
                let Some(known) = fold.walked_literals(*runner) else {
                    all = false;
                    continue;
                };
                for literal in known {
                    let readings = literals.entry((literal.start, literal.end)).or_default();
                    readings.push(reading);
                }
            }
            walked.extend(literals.into_iter().map(|((start, end), readings)| {
                (*runner, run.origin, Span { start, end }, readings)
            }));
            if all {
                continue;
            }
        }
        // The one literal its text is, already listed as not parsed (the
        // list holds its content): its own, or the one its variable holds.
        let single = match pieces {
            [TextPiece::Literal(literal)] => Some(*literal),
            _ => run.single_literal,
        };
        if single.is_some_and(|literal| {
            bodies
                .unparsed
                .iter()
                .any(|unread| literal.start <= unread.start && unread.end <= literal.end)
        }) {
            continue;
        }
        let cause = match run.origin {
            // A parameter holds it.
            RunOrigin::BoundArgument => analyzer::RunUnread::HeldTextNotFollowed,
            RunOrigin::Statement | RunOrigin::SystemRoutine => not_followed(pieces),
        };
        not_read_at(*runner, cause, &mut outcome);
    }
    // Every literal the reasoning finds may reach each run it is asked
    // about, then every text it builds: literals are charged first, as at
    // the runs.
    let mut built: Vec<(RunAt<'_>, RelayHandle, Vec<Option<Reading>>)> = Vec::new();
    for (runner, origin, literal, readings) in walked {
        bodies.spend_for(fold, runner);
        report(runner, origin, literal, &readings, false, &mut outcome);
    }
    for run in &asked {
        let readings = readings_at(fold, run.owner);
        // A literal bound to a parameter the routine runs is analysed at
        // the call: it is written there.
        if let ([TextPiece::Literal(literal)], LiteralAt::Call) =
            (run.pieces, run.origin.literal_at())
        {
            report(
                run.owner,
                run.origin,
                *literal,
                &readings,
                true,
                &mut outcome,
            );
            continue;
        }
        bodies.spend_for(fold, run.owner);
        for (text, readings) in texts_run(fold, run, readings) {
            // A text that is one literal written whole is read as that
            // literal, with the calls the paths to the run find.
            if let Some(literal) = crate::context_fold::held_texts::whole_literal(text.pieces) {
                report(
                    run.owner,
                    run.origin,
                    literal,
                    &readings,
                    false,
                    &mut outcome,
                );
                continue;
            }
            let answer = script_reasoning.run_answer(&text, config);
            for literal in answer.literals {
                report(
                    run.owner,
                    run.origin,
                    literal,
                    &readings,
                    false,
                    &mut outcome,
                );
            }
            if let Some(cause) = answer.rest {
                not_read_at(run.owner, cause, &mut outcome);
            }
            built.extend(
                answer
                    .relays
                    .into_iter()
                    .map(|relay| (text, relay, readings.clone())),
            );
        }
    }
    let built = built.into_iter().map(|(run, relay, readings)| {
        let mut runs = runs_in(fold, &readings, (run.owner, run.origin), run.pieces, src)
            .into_iter()
            .map(move |at| (run, relay, at));
        (runs.next(), runs)
    });
    let (first, rest): (Vec<_>, Vec<_>) = built.unzip();
    for (run, relay, at) in first
        .into_iter()
        .flatten()
        .chain(rest.into_iter().flatten())
    {
        // Built text starts as a literal does where it runs.
        bodies.spend_for(fold, run.owner);
        let _reading = at.reading.map(|reading| ReadingScope::open(fold, reading));
        let started = started(config, start_session(fold, at.runner));
        let beside = around.at(fold, at.runner);
        let config = started.as_ref().unwrap_or(config);
        let read = match script_reasoning.read_relay(relay, at, config, beside) {
            Ok(read) => read,
            Err(not_read) => {
                if let Some(cause) = unread_cause(not_read) {
                    not_read_at(run.owner, cause, &mut outcome);
                }
                continue;
            }
        };
        outcome.secrets.extend_from_slice(&read.secrets);
        outcome
            .secret_references
            .extend_from_slice(&read.references);
        for &cause in &read.lifted {
            not_read_at(run.owner, cause, &mut outcome);
        }
        if bodies.charge_sink() {
            read.merge_into(run.owner, &mut outcome);
            outcome.findings.extend(
                reported
                    .new_of((run.owner, TextRead::Built(relay)), &read.findings)
                    .map(|finding| (run.owner, finding.clone())),
            );
        } else {
            not_read_at(run.owner, analyzer::RunUnread::PastBudget, &mut outcome);
        }
    }
    for run in again {
        report_run(run, &mut outcome);
    }
    enter_routine_runs_unread(fold, runs_unread, &mut outcome);
    outcome
}

/// The readings of the statement at `owner`: one for each context that runs
/// it, or, `None`, where it is written, where none does.
fn readings_at(fold: &dyn RunsFold, owner: Span) -> Vec<Option<Reading>> {
    let readings = fold.readings_of(owner);
    match readings.is_empty() {
        true => vec![None],
        false => readings.into_iter().map(Some).collect(),
    }
}

/// Where the text `pieces`, of `src`, that a statement runs, as its place and
/// the text's origin say, runs in each of `readings`, each run once.
fn runs_in(
    fold: &dyn RunsFold,
    readings: &[Option<Reading>],
    (owner, origin): (Span, RunOrigin),
    pieces: &[TextPiece],
    src: &str,
) -> Vec<TextRun> {
    let mut met = std::collections::HashSet::new();
    let mut runs = Vec::new();
    for reading in readings {
        let _open = reading.map(|reading| ReadingScope::open(fold, reading));
        let here = fold.text_runs(owner, origin, pieces, src);
        runs.extend(here.into_iter().filter(|run| met.insert(*run)));
    }
    runs
}

/// Each text `run` is in `readings`, with those of them that run it: the texts
/// a reading along the paths reaches it with, where it fills each of them
/// whole; else its pieces as written, each text they may be where they are one
/// of several, which the reasoning reads its own way.
fn texts_run<'t>(
    fold: &'t dyn RunsFold,
    run: &RunAt<'t>,
    readings: Vec<Option<Reading>>,
) -> Vec<(RunAt<'t>, Vec<Option<Reading>>)> {
    let mut at: std::collections::HashMap<(&[TextPiece], Option<&[FilledPart]>), usize> =
        std::collections::HashMap::new();
    let mut texts: Vec<(RunAt<'t>, Vec<Option<Reading>>)> = Vec::new();
    for reading in readings {
        let _open = reading.map(|reading| ReadingScope::open(fold, reading));
        let here: Vec<RunAt<'t>> = match fold
            .filled_texts(run.owner)
            .filter(|texts| texts.iter().all(|text| written_whole(&text.pieces)))
        {
            Some(texts) => texts
                .iter()
                .map(|text| RunAt {
                    pieces: &text.pieces,
                    filled: Some(&text.parts),
                    ..*run
                })
                .collect(),
            None => ir::dynamic_sql::alternatives(run.pieces)
                .into_iter()
                .map(|pieces| RunAt { pieces, ..*run })
                .collect(),
        };
        for text in here {
            let place = *at.entry((text.pieces, text.filled)).or_insert_with(|| {
                texts.push((text, Vec::new()));
                texts.len() - 1
            });
            if let Some((_, runs)) = texts.get_mut(place) {
                if runs.last() != Some(&reading) {
                    runs.push(reading);
                }
            }
        }
    }
    texts
}

/// A text a statement runs: a literal, or one its reasoning builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TextRead {
    Literal(Span),
    Built(RelayHandle),
}

/// A finding as a report tells it from another at its statement: its rule,
/// its place and its message.
type FindingKey = (String, Option<(usize, usize)>, String);

/// The findings each text gave its statement so far. Contexts that give one
/// finding at one place report it once.
#[derive(Default)]
struct Reported(
    std::cell::RefCell<
        std::collections::HashMap<(Span, TextRead), std::collections::HashSet<FindingKey>>,
    >,
);

impl Reported {
    /// Those of `findings`, what one context gives of `text`, that no other
    /// gave before.
    fn new_of<'f>(
        &self,
        text: (Span, TextRead),
        findings: &'f [analyzer::RuleMatch],
    ) -> std::vec::IntoIter<&'f analyzer::RuleMatch> {
        let key = |finding: &analyzer::RuleMatch| {
            let analyzer::RuleMatch::Analysis(found) = finding;
            (
                found.matched_rule.clone(),
                crate::pipeline::report::reported_position(finding),
                found.message.clone(),
            )
        };
        let mut reported = self.0.borrow_mut();
        let before = reported.entry(text).or_default();
        let new: Vec<&analyzer::RuleMatch> = findings
            .iter()
            .filter(|finding| !before.contains(&key(finding)))
            .collect();
        before.extend(findings.iter().map(key));
        new.into_iter()
    }
}

/// A literal the statement at `owner` runs, in one context that runs it.
#[derive(Debug, Clone, Copy)]
struct LiteralRun {
    owner: Span,
    literal: Span,
    /// The literal is written where it runs, so the statements of it that
    /// do not parse are listed with the script's.
    listed: bool,
    run: TextRun,
}
