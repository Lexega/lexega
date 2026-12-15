// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The SQL text a script runs, analysed and placed in the script: each
//! literal a statement runs written whole where it runs it, for every
//! provider, and the text the provider's reasoning adds to it (the literals
//! a run's variable holds there, the text a run builds), each finding at
//! its line and column in the script's text.

use crate::analyzer::{self, LineIndex};
use crate::dynamic_bodies::DynamicBodies;
use crate::facts::reasoning::{DynamicBodyOutcome, Reasoning, ScriptReasoning};
use crate::ir;
use crate::ir::dynamic_sql::{LiteralPlaces, TextPiece};
use crate::lexer::token::Span;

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
    pub references: Vec<Span>,
    /// What of the body was not read, as its runner reports it
    /// ([`BodyRead::lifted_from`]).
    pub lifted: Vec<analyzer::RunUnread>,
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
    }
}

/// A run of SQL text: the statement that makes it, the pieces its text is
/// written as, and what runs it.
#[derive(Debug, Clone, Copy)]
pub struct RunAt<'p> {
    pub owner: Span,
    pub pieces: &'p [TextPiece],
    pub origin: RunOrigin,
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

/// A text built from pieces the reasoning holds, to read
/// ([`ScriptReasoning::read_relay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        if let analyzer::RiskEvidence::RuleMatch {
            line_number,
            column_number,
            rendered_line_number,
            rendered_column_number,
            location,
            position,
            ..
        } = evidence
        {
            let (line, column) = to_script(
                rendered_line_number.unwrap_or(1),
                rendered_column_number.unwrap_or(1),
            );
            *rendered_line_number = Some(line);
            *rendered_column_number = Some(column);
            // The body's own place is no place in the file.
            *line_number = None;
            *column_number = None;
            *location = None;
            *position = None;
        }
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
    caller: Option<std::sync::Arc<crate::context_fold::path_state::CallerCalls>>,
    reasoning: &dyn Reasoning,
    config: &analyzer::AnalysisConfig,
    script: (&LineIndex, &str),
    listed: bool,
) -> Result<BodyRead, crate::dynamic_bodies::BodyNotRead> {
    let (report, decoded, map, inner_secrets) =
        bodies.analyze_literal(literal, caller, reasoning, config)?;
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
    })
}

/// Note that the routine whose body holds the statement at `owner`, where
/// a procedure's or a function's does, runs text no reading reads.
fn note_routine_unread(
    fold: &crate::context_fold::ScriptContextFold,
    owner: Span,
    runs_unread: &mut std::collections::BTreeSet<(u32, u32)>,
) {
    if let Some(routine) = fold.called_body_of(owner) {
        runs_unread.insert((routine.start, routine.end));
    }
}

/// Enter [`analyzer::RunUnread::RoutineRunsUnread`] where a routine of
/// `runs_unread`, or one whose body calls such a routine at any depth, is
/// called outside every procedure's and function's body (a call inside one
/// passes it to that routine's callers), and at the statement creating
/// such a routine no call reaches.
fn enter_routine_runs_unread(
    fold: &crate::context_fold::ScriptContextFold,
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
            if let Some(caller) = fold.called_body_of(*call) {
                grown |= runs_unread.insert(key(&caller));
            }
        }
        if !grown {
            break;
        }
    }
    for (call, routine) in calls {
        if runs_unread.contains(&key(routine)) && fold.called_body_of(*call).is_none() {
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
pub(crate) fn not_read_at(
    owner: Span,
    cause: analyzer::RunUnread,
    outcome: &mut DynamicBodyOutcome,
) {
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

/// A literal's span, the session its text starts in, and the run's span
/// where the run's paths find its calls' definitions.
type BodyReadKey = ((u32, u32), Option<StartSession>, Option<(u32, u32)>);

/// The session the SQL text the statement at `runner` runs starts in,
/// where it runs in the caller's session
/// ([`crate::context_fold::ScriptContextFold::text_session_at`]).
fn start_session(
    fold: &crate::context_fold::ScriptContextFold,
    runner: Span,
) -> Option<StartSession> {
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
/// variable holds, and each body it builds. Each body is analysed once for
/// each session it starts in, with `reasoning`'s body reasoning
/// ([`Reasoning::for_body`]); every statement reporting the findings of one
/// is charged to the budget, the literals written at their runs first, so
/// no reasoning reports fewer of them than another.
pub(crate) fn analyze_run_bodies(
    src: &str,
    fold: &crate::context_fold::ScriptContextFold,
    bodies: &DynamicBodies,
    config: &analyzer::AnalysisConfig,
    reasoning: &dyn Reasoning,
    script_reasoning: &dyn ScriptReasoning,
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
    let body_reasoning = reasoning.for_body();
    // A body many runs run is analysed once for each session it starts in,
    // and once for each run whose paths find its calls' definitions.
    // Looked up, never iterated.
    let mut read: std::collections::HashMap<
        BodyReadKey,
        Result<BodyRead, crate::dynamic_bodies::BodyNotRead>,
    > = std::collections::HashMap::new();
    // `listed`: the literal is written where it runs, so the statements of
    // it that do not parse are listed with the script's.
    let mut report =
        |runner: Span, literal: Span, listed: bool, outcome: &mut DynamicBodyOutcome| {
            // A body spends the budget of the routine that runs it.
            bodies.spend_for(fold, runner);
            // Text run in the caller's session starts in the session in
            // force where it runs.
            let start = start_session(fold, runner);
            // Its calls answer as the paths to the run find them.
            let caller = fold.text_calls_at(runner, literal);
            let key = (
                (literal.start, literal.end),
                start.clone(),
                caller.as_ref().map(|_| (runner.start, runner.end)),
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
                    found
                        .findings
                        .iter()
                        .map(|finding| (runner, finding.clone())),
                );
            }
        };
    // The literal each run writes whole where it runs it. A parameter
    // holds the text of a bound argument where it runs.
    for (runner, run) in &runs {
        if let ([TextPiece::Literal(literal)], RunOrigin::Statement | RunOrigin::SystemRoutine) =
            (run.pieces.as_slice(), run.origin)
        {
            report(*runner, *literal, true, &mut outcome);
        }
    }
    // Where the text of every other run comes from, decided from the text
    // alone, alike for every reasoning; then, where this reasoning follows
    // no text a variable holds or pieces build, the run is listed.
    let follows = reasoning.provides_analysis();
    // The runs the reasoning is asked about, and those whose text a call
    // gave back that the walk reaches with literals alone.
    let mut asked: Vec<RunAt<'_>> = Vec::new();
    let mut walked: Vec<(Span, Vec<Span>)> = Vec::new();
    for (runner, run) in &runs {
        let pieces = run.pieces.as_slice();
        // A lone literal a statement or a routine of the dialect runs is
        // read above; a parameter holds a bound argument's.
        if let ([TextPiece::Literal(_)], RunOrigin::Statement | RunOrigin::SystemRoutine) =
            (pieces, run.origin)
        {
            continue;
        }
        match run.body_text {
            // The caller's text: each call runs it.
            Some(crate::context_fold::text_flows::BodyText::Parameter) => continue,
            // A row a query returns: the caller's in a body its callers
            // run, a value not known where it stands.
            Some(crate::context_fold::text_flows::BodyText::FromData) => {
                match fold.in_called_body(*runner) {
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
        // A variable a call may give its text back holds, where it runs,
        // what the walk reaches the run with.
        let literals = match run.given_back {
            true => fold.walked_literals(*runner),
            false => None,
        };
        if let Some(literals) = literals {
            walked.push((*runner, literals));
            continue;
        }
        if follows {
            asked.push(RunAt {
                owner: *runner,
                pieces,
                origin: run.origin,
            });
            continue;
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
    let mut built: Vec<(RunAt<'_>, RelayHandle)> = Vec::new();
    for (runner, literals) in walked {
        bodies.spend_for(fold, runner);
        for literal in literals {
            report(runner, literal, false, &mut outcome);
        }
    }
    for run in &asked {
        // A literal bound to a parameter the routine runs is analysed at
        // the call: it is written there.
        if let (RunOrigin::BoundArgument, [TextPiece::Literal(literal)]) = (run.origin, run.pieces)
        {
            report(run.owner, *literal, true, &mut outcome);
            continue;
        }
        bodies.spend_for(fold, run.owner);
        let answer = script_reasoning.run_answer(run, config);
        for literal in answer.literals {
            report(run.owner, literal, false, &mut outcome);
        }
        if let Some(cause) = answer.rest {
            not_read_at(run.owner, cause, &mut outcome);
        }
        built.extend(answer.relays.into_iter().map(|relay| (*run, relay)));
    }
    for (run, relay) in built {
        // Built text starts as a literal does where it runs.
        bodies.spend_for(fold, run.owner);
        let started = started(config, start_session(fold, run.owner));
        let read = match script_reasoning.read_relay(relay, started.as_ref().unwrap_or(config)) {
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
                read.findings
                    .into_iter()
                    .map(|finding| (run.owner, finding)),
            );
        } else {
            not_read_at(run.owner, analyzer::RunUnread::PastBudget, &mut outcome);
        }
    }
    enter_routine_runs_unread(fold, runs_unread, &mut outcome);
    outcome
}
