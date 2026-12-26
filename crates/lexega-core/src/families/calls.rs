// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The dynamic-SQL calls, and the calls of named routines, a statement makes.

use crate::facts::reasoning::ScriptFold;
use crate::families::ddl_facts::DdlReading;
use crate::flatten::flat_stmts_for_rules;
use crate::{ast, facts, ir, IdentKey};

/// The dynamic-SQL calls `stmt` makes ([`statement_calls`]): a bare
/// variable argument resolves through the script's classifier, so
/// via-variable laundering (`v := '…' || x; EXECUTE v;`) reports the built
/// shape. One in a procedure, function or trigger body reads its variables
/// as that body assigns them ([`DdlReading::routine_calls`]).
pub(super) fn statement_calls_at<'r>(
    stmt: &ast::AstStmt,
    ddl: &'r DdlReading<'_>,
    dynamic_sql: &dyn facts::reasoning::DynamicSqlClassifier,
) -> Option<std::borrow::Cow<'r, StatementCalls>> {
    let span = stmt.span();
    match ddl.routine_calls.get(&(span.start, span.end)) {
        Some(calls) => Some(std::borrow::Cow::Borrowed(calls)),
        None => statement_calls(
            stmt,
            ddl.sql,
            ddl.fold.synonyms(),
            dynamic_sql,
            ddl.fold.parameters_at(span),
        )
        .map(std::borrow::Cow::Owned),
    }
}

/// What `calls` makes: the call that runs SQL text, and each call of a
/// routine.
pub(super) fn split_calls(
    calls: Option<&StatementCalls>,
) -> (
    &[ir::dynamic_sql::DynamicSqlCallIr],
    &[ir::dynamic_sql::DynamicSqlCallIr],
) {
    match calls {
        Some(StatementCalls::Runs(runs)) => (runs.as_slice(), &[]),
        Some(StatementCalls::Reaches(reached)) => (&[], reached.as_slice()),
        // Each call is read on its own ([`each_procedure`]).
        Some(StatementCalls::ByValue(_)) | None => (&[], &[]),
    }
}

/// Each procedure a statement calls with the calls it makes, `calls`: for an
/// `EXEC` of one a variable names, each of those it may name, by the parts of
/// its name; else the one it names itself, or none, as `None`.
pub(super) fn each_procedure(
    calls: Option<&StatementCalls>,
) -> Vec<(Option<&[IdentKey]>, Option<&StatementCalls>)> {
    match calls {
        Some(StatementCalls::ByValue(each)) => each
            .iter()
            .map(|call| (call.procedure.as_deref(), Some(&call.calls)))
            .collect(),
        Some(StatementCalls::Runs(_) | StatementCalls::Reaches(_)) | None => vec![(None, calls)],
    }
}

/// The dynamic-SQL calls a statement makes ([`statement_calls`]).
#[derive(Debug, Clone)]
pub(super) enum StatementCalls {
    /// It runs SQL text: a call for each text, never none.
    Runs(Vec<ir::dynamic_sql::DynamicSqlCallIr>),
    /// It calls a routine: one call per sink an argument reaches in it.
    Reaches(Vec<ir::dynamic_sql::DynamicSqlCallIr>),
    /// It is an `EXEC` of the procedure a variable names: a call of each the
    /// variable may name.
    ByValue(Vec<CallByValue>),
}

/// The call an `EXEC @p` is where the variable names one procedure.
#[derive(Debug, Clone)]
pub(super) struct CallByValue {
    /// The procedure, by the parts of its name; `None` for one not known.
    procedure: Option<Vec<IdentKey>>,
    calls: StatementCalls,
}

/// The dynamic-SQL calls `stmt` makes, its arguments read by `classifier`
/// as the statement holding them reads its variables; `parameters` are those
/// of the routine whose body holds `stmt`, `synonyms` those in force.
/// `None` for a statement that neither runs SQL text nor calls a routine.
fn statement_calls(
    stmt: &ast::AstStmt,
    sql: &str,
    synonyms: &ir::dynamic_sql::ScriptSynonyms,
    classifier: &dyn facts::reasoning::DynamicSqlClassifier,
    parameters: &[IdentKey],
) -> Option<StatementCalls> {
    let not_known = |_| facts::reasoning::ProceduresNamed::not_known();
    let runs = ir::dynamic_sql::sql_runs(stmt, sql, synonyms, not_known);
    if !runs.is_empty() {
        let calls = run_calls(&runs, classifier, sql, parameters);
        return (!calls.is_empty()).then_some(StatementCalls::Runs(calls));
    }
    let site = procedure_call_site(stmt, sql, synonyms, parameters)?;
    if let ast::AstStmt::MssqlExec(exec) = stmt {
        if let ast::AstExecTarget::Variable { span } = exec.target {
            let named = classifier.procedures_named(span, sql);
            return Some(StatementCalls::ByValue(calls_by_value(
                exec, site, named, classifier, sql, synonyms,
            )));
        }
    }
    Some(StatementCalls::Reaches(classifier.call_site_calls(&site)))
}

/// The call each of `runs` is ([`ir::dynamic_sql::sql_run_call`]).
fn run_calls(
    runs: &[ir::dynamic_sql::SqlRun<'_>],
    classifier: &dyn facts::reasoning::DynamicSqlClassifier,
    sql: &str,
    parameters: &[IdentKey],
) -> Vec<ir::dynamic_sql::DynamicSqlCallIr> {
    runs.iter()
        .filter_map(|run| ir::dynamic_sql::sql_run_call(run, classifier, sql, parameters))
        .collect()
}

/// What `exec`, an `EXEC` of a procedure a variable names, called at `site`,
/// calls: each procedure of `named` as an `EXEC` of its name calls it, through
/// a synonym of `synonyms` in force there, and one not known where the variable
/// may name another.
fn calls_by_value(
    exec: &ast::AstMssqlExec,
    site: facts::reasoning::CallSite<'_>,
    named: facts::reasoning::ProceduresNamed,
    classifier: &dyn facts::reasoning::DynamicSqlClassifier,
    sql: &str,
    synonyms: &ir::dynamic_sql::ScriptSynonyms,
) -> Vec<CallByValue> {
    let facts::reasoning::ProceduresNamed { names, others } = named;
    let others = others || names.is_empty();
    let known = names.into_iter().map(|name| {
        let runs = ir::dynamic_sql::sql_runs_named(exec, name.clone(), sql, synonyms);
        let runs = run_calls(&runs, classifier, sql, site.parameters);
        let calls = match runs.is_empty() {
            false => StatementCalls::Runs(runs),
            true => {
                let callee = synonyms.called(name.clone(), exec.span.start);
                let site = facts::reasoning::CallSite {
                    callee: Some(callee.as_slice()),
                    ..site
                };
                StatementCalls::Reaches(classifier.call_site_calls(&site))
            }
        };
        CallByValue {
            procedure: Some(name),
            calls,
        }
    });
    let not_known = others.then(|| CallByValue {
        procedure: None,
        calls: StatementCalls::Reaches(Vec::new()),
    });
    known.chain(not_known).collect()
}

/// [`DdlReading::routine_calls`]: each routine's body read once for all the
/// calls it makes.
pub(super) fn routine_calls(
    script: &ast::AstScript,
    sql: &str,
    fold: &dyn ScriptFold,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> std::collections::HashMap<(u32, u32), StatementCalls> {
    use crate::error::ExpectInvariant;
    let statements = flat_stmts_for_rules(script);
    let mut by_routine: std::collections::BTreeMap<usize, Vec<&ast::AstStmt>> =
        std::collections::BTreeMap::new();
    for &stmt in &statements {
        let runs_text =
            match ir::dynamic_sql::sql_run(stmt, sql, fold.synonyms()).map(|run| run.source) {
                Some(ir::dynamic_sql::RunSource::Text(_)) => true,
                Some(ir::dynamic_sql::RunSource::StagedFile) | None => false,
            };
        let makes_calls =
            runs_text || procedure_call_site(stmt, sql, fold.synonyms(), &[]).is_some();
        if makes_calls {
            if let Some(place) = fold.routine_holding(stmt.span()) {
                by_routine.entry(place).or_default().push(stmt);
            }
        }
    }
    let mut out = std::collections::HashMap::new();
    for (place, stmts) in by_routine {
        let routine = statements
            .get(place)
            .expect_invariant("the fold lists the script's statements in flattened order");
        let classifier = script_reasoning.dynamic_sql_for_body(routine);
        for stmt in stmts {
            let span = stmt.span();
            if let Some(calls) = statement_calls(
                stmt,
                sql,
                fold.synonyms(),
                classifier.as_ref(),
                fold.parameters_at(span),
            ) {
                out.insert((span.start, span.end), calls);
            }
        }
    }
    out
}

/// The call `stmt` makes of a named routine, for the script's reasoning to
/// say which of its arguments the callee runs as SQL; `None` for a statement
/// that calls none, or that runs SQL text itself (`EXEC (…)`,
/// `EXEC sp_executesql …`). `parameters` are those of the routine whose
/// body holds `stmt`.
fn procedure_call_site<'s>(
    stmt: &'s ast::AstStmt,
    source: &str,
    synonyms: &ir::dynamic_sql::ScriptSynonyms,
    parameters: &'s [IdentKey],
) -> Option<facts::reasoning::CallSite<'s>> {
    if let ast::AstStmt::MssqlExec(e) = stmt {
        if ir::dynamic_sql::sql_run(stmt, source, synonyms).is_some() {
            return None;
        }
        return Some(facts::reasoning::CallSite {
            span: e.span,
            callee_name_span: e.called_name_span(),
            callee: None,
            args_span: e.args_span,
            args: e.args.as_deref().unwrap_or_default(),
            node_id: e.node_id,
            kind: facts::reasoning::CallSiteKind::MssqlExec,
            parameters,
        });
    }
    if let ast::AstStmt::Call {
        span,
        procedure_name_span,
        args_span,
        args,
        node_id,
        ..
    } = stmt
    {
        // An argument list not read has no typed argument.
        return Some(facts::reasoning::CallSite {
            span: *span,
            callee_name_span: Some(*procedure_name_span),
            callee: None,
            args_span: *args_span,
            args: args.as_deref().unwrap_or_default(),
            node_id: *node_id,
            kind: facts::reasoning::CallSiteKind::Call,
            parameters,
        });
    }
    None
}
