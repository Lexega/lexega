// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The dynamic-SQL calls, and the calls of named routines, a statement makes.

use crate::context_fold::ScriptContextFold;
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
    Option<&ir::dynamic_sql::DynamicSqlCallIr>,
    &[ir::dynamic_sql::DynamicSqlCallIr],
) {
    match calls {
        Some(StatementCalls::Runs(call)) => (Some(call), &[]),
        Some(StatementCalls::Reaches(reached)) => (None, reached.as_slice()),
        None => (None, &[]),
    }
}

/// The dynamic-SQL calls a statement makes ([`statement_calls`]).
#[derive(Debug, Clone)]
pub(super) enum StatementCalls {
    /// It runs SQL text: the call it makes.
    Runs(ir::dynamic_sql::DynamicSqlCallIr),
    /// It calls a routine: one call per sink an argument reaches in it.
    Reaches(Vec<ir::dynamic_sql::DynamicSqlCallIr>),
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
    if let Some(run) = ir::dynamic_sql::sql_run(stmt, sql, synonyms) {
        match &run.source {
            ir::dynamic_sql::RunSource::Text(text) => {
                return Some(StatementCalls::Runs(ir::dynamic_sql::dynamic_sql_call(
                    text,
                    run.node_id,
                    run.span,
                    classifier,
                    sql,
                    parameters,
                )));
            }
            // A staged file makes no call: its own facts say what it runs.
            ir::dynamic_sql::RunSource::StagedFile => return None,
        }
    }
    procedure_call_site(stmt, sql, synonyms, parameters)
        .map(|site| StatementCalls::Reaches(classifier.call_site_calls(&site)))
}

/// [`DdlReading::routine_calls`]: each routine's body read once for all the
/// calls it makes.
pub(super) fn routine_calls(
    script: &ast::AstScript,
    sql: &str,
    fold: &ScriptContextFold,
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
            args_span: *args_span,
            args: args.as_deref().unwrap_or_default(),
            node_id: *node_id,
            kind: facts::reasoning::CallSiteKind::Call,
            parameters,
        });
    }
    None
}
