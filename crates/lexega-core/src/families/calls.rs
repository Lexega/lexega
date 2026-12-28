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
        Some(calls) => calls.own.as_ref().map(std::borrow::Cow::Borrowed),
        None => CallReader::at(span, ddl.sql, ddl.fold, dynamic_sql)
            .own_calls(stmt)
            .map(std::borrow::Cow::Owned),
    }
}

/// What the functions `stmt`'s expressions call run of their arguments as SQL,
/// one call for each place a function runs one ([`statement_calls_at`]).
pub(super) fn function_calls_at<'r>(
    stmt: &ast::AstStmt,
    ddl: &'r DdlReading<'_>,
    dynamic_sql: &dyn facts::reasoning::DynamicSqlClassifier,
) -> std::borrow::Cow<'r, [ir::dynamic_sql::DynamicSqlCallIr]> {
    let span = stmt.span();
    match ddl.routine_calls.get(&(span.start, span.end)) {
        Some(calls) => std::borrow::Cow::Borrowed(&calls.functions),
        None => {
            let reader = CallReader::at(span, ddl.sql, ddl.fold, dynamic_sql);
            std::borrow::Cow::Owned(reader.function_calls(stmt))
        }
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

/// The calls a statement of a routine's body makes, its variables read as the
/// body assigns them.
pub(super) struct BodyCalls {
    /// Those it is ([`CallReader::own_calls`]).
    own: Option<StatementCalls>,
    /// Those its expressions make ([`CallReader::function_calls`]).
    functions: Vec<ir::dynamic_sql::DynamicSqlCallIr>,
}

/// The dynamic-SQL calls a statement makes ([`CallReader::own_calls`]).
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

/// Reads the calls of one statement.
struct CallReader<'a> {
    sql: &'a str,
    /// The synonyms in force.
    synonyms: &'a ir::dynamic_sql::ScriptSynonyms,
    /// Reads the arguments, as the statement reads its variables.
    classifier: &'a dyn facts::reasoning::DynamicSqlClassifier,
    /// Those of the routine whose body holds the statement.
    parameters: &'a [IdentKey],
}

impl<'a> CallReader<'a> {
    /// For the statement written at `span` of `sql`.
    fn at(
        span: crate::Span,
        sql: &'a str,
        fold: &'a dyn ScriptFold,
        classifier: &'a dyn facts::reasoning::DynamicSqlClassifier,
    ) -> Self {
        Self {
            sql,
            synonyms: fold.synonyms(),
            classifier,
            parameters: fold.parameters_at(span),
        }
    }

    /// The dynamic-SQL calls `stmt` is; `None` for a statement that neither
    /// runs SQL text nor is an `EXEC` or a `CALL`.
    fn own_calls(&self, stmt: &ast::AstStmt) -> Option<StatementCalls> {
        let not_known = |_| facts::reasoning::ProceduresNamed::not_known();
        let runs = ir::dynamic_sql::sql_runs(stmt, self.sql, self.synonyms, not_known);
        if !runs.is_empty() {
            let calls = self.runs(&runs);
            return (!calls.is_empty()).then_some(StatementCalls::Runs(calls));
        }
        let made = ir::dynamic_sql::own_call(stmt, self.sql, self.synonyms)?;
        if let Some(exec) = made.by_variable {
            let named = self.classifier.procedures_named(made.call.name, self.sql);
            return Some(StatementCalls::ByValue(self.by_value(exec, &made, named)));
        }
        let site = made.site(stmt.span(), None, self.parameters);
        Some(StatementCalls::Reaches(
            self.classifier.call_site_calls(&site),
        ))
    }

    /// The calls of functions the run defines that `stmt`'s expressions make.
    fn functions<'s>(&self, stmt: &'s ast::AstStmt) -> Vec<ir::dynamic_sql::StatementCall<'s>> {
        let dialect = ir::normalize::dialect_in_force();
        let calls =
            ir::dynamic_sql::function_calls(stmt, self.sql, self.synonyms, dialect.as_ref());
        let known = |made: &ir::dynamic_sql::StatementCall<'_>| {
            self.classifier.routine_known(made.call.name)
        };
        calls.into_iter().filter(known).collect()
    }

    /// What each of [`Self::functions`] runs of its arguments.
    fn function_calls(&self, stmt: &ast::AstStmt) -> Vec<ir::dynamic_sql::DynamicSqlCallIr> {
        let functions = self.functions(stmt);
        let sites = functions
            .iter()
            .map(|made| made.site(stmt.span(), None, self.parameters));
        sites
            .flat_map(|site| self.classifier.call_site_calls(&site))
            .collect()
    }

    /// The call each of `runs` is ([`ir::dynamic_sql::sql_run_call`]).
    fn runs(&self, runs: &[ir::dynamic_sql::SqlRun<'_>]) -> Vec<ir::dynamic_sql::DynamicSqlCallIr> {
        let call =
            |run| ir::dynamic_sql::sql_run_call(run, self.classifier, self.sql, self.parameters);
        runs.iter().filter_map(call).collect()
    }

    /// What `exec`, an `EXEC` of a procedure a variable names, the call `made`,
    /// calls: each procedure of `named` as an `EXEC` of its name calls it,
    /// through a synonym in force there, and one not known where the variable
    /// may name another.
    fn by_value(
        &self,
        exec: &ast::AstMssqlExec,
        made: &ir::dynamic_sql::StatementCall<'_>,
        named: facts::reasoning::ProceduresNamed,
    ) -> Vec<CallByValue> {
        let facts::reasoning::ProceduresNamed { names, others } = named;
        let others = others || names.is_empty();
        let known = names.into_iter().map(|name| {
            let runs = ir::dynamic_sql::sql_runs_named(exec, name.clone(), self.sql, self.synonyms);
            let runs = self.runs(&runs);
            let calls = match runs.is_empty() {
                false => StatementCalls::Runs(runs),
                true => {
                    let callee = self.synonyms.called(name.clone(), exec.span.start);
                    let site = made.site(exec.span, Some(&callee), self.parameters);
                    StatementCalls::Reaches(self.classifier.call_site_calls(&site))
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
}

/// [`DdlReading::routine_calls`]: each routine's body read once for all the
/// calls it makes.
pub(super) fn routine_calls(
    script: &ast::AstScript,
    sql: &str,
    fold: &dyn ScriptFold,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> std::collections::HashMap<(u32, u32), BodyCalls> {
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
        let reader = CallReader::at(stmt.span(), sql, fold, script_reasoning.dynamic_sql());
        let makes_calls = runs_text
            || ir::dynamic_sql::own_call(stmt, sql, fold.synonyms()).is_some()
            || !reader.functions(stmt).is_empty();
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
            let reader = CallReader::at(span, sql, fold, classifier.as_ref());
            let calls = BodyCalls {
                own: reader.own_calls(stmt),
                functions: reader.function_calls(stmt),
            };
            out.insert((span.start, span.end), calls);
        }
    }
    out
}
