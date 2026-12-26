// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The fold of a script, built: its statements read in flatten order and its
//! paths walked.

use crate::context_fold::bodies::{table_trigger_states, BodyStatement};
use crate::context_fold::held_texts::{
    executed_variable_literals, literals_run_through_variables, passwords_in_commands,
    routine_names, variables_written_into_executed, writes_variable_text, AssignedTexts, TextEvent,
};
use crate::context_fold::in_force::routine_change;
use crate::context_fold::keys::{PrincipalId, StaticKeys, VarId};
use crate::context_fold::namespace::{
    names_no_query, namespace_set, own_namespace, routine_namespace, routine_options,
    search_path_schema, trigger_namespace, use_target_components, NamespaceSet, Naming,
    OwnNamespaceBy, OwnSchema, RoutineNamespace, StatementPlace,
};
use crate::context_fold::objects::{
    DeclaredTable, NetworkRuleEvent, PreparedStatement, PrincipalEvent, PropertyChange,
};
use crate::context_fold::prepass::VariableValue;
use crate::context_fold::settle::{
    settle_runs, HeldRun, PreparedRun, SettleBase, SettleInputs, TextsOf, ValueTarget,
};
use crate::context_fold::steps::{
    ArgumentNull, Awaited, BoundFunction, CallReach, CalledOf, CalledValue, JobOf, PathClause,
    PendingCall, PendingStep, StatementStep, StepArgument, StepAssignment, StepObjects,
    StepParameter, TextReadings, VariablesRun,
};
use crate::context_fold::text_effects::{
    call_leaves, text_place, text_session_kept, RunnableCall, TextStart,
};
use crate::context_fold::text_flows::{
    called_by_value, identifier_variable, run_whole_variable, ArgumentText, ArgumentsRun,
    CalledByValue, PendingRun, ScriptRun, ScriptRunText, TargetRun, TextFlows,
};
use crate::context_fold::touches::{run_leaves, CarriedInto, Leaves};
use crate::context_fold::variables::{
    declared_function, declared_names, variable_key, FlowVariable, VariableNames, VariableScope,
};
use crate::context_fold::{
    body_may_skip, body_places, FoldStatement, ScriptPrepass, StatementOrder,
};
use crate::dynamic_bodies::{BudgetScope, BuiltSteps, DynamicBodies};
use crate::flatten::flatten_statement_tree;
use crate::routines::{routine_name, routine_own_name, routine_parts_identity, script_synonyms};
use crate::span_order::{InRanges, SpanOrder};
use crate::statement_runs::{holding_body, is_routine_body, routine_context};
use crate::{analyzer, ast, dialect, facts, ir, lexer, run_bodies, IdentKey};
use lexega_syntax::secrets::Naming as SecretNaming;

/// A script's pre-pass as its statements say each on its own, with what a
/// reading along its paths settles again ([`read_prepass`]).
pub struct PrepassRead<'s> {
    pub prepass: ScriptPrepass,
    /// The statements the parse cut, by their spans.
    pub cut_statements: std::collections::BTreeSet<(u32, u32)>,
    pub reading: DynamicBodies,
    pub settle: SettleAgain<'s>,
}

/// What a reading along the paths reads again where a text may run that
/// is read along them ([`settle_runs`]): the steps before any text was
/// settled, where one is, the runs, and each routine's holder and what its
/// run leaves its caller.
pub struct SettleAgain<'s> {
    pub base: Option<SettleBase>,
    pub held_runs: Vec<PreparedRun<'s>>,
    pub routine_holders: Vec<Option<usize>>,
    pub routine_leaves: Vec<Leaves>,
}

/// The pre-pass of `script`, the script of `sql`: its statements read in
/// flatten order, each on its own, the SQL text it runs read by `reading`
/// (under its dialect, keeping what it keeps), each literal where a
/// statement first runs it, the routines another script of the run defines
/// told by `elsewhere` ([`facts::reasoning::Reasoning::routines_elsewhere`])
/// and those the scripts read before leave in force by `carried`: the
/// arguments of a call into one are read as those of a call into a routine
/// the script defines. `texts_of` says which texts a run of a variable's is
/// read with.
pub fn read_prepass<'s>(
    script: &'s ast::AstScript,
    sql: &'s str,
    elsewhere: &dyn facts::reasoning::Reasoning,
    reading: DynamicBodies,
    carried: &dyn CarriedInto,
    texts_of: TextsOf<'_>,
) -> PrepassRead<'s> {
    let read_as = reading.run.dialect.clone();
    let dialect = read_as.as_ref();
    let mut reading = reading;
    // The synonyms in force where a statement one level out runs the text,
    // then its own.
    reading.synonyms =
        std::mem::take(&mut reading.synonyms).and(script_synonyms(&script.stmts, sql));
    let synonyms = reading.synonyms.clone();
    // What each statement at any depth does to the state its paths carry,
    // and what each routine's body may change.
    let mut steps: Vec<StatementStep> = Vec::new();
    let mut static_keys = StaticKeys::default();
    // What each statement leaves to read once every routine is known: the
    // names it calls, whether it may run any routine, what it does to the
    // bodies that run with no call, and the routine whose body holds it.
    let mut pending_steps: Vec<PendingStep> = Vec::new();
    // The routines SQL text the script runs creates or replaces, anywhere
    // in the script, by the last part of their names.
    // The routine whose body holds each routine's definition.
    let mut routine_holders: Vec<Option<usize>> = Vec::new();
    // What a run of each routine leaves its caller, by its place.
    let mut routine_leaves: Vec<Leaves> = Vec::new();
    let mut routine_search_paths: Vec<(std::ops::Range<u32>, Vec<facts::IdentName>)> = Vec::new();
    // The bodies of routines the dialect runs in the routine's own namespace.
    let mut routine_namespaces: Vec<(std::ops::Range<u32>, (RoutineNamespace, OwnNamespaceBy))> =
        Vec::new();
    let body_namespace = dialect.syntax_meaning().routine_body_namespace;
    let mut named_in_callers_schema: Vec<std::ops::Range<u32>> = Vec::new();
    // The stretch of the script each `CREATE SCHEMA`'s elements cover, with
    // the schema, and whether the statement read may be one of the last's.
    let mut schema_element_scopes: Vec<(std::ops::Range<u32>, facts::IdentName)> = Vec::new();
    let mut in_schema_elements = false;
    // Literals executed as written, (scope, variable name, literal)
    // assignments, and the variables executed, each with its scope.
    let mut dynamic_sql_literals: Vec<ir::dynamic_sql::ExecutedLiteral> = Vec::new();
    let mut assigned: Vec<(
        VariableScope,
        lexer::token::Span,
        ir::dynamic_sql::ExecutedLiteral,
    )> = Vec::new();
    let mut executed: Vec<(VariableScope, ir::dynamic_sql::ExecutedVariable)> = Vec::new();
    // Each string literal assigned to each variable, by where its statement
    // starts.
    let mut values: std::collections::BTreeMap<FlowVariable, Vec<VariableValue>> =
        std::collections::BTreeMap::new();
    // Each with the variable it is given to.
    let mut given_to_secrets: Vec<(FlowVariable, (u32, FlowVariable, SecretNaming))> = Vec::new();
    let mut held_literals: std::collections::BTreeMap<
        FlowVariable,
        Vec<(u32, ir::dynamic_sql::ExecutedLiteral)>,
    > = std::collections::BTreeMap::new();
    // The texts assigned and executed, by where their statement starts.
    let mut text_events: Vec<(u32, VariableScope, TextEvent)> = Vec::new();
    // The routines the script creates and calls, and how each variable's
    // text reaches the text a statement runs.
    let mut flows = TextFlows::default();
    // Each run of SQL text a statement makes: its statement, and its text
    // with what runs it and the variable it is, run whole, or why no
    // reading reads it.
    let mut runs_read: Vec<(lexer::token::Span, PendingRun)> = Vec::new();
    let declared = std::sync::Arc::new(declared_names(script, sql));
    let names = VariableNames {
        sql,
        session_variables: ir::dynamic_sql::SessionVariables::of(dialect),
        declared: &declared,
    };
    // The routines whose bodies hold the statement read, innermost last.
    let mut open: Vec<usize> = Vec::new();
    let mut nested: Vec<(&ast::AstStmt, Option<usize>)> = Vec::new();
    // Where the batch read starts.
    let mut batch = 0u32;
    let cut_ids: std::collections::BTreeSet<ast::NodeId> =
        script.cut_statements.iter().map(|cut| cut.stmt).collect();
    let mut cut_statements = std::collections::BTreeSet::new();
    // The functions the script's top-level statements define.
    let mut declared_functions: Vec<(u32, String, ast::AstFunctionReturns)> = Vec::new();
    // Where each batch starts.
    let mut batch_starts: Vec<u32> = Vec::new();
    // Every statement at every depth, and the index of each by its span.
    let mut statements: Vec<FoldStatement> = Vec::new();
    let mut statement_at: std::collections::BTreeMap<(u32, u32), usize> =
        std::collections::BTreeMap::new();
    // The statements the script prepares, each with the values every
    // `EXECUTE` of it binds.
    let mut prepared: Vec<PreparedStatement> = Vec::new();
    // Each variable a `SELECT` assigns a selected value, with the span of
    // the `SELECT` and the value's place in its select list.
    let mut selected: Vec<(FlowVariable, lexer::token::Span, usize)> = Vec::new();
    // Each table variable declared, by its batch, where its declaration
    // starts, its name and its columns in order.
    let mut declared_tables: Vec<DeclaredTable> = Vec::new();
    // The table each statement that maintains one acts on.
    let mut maintained: std::collections::BTreeMap<(u32, u32), ir::TableTarget> =
        std::collections::BTreeMap::new();
    // The statements that run SQL text in the caller's session, with the
    // session it starts in.
    let mut text_starts: std::collections::BTreeMap<(u32, u32), TextStart> =
        std::collections::BTreeMap::new();
    // The statements whose text writes a variable raw, or that call the
    // routine a variable's value names, read again once every statement is.
    let mut held_runs: Vec<HeldRun<'_>> = Vec::new();
    for stmt in &script.stmts {
        // T-SQL's `GO` ends a batch: the next one's variables are its own.
        if let ast::AstStmt::GoBatchSeparator { .. } = stmt {
            batch = stmt.span().start;
            batch_starts.push(batch);
        }
        // T-SQL's schema elements: the statements after a `CREATE SCHEMA`
        // that make or grant on objects, up to the first that does neither.
        let element = matches!(
            stmt,
            ast::AstStmt::CreateTable(_)
                | ast::AstStmt::CreateView(_)
                | ast::AstStmt::Grant(_)
                | ast::AstStmt::Revoke(_)
                | ast::AstStmt::Deny(_)
        );
        match schema_element_scopes.last_mut() {
            Some((covered, _)) if in_schema_elements && element => {
                covered.end = stmt.span().end;
            }
            Some(_) | None => in_schema_elements = false,
        }
        if let ast::AstStmt::CreateSchema(schema) = stmt {
            let named = use_target_components(sql, schema.name_span).pop();
            if let Some(named) = named.filter(|_| schema.elements_follow) {
                schema_element_scopes.push((schema.span.end..schema.span.end, named));
                in_schema_elements = true;
            }
        }
        nested.clear();
        flatten_statement_tree(stmt, None, &mut nested);
        let first = statements.len();
        let places = body_places(nested.iter().map(|(holder, _)| *holder));
        for &(inner, parent) in &nested {
            let span = inner.span();
            statement_at
                .entry((span.start, span.end))
                .or_insert(statements.len());
            let at = inner.span().start;
            let scope = flows.scope_at(&mut open, at, batch);
            // The innermost routine whose body holds the statement.
            let holding_routine = open.last().copied();
            // The SQL text the statement runs spends the budget of the
            // routine body that holds it, or the script's.
            reading.spend_as(holding_routine.map_or(BudgetScope::Script, BudgetScope::Routine));
            let mut namespace = namespace_set(inner, sql, dialect, StatementPlace::Script);
            let mut assigned_here: Vec<StepAssignment> = Vec::new();
            let held_in = places.get(&std::ptr::from_ref(inner));
            statements.push(FoldStatement {
                parent: parent.map(|p| first + p),
                may_skip: held_in.is_some_and(|(_, role)| body_may_skip(*role)),
                in_body: held_in.map(|(place, _)| *place),
                body: holding_body(inner, sql),
                parameters: ir::dynamic_sql::created_routine(inner)
                    .map(|(_, params)| ir::dynamic_sql::parameter_keys(params, sql))
                    .unwrap_or_default(),
                scope,
            });
            if !cut_ids.is_empty() && cut_ids.contains(&inner.node_id()) {
                let span = inner.span();
                cut_statements.insert((span.start, span.end));
            }
            // A routine's own `SET search_path` is its body's path.
            // Staged code and a body with no text have no range.
            let body_start = |body: Option<&ast::AstRoutineBody>, end: u32| {
                body.and_then(|body| body.span)
                    .map_or(end, |text| text.start)
            };
            let (routine_path, options, execute_as): (_, &[ast::AstRoutineCharacteristic], _) =
                if let ast::AstStmt::CreateFunction(function) = inner {
                    (
                        function
                            .routine()
                            .and_then(|routine| routine.search_path.as_ref())
                            .map(|entries| {
                                let end = function.span.end;
                                (entries, body_start(function.body(), end)..end)
                            }),
                        function
                            .routine()
                            .map_or(&[][..], |routine| routine.characteristics.as_slice()),
                        function
                            .routine()
                            .and_then(|routine| routine.execute_as_mode.as_ref()),
                    )
                } else if let ast::AstStmt::CreateProcedure(procedure) = inner {
                    (
                        procedure.search_path.as_ref().map(|entries| {
                            let end = procedure.span.end;
                            (entries, body_start(procedure.code.body(), end)..end)
                        }),
                        procedure.characteristics.as_slice(),
                        procedure.execute_as_mode.as_ref(),
                    )
                } else {
                    (None, &[], None)
                };
            let read_options = routine_options(options, sql);
            // The routine runs as another user (`EXECUTE AS OWNER`, `SELF`
            // or a user's name; PostgreSQL's `SECURITY DEFINER`, "executed
            // with the privileges of the user that owns it"), whose change
            // ends at its return.
            let runs_as_other = match execute_as.or(read_options.security) {
                Some(
                    ast::ExecuteAsMode::Owner
                    | ast::ExecuteAsMode::Creator
                    | ast::ExecuteAsMode::User { .. },
                ) => true,
                Some(ast::ExecuteAsMode::Caller | ast::ExecuteAsMode::RestrictedCaller) | None => {
                    false
                }
            };
            // What the routine's `SET search_path` clause sets the path to
            // while its body runs, given back at its return.
            let path_clause = match &routine_path {
                Some((entries, _)) => {
                    let named: Vec<facts::IdentName> = entries
                        .iter()
                        .filter_map(|span| search_path_schema(sql, *span))
                        .collect();
                    let names_user = named.iter().any(|schema| schema.normalized == "$user");
                    let listed = named
                        .into_iter()
                        .filter(|schema| schema.normalized != "$user")
                        .collect();
                    Some(PathClause::Listed(Box::new(NamespaceSet::search_path(
                        listed, names_user,
                    ))))
                }
                None => read_options
                    .path_from_current
                    .then_some(PathClause::FromCurrent),
            };
            if let Some((entries, body)) = routine_path {
                let listed = entries
                    .iter()
                    .filter_map(|span| search_path_schema(sql, *span))
                    .filter(|schema| schema.normalized != "$user")
                    .collect();
                routine_search_paths.push((body, listed));
            }
            if let ast::AstStmt::DeclareTable { name, columns, .. } = inner {
                let columns: Option<Vec<String>> = columns
                    .iter()
                    .map(|column| ir::utils::slice_span(sql, column.name_span?).map(str::to_string))
                    .collect();
                if let (Some(columns), Some(name)) =
                    (columns, ir::utils::slice_span(sql, name.span))
                {
                    declared_tables.push(DeclaredTable {
                        batch,
                        at,
                        name: IdentKey::new_as(name, crate::dialect::NameKind::Relation),
                        columns,
                    });
                }
            }
            for (target, place) in ir::dynamic_sql::selected_into(inner) {
                if let Some(variable) = names.variable(scope, &target, false) {
                    selected.push((variable, inner.span(), place));
                }
            }
            let texts = ir::dynamic_sql::assigned_texts(inner, sql, dialect);
            // A variable the statement's own call is passed may be given
            // back by the routine run, at its argument's place.
            let own_call = texts
                .iter()
                .any(|text| match text.read {
                    Some(ir::dynamic_sql::ValueRead::Routine { .. }) => true,
                    Some(
                        ir::dynamic_sql::ValueRead::Data
                        | ir::dynamic_sql::ValueRead::Element
                        | ir::dynamic_sql::ValueRead::Status,
                    )
                    | None => false,
                })
                .then(|| {
                    ir::dynamic_sql::routine_calls(inner, sql, &synonyms, dialect)
                        .into_iter()
                        .find(|call| call.node == inner.node_id())
                })
                .flatten();
            let passed_at = |variable: lexer::token::Span| {
                own_call.as_ref()?.arguments.iter().position(|(_, value)| {
                    value.and_then(|value| ir::dynamic_sql::named_variable(value, sql))
                        == Some(variable)
                })
            };
            for text in &texts {
                let given: Vec<FlowVariable> = text
                    .made_of
                    .variables
                    .iter()
                    .filter_map(|(name, session)| names.variable(scope, name, *session))
                    .collect();
                let naming = sql
                    .get(text.name.start as usize..text.name.end as usize)
                    .map_or(SecretNaming::Plain, SecretNaming::of);
                if naming != SecretNaming::Plain {
                    if let Some(target) = names.variable(scope, &text.name, text.session) {
                        given_to_secrets.extend(
                            given
                                .iter()
                                .map(|from| (target.clone(), (at, from.clone(), naming))),
                        );
                    }
                }
                if text.made_of.literals.is_empty() && given.is_empty() {
                    continue;
                }
                if let Some(variable) = names.variable(scope, &text.name, text.session) {
                    values.entry(variable).or_default().push(VariableValue {
                        at,
                        literals: text.made_of.literals.clone(),
                        variables: given,
                    });
                }
            }
            for (text, literal) in ir::dynamic_sql::assigned_string_literals(&texts) {
                if let Some(variable) = names.variable(scope, &text.name, text.session) {
                    held_literals
                        .entry(variable)
                        .or_default()
                        .push((at, literal.clone()));
                }
                assigned.push((
                    names.scope(scope, &text.name, text.session),
                    text.name,
                    literal,
                ));
            }
            for text in &texts {
                flows.assigned(names, scope, text, at);
                let id = names
                    .variable(scope, &text.name, text.session)
                    .and_then(|variable| static_keys.variables.intern(variable));
                if let Some(id) = id {
                    // A value that is one of several texts holds each of
                    // them: one assignment, of the whole value's pieces.
                    let pieces = match (text.choice, &text.whole) {
                        (false, _) => text.pieces.clone(),
                        (true, Some(whole)) => whole.clone(),
                        (true, None) => continue,
                    };
                    assigned_here.push(StepAssignment {
                        variable: VarId(id),
                        pieces: Some(pieces),
                        rows: text.rows,
                        by_text: false,
                        argument: match text.read {
                            Some(ir::dynamic_sql::ValueRead::Routine { .. }) => {
                                passed_at(text.name)
                            }
                            Some(
                                ir::dynamic_sql::ValueRead::Data
                                | ir::dynamic_sql::ValueRead::Element
                                | ir::dynamic_sql::ValueRead::Status,
                            )
                            | None => None,
                        },
                        marked: match text.read {
                            Some(ir::dynamic_sql::ValueRead::Routine { marked }) => marked,
                            Some(
                                ir::dynamic_sql::ValueRead::Data
                                | ir::dynamic_sql::ValueRead::Element
                                | ir::dynamic_sql::ValueRead::Status,
                            )
                            | None => false,
                        },
                    });
                }
            }
            let bodies = inner.bodies();
            if matches!(OwnSchema::of(body_namespace), OwnSchema::OwnThen(_))
                && bodies.is_empty()
                && names_no_query(inner)
            {
                named_in_callers_schema.push(inner.span().start..inner.span().end);
            }
            let own_namespace = bodies
                .iter()
                .find_map(|body| body.routine)
                .and_then(|routine| own_namespace(routine, inner, sql, body_namespace))
                .map(Box::new);
            for body in &bodies {
                let (Some(first), Some(last)) = (body.stmts.first(), body.stmts.last()) else {
                    continue;
                };
                let own = match body.routine {
                    Some(routine) => routine_namespace(routine, inner, sql, dialect),
                    None => trigger_namespace(inner, sql, body_namespace),
                };
                if let Some((own, by)) = own {
                    routine_namespaces.push((first.span().start..last.span().end, (own, by)));
                }
            }
            text_events.extend(
                texts
                    .into_iter()
                    .map(|text| (at, scope, TextEvent::Assigned(text))),
            );
            let run = ir::dynamic_sql::sql_run(inner, sql, &synonyms);
            // Where the text runs, and what of its changes to the session
            // lasts past it.
            let text_keeps = run
                .as_ref()
                .map_or(dialect::SessionChangesKept::Last, |run| {
                    text_session_kept(dialect.script_flow().run_session, run)
                });
            let start = match run.as_ref().map(text_place) {
                Some(ir::dynamic_sql::RunPlace::Session) => Some(TextStart::Caller),
                Some(ir::dynamic_sql::RunPlace::SessionDatabase(database)) => {
                    Some(TextStart::Database(database))
                }
                Some(ir::dynamic_sql::RunPlace::Elsewhere) | None => None,
            };
            if let Some(start) = start {
                let span = inner.span();
                text_starts.insert((span.start, span.end), start);
            }
            let pieces = run
                .as_ref()
                .map(|run| ir::dynamic_sql::run_pieces(run, sql, dialect))
                .unwrap_or_default();
            let whole = run
                .is_some()
                .then(|| run_whole_variable(names, scope, &pieces))
                .flatten()
                .and_then(|variable| static_keys.variables.intern(variable))
                .map(VarId);
            let written_into = run.is_some()
                && ir::dynamic_sql::whole_variable(&pieces).is_none()
                && writes_variable_text(&pieces);
            let runs_variables = (whole.is_some() || written_into).then(|| {
                Box::new(VariablesRun {
                    whole,
                    apart: (!namespace.is_empty()).then(|| Box::new(namespace.clone())),
                })
            });
            let read = run.as_ref().map(|run| match &run.source {
                ir::dynamic_sql::RunSource::Text(text) => match text.text {
                    ir::dynamic_sql::RunText::Expr(_) => PendingRun::Written(
                        pieces.clone(),
                        run_bodies::RunOrigin::Statement,
                        run_whole_variable(names, scope, &pieces),
                    ),
                    ir::dynamic_sql::RunText::Part(_)
                    | ir::dynamic_sql::RunText::ArgumentNotRead => {
                        PendingRun::NotRead(analyzer::RunUnread::ArgumentNotRead)
                    }
                    ir::dynamic_sql::RunText::QueryRows => {
                        PendingRun::NotRead(analyzer::RunUnread::QueryRows)
                    }
                },
                ir::dynamic_sql::RunSource::StagedFile => {
                    PendingRun::NotRead(analyzer::RunUnread::StagedFile)
                }
            });
            runs_read.extend(read.map(|read| (inner.span(), read)));
            // A routine a value names: the variable's text names it, so
            // whatever runs that text whole names it too.
            let mut value_target = None;
            // The value naming the routine, read where a path runs the call.
            let mut by_value = None;
            let written_at = |span: lexer::token::Span| {
                ir::utils::slice_span(sql, span)
                    .unwrap_or_default()
                    .to_string()
            };
            match called_by_value(inner) {
                Some(CalledByValue::Variable { exec, span }) => {
                    let variable = names.variable(scope, &span, false);
                    if let Some(variable) = &variable {
                        flows.target(variable.clone(), at);
                    }
                    value_target = variable
                        .clone()
                        .map(|variable| ValueTarget { variable, exec });
                    by_value = Some(CalledValue {
                        written: written_at(span),
                        variable: variable
                            .clone()
                            .and_then(|variable| static_keys.variables.intern(variable))
                            .map(VarId),
                    });
                    runs_read.push((inner.span(), PendingRun::VariableTarget(variable)));
                }
                Some(CalledByValue::Identifier(name, parts)) => {
                    runs_read.push((inner.span(), PendingRun::IdentifierTarget(name)));
                    // A name a literal writes is read where it is written.
                    let written = written_at(name);
                    if ir::utils::identifier_string_name(&written).is_none() {
                        by_value = Some(CalledValue {
                            written,
                            variable: identifier_variable(names, scope, parts, sql)
                                .and_then(|variable| static_keys.variables.intern(variable))
                                .map(VarId),
                        });
                    }
                }
                None => {}
            }
            // A variable whose text is written into the text, and the routine
            // a value names, may hold text known where it is assigned.
            let writes_variable = writes_variable_text(&pieces);
            let held = (writes_variable || value_target.is_some()).then(|| HeldRun {
                step: steps.len(),
                stmt: inner,
                scope,
                pieces: pieces.clone(),
                namespace: namespace.clone(),
                target: value_target,
            });
            if !pieces.is_empty() {
                // The text is read where the statement runs it; it changes
                // the namespace as the text, read, says, in what of that
                // lasts past the statement.
                // The walk reads its statements where it runs them, and a
                // call may bind the whole text of a variable it runs.
                let set = reading
                    .read_statement(inner.span(), &pieces, sql, BuiltSteps::Kept)
                    .lasting(text_keeps);
                if !set.is_empty() {
                    namespace.follow(set);
                }
                flows.executed(names, scope, &pieces, at);
                dynamic_sql_literals.extend(ir::dynamic_sql::executed_literals(&pieces));
                executed.extend(
                    ir::dynamic_sql::executed_variables(&pieces)
                        .into_iter()
                        .map(|variable| names.executed(scope, variable)),
                );
                text_events.push((at, scope, TextEvent::Executed(pieces)));
            }
            // What SQL text it runs calls, defines and puts in force is read
            // once every statement is, the text a variable holds included.
            let calls_before = flows.calls.len();
            flows.called(inner, at, scope, sql, &synonyms, dialect);
            let calls: Vec<PendingCall> = flows
                .calls
                .iter()
                .skip(calls_before)
                .filter_map(|call| {
                    Some(PendingCall {
                        leaves: call_leaves(call.statement, call.table, dialect)?,
                        runnable: RunnableCall::on_any_server(&call.name, call.statement, dialect)?,
                        of: ir::lower::routine_server(&call.name)
                            .map_or(CalledOf::Run, |server| CalledOf::Server(server.clone())),
                        name_at: call.name_span,
                        name: routine_parts_identity(&call.name)?,
                        written: routine_own_name(call.name_span, sql),
                        span: call.span,
                        runs: call.runs,
                        statement: call.statement,
                        by_value: by_value.clone().filter(|_| call.statement),
                        value_names: Vec::new(),
                        arguments: call
                            .arguments
                            .iter()
                            .map(|(name, value)| StepArgument {
                                name: name.clone(),
                                null: ArgumentNull::of(*value),
                                at: value.map(|value| value.span()),
                                pieces: value
                                    .map(|value| ir::dynamic_sql::text_pieces(value, sql, dialect)),
                            })
                            .collect(),
                    })
                })
                .collect();
            let calls_routine = flows
                .calls
                .iter()
                .skip(calls_before)
                .any(|call| call.statement);
            let routine = flows.created(inner, sql);
            if let Some(routine) = routine {
                open.push(routine);
                routine_holders.push(holding_routine);
                routine_leaves.push(run_leaves(inner, dialect));
            }
            PreparedStatement::read(inner, sql, &mut prepared);
            let mut properties = Vec::new();
            let mut namespaces = Vec::new();
            PropertyChange::read(
                inner,
                sql,
                dialect,
                &mut properties,
                &mut maintained,
                &mut namespaces,
            );
            let opens = bodies
                .iter()
                .any(|body| is_routine_body(body.role))
                .then(|| routine_context(inner));
            let principals_here = PrincipalEvent::of(inner, sql)
                .into_iter()
                .filter_map(|event| {
                    let id = static_keys
                        .principals
                        .intern((event.namespace, event.name))?;
                    Some((PrincipalId(id), event.left, event.at))
                })
                .collect();
            // The body it runs where no context opens: SQL text, or a
            // routine it calls.
            let runs = match (opens, run.is_some(), calls_routine) {
                (Some(_), _, _) | (None, false, false) => None,
                (None, true, _) => Some(crate::statement_runs::ContextKind::Dynamic),
                (None, false, true) => Some(crate::statement_runs::ContextKind::Call),
            };
            let bodies_read = BodyStatement::of(inner, sql, &synonyms, dialect);
            // A statement Snowflake's `ASYNC (…)` holds runs as a child job:
            // `r`'s, of `r := ASYNC (…)`, or none's, of `ASYNC (…)` alone or
            // of a `RESULTSET` not read.
            let job = parent
                .and_then(|holder| nested.get(holder))
                .and_then(|(holder, _)| ir::dynamic_sql::child_job(holder, sql))
                .map(|job| match job {
                    ir::dynamic_sql::ChildJob::Held(name) => names
                        .variable(scope, &name, false)
                        .map_or(JobOf::Unheld, JobOf::Held),
                    ir::dynamic_sql::ChildJob::Unheld => JobOf::Unheld,
                });
            let awaits = bodies_read.awaits.as_ref().map(|target| match target {
                ast::AstAwaitTarget::All => Awaited::All,
                ast::AstAwaitTarget::Job(name) => names
                    .variable(scope, &name.span, false)
                    .map_or(Awaited::NotKnown, Awaited::Job),
                ast::AstAwaitTarget::Unread => Awaited::NotKnown,
            });
            steps.push(StatementStep {
                scope,
                namespace: (!namespace.is_empty()).then(|| Box::new(namespace)),
                assigned: assigned_here,
                calls: CallReach::Routines,
                unread_run: None,
                text_keeps,
                text_may_not_run: false,
                path_clause,
                runs_as_other,
                null_skips: read_options.null_skips,
                objects: Some(Box::new(StepObjects {
                    network: NetworkRuleEvent::of(inner, sql),
                    principals: principals_here,
                    properties,
                    links: crate::relations::triggers::table_links(inner, sql),
                    namespaces,
                    trigger_states: table_trigger_states(inner, sql),
                    bodies: Vec::new(),
                    executes: Vec::new(),
                }))
                .filter(|objects| !objects.is_empty()),
                routine,
                runs_now: bodies_read.executes.clone(),
                opens,
                routine_calls: Vec::new(),
                routine_change: routine_change(inner, &bodies_read, routine, sql, dialect)
                    .map(Box::new),
                text_runs: Vec::new(),
                walks: if run.is_some() {
                    reading.walks_of(inner.span())
                } else {
                    Default::default()
                },
                text_routines: 0..0,
                job,
                awaits,
                runs_variables,
                parameters: StepParameter::of(inner, sql, dialect),
                own_namespace,
                named: Naming::Known,
                writes: crate::relations::writes::statement_writes(inner, sql, &synonyms, dialect),
                body_unread: routine.is_some()
                    && bodies
                        .iter()
                        .filter(|body| is_routine_body(body.role))
                        .all(|body| body.stmts.is_empty()),
                bound_function: bodies_read.bound_function().and_then(|at| {
                    Some(Box::new(BoundFunction {
                        name: routine_parts_identity(&routine_name(at, sql))?,
                        written: routine_own_name(at, sql),
                    }))
                }),
            });
            pending_steps.push(PendingStep {
                calls,
                runs,
                text_run: run.is_some().then(|| inner.span()),
                text_read: false,
                text_table_called: Vec::new(),
                bodies: bodies_read,
                in_text: Vec::new(),
                text_called: Vec::new(),
                text_executes: Vec::new(),
                text_rights: Vec::new(),
                holder: holding_routine,
                start: inner.span().start,
            });
            held_runs.extend(held);
        }
        declared_functions.extend(declared_function(stmt, sql));
    }
    // The literals the statements run where they are written, each read
    // where its statement runs it; those after are met once the flows are.
    let read_where_run = dynamic_sql_literals.len();
    // Each statement whose text writes a variable raw, or that calls the
    // routine a variable's value names, read again now that every
    // assignment is: as the texts the variable may hold where each value
    // assigned to it is known where it is written.
    let assigned_texts = AssignedTexts::of(&text_events, names, &flows, dialect);
    // The routines a call by value may run, as the literals assigned to its
    // value anywhere name them: those a run of the routine holding the call
    // may run, wherever it is called.
    for call in pending_steps
        .iter_mut()
        .flat_map(|pending| pending.calls.iter_mut())
    {
        let Some(variable) = call
            .by_value
            .as_ref()
            .and_then(|value| value.variable)
            .and_then(|id| static_keys.variables.key(id.0))
        else {
            continue;
        };
        let (named, _) = routine_names(&assigned_texts.literals(variable), sql);
        call.value_names = named
            .iter()
            .filter_map(|name| RunnableCall::named(name, call.statement, dialect))
            .collect();
    }
    let routine_spans: Vec<lexer::token::Span> =
        flows.routines.iter().map(|routine| routine.span).collect();
    let routine_order = SpanOrder::of(routine_spans.iter().copied().enumerate());
    let held_runs: Vec<PreparedRun<'_>> = held_runs
        .into_iter()
        .map(|held| PreparedRun::of(held, &assigned_texts, &synonyms, sql, dialect))
        .collect();
    drop(assigned_texts);
    // A value that names only routines that run SQL text names no routine:
    // the statement runs that text, as a call of the routine by its own name
    // does.
    let text_alone: std::collections::BTreeMap<(u32, u32), &PreparedRun<'_>> = held_runs
        .iter()
        .filter(|held| held.text_alone().is_some())
        .map(|held| ((held.owner().start, held.owner().end), held))
        .collect();
    for held in text_alone.values() {
        if let Some(pending) = pending_steps.get_mut(held.step) {
            pending.calls.retain(|call| call.by_value.is_none());
        }
    }
    // The paths hold the text of each variable a run's text is made of, a
    // parameter no statement assigns among them.
    let argument_uses = flows.argument_uses(names, dialect, elsewhere);
    for variable in &argument_uses.run_here {
        static_keys.variables.intern(variable.clone());
    }
    // A text a variable's is written into is read along the script's paths:
    // the steps it settles are those the readings along the paths after
    // start from.
    let along_paths = held_runs.iter().any(PreparedRun::along_paths);
    let base = along_paths.then(|| SettleBase {
        steps: steps.clone(),
        pending: pending_steps.clone(),
        keys: static_keys.clone(),
        named: flows.named.clone(),
        routines: flows.routines.len(),
    });
    let touches = settle_runs(
        &held_runs,
        texts_of,
        SettleInputs {
            steps: &mut steps,
            pending: pending_steps,
            keys: &mut static_keys,
            reading: &mut reading,
            text_starts: &mut text_starts,
            routine_order: &routine_order,
            named: &flows.named,
            holders: &routine_holders,
            leaves: &routine_leaves,
            routines: flows.routines.len(),
            carried,
            sql,
            dialect,
        },
    );
    // The variables a call's argument may give back a text: one the
    // statement marks so, or one passed to a routine of the run; a call of
    // a routine nothing the run reads defines gives back none.
    let passed: std::collections::BTreeSet<VarId> = steps
        .iter()
        .flat_map(|step| {
            let runs_one = step.routine_calls.iter().any(|call| call.statement);
            step.assigned
                .iter()
                .filter(move |assigned| assigned.marked || runs_one)
        })
        .filter(|assigned| assigned.argument.is_some())
        .map(|assigned| assigned.variable)
        .collect();
    let given_back = |variable: &FlowVariable| {
        static_keys
            .variables
            .id(variable)
            .is_some_and(|id| passed.contains(&VarId(id)))
    };
    let mut runs: Vec<ScriptRun> = runs_read
        .into_iter()
        .map(|(owner, read)| ScriptRun {
            owner,
            text: match read {
                PendingRun::Written(pieces, origin, variable) => {
                    ScriptRunText::Written(flows.written_run(pieces, origin, variable, given_back))
                }
                PendingRun::VariableTarget(variable) => match text_alone
                    .get(&(owner.start, owner.end))
                    .and_then(|held| Some((held.text_alone()?, held.scope())))
                {
                    Some((pieces, scope)) => ScriptRunText::Written(flows.written_run(
                        pieces.to_vec(),
                        run_bodies::RunOrigin::SystemRoutine,
                        run_whole_variable(names, scope, pieces),
                        given_back,
                    )),
                    None => ScriptRunText::Target(TargetRun::Variable(
                        variable.as_ref().map(|variable| flows.body_text(variable)),
                    )),
                },
                PendingRun::IdentifierTarget(name) => {
                    ScriptRunText::Target(TargetRun::Identifier { name })
                }
                PendingRun::NotRead(cause) => ScriptRunText::NotRead(cause),
            },
        })
        .collect();
    // A call's argument that the routine called runs as SQL is text the
    // call runs.
    let ArgumentsRun {
        run: arguments_run,
        may_run,
        commands,
        command_parameters,
        routine_runs,
        bound_runs,
        bound: parameter_arguments,
    } = flows.arguments_run(argument_uses, names, dialect, &given_back);
    runs.extend(routine_runs);
    let arguments_run: Vec<ArgumentText> = arguments_run
        .into_iter()
        .filter(|(_, _, pieces)| !pieces.is_empty())
        .collect();
    for (at, scope, pieces) in arguments_run {
        dynamic_sql_literals.extend(ir::dynamic_sql::executed_literals(&pieces));
        executed.extend(
            ir::dynamic_sql::executed_variables(&pieces)
                .into_iter()
                .map(|variable| names.executed(scope, variable)),
        );
        text_events.push((at, scope, TextEvent::Executed(pieces)));
    }
    text_events.extend(commands.into_iter().map(|command| {
        let run = TextEvent::Command {
            argument: command.argument,
            pieces: command.pieces,
        };
        (command.at, command.scope, run)
    }));
    // The literals a statement runs as written, or through a variable
    // whose whole text one is.
    let mut run_as_written: std::collections::BTreeSet<(u32, u32)> = dynamic_sql_literals
        .iter()
        .filter_map(|literal| match literal {
            ir::dynamic_sql::ExecutedLiteral::Whole(span) => Some((span.start, span.end)),
            ir::dynamic_sql::ExecutedLiteral::Run(_) => None,
        })
        .collect();
    // Text a call may run is read for its secrets, not as statements run.
    for (_, scope, pieces) in may_run {
        dynamic_sql_literals.extend(ir::dynamic_sql::executed_literals(&pieces));
        executed.extend(
            ir::dynamic_sql::executed_variables(&pieces)
                .into_iter()
                .map(|variable| names.executed(scope, variable)),
        );
    }
    let reached = variables_written_into_executed(&executed, &text_events, names);
    executed.extend(reached);
    // A value a `SELECT` reads into a variable whose text is run is SQL
    // text the script runs.
    let run: std::collections::BTreeSet<FlowVariable> = executed
        .iter()
        .filter_map(|(scope, variable)| Some((*scope, variable_key(&variable.name, sql)?)))
        .collect();
    let run_whole: std::collections::BTreeSet<FlowVariable> = executed
        .iter()
        .filter(|(_, variable)| variable.whole)
        .filter_map(|(scope, variable)| Some((*scope, variable_key(&variable.name, sql)?)))
        .collect();
    values.retain(|variable, _| !run_whole.contains(variable));
    let given_to_secrets = given_to_secrets
        .into_iter()
        .filter(|(target, _)| !run_whole.contains(target))
        .map(|(_, given)| given)
        .collect();
    let run_reads: Vec<(lexer::token::Span, usize)> = selected
        .into_iter()
        .filter(|(variable, ..)| run.contains(variable))
        .map(|(_, select, place)| (select, place))
        .collect();
    dynamic_sql_literals.extend(executed_variable_literals(&assigned, &executed, sql));
    let through_variables = literals_run_through_variables(
        text_events,
        names,
        &StatementOrder::of(&statements, &statement_at),
    );
    dynamic_sql_literals.extend(through_variables.spliced);
    let command_passwords = passwords_in_commands(&through_variables.commands, sql, dialect);
    run_as_written.extend(
        through_variables
            .as_written
            .iter()
            .map(|span| (span.start, span.end)),
    );
    // Each literal run through a call's argument, a variable or a splice,
    // read once the flows that run it are: it changes no namespace where a
    // statement runs it.
    for executed in &dynamic_sql_literals[read_where_run..] {
        reading.spend_as(budget_scope_in(
            &routine_order,
            executed_literal_span(executed),
        ));
        let as_written = match executed {
            ir::dynamic_sql::ExecutedLiteral::Whole(span) => {
                run_as_written.contains(&(span.start, span.end))
            }
            ir::dynamic_sql::ExecutedLiteral::Run(_) => false,
        };
        reading.read_literal(executed, sql, as_written);
    }
    let text_steps = TextReadings::new(reading.text_steps());
    static_keys.know_principals_of(&text_steps);
    let prepass = ScriptPrepass {
        steps: std::sync::Arc::new(steps),
        text_steps: std::sync::Arc::new(text_steps),
        touches: std::sync::Arc::new(touches),
        static_keys: std::sync::Arc::new(static_keys),
        dialect: Some(read_as.clone()),
        within: Vec::new(),
        routine_search_paths: InRanges::of(routine_search_paths),
        routine_namespaces: InRanges::of(routine_namespaces),
        named_in_callers_schema,
        schema_element_scopes: InRanges::of(schema_element_scopes),
        default_search_path: match dialect.syntax_meaning().default_search_path {
            dialect::DefaultSearchPath::Schemas(schemas) => schemas,
            dialect::DefaultSearchPath::SessionSchema | dialect::DefaultSearchPath::NotStated => {
                &[]
            }
        },
        synonyms,
        session_variables: names.session_variables,
        declared,
        declared_functions,
        runs_read: runs,
        bound_runs,
        routine_spans,
        routine_order,
        statements,
        span_order: SpanOrder::of(
            statement_at
                .iter()
                .map(|(&(start, end), &index)| (index, lexer::token::Span { start, end })),
        ),
        statement_at,
        batch_starts,
        held_literals,
        values,
        given_to_secrets,
        parameter_arguments,
        command_passwords,
        command_parameters,
        prepared,
        run_reads,
        declared_tables,
        maintained,
        text_starts,
    };
    PrepassRead {
        prepass,
        cut_statements,
        reading,
        settle: SettleAgain {
            base,
            held_runs,
            routine_holders,
            routine_leaves,
        },
    }
}

/// Whose text budget a statement at `span` spends ([`BudgetScope`]): the
/// innermost of `routines`, the spans of the statements that create the
/// script's routines by their place, whose body holds it; else the
/// script's top-level statements'.
pub fn budget_scope_in(routines: &SpanOrder, span: lexer::token::Span) -> BudgetScope {
    routines
        .holding(span)
        .find(|(routine, _)| *routine != span)
        .map_or(BudgetScope::Script, |(_, at)| BudgetScope::Routine(at))
}

/// Where the literal `executed` is written: the literal, or its first part.
fn executed_literal_span(executed: &ir::dynamic_sql::ExecutedLiteral) -> lexer::token::Span {
    match executed {
        ir::dynamic_sql::ExecutedLiteral::Whole(span) => *span,
        ir::dynamic_sql::ExecutedLiteral::Run(parts) => parts
            .first()
            .map_or(lexer::token::Span { start: 0, end: 0 }, |part| part.literal),
    }
}
