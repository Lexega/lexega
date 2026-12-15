// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What SQL text a statement runs may call, define and put in force, and what
//! of the session the text keeps.

use crate::context_fold::bodies::{BodyKind, BodyStatement};
use crate::context_fold::hooks::RunsAt;
use crate::context_fold::in_force::RoutineChange;
use crate::context_fold::keys::StaticKeys;
use crate::context_fold::touches::{run_leaves, Leaves, RoutineTouches};
use crate::context_fold::ScriptContextFold;
use crate::flatten::flat_stmts_for_rules;
use crate::routines::routine_name;
use crate::statement_runs::statements_run_in_place;
use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// What the SQL text a script runs, read, may call, define and put in
/// force ([`DynamicBodies::text_calls`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct TextCalls {
    /// The calls a statement of it, at any depth, makes where it reads a
    /// procedure as a table whose run leaves objects alone
    /// ([`call_leaves`]).
    pub(super) table_called: Vec<RunnableCall>,
    /// The calls a statement of it, at any depth, makes where the call may
    /// run statements and leave all of their changes.
    pub(super) called: Vec<RunnableCall>,
    /// The scheduled bodies a statement of it, at any depth, runs now
    /// (`EXECUTE TASK`), by kind and own name.
    pub(super) executes: Vec<(BodyKind, IdentKey)>,
    /// The bodies that run with no call a statement of it, at any depth,
    /// creates, replaces or enables.
    pub(super) in_force: Vec<TextBody>,
    /// The routines a statement of it, at any depth, creates or replaces,
    /// and the actions of the bodies it puts in force.
    pub(super) routines: Vec<TextRoutine>,
    /// The session variables a statement of it, at any depth, assigns, by
    /// key.
    pub(super) session: Vec<IdentKey>,
    /// The own names of the routines a statement of it, at any depth, gives
    /// rights (`ALTER … EXECUTE AS`).
    pub(super) rights: Vec<IdentKey>,
}

/// A body that runs with no call SQL text puts in force ([`TextCalls`]),
/// each with the table it is on as the text writes it, where it names one.
#[derive(Debug, Clone)]
pub(super) enum TextBody {
    /// Created or given a body: its action written in the text, the routine
    /// at that place of [`TextCalls::routines`].
    Held(
        BodyKind,
        usize,
        Option<facts::reasoning::TableIdentity>,
        RunsAt,
    ),
    /// Created to run the function named (PostgreSQL `EXECUTE FUNCTION`).
    Named(
        BodyKind,
        IdentKey,
        Option<facts::reasoning::TableIdentity>,
        RunsAt,
    ),
    /// Created to run a function whose name holds text the run does not
    /// know: it runs no routine the run knows.
    Computed(BodyKind),
    /// Enabled or resumed: one already defined, or every one of a kind.
    Started(BodyKind),
}

impl TextBody {
    /// The body, its routine's place among routines placed after `before`
    /// others.
    pub(super) fn placed(&self, before: usize) -> Self {
        match self {
            TextBody::Held(kind, at, on, runs_at) => {
                TextBody::Held(*kind, before + at, on.clone(), runs_at.clone())
            }
            TextBody::Named(..) | TextBody::Computed(_) | TextBody::Started(_) => self.clone(),
        }
    }
}

/// A routine SQL text a script runs defines: one it creates or replaces, or
/// the action of a body it puts in force, with what its body, as the
/// text's own fold reads it, may change ([`RoutineTouches`], in that fold's
/// keys).
#[derive(Debug, Clone)]
pub(crate) struct TextRoutine {
    pub(super) name: TextRoutineName,
    pub(super) touches: RoutineTouches,
    pub(super) keys: std::sync::Arc<StaticKeys>,
    /// Its place among the routines of the fold `keys` are of.
    pub(super) place: usize,
    /// What its run leaves its caller.
    pub(super) leaves: Leaves,
}

/// What names a routine SQL text defines ([`TextRoutine`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TextRoutineName {
    /// The last part of its name.
    Named(IdentKey),
    /// A name holding text the run does not know: no call of a name the
    /// run knows names it.
    Computed,
    /// No call names it: the action of a body that runs with no call.
    Action,
}

impl TextCalls {
    /// What `script`, SQL text a script runs parsed from `text`, may call,
    /// define and put in force, `unknown` the spans of `text` written for
    /// values the run does not know, `fold` the text's own fold where the
    /// text creates a routine ([`defines_routines`]). A statement of it, at
    /// any depth, calls a routine by its name where it runs a body (`CALL`,
    /// `EXEC` of a procedure) or calls a function where the call may run
    /// statements ([`call_leaves`]), each read once every routine of the
    /// script is known; it runs a scheduled body by its name (`EXECUTE
    /// TASK`). SQL text a statement of it runs calls what that text, read,
    /// calls ([`Self::add`]); a statement or text not read, and a call of a
    /// name not read, call nothing.
    pub(crate) fn of(
        script: &ast::AstScript,
        text: &str,
        unknown: &[lexer::token::Span],
        synonyms: &ir::dynamic_sql::ScriptSynonyms,
        dialect: &dyn dialect::Dialect,
        fold: Option<&ScriptContextFold>,
    ) -> Self {
        // What runs where the text runs: not the body of a routine or task
        // it defines.
        let mut in_place = Vec::new();
        for stmt in &script.stmts {
            statements_run_in_place(stmt, &mut in_place);
        }
        let mut out = Self {
            session: ir::dynamic_sql::session_variables_assigned(in_place, text, dialect),
            ..Self::default()
        };
        for stmt in flat_stmts_for_rules(script) {
            let bodies = BodyStatement::of(stmt, text, synonyms, dialect);
            match &bodies.routines {
                Some(RoutineChange::Rights { from, .. }) => out.rights.push(from.name.clone()),
                Some(
                    RoutineChange::Define { .. }
                    | RoutineChange::Drop(_)
                    | RoutineChange::Rename { .. }
                    | RoutineChange::MoveAny,
                )
                | None => {}
            }
            for call in ir::dynamic_sql::routine_calls(stmt, text, synonyms, dialect) {
                let statement = call.node == stmt.node_id();
                let called =
                    RunnableCall::named(&routine_name(call.name, text), statement, dialect);
                match call_leaves(statement, call.table, dialect) {
                    Some(Leaves::All) => out.called.extend(called),
                    Some(Leaves::Objects) => out.table_called.extend(called),
                    None => {}
                }
            }
            out.executes.extend(bodies.executes.clone());
            let name = match ir::dynamic_sql::created_routine(stmt) {
                Some((name, _)) if unknown.iter().any(|hole| hole.overlaps(name)) => {
                    Some(TextRoutineName::Computed)
                }
                Some((name, _)) => Some(
                    routine_name(name, text)
                        .pop()
                        .map_or(TextRoutineName::Action, TextRoutineName::Named),
                ),
                None => bodies.holds_action().then_some(TextRoutineName::Action),
            };
            let held = name.and_then(|name| {
                let fold = fold?;
                let (place, touches) = fold.routine_touches(stmt.span())?;
                out.routines.push(TextRoutine {
                    name,
                    touches,
                    keys: std::sync::Arc::clone(&fold.static_keys),
                    place,
                    leaves: run_leaves(stmt, dialect),
                });
                Some(out.routines.len() - 1)
            });
            out.in_force.extend(bodies.in_force(unknown, held));
        }
        out
    }

    /// What `other`, SQL text this text runs in turn or a text a statement
    /// may run in place of this one, calls, defines and puts in force,
    /// added to this text's.
    pub(crate) fn add(&mut self, other: &TextCalls) {
        self.table_called.extend(other.table_called.iter().cloned());
        self.executes.extend(other.executes.iter().cloned());
        for key in &other.session {
            if !self.session.contains(key) {
                self.session.push(key.clone());
            }
        }
        self.called.extend(other.called.iter().cloned());
        self.rights.extend(other.rights.iter().cloned());
        let before = self.routines.len();
        self.routines.extend(other.routines.iter().cloned());
        self.in_force
            .extend(other.in_force.iter().map(|body| body.placed(before)));
    }
}

/// What of the changes of the statements a call may run in `dialect`, by
/// its form, reach past it; `None` where it runs none. One that is the
/// `statement` itself (`CALL`, T-SQL `EXEC`), or a call of a function where
/// a function a user defines may run statements, leaves all; one read as a
/// `table` by a `FROM` where it may call a procedure leaves what that
/// procedure may: objects alone where it may run queries alone
/// ([`dialect::TableProcedures::Queries`]). Whether its name is the
/// dialect's own function is [`RunnableCall`]'s.
pub(super) fn call_leaves(
    statement: bool,
    table: bool,
    dialect: &dyn dialect::Dialect,
) -> Option<Leaves> {
    if statement || dialect.user_functions_run_statements() {
        return Some(Leaves::All);
    }
    match (
        table && dialect.table_calls_may_run_procedures(),
        dialect.table_procedures(),
    ) {
        (true, dialect::TableProcedures::NotStated) => Some(Leaves::All),
        (true, dialect::TableProcedures::Queries) => Some(Leaves::Objects),
        (false, dialect::TableProcedures::NotStated | dialect::TableProcedures::Queries) => None,
    }
}

/// A call that may run statements by its form ([`call_leaves`]),
/// by the last part of its name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RunnableCall {
    /// A call of a routine: the statement itself (`CALL`, T-SQL `EXEC`),
    /// which runs a procedure, or a function's of a name the dialect does
    /// not build in.
    Routine(IdentKey),
    /// A function's call of a name the dialect builds in
    /// ([`names_builtin_function`]): the dialect's own function, which runs
    /// no statement, unless a routine the script or SQL text it runs
    /// defines answers the name.
    BuiltinName(IdentKey),
}

impl RunnableCall {
    /// The call naming the parts `name` in `dialect`, the `statement`
    /// itself or a function's; `None` where it names nothing.
    pub(super) fn named(
        name: &[IdentKey],
        statement: bool,
        dialect: &dyn dialect::Dialect,
    ) -> Option<Self> {
        let last = name.last()?.clone();
        Some(match statement || !names_builtin_function(name, dialect) {
            true => Self::Routine(last),
            false => Self::BuiltinName(last),
        })
    }

    /// The name of the routine the call may run, `defined` whether a
    /// routine the script or SQL text it runs defines answers a name; none
    /// where it is the dialect's own function.
    pub(super) fn routine(&self, defined: impl Fn(&IdentKey) -> bool) -> Option<&IdentKey> {
        match self {
            Self::Routine(name) => Some(name),
            Self::BuiltinName(name) => defined(name).then_some(name),
        }
    }
}

/// Whether a function call may run SQL text it is passed in `dialect`: a
/// function a user defines can, or, read as a `table` by a `FROM`, it may
/// call a procedure.
pub(crate) fn may_run_sql_text(dialect: &dyn dialect::Dialect, table: bool) -> bool {
    dialect.user_functions_run_sql_text() || (table && dialect.table_calls_may_run_procedures())
}

/// Whether a call naming the parts `name` names a function `dialect`
/// defines, which runs none of its arguments: written bare and known to its
/// catalog, or written in the schema its built-ins are in. The dialect's
/// catalog is built once for the process
/// ([`ir::FunctionCatalog::dialect_defined`]).
pub(crate) fn names_builtin_function(name: &[IdentKey], dialect: &dyn dialect::Dialect) -> bool {
    if name.is_empty() {
        return false;
    }
    let catalog =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    names_builtin_function_in(name, dialect, catalog)
}

/// [`names_builtin_function`] against `catalog`, the dialect's.
pub(crate) fn names_builtin_function_in(
    name: &[IdentKey],
    dialect: &dyn dialect::Dialect,
    catalog: &ir::FunctionCatalog,
) -> bool {
    let Some((function, qualifier)) = name.split_last() else {
        return false;
    };
    match qualifier.last() {
        None => catalog.is_builtin(function),
        Some(schema) => dialect
            .builtin_function_schema()
            .is_some_and(|builtin| ir::lower::routine_name(builtin).last() == Some(schema)),
    }
}

/// What runs the SQL text a statement runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextRunner {
    /// The statement itself.
    Statement,
    /// A routine, from its argument.
    Routine,
}

/// What runs the SQL text `run` runs.
fn text_runner(run: &ir::dynamic_sql::SqlRun<'_>) -> TextRunner {
    use ir::dynamic_sql::DynamicSqlSurfaceIr as Surface;
    match &run.source {
        // `EXECUTE IMMEDIATE FROM` a staged file.
        ir::dynamic_sql::RunSource::StagedFile => TextRunner::Statement,
        ir::dynamic_sql::RunSource::Text(text) => match text.surface {
            Surface::ExecuteImmediate
            | Surface::MssqlExecDynamic
            | Surface::Prepare
            | Surface::PsqlGexec
            | Surface::MssqlExecProcCall
            | Surface::CallProcCall => TextRunner::Statement,
            Surface::MssqlSpExecutesql
            | Surface::RoutineArgument
            | Surface::DblinkExec
            | Surface::JobStep
            | Surface::OwnSessionArgument => TextRunner::Routine,
        },
    }
}

/// Where the SQL text `run` runs: a staged file's, in the session.
pub(super) fn text_place(run: &ir::dynamic_sql::SqlRun<'_>) -> ir::dynamic_sql::RunPlace {
    match &run.source {
        ir::dynamic_sql::RunSource::StagedFile => ir::dynamic_sql::RunPlace::Session,
        ir::dynamic_sql::RunSource::Text(text) => text.place.clone(),
    }
}

/// What of the changes to the session that the SQL text `run` runs makes
/// lasts past its statement, in a dialect whose bodies keep `session`: by
/// what runs it, in the caller's session; none where it runs in another
/// session or on another server, in any dialect (a job step's command,
/// "executed by the SQL Server Agent service" (sp_add_jobstep); Database
/// Mail's query, "executed in a separate session" (sp_send_dbmail); text
/// run on a linked server).
pub(crate) fn text_session_kept(
    session: dialect::RunSession,
    run: &ir::dynamic_sql::SqlRun<'_>,
) -> dialect::SessionChangesKept {
    match text_place(run) {
        ir::dynamic_sql::RunPlace::Elsewhere => dialect::SessionChangesKept::Apart,
        ir::dynamic_sql::RunPlace::Session | ir::dynamic_sql::RunPlace::SessionDatabase(_) => {
            match text_runner(run) {
                TextRunner::Statement => session.statement_text,
                TextRunner::Routine => session.routine_text,
            }
        }
    }
}

/// The session SQL text a statement runs in the caller's session starts in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TextStart {
    /// The caller's, as it is where the statement runs.
    Caller,
    /// The caller's, in the database named.
    Database(IdentKey),
}
