// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The bodies that run with no call (triggers, tasks, events, rules): their
//! keys, and what a statement does to them ([`BodyStatement`]).

use crate::context_fold::hooks::{DefinitionEvents, RunsAt};
use crate::context_fold::in_force::{
    altered_routine, dropped_routines, AlterRead, RenamedTo, RoutineChange, RoutineName,
    RoutinePlace,
};
use crate::context_fold::text_effects::TextBody;
use crate::context_fold::touches::rights_leaves;
use crate::relations::effects::{procedure_rename, ProcedureRename};
use crate::relations::triggers::{
    mssql_trigger_events, mysql_trigger_events, mysql_trigger_rows, pg_trigger_events,
    pg_trigger_rows,
};
use crate::routines::routine_name;
use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// What kind of body runs with no call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BodyKind {
    Trigger,
    Rule,
    Task,
    Alert,
    Event,
}

impl BodyKind {
    /// Whether it runs in a session of its own, apart from the script's: a
    /// trigger or a rule runs in the statement's that fires it; a scheduled
    /// body where `scheduled` says so of its kind.
    pub fn runs_apart(self, scheduled: dialect::ScheduledBodies) -> bool {
        let session = match self {
            BodyKind::Trigger | BodyKind::Rule => return false,
            BodyKind::Task => scheduled.tasks,
            BodyKind::Alert => scheduled.alerts,
            BodyKind::Event => scheduled.events,
        };
        match session {
            dialect::ScheduledSession::OwnSession => true,
            dialect::ScheduledSession::NotStated => false,
        }
    }
}

/// Whether a body's or a routine's identity names one surely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Identity {
    /// Its schema is known, and its table's where its name is the table's.
    Complete,
    /// A part of it is not known.
    Partial,
}

/// A body that runs with no call as a statement names it: its kind, its
/// name, the table it is on, and, where the statement defines it, what it
/// runs at.
#[derive(Debug, Clone, PartialEq)]
pub struct BodyWritten {
    pub kind: BodyKind,
    pub name: facts::reasoning::TableIdentity,
    pub on: WrittenOn,
    pub runs_at: RunsAt,
    /// Where the statement places it among the triggers of its table that
    /// run at its writes ([`WrittenOrder`]).
    pub order: Option<WrittenOrder>,
}

/// A trigger written to activate right after or right before another of
/// its table, by the other's name (MySQL's `FOLLOWS` / `PRECEDES`).
#[derive(Debug, Clone, PartialEq)]
pub enum WrittenOrder {
    Follows(facts::reasoning::TableIdentity),
    Precedes(facts::reasoning::TableIdentity),
}

impl BodyWritten {
    /// The body, defined to run at `runs_at`.
    fn running_at(self, runs_at: RunsAt) -> Self {
        Self { runs_at, ..self }
    }
}

/// What a statement writes a body to be on.
#[derive(Debug, Clone, PartialEq)]
pub enum WrittenOn {
    Table(facts::reasoning::TableIdentity),
    /// T-SQL `ON DATABASE`; a PostgreSQL event trigger.
    Database,
    /// T-SQL `ON ALL SERVER`.
    Server,
    /// Nothing.
    Unwritten,
}

impl WrittenOn {
    /// The table it names, as written.
    pub fn table(&self) -> Option<facts::reasoning::TableIdentity> {
        match self {
            WrittenOn::Table(table) => Some(table.clone()),
            WrittenOn::Database | WrittenOn::Server | WrittenOn::Unwritten => None,
        }
    }
}

/// Whether a definition ends the body or the routine of its identity in
/// force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Replaces {
    /// `CREATE OR REPLACE`, `CREATE OR ALTER`, T-SQL `ALTER`.
    ThatInForce,
    /// Adds one: a plain `CREATE` fails where one stands.
    Nothing,
    /// `IF NOT EXISTS`: adds one where none stands, and where one does
    /// leaves it, failing in nothing.
    IfAbsent,
}

impl Replaces {
    /// What an `OR <word>` clause makes of a definition.
    fn of(or_clause: Option<&ast::AstOrClause>) -> Self {
        match or_clause.map(|clause| clause.word) {
            Some(ast::AstOrWord::Replace | ast::AstOrWord::Alter) => Self::ThatInForce,
            Some(ast::AstOrWord::Refresh) | None => Self::Nothing,
        }
    }

    /// What an `OR <word>` clause, and an `IF NOT EXISTS` written at
    /// `if_not_exists`, make of a definition.
    fn guarded(
        or_clause: Option<&ast::AstOrClause>,
        if_not_exists: Option<lexer::token::Span>,
    ) -> Self {
        match (Self::of(or_clause), if_not_exists) {
            (Self::Nothing, Some(_)) => Self::IfAbsent,
            (replaces @ (Self::ThatInForce | Self::Nothing | Self::IfAbsent), Some(_) | None) => {
                replaces
            }
        }
    }

    /// What a definition written with `verb` and `or_clause` makes of it.
    pub(super) fn defined(
        verb: ast::AstDefinitionVerb,
        or_clause: Option<&ast::AstOrClause>,
    ) -> Self {
        match verb {
            ast::AstDefinitionVerb::Alter | ast::AstDefinitionVerb::CreateOrAlter => {
                Self::ThatInForce
            }
            ast::AstDefinitionVerb::Create => Self::of(or_clause),
        }
    }
}

/// Whether a body runs from where it is defined.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Starts {
    Running,
    Stopped,
}

/// What a statement does to a body that runs with no call.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyChangeKind {
    /// It defines one that runs these routines.
    Define {
        runs: Vec<RoutinePlace>,
        starts: Starts,
        replaces: Replaces,
    },
    /// It gives one these routines to run.
    Rebody { runs: Vec<RoutinePlace> },
    /// It drops one; `if_exists`: one that is not there is no failure.
    Drop { if_exists: bool },
    /// It disables or suspends one.
    Stop,
    /// It enables or resumes one.
    Start,
    /// It names one `to`, on the table it is on.
    Rename { to: BodyRenamedTo },
}

/// The name a rename gives a body.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyRenamedTo {
    /// As written.
    Name(facts::reasoning::TableIdentity),
    /// The one the text of the variable written at these bytes writes
    /// (T-SQL `sp_rename` of a `newname` variable), read where a path runs
    /// the statement; one of several, or one not known, is not read.
    Value((u32, u32)),
    /// One not read (T-SQL `sp_rename` of a `newname` neither a literal nor
    /// a variable). A body renamed to a name not read runs on as it did,
    /// and no later statement names it.
    NotRead,
}

/// What a statement does to a body that runs with no call: one it names,
/// every stopped one of a kind, or one the paths cannot hold apart that it
/// may put in force: one that may run any routine, or one SQL text puts in
/// force that runs `routines` (by their places), of `kind`, in a session of
/// its own where `apart`, on the table `on` names as the text writes it, at
/// what `runs_at` says.
#[derive(Debug, Clone)]
pub enum BodyChange {
    Named(BodyWritten, BodyChangeKind),
    StartAll(BodyKind),
    Unkeyed(Unkeyed),
    InText {
        routines: Vec<RoutinePlace>,
        apart: bool,
        kind: BodyKind,
        on: Option<facts::reasoning::TableIdentity>,
        runs_at: RunsAt,
    },
}

impl BodyChange {}

/// What a body in force that the paths cannot hold apart, and that may run
/// any routine, may change, not known after every statement from where it
/// is put in force on; each holds what the one before it does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unkeyed {
    /// No such body.
    #[default]
    None,
    /// The objects any routine may change: a body that runs in a session
    /// of its own.
    Objects,
    /// What any routine may change.
    Routines,
}

/// Where the routines a definition runs come from, before every routine of
/// the script is known.
#[derive(Debug, Clone)]
pub enum BodyRuns {
    /// The body the statement holds: the routine it creates.
    Held,
    /// The function the statement names (PostgreSQL `EXECUTE FUNCTION`),
    /// by the last part of its name, written at the span.
    Named(IdentKey, lexer::token::Span),
}

/// What a statement does to the bodies that run with no call, read before
/// the routines are known: each change, the routines a definition runs
/// still to be found, and the body a statement runs now (`EXECUTE TASK`).
#[derive(Debug, Clone, Default)]
pub struct BodyStatement {
    pub(super) changes: Vec<(BodyWritten, BodyChangeRead)>,
    pub(super) start_all: Option<BodyKind>,
    pub(super) executes: Option<(BodyKind, IdentKey)>,
    /// What it does to the procedures and functions in force, but for a
    /// definition: a `DROP`, a rename.
    pub(super) routines: Option<RoutineChange>,
    /// What it waits for, where it is a Snowflake `AWAIT`.
    pub(super) awaits: Option<ast::AstAwaitTarget>,
}

/// A [`BodyChangeKind`] as the statement is read.
#[derive(Debug, Clone)]
pub enum BodyChangeRead {
    Define(BodyRuns, Starts, Replaces),
    Rebody,
    Drop { if_exists: bool },
    Stop,
    Start,
    Rename(BodyRenamedTo),
}

/// The triggers a statement enables or disables all of ([`table_trigger_states`]).
#[derive(Debug, Clone, PartialEq)]
pub enum TriggerScope {
    /// Those on the table, as written.
    Table(facts::reasoning::TableIdentity),
    /// The T-SQL `ON DATABASE` triggers of the session's database.
    Database,
    /// The T-SQL `ON ALL SERVER` triggers.
    Server,
}

/// Whether `action` lets a trigger run: one enabled for replication only may.
fn turns_on(action: ast::PgAlterTableTriggerStateAction) -> bool {
    match action {
        ast::PgAlterTableTriggerStateAction::Disable => false,
        ast::PgAlterTableTriggerStateAction::Enable
        | ast::PgAlterTableTriggerStateAction::EnableAlways
        | ast::PgAlterTableTriggerStateAction::EnableReplica => true,
    }
}

/// The triggers `stmt`, a statement of `sql`, enables or disables all of,
/// and whether it enables them: `ALTER TABLE … ENABLE | DISABLE TRIGGER ALL
/// | USER`, T-SQL `ENABLE | DISABLE TRIGGER ALL ON <table> | DATABASE | ALL
/// SERVER` ("ALL: Indicates that all triggers defined at the scope of the
/// ON clause are disabled").
pub(super) fn table_trigger_states(stmt: &ast::AstStmt, sql: &str) -> Vec<(TriggerScope, bool)> {
    let of_table =
        |table: lexer::Span, action, target: &ast::PgAlterTableTriggerStateTarget| match target {
            ast::PgAlterTableTriggerStateTarget::All
            | ast::PgAlterTableTriggerStateTarget::User => {
                let scope = written_identity(sql, table).map(TriggerScope::Table)?;
                Some((scope, turns_on(action)))
            }
            ast::PgAlterTableTriggerStateTarget::Named(_) => None,
        };
    let one = match stmt.trigger_switch() {
        Some(ast::AstTriggerSwitch::Mssql(switch)) => {
            let enables = match switch.action {
                ast::MssqlTriggerStateAction::Enable => true,
                ast::MssqlTriggerStateAction::Disable => false,
            };
            let scope = match (&switch.triggers, &switch.scope) {
                (ast::MssqlTriggerList::Named(_), _) => None,
                (ast::MssqlTriggerList::All, ast::MssqlTriggerScope::Object(on)) => {
                    written_identity(sql, on.span).map(TriggerScope::Table)
                }
                (ast::MssqlTriggerList::All, ast::MssqlTriggerScope::Database) => {
                    Some(TriggerScope::Database)
                }
                (ast::MssqlTriggerList::All, ast::MssqlTriggerScope::AllServer) => {
                    Some(TriggerScope::Server)
                }
            };
            scope.map(|scope| (scope, enables))
        }
        Some(ast::AstTriggerSwitch::Postgres(switch)) => {
            of_table(switch.table_name, switch.action, &switch.target)
        }
        None => {
            let Some(alter) = stmt.altered_table() else {
                return Vec::new();
            };
            let states = alter.trigger_states();
            return states
                .filter_map(|(action, target)| of_table(alter.name.span, action, target))
                .collect();
        }
    };
    one.into_iter().collect()
}

/// The name T-SQL's `sp_rename` gives an object, its `newname` `text`: one
/// part, the object's own name; `sp_rename` changes no schema.
pub fn sp_renamed_to(text: &str) -> RoutineName {
    RoutineName {
        database: None,
        schema: None,
        name: IdentKey::new_as(text, crate::dialect::NameKind::Relation),
    }
}

/// The name `span` of `sql` writes, each part normalized.
fn written_identity(
    sql: &str,
    span: lexer::token::Span,
) -> Option<facts::reasoning::TableIdentity> {
    let written = ir::utils::slice_span(sql, span)?.trim();
    let parts = ir::lower_ddl::split_qualified(written);
    let (name, qualifiers) = parts.split_last()?;
    let mut qualifiers = qualifiers.iter().rev().map(String::as_str);
    let schema = qualifiers.next();
    let database = qualifiers.next();
    Some(facts::reasoning::TableIdentity::from_components(
        database, schema, name,
    ))
}

impl BodyStatement {
    /// The span of the name of the function a trigger the statement
    /// creates runs (PostgreSQL `EXECUTE FUNCTION`).
    pub(super) fn bound_function(&self) -> Option<lexer::token::Span> {
        self.changes.iter().find_map(|(_, read)| match read {
            BodyChangeRead::Define(BodyRuns::Named(_, at), ..) => Some(*at),
            BodyChangeRead::Define(BodyRuns::Held, ..)
            | BodyChangeRead::Rebody
            | BodyChangeRead::Drop { .. }
            | BodyChangeRead::Stop
            | BodyChangeRead::Start
            | BodyChangeRead::Rename(_) => None,
        })
    }

    /// The bodies it may put in force: each it creates, replaces or starts,
    /// and every one of a kind it starts; a body whose action it holds runs
    /// the routine at `held` among the text's,
    /// and, where its text's fold read none, any routine. A function named
    /// through `unknown`, text the run does not know, may be any routine.
    pub(super) fn in_force(
        &self,
        unknown: &[lexer::token::Span],
        held: Option<usize>,
    ) -> Vec<TextBody> {
        let mut out: Vec<TextBody> = self
            .changes
            .iter()
            .filter_map(|(written, change)| match change {
                BodyChangeRead::Define(BodyRuns::Held, ..) | BodyChangeRead::Rebody => {
                    Some(match held {
                        Some(at) => TextBody::Held(
                            written.kind,
                            at,
                            written.on.table(),
                            written.runs_at.clone(),
                        ),
                        None => TextBody::Computed(written.kind),
                    })
                }
                BodyChangeRead::Define(BodyRuns::Named(function, at), ..) => {
                    match unknown.iter().any(|hole| hole.overlaps(*at)) {
                        true => Some(TextBody::Computed(written.kind)),
                        false => Some(TextBody::Named(
                            written.kind,
                            function.clone(),
                            written.on.table(),
                            written.runs_at.clone(),
                        )),
                    }
                }
                BodyChangeRead::Start => Some(TextBody::Started(written.kind)),
                BodyChangeRead::Drop { .. } | BodyChangeRead::Stop | BodyChangeRead::Rename(_) => {
                    None
                }
            })
            .collect();
        out.extend(self.start_all.map(TextBody::Started));
        out
    }

    /// Whether it creates or gives a body whose action it holds.
    pub(super) fn holds_action(&self) -> bool {
        self.changes.iter().any(|(_, change)| match change {
            BodyChangeRead::Define(BodyRuns::Held, ..) | BodyChangeRead::Rebody => true,
            BodyChangeRead::Define(BodyRuns::Named(..), ..)
            | BodyChangeRead::Drop { .. }
            | BodyChangeRead::Stop
            | BodyChangeRead::Start
            | BodyChangeRead::Rename(_) => false,
        })
    }

    /// What `stmt` of `sql` does to the triggers, rules, tasks, alerts and
    /// events in force. A call of a routine of `dialect`'s own that resumes
    /// a task and the tasks that depend on it
    /// ([`dialect::Dialect::task_resuming_routines`]) starts every stopped
    /// task: which depend on it is not read here.
    pub(super) fn of(
        stmt: &ast::AstStmt,
        sql: &str,
        synonyms: &ir::dynamic_sql::ScriptSynonyms,
        dialect: &dyn dialect::Dialect,
    ) -> Self {
        let mut out = Self::written(stmt, sql, dialect);
        let resumes = ir::dynamic_sql::routine_calls(stmt, sql, synonyms, dialect)
            .iter()
            .any(|call| match routine_name(call.name, sql).as_slice() {
                [routine] => dialect
                    .task_resuming_routines()
                    .iter()
                    .any(|known| routine.as_str().eq_ignore_ascii_case(known)),
                [] | [_, _, ..] => false,
            });
        if resumes {
            out.start_all = Some(BodyKind::Task);
        }
        out
    }

    /// What `stmt` of `sql`, by its own syntax, does to the triggers, rules,
    /// tasks, alerts and events in force. Disabling every trigger of a table
    /// leaves them in force: which are that table's is not read here.
    fn written(stmt: &ast::AstStmt, sql: &str, dialect: &dyn dialect::Dialect) -> Self {
        let named = |kind, name: lexer::token::Span, table: Option<lexer::token::Span>| {
            Some(BodyWritten {
                kind,
                name: written_identity(sql, name)?,
                on: match table {
                    Some(table) => WrittenOn::Table(written_identity(sql, table)?),
                    None => WrittenOn::Unwritten,
                },
                runs_at: RunsAt::NotWritten,
                order: None,
            })
        };
        // A trigger of a database or the server (T-SQL), else on a table.
        let mssql = |name: lexer::token::Span,
                     scope: Option<ast::MssqlDdlTriggerScope>,
                     table: Option<lexer::token::Span>| {
            match scope {
                Some(scope) => Some(BodyWritten {
                    kind: BodyKind::Trigger,
                    name: written_identity(sql, name)?,
                    on: match scope {
                        ast::MssqlDdlTriggerScope::Database => WrittenOn::Database,
                        ast::MssqlDdlTriggerScope::AllServer => WrittenOn::Server,
                    },
                    runs_at: RunsAt::NotWritten,
                    order: None,
                }),
                None => named(BodyKind::Trigger, name, table),
            }
        };
        let one = |written: Option<BodyWritten>, change: BodyChangeRead| Self {
            changes: written.into_iter().map(|w| (w, change.clone())).collect(),
            ..Self::default()
        };
        let many = |written: Vec<BodyWritten>, change: BodyChangeRead| Self {
            changes: written.into_iter().map(|w| (w, change.clone())).collect(),
            ..Self::default()
        };
        let running = |replaces| BodyChangeRead::Define(BodyRuns::Held, Starts::Running, replaces);
        // A trigger on a table of `hook`, at `events`, run for each row and
        // before it as `(per_row, sets_row)` says, at `timing`.
        let at_writes =
            |hook, events, update_of, (per_row, sets_row): (bool, bool), timing| RunsAt::Writes {
                hook,
                events,
                update_of,
                per_row,
                sets_row,
                timing,
            };
        match stmt {
            ast::AstStmt::CreateMysqlTrigger(s) => one(
                named(BodyKind::Trigger, s.name_span, Some(s.target_table_span)).map(|written| {
                    let order = s.order.and_then(|order| {
                        let other = written_identity(sql, order.other_span)?;
                        Some(match order.kind {
                            ast::AstTriggerOrderKind::Follows => WrittenOrder::Follows(other),
                            ast::AstTriggerOrderKind::Precedes => WrittenOrder::Precedes(other),
                        })
                    });
                    BodyWritten {
                        order,
                        ..written.running_at(at_writes(
                            crate::catalog::Hook::Trigger,
                            mysql_trigger_events(s),
                            Vec::new(),
                            mysql_trigger_rows(s),
                            crate::relations::triggers::mysql_trigger_timing(s),
                        ))
                    }
                }),
                running(Replaces::guarded(None, s.if_not_exists_span)),
            ),
            ast::AstStmt::CreateMssqlTrigger(s) => one(
                mssql(s.name_span, s.ddl_scope, Some(s.target_span)).map(|written| {
                    written.running_at(match s.ddl_scope {
                        Some(_) => RunsAt::Definitions(DefinitionEvents::of_mssql(s, sql)),
                        None => at_writes(
                            crate::catalog::Hook::Trigger,
                            mssql_trigger_events(s),
                            Vec::new(),
                            (false, false),
                            crate::relations::triggers::mssql_trigger_timing(s),
                        ),
                    })
                }),
                running(Replaces::defined(s.verb, s.or_clause.as_ref())),
            ),
            ast::AstStmt::CreatePgTrigger(s) => {
                let function = routine_name(s.function_name, sql).pop();
                let (events, update_of) = pg_trigger_events(s, sql);
                match function {
                    Some(function) => one(
                        named(BodyKind::Trigger, s.trigger_name, Some(s.table_name)).map(
                            |written| {
                                written.running_at(at_writes(
                                    crate::catalog::Hook::Trigger,
                                    events,
                                    update_of,
                                    pg_trigger_rows(s),
                                    crate::relations::triggers::pg_trigger_timing(s),
                                ))
                            },
                        ),
                        BodyChangeRead::Define(
                            BodyRuns::Named(function, s.function_name),
                            Starts::Running,
                            Replaces::of(s.or_clause.as_ref()),
                        ),
                    ),
                    None => Self::default(),
                }
            }
            // A PostgreSQL event trigger's name is the database's.
            ast::AstStmt::PgCreateEventTrigger(s) => {
                let function = routine_name(s.function_name, sql).pop();
                let written = written_identity(sql, s.name).map(|name| BodyWritten {
                    kind: BodyKind::Trigger,
                    name,
                    on: WrittenOn::Database,
                    runs_at: RunsAt::Definitions(DefinitionEvents::of_pg(s, sql)),
                    order: None,
                });
                match function {
                    Some(function) => one(
                        written,
                        BodyChangeRead::Define(
                            BodyRuns::Named(function, s.function_name),
                            Starts::Running,
                            Replaces::Nothing,
                        ),
                    ),
                    None => Self::default(),
                }
            }
            // A rule rewrites any write into its table.
            ast::AstStmt::PgCreateRule(s) => one(
                named(BodyKind::Rule, s.rule_name, Some(s.table_name)).map(|written| {
                    written.running_at(at_writes(
                        crate::catalog::Hook::Rule,
                        crate::catalog::WriteEvents::ANY,
                        Vec::new(),
                        (false, false),
                        crate::catalog::HookTiming::Before,
                    ))
                }),
                running(Replaces::of(s.or_clause.as_ref())),
            ),
            ast::AstStmt::CreateTask(s) => one(
                named(BodyKind::Task, s.name_span, None),
                running(Replaces::guarded(
                    s.or_clause.as_ref(),
                    s.if_not_exists_span,
                )),
            ),
            ast::AstStmt::CreateAlert(s) => one(
                named(BodyKind::Alert, s.name_span, None),
                running(Replaces::guarded(
                    s.or_clause.as_ref(),
                    s.if_not_exists_span,
                )),
            ),
            ast::AstStmt::CreateEvent(s) => one(
                named(BodyKind::Event, s.name_span, None),
                BodyChangeRead::Define(
                    BodyRuns::Held,
                    match s.enable_state {
                        ast::EventEnableState::Enable | ast::EventEnableState::DisableOnSlave => {
                            Starts::Running
                        }
                        ast::EventEnableState::Disable => Starts::Stopped,
                    },
                    Replaces::guarded(None, s.if_not_exists_span),
                ),
            ),
            ast::AstStmt::AlterTask(s) => {
                let written = named(BodyKind::Task, s.name_span, None);
                match &s.action.kind {
                    ast::AstAlterTaskActionKind::Resume { .. } => {
                        one(written, BodyChangeRead::Start)
                    }
                    ast::AstAlterTaskActionKind::Suspend { .. } => {
                        one(written, BodyChangeRead::Stop)
                    }
                    ast::AstAlterTaskActionKind::ModifyAs { .. } => {
                        one(written, BodyChangeRead::Rebody)
                    }
                    ast::AstAlterTaskActionKind::AddAfter { .. }
                    | ast::AstAlterTaskActionKind::RemoveAfter { .. }
                    | ast::AstAlterTaskActionKind::Set { .. }
                    | ast::AstAlterTaskActionKind::SetTag { .. }
                    | ast::AstAlterTaskActionKind::SetFinalize { .. }
                    | ast::AstAlterTaskActionKind::Unset { .. }
                    | ast::AstAlterTaskActionKind::UnsetTag { .. }
                    | ast::AstAlterTaskActionKind::UnsetFinalize { .. }
                    | ast::AstAlterTaskActionKind::ModifyWhen { .. }
                    | ast::AstAlterTaskActionKind::RemoveWhen { .. }
                    | ast::AstAlterTaskActionKind::Unknown { .. } => Self::default(),
                }
            }
            ast::AstStmt::AlterAlert(s) => {
                let written = named(BodyKind::Alert, s.name_span, None);
                match &s.action.kind {
                    ast::AstAlterAlertActionKind::Resume { .. } => {
                        one(written, BodyChangeRead::Start)
                    }
                    ast::AstAlterAlertActionKind::Suspend { .. } => {
                        one(written, BodyChangeRead::Stop)
                    }
                    ast::AstAlterAlertActionKind::ModifyAction { .. } => {
                        one(written, BodyChangeRead::Rebody)
                    }
                    ast::AstAlterAlertActionKind::Set { .. }
                    | ast::AstAlterAlertActionKind::Unset { .. }
                    | ast::AstAlterAlertActionKind::ModifyCondition { .. } => Self::default(),
                }
            }
            ast::AstStmt::AlterEvent(s) => {
                let written = named(BodyKind::Event, s.name_span, None);
                let mut changes = Vec::new();
                if s.body_stmt.is_some() {
                    changes.extend(written.clone().map(|w| (w, BodyChangeRead::Rebody)));
                }
                let state = s.enable_state.map(|state| match state {
                    ast::EventEnableState::Enable | ast::EventEnableState::DisableOnSlave => {
                        BodyChangeRead::Start
                    }
                    ast::EventEnableState::Disable => BodyChangeRead::Stop,
                });
                if let Some(state) = state {
                    changes.extend(written.map(|w| (w, state)));
                }
                Self {
                    changes,
                    ..Self::default()
                }
            }
            ast::AstStmt::DropTask(s) => one(
                named(BodyKind::Task, s.name_span, None),
                BodyChangeRead::Drop {
                    if_exists: s.if_exists_span.is_some(),
                },
            ),
            // `ALTER TRIGGER name ON table RENAME TO new_name`.
            ast::AstStmt::AlterPgTrigger(s) => match &s.action {
                ast::PgAlterTriggerAction::RenameTo { new_name, .. } => {
                    match written_identity(sql, *new_name) {
                        Some(to) => one(
                            named(BodyKind::Trigger, s.trigger_name, Some(s.table_name)),
                            BodyChangeRead::Rename(BodyRenamedTo::Name(to)),
                        ),
                        None => Self::default(),
                    }
                }
                ast::PgAlterTriggerAction::DependsOnExtension { .. } => Self::default(),
            },
            ast::AstStmt::PgAlterEventTrigger(s) => {
                let trigger = mssql(s.name, Some(ast::MssqlDdlTriggerScope::Database), None);
                match s.action {
                    ast::AstPgEventTriggerAction::State(action) => match turns_on(action) {
                        true => one(trigger, BodyChangeRead::Start),
                        false => one(trigger, BodyChangeRead::Stop),
                    },
                    ast::AstPgEventTriggerAction::RenameTo { name } => {
                        match written_identity(sql, name) {
                            Some(to) => {
                                one(trigger, BodyChangeRead::Rename(BodyRenamedTo::Name(to)))
                            }
                            None => Self::default(),
                        }
                    }
                    ast::AstPgEventTriggerAction::OwnerTo { .. } => Self::default(),
                }
            }
            // Each trigger, on the table `ON` names, or of the database or
            // the server it names.
            ast::AstStmt::DropTrigger(s) => {
                let (table, scope) = match s.on {
                    None if s.event => (None, Some(ast::MssqlDdlTriggerScope::Database)),
                    Some(ast::AstTriggerOn::Table(table)) => (Some(table), None),
                    Some(ast::AstTriggerOn::Database) => {
                        (None, Some(ast::MssqlDdlTriggerScope::Database))
                    }
                    Some(ast::AstTriggerOn::AllServer) => {
                        (None, Some(ast::MssqlDdlTriggerScope::AllServer))
                    }
                    None => (None, None),
                };
                many(
                    s.trigger_names
                        .iter()
                        .filter_map(|name| mssql(*name, scope, table))
                        .collect(),
                    BodyChangeRead::Drop {
                        if_exists: s.if_exists,
                    },
                )
            }
            ast::AstStmt::PgDropRule(s) => one(
                named(BodyKind::Rule, s.rule_name, Some(s.table_name)),
                BodyChangeRead::Drop {
                    if_exists: s.if_exists,
                },
            ),
            ast::AstStmt::Drop(s) => {
                let kind = match s.object_kind {
                    ast::AstObjectKind::Trigger => Some(BodyKind::Trigger),
                    ast::AstObjectKind::Task => Some(BodyKind::Task),
                    ast::AstObjectKind::Alert => Some(BodyKind::Alert),
                    ast::AstObjectKind::Rule => Some(BodyKind::Rule),
                    ast::AstObjectKind::Table
                    | ast::AstObjectKind::View
                    | ast::AstObjectKind::MaterializedView
                    | ast::AstObjectKind::DynamicTable
                    | ast::AstObjectKind::ExternalTable
                    | ast::AstObjectKind::IcebergTable
                    | ast::AstObjectKind::HybridTable
                    | ast::AstObjectKind::Schema
                    | ast::AstObjectKind::Database
                    | ast::AstObjectKind::Warehouse
                    | ast::AstObjectKind::User
                    | ast::AstObjectKind::Role
                    | ast::AstObjectKind::Share
                    | ast::AstObjectKind::Application
                    | ast::AstObjectKind::ApplicationPackage
                    | ast::AstObjectKind::Account
                    | ast::AstObjectKind::Integration
                    | ast::AstObjectKind::ResourceMonitor
                    | ast::AstObjectKind::ComputePool
                    | ast::AstObjectKind::ExternalVolume
                    | ast::AstObjectKind::IamRole
                    | ast::AstObjectKind::SchemaObject
                    | ast::AstObjectKind::Connection
                    | ast::AstObjectKind::FailoverGroup
                    | ast::AstObjectKind::ReplicationGroup
                    | ast::AstObjectKind::Stage
                    | ast::AstObjectKind::FileFormat
                    | ast::AstObjectKind::Function
                    | ast::AstObjectKind::Procedure
                    | ast::AstObjectKind::Routine
                    | ast::AstObjectKind::DataMetricFunction
                    | ast::AstObjectKind::Sequence
                    | ast::AstObjectKind::Synonym
                    | ast::AstObjectKind::Stream
                    | ast::AstObjectKind::Pipe
                    | ast::AstObjectKind::Tag
                    | ast::AstObjectKind::Secret
                    | ast::AstObjectKind::Service
                    | ast::AstObjectKind::Streamlit
                    | ast::AstObjectKind::NetworkRule
                    | ast::AstObjectKind::SemanticView
                    | ast::AstObjectKind::MaskingPolicy
                    | ast::AstObjectKind::RowAccessPolicy
                    | ast::AstObjectKind::AggregationPolicy
                    | ast::AstObjectKind::AuthenticationPolicy
                    | ast::AstObjectKind::PasswordPolicy
                    | ast::AstObjectKind::NetworkPolicy
                    | ast::AstObjectKind::SessionPolicy
                    | ast::AstObjectKind::ProjectionPolicy
                    | ast::AstObjectKind::Catalog
                    | ast::AstObjectKind::Volume
                    | ast::AstObjectKind::ExternalLocation
                    | ast::AstObjectKind::StorageCredential
                    | ast::AstObjectKind::ServiceCredential
                    | ast::AstObjectKind::Metastore
                    | ast::AstObjectKind::Listing
                    | ast::AstObjectKind::Notebook
                    | ast::AstObjectKind::Workspace
                    | ast::AstObjectKind::Agent
                    | ast::AstObjectKind::CortexExtension
                    | ast::AstObjectKind::CortexSearchService
                    | ast::AstObjectKind::Dataset
                    | ast::AstObjectKind::DbtProject
                    | ast::AstObjectKind::DcmProject
                    | ast::AstObjectKind::EventTable
                    | ast::AstObjectKind::Experiment
                    | ast::AstObjectKind::Gateway
                    | ast::AstObjectKind::GitRepository
                    | ast::AstObjectKind::ImageRepository
                    | ast::AstObjectKind::InteractiveTable
                    | ast::AstObjectKind::JoinPolicy
                    | ast::AstObjectKind::MaintenancePolicy
                    | ast::AstObjectKind::McpServer
                    | ast::AstObjectKind::ExternalMcpServer
                    | ast::AstObjectKind::Model
                    | ast::AstObjectKind::ModelMonitor
                    | ast::AstObjectKind::OnlineFeatureTable
                    | ast::AstObjectKind::PackagesPolicy
                    | ast::AstObjectKind::PrivacyPolicy
                    | ast::AstObjectKind::RestrictedSessionScope
                    | ast::AstObjectKind::Snapshot
                    | ast::AstObjectKind::ClassInstance
                    | ast::AstObjectKind::SnapshotPolicy
                    | ast::AstObjectKind::SnapshotSet
                    | ast::AstObjectKind::StorageLifecyclePolicy
                    | ast::AstObjectKind::ApplicationService
                    | ast::AstObjectKind::ArtifactRepository
                    | ast::AstObjectKind::Contact
                    | ast::AstObjectKind::OrganizationProfile
                    | ast::AstObjectKind::TableFunction
                    | ast::AstObjectKind::ManagedAccount
                    | ast::AstObjectKind::SecurityIntegration
                    | ast::AstObjectKind::CatalogIntegration
                    | ast::AstObjectKind::Index
                    | ast::AstObjectKind::Type
                    | ast::AstObjectKind::Domain
                    | ast::AstObjectKind::Extension
                    | ast::AstObjectKind::Statistics
                    | ast::AstObjectKind::Publication
                    | ast::AstObjectKind::Subscription
                    | ast::AstObjectKind::Tablespace
                    | ast::AstObjectKind::Variable
                    | ast::AstObjectKind::Column
                    | ast::AstObjectKind::ExternalMetadata
                    | ast::AstObjectKind::StreamingTable
                    | ast::AstObjectKind::ForeignCatalog
                    | ast::AstObjectKind::ForeignSchema
                    | ast::AstObjectKind::ForeignTable
                    | ast::AstObjectKind::ModelService
                    | ast::AstObjectKind::ModelProviderService
                    | ast::AstObjectKind::McpService
                    | ast::AstObjectKind::AgentService
                    | ast::AstObjectKind::Skill
                    | ast::AstObjectKind::Provider
                    | ast::AstObjectKind::Recipient
                    | ast::AstObjectKind::Credential
                    | ast::AstObjectKind::Other { .. } => None,
                };
                match (kind, &s.target_name) {
                    (Some(kind), Some(target)) => one(
                        named(kind, target.span, None),
                        BodyChangeRead::Drop {
                            if_exists: s.if_exists_span.is_some(),
                        },
                    ),
                    (Some(_) | None, None) | (None, Some(_)) => Self {
                        routines: dropped_routines(s, sql, dialect),
                        ..Self::default()
                    },
                }
            }
            ast::AstStmt::MssqlTriggerState(s) => {
                let (table, scope) = match &s.scope {
                    ast::MssqlTriggerScope::Object(on) => (Some(on.span), None),
                    ast::MssqlTriggerScope::Database => {
                        (None, Some(ast::MssqlDdlTriggerScope::Database))
                    }
                    ast::MssqlTriggerScope::AllServer => {
                        (None, Some(ast::MssqlDdlTriggerScope::AllServer))
                    }
                };
                let named_list = match &s.triggers {
                    ast::MssqlTriggerList::All => None,
                    ast::MssqlTriggerList::Named(triggers) => Some(
                        triggers
                            .iter()
                            .filter_map(|trigger| mssql(trigger.span, scope, table))
                            .collect::<Vec<_>>(),
                    ),
                };
                // Every trigger of a table: [`table_trigger_states`].
                match (s.action, named_list, table) {
                    (ast::MssqlTriggerStateAction::Enable, Some(list), _) => {
                        many(list, BodyChangeRead::Start)
                    }
                    (ast::MssqlTriggerStateAction::Enable, None, None) => Self {
                        start_all: Some(BodyKind::Trigger),
                        ..Self::default()
                    },
                    (ast::MssqlTriggerStateAction::Disable, Some(list), _) => {
                        many(list, BodyChangeRead::Stop)
                    }
                    (ast::MssqlTriggerStateAction::Disable, None, None)
                    | (
                        ast::MssqlTriggerStateAction::Enable
                        | ast::MssqlTriggerStateAction::Disable,
                        None,
                        Some(_),
                    ) => Self::default(),
                }
            }
            ast::AstStmt::AlterTable(s) => Self {
                changes: s
                    .trigger_states()
                    .flat_map(|(action, target)| {
                        let change = match turns_on(action) {
                            true => BodyChangeRead::Start,
                            false => BodyChangeRead::Stop,
                        };
                        let names = match target {
                            ast::PgAlterTableTriggerStateTarget::Named(names) => names.as_slice(),
                            // Every trigger of the table: [`table_trigger_states`].
                            ast::PgAlterTableTriggerStateTarget::All
                            | ast::PgAlterTableTriggerStateTarget::User => &[],
                        };
                        let table = Some(s.name.span);
                        names
                            .iter()
                            .filter_map(move |name| named(BodyKind::Trigger, *name, table))
                            .map(move |written| (written, change.clone()))
                            .collect::<Vec<_>>()
                    })
                    .collect(),
                ..Self::default()
            },
            ast::AstStmt::PgAlterTableTriggerState(s) => {
                let change = match turns_on(s.action) {
                    true => BodyChangeRead::Start,
                    false => BodyChangeRead::Stop,
                };
                match &s.target {
                    ast::PgAlterTableTriggerStateTarget::Named(names) => many(
                        names
                            .iter()
                            .filter_map(|name| named(BodyKind::Trigger, *name, Some(s.table_name)))
                            .collect(),
                        change,
                    ),
                    // Every trigger of the table: [`table_trigger_states`].
                    ast::PgAlterTableTriggerStateTarget::All
                    | ast::PgAlterTableTriggerStateTarget::User => Self::default(),
                }
            }
            ast::AstStmt::ExecuteTask(s) => Self {
                executes: written_identity(sql, s.name).map(|name| (BodyKind::Task, name.name)),
                ..Self::default()
            },
            // `sp_rename` with no type, or `OBJECT`, renames whatever object
            // the name names: a procedure, a function or a trigger among
            // them, which stays in its schema ("Renaming a stored procedure,
            // function, view, or trigger will not change the name of the
            // corresponding object in the definition column of the
            // sys.sql_modules catalog view").
            // A trigger renamed to a `newname` not read runs on, named by no
            // later statement.
            ast::AstStmt::MssqlExec(s) => Self {
                changes: {
                    let identity =
                        |from: &crate::ir::ddl_plan::DdlTarget, name: &str| {
                            facts::reasoning::TableIdentity {
                                database: from.db.as_deref().map(|s| {
                                    IdentKey::new_as(s, crate::dialect::NameKind::Relation)
                                }),
                                schema: from.schema.as_deref().map(|s| {
                                    IdentKey::new_as(s, crate::dialect::NameKind::Relation)
                                }),
                                name: IdentKey::new_as(name, crate::dialect::NameKind::Relation),
                            }
                        };
                    let trigger = |from: &crate::ir::ddl_plan::DdlTarget| BodyWritten {
                        kind: BodyKind::Trigger,
                        name: identity(from, &from.name),
                        on: WrittenOn::Unwritten,
                        runs_at: RunsAt::NotWritten,
                        order: None,
                    };
                    match procedure_rename(s, sql) {
                        Some(ProcedureRename::Table { from, to }) => vec![(
                            trigger(&from),
                            BodyChangeRead::Rename(BodyRenamedTo::Name(identity(&from, &to.name))),
                        )],
                        Some(ProcedureRename::Unread { tables, newname }) => {
                            let to = newname.map_or(BodyRenamedTo::NotRead, |span| {
                                BodyRenamedTo::Value((span.start, span.end))
                            });
                            tables
                                .first()
                                .map(|from| (trigger(from), BodyChangeRead::Rename(to)))
                                .into_iter()
                                .collect()
                        }
                        Some(ProcedureRename::Column { .. }) | None => Vec::new(),
                    }
                },
                routines: procedure_rename(s, sql).and_then(|rename| match rename {
                    ProcedureRename::Table { from, to } => Some(RoutineChange::Rename {
                        from: facts::reasoning::TableIdentity {
                            database: from
                                .db
                                .as_deref()
                                .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
                            schema: from
                                .schema
                                .as_deref()
                                .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
                            name: IdentKey::new_as(&from.name, crate::dialect::NameKind::Relation),
                        },
                        signature: None,
                        signature_read: true,
                        to: RenamedTo::Name(sp_renamed_to(&to.name)),
                    }),
                    // Named, it moves to the name a variable's text, read
                    // where a path runs it, writes, else to a name not read;
                    // not, it moves none the run knows by name.
                    ProcedureRename::Unread { tables, newname } => Some(match tables.first() {
                        Some(from) => RoutineChange::Rename {
                            from: facts::reasoning::TableIdentity {
                                database: from.db.as_deref().map(|s| {
                                    IdentKey::new_as(s, crate::dialect::NameKind::Relation)
                                }),
                                schema: from.schema.as_deref().map(|s| {
                                    IdentKey::new_as(s, crate::dialect::NameKind::Relation)
                                }),
                                name: IdentKey::new_as(
                                    &from.name,
                                    crate::dialect::NameKind::Relation,
                                ),
                            },
                            signature: None,
                            signature_read: true,
                            to: newname.map_or(RenamedTo::NotRead, |span| {
                                RenamedTo::Value((span.start, span.end))
                            }),
                        },
                        None => RoutineChange::MoveAny,
                    }),
                    ProcedureRename::Column { .. } => None,
                }),
                ..Self::default()
            },
            ast::AstStmt::AlterProcedure(s) => {
                use ast::AstAlterProcedureActionKind as Kind;
                let to = match &s.action.kind {
                    Kind::RenameTo { new_name_span, .. } => Some(AlterRead::Name(*new_name_span)),
                    Kind::SetSchema { name_span, .. } => Some(AlterRead::Schema(*name_span)),
                    Kind::ExecuteAs { mode, .. } => Some(AlterRead::Rights(rights_leaves(
                        Some(crate::statement_runs::mode_rights(mode)),
                        dialect,
                    ))),
                    Kind::SetSecure { .. }
                    | Kind::UnsetSecure { .. }
                    | Kind::SetProperties { .. }
                    | Kind::UnsetComment { .. }
                    | Kind::SetTag { .. }
                    | Kind::UnsetTag { .. }
                    | Kind::OwnerTo { .. }
                    | Kind::Characteristics(_)
                    | Kind::DependsOnExtension { .. }
                    | Kind::Unknown { .. } => None,
                };
                Self {
                    routines: to.and_then(|to| {
                        altered_routine(
                            s.name_span,
                            s.signature_span,
                            s.params.as_deref(),
                            to,
                            sql,
                            dialect,
                        )
                    }),
                    ..Self::default()
                }
            }
            ast::AstStmt::AlterFunction(s) => {
                use ast::AstAlterFunctionActionKind as Kind;
                let to = match &s.action.kind {
                    Kind::RenameTo { new_name_span, .. } => Some(AlterRead::Name(*new_name_span)),
                    Kind::SetSchema { name_span, .. } => Some(AlterRead::Schema(*name_span)),
                    Kind::SetSecure { .. }
                    | Kind::UnsetSecure { .. }
                    | Kind::SetProperties { .. }
                    | Kind::UnsetProperties { .. }
                    | Kind::SetTag { .. }
                    | Kind::UnsetTag { .. }
                    | Kind::SetApiIntegration { .. }
                    | Kind::SetHeaders { .. }
                    | Kind::SetContextHeaders { .. }
                    | Kind::SetMaxBatchRows { .. }
                    | Kind::SetCompression { .. }
                    | Kind::SetRequestTranslator { .. }
                    | Kind::SetResponseTranslator { .. }
                    | Kind::OwnerTo { .. }
                    | Kind::Characteristics(_)
                    | Kind::DependsOnExtension { .. }
                    | Kind::Unknown { .. } => None,
                };
                Self {
                    routines: to.and_then(|to| {
                        altered_routine(
                            s.name_span,
                            s.signature_span,
                            s.params.as_deref(),
                            to,
                            sql,
                            dialect,
                        )
                    }),
                    ..Self::default()
                }
            }
            ast::AstStmt::Query(ast::AstQuery::Select(_))
            | ast::AstStmt::Query(ast::AstQuery::Set(_))
            | ast::AstStmt::Query(ast::AstQuery::Values(_))
            | ast::AstStmt::Query(ast::AstQuery::Pipe(_))
            | ast::AstStmt::OpaqueContent { .. }
            | ast::AstStmt::GoBatchSeparator { .. }
            | ast::AstStmt::SqlcmdCommand { .. }
            | ast::AstStmt::Reconfigure { .. }
            | ast::AstStmt::MssqlServerCommand { .. }
            | ast::AstStmt::MssqlExecuteAs(_)
            | ast::AstStmt::MssqlRevert { .. }
            | ast::AstStmt::MssqlAuditDdl(_)
            | ast::AstStmt::MssqlEventDdl(_)
            | ast::AstStmt::MssqlSecurityObjectDdl(_)
            | ast::AstStmt::MssqlTryCatch(_)
            | ast::AstStmt::MssqlIf(_)
            | ast::AstStmt::MssqlWhile(_)
            | ast::AstStmt::MssqlPrint(_)
            | ast::AstStmt::MssqlThrow(_)
            | ast::AstStmt::MssqlRaiserror(_)
            | ast::AstStmt::MssqlSetOption(_)
            | ast::AstStmt::MysqlSet(_)
            | ast::AstStmt::MysqlUnlockTables(_)
            | ast::AstStmt::MssqlWaitfor(_)
            | ast::AstStmt::MssqlReceive(_)
            | ast::AstStmt::MssqlGoto(_)
            | ast::AstStmt::MssqlLabel(_)
            | ast::AstStmt::Savepoint(_)
            | ast::AstStmt::MssqlBulkInsert(_)
            | ast::AstStmt::MssqlCreateExternalModel(_)
            | ast::AstStmt::MssqlCreateExternalDataSource(_)
            | ast::AstStmt::MssqlAlterExternalDataSource(_)
            | ast::AstStmt::CreateForeignServer(_)
            | ast::AstStmt::AlterForeignServer(_)
            | ast::AstStmt::MssqlAlterServerConfiguration(_)
            | ast::AstStmt::CreateUserMapping(_)
            | ast::AstStmt::AlterUserMapping(_)
            | ast::AstStmt::DropUserMapping(_)
            | ast::AstStmt::CreateForeignTable(_)
            | ast::AstStmt::ImportForeignSchema(_)
            | ast::AstStmt::MssqlAlterExternalModel(_)
            | ast::AstStmt::MssqlDropExternalModel(_)
            | ast::AstStmt::MssqlCreateVectorIndex(_)
            | ast::AstStmt::ClauseFragment { .. }
            | ast::AstStmt::CreateTable(_)
            | ast::AstStmt::CreateView(_)
            | ast::AstStmt::CreateDynamicTable(_)
            | ast::AstStmt::CreateStage(_)
            | ast::AstStmt::CreateRowAccessPolicy(_)
            | ast::AstStmt::CreateMaskingPolicy(_)
            | ast::AstStmt::CreateNetworkPolicy(_)
            | ast::AstStmt::CreateSessionPolicy(_)
            | ast::AstStmt::CreateAuthenticationPolicy(_)
            | ast::AstStmt::CreateApiIntegration(_)
            | ast::AstStmt::CreateNotificationIntegration(_)
            | ast::AstStmt::CreatePasswordPolicy(_)
            | ast::AstStmt::CreateAggregationPolicy(_)
            | ast::AstStmt::CreateProjectionPolicy(_)
            | ast::AstStmt::CreateStorageIntegration(_)
            | ast::AstStmt::AlterRowAccessPolicy(_)
            | ast::AstStmt::AlterMaskingPolicy(_)
            | ast::AstStmt::AlterNetworkPolicy(_)
            | ast::AstStmt::AlterSessionPolicy(_)
            | ast::AstStmt::AlterSession(_)
            | ast::AstStmt::AlterAuthenticationPolicy(_)
            | ast::AstStmt::AlterUser(_)
            | ast::AstStmt::AlterAccount(_)
            | ast::AstStmt::AlterApiIntegration(_)
            | ast::AstStmt::AlterNotificationIntegration(_)
            | ast::AstStmt::CreateShare(_)
            | ast::AstStmt::AlterShare(_)
            | ast::AstStmt::CreateDatashare(_)
            | ast::AstStmt::AlterDatashare(_)
            | ast::AstStmt::CreateSecurityIntegration(_)
            | ast::AstStmt::AlterSecurityIntegration(_)
            | ast::AstStmt::CreateCatalogIntegration(_)
            | ast::AstStmt::AlterCatalogIntegration(_)
            | ast::AstStmt::CreateMcpServer(_)
            | ast::AstStmt::CreateExternalMcpServer(_)
            | ast::AstStmt::AlterReplicationGroup(_)
            | ast::AstStmt::AlterFailoverGroup(_)
            | ast::AstStmt::AlterPasswordPolicy(_)
            | ast::AstStmt::AlterAggregationPolicy(_)
            | ast::AstStmt::AlterProjectionPolicy(_)
            | ast::AstStmt::AlterStorageIntegration(_)
            | ast::AstStmt::AlterView(_)
            | ast::AstStmt::AlterMaterializedView(_)
            | ast::AstStmt::AlterDynamicTable(_)
            | ast::AstStmt::AlterStage(_)
            | ast::AstStmt::Show(_)
            | ast::AstStmt::Describe(_)
            | ast::AstStmt::Use(_)
            | ast::AstStmt::Truncate(_)
            | ast::AstStmt::DropRowAccessPolicy(_)
            | ast::AstStmt::DropAllRowAccessPolicies(_)
            | ast::AstStmt::DropMaskingPolicy(_)
            | ast::AstStmt::DropNetworkPolicy(_)
            | ast::AstStmt::DropSessionPolicy(_)
            | ast::AstStmt::DropAuthenticationPolicy(_)
            | ast::AstStmt::DropApiIntegration(_)
            | ast::AstStmt::DropNotificationIntegration(_)
            | ast::AstStmt::DropPasswordPolicy(_)
            | ast::AstStmt::DropAggregationPolicy(_)
            | ast::AstStmt::DropProjectionPolicy(_)
            | ast::AstStmt::DropStorageIntegration(_)
            | ast::AstStmt::CreateWarehouse(_)
            | ast::AstStmt::AlterWarehouse(_)
            | ast::AstStmt::DropWarehouse(_)
            | ast::AstStmt::CreatePipe(_)
            | ast::AstStmt::AlterPipe(_)
            | ast::AstStmt::DropPipe(_)
            | ast::AstStmt::CreateTag(_)
            | ast::AstStmt::AlterTag(_)
            | ast::AstStmt::UndropTag(_)
            | ast::AstStmt::CreateFileFormat(_)
            | ast::AstStmt::AlterFileFormat(_)
            | ast::AstStmt::CreateSecret(_)
            | ast::AstStmt::AlterSecret(_)
            | ast::AstStmt::CreateNetworkRule(_)
            | ast::AstStmt::AlterNetworkRule(_)
            | ast::AstStmt::CreateResourceMonitor(_)
            | ast::AstStmt::AlterResourceMonitor(_)
            | ast::AstStmt::CreateComputePool(_)
            | ast::AstStmt::AlterComputePool(_)
            | ast::AstStmt::CreateGitRepository(_)
            | ast::AstStmt::AlterGitRepository(_)
            | ast::AstStmt::CreateImageRepository(_)
            | ast::AstStmt::AlterImageRepository(_)
            | ast::AstStmt::CreateStreamlit(_)
            | ast::AstStmt::AlterStreamlit(_)
            | ast::AstStmt::CreateService(_)
            | ast::AstStmt::AlterService(_)
            | ast::AstStmt::CreateNotebook(_)
            | ast::AstStmt::CreateSnapshot(_)
            | ast::AstStmt::CreateClassInstance(_)
            | ast::AstStmt::AlterSnapshot(_)
            | ast::AstStmt::CreateContact(_)
            | ast::AstStmt::AlterContact(_)
            | ast::AstStmt::AlterNotebook(_)
            | ast::AstStmt::CreateSemanticView(_)
            | ast::AstStmt::AlterSemanticView(_)
            | ast::AstStmt::CreateCortexSearchService(_)
            | ast::AstStmt::AlterCortexSearchService(_)
            | ast::AstStmt::CreateApplication(_)
            | ast::AstStmt::AlterApplication(_)
            | ast::AstStmt::CreateApplicationPackage(_)
            | ast::AstStmt::AlterApplicationPackage(_)
            | ast::AstStmt::CreateListing(_)
            | ast::AstStmt::AlterListing(_)
            | ast::AstStmt::CreateManagedAccount(_)
            | ast::AstStmt::CreateAccount(_)
            | ast::AstStmt::StageFileCommand(_)
            | ast::AstStmt::CreateJoinPolicy(_)
            | ast::AstStmt::AlterJoinPolicy(_)
            | ast::AstStmt::DropJoinPolicy(_)
            | ast::AstStmt::CreateDataMetricFunction(_)
            | ast::AstStmt::CreateReplicationFailoverGroup(_)
            | ast::AstStmt::CreateExternalAccessIntegration(_)
            | ast::AstStmt::AlterExternalAccessIntegration(_)
            | ast::AstStmt::DropExternalAccessIntegration(_)
            | ast::AstStmt::CreateStream(_)
            | ast::AstStmt::AlterStream(_)
            | ast::AstStmt::DropStream(_)
            | ast::AstStmt::CreateDatabase(_)
            | ast::AstStmt::AlterDatabase(_)
            | ast::AstStmt::DropDatabase(_)
            | ast::AstStmt::UndropDatabase(_)
            | ast::AstStmt::CreateSchema(_)
            | ast::AstStmt::AlterSchema(_)
            | ast::AstStmt::DropSchema(_)
            | ast::AstStmt::UndropSchema(_)
            | ast::AstStmt::UndropTable(_)
            | ast::AstStmt::UndropType(_)
            | ast::AstStmt::Insert(_)
            | ast::AstStmt::ReplaceInto(_)
            | ast::AstStmt::MultiInsert(_)
            | ast::AstStmt::Update(_)
            | ast::AstStmt::Delete(_)
            | ast::AstStmt::Merge(_)
            | ast::AstStmt::Explain(_)
            | ast::AstStmt::PsqlGexec(_)
            | ast::AstStmt::MysqlDo(_)
            | ast::AstStmt::MysqlCreateLoadableFunction(_)
            | ast::AstStmt::MysqlAdmin(_)
            | ast::AstStmt::CreateIndex(_)
            | ast::AstStmt::CreateSynonym(_)
            | ast::AstStmt::CommentOn(_)
            | ast::AstStmt::DoBlock(_)
            | ast::AstStmt::Perform(_)
            | ast::AstStmt::Vacuum(_)
            | ast::AstStmt::AnalyzeStmt(_)
            | ast::AstStmt::UpdateStatistics(_)
            | ast::AstStmt::CreateStatistics(_)
            | ast::AstStmt::DropStatistics(_)
            | ast::AstStmt::AlterStatistics(_)
            | ast::AstStmt::CreateType(_)
            | ast::AstStmt::AlterType(_)
            | ast::AstStmt::CreateExtension(_)
            | ast::AstStmt::CreateSequence(_)
            | ast::AstStmt::AlterSequence(_)
            | ast::AstStmt::CreateDomain(_)
            | ast::AstStmt::AlterDomain(_)
            | ast::AstStmt::DropDomain(_)
            | ast::AstStmt::CreatePgPolicy(_)
            | ast::AstStmt::AlterPgPolicy(_)
            | ast::AstStmt::DropPgPolicy(_)
            | ast::AstStmt::AlterIndex(_)
            | ast::AstStmt::Reindex(_)
            | ast::AstStmt::PgPrepare(_)
            | ast::AstStmt::PgExecute(_)
            | ast::AstStmt::PgDeallocate(_)
            | ast::AstStmt::PgCopy(_)
            | ast::AstStmt::Refresh(_)
            | ast::AstStmt::PgListen(_)
            | ast::AstStmt::PgNotify(_)
            | ast::AstStmt::PgUnlisten(_)
            | ast::AstStmt::PgLockTable(_)
            | ast::AstStmt::MssqlCreateRule(_)
            | ast::AstStmt::PgCreateAggregate(_)
            | ast::AstStmt::PgCreateOperator(_)
            | ast::AstStmt::PgAlterSystem(_)
            | ast::AstStmt::PgAlterTablespace(_)
            | ast::AstStmt::PgDropOwned(_)
            | ast::AstStmt::PgReassignOwned(_)
            | ast::AstStmt::PgDiscard(_)
            | ast::AstStmt::PgCluster(_)
            | ast::AstStmt::PgPublication(_)
            | ast::AstStmt::PgSubscription(_)
            | ast::AstStmt::CreatePrincipal(_)
            | ast::AstStmt::AlterPrincipal(_)
            | ast::AstStmt::DropPrincipal(_)
            | ast::AstStmt::PgDropExtension(_)
            | ast::AstStmt::PgAlterExtension(_)
            | ast::AstStmt::PgAlterRule(_)
            | ast::AstStmt::PgSet(_)
            | ast::AstStmt::PgDropSequence(_)
            | ast::AstStmt::PgDropType(_)
            | ast::AstStmt::PgDropIndex(_)
            | ast::AstStmt::PgCreateTablespace(_)
            | ast::AstStmt::PgDropTablespace(_)
            | ast::AstStmt::BqExportData(_)
            | ast::AstStmt::DbxCommand(_)
            | ast::AstStmt::BqLoadData(_)
            | ast::AstStmt::MysqlLoadData(_)
            | ast::AstStmt::MysqlRenameTable(_)
            | ast::AstStmt::BqAssert(_)
            | ast::AstStmt::BqCreateSnapshotTable(_)
            | ast::AstStmt::BqDropSnapshotTable(_)
            | ast::AstStmt::BqCreateSearchIndex(_)
            | ast::AstStmt::BqDropSearchIndex(_)
            | ast::AstStmt::BqCreateVectorIndex(_)
            | ast::AstStmt::BqDropVectorIndex(_)
            | ast::AstStmt::BqAlterVectorIndex(_)
            | ast::AstStmt::BqCreateModel(_)
            | ast::AstStmt::BqAlterModel(_)
            | ast::AstStmt::BqExportModel(_)
            | ast::AstStmt::BqDropModel(_)
            | ast::AstStmt::Optimize(_)
            | ast::AstStmt::DescribeHistory(_)
            | ast::AstStmt::Restore(_)
            | ast::AstStmt::MssqlBackup(_)
            | ast::AstStmt::MssqlRestore(_)
            | ast::AstStmt::MssqlDbcc(_)
            | ast::AstStmt::MssqlKeyManagement(_)
            | ast::AstStmt::MssqlSecurityPolicy(_)
            | ast::AstStmt::MssqlKeyBackup(_)
            | ast::AstStmt::MssqlAssembly(_)
            | ast::AstStmt::MssqlAddSignature(_)
            | ast::AstStmt::MssqlSetuser(_)
            | ast::AstStmt::MssqlAlterServiceMasterKey(_)
            | ast::AstStmt::PgAlterDefaultPrivileges(_)
            | ast::AstStmt::CacheTable(_)
            | ast::AstStmt::UncacheTable(_)
            | ast::AstStmt::RepairTable(_)
            | ast::AstStmt::CreateCatalog(_)
            | ast::AstStmt::AlterCatalog(_)
            | ast::AstStmt::DropCatalog(_)
            | ast::AstStmt::CreateVolume(_)
            | ast::AstStmt::AlterVolume(_)
            | ast::AstStmt::DropVolume(_)
            | ast::AstStmt::CreateExternalLocation(_)
            | ast::AstStmt::AlterExternalLocation(_)
            | ast::AstStmt::DropExternalLocation(_)
            | ast::AstStmt::CreateStorageCredential(_)
            | ast::AstStmt::AlterStorageCredential(_)
            | ast::AstStmt::DropStorageCredential(_)
            | ast::AstStmt::CreateConnection(_)
            | ast::AstStmt::AlterConnection(_)
            | ast::AstStmt::DropConnection(_)
            | ast::AstStmt::CreateFlow(_)
            | ast::AstStmt::CreateExternalTable(_)
            | ast::AstStmt::CreateExternalSchema(_)
            | ast::AstStmt::SetVariable { .. }
            | ast::AstStmt::PipeChain { .. }
            | ast::AstStmt::Block(_)
            | ast::AstStmt::Assign { .. }
            | ast::AstStmt::Async { .. }
            | ast::AstStmt::If(_)
            | ast::AstStmt::CaseStmt(_)
            | ast::AstStmt::Declare { .. }
            | ast::AstStmt::DeclareTable { .. }
            | ast::AstStmt::DeclareCursor { .. }
            | ast::AstStmt::Let { .. }
            | ast::AstStmt::LetCursor { .. }
            | ast::AstStmt::Return { .. }
            | ast::AstStmt::Raise { .. }
            | ast::AstStmt::Signal { .. }
            | ast::AstStmt::Resignal { .. }
            | ast::AstStmt::GetDiagnostics { .. }
            | ast::AstStmt::DeclareCondition { .. }
            | ast::AstStmt::DeclareHandler(_)
            | ast::AstStmt::For(_)
            | ast::AstStmt::ForEach(_)
            | ast::AstStmt::While(_)
            | ast::AstStmt::Repeat(_)
            | ast::AstStmt::Loop(_)
            | ast::AstStmt::Cancel { .. }
            | ast::AstStmt::Break { .. }
            | ast::AstStmt::Continue { .. }
            | ast::AstStmt::Null { .. }
            | ast::AstStmt::OpenCursor { .. }
            | ast::AstStmt::FetchCursor { .. }
            | ast::AstStmt::CloseCursor { .. }
            | ast::AstStmt::CreateProcedure(_)
            | ast::AstStmt::CreateFunction(_)
            | ast::AstStmt::CreateTableFunction(_)
            | ast::AstStmt::ExecuteImmediate { .. }
            | ast::AstStmt::ExecuteImmediateFrom(_)
            | ast::AstStmt::CreateExternalFunction(_)
            | ast::AstStmt::BeginTransaction { .. }
            | ast::AstStmt::Commit { .. }
            | ast::AstStmt::Rollback { .. }
            | ast::AstStmt::Call { .. }
            | ast::AstStmt::CopyIntoTable { .. }
            | ast::AstStmt::CopyIntoLocation { .. }
            | ast::AstStmt::Unload { .. }
            | ast::AstStmt::RedshiftCopy { .. }
            | ast::AstStmt::JinjaPlaceholder { .. }
            | ast::AstStmt::JinjaConditionalStmt(_)
            | ast::AstStmt::Grant(_)
            | ast::AstStmt::Revoke(_)
            | ast::AstStmt::Deny(_)
            | ast::AstStmt::AlterAuthorization(_)
            | ast::AstStmt::Error { .. } => BodyStatement::default(),
            ast::AstStmt::Await { target, .. } => BodyStatement {
                awaits: Some(target.clone()),
                ..BodyStatement::default()
            },
        }
    }
}
