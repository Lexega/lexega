// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Triggers, rules and events: PostgreSQL, MySQL and T-SQL.

use super::*;
use crate::lexer::Span;

// =============================================================================
// PostgreSQL Trigger Statements
// =============================================================================

/// Timing for a PG trigger: BEFORE, AFTER, or INSTEAD OF
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgTriggerTiming {
    Before,
    After,
    InsteadOf,
}

/// A single trigger event (INSERT, UPDATE [OF cols], DELETE, TRUNCATE)
#[derive(Debug, Clone)]
pub struct PgTriggerEvent {
    pub span: Span,
    pub kind: PgTriggerEventKind,
}

/// The kind of trigger event
#[derive(Debug, Clone)]
pub enum PgTriggerEventKind {
    Insert,
    /// UPDATE with optional column list: UPDATE OF col1, col2
    Update {
        /// Column name spans (empty if plain UPDATE)
        columns: Vec<Span>,
    },
    Delete,
    Truncate,
}

/// FOR EACH ROW or FOR EACH STATEMENT
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgForEachMode {
    Row,
    Statement,
}

/// Deferrable mode for constraint triggers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgDeferrableMode {
    /// NOT DEFERRABLE (explicit)
    NotDeferrable,
    /// DEFERRABLE INITIALLY DEFERRED
    DeferrableInitiallyDeferred,
    /// DEFERRABLE INITIALLY IMMEDIATE
    DeferrableInitiallyImmediate,
}

/// A REFERENCING clause entry: {OLD|NEW} TABLE AS alias
#[derive(Debug, Clone)]
pub struct PgReferencingEntry {
    pub span: Span,
    /// True if NEW TABLE, false if OLD TABLE
    pub is_new: bool,
    /// The alias name span
    pub alias: Span,
}

/// Action for ALTER TRIGGER
#[derive(Debug, Clone)]
pub enum PgAlterTriggerAction {
    /// RENAME TO new_name
    RenameTo { span: Span, new_name: Span },
    /// `[NO] DEPENDS ON EXTENSION ext_name`
    DependsOnExtension {
        span: Span,
        no: bool,
        extension_name: Span,
    },
}

/// CASCADE or RESTRICT option (DROP TRIGGER)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgCascadeRestrict {
    Cascade,
    Restrict,
}

/// PostgreSQL `CREATE [OR REPLACE] [CONSTRAINT] TRIGGER` statement
///
/// ```sql
/// CREATE [OR REPLACE] [CONSTRAINT] TRIGGER name
///     {BEFORE | AFTER | INSTEAD OF} {event [OR ...]}
///     ON table_name
///     [FROM referenced_table_name]
///     [NOT DEFERRABLE | DEFERRABLE [INITIALLY {DEFERRED | IMMEDIATE}]]
///     [REFERENCING {OLD | NEW} TABLE AS alias ...]
///     [FOR [EACH] {ROW | STATEMENT}]
///     [WHEN (condition)]
///     EXECUTE {FUNCTION | PROCEDURE} function_name(arguments)
/// ```
#[derive(Debug, Clone)]
pub struct AstCreatePgTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxCreatePgTriggerStmtId>,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// True if CONSTRAINT trigger
    pub is_constraint: bool,
    /// Trigger name span
    pub trigger_name: Span,
    /// Timing: BEFORE, AFTER, or INSTEAD OF
    pub timing: PgTriggerTiming,
    /// Span covering the timing keyword(s)
    pub timing_span: Span,
    /// Events (INSERT, UPDATE [OF cols], DELETE, TRUNCATE) separated by OR
    pub events: Vec<PgTriggerEvent>,
    /// ON table_name (schema-qualified)
    pub table_name: Span,
    /// FROM referenced_table (constraint triggers only)
    pub from_table: Option<Span>,
    /// Deferrable mode (constraint triggers only)
    pub deferrable: Option<PgDeferrableMode>,
    /// Span covering the deferrable clause
    pub deferrable_span: Option<Span>,
    /// REFERENCING entries
    pub referencing: Vec<PgReferencingEntry>,
    /// FOR EACH ROW or FOR EACH STATEMENT
    pub for_each: Option<PgForEachMode>,
    /// Span covering the FOR EACH clause
    pub for_each_span: Option<Span>,
    /// WHEN (condition) — the condition expression including parens
    pub when_condition: Option<Span>,
    /// The expression inside `WHEN ( … )`; `None` where it did not parse
    /// (`when_condition` still covers it).
    pub when_expr: Option<Box<AstExpr>>,
    /// EXECUTE FUNCTION/PROCEDURE — span covering `EXECUTE FUNCTION|PROCEDURE`
    pub execute_span: Span,
    /// Function name span (schema-qualified)
    pub function_name: Span,
    /// Arguments span (everything inside the parens, excluding parens themselves)
    pub function_args_span: Option<Span>,
    /// Span of the lparen and rparen for function call
    pub function_call_parens: Span,
}

/// PostgreSQL `CREATE EVENT TRIGGER`: the function it names runs whenever
/// the event occurs and its `WHEN` holds, with no call.
///
/// ```sql
/// CREATE EVENT TRIGGER name
///     ON event
///     [WHEN filter_variable IN (filter_value [, ...]) [AND ...]]
///     EXECUTE {FUNCTION | PROCEDURE} function_name()
/// ```
#[derive(Debug, Clone)]
pub struct AstPgCreateEventTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The trigger's name, unique within the database.
    pub name: Span,
    /// The event that fires it (`ddl_command_start`, `sql_drop`, …).
    pub event: Span,
    /// Each `filter_variable IN (…)` its `WHEN` joins by `AND`.
    pub filters: Vec<AstPgEventTriggerFilter>,
    /// `EXECUTE FUNCTION` or `EXECUTE PROCEDURE`.
    pub execute_span: Span,
    /// The function it runs (schema-qualified).
    pub function_name: Span,
    /// The text inside the call's parentheses, where any is written.
    pub function_args_span: Option<Span>,
    /// The call's parentheses.
    pub function_call_parens: Span,
}

/// One `filter_variable IN (filter_value [, ...])` of a PostgreSQL event
/// trigger's `WHEN`.
#[derive(Debug, Clone)]
pub struct AstPgEventTriggerFilter {
    pub span: Span,
    /// The variable (`TAG`).
    pub variable: Span,
    /// Each value, a string literal.
    pub values: Vec<Span>,
}

/// PostgreSQL `ALTER EVENT TRIGGER`.
///
/// ```sql
/// ALTER EVENT TRIGGER name DISABLE
/// ALTER EVENT TRIGGER name ENABLE [REPLICA | ALWAYS]
/// ALTER EVENT TRIGGER name OWNER TO new_owner
/// ALTER EVENT TRIGGER name RENAME TO new_name
/// ```
#[derive(Debug, Clone)]
pub struct AstPgAlterEventTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The trigger's name, unique within the database.
    pub name: Span,
    pub action: AstPgEventTriggerAction,
}

/// What an `ALTER EVENT TRIGGER` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstPgEventTriggerAction {
    /// `DISABLE` or `ENABLE [REPLICA | ALWAYS]`.
    State(PgAlterTableTriggerStateAction),
    /// `OWNER TO new_owner`.
    OwnerTo { owner: Span },
    /// `RENAME TO new_name`.
    RenameTo { name: Span },
}

/// PostgreSQL ALTER TRIGGER statement
///
/// ```sql
/// ALTER TRIGGER name ON table_name RENAME TO new_name
/// ALTER TRIGGER name ON table_name [NO] DEPENDS ON EXTENSION ext_name
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterPgTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterPgTriggerStmtId>,
    /// Trigger name span
    pub trigger_name: Span,
    /// ON table_name (schema-qualified)
    pub table_name: Span,
    /// The action: `RENAME TO` or `[NO] DEPENDS ON EXTENSION`
    pub action: PgAlterTriggerAction,
}

/// PostgreSQL `ALTER TABLE … {ENABLE|DISABLE} TRIGGER …` statement.
///
/// ```sql
/// ALTER TABLE [IF EXISTS] [ONLY] name [*]
///     { ENABLE [REPLICA | ALWAYS] TRIGGER { name | ALL | USER }
///     | DISABLE TRIGGER { name | ALL | USER }
///     }
/// ```
///
/// Distinct top-level statement (not part of generic `AstAlterTable`)
/// because PG dispatches this through its own grammar branch and the
/// action vocabulary is unique to PG. Closed-enum action +
/// closed-enum target so PG-TRIG-OFF predicates on `action.kind:
/// disable` instead of a text scan over the statement source.
#[derive(Debug, Clone)]
pub struct AstPgAlterTableTriggerState {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists: bool,
    /// True if `ONLY` keyword present (PG inheritance scoping).
    pub only: bool,
    /// Span of the (possibly schema-qualified) table identifier.
    pub table_name: Span,
    pub action: PgAlterTableTriggerStateAction,
    pub target: PgAlterTableTriggerStateTarget,
}

/// PG `ALTER TABLE ... { ENABLE [...] | DISABLE }` action variant, also an
/// `ALTER EVENT TRIGGER`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgAlterTableTriggerStateAction {
    /// `DISABLE TRIGGER` — turn the trigger off. Drives PG-TRIG-OFF.
    Disable,
    /// `ENABLE TRIGGER` — restore default firing.
    Enable,
    /// `ENABLE ALWAYS TRIGGER` — fire even when session replication
    /// role is `replica` or `local`.
    EnableAlways,
    /// `ENABLE REPLICA TRIGGER` — fire only when session replication
    /// role is `replica`.
    EnableReplica,
}

/// PG `{ TRIGGER name | ALL | USER }` target variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgAlterTableTriggerStateTarget {
    /// Each trigger named, in the order written: T-SQL names a list.
    Named(Vec<Span>),
    /// `TRIGGER ALL` — applies to every trigger on the table.
    All,
    /// `TRIGGER USER` — applies to every user-defined trigger (excludes
    /// foreign-key constraint triggers).
    User,
}

/// PostgreSQL `CREATE RULE` statement.
///
/// ```sql
/// CREATE [OR REPLACE] RULE name AS ON { SELECT | INSERT | UPDATE | DELETE }
///     TO table_name [WHERE condition]
///     DO [ALSO | INSTEAD] { NOTHING | command | ( command ; command ... ) }
/// ```
#[derive(Debug, Clone)]
pub struct AstPgCreateRule {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub rule_name: Span,
    /// The event's keyword: `SELECT`, `INSERT`, `UPDATE` or `DELETE`.
    pub event: Span,
    pub table_name: Span,
    /// The `WHERE` condition, if any.
    pub condition: Option<Box<AstExpr>>,
    /// `true` for `DO INSTEAD`; `false` for `DO ALSO` and a bare `DO`.
    pub instead: bool,
    /// The commands the rule runs, in order, empty for `NOTHING`; their
    /// text, unread, where a command does not parse.
    pub actions: Result<Vec<AstStmt>, UnreadText>,
}

/// T-SQL `CREATE RULE name AS <condition>`: a value constraint, bound to
/// columns or types, its condition over the `@variable` it names.
#[derive(Debug, Clone)]
pub struct AstMssqlCreateRule {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The rule's name, possibly schema-qualified.
    pub name: Span,
    pub condition: Box<AstExpr>,
}

/// PostgreSQL `DROP RULE` statement.
///
/// ```sql
/// DROP RULE [IF EXISTS] name ON table_name [CASCADE | RESTRICT]
/// ```
#[derive(Debug, Clone)]
pub struct AstPgDropRule {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists: bool,
    pub rule_name: Span,
    pub table_name: Span,
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

/// Timing of a MySQL trigger relative to the row event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerTiming {
    /// `BEFORE` the row change.
    Before,
    /// `AFTER` the row change.
    After,
}

/// The DML event a MySQL trigger fires on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerEvent {
    Insert,
    Update,
    Delete,
}

/// MySQL `CREATE [DEFINER = user] TRIGGER [IF NOT EXISTS] name
///   { BEFORE | AFTER } { INSERT | UPDATE | DELETE } ON tbl
///   FOR EACH ROW [{ FOLLOWS | PRECEDES } other] <body>`
///
/// A trigger runs its inline body automatically on every matching row event,
/// under the definer's privileges — an automatic-execution and persistence
/// surface. The body is sub-parsed into `body_stmt` so its inner SQL is
/// visible as statements (a trigger that `GRANT`s or `DROP`s on write is
/// visible). Recognition primitives: timing, event, target table, and definer.
#[derive(Debug, Clone)]
pub struct AstCreateMysqlTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `CREATE` keyword.
    pub create_span: Span,
    /// The `DEFINER = …` security-context clause, when present.
    pub definer: Option<AstDefiner>,
    /// Span covering `IF NOT EXISTS`, if present.
    pub if_not_exists_span: Option<Span>,
    /// Span covering the trigger name (possibly qualified).
    pub name_span: Span,
    /// `BEFORE` / `AFTER`.
    pub timing: TriggerTiming,
    /// `INSERT` / `UPDATE` / `DELETE`.
    pub event: TriggerEvent,
    /// Span of the `ON <table>` target (possibly qualified).
    pub target_table_span: Span,
    /// `{ FOLLOWS | PRECEDES } other_trigger_name`, when present.
    pub order: Option<AstTriggerOrder>,
    /// The sub-parsed trigger body. `None` when unparseable (raw bytes still
    /// covered by `span`).
    pub body_stmt: Option<Box<AstStmt>>,
}

/// MySQL's `trigger_order` clause: where the trigger activates among those
/// of its table with the same event and action time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstTriggerOrder {
    pub kind: AstTriggerOrderKind,
    /// Span of `FOLLOWS` / `PRECEDES`.
    pub keyword_span: Span,
    /// Span of the other trigger's name.
    pub other_span: Span,
}

/// `FOLLOWS` (activates after the other trigger) or `PRECEDES` (before it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstTriggerOrderKind {
    Follows,
    Precedes,
}

/// Schedule kind for a MySQL `EVENT` — the `ON SCHEDULE` clause shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventScheduleKind {
    /// `AT <timestamp>` — fires exactly once.
    OneTime,
    /// `EVERY <interval>` — fires repeatedly on an interval.
    Recurring,
}

/// Enable state for a MySQL `EVENT`. Default (unwritten) is `Enable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventEnableState {
    /// `ENABLE` (or unwritten — the MySQL default).
    Enable,
    /// `DISABLE`.
    Disable,
    /// `DISABLE ON SLAVE` — enabled on the source, disabled on replicas.
    DisableOnSlave,
}

/// MySQL `CREATE [DEFINER = user] EVENT [IF NOT EXISTS] name
///   ON SCHEDULE { AT ts | EVERY interval [STARTS …] [ENDS …] }
///   [ON COMPLETION [NOT] PRESERVE]
///   [ENABLE | DISABLE | DISABLE ON SLAVE]
///   [COMMENT 'string']
///   DO <stmt>`
///
/// A scheduled job that runs arbitrary SQL — the MySQL analog of a Snowflake
/// TASK. The `DO` body is sub-parsed into `body_stmt` so its inner SQL is
/// visible as statements (a recurring scheduled `DROP`/`GRANT` is visible).
/// Recognition primitives: the schedule kind (one-time vs recurring), whether
/// the event is preserved after completion, and the enable state; the
/// governance verdict is the consumer's.
#[derive(Debug, Clone)]
pub struct AstCreateEvent {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `CREATE` keyword.
    pub create_span: Span,
    /// Span covering the `EVENT` identifier.
    pub event_span: Span,
    /// The `DEFINER = …` security-context clause, when present.
    pub definer: Option<AstDefiner>,
    /// Span covering `IF NOT EXISTS`, if present.
    pub if_not_exists_span: Option<Span>,
    /// Span covering the event name (possibly qualified).
    pub name_span: Span,
    /// Schedule kind (`AT` one-time vs `EVERY` recurring).
    pub schedule_kind: EventScheduleKind,
    /// True when `ON COMPLETION PRESERVE` (the event survives after firing).
    pub on_completion_preserve: bool,
    /// Enable state (`ENABLE` default / `DISABLE` / `DISABLE ON SLAVE`).
    pub enable_state: EventEnableState,
    /// Span of the `DO` keyword.
    pub do_span: Span,
    /// The sub-parsed `DO` body statement. `None` when the body was
    /// unparseable — the raw bytes are still covered by `span`.
    pub body_stmt: Option<Box<AstStmt>>,
}

/// MySQL `ALTER [DEFINER = user] EVENT name
///   [ON SCHEDULE schedule] [ON COMPLETION [NOT] PRESERVE]
///   [RENAME TO new_name] [ENABLE | DISABLE | DISABLE ON SLAVE]
///   [COMMENT 'string'] [DO <stmt>]`
///
/// Every clause is optional. Governance-relevant primitives: whether the
/// schedule was changed, whether the event was renamed, the new enable state,
/// and whether the `DO` body was rebound (`body_stmt`) — a scheduled-SQL
/// repoint.
#[derive(Debug, Clone)]
pub struct AstAlterEvent {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `DEFINER = …` security-context clause, when present (rebinds the
    /// account the scheduled body runs under).
    pub definer: Option<AstDefiner>,
    /// Span covering the event name (possibly qualified).
    pub name_span: Span,
    /// True when an `ON SCHEDULE` clause is present (reschedule).
    pub schedule_present: bool,
    /// True when a `RENAME TO` clause is present.
    pub rename_present: bool,
    /// The new name a `RENAME TO` clause gives, where one is written.
    pub rename_to: Option<Span>,
    /// New enable state, when `ENABLE`/`DISABLE` is present.
    pub enable_state: Option<EventEnableState>,
    /// The `DO` keyword, when a new body is written.
    pub do_span: Option<Span>,
    /// The sub-parsed new `DO` body, when present and parsed (rebinds the
    /// scheduled SQL); `None` with a `do_span` where the body did not parse.
    pub body_stmt: Option<Box<AstStmt>>,
}

/// MSSQL CREATE [OR ALTER] TRIGGER statement.
///
/// Syntax:
/// ```sql
/// CREATE [OR ALTER] TRIGGER [schema.]name
///   ON { table | view | DATABASE | ALL SERVER }
///   { AFTER | INSTEAD OF | FOR } { INSERT [, UPDATE] [, DELETE] }
///   [NOT FOR REPLICATION]
///   AS
///   BEGIN ... END
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateMssqlTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Which statement defines the trigger: `CREATE`, `ALTER` or `CREATE
    /// OR ALTER`.
    pub verb: AstDefinitionVerb,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span of the trigger name (possibly schema-qualified)
    pub name_span: Span,
    /// Span of the ON target (table/view/DATABASE/ALL SERVER)
    pub target_span: Span,
    /// `ON DATABASE` or `ON ALL SERVER`: a DDL or logon trigger; `None`
    /// for a table's or a view's.
    pub ddl_scope: Option<MssqlDdlTriggerScope>,
    /// `WITH <option> [, …]` as written (ENCRYPTION, EXECUTE AS …,
    /// SCHEMABINDING, NATIVE_COMPILATION), before the timing clause.
    pub options_span: Option<Span>,
    /// The mode the `EXECUTE AS` option names: the trigger runs as its owner
    /// or as the caller; `None` with no such option, or `SELF` / a named
    /// user, which name a principal no mode states.
    pub execute_as_mode: Option<ExecuteAsMode>,
    /// When it runs against the statement that fires it.
    pub timing: MssqlTriggerTiming,
    /// Span of the timing clause (AFTER / INSTEAD OF / FOR)
    pub timing_span: Span,
    /// Span of the event list (INSERT, UPDATE, DELETE or DDL event names)
    pub events_span: Span,
    /// The events listed, in order.
    pub events: Vec<MssqlTriggerEvent>,
    /// Body statements (inside BEGIN...END)
    pub body: Vec<AstStmt>,
}

/// When a T-SQL trigger runs against the statement that fires it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlTriggerTiming {
    /// `AFTER`, or `FOR`, which means the same.
    After,
    /// `INSTEAD OF`: the statement itself writes nothing.
    InsteadOf,
}

/// An event a T-SQL trigger fires on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlTriggerEvent {
    Insert,
    Update,
    Delete,
    /// A DDL or logon event, or an event group, of a database or server
    /// trigger: where its name is written.
    Named(Span),
}

/// Where a T-SQL DDL or logon trigger is defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlDdlTriggerScope {
    /// `ON DATABASE`: the current database.
    Database,
    /// `ON ALL SERVER`: the server.
    AllServer,
}

/// MSSQL ENABLE / DISABLE TRIGGER statement.
///
/// Syntax:
/// ```sql
/// { ENABLE | DISABLE } TRIGGER { [schema.]trigger_name [,...n] | ALL }
///     ON { object_name | DATABASE | ALL SERVER } [;]
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlTriggerState {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: MssqlTriggerStateAction,
    pub triggers: MssqlTriggerList,
    pub scope: MssqlTriggerScope,
}

/// Whether `ENABLE` or `DISABLE TRIGGER` was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlTriggerStateAction {
    Enable,
    Disable,
}

/// The triggers an `ENABLE` / `DISABLE TRIGGER` names.
#[derive(Debug, Clone)]
pub enum MssqlTriggerList {
    /// `ALL`: every trigger defined at the scope.
    All,
    /// The triggers named, in the order written.
    Named(Vec<AstObjectRef>),
}

/// Where the triggers an `ENABLE` / `DISABLE TRIGGER` names are defined.
#[derive(Debug, Clone)]
pub enum MssqlTriggerScope {
    /// `ON object_name`: the table or view of a DML trigger.
    Object(AstObjectRef),
    /// `ON DATABASE`: a database-scoped DDL trigger.
    Database,
    /// `ON ALL SERVER`: a server-scoped DDL or logon trigger.
    AllServer,
}
