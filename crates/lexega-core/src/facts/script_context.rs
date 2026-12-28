// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Per-statement view of script-level state.
//!
//! Each `StatementFacts` carries a `ScriptContext` populated by a
//! script-level pre-fold over the statement sequence. This lets
//! customer rules express cross-statement predicates ("did this PR's
//! earlier statement create the table this one references?")
//! without violating the streaming-evaluation discipline (per-statement
//! materialization + drop) — the script context is computed once
//! upfront and copied (or referenced) into each statement.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use super::ddl::{DdlAction, SettingFacts};
use super::identity::{IdentName, ObjectRef, TableRef};

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ScriptContext {
    /// Position of this statement in the script (0 = first).
    pub statement_index: u32,

    /// Total number of statements in the script.
    pub total_statements: u32,

    /// The bodies that hold this statement, outermost first: the routine,
    /// trigger, event, task or rule whose body it is in, and the blocks,
    /// handlers and control-flow bodies around it. Empty for a statement
    /// no body holds. A statement in a procedure's `IF` lists the
    /// procedure, then its block, then the `IF`. A statement of SQL text
    /// the script runs lists the bodies that hold the statement running
    /// the text, then those of the text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enclosing: Vec<EnclosingKind>,

    /// DDL actions that have already executed in this script before
    /// this statement. Useful for rules like "fire when this statement
    /// references a table that was created earlier in the same script."
    pub earlier_ddl: Vec<EarlierDdl>,

    /// dbt model identity if this statement is the terminal SELECT of a
    /// dbt model.
    pub dbt_model: Option<DbtModelContext>,

    /// Session context in effect at this statement (e.g. the active
    /// role), accumulated from earlier session statements such as
    /// `USE ROLE`. Absent until a session role or similar context has
    /// been established.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionContextFacts>,

    /// For a statement that maintains a table (`VACUUM`, `OPTIMIZE`,
    /// `RESTORE`, …): the table properties statements before it at the top
    /// level of the script set on that table, the last value of each key.
    /// A `CREATE TABLE` gives the table its own, `UNSET TBLPROPERTIES`
    /// removes a key, a rename moves them to the new name and `DROP TABLE`
    /// leaves none. Empty where no earlier statement sets one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_properties: Vec<SettingFacts>,

    /// Each routine the statement calls, by name, with where the run found
    /// the definition the call runs: a `CALL` or T-SQL `EXEC`, a table call
    /// that may run a procedure, a call of a function the dialect does not
    /// build in where its functions may run statements; and the function a
    /// trigger the statement creates runs (PostgreSQL `EXECUTE FUNCTION`),
    /// found where the trigger binds it: one found is read where the trigger
    /// fires, so it lists no reading. A call whose routine's name is built
    /// where it runs has none. Empty where the statement calls none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routine_calls: Vec<RoutineCallFacts>,
}

/// A routine a statement calls ([`ScriptContext::routine_calls`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "RoutineCall"))]
pub struct RoutineCallFacts {
    /// The routine's own name, the last part of the name the call writes.
    pub name: IdentName,
    /// The routine, by every part of its name, those the call leaves out as
    /// the session gives them, as its definition names it. Where the call
    /// names a synonym an earlier statement made, what it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routine: Option<TableRef>,
    /// Where the run found the definition the call runs.
    pub definition: RoutineDefinition,
    /// How the run read the call, once for each way some path reached it.
    /// Empty where the run does not run called bodies where they are
    /// called.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reading: Vec<CallReading>,
}

/// How the run read a routine call (`script_context.routine_calls[].reading`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CallReading {
    /// The routine's body was run where it is called.
    Walked,
    /// The call is nested past the depth the run follows: what the
    /// routine may change is not known after it.
    PastDepth,
    /// The run's work budget was spent: what the routine may change is not
    /// known after it.
    PastBudget,
    /// No routine of its name is in force there (in a body read where it
    /// is defined, none of the run may answer it), or none the trigger runs
    /// is bound to: it changes nothing.
    NotFound,
    /// The routine runs no body for the arguments the call passes: a
    /// `NULL` passed to one that runs none for a `NULL` argument (`STRICT`,
    /// `RETURNS NULL ON NULL INPUT`). It changes nothing.
    NotRun,
    /// The routine's body is in a language Lexega does not read: the call
    /// changes nothing.
    BodyNotRead,
    /// The routine's body is not run here: SQL text defines it, the call
    /// is in SQL text, in a body read where it is defined, in a child job
    /// (`ASYNC`), or names its routine by a value. What the routine may
    /// change is not known after it.
    Summarised,
}

/// Where the run found the definition a routine call runs
/// (`script_context.routine_calls[].definition`). Nothing the run does not read is
/// taken to change the session; whether a call of a routine whose
/// definition was not found matters is the rule's to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RoutineDefinition {
    /// A statement of the file the call is in.
    ThisFile,
    /// A statement of another file of the run, analysed before this one,
    /// in force where this one starts.
    AnotherFile,
    /// SQL text the run reads, which a statement of the file runs.
    ReadText,
    /// Nowhere the run reads.
    NotFound,
}

/// Session-level context in effect at a statement, carried forward from
/// preceding session statements (`USE ROLE`, …).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SessionContextFacts {
    /// The role in effect when this statement runs, set by the most
    /// recent preceding `USE ROLE`. Absent before any `USE ROLE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_role: Option<IdentName>,
}

/// A body that holds a statement ([`ScriptContext::enclosing`]). Each
/// routine-like body carries the name its statement gives it, as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnclosingKind {
    /// The body of a stored procedure.
    Procedure { name: IdentName },
    /// The body of a function.
    Function { name: IdentName },
    /// The body of a trigger.
    Trigger { name: IdentName },
    /// The body of a scheduled event (MySQL `CREATE EVENT … DO`).
    Event { name: IdentName },
    /// The statement a task runs (Snowflake `CREATE TASK … AS`).
    Task { name: IdentName },
    /// The statement a pipe loads with (Snowflake `CREATE PIPE … AS COPY`).
    Pipe { name: IdentName },
    /// The commands of a rewrite rule (PostgreSQL `CREATE RULE … DO`).
    Rule { name: IdentName },
    /// A `BEGIN … END` block, a routine's or an anonymous one (a
    /// PostgreSQL `DO` body is one), with its declarations and exception
    /// handlers.
    Block,
    /// The statement a `DECLARE … HANDLER` runs.
    Handler,
    /// A control-flow body: a branch, a loop, a `TRY` or `CATCH`.
    ControlFlow { flow_kind: ControlFlowKind },
}

impl EnclosingKind {
    /// Whether the body is a procedure's, a function's or a trigger's.
    pub(crate) fn is_a_routines(&self) -> bool {
        match self {
            Self::Procedure { .. } | Self::Function { .. } | Self::Trigger { .. } => true,
            Self::Event { .. }
            | Self::Task { .. }
            | Self::Pipe { .. }
            | Self::Rule { .. }
            | Self::Block
            | Self::Handler
            | Self::ControlFlow { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ControlFlowType"))]
pub enum ControlFlowKind {
    If,
    Case,
    While,
    For,
    Loop,
    Repeat,
    TryCatch,
}

impl ControlFlowKind {
    /// Whether what it holds can run more than once.
    pub fn is_loop(self) -> bool {
        match self {
            Self::While | Self::For | Self::Loop | Self::Repeat => true,
            Self::If | Self::Case | Self::TryCatch => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "PreviousDdl"))]
pub struct EarlierDdl {
    /// The DDL action that ran earlier (Create / Alter / Drop / etc.).
    pub action: DdlAction,
    /// What was acted upon.
    pub target: ObjectRef,
    /// Position of the earlier statement (0-indexed; less than the
    /// containing `statement_index`).
    pub at_index: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DbtModelContext {
    pub model_name: IdentName,
    pub upstream_models: Vec<IdentName>,
}
