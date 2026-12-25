// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The definitions a snapshot holds: of each object that carries SQL, what
//! the database records of it, and where its text is. The texts themselves
//! stand in a store beside the snapshot, each distinct one once, or inline.

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{CatalogError, CatalogIdent};
use crate::facts::ddl::TriggerTiming;

/// An object's definition, as the database records it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogDefinition {
    /// The object's present name, which its text may not have: a renamed
    /// SQL Server view keeps the old name in its text.
    pub name: DefinitionName,
    /// A routine's parameter types, where the platform lets routines share a
    /// name: `(NUMBER, VARCHAR)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(flatten)]
    pub kind: DefinitionKind,
    /// The object's SQL. None for a kind that has none, such as a synonym.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<DefinitionText>,
    /// When the database last changed the object, by its own clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub last_altered: Option<DateTime<Utc>>,
    /// Where a name in its text that gives no schema is looked up, where
    /// that is not the object's own schema: a Databricks view looks it up
    /// where the session that made the view was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_in: Option<DefinitionPlace>,
}

/// A schema, and the database it is in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefinitionPlace {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::catalog_schema::CatalogIdentSchema>")
    )]
    pub database: Option<CatalogIdent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::catalog_schema::CatalogIdentSchema>")
    )]
    pub schema: Option<CatalogIdent>,
}

/// A kind of object that could not be listed, which is not to say there is
/// none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UnreadDefinitions {
    /// As [`DefinitionKind::name`] writes it.
    pub kind: String,
    /// Where; everywhere where it says none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::catalog_schema::CatalogIdentSchema>")
    )]
    pub database: Option<CatalogIdent>,
    pub why: WhyUnavailable,
}

/// Where an object is, and its name. A SQL Server Agent job is in no
/// database.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefinitionName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::catalog_schema::CatalogIdentSchema>")
    )]
    pub database: Option<CatalogIdent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::catalog_schema::CatalogIdentSchema>")
    )]
    pub schema: Option<CatalogIdent>,
    #[cfg_attr(
        feature = "schema",
        schemars(with = "crate::catalog_schema::CatalogIdentSchema")
    )]
    pub name: CatalogIdent,
}

/// What an object is, with what the database says of one of its kind. A
/// name in it of another object is as the platform writes it, each part
/// quoted where it needs to be: `[erp].[dbo].[Order.Lines]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DefinitionKind {
    View {
        /// The tables it reads cannot change under it (`SCHEMABINDING`).
        #[serde(default, skip_serializing_if = "is_false")]
        schema_bound: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        secure: bool,
    },
    MaterializedView {
        #[serde(default, skip_serializing_if = "is_false")]
        secure: bool,
    },
    DynamicTable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_lag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh_mode: Option<String>,
    },
    StreamingTable,
    Procedure(DefinedRoutine),
    Function(DefinedRoutine),
    Trigger {
        /// The table or view whose changes fire it.
        on: String,
        timing: TriggerTiming,
        /// `INSERT`, `UPDATE`, `DELETE`.
        #[serde(default)]
        events: Vec<String>,
        #[serde(default = "yes", skip_serializing_if = "Clone::clone")]
        enabled: bool,
    },
    Task {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schedule: Option<String>,
        /// The tasks it runs after.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        after: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<String>,
        started: bool,
    },
    /// Its text is what it runs; `condition` the query that decides whether
    /// it does.
    Alert {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schedule: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<String>,
        started: bool,
    },
    Stream {
        /// The table or view whose changes it lists; none where whoever read
        /// the catalog may not see it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    Pipe {
        #[serde(default, skip_serializing_if = "is_false")]
        auto_ingest: bool,
    },
    Event {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schedule: Option<String>,
        enabled: bool,
    },
    ExternalTable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        location: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<String>,
    },
    Synonym {
        /// Up to four parts: server, database, schema, name.
        stands_for: String,
    },
    AgentJob {
        enabled: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        steps: Vec<AgentJobStep>,
        /// Each schedule in words: `every day at 02:00`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        schedules: Vec<String>,
    },
    Stage {
        /// None for a stage inside the platform.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        /// Whether it has credentials, which are never part of a snapshot.
        #[serde(default, skip_serializing_if = "is_false")]
        has_credentials: bool,
    },
    Sequence {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        increment: Option<String>,
    },
}

/// A procedure or a function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefinedRoutine {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<DefinedParameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<String>,
    /// The language of its body, in upper case; SQL where it names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_as: Option<RunsAs>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefinedParameter {
    pub name: String,
    #[serde(rename = "type")]
    pub data_type: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub output: bool,
}

/// Whose rights a routine runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RunsAs {
    Owner,
    Caller,
    /// Of a user it names.
    Other,
}

/// One step of a SQL Server Agent job, in the order they run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AgentJobStep {
    pub name: String,
    /// `TSQL`, `PowerShell`, `SSIS`, …
    pub subsystem: String,
    /// The database a T-SQL step runs in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// Of a T-SQL step alone: any other's text is no SQL, and may hold a
    /// password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<DefinitionText>,
}

/// An object's SQL, and how much of a statement it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefinitionText {
    pub is: TextForm,
    #[serde(flatten)]
    pub held: TextHeld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TextForm {
    /// The whole statement that makes the object, or a script.
    Statement,
    /// The query of a view.
    Query,
    /// What a routine, a task, an alert or a pipe runs.
    Body,
}

/// Where a text is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum TextHeld {
    /// In the store beside the snapshot, by the SHA-256 of its bytes.
    Stored {
        sha256: String,
        size: u64,
    },
    Inline {
        text: String,
    },
    Unavailable {
        unavailable: WhyUnavailable,
    },
}

/// Why a snapshot has no text of an object that has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WhyUnavailable {
    Encrypted,
    /// Whoever read the catalog may see the object and not its text.
    NotGranted,
    /// The platform shows the text to the owner alone.
    Secure,
    /// The pull was told to leave it out.
    NotPulled,
}

impl fmt::Display for WhyUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Encrypted => "encrypted",
            Self::NotGranted => "not granted",
            Self::Secure => "shown to its owner alone",
            Self::NotPulled => "not pulled",
        })
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn yes() -> bool {
    true
}

impl DefinitionKind {
    /// Its name, as a snapshot writes it.
    pub fn name(&self) -> &'static str {
        match self {
            Self::View { .. } => "view",
            Self::MaterializedView { .. } => "materialized_view",
            Self::DynamicTable { .. } => "dynamic_table",
            Self::StreamingTable => "streaming_table",
            Self::Procedure(_) => "procedure",
            Self::Function(_) => "function",
            Self::Trigger { .. } => "trigger",
            Self::Task { .. } => "task",
            Self::Alert { .. } => "alert",
            Self::Stream { .. } => "stream",
            Self::Pipe { .. } => "pipe",
            Self::Event { .. } => "event",
            Self::ExternalTable { .. } => "external_table",
            Self::Synonym { .. } => "synonym",
            Self::AgentJob { .. } => "agent_job",
            Self::Stage { .. } => "stage",
            Self::Sequence { .. } => "sequence",
        }
    }
}

impl CatalogDefinition {
    /// Each text it has: its own, then those of a job's steps.
    pub fn texts(&self) -> impl Iterator<Item = &DefinitionText> {
        let steps = match &self.kind {
            DefinitionKind::AgentJob { steps, .. } => steps.as_slice(),
            DefinitionKind::View { .. }
            | DefinitionKind::MaterializedView { .. }
            | DefinitionKind::DynamicTable { .. }
            | DefinitionKind::StreamingTable
            | DefinitionKind::Procedure(_)
            | DefinitionKind::Function(_)
            | DefinitionKind::Trigger { .. }
            | DefinitionKind::Task { .. }
            | DefinitionKind::Alert { .. }
            | DefinitionKind::Stream { .. }
            | DefinitionKind::Pipe { .. }
            | DefinitionKind::Event { .. }
            | DefinitionKind::ExternalTable { .. }
            | DefinitionKind::Synonym { .. }
            | DefinitionKind::Stage { .. }
            | DefinitionKind::Sequence { .. } => &[],
        };
        let steps = steps.iter().filter_map(|step| step.text.as_ref());
        self.text.iter().chain(steps)
    }

    /// Those of [`Self::texts`], to change.
    pub fn texts_mut(&mut self) -> impl Iterator<Item = &mut DefinitionText> {
        let steps = match &mut self.kind {
            DefinitionKind::AgentJob { steps, .. } => steps.as_mut_slice(),
            DefinitionKind::View { .. }
            | DefinitionKind::MaterializedView { .. }
            | DefinitionKind::DynamicTable { .. }
            | DefinitionKind::StreamingTable
            | DefinitionKind::Procedure(_)
            | DefinitionKind::Function(_)
            | DefinitionKind::Trigger { .. }
            | DefinitionKind::Task { .. }
            | DefinitionKind::Alert { .. }
            | DefinitionKind::Stream { .. }
            | DefinitionKind::Pipe { .. }
            | DefinitionKind::Event { .. }
            | DefinitionKind::ExternalTable { .. }
            | DefinitionKind::Synonym { .. }
            | DefinitionKind::Stage { .. }
            | DefinitionKind::Sequence { .. } => &mut [],
        };
        let steps = steps.iter_mut().filter_map(|step| step.text.as_mut());
        self.text.iter_mut().chain(steps)
    }
}

/// Where the texts a snapshot refers to are read from.
pub trait DefinitionStore {
    /// The text whose bytes have this SHA-256 and number `size`, checked
    /// against both.
    fn text(&self, sha256: &str, size: u64) -> Result<Arc<str>, CatalogError>;
}

impl DefinitionText {
    /// The text, from `store` where it is not inline; or why there is none.
    pub fn read(
        &self,
        store: Option<&dyn DefinitionStore>,
    ) -> Result<Result<Arc<str>, WhyUnavailable>, CatalogError> {
        match (&self.held, store) {
            (TextHeld::Inline { text }, _) => Ok(Ok(Arc::from(text.as_str()))),
            (TextHeld::Unavailable { unavailable }, _) => Ok(Err(*unavailable)),
            (TextHeld::Stored { sha256, size }, Some(store)) => store.text(sha256, *size).map(Ok),
            (TextHeld::Stored { sha256, .. }, None) => Err(CatalogError::Corrupt {
                sha256: sha256.clone(),
                reason: "the file of definitions beside the snapshot is missing".to_string(),
            }),
        }
    }
}
