// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Public identity types — identifier names, qualified table refs, column
//! refs, object refs, principal refs, scope identifiers.
//!
//! Every type here is part of the v1 customer-facing fact-base contract.
//! Field renames after v1 ship are major-version breaking.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::lexer::token::Span;

use super::catalog::{CatalogTag, ColumnLineage, DeclaredFrom, Nullability, TaintLabel};
use super::literal::DataType;

/// A SQL identifier. Carries the `raw` form (as written, with quoting and
/// case preserved) and the `normalized` form used for case-insensitive
/// matching.
///
/// Normalization is dialect-aware (Snowflake/BigQuery/MySQL/MSSQL fold
/// unquoted to UPPERCASE; PostgreSQL/Databricks fold to lowercase).
/// Custom rule files match against `normalized` for portability across
/// the corpus, or against `raw` with `matches:` glob when case-preserving
/// matching is needed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Identifier"))]
pub struct IdentName {
    pub raw: String,
    pub normalized: String,
    /// What the name is, and where the source writes its text
    /// ([`TextOrigin`]).
    #[serde(skip, default = "TextOrigin::printed")]
    pub(crate) origin: TextOrigin,
}

/// What a fact string is, and where the statement writes it, as a report
/// decides whether to print it. Every string built from the statement's
/// text names its role and the span it is read from; none has a default.
/// It is no part of the fact: two facts that differ only in it are equal.
#[derive(Debug, Clone, Copy)]
pub enum TextOrigin {
    /// A value the statement writes at this span — data it compares,
    /// stores or passes on, a URL, a path, free text: printed with each
    /// secret it holds masked (`super::secrets::printed_text`).
    Value(Span),
    /// A name whose text is the text at this span — an object's, a
    /// column's, a role's, a key's, a type's or a documented kind's —
    /// written as an identifier or as a string: printed as written. A name
    /// is never a secret.
    Name(Span),
    /// A name read out of the string at this span, which holds other text
    /// too (a specification's YAML): printed as a [`Self::Name`] is.
    NameIn(Span),
    /// Text the engine or a catalog makes, which no statement writes.
    Plain,
    /// Read back from a printed fact, masked already where it was printed.
    Printed,
}

impl PartialEq for TextOrigin {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for TextOrigin {}

impl std::hash::Hash for TextOrigin {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

/// A fact string the source writes, with where it writes it
/// ([`TextOrigin`]): serialized as the string, each secret it holds masked
/// where a report prints it (`TextOrigin::printed_text`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(transparent)]
pub struct WrittenText {
    pub text: String,
    #[serde(skip, default = "TextOrigin::printed")]
    pub(crate) origin: TextOrigin,
}

impl WrittenText {
    /// `text`, a value the statement writes at `origin`
    /// ([`TextOrigin::Value`]).
    pub(crate) fn at(text: String, origin: Span) -> Self {
        Self {
            text,
            origin: TextOrigin::Value(origin),
        }
    }

    /// `text`, a name the statement writes at `origin` ([`TextOrigin::Name`]).
    pub(crate) fn name(text: String, origin: Span) -> Self {
        Self {
            text,
            origin: TextOrigin::Name(origin),
        }
    }

    /// `text`, which the engine or a catalog makes ([`TextOrigin::Plain`]).
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            origin: TextOrigin::Plain,
        }
    }

    /// `text`, made of what `origin` says.
    pub fn of(text: String, origin: TextOrigin) -> Self {
        Self { text, origin }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::ops::Deref for WrittenText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

impl Serialize for WrittenText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.origin.printed_text(&self.text) {
            Some(printed) => serializer.serialize_str(&printed),
            None => serializer.serialize_str(&self.text),
        }
    }
}

/// Read back from a serialized fact, where it is never written.
impl<'de> Deserialize<'de> for TextOrigin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(deserializer).map(|_| Self::Printed)
    }
}

impl TextOrigin {
    /// Read back from a printed fact; the default of a field serde skips.
    pub(crate) fn printed() -> Self {
        Self::Printed
    }

    /// The span the text is read from, where the statement writes it.
    pub(crate) fn span(self) -> Option<Span> {
        match self {
            Self::Value(span) | Self::Name(span) | Self::NameIn(span) => Some(span),
            Self::Plain | Self::Printed => None,
        }
    }

    /// `text`, a fact string with this origin, as a report prints it,
    /// where that differs: a value holding a secret, each secret it holds
    /// masked ([`super::secrets::printed_text`]). A name, and text the
    /// engine makes, print as they are.
    pub(crate) fn printed_text(self, text: &str) -> Option<String> {
        match self {
            Self::Value(span) => super::secrets::printed_text(Some(span), text),
            Self::Name(_) | Self::NameIn(_) | Self::Plain | Self::Printed => None,
        }
    }

    /// Whether a report masks any of `text`, a fact string with this
    /// origin, where it prints it ([`Self::printed`]).
    pub(crate) fn masked_in_print(self, text: &str) -> bool {
        self.printed_text(text).is_some()
    }
}

impl Serialize for IdentName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        // A column's name may be its expression's text, numbers and all.
        let text = |text: &str| -> String {
            self.origin
                .printed_text(text)
                .unwrap_or_else(|| text.to_string())
        };
        let mut out = serializer.serialize_struct("IdentName", 2)?;
        out.serialize_field("raw", &text(&self.raw))?;
        out.serialize_field("normalized", &text(&self.normalized))?;
        out.end()
    }
}

impl IdentName {
    /// The name `raw` spells, made of what `origin` says; its normalized
    /// form folded as the dialect in force folds a relation's name.
    pub fn of(raw: impl Into<String>, origin: TextOrigin) -> Self {
        Self::of_as(raw, origin, crate::dialect::NameKind::Relation)
    }

    /// The name of `kind` `raw` spells, made of what `origin` says; its
    /// normalized form folded as the dialect in force folds such a name.
    pub fn of_as(
        raw: impl Into<String>,
        origin: TextOrigin,
        kind: crate::dialect::NameKind,
    ) -> Self {
        let raw = raw.into();
        let normalized = crate::ir::normalize::normalize_identifier_as(&raw, kind);
        Self {
            raw,
            normalized,
            origin,
        }
    }

    /// The name of `kind` that folds to `key`, which the engine makes
    /// ([`TextOrigin::Plain`]), spelled so that it reads back as that name.
    #[doc(hidden)]
    pub fn of_key(
        key: &crate::context::node_metadata::IdentKey,
        kind: crate::dialect::NameKind,
    ) -> Self {
        Self {
            raw: crate::ir::lower::written_as(key, kind)
                .unwrap_or_else(|| key.as_str().to_string()),
            normalized: key.as_str().to_string(),
            origin: TextOrigin::Plain,
        }
    }

    /// A column's `name`, made of what `origin` says: folded as it is
    /// compared, and spelled so that it reads back as that name.
    #[doc(hidden)]
    pub fn column(name: &crate::ir::column::ColumnName, origin: TextOrigin) -> Self {
        Self {
            raw: name.written(),
            normalized: name.key().into_inner(),
            origin,
        }
    }

    /// Where the statement writes the name, where it does.
    #[doc(hidden)]
    pub fn written_span(&self) -> Option<Span> {
        self.origin.span()
    }

    /// The name `raw` spells, which the engine or a catalog makes
    /// ([`TextOrigin::Plain`]), folded as a relation's name.
    pub fn plain(raw: impl Into<String>) -> Self {
        Self::of_as(raw, TextOrigin::Plain, crate::dialect::NameKind::Relation)
    }

    /// The name of `kind` `raw` spells, which the engine or a catalog makes
    /// ([`TextOrigin::Plain`]).
    pub fn plain_as(raw: impl Into<String>, kind: crate::dialect::NameKind) -> Self {
        Self::of_as(raw, TextOrigin::Plain, kind)
    }

    /// The name of `kind` `raw` spells, which the statement writes at
    /// `origin` ([`TextOrigin::Name`]).
    pub(crate) fn written_as(
        raw: impl Into<String>,
        origin: Span,
        kind: crate::dialect::NameKind,
    ) -> Self {
        Self::of_as(raw, TextOrigin::Name(origin), kind)
    }

    /// The name of a routine `raw` spells, which the statement writes at
    /// `origin`: each part folded as the dialect compares a routine's
    /// reference ([`crate::dialect::normalize_routine_name`]; BigQuery
    /// keeps a routine's case), joined with `.`.
    pub(crate) fn routine_written(raw: impl Into<String>, origin: Span) -> Self {
        Self::qualified_written(raw, origin, crate::dialect::NameKind::Routine)
    }

    /// The name of an object whose own name is of `own` that `raw` spells,
    /// which the statement writes at `origin`: its qualifiers folded as a
    /// database's or schema's, its own name as a name of `own`
    /// ([`crate::dialect::normalize_qualified_name`]), joined with `.`.
    pub(crate) fn qualified_written(
        raw: impl Into<String>,
        origin: Span,
        own: crate::dialect::NameKind,
    ) -> Self {
        let raw = raw.into();
        let parts = crate::ir::lower_ddl::split_qualified(&raw);
        let written: Vec<&str> = parts.iter().map(String::as_str).collect();
        let normalized = crate::dialect::normalize_qualified_name(&written, own).join(".");
        Self {
            raw,
            normalized,
            origin: TextOrigin::Name(origin),
        }
    }

    /// The name, which the statement writes at `origin` ([`TextOrigin::Name`]).
    pub(crate) fn written_at(mut self, origin: Span) -> Self {
        self.origin = TextOrigin::Name(origin);
        self
    }

    /// Build from a pre-normalized pair, made of what `origin` says.
    pub fn from_parts(
        raw: impl Into<String>,
        normalized: impl Into<String>,
        origin: TextOrigin,
    ) -> Self {
        Self {
            raw: raw.into(),
            normalized: normalized.into(),
            origin,
        }
    }
}

/// The folded parts of a qualified name joined with `.`, as
/// [`TableRef::canonical`] writes them: a part holding a `.` or a `"` is
/// written in double quotes, each `"` in it doubled, so a name of one part
/// never reads as a name of several.
pub(crate) fn join_canonical<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for (at, part) in parts.into_iter().enumerate() {
        if at > 0 {
            out.push('.');
        }
        match part.contains(['.', '"']) {
            true => {
                out.push('"');
                out.push_str(&part.replace('"', "\"\""));
                out.push('"');
            }
            false => out.push_str(part),
        }
    }
    out
}

/// The parts of a name `join_canonical` wrote: split at each dot outside
/// quotes, a quoted part unquoted.
pub fn split_canonical(name: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut quoted = false;
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                chars.next();
                part.push('"');
            }
            ('"', true) => quoted = false,
            ('"', false) if part.is_empty() => quoted = true,
            ('.', false) => parts.push(std::mem::take(&mut part)),
            (c, _) => part.push(c),
        }
    }
    parts.push(part);
    parts
}

/// `written`, a qualified name as a rule or a list writes it, in the form
/// [`TableRef::canonical`] takes under the thread's folding: its parts read
/// as a relation's are (`crate::ir::utils::relation_written_parts`), each
/// folded as the dialect folds a relation's name, quotes removed.
pub(crate) fn canonical_of_written(written: &str) -> String {
    let parts = crate::ir::lower_ddl::split_qualified_keeping_empty(written)
        .into_iter()
        .map(|part| (!part.is_empty()).then_some(part))
        .collect();
    let folded: Vec<String> = crate::ir::utils::relation_written_parts(parts)
        .iter()
        .map(|part| {
            part.as_deref()
                .map(|s| {
                    crate::ir::normalize::normalize_identifier_as(
                        s,
                        crate::dialect::NameKind::Relation,
                    )
                })
                .unwrap_or_default()
        })
        .collect();
    join_canonical(folded.iter().map(String::as_str))
}

/// A fully-qualified table reference. Customer rules match against
/// `canonical` for the cross-dialect-stable identity, or against
/// `name` / `schema` / `database` for component-level matching.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TableReference"))]
pub struct TableRef {
    pub name: IdentName,
    pub schema: Option<IdentName>,
    pub database: Option<IdentName>,
    /// Linked-server name for a T-SQL four-part reference
    /// (`server.database.schema.object`). `None` for the common
    /// three-part-or-fewer case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<IdentName>,
    /// `[server.]database.schema.table` joined with normalized component
    /// forms; a part holding a `.` is written in double quotes.
    pub canonical: String,
    /// The same parts joined as the statement wrote them.
    #[serde(default)]
    pub written: String,
    pub source_span: Option<Span>,
    /// Why the reference names no table the check knows, where it names
    /// none: which table it is is known only when the statement runs, and
    /// no catalog entry, policy or exception scoped to tables is matched
    /// against it. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<UnknownTable>,
    /// What the reference is, and where the source writes its text
    /// ([`TextOrigin`]).
    #[serde(skip, default = "TextOrigin::printed")]
    pub(crate) origin: TextOrigin,
    /// Where the object is found: a table the session holds takes no part
    /// from the session ([`Self::placed_in`]).
    #[serde(skip, default)]
    pub(crate) scope: crate::ir::ddl_plan::NameScope,
}

/// Why a table reference names no table the check knows.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "cause", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "UnknownTable"))]
pub enum UnknownTable {
    /// The statement computes the name when it runs, as `IDENTIFIER(:p)`
    /// does when no value for `:p` is given. `name` and `written` hold the
    /// reference as written, and the table has no schema or database.
    NamedAtRunTime,
    /// The name leaves out `parts` for the session to give, and the
    /// session's value for each is not known where the statement is
    /// checked, as after an earlier call's `USE` on a server whose calls
    /// may or may not keep it. The parts the name writes are kept; the
    /// others are absent.
    SessionPartUnknown { parts: Vec<NamePart> },
    /// The files at a path, read or written as a table in a data source
    /// format (Databricks ``delta.`s3://lake/orders` ``): no table of the
    /// catalog. `schema` is the format and `name` the path, and the session
    /// gives no part.
    FilePath,
    /// The files of a named stage (Snowflake `@db.s.stg/path`), read as a
    /// table: `name`, `schema` and `database` are the stage's.
    Stage,
    /// The files of a table's own stage (Snowflake `@%t`, or a load with no
    /// `FROM`): `name`, `schema` and `database` are the table's.
    TableStage,
    /// The files of the user's own stage (Snowflake `@~`): `name` is the
    /// reference as written.
    UserStage,
    /// The files at a storage location written as a string (`'s3://…'`):
    /// `name` is the location, and the session gives no part.
    Location,
    /// The result of an earlier statement of a Snowflake flow (`->>`):
    /// `FROM $1` reads statement `position`'s. `name` is the `$n` as
    /// written.
    StatementResult { position: u32 },
    /// The rows of a query another server runs, read or written as a
    /// table (SQL Server `INSERT INTO OPENQUERY(srv, 'q') …`, `UPDATE
    /// OPENQUERY(…) SET …`): `name` is the function and `server` the server
    /// it runs on; the table the query reads is in its text.
    RemoteQuery,
}

/// A part of a relation's name the session may give.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "NamePart"))]
pub enum NamePart {
    /// The first of three name levels: a database, a Databricks catalog.
    Database,
    Schema,
}

impl NamePart {
    /// The name part of the session part `part`.
    pub(crate) fn of(part: crate::ir::SessionPart) -> Self {
        match part {
            crate::ir::SessionPart::Database => NamePart::Database,
            crate::ir::SessionPart::Schema => NamePart::Schema,
        }
    }
}

impl UnknownTable {
    /// The cause the plan's `unknown` gives.
    pub(crate) fn of(unknown: &crate::context::node_metadata::UnknownName) -> Self {
        use crate::context::node_metadata::UnknownName;
        match unknown {
            UnknownName::AtRunTime => UnknownTable::NamedAtRunTime,
            UnknownName::SessionParts(parts) => UnknownTable::SessionPartUnknown {
                parts: parts.iter().copied().map(NamePart::of).collect(),
            },
            UnknownName::FilePath => UnknownTable::FilePath,
            UnknownName::Stage => UnknownTable::Stage,
            UnknownName::TableStage => UnknownTable::TableStage,
            UnknownName::UserStage => UnknownTable::UserStage,
            UnknownName::Location => UnknownTable::Location,
            UnknownName::StatementResult { position } => UnknownTable::StatementResult {
                position: *position,
            },
            UnknownName::RemoteQuery => UnknownTable::RemoteQuery,
        }
    }

    /// The plan's `unknown` this cause gives back.
    pub(crate) fn name(&self) -> crate::context::node_metadata::UnknownName {
        use crate::context::node_metadata::UnknownName;
        match self {
            UnknownTable::NamedAtRunTime => UnknownName::AtRunTime,
            UnknownTable::SessionPartUnknown { parts } => UnknownName::SessionParts(
                parts
                    .iter()
                    .map(|part| match part {
                        NamePart::Database => crate::ir::SessionPart::Database,
                        NamePart::Schema => crate::ir::SessionPart::Schema,
                    })
                    .collect(),
            ),
            UnknownTable::FilePath => UnknownName::FilePath,
            UnknownTable::Stage => UnknownName::Stage,
            UnknownTable::TableStage => UnknownName::TableStage,
            UnknownTable::UserStage => UnknownName::UserStage,
            UnknownTable::Location => UnknownName::Location,
            UnknownTable::StatementResult { position } => UnknownName::StatementResult {
                position: *position,
            },
            UnknownTable::RemoteQuery => UnknownName::RemoteQuery,
        }
    }
}

/// A table reference as it serializes: its text masked whole where a
/// report prints it and it is a value holding a secret
/// (`TextOrigin::masked_in_print`); a name prints as written.
impl Serialize for TableRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        #[derive(Serialize)]
        struct Masked {
            raw: &'static str,
            normalized: &'static str,
        }
        let masked = self.origin.masked_in_print(&self.written);
        let part = Masked {
            raw: super::MASKED_VALUE,
            normalized: super::MASKED_VALUE,
        };
        let fields = 6 + usize::from(self.server.is_some()) + usize::from(self.unknown.is_some());
        let mut out = serializer.serialize_struct("TableRef", fields)?;
        match masked {
            true => {
                out.serialize_field("name", &part)?;
                out.serialize_field("schema", &self.schema.as_ref().map(|_| &part))?;
                out.serialize_field("database", &self.database.as_ref().map(|_| &part))?;
                match &self.server {
                    Some(_) => out.serialize_field("server", &part)?,
                    None => out.skip_field("server")?,
                }
                out.serialize_field("canonical", super::MASKED_VALUE)?;
                out.serialize_field("written", super::MASKED_VALUE)?;
            }
            false => {
                out.serialize_field("name", &self.name)?;
                out.serialize_field("schema", &self.schema)?;
                out.serialize_field("database", &self.database)?;
                match &self.server {
                    Some(server) => out.serialize_field("server", server)?,
                    None => out.skip_field("server")?,
                }
                out.serialize_field("canonical", &self.canonical)?;
                out.serialize_field("written", &self.written)?;
            }
        }
        out.serialize_field("source_span", &self.source_span)?;
        match &self.unknown {
            Some(unknown) => out.serialize_field("unknown", unknown)?,
            None => out.skip_field("unknown")?,
        }
        out.end()
    }
}

impl TableRef {
    /// Construct from raw parts; computes `canonical` from normalized
    /// components. The result has no linked-server component; use
    /// [`Self::with_server`] for a four-part reference.
    /// Its `source_span` is `origin`'s span.
    pub fn new(
        name: IdentName,
        schema: Option<IdentName>,
        database: Option<IdentName>,
        origin: TextOrigin,
    ) -> Self {
        let source_span = origin.span();
        let canonical = Self::compute_canonical(None, &database, &schema, &name);
        let written = Self::compute_written(None, &database, &schema, &name);
        Self {
            name,
            schema,
            database,
            server: None,
            canonical,
            written,
            source_span,
            unknown: None,
            origin,
            scope: crate::ir::ddl_plan::NameScope::Catalog,
        }
    }

    /// The reference `written`, whose name the statement computes when it
    /// runs ([`UnknownTable::NamedAtRunTime`]).
    pub fn named_when_run(written: IdentName, origin: TextOrigin) -> Self {
        Self {
            unknown: Some(UnknownTable::NamedAtRunTime),
            ..Self::new(written, None, None, origin)
        }
    }

    /// The relation as a statement's relational lowering names the ones it
    /// reads and writes, `sql` being the text it is written in: a name the
    /// statement computes when it runs (`IDENTIFIER(:t)` with no value for
    /// `:t`) is that, with no part a session gives; any other takes the
    /// parts it omits from `session` ([`crate::ir::SessionContext::place`]),
    /// and names no table the check knows where `session` does not know one
    /// of them.
    pub(crate) fn placed_in(&self, sql: &str, session: &crate::ir::SessionContext) -> Self {
        // A table variable is the session's own: no part comes from it.
        let held = match self.scope {
            crate::ir::ddl_plan::NameScope::Session => true,
            crate::ir::ddl_plan::NameScope::Catalog | crate::ir::ddl_plan::NameScope::Temporary => {
                false
            }
        };
        if self.unknown.is_some() || held {
            return self.clone();
        }
        let written = self
            .source_span
            .and_then(|span| crate::ir::utils::slice_span(sql, span));
        if written.is_some_and(crate::ir::utils::written_at_run_time) {
            return Self::named_when_run(self.name.clone(), self.origin);
        }
        // The files at a path: no part comes from the session.
        if written
            .and_then(crate::ir::utils::file_path_table)
            .is_some()
        {
            return Self {
                unknown: Some(UnknownTable::FilePath),
                ..self.clone()
            };
        }
        let mut database = self.database.as_ref().map(|part| part.raw.clone());
        let mut schema = self.schema.as_ref().map(|part| part.raw.clone());
        let unknown = self.scope.place(session, &mut database, &mut schema);
        // A temporary table's parts are the dialect's, over any written.
        let written_kept = match self.scope {
            crate::ir::ddl_plan::NameScope::Catalog | crate::ir::ddl_plan::NameScope::Session => {
                true
            }
            crate::ir::ddl_plan::NameScope::Temporary => false,
        };
        let part = |kept: &Option<IdentName>, placed: Option<String>| {
            let placed =
                || placed.map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation));
            match written_kept {
                true => kept.clone().or_else(placed),
                false => placed().or_else(|| kept.clone()),
            }
        };
        let mut placed = Self::new(
            self.name.clone(),
            part(&self.schema, schema),
            part(&self.database, database),
            self.origin,
        )
        .with_server(self.server.clone());
        if !unknown.is_empty() {
            placed.unknown = Some(UnknownTable::SessionPartUnknown {
                parts: unknown.into_iter().map(NamePart::of).collect(),
            });
        }
        placed
    }

    /// `self` with `written` read from `sql`, the text of its statement:
    /// where a part the statement writes at `source_span` names several
    /// parts (BigQuery's `` `project.dataset.table` ``), `written` holds it
    /// as written, after the parts the session gives; any other reference
    /// keeps the parts joined.
    pub(crate) fn with_written_in(mut self, sql: &str) -> Self {
        let Some(span) = self.source_span else {
            return self;
        };
        let Some(text) = crate::ir::utils::slice_span(sql, span) else {
            return self;
        };
        let segments: Vec<String> = crate::ir::utils::dotted_name_segments(text, span.start)
            .iter()
            .filter_map(|segment| crate::ir::utils::slice_span(sql, *segment))
            .map(|segment| segment.trim().to_string())
            .collect();
        if segments.is_empty() || segments.iter().any(String::is_empty) {
            return self;
        }
        let pieces =
            crate::ir::utils::relation_written_parts(segments.iter().cloned().map(Some).collect())
                .len();
        let parts: Vec<&IdentName> = [
            self.server.as_ref(),
            self.database.as_ref(),
            self.schema.as_ref(),
            Some(&self.name),
        ]
        .into_iter()
        .flatten()
        .collect();
        if pieces == segments.len() || pieces > parts.len() {
            return self;
        }
        let placed = parts.len() - pieces;
        let mut written: Vec<String> = parts[..placed]
            .iter()
            .map(|part| part.raw.clone())
            .collect();
        written.extend(segments);
        self.written = written.join(".");
        self
    }

    /// The routine `identity` names, the parts it leaves out as `session`
    /// gives them: a call writes `written` for its own name, or a synonym's
    /// where another stands for it.
    #[doc(hidden)]
    pub fn of_routine(
        identity: &super::reasoning::TableIdentity,
        written: &IdentName,
        session: &crate::ir::SessionContext,
    ) -> Self {
        use crate::dialect::NameKind;
        let part = |key: &crate::IdentKey| {
            let name = key.as_str().to_string();
            IdentName::from_parts(name.clone(), name, TextOrigin::Plain)
        };
        let own = IdentName::plain_as(written.raw.as_str(), NameKind::Relation);
        let name = match own.normalized == identity.name.as_str() {
            true => IdentName::plain_as(written.raw.as_str(), NameKind::Routine),
            false => part(&identity.name),
        };
        Self::new(
            name,
            identity.schema.as_ref().map(part),
            identity.database.as_ref().map(part),
            TextOrigin::Plain,
        )
        .placed_in("", session)
    }

    /// This routine on the linked server `server`, where its name names one.
    #[doc(hidden)]
    pub fn on_server(self, server: Option<&crate::IdentKey>) -> Self {
        let Some(server) = server else {
            return self;
        };
        let name = server.as_str().to_string();
        self.with_server(Some(IdentName::from_parts(
            name.clone(),
            name,
            TextOrigin::Plain,
        )))
    }

    /// The object of this name in `schema` of the database in use, whatever
    /// parts the name writes.
    pub(crate) fn placed_in_schema(&self, schema: &str) -> Self {
        let schema = IdentName::plain_as(schema, crate::dialect::NameKind::Relation);
        Self::new(self.name.clone(), Some(schema), None, self.origin)
    }

    /// This name in `owner`'s database, where it names none: T-SQL's
    /// history table is in its table's database. A name written alone takes
    /// `owner`'s schema too; one written with its database, or unknown, is
    /// as written.
    pub(crate) fn placed_in_database_of(&self, owner: &TableRef) -> Self {
        if self.unknown.is_some() || self.database.is_some() {
            return self.clone();
        }
        Self {
            unknown: owner.unknown.clone(),
            ..Self::new(
                self.name.clone(),
                self.schema.clone().or_else(|| owner.schema.clone()),
                owner.database.clone(),
                self.origin,
            )
            .with_server(owner.server.clone())
        }
    }

    /// The name a `RENAME TO` gives `owner`, where the dialect keeps the
    /// renamed object in its schema: a name written alone takes `owner`'s
    /// server, database and schema, and what of them is unknown; one written
    /// with a schema is as written.
    pub(crate) fn placed_beside(&self, owner: &TableRef) -> Self {
        if self.unknown.is_some() || self.schema.is_some() || self.database.is_some() {
            return self.clone();
        }
        Self {
            unknown: owner.unknown.clone(),
            ..Self::new(
                self.name.clone(),
                owner.schema.clone(),
                owner.database.clone(),
                self.origin,
            )
            .with_server(owner.server.clone())
        }
    }

    /// `self` with its own name compared as a name of `kind`, as the dialect
    /// compares one ([`ObjectKind::name_kind`]); its qualifiers stay a
    /// relation's.
    pub(crate) fn named_as(mut self, kind: crate::dialect::NameKind) -> Self {
        self.name = IdentName::of_as(self.name.raw, self.name.origin, kind);
        self.canonical = Self::compute_canonical(
            self.server.as_ref(),
            &self.database,
            &self.schema,
            &self.name,
        );
        self
    }

    /// Attach a linked-server component (T-SQL four-part reference) and
    /// recompute `canonical` with the server prefix.
    pub fn with_server(mut self, server: Option<IdentName>) -> Self {
        self.canonical =
            Self::compute_canonical(server.as_ref(), &self.database, &self.schema, &self.name);
        self.written =
            Self::compute_written(server.as_ref(), &self.database, &self.schema, &self.name);
        self.server = server;
        self
    }

    fn compute_written(
        server: Option<&IdentName>,
        database: &Option<IdentName>,
        schema: &Option<IdentName>,
        name: &IdentName,
    ) -> String {
        let base = match (database, schema) {
            (Some(db), Some(sc)) => format!("{}.{}.{}", db.raw, sc.raw, name.raw),
            (None, Some(sc)) => format!("{}.{}", sc.raw, name.raw),
            (Some(db), None) => format!("{}..{}", db.raw, name.raw),
            (None, None) => name.raw.clone(),
        };
        match server {
            Some(srv) => format!("{}.{}", srv.raw, base),
            None => base,
        }
    }

    fn compute_canonical(
        server: Option<&IdentName>,
        database: &Option<IdentName>,
        schema: &Option<IdentName>,
        name: &IdentName,
    ) -> String {
        fn part(ident: &IdentName) -> &str {
            ident.normalized.as_str()
        }
        let base: Vec<&str> = match (database, schema) {
            (Some(db), Some(sc)) => vec![part(db), part(sc), part(name)],
            (None, Some(sc)) => vec![part(sc), part(name)],
            (Some(db), None) => vec![part(db), "", part(name)],
            (None, None) => vec![part(name)],
        };
        join_canonical(server.map(part).into_iter().chain(base))
    }
}

/// A column reference. Carries analytical attributes (nullability,
/// taint, lineage) and catalog-driven tags.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ColumnReference"))]
pub struct ColumnRef {
    pub name: IdentName,
    /// The table, model or DML target the column belongs to, where the
    /// engine knows it; for a column of a table function a user defined, the
    /// function. `None` for a column of a CTE, a subquery or an expression,
    /// and for one no source is known to hold.
    pub table: Option<TableRef>,
    pub source_span: Option<Span>,
    /// The type the catalog, or a `CREATE TABLE` or `ALTER TABLE` in the
    /// files checked, declares.
    pub data_type: Option<DataType>,
    /// What declares `data_type`; absent where that is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type_from: Option<DeclaredFrom>,
    pub catalog_tags: Vec<CatalogTag>,
    pub nullability: Nullability,
    /// What declares the column nullable or `NOT NULL`, where `nullability`
    /// is `catalog_nullable`, `catalog_non_nullable`, or `derived_nullable`
    /// with the reason `derived_from_nullable_inputs`. Absent for any other,
    /// for a column of several tables that say it differently, and where the
    /// rows the script wrote show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullability_from: Option<DeclaredFrom>,
    pub taint_labels: Vec<TaintLabel>,
    /// The table column the column is, unchanged, followed through CTEs and
    /// derived tables. Absent for a computed column, and where lineage is not
    /// analysed.
    pub lineage: Option<ColumnLineage>,
}

impl ColumnRef {
    /// Construct a minimal `ColumnRef` with no analytical or catalog
    /// projections. Used in test fixtures and as a default before
    /// IR-side enrichment.
    pub fn minimal(name: impl Into<IdentName>, table: Option<TableRef>) -> Self {
        Self {
            name: name.into(),
            table,
            source_span: None,
            data_type: None,
            data_type_from: None,
            catalog_tags: Vec::new(),
            nullability: Nullability::Unknown,
            nullability_from: None,
            taint_labels: Vec::new(),
            lineage: None,
        }
    }
}

/// A typed reference to a database object (table, view, policy, function,
/// etc.). The `kind` discriminator lets predicates match by kind without
/// inspecting the name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ObjectReference"))]
pub struct ObjectRef {
    pub kind: ObjectKind,
    pub name: TableRef,
}

impl ObjectRef {
    /// The object of `kind` `name` names, its own name compared as the
    /// dialect compares the name of such an object.
    pub fn new(kind: ObjectKind, name: TableRef) -> Self {
        Self {
            kind,
            name: name.named_as(kind.name_kind()),
        }
    }
}

/// What sort of object a DDL action targets, or what kind of object a
/// privilege is granted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Table,
    View,
    MaterializedView,
    DynamicTable,
    ExternalTable,
    Schema,
    Database,
    Tag,
    Procedure,
    Function,
    /// PostgreSQL's routine: a function, a procedure or an aggregate, as
    /// `ALTER ROUTINE` names it.
    Routine,
    Trigger,
    Stage,
    /// A storage location a statement names by its URL or path
    /// (`'s3://lake/orders'`, `'/Volumes/main/landing/x.csv'`). It has no
    /// name a policy matches.
    StoragePath,
    FileFormat,
    Pipe,
    /// A Databricks pipeline flow (`CREATE FLOW`).
    Flow,
    Stream,
    ApiIntegration,
    StorageIntegration,
    ExternalAccessIntegration,
    NotificationIntegration,
    SecurityIntegration,
    CatalogIntegration,
    Warehouse,
    Task,
    Alert,
    NetworkRule,
    ResourceMonitor,
    Secret,
    Sequence,
    Role,
    User,
    Share,
    /// A Databricks Delta Sharing recipient: an organization shares are
    /// granted to.
    Recipient,
    /// A Databricks Delta Sharing provider: an organization that shares
    /// with this account.
    Provider,
    /// A Databricks attribute-based access policy (`CREATE POLICY`).
    AccessPolicy,
    Account,
    /// The current session, targeted by `ALTER SESSION SET/UNSET <param>`
    /// (the runtime-scoped analog of an account).
    Session,
    MaskingPolicy,
    RowAccessPolicy,
    NetworkPolicy,
    SessionPolicy,
    PasswordPolicy,
    AggregationPolicy,
    ProjectionPolicy,
    JoinPolicy,
    DataMetricFunction,
    ReplicationGroup,
    AuthenticationPolicy,
    PgExtension,
    PgDomain,
    PgType,
    PgPublication,
    PgSubscription,
    PgRule,
    BqModel,
    // ───────────── Databricks Unity Catalog ─────────────
    /// Top-level UC namespace targeted by `ON CATALOG <name>`.
    Catalog,
    /// UC volume targeted by `ON VOLUME <name>`.
    Volume,
    /// UC external location targeted by `ON EXTERNAL LOCATION <name>`.
    ExternalLocation,
    /// UC storage credential targeted by `ON STORAGE CREDENTIAL <name>`.
    StorageCredential,
    /// UC service credential targeted by `ON SERVICE CREDENTIAL <name>`.
    ServiceCredential,
    /// UC metastore-tier scope targeted by `ON METASTORE`.
    Metastore,
    /// Databricks `ON ANY FILE`: reading and writing storage paths
    /// directly. It has no name.
    AnyFile,
    /// Databricks `ON ANONYMOUS FUNCTION`: running functions not stored in
    /// the catalog. It has no name.
    AnonymousFunction,
    /// Redshift datashare (cross-account / cross-cluster data-sharing object).
    Datashare,
    /// Secondary access structure on a relation (`CREATE/ALTER/DROP INDEX`).
    Index,
    /// A named statistics object on a table's columns (`CREATE/ALTER/DROP
    /// STATISTICS`).
    Statistics,
    /// Redshift permission group (`CREATE/ALTER/DROP GROUP`).
    Group,
    /// Redshift Spectrum external schema (`CREATE EXTERNAL SCHEMA`).
    ExternalSchema,
    /// Snowflake replication/failover group (`ALTER FAILOVER GROUP`).
    FailoverGroup,
    /// Named alias for a base object (`CREATE/DROP SYNONYM`); the alias can point
    /// at a four-part `server.database.schema.object` (linked-server) referent.
    Synonym,
    /// Snowflake data exchange listing (`ON DATA EXCHANGE LISTING <name>`).
    Listing,
    /// Snowflake notebook.
    Notebook,
    /// Snowflake workspace.
    Workspace,
    /// Snowflake Cortex agent.
    Agent,
    /// Snowflake Cortex extension.
    CortexExtension,
    /// Snowflake Cortex Search service.
    CortexSearchService,
    /// Snowflake dataset.
    Dataset,
    /// Snowflake dbt project object.
    DbtProject,
    /// Snowflake DCM project.
    DcmProject,
    /// Snowflake ML experiment.
    Experiment,
    /// Snowflake gateway.
    Gateway,
    /// Snowflake Git repository clone.
    GitRepository,
    /// Snowflake image repository.
    ImageRepository,
    /// Snowflake maintenance policy.
    MaintenancePolicy,
    /// Snowflake MCP server.
    McpServer,
    ExternalMcpServer,
    /// Snowflake model registry model.
    Model,
    /// Snowflake model monitor.
    ModelMonitor,
    /// Snowflake packages policy.
    PackagesPolicy,
    /// Snowflake privacy policy.
    PrivacyPolicy,
    /// Snowflake restricted session scope.
    RestrictedSessionScope,
    /// Snowflake snapshot.
    Snapshot,
    /// An instance of a Snowflake class (`SNOWFLAKE.ML.FORECAST m`).
    ClassInstance,
    /// Snowflake snapshot policy.
    SnapshotPolicy,
    /// Snowflake snapshot set.
    SnapshotSet,
    /// Snowflake storage lifecycle policy.
    StorageLifecyclePolicy,
    /// Snowflake Native App application service.
    ApplicationService,
    /// Snowflake artifact repository.
    ArtifactRepository,
    /// Snowflake contact.
    Contact,
    /// Snowflake organization profile.
    OrganizationProfile,
    /// Snowflake Native App application.
    Application,
    /// Snowflake Native App application package.
    ApplicationPackage,
    /// Snowflake compute pool.
    ComputePool,
    /// Snowflake external volume.
    ExternalVolume,
    /// A connection: Snowflake's for client redirection and replication, or a Databricks connection to an external system.
    Connection,
    /// Snowflake Snowpark Container Services service.
    Service,
    /// Snowflake Streamlit app.
    Streamlit,
    /// Snowflake semantic view.
    SemanticView,
    /// An integration whose type the statement does not name (`ON INTEGRATION <name>`).
    Integration,
    /// Object-agnostic actions (BEGIN, COMMIT, USE, etc.).
    Generic,
}

impl ObjectKind {
    /// The kind of name an object of this kind's own name is, which says
    /// how the dialect compares it: a relation's (MySQL and BigQuery keep a
    /// table's, a view's, a database's or a dataset's case; MySQL a
    /// trigger's), a routine's, a principal's, or any other object's.
    pub(crate) fn name_kind(self) -> crate::dialect::NameKind {
        use crate::dialect::NameKind;
        match self {
            ObjectKind::Table
            | ObjectKind::View
            | ObjectKind::MaterializedView
            | ObjectKind::DynamicTable
            | ObjectKind::ExternalTable
            | ObjectKind::Schema
            | ObjectKind::Database
            | ObjectKind::Catalog
            | ObjectKind::Dataset
            | ObjectKind::ExternalSchema
            | ObjectKind::Sequence
            | ObjectKind::Synonym
            | ObjectKind::SemanticView
            | ObjectKind::Trigger => NameKind::Relation,
            ObjectKind::Procedure
            | ObjectKind::Function
            | ObjectKind::Routine
            | ObjectKind::DataMetricFunction
            | ObjectKind::AnonymousFunction => NameKind::Routine,
            ObjectKind::Role | ObjectKind::User | ObjectKind::Group => NameKind::Principal,
            ObjectKind::Tag
            | ObjectKind::Stage
            | ObjectKind::StoragePath
            | ObjectKind::FileFormat
            | ObjectKind::Pipe
            | ObjectKind::Flow
            | ObjectKind::Stream
            | ObjectKind::ApiIntegration
            | ObjectKind::StorageIntegration
            | ObjectKind::ExternalAccessIntegration
            | ObjectKind::NotificationIntegration
            | ObjectKind::SecurityIntegration
            | ObjectKind::CatalogIntegration
            | ObjectKind::Warehouse
            | ObjectKind::Task
            | ObjectKind::Alert
            | ObjectKind::NetworkRule
            | ObjectKind::ResourceMonitor
            | ObjectKind::Secret
            | ObjectKind::Share
            | ObjectKind::Recipient
            | ObjectKind::Provider
            | ObjectKind::AccessPolicy
            | ObjectKind::Account
            | ObjectKind::Session
            | ObjectKind::MaskingPolicy
            | ObjectKind::RowAccessPolicy
            | ObjectKind::NetworkPolicy
            | ObjectKind::SessionPolicy
            | ObjectKind::PasswordPolicy
            | ObjectKind::AggregationPolicy
            | ObjectKind::ProjectionPolicy
            | ObjectKind::JoinPolicy
            | ObjectKind::ReplicationGroup
            | ObjectKind::AuthenticationPolicy
            | ObjectKind::PgExtension
            | ObjectKind::PgDomain
            | ObjectKind::PgType
            | ObjectKind::PgPublication
            | ObjectKind::PgSubscription
            | ObjectKind::PgRule
            | ObjectKind::BqModel
            | ObjectKind::Volume
            | ObjectKind::ExternalLocation
            | ObjectKind::StorageCredential
            | ObjectKind::ServiceCredential
            | ObjectKind::Metastore
            | ObjectKind::AnyFile
            | ObjectKind::Datashare
            | ObjectKind::Index
            | ObjectKind::Statistics
            | ObjectKind::FailoverGroup
            | ObjectKind::Listing
            | ObjectKind::Notebook
            | ObjectKind::Workspace
            | ObjectKind::Agent
            | ObjectKind::CortexExtension
            | ObjectKind::CortexSearchService
            | ObjectKind::DbtProject
            | ObjectKind::DcmProject
            | ObjectKind::Experiment
            | ObjectKind::Gateway
            | ObjectKind::GitRepository
            | ObjectKind::ImageRepository
            | ObjectKind::MaintenancePolicy
            | ObjectKind::McpServer
            | ObjectKind::ExternalMcpServer
            | ObjectKind::Model
            | ObjectKind::ModelMonitor
            | ObjectKind::PackagesPolicy
            | ObjectKind::PrivacyPolicy
            | ObjectKind::RestrictedSessionScope
            | ObjectKind::Snapshot
            | ObjectKind::ClassInstance
            | ObjectKind::SnapshotPolicy
            | ObjectKind::SnapshotSet
            | ObjectKind::StorageLifecyclePolicy
            | ObjectKind::ApplicationService
            | ObjectKind::ArtifactRepository
            | ObjectKind::Contact
            | ObjectKind::OrganizationProfile
            | ObjectKind::Application
            | ObjectKind::ApplicationPackage
            | ObjectKind::ComputePool
            | ObjectKind::ExternalVolume
            | ObjectKind::Connection
            | ObjectKind::Service
            | ObjectKind::Streamlit
            | ObjectKind::Integration
            | ObjectKind::Generic => NameKind::Object,
        }
    }
}

impl From<&crate::ast::AstObjectKind> for ObjectKind {
    /// The kind of object the words of a statement name. A kind that is a
    /// table (`ICEBERG TABLE`) is a table; the kind of table it is, where
    /// facts carry one, is read apart.
    fn from(kind: &crate::ast::AstObjectKind) -> Self {
        use crate::ast::AstObjectKind as A;
        match kind {
            A::Table
            | A::IcebergTable
            | A::HybridTable
            | A::EventTable
            | A::InteractiveTable
            | A::OnlineFeatureTable => ObjectKind::Table,
            A::View => ObjectKind::View,
            A::MaterializedView => ObjectKind::MaterializedView,
            A::DynamicTable => ObjectKind::DynamicTable,
            A::ExternalTable => ObjectKind::ExternalTable,
            A::Schema => ObjectKind::Schema,
            A::Database => ObjectKind::Database,
            A::Warehouse => ObjectKind::Warehouse,
            A::User => ObjectKind::User,
            A::Role => ObjectKind::Role,
            A::Share => ObjectKind::Share,
            A::Account | A::ManagedAccount => ObjectKind::Account,
            A::Stage => ObjectKind::Stage,
            A::Function | A::TableFunction => ObjectKind::Function,
            A::Procedure => ObjectKind::Procedure,
            A::Routine => ObjectKind::Routine,
            A::Sequence => ObjectKind::Sequence,
            A::Synonym => ObjectKind::Synonym,
            A::Stream => ObjectKind::Stream,
            A::Task => ObjectKind::Task,
            A::Pipe => ObjectKind::Pipe,
            A::Tag => ObjectKind::Tag,
            A::NetworkRule => ObjectKind::NetworkRule,
            A::Alert => ObjectKind::Alert,
            A::MaskingPolicy => ObjectKind::MaskingPolicy,
            A::RowAccessPolicy => ObjectKind::RowAccessPolicy,
            A::AggregationPolicy => ObjectKind::AggregationPolicy,
            A::AuthenticationPolicy => ObjectKind::AuthenticationPolicy,
            A::PasswordPolicy => ObjectKind::PasswordPolicy,
            A::NetworkPolicy => ObjectKind::NetworkPolicy,
            A::SessionPolicy => ObjectKind::SessionPolicy,
            A::ProjectionPolicy => ObjectKind::ProjectionPolicy,
            A::Catalog => ObjectKind::Catalog,
            A::Volume => ObjectKind::Volume,
            A::ExternalLocation => ObjectKind::ExternalLocation,
            A::StorageCredential => ObjectKind::StorageCredential,
            A::ServiceCredential => ObjectKind::ServiceCredential,
            A::Metastore => ObjectKind::Metastore,
            A::Application => ObjectKind::Application,
            A::ApplicationPackage => ObjectKind::ApplicationPackage,
            A::ResourceMonitor => ObjectKind::ResourceMonitor,
            A::ComputePool => ObjectKind::ComputePool,
            A::ExternalVolume => ObjectKind::ExternalVolume,
            A::Connection => ObjectKind::Connection,
            A::FailoverGroup => ObjectKind::FailoverGroup,
            A::ReplicationGroup => ObjectKind::ReplicationGroup,
            A::FileFormat => ObjectKind::FileFormat,
            A::DataMetricFunction => ObjectKind::DataMetricFunction,
            A::Secret => ObjectKind::Secret,
            A::Service => ObjectKind::Service,
            A::Streamlit => ObjectKind::Streamlit,
            A::SemanticView => ObjectKind::SemanticView,
            A::Integration => ObjectKind::Integration,
            A::SecurityIntegration => ObjectKind::SecurityIntegration,
            A::CatalogIntegration => ObjectKind::CatalogIntegration,
            A::Listing => ObjectKind::Listing,
            A::Notebook => ObjectKind::Notebook,
            A::Workspace => ObjectKind::Workspace,
            A::Agent => ObjectKind::Agent,
            A::CortexExtension => ObjectKind::CortexExtension,
            A::CortexSearchService => ObjectKind::CortexSearchService,
            A::Dataset => ObjectKind::Dataset,
            A::DbtProject => ObjectKind::DbtProject,
            A::DcmProject => ObjectKind::DcmProject,
            A::Experiment => ObjectKind::Experiment,
            A::Gateway => ObjectKind::Gateway,
            A::GitRepository => ObjectKind::GitRepository,
            A::ImageRepository => ObjectKind::ImageRepository,
            A::JoinPolicy => ObjectKind::JoinPolicy,
            A::MaintenancePolicy => ObjectKind::MaintenancePolicy,
            A::McpServer => ObjectKind::McpServer,
            A::ExternalMcpServer => ObjectKind::ExternalMcpServer,
            A::Model => ObjectKind::Model,
            A::ModelMonitor => ObjectKind::ModelMonitor,
            A::PackagesPolicy => ObjectKind::PackagesPolicy,
            A::PrivacyPolicy => ObjectKind::PrivacyPolicy,
            A::RestrictedSessionScope => ObjectKind::RestrictedSessionScope,
            A::Snapshot => ObjectKind::Snapshot,
            A::ClassInstance => ObjectKind::ClassInstance,
            A::SnapshotPolicy => ObjectKind::SnapshotPolicy,
            A::SnapshotSet => ObjectKind::SnapshotSet,
            A::StorageLifecyclePolicy => ObjectKind::StorageLifecyclePolicy,
            A::ApplicationService => ObjectKind::ApplicationService,
            A::ArtifactRepository => ObjectKind::ArtifactRepository,
            A::Contact => ObjectKind::Contact,
            A::OrganizationProfile => ObjectKind::OrganizationProfile,
            A::Trigger => ObjectKind::Trigger,
            A::Index => ObjectKind::Index,
            A::Type => ObjectKind::PgType,
            A::Domain => ObjectKind::PgDomain,
            A::Extension => ObjectKind::PgExtension,
            A::Statistics => ObjectKind::Statistics,
            A::Publication => ObjectKind::PgPublication,
            A::Subscription => ObjectKind::PgSubscription,
            A::Rule => ObjectKind::PgRule,
            A::StreamingTable | A::ForeignTable => ObjectKind::Table,
            A::ForeignCatalog => ObjectKind::Catalog,
            A::ForeignSchema => ObjectKind::Schema,
            A::Provider => ObjectKind::Provider,
            A::Recipient => ObjectKind::Recipient,
            A::Credential => ObjectKind::StorageCredential,
            A::Tablespace
            | A::Variable
            | A::Column
            | A::ExternalMetadata
            | A::ModelService
            | A::ModelProviderService
            | A::McpService
            | A::AgentService
            | A::Skill
            | A::IamRole
            | A::SchemaObject
            | A::Other { .. } => ObjectKind::Generic,
        }
    }
}

/// What a query that names an object reads ([`ObjectKind::rows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindRows {
    /// Rows the object holds, or its query gives.
    Own,
    /// Those of the object it stands for, or their changes.
    OfAnother,
    /// It names no such object.
    None,
    NotKnown,
}

impl ObjectKind {
    /// What a query that names an object of this kind reads.
    pub fn rows(self) -> KindRows {
        match self {
            Self::Table
            | Self::View
            | Self::MaterializedView
            | Self::DynamicTable
            | Self::ExternalTable
            | Self::SemanticView => KindRows::Own,
            Self::Stream | Self::Synonym => KindRows::OfAnother,
            Self::Generic => KindRows::NotKnown,
            Self::Schema
            | Self::Database
            | Self::Tag
            | Self::Procedure
            | Self::Function
            | Self::Routine
            | Self::Trigger
            | Self::Stage
            | Self::StoragePath
            | Self::FileFormat
            | Self::Pipe
            | Self::Flow
            | Self::ApiIntegration
            | Self::StorageIntegration
            | Self::ExternalAccessIntegration
            | Self::NotificationIntegration
            | Self::SecurityIntegration
            | Self::CatalogIntegration
            | Self::Warehouse
            | Self::Task
            | Self::Alert
            | Self::NetworkRule
            | Self::ResourceMonitor
            | Self::Secret
            | Self::Sequence
            | Self::Role
            | Self::User
            | Self::Share
            | Self::Recipient
            | Self::Provider
            | Self::AccessPolicy
            | Self::Account
            | Self::Session
            | Self::MaskingPolicy
            | Self::RowAccessPolicy
            | Self::NetworkPolicy
            | Self::SessionPolicy
            | Self::PasswordPolicy
            | Self::AggregationPolicy
            | Self::ProjectionPolicy
            | Self::JoinPolicy
            | Self::DataMetricFunction
            | Self::ReplicationGroup
            | Self::AuthenticationPolicy
            | Self::PgExtension
            | Self::PgDomain
            | Self::PgType
            | Self::PgPublication
            | Self::PgSubscription
            | Self::PgRule
            | Self::BqModel
            | Self::Catalog
            | Self::Volume
            | Self::ExternalLocation
            | Self::StorageCredential
            | Self::ServiceCredential
            | Self::Metastore
            | Self::AnyFile
            | Self::AnonymousFunction
            | Self::Datashare
            | Self::Index
            | Self::Statistics
            | Self::Group
            | Self::ExternalSchema
            | Self::FailoverGroup
            | Self::Listing
            | Self::Notebook
            | Self::Workspace
            | Self::Agent
            | Self::CortexExtension
            | Self::CortexSearchService
            | Self::Dataset
            | Self::DbtProject
            | Self::DcmProject
            | Self::Experiment
            | Self::Gateway
            | Self::GitRepository
            | Self::ImageRepository
            | Self::MaintenancePolicy
            | Self::McpServer
            | Self::ExternalMcpServer
            | Self::Model
            | Self::ModelMonitor
            | Self::PackagesPolicy
            | Self::PrivacyPolicy
            | Self::RestrictedSessionScope
            | Self::Snapshot
            | Self::ClassInstance
            | Self::SnapshotPolicy
            | Self::SnapshotSet
            | Self::StorageLifecyclePolicy
            | Self::ApplicationService
            | Self::ArtifactRepository
            | Self::Contact
            | Self::OrganizationProfile
            | Self::Application
            | Self::ApplicationPackage
            | Self::ComputePool
            | Self::ExternalVolume
            | Self::Connection
            | Self::Service
            | Self::Streamlit
            | Self::Integration => KindRows::None,
        }
    }

    /// The kind as a reader names it in a sentence: "materialized view",
    /// "dynamic table".
    pub fn noun(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::View => "view",
            Self::MaterializedView => "materialized view",
            Self::DynamicTable => "dynamic table",
            Self::ExternalTable => "external table",
            Self::Schema => "schema",
            Self::Database => "database",
            Self::Tag => "tag",
            Self::Procedure => "procedure",
            Self::Function => "function",
            Self::Routine => "routine",
            Self::Trigger => "trigger",
            Self::Stage => "stage",
            Self::StoragePath => "storage path",
            Self::FileFormat => "file format",
            Self::Pipe => "pipe",
            Self::Flow => "flow",
            Self::Stream => "stream",
            Self::ApiIntegration => "API integration",
            Self::StorageIntegration => "storage integration",
            Self::ExternalAccessIntegration => "external access integration",
            Self::NotificationIntegration => "notification integration",
            Self::SecurityIntegration => "security integration",
            Self::CatalogIntegration => "catalog integration",
            Self::Warehouse => "warehouse",
            Self::Task => "task",
            Self::Alert => "alert",
            Self::NetworkRule => "network rule",
            Self::ResourceMonitor => "resource monitor",
            Self::Secret => "secret",
            Self::Sequence => "sequence",
            Self::Role => "role",
            Self::User => "user",
            Self::Share => "share",
            Self::Recipient => "recipient",
            Self::Provider => "provider",
            Self::AccessPolicy => "access policy",
            Self::Account => "account",
            Self::Session => "session",
            Self::MaskingPolicy => "masking policy",
            Self::RowAccessPolicy => "row access policy",
            Self::NetworkPolicy => "network policy",
            Self::SessionPolicy => "session policy",
            Self::PasswordPolicy => "password policy",
            Self::AggregationPolicy => "aggregation policy",
            Self::ProjectionPolicy => "projection policy",
            Self::JoinPolicy => "join policy",
            Self::DataMetricFunction => "data metric function",
            Self::ReplicationGroup => "replication group",
            Self::AuthenticationPolicy => "authentication policy",
            Self::PgExtension => "extension",
            Self::PgDomain => "domain",
            Self::PgType => "type",
            Self::PgPublication => "publication",
            Self::PgSubscription => "subscription",
            Self::PgRule => "rule",
            Self::BqModel => "model",
            Self::Catalog => "catalog",
            Self::Volume => "volume",
            Self::ExternalLocation => "external location",
            Self::StorageCredential => "storage credential",
            Self::ServiceCredential => "service credential",
            Self::Metastore => "metastore",
            Self::AnyFile => "any file",
            Self::AnonymousFunction => "anonymous function",
            Self::Datashare => "datashare",
            Self::Index => "index",
            Self::Statistics => "statistics",
            Self::Group => "group",
            Self::ExternalSchema => "external schema",
            Self::FailoverGroup => "failover group",
            Self::Synonym => "synonym",
            Self::Listing => "listing",
            Self::Notebook => "notebook",
            Self::Workspace => "workspace",
            Self::Agent => "agent",
            Self::CortexExtension => "Cortex extension",
            Self::CortexSearchService => "Cortex Search service",
            Self::Dataset => "dataset",
            Self::DbtProject => "dbt project",
            Self::DcmProject => "DCM project",
            Self::Experiment => "experiment",
            Self::Gateway => "gateway",
            Self::GitRepository => "Git repository",
            Self::ImageRepository => "image repository",
            Self::MaintenancePolicy => "maintenance policy",
            Self::McpServer => "MCP server",
            Self::ExternalMcpServer => "external MCP server",
            Self::Model => "model",
            Self::ModelMonitor => "model monitor",
            Self::PackagesPolicy => "packages policy",
            Self::PrivacyPolicy => "privacy policy",
            Self::RestrictedSessionScope => "restricted session scope",
            Self::Snapshot => "snapshot",
            Self::ClassInstance => "class instance",
            Self::SnapshotPolicy => "snapshot policy",
            Self::SnapshotSet => "snapshot set",
            Self::StorageLifecyclePolicy => "storage lifecycle policy",
            Self::ApplicationService => "application service",
            Self::ArtifactRepository => "artifact repository",
            Self::Contact => "contact",
            Self::OrganizationProfile => "organization profile",
            Self::Application => "application",
            Self::ApplicationPackage => "application package",
            Self::ComputePool => "compute pool",
            Self::ExternalVolume => "external volume",
            Self::Connection => "connection",
            Self::Service => "service",
            Self::Streamlit => "Streamlit app",
            Self::SemanticView => "semantic view",
            Self::Integration => "integration",
            Self::Generic => "object",
        }
    }
}

/// A principal — the role / user / share / etc. on the receiving end of
/// a privilege change.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "PrincipalReference"))]
pub struct PrincipalRef {
    /// What the principal is, as the statement writes it. A SQL Server
    /// grantee, or the principal `AS` names, is written by name alone: its
    /// kind is that of the principal of its name in the namespace the
    /// statement's securable puts it, the database's (users, roles and
    /// application roles) for a statement on a schema, the database (a
    /// database permission written with no `ON` included), a user, a role
    /// or a schema object, the server's (logins and server roles) for a
    /// server permission and the new owner of a database. That principal is
    /// the one the last `CREATE` or `DROP` of the name before the statement
    /// at the script's top level leaves; where the script has none, one SQL
    /// Server has built in (`public`, `dbo`, `guest`, the fixed database and
    /// server roles), else the one the run's other scripts create, read
    /// together. Otherwise, on another securable and where the scripts
    /// create principals of the name of more than one kind, `unknown`. A
    /// MySQL account (`'name'@'host'`) is a user or a role: `unknown`. A
    /// server role is a `role`.
    pub kind: PrincipalKind,
    pub name: IdentName,
    pub source_span: Option<Span>,
    /// Snowflake `SHARE IN APPLICATION PACKAGE p`: the share of the package
    /// `name` names, which every account the application is installed in reads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub application_package: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    User,
    Role,
    /// A group of users: Redshift `GROUP g`, a Databricks group.
    Group,
    /// A Databricks service principal, named by its application id.
    ServicePrincipal,
    Public,
    Share,
    /// A Databricks Delta Sharing recipient (`TO RECIPIENT r`).
    Recipient,
    Application,
    Database,
    /// A Snowflake application role, or a SQL Server application role
    /// (`CREATE APPLICATION ROLE`).
    ApplicationRole,
    /// A principal whose kind neither the statement nor what it is read
    /// with shows: a SQL Server grantee that no statement before it, no
    /// principal SQL Server has built in and no other script of the run
    /// makes, which may be a user, a role or an application role (or a
    /// login or a server role); a MySQL account, a user or a role.
    Unknown,
    /// A SQL Server login, a server principal: a grantee of a server
    /// permission, or the new owner of a database, a `CREATE LOGIN` names.
    Login,
    /// Dialect-specific principal kinds. Predicates can match by raw
    /// identifier when none of the kinds above apply.
    Other(IdentName),
}

/// Stable identity of a SELECT scope (outer, CTE, derived table, or
/// subquery). Use it to correlate a column or predicate back to the
/// scope it came from.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, PartialOrd, Ord,
)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(transparent)]
pub struct ScopeIdentity(pub u32);

impl ScopeIdentity {
    pub const OUTER: Self = Self(0);
}
