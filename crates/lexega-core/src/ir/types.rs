// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Cross-cutting IR types that don't belong to a single analysis.

/// The database and schema an unqualified table reference resolves in at a
/// point of a script, used to qualify it during lowering and analysis.
///
/// Each part is the one the last `USE` before that point names (`USE
/// DATABASE`, `USE SCHEMA`, `USE <db>.<schema>`, …), else the one the run
/// starts in (`AnalysisConfig`'s `session_db` / `session_schema`), else
/// none.
#[derive(Debug, Clone, Default)]
pub struct SessionContext {
    pub db: Option<String>,
    pub schema: Option<String>,
    /// Where `schema` is `None`: the schemas a name written without one is
    /// looked for in, in order, the first holding the name answering it,
    /// and the first where such a name is created. Empty where they are not
    /// known: any schema may hold the name.
    pub search_path: Vec<String>,
    /// The parts the session holds a value for that the run does not know
    /// (each `None` above): a name that leaves one out names no table the
    /// run knows. A part left `None` and not listed here is unnamed, the
    /// server's own default.
    pub unknown: Vec<SessionPart>,
    /// The session a relation the statement makes, alters or drops is named
    /// in, where its query's names are looked for elsewhere: T-SQL's `SELECT
    /// … INTO` in a module's body.
    pub making: Option<std::sync::Arc<SessionContext>>,
}

/// A part of the namespace a relation's name may leave to the session.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SessionPart {
    /// The first of three name levels: a database, a Databricks catalog.
    Database,
    Schema,
}

impl SessionContext {
    /// The session a relation the statement makes is named in.
    pub fn making(&self) -> &SessionContext {
        self.making.as_deref().unwrap_or(self)
    }

    /// The session the query of the view `view` looks for its names in, where
    /// the dialect puts it, as `names` says, in one that is not this.
    pub fn in_view(
        &self,
        view: &crate::context::node_metadata::TableRef,
        names: crate::dialect::ViewQueryNamespace,
    ) -> Option<Self> {
        use crate::dialect::ViewQueryNamespace;
        let then = match names {
            ViewQueryNamespace::Session => return None,
            ViewQueryNamespace::ViewSchema => None,
            ViewQueryNamespace::ViewSchemaThen(then) => Some(then),
        };
        let schema = view.schema.clone().filter(|_| !view.is_unknown())?;
        Some(self.of_object(view.db.clone(), schema, then))
    }

    /// This session where a query held by an object in the schema `schema` of
    /// `db` looks for its names: there alone, or, where `then`, in that
    /// schema where the object's own has none of the name.
    pub fn of_object(&self, db: Option<String>, schema: String, then: Option<&str>) -> Self {
        let in_then = then.is_some_and(|then| Self::is_schema(&schema, then));
        // The dialect's own schema, which the run does not state: named so
        // nowhere else.
        if in_then && self.schema.is_none() && self.unknown.is_empty() {
            return Self {
                db: db.or_else(|| self.db.clone()),
                ..self.clone()
            };
        }
        let (schema, search_path) = match then {
            Some(then) if !in_then => (None, vec![schema, then.to_string()]),
            Some(_) | None => (Some(schema), Vec::new()),
        };
        Self {
            unknown: self
                .unknown
                .iter()
                .copied()
                .filter(|part| match part {
                    SessionPart::Database => db.is_none(),
                    // The object's own.
                    SessionPart::Schema => false,
                })
                .collect(),
            db: db.or_else(|| self.db.clone()),
            schema,
            search_path,
            making: Some(std::sync::Arc::new(self.clone())),
        }
    }

    /// Whether `a` and `b` name one schema.
    fn is_schema(a: &str, b: &str) -> bool {
        let key = |name| crate::IdentKey::new_as(name, crate::dialect::NameKind::Relation);
        key(a) == key(b)
    }

    /// Whether a name found in `schema`, where the statement's object looks
    /// for it, is written with it: not in the last schema of its path where
    /// the run states no schema, as such a name is written nowhere else.
    pub fn names_schema(&self, schema: &str) -> bool {
        let Some(making) = self.making.as_deref() else {
            return false;
        };
        let last = self.search_path.last();
        making.schema.is_some() || !last.is_some_and(|last| Self::is_schema(schema, last))
    }

    /// Read an env var with trimming, returning None if empty or unset.
    fn read_env(name: &str) -> Option<String> {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Create SessionContext from environment variables.
    ///
    /// Precedence: `LEXEGA_CTX_DB` > `SNOWFLAKE_DB` (backward compat).
    /// Same for schema: `LEXEGA_CTX_SCHEMA` > `SNOWFLAKE_SCHEMA`.
    pub fn from_env() -> Self {
        let db = Self::read_env("LEXEGA_CTX_DB").or_else(|| Self::read_env("SNOWFLAKE_DB"));

        let schema =
            Self::read_env("LEXEGA_CTX_SCHEMA").or_else(|| Self::read_env("SNOWFLAKE_SCHEMA"));

        Self {
            db,
            schema,
            search_path: Vec::new(),
            unknown: Vec::new(),
            making: None,
        }
    }

    /// The session a run names by `written`: `SCHEMA` or
    /// `DATABASE.SCHEMA`, each part as SQL writes it; `None` for a name of
    /// an empty part, or of more than two parts.
    pub fn named(written: &str) -> Option<Self> {
        let written = written.trim();
        let parts = super::lower::split_dotted_name(written);
        // The splitter drops an empty last part; a trailing dot writes one.
        if written.ends_with('.') || parts.iter().any(|part| part.trim().is_empty()) {
            return None;
        }
        let (db, schema) = match parts.as_slice() {
            [schema] => (None, schema.clone()),
            [db, schema] => (Some(db.clone()), schema.clone()),
            [] | [_, _, _, ..] => return None,
        };
        Some(Self {
            db,
            schema: Some(schema),
            search_path: Vec::new(),
            unknown: Vec::new(),
            making: None,
        })
    }

    /// Place a relation's name, written with `db` and `schema` where it
    /// names them, in this session: a name without a database takes the
    /// session's database, and one without a database or schema also takes
    /// its schema (`schema.name` keeps the schema it names).
    pub fn place(&self, db: &mut Option<String>, schema: &mut Option<String>) {
        if db.is_some() {
            return;
        }
        if schema.is_none() {
            schema.clone_from(&self.schema);
        }
        db.clone_from(&self.db);
    }

    /// The parts a name written with `db` and `schema` leaves to this
    /// session, by the rule of [`Self::place`], whose value the session
    /// does not know ([`Self::unknown`]): empty where the name, placed,
    /// names a table the run knows.
    pub fn unknown_left_out(
        &self,
        db: &Option<String>,
        schema: &Option<String>,
    ) -> Vec<SessionPart> {
        let left_out = match (db, schema) {
            (Some(_), _) => [None, None],
            (None, Some(_)) => [Some(SessionPart::Database), None],
            (None, None) => [Some(SessionPart::Database), Some(SessionPart::Schema)],
        };
        left_out
            .into_iter()
            .flatten()
            .filter(|part| self.unknown.contains(part))
            .collect()
    }
}
