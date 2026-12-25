// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The session a statement runs in, as a record of what the statements
//! before it set: the role, the database, the schema and the search path,
//! each known, not known, or not set.

use crate::context_fold::namespace::{NamespaceSet, PartSet, RoutineNamespace};
use crate::context_fold::namespace::{OwnNamespaceBy, OwnSchema};
use crate::context_fold::ScriptPrepass;
use crate::{facts, ir};

/// The database and schema a `USE` read at its statement sets.
pub type UsedNamespace = (
    Option<PartSet<facts::IdentName>>,
    Option<PartSet<Option<facts::IdentName>>>,
);

/// Whether a part's value is not known.
pub fn part_unknown<T>(part: &Option<PartSet<T>>) -> bool {
    match part {
        Some(PartSet::Unknown) => true,
        Some(PartSet::To(_)) | None => false,
    }
}

/// The session's role and namespace on a path.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PathSession {
    pub role: Option<facts::IdentName>,
    /// `None` where nothing set it.
    pub db: Option<PartSet<facts::IdentName>>,
    /// `To(None)`: no schema, from a reset of the search path.
    pub schema: Option<PartSet<Option<facts::IdentName>>>,
    /// The schemas a search path set lists, searched while no schema is set.
    pub search_path: Option<Vec<facts::IdentName>>,
    /// Whether a search path set names the session's user.
    pub user_path: Option<bool>,
    /// Whether a statement on the path set the database, the schema.
    pub db_set: bool,
    pub schema_set: bool,
    /// Whether a statement on the path changed the session's user.
    pub user_changed: bool,
}

impl PathSession {
    /// The session the run starts the script in: each part it names, else
    /// unknown where it says so.
    pub fn starting(start: &ir::SessionContext) -> Self {
        let unknown = |part| start.unknown.contains(&part);
        let db = match (&start.db, unknown(ir::SessionPart::Database)) {
            (Some(db), _) => Some(PartSet::To(facts::IdentName::plain_as(
                db,
                crate::dialect::NameKind::Relation,
            ))),
            (None, true) => Some(PartSet::Unknown),
            (None, false) => None,
        };
        let schema = match (&start.schema, unknown(ir::SessionPart::Schema)) {
            (Some(schema), _) => Some(PartSet::To(Some(facts::IdentName::plain_as(
                schema,
                crate::dialect::NameKind::Relation,
            )))),
            (None, true) => Some(PartSet::Unknown),
            (None, false) => None,
        };
        Self {
            db,
            schema,
            ..Self::default()
        }
    }

    /// `set` in force, the database and schema a `USE` read at its
    /// statement sets given by `used`.
    pub fn apply(&mut self, set: &NamespaceSet, used: Option<UsedNamespace>) {
        match &set.role {
            Some(PartSet::To(role)) => self.role = Some(role.clone()),
            // A role the run does not know.
            Some(PartSet::Unknown) => self.role = None,
            None => {}
        }
        let (used_db, used_schema) = used.unwrap_or((None, None));
        if let Some(db) = set.db.clone().or(used_db) {
            self.db = Some(db);
            self.db_set = true;
        }
        if let Some(schema) = set.schema.clone().or(used_schema) {
            self.schema = Some(schema);
            self.schema_set = true;
        }
        if let Some(path) = &set.search_path {
            self.search_path = Some(path.clone());
        }
        if let Some(user) = set.user_path {
            self.user_path = Some(user);
            // A path naming the user, set after the user changed, names
            // the new user's schema.
            if user && self.user_changed {
                self.forget(&[ir::SessionPart::Schema]);
            }
        }
        if set.user.is_some() {
            self.change_user();
        }
    }

    /// The session's user changed: the schema is not known where the path
    /// takes it from the user, one naming the user or the dialect's own,
    /// which no statement replaced (T-SQL's is the user's default schema;
    /// PostgreSQL's names `"$user"`).
    pub fn change_user(&mut self) {
        self.user_changed = true;
        let follows = match self.user_path {
            Some(names_user) => names_user,
            None => !self.schema_set,
        };
        if follows {
            self.forget(&[ir::SessionPart::Schema]);
        }
    }

    /// `parts` unknown from here.
    pub fn forget(&mut self, parts: &[ir::SessionPart]) {
        for part in parts {
            match part {
                ir::SessionPart::Database => {
                    self.db = Some(PartSet::Unknown);
                    self.db_set = true;
                }
                ir::SessionPart::Schema => {
                    self.schema = Some(PartSet::Unknown);
                    self.schema_set = true;
                }
            }
        }
    }
}

/// The session each routine was created under, by where the statement
/// creating it starts.
pub trait CreatedSessions {
    fn created_session(&self, start: u32) -> Option<&std::sync::Arc<PathSession>>;
}

impl CreatedSessions for im::OrdMap<u32, std::sync::Arc<PathSession>> {
    fn created_session(&self, start: u32) -> Option<&std::sync::Arc<PathSession>> {
        self.get(&start)
    }
}

/// How the session records of a script read at a position, with what its
/// statements say on their own ([`ScriptPrepass`]): a routine's own namespace
/// and search path in its body, a `CREATE SCHEMA`'s elements, the dialect's
/// default search path.
pub struct SessionReader<'a> {
    pub prepass: &'a ScriptPrepass,
    /// Statements are read where they are written: no context that runs
    /// them is read.
    pub where_written: bool,
}

impl<'a> SessionReader<'a> {
    /// The session at `position` where the paths hold `live` there, the
    /// dialect's own path taken where the run sets none and `dialect_path`
    /// holds, with the parts it holds that the run does not know. A schema
    /// the statement's own scope sets (a `CREATE SCHEMA`'s elements, a
    /// routine's path) is known there.
    pub fn session_in(
        &self,
        live: &PathSession,
        owners: &dyn CreatedSessions,
        position: u32,
        dialect_path: bool,
    ) -> ir::SessionContext {
        let mut session = self.session_named_in(live, owners, position, dialect_path);
        let unknown = self.unknown_in(live, owners, position);
        self.settle_unknown(&mut session, unknown, position);
        if let Some(making) = &mut session.making {
            let unknown = self.unknown_parts(live, owners, position, true);
            self.settle_unknown(std::sync::Arc::make_mut(making), unknown, position);
        }
        session
    }
    /// Take from `session`, the one at `position`, the parts in `unknown`,
    /// whose value the run does not know.
    fn settle_unknown(
        &self,
        session: &mut ir::SessionContext,
        unknown: Vec<ir::SessionPart>,
        position: u32,
    ) {
        let own_schema = self.schema_of_elements_at(position).is_some()
            || self.routine_search_path_at(position).is_some();
        session.unknown = unknown
            .into_iter()
            .filter(|part| match part {
                ir::SessionPart::Database => true,
                ir::SessionPart::Schema => !own_schema,
            })
            .collect();
        // A part the run does not know names nothing; no path places a
        // name in a schema it does not know.
        if session.unknown.contains(&ir::SessionPart::Database) {
            session.db = None;
        }
        if session.unknown.contains(&ir::SessionPart::Schema) {
            session.schema = None;
            session.search_path.clear();
        }
    }
    /// The parts `session`, the session at `position`, names
    /// ([`Self::session_in`]).
    pub(crate) fn session_named_in(
        &self,
        session: &PathSession,
        owners: &dyn CreatedSessions,
        position: u32,
        dialect_path: bool,
    ) -> ir::SessionContext {
        // A routine's own namespace, in its body: each part its name
        // writes, else the session's where it is created.
        if let Some(own) = self.routine_namespace_at(position) {
            let created_session = owners
                .created_session(own.created_at)
                .map_or(session, |created| &**created);
            let created =
                self.session_named_in(created_session, owners, own.created_at, dialect_path);
            let db = match &own.db {
                Some(db) => db.known().map(|d| d.raw.clone()),
                None => created.db.clone(),
            };
            if let OwnSchema::OwnThen(then) = own.schema_from {
                let caller = ir::SessionContext {
                    db: db.clone(),
                    ..self.session_named_in(session, owners, own.created_at, dialect_path)
                };
                if self.names_in_callers_schema(position) {
                    return caller;
                }
                let schema = match &own.schema {
                    Some(schema) => schema.known().map(|s| s.raw.clone()),
                    None => created.schema.clone(),
                };
                return match schema {
                    Some(schema) => caller.of_object(db, schema, Some(then)),
                    None => ir::SessionContext {
                        db,
                        making: Some(std::sync::Arc::new(caller)),
                        ..created
                    },
                };
            }
            return match &own.schema {
                Some(schema) => ir::SessionContext {
                    db,
                    schema: schema.known().map(|s| s.raw.clone()),
                    search_path: Vec::new(),
                    unknown: Vec::new(),
                    making: None,
                },
                None => ir::SessionContext { db, ..created },
            };
        }
        let db = session
            .db
            .as_ref()
            .and_then(PartSet::known)
            .map(|d| d.raw.clone());
        if let Some(schema) = self.schema_of_elements_at(position) {
            return ir::SessionContext {
                db,
                schema: Some(schema.raw.clone()),
                search_path: Vec::new(),
                unknown: Vec::new(),
                making: None,
            };
        }
        // A path naming the session's user places a bare name in a schema
        // the run does not know: as the run states it, none.
        let names_user = session.user_path.is_some_and(|user| user);
        if names_user && !dialect_path && self.routine_search_path_at(position).is_none() {
            return ir::SessionContext {
                db,
                schema: None,
                search_path: Vec::new(),
                unknown: Vec::new(),
                making: None,
            };
        }
        // A routine's own path, in its body.
        if let Some(listed) = self.routine_search_path_at(position) {
            return match listed {
                [schema] => ir::SessionContext {
                    db,
                    schema: Some(schema.raw.clone()),
                    search_path: Vec::new(),
                    unknown: Vec::new(),
                    making: None,
                },
                [] | [_, _, ..] => ir::SessionContext {
                    db,
                    schema: None,
                    search_path: listed.iter().map(|s| s.raw.clone()).collect(),
                    unknown: Vec::new(),
                    making: None,
                },
            };
        }
        let schema = session
            .schema
            .as_ref()
            .and_then(PartSet::known)
            .and_then(Option::as_ref)
            .map(|s| s.raw.clone());
        // Where no schema is set, the path a `SET search_path` lists, else
        // the dialect's own.
        let search_path = match (&schema, &session.search_path) {
            (Some(_), _) => Vec::new(),
            (None, Some(listed)) if !listed.is_empty() => {
                listed.iter().map(|s| s.raw.clone()).collect()
            }
            (None, Some(_) | None) if dialect_path => self
                .prepass
                .default_search_path
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            (None, Some(_) | None) => Vec::new(),
        };
        ir::SessionContext {
            db,
            schema,
            search_path,
            unknown: Vec::new(),
            making: None,
        }
    }
    /// The parts of `session`, the session at `position` with the sessions
    /// at the routines created before in `owners`, whose value the run does
    /// not know. In the body of a routine that runs in its own namespace,
    /// each part its name writes, else the session's where it is created.
    pub fn unknown_in(
        &self,
        session: &PathSession,
        owners: &dyn CreatedSessions,
        position: u32,
    ) -> Vec<ir::SessionPart> {
        let callers = self.names_in_callers_schema(position);
        self.unknown_parts(session, owners, position, callers)
    }
    /// [`Self::unknown_in`], for a name looked for in the schema of the
    /// session a routine's body runs in where `callers`, and the dialect
    /// looks for some there ([`OwnSchema::OwnThen`]).
    fn unknown_parts(
        &self,
        session: &PathSession,
        owners: &dyn CreatedSessions,
        position: u32,
        callers: bool,
    ) -> Vec<ir::SessionPart> {
        let own = self.routine_namespace_at(position);
        [ir::SessionPart::Database, ir::SessionPart::Schema]
            .into_iter()
            .filter(|part| {
                if let Some(own) = own {
                    let in_callers = match (part, own.schema_from) {
                        (ir::SessionPart::Schema, OwnSchema::OwnThen(_)) => callers,
                        (ir::SessionPart::Schema, OwnSchema::Created)
                        | (ir::SessionPart::Database, _) => false,
                    };
                    let written = match part {
                        ir::SessionPart::Database => own.db.as_ref(),
                        ir::SessionPart::Schema => own.schema.as_ref().filter(|_| !in_callers),
                    };
                    return match written {
                        Some(written) => written.known().is_none(),
                        None => {
                            let created = owners
                                .created_session(own.created_at)
                                .map_or(session, |created| &**created);
                            let from = match in_callers {
                                true => session,
                                false => created,
                            };
                            self.unknown_in(from, owners, own.created_at).contains(part)
                        }
                    };
                }
                match part {
                    ir::SessionPart::Database => part_unknown(&session.db),
                    ir::SessionPart::Schema => part_unknown(&session.schema),
                }
            })
            .collect()
    }
    /// The database and schema a bare name resolves under at `position`,
    /// where the session there is `session` ([`Self::unknown_in`]).
    pub fn namespace_in<'s>(
        &self,
        session: &'s PathSession,
        owners: &'s dyn CreatedSessions,
        position: u32,
    ) -> (Option<&'s facts::IdentName>, Option<&'s facts::IdentName>)
    where
        'a: 's,
    {
        // A routine's own namespace, in its body: each part its name
        // writes, else the session's where it is created.
        if let Some(own) = self.routine_namespace_at(position) {
            let created = owners
                .created_session(own.created_at)
                .map_or(session, |created| &**created);
            let (db, schema) = self.namespace_in(created, owners, own.created_at);
            let schema = own.schema.as_ref().map_or(schema, PartSet::known);
            let callers = || self.namespace_in(session, owners, own.created_at).1;
            let schema = match own.schema_from {
                OwnSchema::Created => schema,
                OwnSchema::OwnThen(_) if self.names_in_callers_schema(position) => callers(),
                // Looked for in two schemas, a name is in neither alone; in
                // the dialect's own, it is named so where the run states one.
                OwnSchema::OwnThen(then) => {
                    let then = facts::IdentName::plain_as(then, crate::dialect::NameKind::Relation);
                    schema
                        .filter(|schema| schema.normalized == then.normalized)
                        .filter(|_| callers().is_some())
                }
            };
            return (own.db.as_ref().map_or(db, PartSet::known), schema);
        }
        let schema = match (
            self.schema_of_elements_at(position),
            self.routine_search_path_at(position),
        ) {
            (Some(schema), _) | (None, Some([schema])) => Some(schema),
            (None, Some([] | [_, _, ..])) => None,
            (None, None) => session
                .schema
                .as_ref()
                .and_then(PartSet::known)
                .and_then(Option::as_ref),
        };
        // A part the run does not know at `position` names nothing.
        let unknown = self.unknown_in(session, owners, position);
        let db = session
            .db
            .as_ref()
            .and_then(PartSet::known)
            .filter(|_| !unknown.contains(&ir::SessionPart::Database));
        let schema = schema.filter(|_| {
            !unknown.contains(&ir::SessionPart::Schema)
                || self.schema_of_elements_at(position).is_some()
                || self.routine_search_path_at(position).is_some()
        });
        (db, schema)
    }
    /// The path the `SET search_path` clause of the innermost routine
    /// whose body holds `position` lists, where it writes one.
    pub(crate) fn routine_search_path_at(&self, position: u32) -> Option<&'a [facts::IdentName]> {
        // A body read where a call runs it holds the clause in its session.
        if !self.where_written {
            return None;
        }
        self.prepass
            .routine_search_paths
            .iter()
            .rev()
            .find(|(range, _)| range.contains(&position))
            .map(|(_, listed)| listed.as_slice())
    }
    /// The namespace of the innermost routine whose body holds `position`,
    /// where the body runs in the routine's own. A body read where a call
    /// runs it holds in its session the namespace the rights in force at
    /// the call give it.
    pub fn routine_namespace_at(&self, position: u32) -> Option<&'a RoutineNamespace> {
        self.prepass
            .routine_namespaces
            .iter()
            .rev()
            .find(|(range, _, _)| range.contains(&position))
            .filter(|(_, _, by)| match by {
                OwnNamespaceBy::Dialect => true,
                OwnNamespaceBy::Rights => self.where_written,
            })
            .map(|(_, own, _)| own)
    }
    /// Whether the statement at `position` of a routine's body names its
    /// objects in the schema of the session that runs it, where the dialect
    /// looks for a query's names in the routine's own
    /// ([`OwnSchema::OwnThen`]).
    fn names_in_callers_schema(&self, position: u32) -> bool {
        let ranges = &self.prepass.named_in_callers_schema;
        let after = ranges.partition_point(|range| range.start <= position);
        ranges[..after]
            .last()
            .is_some_and(|range| range.contains(&position))
    }
    /// The schema whose `CREATE SCHEMA` holds `position` among its
    /// schema elements.
    pub(crate) fn schema_of_elements_at(&self, position: u32) -> Option<&'a facts::IdentName> {
        self.prepass
            .schema_element_scopes
            .iter()
            .find(|(covered, _)| covered.contains(&position))
            .map(|(_, schema)| schema)
    }
}

/// What `session`, the session a script ends in, leaves the database and
/// schema as: each part a statement sets.
pub fn namespace_left(session: &PathSession) -> crate::analyzer::NamespaceLeft {
    use crate::analyzer;
    analyzer::NamespaceLeft {
        database: session
            .db
            .as_ref()
            .filter(|_| session.db_set)
            .map(|db| match db {
                PartSet::To(db) => analyzer::DatabaseLeft::Named(db.raw.clone()),
                PartSet::Unknown => analyzer::DatabaseLeft::Unknown,
            }),
        schema: session
            .schema
            .as_ref()
            .filter(|_| session.schema_set)
            .map(|schema| match schema {
                PartSet::To(Some(schema)) => analyzer::SchemaLeft::Named(schema.raw.clone()),
                PartSet::To(None) => analyzer::SchemaLeft::Unnamed,
                PartSet::Unknown => analyzer::SchemaLeft::Unknown,
            }),
    }
}
