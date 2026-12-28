// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a statement sets of the session's role and namespace: `USE`, `SET`,
//! `set_config`, `EXECUTE AS` and the search path.

use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// What a change of the session sets one of its parts to.
#[derive(Debug, Clone, PartialEq)]
pub enum PartSet<T> {
    /// The value the statement names.
    To(T),
    /// A value the run does not know: the statement may not run, may run
    /// again, or runs text the run does not read.
    Unknown,
}

impl<T> PartSet<T> {
    pub(super) fn known(&self) -> Option<&T> {
        match self {
            PartSet::To(value) => Some(value),
            PartSet::Unknown => None,
        }
    }
}

/// How a statement of SQL text names what it changes: as written, or
/// through text the run does not know (a value built into the text), where
/// each part, object and routine it names may be any.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Naming {
    #[default]
    Known,
    ThroughUnknown,
}

impl Naming {
    /// How the statement at `span` of a text whose values not known stand
    /// at `unknown` names what it changes.
    pub(crate) fn of(unknown: &[lexer::token::Span], span: lexer::token::Span) -> Self {
        match unknown.iter().any(|hole| hole.overlaps(span)) {
            true => Naming::ThroughUnknown,
            false => Naming::Known,
        }
    }
}

/// What one statement sets the session's role and namespace to.
#[derive(Debug, Clone, Default)]
pub struct NamespaceSet {
    #[doc(hidden)]
    pub role: Option<PartSet<facts::IdentName>>,
    #[doc(hidden)]
    pub db: Option<PartSet<facts::IdentName>>,
    /// `To(None)`: no schema, from a reset of the search path.
    pub schema: Option<PartSet<Option<facts::IdentName>>>,
    pub search_path: Option<Vec<facts::IdentName>>,
    /// Whether a path set names the session's user, whose schema the run
    /// does not know.
    pub user_path: Option<bool>,
    /// A `USE` written with `IDENTIFIER(…)`, read at its statement.
    pub pending: Option<PendingUse>,
    /// How it changes the session's user, where it does: the schema the
    /// path takes from the user is not known after it.
    pub user: Option<UserChange>,
    /// Each execution context a T-SQL `EXECUTE AS` of it opened that no
    /// later `REVERT` of it has ended, the last opened last.
    pub(crate) reverted_to: Vec<OpenedContext>,
    /// What its one statement does to the execution context, read where a
    /// later statement follows it ([`Self::follow`]).
    pub(crate) context: ContextStep,
    /// How long what it sets lasts.
    pub scope: SetScope,
}

/// What `parts`, each what one text sets of a part of the session, set of
/// it, `same` whether two values are the same: none where none sets it,
/// the value where each sets the same, else the part not known.
fn joined_part<'p, T: Clone + 'p>(
    parts: impl Iterator<Item = Option<&'p PartSet<T>>>,
    same: impl Fn(&T, &T) -> bool,
) -> Option<PartSet<T>> {
    let parts: Vec<Option<&PartSet<T>>> = parts.collect();
    if parts.iter().all(Option::is_none) {
        return None;
    }
    let values: Vec<Option<&T>> = parts
        .iter()
        .map(|part| part.and_then(PartSet::known))
        .collect();
    Some(match values.first().copied().flatten() {
        Some(first)
            if values
                .iter()
                .all(|value| value.is_some_and(|value| same(first, value))) =>
        {
            PartSet::To(first.clone())
        }
        Some(_) | None => PartSet::Unknown,
    })
}

/// Whether `values` are all alike, by `same`: all `None`, or all the same.
fn alike<'v, T: 'v>(
    mut values: impl Iterator<Item = Option<&'v T>>,
    same: impl Fn(&T, &T) -> bool,
) -> bool {
    let Some(first) = values.next() else {
        return true;
    };
    values.all(|value| match (first, value) {
        (Some(a), Some(b)) => same(a, b),
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    })
}

/// What a T-SQL statement does to the execution context ([`NamespaceSet`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ContextStep {
    /// Nothing a later `REVERT` reads.
    #[default]
    None,
    /// `EXECUTE AS` that a `REVERT` ends: not `WITH NO REVERT`, nor `WITH
    /// COOKIE`, which a `REVERT` alone does not end.
    Opens,
    /// `EXECUTE AS … WITH NO REVERT` or `WITH COOKIE INTO …`, which a
    /// `REVERT` alone does not end.
    Keeps,
    /// `REVERT`: the context goes back to what the last `EXECUTE AS` not
    /// yet ended found ("switches the execution context back to the caller
    /// of the last EXECUTE AS statement").
    Reverts,
}

/// An execution context a T-SQL `EXECUTE AS` opened
/// ([`NamespaceSet::reverted_to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenedContext {
    /// One a `REVERT` ends, with the change of user before it, which that
    /// `REVERT` gives back.
    Revertible(Option<UserChange>),
    /// One a `REVERT` alone does not end: a `REVERT` after it leaves the
    /// user as it is (SQL Server 2022: Msg 15590, the user unchanged).
    Kept,
}

/// How a statement changes the session's user. Ordered by how long the
/// change lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UserChange {
    /// The execution context, which ends with the routine or the text that
    /// makes it where the dialect says so: T-SQL `EXECUTE AS`, `REVERT`.
    Context,
    /// The session's own user, which lasts until another statement changes
    /// it: T-SQL `SETUSER`; PostgreSQL `SET ROLE`, `SET SESSION
    /// AUTHORIZATION`, their resets and `DISCARD ALL`.
    Session,
}

impl UserChange {
    /// Whether it lasts past a boundary that keeps `kept` of a body's
    /// changes to the session.
    pub fn lasts(self, kept: dialect::SessionChangesKept) -> bool {
        match self {
            UserChange::Context => kept.keeps_context(),
            UserChange::Session => kept.keeps_session_user(),
        }
    }
}

/// How long a setting a statement makes lasts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SetScope {
    /// The session.
    #[default]
    Session,
    /// The open transaction: PostgreSQL `SET LOCAL`, `set_config(…, true)`.
    Transaction,
    /// Either: `set_config` whose `is_local` is not written as a literal.
    NotKnown,
}

/// A `USE` whose target is written with `IDENTIFIER(…)`: what it sets is
/// read at its statement, under the values its variables and the caller's
/// markers hold there on its path.
#[derive(Debug, Clone)]
pub struct PendingUse {
    pub(super) kind: ir::UseKind,
    /// The target's text.
    pub(super) text: String,
    pub(super) schema_after_catalog: dialect::SchemaAfterCatalogChange,
    pub(super) database_level: dialect::DatabaseLevel,
}

impl PendingUse {
    /// The database and schema the `USE` sets, its target read under the
    /// values in force on the thread; each not known where the target does
    /// not read as a name.
    pub fn used(&self) -> crate::context_fold::session::UsedNamespace {
        match ir::utils::identifier_string_name(&self.text) {
            Some(name) => {
                let parts: Vec<facts::IdentName> = ir::lower_ddl::split_qualified(&name)
                    .iter()
                    .map(|part| {
                        facts::IdentName::plain_as(
                            part.as_str(),
                            crate::dialect::NameKind::Relation,
                        )
                    })
                    .collect();
                let (db, schema) = use_namespace(
                    self.kind,
                    &parts,
                    self.schema_after_catalog,
                    self.database_level,
                );
                (db.map(PartSet::To), schema.map(PartSet::To))
            }
            None => (Some(PartSet::Unknown), Some(PartSet::Unknown)),
        }
    }
}

/// The database and schema a `USE` of `kind` naming `parts` sets, as the
/// dialect says setting the catalog alone sets the schema
/// (`schema_after_catalog`) and what a database is (`database_level`):
/// `Some` for a part it sets, a schema set to `None` being the catalog's
/// default one.
pub(super) fn use_namespace(
    kind: ir::UseKind,
    parts: &[facts::IdentName],
    schema_after_catalog: dialect::SchemaAfterCatalogChange,
    database_level: dialect::DatabaseLevel,
) -> (Option<facts::IdentName>, Option<Option<facts::IdentName>>) {
    let catalog_set = |db: &facts::IdentName| {
        let schema = match schema_after_catalog {
            dialect::SchemaAfterCatalogChange::Named(schema) => Some(Some(
                facts::IdentName::plain_as(schema, crate::dialect::NameKind::Relation),
            )),
            dialect::SchemaAfterCatalogChange::CatalogDefault => Some(None),
            dialect::SchemaAfterCatalogChange::NotStated => None,
        };
        (Some(db.clone()), schema)
    };
    match (kind, parts) {
        // `db.schema` (qualified USE / USE SCHEMA db.schema): set both.
        (_, [db, schema]) => (Some(db.clone()), Some(Some(schema.clone()))),
        // A database is the schema where the dialect says so.
        (ir::UseKind::Database, [db]) => match database_level {
            dialect::DatabaseLevel::Schema => (None, Some(Some(db.clone()))),
            dialect::DatabaseLevel::AboveSchema | dialect::DatabaseLevel::NotStated => {
                catalog_set(db)
            }
        },
        (ir::UseKind::Catalog, [db]) => catalog_set(db),
        (ir::UseKind::Schema, [schema]) => (None, Some(Some(schema.clone()))),
        // Empty, more than two parts, or a kind that sets no namespace.
        (
            ir::UseKind::Database
            | ir::UseKind::Catalog
            | ir::UseKind::Schema
            | ir::UseKind::Role
            | ir::UseKind::Warehouse
            | ir::UseKind::SecondaryRoles,
            _,
        ) => (None, None),
    }
}

impl NamespaceSet {
    /// `set` after this one: each part it sets replaces this one's.
    pub(crate) fn follow(&mut self, set: NamespaceSet) {
        self.scope = match (self.is_empty(), set.is_empty()) {
            (true, _) => set.scope,
            (false, true) => self.scope,
            (false, false) => match self.scope == set.scope {
                true => self.scope,
                false => SetScope::NotKnown,
            },
        };
        self.role = set.role.or(self.role.take());
        self.db = set.db.or(self.db.take());
        self.schema = set.schema.or(self.schema.take());
        self.search_path = set.search_path.or(self.search_path.take());
        self.user_path = set.user_path.or(self.user_path.take());
        self.pending = set.pending.or(self.pending.take());
        // Applied after the path, a change of user reads the same in
        // either order. A `REVERT` after an `EXECUTE AS` of the same text
        // gives back the user before it, unless a `REVERT` alone does not
        // end that context.
        match set.context {
            ContextStep::Opens => {
                self.reverted_to.push(OpenedContext::Revertible(self.user));
                self.user = self.user.max(set.user);
            }
            ContextStep::Keeps => {
                self.reverted_to.push(OpenedContext::Kept);
                self.user = self.user.max(set.user);
            }
            ContextStep::Reverts => match self.reverted_to.last().copied() {
                Some(OpenedContext::Revertible(before)) => {
                    self.reverted_to.pop();
                    self.user = before;
                }
                // The `REVERT` fails: the user stays as it is.
                Some(OpenedContext::Kept) => {}
                None => self.user = self.user.max(set.user),
            },
            ContextStep::None => self.user = self.user.max(set.user),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.user_alone() && self.user.is_none()
    }

    /// What it sets where it names what it sets through text the run does
    /// not know ([`Naming::ThroughUnknown`]): each part it sets, the role
    /// among them, not known; how it changes the user, as written.
    pub fn named_unknown(&self) -> Self {
        let parts = self.parts();
        NamespaceSet {
            role: self.role.as_ref().map(|_| PartSet::Unknown),
            db: parts
                .contains(&ir::SessionPart::Database)
                .then_some(PartSet::Unknown),
            schema: parts
                .contains(&ir::SessionPart::Schema)
                .then_some(PartSet::Unknown),
            user: self.user,
            context: self.context,
            scope: self.scope,
            ..NamespaceSet::default()
        }
    }

    /// The parts of the namespace it sets; both, for a `USE` whose text is
    /// read at its statement.
    pub fn parts(&self) -> Vec<ir::SessionPart> {
        let mut parts = Vec::new();
        if self.db.is_some() || self.pending.is_some() {
            parts.push(ir::SessionPart::Database);
        }
        if self.schema.is_some() || self.pending.is_some() {
            parts.push(ir::SessionPart::Schema);
        }
        parts
    }

    /// What a search path listing `listed` sets, `names_user` where it also
    /// names the session's user.
    pub(super) fn search_path(mut listed: Vec<facts::IdentName>, names_user: bool) -> Self {
        // A path naming the user's schema places a bare name in none the
        // run states.
        let (schema, search_path) = match (listed.len(), names_user) {
            (1, false) => (PartSet::To(listed.pop()), Vec::new()),
            (_, true | false) => (PartSet::To(None), listed),
        };
        Self {
            schema: Some(schema),
            search_path: Some(search_path),
            user_path: Some(names_user),
            ..Self::default()
        }
    }

    /// A search path the run does not read, which may name the user.
    fn unread_search_path() -> Self {
        Self {
            schema: Some(PartSet::Unknown),
            search_path: Some(Vec::new()),
            user_path: Some(true),
            ..Self::default()
        }
    }

    /// The dialect's own search path, from a reset: PostgreSQL's and
    /// Redshift's `"$user", public`, which names the user.
    fn default_search_path() -> Self {
        Self {
            schema: Some(PartSet::To(None)),
            search_path: Some(Vec::new()),
            user_path: Some(true),
            ..Self::default()
        }
    }

    /// What one of `sets`, each what a text a statement may run sets, sets,
    /// part by part: none of a part where none sets it, the value each sets
    /// where all set the same, else the part not known (a part one sets and
    /// another does not, or two set apart); a search path set apart is one
    /// the run does not read. A change of the user where one changes it, as
    /// the change that lasts the longest.
    pub(crate) fn either(sets: Vec<NamespaceSet>) -> Self {
        let user = sets.iter().filter_map(|set| set.user).max();
        let role = joined_part(sets.iter().map(|set| set.role.as_ref()), same_name);
        let db = joined_part(sets.iter().map(|set| set.db.as_ref()), same_name);
        let schema = joined_part(sets.iter().map(|set| set.schema.as_ref()), |a, b| {
            match (a, b) {
                (Some(a), Some(b)) => same_name(a, b),
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            }
        });
        let paths_alike = alike(sets.iter().map(|set| set.search_path.as_ref()), |a, b| {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_name(a, b))
        });
        let user_paths_alike = alike(sets.iter().map(|set| set.user_path.as_ref()), |a, b| a == b);
        // A `USE` read at its statement names what the text does not know.
        let pending = sets.iter().any(|set| set.pending.is_some());
        let mut scopes = sets
            .iter()
            .filter(|set| !set.is_empty())
            .map(|set| set.scope);
        let scope = match scopes.next() {
            Some(first) => match scopes.all(|scope| scope == first) {
                true => first,
                false => SetScope::NotKnown,
            },
            None => SetScope::Session,
        };
        let joined = match (paths_alike && user_paths_alike, sets.first()) {
            (true, Some(first)) => Self {
                search_path: first.search_path.clone(),
                user_path: first.user_path,
                schema,
                ..Self::default()
            },
            (true, None) => Self::default(),
            (false, _) => Self::unread_search_path(),
        };
        Self {
            role,
            db: match pending {
                true => Some(PartSet::Unknown),
                false => db,
            },
            schema: match pending {
                true => Some(PartSet::Unknown),
                false => joined.schema,
            },
            user,
            scope,
            ..joined
        }
    }

    /// Whether it changes no more than the session's user.
    fn user_alone(&self) -> bool {
        self.role.is_none()
            && self.db.is_none()
            && self.schema.is_none()
            && self.search_path.is_none()
            && self.user_path.is_none()
            && self.pending.is_none()
    }

    /// A change of the session's user, as `change` changes it.
    fn user_change(change: UserChange) -> Self {
        Self {
            user: Some(change),
            ..Self::default()
        }
    }

    /// What of it, set by SQL text a statement runs, lasts past the
    /// statement, which keeps `kept` of the text's changes.
    pub(crate) fn lasting(self, kept: dialect::SessionChangesKept) -> Self {
        match kept.keeps_namespace() {
            true => self,
            false => Self {
                user: self.user.filter(|change| change.lasts(kept)),
                ..Self::default()
            },
        }
    }
}

/// Where a statement [`namespace_set`] reads stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementPlace {
    /// A statement of the script, at any depth.
    Script,
    /// A statement of SQL text a statement runs.
    Text,
}

/// What `stmt`, standing at `place`, sets the session's role and namespace
/// to: `USE`, `SET search_path`, `set_config` and their resets, `DISCARD
/// ALL`, and a change of the session's user. A `USE` the dialect refuses in
/// SQL text ([`dialect::TextUse::Refused`]) changes nothing there.
pub fn namespace_set(
    stmt: &ast::AstStmt,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    place: StatementPlace,
) -> NamespaceSet {
    match stmt {
        ast::AstStmt::Use(u) => match (place, dialect.script_flow().text_use) {
            (StatementPlace::Text, dialect::TextUse::Refused) => NamespaceSet::default(),
            (StatementPlace::Text, dialect::TextUse::Runs)
            | (StatementPlace::Script, dialect::TextUse::Runs | dialect::TextUse::Refused) => {
                use_set(u, sql, dialect)
            }
        },
        ast::AstStmt::PgSet(pg_set) => pg_set_namespace(pg_set, sql),
        ast::AstStmt::Query(query) => query_namespace(query, sql),
        // `PERFORM` runs its query.
        ast::AstStmt::Perform(perform) => query_namespace(&perform.query, sql),
        ast::AstStmt::MssqlExecuteAs(execute_as) => NamespaceSet {
            context: match execute_as.no_revert || execute_as.trailing_span.is_some() {
                true => ContextStep::Keeps,
                false => ContextStep::Opens,
            },
            ..NamespaceSet::user_change(UserChange::Context)
        },
        ast::AstStmt::MssqlRevert { .. } => NamespaceSet {
            context: ContextStep::Reverts,
            ..NamespaceSet::user_change(UserChange::Context)
        },
        ast::AstStmt::MssqlSetuser(_) => NamespaceSet::user_change(UserChange::Session),
        // `DISCARD ALL` runs, among others, `SET SESSION AUTHORIZATION
        // DEFAULT` and `RESET ALL`.
        ast::AstStmt::PgDiscard(discard) => match discard.target {
            ast::AstDiscardTarget::All => NamespaceSet {
                user: Some(UserChange::Session),
                ..NamespaceSet::default_search_path()
            },
            ast::AstDiscardTarget::Plans
            | ast::AstDiscardTarget::Sequences
            | ast::AstDiscardTarget::Temporary => NamespaceSet::default(),
        },
        ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MssqlExec(_)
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
        | ast::AstStmt::CreateMssqlTrigger(_)
        | ast::AstStmt::DropTrigger(_)
        | ast::AstStmt::MssqlTriggerState(_)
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
        | ast::AstStmt::CreateTask(_)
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
        | ast::AstStmt::AlterTable(_)
        | ast::AstStmt::AlterView(_)
        | ast::AstStmt::AlterMaterializedView(_)
        | ast::AstStmt::AlterDynamicTable(_)
        | ast::AstStmt::AlterFunction(_)
        | ast::AstStmt::AlterProcedure(_)
        | ast::AstStmt::AlterStage(_)
        | ast::AstStmt::AlterTask(_)
        | ast::AstStmt::Show(_)
        | ast::AstStmt::Describe(_)
        | ast::AstStmt::Truncate(_)
        | ast::AstStmt::Drop(_)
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
        | ast::AstStmt::DropTask(_)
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
        | ast::AstStmt::CreateAlert(_)
        | ast::AstStmt::AlterAlert(_)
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
        | ast::AstStmt::ExecuteTask(_)
        | ast::AstStmt::MysqlCreateLoadableFunction(_)
        | ast::AstStmt::MysqlAdmin(_)
        | ast::AstStmt::CreateIndex(_)
        | ast::AstStmt::CreateSynonym(_)
        | ast::AstStmt::CommentOn(_)
        | ast::AstStmt::DoBlock(_)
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
        | ast::AstStmt::CreatePgTrigger(_)
        | ast::AstStmt::PgCreateEventTrigger(_)
        | ast::AstStmt::PgAlterEventTrigger(_)
        | ast::AstStmt::AlterPgTrigger(_)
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
        | ast::AstStmt::PgCreateRule(_)
        | ast::AstStmt::MssqlCreateRule(_)
        | ast::AstStmt::PgCreateAggregate(_)
        | ast::AstStmt::PgCreateOperator(_)
        | ast::AstStmt::PgAlterSystem(_)
        | ast::AstStmt::PgAlterTablespace(_)
        | ast::AstStmt::PgDropOwned(_)
        | ast::AstStmt::PgReassignOwned(_)
        | ast::AstStmt::PgCluster(_)
        | ast::AstStmt::PgPublication(_)
        | ast::AstStmt::PgSubscription(_)
        | ast::AstStmt::CreatePrincipal(_)
        | ast::AstStmt::AlterPrincipal(_)
        | ast::AstStmt::DropPrincipal(_)
        | ast::AstStmt::PgDropExtension(_)
        | ast::AstStmt::PgAlterExtension(_)
        | ast::AstStmt::PgAlterRule(_)
        | ast::AstStmt::PgDropRule(_)
        | ast::AstStmt::PgAlterTableTriggerState(_)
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
        | ast::AstStmt::CreateEvent(_)
        | ast::AstStmt::AlterEvent(_)
        | ast::AstStmt::CreateMysqlTrigger(_)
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
        | ast::AstStmt::Await { .. }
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
        | ast::AstStmt::Error { .. } => called_set_configs(stmt, sql),
    }
}

/// What a `USE` sets.
fn use_set(u: &ast::AstUse, sql: &str, dialect: &dyn dialect::Dialect) -> NamespaceSet {
    let mut set = NamespaceSet::default();
    let plan = ir::lower_use_to_use_plan(u, sql);
    match plan.kind {
        ir::UseKind::Role => {
            if let Some(target) = plan.target {
                set.role = Some(PartSet::To(facts::IdentName::from_parts(
                    target.raw,
                    target.normalized,
                    facts::identity::TextOrigin::Name(target.span),
                )));
            }
        }
        // `USE DATABASE`, `USE CATALOG` (the first of three name
        // levels, as in `catalog.schema.table`), `USE SCHEMA`, bare
        // `USE <db>`, and the qualified `USE <db>.<schema>` forms set
        // the default namespace that later bare table refs resolve
        // under.
        ir::UseKind::Database | ir::UseKind::Catalog | ir::UseKind::Schema => {
            let meaning = dialect.syntax_meaning();
            let written = ir::utils::slice_span(sql, u.object_span).unwrap_or_default();
            // A target written with `IDENTIFIER(…)` is read at the
            // statement, under the values in force there.
            if ir::utils::written_with_identifier(written) {
                set.pending = Some(PendingUse {
                    kind: plan.kind,
                    text: written.trim().to_string(),
                    schema_after_catalog: meaning.schema_after_catalog_change,
                    database_level: meaning.database_level,
                });
            } else {
                let (db, schema) = use_namespace(
                    plan.kind,
                    &use_target_components(sql, u.object_span),
                    meaning.schema_after_catalog_change,
                    meaning.database_level,
                );
                set.db = db.map(PartSet::To);
                set.schema = schema.map(PartSet::To);
            }
        }
        ir::UseKind::Warehouse | ir::UseKind::SecondaryRoles => {}
    }
    set
}

/// What a PostgreSQL `SET` or `RESET` sets. `SET search_path` lists, past
/// the user's own schema, where a name written without a schema after it
/// is looked for, in order: one schema places such a name; more are
/// searched, the first taking what a statement makes. A reset, and `TO
/// DEFAULT`, leave the dialect's own path.
fn pg_set_namespace(pg_set: &ast::AstPgSet, sql: &str) -> NamespaceSet {
    let set = match pg_set.kind {
        ast::PgSetKind::SetSearchPath => match pg_set.search_path.as_slice() {
            [] => NamespaceSet::default_search_path(),
            [_, ..] => {
                let written: Vec<facts::IdentName> = pg_set
                    .search_path
                    .iter()
                    .filter_map(|span| search_path_schema(sql, *span))
                    .collect();
                // A schema not read as a name is one the run does not
                // know, as the user's is.
                let names_user = written.len() != pg_set.search_path.len()
                    || written.iter().any(|schema| schema.normalized == "$user");
                let listed = written
                    .into_iter()
                    .filter(|schema| schema.normalized != "$user")
                    .collect();
                NamespaceSet::search_path(listed, names_user)
            }
        },
        ast::PgSetKind::ResetSearchPath | ast::PgSetKind::ResetAll => {
            NamespaceSet::default_search_path()
        }
        ast::PgSetKind::SetRole
        | ast::PgSetKind::SetSessionAuthorization
        | ast::PgSetKind::ResetRole
        | ast::PgSetKind::ResetSessionAuthorization => {
            NamespaceSet::user_change(UserChange::Session)
        }
        // `SET session_authorization = …` is `SET SESSION AUTHORIZATION`.
        ast::PgSetKind::SetParameter | ast::PgSetKind::ResetParameter => {
            let parameter = pg_set
                .parameter
                .and_then(|span| ir::utils::slice_span(sql, span))
                .map(str::trim);
            match parameter.is_some_and(names_user_parameter) {
                true => NamespaceSet::user_change(UserChange::Session),
                false => NamespaceSet::default(),
            }
        }
        ast::PgSetKind::ShowParameter => NamespaceSet::default(),
    };
    NamespaceSet {
        scope: match pg_set.scope {
            ast::PgSetScope::Session => SetScope::Session,
            ast::PgSetScope::Local => SetScope::Transaction,
        },
        ..set
    }
}

/// The PostgreSQL parameters that set the session's user.
const USER_PARAMETERS: [&str; 2] = ["role", "session_authorization"];

fn names_user_parameter(parameter: &str) -> bool {
    USER_PARAMETERS
        .iter()
        .any(|user| parameter.eq_ignore_ascii_case(user))
}

/// What a `set_config(name, value, is_local)` call sets.
#[derive(Debug, Clone, PartialEq)]
enum ConfigSet {
    /// The search path, to the schemas its text lists in order where the
    /// text is a literal.
    SearchPath(Option<Vec<facts::IdentName>>),
    /// The role or the session's user.
    User,
    /// A parameter whose name is not a literal: any of them.
    Unread,
    /// Another parameter.
    Other,
}

/// What `config` sets of the session.
fn config_namespace(config: ConfigSet) -> NamespaceSet {
    match config {
        ConfigSet::SearchPath(Some(path)) => {
            let names_user = path.iter().any(|schema| schema.normalized == "$user");
            let listed = path
                .into_iter()
                .filter(|schema| schema.normalized != "$user")
                .collect();
            NamespaceSet::search_path(listed, names_user)
        }
        ConfigSet::SearchPath(None) => NamespaceSet::unread_search_path(),
        ConfigSet::User => NamespaceSet::user_change(UserChange::Session),
        ConfigSet::Unread => NamespaceSet {
            user: Some(UserChange::Session),
            ..NamespaceSet::unread_search_path()
        },
        ConfigSet::Other => NamespaceSet::default(),
    }
}

/// What an expression is, as a `set_config` call is read.
pub(super) enum ConfigPart<'a> {
    Call {
        name: &'a ast::AstIdentifier,
        args: &'a [Box<ast::AstFunctionArg>],
    },
    Literal(&'a ast::AstLiteral),
    Other,
}

pub(super) fn config_part(expr: &ast::AstExpr) -> ConfigPart<'_> {
    match expr {
        ast::AstExpr::FunctionCall {
            func_name, args, ..
        } => ConfigPart::Call {
            name: func_name,
            args,
        },
        ast::AstExpr::Literal { literal, .. } => ConfigPart::Literal(literal),
        ast::AstExpr::Ident { .. }
        | ast::AstExpr::Placeholder { .. }
        | ast::AstExpr::JinjaPlaceholder { .. }
        | ast::AstExpr::DbtRef { .. }
        | ast::AstExpr::DbtSource { .. }
        | ast::AstExpr::DbtVar { .. }
        | ast::AstExpr::DbtConfig { .. }
        | ast::AstExpr::DbtThis { .. }
        | ast::AstExpr::PositionRef { .. }
        | ast::AstExpr::InList { .. }
        | ast::AstExpr::InUnnest { .. }
        | ast::AstExpr::GraphMatch { .. }
        | ast::AstExpr::IdentifierName { .. }
        | ast::AstExpr::Case { .. }
        | ast::AstExpr::InSubquery { .. }
        | ast::AstExpr::BinaryOp { .. }
        | ast::AstExpr::LogicalChain { .. }
        | ast::AstExpr::OperatorChain { .. }
        | ast::AstExpr::ExistsSubquery { .. }
        | ast::AstExpr::Spread { .. }
        | ast::AstExpr::Array { .. }
        | ast::AstExpr::Object { .. }
        | ast::AstExpr::WindowFn { .. }
        | ast::AstExpr::WindowExpr { .. }
        | ast::AstExpr::TvfWithSchema { .. }
        | ast::AstExpr::QuantifiedSubquery { .. }
        | ast::AstExpr::QuantifiedArray { .. }
        | ast::AstExpr::ScriptingVarRef { .. }
        | ast::AstExpr::SessionVarRef { .. }
        | ast::AstExpr::QualifiedStar { .. }
        | ast::AstExpr::UnqualifiedStar { .. }
        | ast::AstExpr::Prior { .. }
        | ast::AstExpr::ConnectByRoot { .. }
        | ast::AstExpr::IsNull { .. }
        | ast::AstExpr::IsPredicate { .. }
        | ast::AstExpr::IsDistinctFrom { .. }
        | ast::AstExpr::Like { .. }
        | ast::AstExpr::SimilarTo { .. }
        | ast::AstExpr::Cast { .. }
        | ast::AstExpr::TryCast { .. }
        | ast::AstExpr::SafeCast { .. }
        | ast::AstExpr::TypeCast { .. }
        | ast::AstExpr::Extract { .. }
        | ast::AstExpr::Position { .. }
        | ast::AstExpr::MatchAgainst { .. }
        | ast::AstExpr::FullTextPredicate { .. }
        | ast::AstExpr::Trim { .. }
        | ast::AstExpr::Substring { .. }
        | ast::AstExpr::Collate { .. }
        | ast::AstExpr::Between { .. }
        | ast::AstExpr::ScalarSubquery { .. }
        | ast::AstExpr::SubqueryArg { .. }
        | ast::AstExpr::Parenthesized { .. }
        | ast::AstExpr::RowConstructor { .. }
        | ast::AstExpr::ArraySubscript { .. }
        | ast::AstExpr::ArraySlice { .. }
        | ast::AstExpr::ObjectFieldColon { .. }
        | ast::AstExpr::ObjectFieldBracket { .. }
        | ast::AstExpr::ObjectFieldDot { .. }
        | ast::AstExpr::MethodCall { .. }
        | ast::AstExpr::StaticMethodCall { .. }
        | ast::AstExpr::NextValueFor { .. }
        | ast::AstExpr::QualifiedStarFromExpr { .. }
        | ast::AstExpr::JinjaConditional { .. }
        | ast::AstExpr::AtTimeZone { .. }
        | ast::AstExpr::TypedStringLiteral { .. }
        | ast::AstExpr::Error { .. } => ConfigPart::Other,
    }
}

/// The literal a positional argument is written as.
fn literal_argument(arg: &ast::AstFunctionArg) -> Option<&ast::AstLiteral> {
    match arg {
        ast::AstFunctionArg::Positional(expr) => match config_part(expr) {
            ConfigPart::Literal(literal) => Some(literal),
            ConfigPart::Call { .. } | ConfigPart::Other => None,
        },
        ast::AstFunctionArg::Named { .. }
        | ast::AstFunctionArg::Lambda { .. }
        | ast::AstFunctionArg::AliasedArg { .. }
        | ast::AstFunctionArg::BulkArg { .. }
        | ast::AstFunctionArg::Unparsed { .. }
        | ast::AstFunctionArg::Table { .. }
        | ast::AstFunctionArg::DataType { .. }
        | ast::AstFunctionArg::NonValue { .. }
        | ast::AstFunctionArg::Stage { .. }
        | ast::AstFunctionArg::Introduced { .. } => None,
    }
}

/// What a `SELECT [pg_catalog.]set_config(name, value, is_local)` sets, the
/// select's one column, run once (no source, filter, grouping or limit),
/// and how long by `is_local`: `None` for any other select.
fn selected_set_config(select: &ast::AstSelect, sql: &str) -> Option<(ConfigSet, SetScope)> {
    match ir::dynamic_sql::SelectedRows::of(select) {
        ir::dynamic_sql::SelectedRows::One => {}
        ir::dynamic_sql::SelectedRows::Each => return None,
    }
    let items = match &select.projection.kind {
        ast::AstProjectionKind::Columns(items) => items,
        ast::AstProjectionKind::Star(_) => return None,
    };
    let item = match items.as_slice() {
        [item] => item,
        [] | [_, _, ..] => return None,
    };
    let expr = match &item.kind {
        ast::ProjectionItemKind::SelectItem(item) => &item.expr,
        ast::ProjectionItemKind::JinjaBlock(_) => return None,
    };
    set_config_call(expr, sql)
}

/// What the `set_config` calls of `query` set.
fn query_namespace(query: &ast::AstQuery, sql: &str) -> NamespaceSet {
    let once = match query {
        ast::AstQuery::Select(select) => selected_set_config(select, sql),
        ast::AstQuery::Set(_) | ast::AstQuery::Values(_) | ast::AstQuery::Pipe(_) => None,
    };
    match once {
        Some((config, scope)) => NamespaceSet {
            scope,
            ..config_namespace(config)
        },
        None => called_set_configs(query, sql),
    }
}

/// What each `set_config` call `stmt` makes sets, where it is not the one
/// column of a select that runs it once ([`selected_set_config`]): such a
/// call may run once, never or more than once, so the path it sets is not
/// known.
fn called_set_configs<'s>(
    stmt: impl Into<ir::dynamic_sql::StatementRef<'s>>,
    sql: &str,
) -> NamespaceSet {
    let mut sites = ir::dynamic_sql::ExprSites::default();
    ir::dynamic_sql::statement_sites(stmt, false, &mut sites);
    let mut set = NamespaceSet::default();
    for found in sites.calls {
        let Some((config, scope)) = set_config_call(found.call.expr, sql) else {
            continue;
        };
        let config = match config {
            ConfigSet::SearchPath(_) => ConfigSet::SearchPath(None),
            ConfigSet::User => ConfigSet::User,
            ConfigSet::Unread => ConfigSet::Unread,
            ConfigSet::Other => ConfigSet::Other,
        };
        set.follow(NamespaceSet {
            scope,
            ..config_namespace(config)
        });
    }
    set
}

/// What `expr` sets where it is a call `[pg_catalog.]set_config(name,
/// value, is_local)`, and how long by `is_local`; `None` for any other
/// expression.
fn set_config_call(expr: &ast::AstExpr, sql: &str) -> Option<(ConfigSet, SetScope)> {
    let (func_name, args) = match config_part(expr) {
        ConfigPart::Call { name, args } => (name, args),
        ConfigPart::Literal(_) | ConfigPart::Other => return None,
    };
    let name = ir::lower::split_dotted_name(ir::utils::slice_span(sql, func_name.span)?);
    let named = match name.as_slice() {
        [function] => function,
        [schema, function]
            if IdentKey::new_as(schema, crate::dialect::NameKind::Relation).as_str()
                == "pg_catalog" =>
        {
            function
        }
        [] | [_, _] | [_, _, _, ..] => return None,
    };
    if IdentKey::new_as(named, ir::normalize::NameKind::Routine).as_str() != "set_config" {
        return None;
    }
    let text = |arg: &ast::AstFunctionArg| match literal_argument(arg)? {
        ast::AstLiteral::String { span } => {
            ir::span_extract::string_literal_value(ir::utils::slice_span(sql, *span)?)
        }
        ast::AstLiteral::Number { .. }
        | ast::AstLiteral::Money { .. }
        | ast::AstLiteral::Adjacent { .. }
        | ast::AstLiteral::StringWithJinja { .. }
        | ast::AstLiteral::Boolean { .. }
        | ast::AstLiteral::Null { .. }
        | ast::AstLiteral::Interval { .. } => None,
    };
    let (parameter, value, local) = match args {
        [parameter, value, rest @ ..] => (parameter, value, rest.first()),
        [] | [_] => return None,
    };
    let config = match text(parameter) {
        Some(name) if name.eq_ignore_ascii_case("search_path") => {
            ConfigSet::SearchPath(text(value).map(|path| {
                path.split(',')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .map(|s| facts::IdentName::plain_as(s, crate::dialect::NameKind::Relation))
                    .collect()
            }))
        }
        Some(name) if names_user_parameter(&name) => ConfigSet::User,
        Some(_) => ConfigSet::Other,
        None => ConfigSet::Unread,
    };
    // `is_local`: `true` sets it for the current transaction alone.
    let written = local.and_then(|arg| literal_argument(arg));
    let scope = match written {
        Some(ast::AstLiteral::Boolean { span }) => {
            match ir::utils::slice_span(sql, *span).map(str::trim) {
                Some(value) if value.eq_ignore_ascii_case("true") => SetScope::Transaction,
                Some(value) if value.eq_ignore_ascii_case("false") => SetScope::Session,
                Some(_) | None => SetScope::NotKnown,
            }
        }
        Some(
            ast::AstLiteral::Number { .. }
            | ast::AstLiteral::Money { .. }
            | ast::AstLiteral::String { .. }
            | ast::AstLiteral::Adjacent { .. }
            | ast::AstLiteral::StringWithJinja { .. }
            | ast::AstLiteral::Null { .. }
            | ast::AstLiteral::Interval { .. },
        )
        | None => SetScope::NotKnown,
    };
    Some((config, scope))
}

/// The namespace a routine's body runs in where it is the routine's own,
/// which nothing in the body changes: each part the routine's name writes,
/// unknown where the statement computes the name when it runs; `None` for a
/// part the session gives where the routine is created, at `created_at`.
#[derive(Debug, Clone)]
pub struct RoutineNamespace {
    pub db: Option<PartSet<facts::IdentName>>,
    pub schema: Option<PartSet<facts::IdentName>>,
    pub(super) created_at: u32,
    /// Where the schema it does not write comes from.
    pub(super) schema_from: OwnSchema,
}

/// Where the body of a routine that runs in its own namespace takes a
/// schema its name does not write ([`RoutineNamespace::schema_from`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnSchema {
    /// The session's where the routine is created.
    Created,
    /// A query's or a write's names in the routine's own schema, then in this
    /// one; any other statement's in the session's where the routine runs:
    /// SQL Server's.
    OwnThen(&'static str),
}

/// What puts a routine's body in the routine's own namespace
/// ([`routine_namespace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnNamespaceBy {
    /// The dialect, for every run of the routine.
    Dialect,
    /// The routine's rights where it is created. A call runs it with the
    /// rights in force there, which the paths hold at the call.
    Rights,
}

/// The namespace `routine`'s body runs in, created by `stmt` in `dialect`,
/// where the dialect puts it in the routine's own, with what puts it there;
/// not known where the routine's rights may or may not put it there.
pub(super) fn routine_namespace(
    routine: ast::DefinedRoutine,
    stmt: &ast::AstStmt,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<(RoutineNamespace, OwnNamespaceBy)> {
    use crate::statement_runs::Rights;
    let meaning = dialect.syntax_meaning().routine_body_namespace;
    let rights = crate::statement_runs::procedure_rights(stmt, dialect);
    let schema_from = OwnSchema::of(meaning);
    // Whether it is the routine's own: `None` for either.
    let (own, by) = match (meaning, routine.kind) {
        (
            dialect::RoutineBodyNamespace::RoutineDatabase
            | dialect::RoutineBodyNamespace::RoutineSchemaThen(_),
            ast::DefinedRoutineKind::Procedure
            | ast::DefinedRoutineKind::Function
            | ast::DefinedRoutineKind::Event,
        ) => (Some(true), OwnNamespaceBy::Dialect),
        (
            dialect::RoutineBodyNamespace::OwnersRightsProcedure,
            ast::DefinedRoutineKind::Procedure,
        ) => (
            match rights {
                Some(Rights::Owners) => Some(true),
                Some(Rights::NotKnown) => None,
                Some(Rights::Callers) | None => Some(false),
            },
            OwnNamespaceBy::Rights,
        ),
        // Where the body is written, the session it is created in is the one
        // it runs in with either's rights.
        (dialect::RoutineBodyNamespace::CreationSession, ast::DefinedRoutineKind::Procedure) => (
            Some(match rights {
                Some(Rights::Owners) => true,
                Some(Rights::Callers | Rights::NotKnown) | None => false,
            }),
            OwnNamespaceBy::Rights,
        ),
        (
            dialect::RoutineBodyNamespace::OwnersRightsProcedure
            | dialect::RoutineBodyNamespace::CreationSession,
            ast::DefinedRoutineKind::Function,
        ) => (Some(true), OwnNamespaceBy::Dialect),
        (
            dialect::RoutineBodyNamespace::OwnersRightsProcedure
            | dialect::RoutineBodyNamespace::CreationSession,
            ast::DefinedRoutineKind::Event,
        )
        | (
            dialect::RoutineBodyNamespace::NotStated,
            ast::DefinedRoutineKind::Procedure
            | ast::DefinedRoutineKind::Function
            | ast::DefinedRoutineKind::Event,
        ) => (Some(false), OwnNamespaceBy::Dialect),
    };
    let own = match own {
        Some(false) => None,
        Some(true) => own_namespace(routine, stmt, sql, meaning),
        None => Some(RoutineNamespace::unknown(stmt.span().start, schema_from)),
    };
    own.map(|own| (own, by))
}

/// The namespace of `routine`'s own that `meaning` runs its body in: the one
/// its name writes, or the session's where `stmt` creates it.
pub(super) fn own_namespace(
    routine: ast::DefinedRoutine,
    stmt: &ast::AstStmt,
    sql: &str,
    meaning: dialect::RoutineBodyNamespace,
) -> Option<RoutineNamespace> {
    let schema_from = OwnSchema::of(meaning);
    match meaning {
        dialect::RoutineBodyNamespace::CreationSession => Some(RoutineNamespace {
            db: None,
            schema: None,
            created_at: stmt.span().start,
            schema_from,
        }),
        dialect::RoutineBodyNamespace::RoutineDatabase
        | dialect::RoutineBodyNamespace::OwnersRightsProcedure
        | dialect::RoutineBodyNamespace::RoutineSchemaThen(_)
        | dialect::RoutineBodyNamespace::NotStated => {
            written_namespace(routine.name_span, stmt, sql, schema_from)
        }
    }
}

/// The namespace the body of the trigger `stmt` creates runs in, where
/// `meaning` gives a routine's body one of its own: a trigger is in the schema,
/// and the database, of the table it is on.
pub(super) fn trigger_namespace(
    stmt: &ast::AstStmt,
    sql: &str,
    meaning: dialect::RoutineBodyNamespace,
) -> Option<(RoutineNamespace, OwnNamespaceBy)> {
    let table = match stmt.routine()?.form {
        // A database's or the server's is in no schema.
        ast::AstRoutineForm::MssqlTrigger(trigger) => match trigger.ddl_scope {
            None => trigger.target_span,
            Some(_) => return None,
        },
        ast::AstRoutineForm::MysqlTrigger(trigger) => trigger.target_table_span,
        ast::AstRoutineForm::Procedure(_)
        | ast::AstRoutineForm::Function(_)
        | ast::AstRoutineForm::TableFunction(_)
        | ast::AstRoutineForm::MetricFunction(_)
        | ast::AstRoutineForm::ExternalFunction(_)
        | ast::AstRoutineForm::LoadableFunction(_) => return None,
    };
    match meaning {
        dialect::RoutineBodyNamespace::RoutineSchemaThen(_)
        | dialect::RoutineBodyNamespace::RoutineDatabase => {
            let own = written_namespace(table, stmt, sql, OwnSchema::of(meaning))?;
            Some((own, OwnNamespaceBy::Dialect))
        }
        dialect::RoutineBodyNamespace::OwnersRightsProcedure
        | dialect::RoutineBodyNamespace::CreationSession
        | dialect::RoutineBodyNamespace::NotStated => None,
    }
}

/// Whether the names `stmt` writes are of what it runs, makes, alters or
/// drops, not of a query, a write or a value.
pub(super) fn names_no_query(stmt: &ast::AstStmt) -> bool {
    use ir::lower_dispatch::StatementRoute;
    match ir::lower_dispatch::route(stmt) {
        // A call's arguments are values; the name it calls is none of a query.
        StatementRoute::Ddl => {
            stmt.run().is_some() || facts::secrets::script_values(stmt).is_empty()
        }
        StatementRoute::Relational
        | StatementRoute::Session
        | StatementRoute::Opaque
        | StatementRoute::Separator => false,
    }
}

impl OwnSchema {
    /// Where a routine's body takes a schema its name does not write, under
    /// `meaning`.
    pub(super) fn of(meaning: dialect::RoutineBodyNamespace) -> Self {
        match meaning {
            dialect::RoutineBodyNamespace::RoutineSchemaThen(then) => OwnSchema::OwnThen(then),
            dialect::RoutineBodyNamespace::RoutineDatabase
            | dialect::RoutineBodyNamespace::OwnersRightsProcedure
            | dialect::RoutineBodyNamespace::CreationSession
            | dialect::RoutineBodyNamespace::NotStated => OwnSchema::Created,
        }
    }
}

impl RoutineNamespace {
    /// Every part not known, of a routine created at `created_at`.
    fn unknown(created_at: u32, schema_from: OwnSchema) -> Self {
        RoutineNamespace {
            db: Some(PartSet::Unknown),
            schema: Some(PartSet::Unknown),
            created_at,
            schema_from,
        }
    }
}

/// The namespace the name at `name` of an object `stmt` creates writes: each
/// part it writes; every part not known where the name is built at run time
/// or is not one to three parts.
fn written_namespace(
    name: lexer::token::Span,
    stmt: &ast::AstStmt,
    sql: &str,
    schema_from: OwnSchema,
) -> Option<RoutineNamespace> {
    let created_at = stmt.span().start;
    let raw = ir::utils::slice_span(sql, name)?.trim();
    let unknown = RoutineNamespace::unknown(created_at, schema_from);
    if ir::utils::written_at_run_time(raw) {
        return Some(unknown);
    }
    let written = ir::utils::identifier_string_name(raw).unwrap_or_else(|| raw.to_string());
    let parts: Vec<facts::IdentName> = ir::lower_ddl::split_qualified(&written)
        .iter()
        .map(|part| facts::IdentName::plain_as(part.as_str(), crate::dialect::NameKind::Relation))
        .collect();
    let (db, schema) = match parts.as_slice() {
        [_] => (None, None),
        [schema, _] => (None, Some(schema.clone())),
        [db, schema, _] => (Some(db.clone()), Some(schema.clone())),
        // A name not read as one to three parts names no namespace known.
        [] | [_, _, _, _, ..] => return Some(unknown),
    };
    Some(RoutineNamespace {
        db: db.map(PartSet::To),
        schema: schema.map(PartSet::To),
        created_at,
        schema_from,
    })
}

/// What a routine's options say of the session its body runs in
/// ([`routine_options`]).
#[derive(Default)]
pub(super) struct RoutineOptions<'a> {
    /// Its `search_path` is set `FROM CURRENT`: to the path of the session
    /// it is created in, while its body runs.
    pub(super) path_from_current: bool,
    /// Whose rights it runs with, where an option says (PostgreSQL's
    /// `SECURITY DEFINER`, MySQL's `SQL SECURITY`).
    pub(super) security: Option<&'a ast::ExecuteAsMode>,
    /// It runs no body where an argument is NULL (`STRICT`, `RETURNS NULL
    /// ON NULL INPUT`).
    pub(super) null_skips: bool,
}

/// What a routine's options say of the session its body runs in.
pub(super) fn routine_options<'a>(
    options: &'a [ast::AstRoutineCharacteristic],
    sql: &str,
) -> RoutineOptions<'a> {
    let mut read = RoutineOptions::default();
    for option in options {
        match &option.kind {
            ast::AstRoutineCharacteristicKind::Setting { name_span, value } => match value {
                ast::AstRoutineSettingValue::FromCurrent => {
                    read.path_from_current |= ir::utils::slice_span(sql, *name_span)
                        .is_some_and(|name| name.trim().eq_ignore_ascii_case("search_path"))
                }
                ast::AstRoutineSettingValue::Values(_) => {}
            },
            ast::AstRoutineCharacteristicKind::Security { mode, .. } => read.security = Some(mode),
            ast::AstRoutineCharacteristicKind::NullInput(input) => {
                read.null_skips = match input {
                    ast::AstNullInput::ReturnsNull | ast::AstNullInput::Strict => true,
                    ast::AstNullInput::Called => false,
                }
            }
            ast::AstRoutineCharacteristicKind::Nonatomic
            | ast::AstRoutineCharacteristicKind::Comment { .. }
            | ast::AstRoutineCharacteristicKind::Language(_)
            | ast::AstRoutineCharacteristicKind::Deterministic
            | ast::AstRoutineCharacteristicKind::NotDeterministic
            | ast::AstRoutineCharacteristicKind::ContainsSql
            | ast::AstRoutineCharacteristicKind::NoSql
            | ast::AstRoutineCharacteristicKind::ReadsSqlData
            | ast::AstRoutineCharacteristicKind::ModifiesSqlData
            | ast::AstRoutineCharacteristicKind::Volatility(_)
            | ast::AstRoutineCharacteristicKind::Leakproof
            | ast::AstRoutineCharacteristicKind::NotLeakproof
            | ast::AstRoutineCharacteristicKind::Parallel(_)
            | ast::AstRoutineCharacteristicKind::Cost { .. }
            | ast::AstRoutineCharacteristicKind::Rows { .. }
            | ast::AstRoutineCharacteristicKind::Support { .. }
            | ast::AstRoutineCharacteristicKind::Window
            | ast::AstRoutineCharacteristicKind::Transform { .. }
            | ast::AstRoutineCharacteristicKind::Reset { .. }
            | ast::AstRoutineCharacteristicKind::DefaultCollation { .. }
            | ast::AstRoutineCharacteristicKind::CopyGrants
            | ast::AstRoutineCharacteristicKind::Memoizable
            | ast::AstRoutineCharacteristicKind::Property { .. }
            | ast::AstRoutineCharacteristicKind::Secrets { .. }
            | ast::AstRoutineCharacteristicKind::Credentials { .. }
            | ast::AstRoutineCharacteristicKind::Environment { .. }
            | ast::AstRoutineCharacteristicKind::ParameterStylePandas
            | ast::AstRoutineCharacteristicKind::Options { .. }
            | ast::AstRoutineCharacteristicKind::WithConnection { .. }
            | ast::AstRoutineCharacteristicKind::Order { .. }
            | ast::AstRoutineCharacteristicKind::Encryption
            | ast::AstRoutineCharacteristicKind::Recompile
            | ast::AstRoutineCharacteristicKind::SchemaBinding
            | ast::AstRoutineCharacteristicKind::NativeCompilation
            | ast::AstRoutineCharacteristicKind::Inline { .. }
            | ast::AstRoutineCharacteristicKind::ForReplication => {}
        }
    }
    read
}

/// Split a `USE` target span into its dot-separated identifier
/// components, each normalized via the standard identifier
/// normalization. Mirrors `use_plan::first_component_target`'s
/// slice-and-normalize but keeps every component (a namespace can be
/// `db.schema`).
pub(super) fn use_target_components(sql: &str, span: lexer::token::Span) -> Vec<facts::IdentName> {
    let Some(raw) = ir::use_plan::use_object_name(sql, span) else {
        return Vec::new();
    };
    ir::lower_ddl::split_qualified(&raw)
        .iter()
        .map(|component| {
            facts::IdentName::plain_as(component.as_str(), crate::dialect::NameKind::Relation)
        })
        .collect()
}

/// Whether two names are one as the session holds them.
pub fn same_name(a: &facts::IdentName, b: &facts::IdentName) -> bool {
    a.raw == b.raw && a.normalized == b.normalized
}

/// The schema a `SET search_path` entry at `span` names: a string's value
/// as a name written in quotes, any other entry as written.
pub(super) fn search_path_schema(sql: &str, span: lexer::token::Span) -> Option<facts::IdentName> {
    let written = ir::utils::slice_span(sql, span)?;
    Some(match ir::span_extract::string_literal_value(written) {
        // A string's value, read from the string at `span`.
        Some(value) => facts::IdentName::written_as(
            format!("\"{}\"", value.replace('"', "\"\"")),
            span,
            crate::dialect::NameKind::Relation,
        ),
        None => facts::IdentName::written_as(written, span, crate::dialect::NameKind::Relation),
    })
}
