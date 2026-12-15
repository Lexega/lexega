// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a trigger or a rule runs at, as its definition writes it, and
//! whether a statement's writes or its change of a definition run it.

use crate::context_fold::bodies::BodyKey;
use crate::context_fold::keys::{rule_identity, BodyId, Interned, RuleKey};
use crate::context_fold::path_state::PathContext;
use crate::facts::identity::ObjectKind;
use crate::ir::ddl_plan::DdlAction;
use crate::relations::writes::TableWrite;
use crate::{ast, catalog, dialect, facts, ir, IdentKey};

/// What a body that runs with no call runs at, as the statement defining it
/// writes it.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum RunsAt {
    /// A write into its table that raises one of `events`; an update only
    /// where it assigns one of `update_of` (any update where it is empty).
    /// `per_row`: it runs for each row (`FOR EACH ROW`); `sets_row`: before
    /// each row, an assignment to the row it is given writes the row.
    Writes {
        hook: catalog::Hook,
        events: catalog::WriteEvents,
        update_of: Vec<IdentKey>,
        per_row: bool,
        sets_row: bool,
        timing: catalog::HookTiming,
    },
    /// A statement that changes a definition, of one of these events: a
    /// database's or the server's trigger, or an event trigger.
    Definitions(DefinitionEvents),
    /// No statement of the script: a scheduled body, or a statement that
    /// does not define one.
    NotWritten,
}

impl RunsAt {
    /// Whether a hook that runs at `self` runs where a statement changes a
    /// definition as `event` says (one that runs at writes runs at those:
    /// [`hook_views`]): `Some(true)` surely, `Some(false)` where it may.
    pub(super) fn runs_at_definition(&self, event: Option<&DefinitionEvent>) -> Option<bool> {
        match self {
            RunsAt::Definitions(events) => event.and_then(|event| events.runs_at(event)),
            RunsAt::Writes { .. } | RunsAt::NotWritten => None,
        }
    }

    /// What a body either of two paths defined with `self` and `other`
    /// runs at: each one's events.
    pub(super) fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (
                RunsAt::Writes {
                    hook,
                    events,
                    update_of,
                    per_row,
                    sets_row,
                    timing,
                },
                RunsAt::Writes {
                    events: theirs,
                    update_of: their_columns,
                    per_row: their_rows,
                    sets_row: their_sets,
                    ..
                },
            ) => {
                // An update of any column runs either where one does.
                let update_of = match update_of.is_empty() || their_columns.is_empty() {
                    true => Vec::new(),
                    false => {
                        let mut columns = update_of.clone();
                        for column in their_columns {
                            if !columns.contains(column) {
                                columns.push(column.clone());
                            }
                        }
                        columns
                    }
                };
                RunsAt::Writes {
                    hook: *hook,
                    events: events.union(*theirs),
                    update_of,
                    per_row: *per_row || *their_rows,
                    sets_row: *sets_row || *their_sets,
                    timing: *timing,
                }
            }
            (RunsAt::Definitions(a), RunsAt::Definitions(b)) => RunsAt::Definitions(a.join(b)),
            (RunsAt::NotWritten, other) => other.clone(),
            (
                RunsAt::Writes { .. } | RunsAt::Definitions(_),
                RunsAt::Writes { .. } | RunsAt::Definitions(_) | RunsAt::NotWritten,
            ) => self.clone(),
        }
    }
}

/// The statements a database's or the server's trigger, or an event
/// trigger, runs at: each of `events`, an action on a kind of object (any
/// kind where `None`), and each of `newer`, which only later versions of
/// the server raise (one runs where the version is not known: it may);
/// but, where `shared_excluded`, a statement on a shared object (a
/// database, a role, a tablespace), and, where `not_on_hooks`, one on such
/// a trigger; where `drops_only`, only a statement that drops an object;
/// where `database` names the database a T-SQL `ON DATABASE` trigger is
/// made in, only a statement run in it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct DefinitionEvents {
    events: Vec<Event>,
    newer: Vec<Event>,
    shared_excluded: bool,
    not_on_hooks: bool,
    drops_only: bool,
    /// Where a T-SQL `ON DATABASE` trigger runs: its database; `None` for
    /// one that runs wherever a statement runs (`ON ALL SERVER`, an event
    /// trigger).
    database: Option<DatabaseIs>,
}

/// The database a statement runs in, or a T-SQL `ON DATABASE` trigger is
/// made in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DatabaseIs {
    Named(IdentKey),
    /// The run's own: no statement set one.
    RunsOwn,
    /// One a statement set to a value not known.
    NotKnown,
}

/// An event a trigger runs at: an action, on a kind of object (any where
/// `None`), of a form of it (any where `None`).
type Event = (EventAction, Option<ObjectKind>, Option<EventForm>);

/// The action an event names: a definition plan's, or one of SQL Server's
/// that raises events of its own the plan's action does not tell apart:
/// `DENY` (`DENY_DATABASE`, `DENY_SERVER`; the plan reads it as a revoke)
/// and `ALTER AUTHORIZATION` (`ALTER_AUTHORIZATION_DATABASE`,
/// `ALTER_AUTHORIZATION_SERVER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EventAction {
    Ddl(DdlAction),
    Deny,
    Authorization,
}

/// What a statement's object is beside its kind, where SQL Server's "DDL
/// Events" tell it apart ("each event corresponds to a Transact-SQL
/// statement … with the statement syntax modified to include an underscore
/// character (_) between keywords"): a login (`CREATE_LOGIN`), an
/// application role (`CREATE_APPLICATION_ROLE`, not `CREATE_ROLE`), a
/// server role (`CREATE_SERVER_ROLE`), a spatial or full-text index
/// (`CREATE_SPATIAL_INDEX`, not `CREATE_INDEX`; "ALTER_INDEX can be used
/// for spatial indexes", and so can `DROP_INDEX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EventForm {
    Plain,
    /// A table made from a query (PostgreSQL's tag `CREATE TABLE AS`).
    TableAs,
    /// A table made by a query's `INTO` (PostgreSQL's tag `SELECT INTO`).
    SelectInto,
    /// The privileges objects get as they are made (PostgreSQL's tag
    /// `ALTER DEFAULT PRIVILEGES`).
    DefaultPrivileges,
    /// Foreign tables made from a server's schema (PostgreSQL's tag
    /// `IMPORT FOREIGN SCHEMA`).
    ImportForeignSchema,
    Login,
    ApplicationRole,
    ServerRole,
    SpatialIndex,
    FulltextIndex,
    /// A permission at the server's level ([`privilege_form`]): SQL
    /// Server's `GRANT_SERVER`, `DENY_SERVER` and `REVOKE_SERVER`, apart
    /// from the database's `GRANT_DATABASE`, `DENY_DATABASE` and
    /// `REVOKE_DATABASE`, which a permission of the plain form raises.
    ServerPermission,
    /// A permission change whose securable the parser did not read: one of
    /// the two levels, not known which.
    PermissionNotRead,
}

impl EventForm {
    /// The forms of the events a statement of this form may raise: its own;
    /// of a permission whose level was not read, either level's.
    fn raised(self) -> &'static [EventForm] {
        match self {
            EventForm::Plain => &[EventForm::Plain],
            EventForm::TableAs => &[EventForm::TableAs],
            EventForm::SelectInto => &[EventForm::SelectInto],
            EventForm::DefaultPrivileges => &[EventForm::DefaultPrivileges],
            EventForm::ImportForeignSchema => &[EventForm::ImportForeignSchema],
            EventForm::Login => &[EventForm::Login],
            EventForm::ApplicationRole => &[EventForm::ApplicationRole],
            EventForm::ServerRole => &[EventForm::ServerRole],
            EventForm::SpatialIndex => &[EventForm::SpatialIndex],
            EventForm::FulltextIndex => &[EventForm::FulltextIndex],
            EventForm::ServerPermission => &[EventForm::ServerPermission],
            EventForm::PermissionNotRead => &[EventForm::Plain, EventForm::ServerPermission],
        }
    }
}

/// What a statement does to a definition, as a database's or the server's
/// trigger, or an event trigger, sees it ([`definition_event`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DefinitionEvent {
    action: EventAction,
    kind: ObjectKind,
    form: EventForm,
    /// It defines, changes or drops a database's or the server's trigger,
    /// or an event trigger.
    on_hook: bool,
    /// It drops an object: a `DROP`, or an `ALTER` that drops a column.
    drops: bool,
    /// Its object is a shared one: a database, a role, a tablespace.
    shared: bool,
    /// The database it runs in.
    pub(super) database: DatabaseIs,
}

impl DefinitionEvent {
    /// It, run in the database `database`.
    pub(super) fn in_database(self, database: DatabaseIs) -> Self {
        Self { database, ..self }
    }
}

/// The actions every statement that changes a definition takes.
const EVERY_ACTION: [EventAction; 7] = [
    EventAction::Ddl(DdlAction::Create),
    EventAction::Ddl(DdlAction::Alter),
    EventAction::Ddl(DdlAction::Drop),
    EventAction::Ddl(DdlAction::Rename),
    EventAction::Ddl(DdlAction::Grant),
    EventAction::Ddl(DdlAction::Revoke),
    EventAction::Ddl(DdlAction::Comment),
];

impl DefinitionEvents {
    fn join(&self, other: &Self) -> Self {
        let union = |a: &[Event], b: &[Event]| {
            let mut events = a.to_vec();
            for event in b {
                if !events.contains(event) {
                    events.push(*event);
                }
            }
            events
        };
        Self {
            events: union(&self.events, &other.events),
            newer: union(&self.newer, &other.newer),
            shared_excluded: self.shared_excluded && other.shared_excluded,
            not_on_hooks: self.not_on_hooks && other.not_on_hooks,
            drops_only: self.drops_only && other.drops_only,
            database: match self.database == other.database {
                true => self.database.clone(),
                false => Some(DatabaseIs::NotKnown),
            },
        }
    }

    /// These, of a trigger made in the database `database`
    /// ([`DefinitionEvents::database`]).
    pub(super) fn in_database(&self, database: DatabaseIs) -> Self {
        Self {
            database: Some(database),
            ..self.clone()
        }
    }

    /// Whether `event` runs it: a statement in another database runs no
    /// trigger made `ON DATABASE` in one; `Some(false)` where it may, run in
    /// a database not known.
    pub(super) fn runs_at(&self, event: &DefinitionEvent) -> Option<bool> {
        // A database's trigger runs surely at a statement run in it, at none
        // run in another, and may where either database is not known: a
        // trigger of a database not known is none of the server's.
        let surely = match (&self.database, &event.database) {
            (None, _) => true,
            (Some(DatabaseIs::Named(own)), DatabaseIs::Named(at)) => match own == at {
                true => true,
                false => return None,
            },
            (Some(DatabaseIs::RunsOwn), DatabaseIs::RunsOwn) => true,
            (
                Some(DatabaseIs::Named(_) | DatabaseIs::RunsOwn | DatabaseIs::NotKnown),
                DatabaseIs::Named(_) | DatabaseIs::RunsOwn | DatabaseIs::NotKnown,
            ) => false,
        };
        let raises = |events: &[Event], raised: EventForm| {
            events.iter().any(|(action, kind, form)| {
                *action == event.action
                    && kind.is_none_or(|kind| kind == event.kind)
                    && form.is_none_or(|form| form == raised)
            })
        };
        // A permission whose level was not read raises the event of one of
        // the levels: surely where it lists both, else where it lists one.
        let forms = event.form.raised();
        let listed = forms.iter().all(|form| raises(&self.events, *form));
        let may = forms
            .iter()
            .any(|form| raises(&self.events, *form) || raises(&self.newer, *form));
        let runs = !(self.not_on_hooks && event.on_hook)
            && (!self.drops_only || event.drops)
            && !(self.shared_excluded && event.shared)
            && may;
        runs.then_some(surely && listed)
    }

    /// The events a T-SQL trigger `ON DATABASE` or `ON ALL SERVER` lists
    /// in `FOR`, each an event (`CREATE_TABLE`) or an event group
    /// (`DDL_TABLE_EVENTS`), as SQL Server's "DDL Event Groups" lists them.
    /// An event no statement the run reads raises (a logon, a name not
    /// listed there) adds none.
    pub(super) fn of_mssql(trigger: &ast::AstCreateMssqlTrigger, sql: &str) -> Self {
        let mut events = Vec::new();
        for event in &trigger.events {
            let at = match event {
                ast::MssqlTriggerEvent::Named(at) => *at,
                ast::MssqlTriggerEvent::Insert
                | ast::MssqlTriggerEvent::Update
                | ast::MssqlTriggerEvent::Delete => continue,
            };
            let Some(name) = ir::utils::slice_span(sql, at) else {
                continue;
            };
            for listed in mssql_events(&name.to_ascii_uppercase()) {
                if !events.contains(&listed) {
                    events.push(listed);
                }
            }
        }
        Self {
            events,
            newer: Vec::new(),
            shared_excluded: false,
            not_on_hooks: false,
            drops_only: false,
            database: None,
        }
    }

    /// The statements a PostgreSQL event trigger runs at: `ddl_command_start`
    /// and `ddl_command_end` at a `CREATE`, `ALTER`, `DROP`, `COMMENT`,
    /// `GRANT` or `REVOKE` ("DDL commands in this context"), a `REFRESH
    /// MATERIALIZED VIEW`, a `SELECT INTO` and an `IMPORT FOREIGN SCHEMA`
    /// (the "Event Trigger Firing Matrix"), and a `REINDEX` where the server
    /// is 17 or later (its matrix lists it, 16's does not); but not one on a
    /// shared object ("does not occur for DDL commands targeting shared
    /// objects — databases, roles, and tablespaces"; `GRANT`, `REVOKE` and
    /// `COMMENT` "Only for local objects") or on an event trigger ("does not
    /// occur for commands targeting event triggers themselves"). `SECURITY
    /// LABEL` is not parsed, so no statement the run reads raises it.
    /// `sql_drop` at an operation that drops objects ("for any operation
    /// that drops database objects"; "some ALTER commands can also trigger
    /// an sql_drop event"): a
    /// `DROP`, and an `ALTER` that drops a column; `table_rewrite` at no
    /// statement the run reads (which `ALTER TABLE` actions rewrite a table
    /// is not read), and `login` at none. `WHEN TAG IN (…)` keeps the
    /// commands its tags name; a tag the run does not read keeps none.
    pub(super) fn of_pg(trigger: &ast::AstPgCreateEventTrigger, sql: &str) -> Self {
        let event = ir::utils::slice_span(sql, trigger.event)
            .map(|event| event.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let drops_only = event == "sql_drop";
        let (mut events, mut newer): (Vec<Event>, Vec<Event>) = match event.as_str() {
            "ddl_command_start" | "ddl_command_end" => (
                EVERY_ACTION
                    .into_iter()
                    .map(|action| (action, None, None))
                    .chain([(
                        EventAction::Ddl(DdlAction::Refresh),
                        Some(ObjectKind::MaterializedView),
                        None,
                    )])
                    .collect(),
                vec![(EventAction::Ddl(DdlAction::Maintenance), None, None)],
            ),
            "sql_drop" => (
                vec![
                    (EventAction::Ddl(DdlAction::Drop), None, None),
                    (EventAction::Ddl(DdlAction::Alter), None, None),
                ],
                Vec::new(),
            ),
            _not_read => (Vec::new(), Vec::new()),
        };
        for filter in &trigger.filters {
            let tag = ir::utils::slice_span(sql, filter.variable)
                .is_some_and(|variable| variable.trim().eq_ignore_ascii_case("tag"));
            if !tag {
                continue;
            }
            let tags: Vec<Event> = filter
                .values
                .iter()
                .filter_map(|value| ir::utils::slice_span(sql, *value))
                .filter_map(|value| pg_tag(value.trim().trim_matches('\'')))
                .collect();
            // Each command a tag names, of an action the event runs at.
            let kept = |of: &[Event]| -> Vec<Event> {
                tags.iter()
                    .filter(|tag| of.iter().any(|(action, _, _)| *action == tag.0))
                    .copied()
                    .collect()
            };
            (events, newer) = (kept(&events), kept(&newer));
        }
        Self {
            events,
            newer,
            shared_excluded: true,
            not_on_hooks: true,
            drops_only,
            database: None,
        }
    }
}

/// The action a word of an event's name or a tag names.
fn action_word(word: &str) -> Option<EventAction> {
    Some(EventAction::Ddl(match word {
        "CREATE" => DdlAction::Create,
        "ALTER" => DdlAction::Alter,
        "DROP" => DdlAction::Drop,
        "GRANT" => DdlAction::Grant,
        "DENY" => return Some(EventAction::Deny),
        "REVOKE" => DdlAction::Revoke,
        "RENAME" => DdlAction::Rename,
        "COMMENT" => DdlAction::Comment,
        "REFRESH" => DdlAction::Refresh,
        "REINDEX" => DdlAction::Maintenance,
        _not_an_action => return None,
    }))
}

/// The kind of object the words of an event's name or a tag name.
fn kind_words(words: &str) -> Option<ObjectKind> {
    Some(match words {
        "TABLE" => ObjectKind::Table,
        "VIEW" => ObjectKind::View,
        "MATERIALIZED VIEW" | "MATERIALIZED_VIEW" => ObjectKind::MaterializedView,
        "INDEX" => ObjectKind::Index,
        "STATISTICS" => ObjectKind::Statistics,
        "PROCEDURE" => ObjectKind::Procedure,
        "FUNCTION" => ObjectKind::Function,
        "TRIGGER" => ObjectKind::Trigger,
        "SCHEMA" => ObjectKind::Schema,
        "USER" => ObjectKind::User,
        "ROLE" => ObjectKind::Role,
        "SYNONYM" => ObjectKind::Synonym,
        "SEQUENCE" => ObjectKind::Sequence,
        "DATABASE" => ObjectKind::Database,
        "EXTENSION" => ObjectKind::PgExtension,
        "DOMAIN" => ObjectKind::PgDomain,
        "TYPE" => ObjectKind::PgType,
        "RULE" => ObjectKind::PgRule,
        "PUBLICATION" => ObjectKind::PgPublication,
        "SUBSCRIPTION" => ObjectKind::PgSubscription,
        _not_read => return None,
    })
}

/// The command a PostgreSQL event trigger's tag names (`CREATE TABLE`,
/// `GRANT`); `None` for one the run does not read. `CREATE TABLE AS` is a
/// tag of its own ("Event Trigger Firing Matrix"), and `CREATE TABLE`
/// names a table made with its columns alone.
fn pg_tag(tag: &str) -> Option<Event> {
    let tag = tag.to_ascii_uppercase();
    if tag == "SELECT INTO" {
        return Some((
            EventAction::Ddl(DdlAction::Create),
            Some(ObjectKind::Table),
            Some(EventForm::SelectInto),
        ));
    }
    if tag == "IMPORT FOREIGN SCHEMA" {
        return Some((
            EventAction::Ddl(DdlAction::Create),
            None,
            Some(EventForm::ImportForeignSchema),
        ));
    }
    if tag == "ALTER DEFAULT PRIVILEGES" {
        return Some((
            EventAction::Ddl(DdlAction::Alter),
            None,
            Some(EventForm::DefaultPrivileges),
        ));
    }
    let (verb, rest) = match tag.split_once(' ') {
        Some((verb, rest)) => (verb, Some(rest.trim())),
        None => (tag.as_str(), None),
    };
    let action = action_word(verb)?;
    match rest {
        None => Some((action, None, None)),
        Some("TABLE AS") => Some((action, Some(ObjectKind::Table), Some(EventForm::TableAs))),
        Some("TABLE") => Some((action, Some(ObjectKind::Table), Some(EventForm::Plain))),
        Some(rest) => Some((action, Some(kind_words(rest)?), None)),
    }
}

/// The events and groups directly under each T-SQL DDL event group, as SQL
/// Server's "DDL Event Groups" table nests them ("Note the inclusive nature
/// of the event groups. For example, a DDL trigger or event notification
/// that specifies FOR DDL_TABLE_EVENTS (10018) covers the CREATE TABLE,
/// ALTER TABLE and DROP TABLE Transact-SQL statements"): `DDL_EVENTS` holds
/// `DDL_DATABASE_LEVEL_EVENTS` and `DDL_SERVER_LEVEL_EVENTS`, siblings; the
/// database's events are under the server level's `DDL_DATABASE_EVENTS`.
/// `None` for an event.
fn mssql_group(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "DDL_EVENTS" => &["DDL_DATABASE_LEVEL_EVENTS", "DDL_SERVER_LEVEL_EVENTS"],
        "DDL_DATABASE_LEVEL_EVENTS" => &[
            "DDL_ASSEMBLY_EVENTS",
            "DDL_DATABASE_SECURITY_EVENTS",
            "DDL_DEFAULT_EVENTS",
            "DDL_EVENT_NOTIFICATION_EVENTS",
            "DDL_EXTENDED_PROPERTY_EVENTS",
            "DDL_FULLTEXT_CATALOG_EVENTS",
            "DDL_FULLTEXT_STOPLIST_EVENTS",
            "DDL_FUNCTION_EVENTS",
            "DDL_PARTITION_EVENTS",
            "DDL_PLAN_GUIDE_EVENTS",
            "DDL_PROCEDURE_EVENTS",
            "DDL_RULE_EVENTS",
            "DDL_SEARCH_PROPERTY_LIST_EVENTS",
            "DDL_SEQUENCE_EVENTS",
            "DDL_SSB_EVENTS",
            "DDL_SYNONYM_EVENTS",
            "DDL_TABLE_VIEW_EVENTS",
            "DDL_TRIGGER_EVENTS",
            "DDL_TYPE_EVENTS",
            "DDL_XML_SCHEMA_COLLECTION_EVENTS",
            "RENAME",
        ],
        "DDL_ASSEMBLY_EVENTS" => &["ALTER_ASSEMBLY", "CREATE_ASSEMBLY", "DROP_ASSEMBLY"],
        "DDL_DATABASE_SECURITY_EVENTS" => &[
            "DDL_APPLICATION_ROLE_EVENTS",
            "DDL_ASYMMETRIC_KEY_EVENTS",
            "DDL_AUTHORIZATION_DATABASE_EVENTS",
            "DDL_CERTIFICATE_EVENTS",
            "DDL_CRYPTO_SIGNATURE_EVENTS",
            "DDL_DATABASE_AUDIT_SPECIFICATION_EVENTS",
            "DDL_DATABASE_ENCRYPTION_KEY_EVENTS",
            "DDL_GDR_DATABASE_EVENTS",
            "DDL_MASTER_KEY_EVENTS",
            "DDL_ROLE_EVENTS",
            "DDL_SCHEMA_EVENTS",
            "DDL_SYMMETRIC_KEY_EVENTS",
            "DDL_USER_EVENTS",
        ],
        "DDL_APPLICATION_ROLE_EVENTS" => &[
            "ALTER_APPLICATION_ROLE",
            "CREATE_APPLICATION_ROLE",
            "DROP_APPLICATION_ROLE",
        ],
        "DDL_GDR_DATABASE_EVENTS" => &["DENY_DATABASE", "GRANT_DATABASE", "REVOKE_DATABASE"],
        "DDL_ROLE_EVENTS" => &[
            "ADD_ROLE_MEMBER",
            "ALTER_ROLE",
            "CREATE_ROLE",
            "DROP_ROLE",
            "DROP_ROLE_MEMBER",
        ],
        "DDL_SCHEMA_EVENTS" => &["ALTER_SCHEMA", "CREATE_SCHEMA", "DROP_SCHEMA"],
        "DDL_USER_EVENTS" => &["ALTER_USER", "CREATE_USER", "DROP_USER"],
        "DDL_DEFAULT_EVENTS" => &[
            "BIND_DEFAULT",
            "CREATE_DEFAULT",
            "DROP_DEFAULT",
            "UNBIND_DEFAULT",
        ],
        "DDL_FUNCTION_EVENTS" => &["ALTER_FUNCTION", "CREATE_FUNCTION", "DROP_FUNCTION"],
        "DDL_PROCEDURE_EVENTS" => &["ALTER_PROCEDURE", "CREATE_PROCEDURE", "DROP_PROCEDURE"],
        "DDL_RULE_EVENTS" => &["BIND_RULE", "CREATE_RULE", "DROP_RULE", "UNBIND_RULE"],
        "DDL_SEQUENCE_EVENTS" => &["ALTER_SEQUENCE", "CREATE_SEQUENCE", "DROP_SEQUENCE"],
        "DDL_SYNONYM_EVENTS" => &["CREATE_SYNONYM", "DROP_SYNONYM"],
        "DDL_TABLE_VIEW_EVENTS" => &[
            "DDL_INDEX_EVENTS",
            "DDL_STATISTICS_EVENTS",
            "DDL_TABLE_EVENTS",
            "DDL_VIEW_EVENTS",
        ],
        "DDL_INDEX_EVENTS" => &[
            "ALTER_FULLTEXT_INDEX",
            "ALTER_INDEX",
            "CREATE_FULLTEXT_INDEX",
            "CREATE_INDEX",
            "CREATE_SPATIAL_INDEX",
            "CREATE_XML_INDEX",
            "DROP_FULLTEXT_INDEX",
            "DROP_INDEX",
        ],
        "DDL_STATISTICS_EVENTS" => &["CREATE_STATISTICS", "DROP_STATISTICS", "UPDATE_STATISTICS"],
        "DDL_TABLE_EVENTS" => &["ALTER_TABLE", "CREATE_TABLE", "DROP_TABLE"],
        "DDL_VIEW_EVENTS" => &["ALTER_VIEW", "CREATE_VIEW", "DROP_VIEW"],
        "DDL_TRIGGER_EVENTS" => &["ALTER_TRIGGER", "CREATE_TRIGGER", "DROP_TRIGGER"],
        "DDL_TYPE_EVENTS" => &["CREATE_TYPE", "DROP_TYPE"],
        "DDL_SERVER_LEVEL_EVENTS" => &[
            "ALTER_INSTANCE",
            "DDL_AVAILABILITY_GROUP_EVENTS",
            "DDL_DATABASE_EVENTS",
            "DDL_ENDPOINT_EVENTS",
            "DDL_EVENT_SESSION_EVENTS",
            "DDL_EXTENDED_PROCEDURE_EVENTS",
            "DDL_LINKED_SERVER_EVENTS",
            "DDL_MESSAGE_EVENTS",
            "DDL_REMOTE_SERVER_EVENTS",
            "DDL_RESOURCE_GOVERNOR_EVENTS",
            "DDL_SERVER_SECURITY_EVENTS",
        ],
        "DDL_DATABASE_EVENTS" => &["ALTER_DATABASE", "CREATE_DATABASE", "DROP_DATABASE"],
        "DDL_SERVER_SECURITY_EVENTS" => &[
            "ADD_SERVER_ROLE_MEMBER",
            "ALTER_SERVER_ROLE",
            "CREATE_SERVER_ROLE",
            "DDL_AUTHORIZATION_SERVER_EVENTS",
            "DDL_CREDENTIAL_EVENTS",
            "DDL_CRYPTOGRAPHIC_PROVIDER_EVENTS",
            "DDL_GDR_SERVER_EVENTS",
            "DDL_LOGIN_EVENTS",
            "DDL_SERVER_AUDIT_EVENTS",
            "DDL_SERVER_AUDIT_SPECIFICATION_EVENTS",
            "DDL_SERVICE_MASTER_KEY_EVENTS",
            "DROP_SERVER_ROLE",
            "DROP_SERVER_ROLE_MEMBER",
        ],
        "DDL_GDR_SERVER_EVENTS" => &["DENY_SERVER", "GRANT_SERVER", "REVOKE_SERVER"],
        "DDL_LOGIN_EVENTS" => &["ALTER_LOGIN", "CREATE_LOGIN", "DROP_LOGIN"],
        "DDL_AUTHORIZATION_DATABASE_EVENTS" => &["ALTER_AUTHORIZATION_DATABASE"],
        "DDL_AUTHORIZATION_SERVER_EVENTS" => &["ALTER_AUTHORIZATION_SERVER"],
        // Groups of objects no statement the run reads makes or changes.
        "DDL_ASYMMETRIC_KEY_EVENTS"
        | "DDL_CERTIFICATE_EVENTS"
        | "DDL_CRYPTO_SIGNATURE_EVENTS"
        | "DDL_DATABASE_AUDIT_SPECIFICATION_EVENTS"
        | "DDL_DATABASE_ENCRYPTION_KEY_EVENTS"
        | "DDL_MASTER_KEY_EVENTS"
        | "DDL_SYMMETRIC_KEY_EVENTS"
        | "DDL_EVENT_NOTIFICATION_EVENTS"
        | "DDL_EXTENDED_PROPERTY_EVENTS"
        | "DDL_FULLTEXT_CATALOG_EVENTS"
        | "DDL_FULLTEXT_STOPLIST_EVENTS"
        | "DDL_PARTITION_EVENTS"
        | "DDL_PLAN_GUIDE_EVENTS"
        | "DDL_SEARCH_PROPERTY_LIST_EVENTS"
        | "DDL_SSB_EVENTS"
        | "DDL_XML_SCHEMA_COLLECTION_EVENTS"
        | "DDL_AVAILABILITY_GROUP_EVENTS"
        | "DDL_ENDPOINT_EVENTS"
        | "DDL_EVENT_SESSION_EVENTS"
        | "DDL_EXTENDED_PROCEDURE_EVENTS"
        | "DDL_LINKED_SERVER_EVENTS"
        | "DDL_MESSAGE_EVENTS"
        | "DDL_REMOTE_SERVER_EVENTS"
        | "DDL_RESOURCE_GOVERNOR_EVENTS"
        | "DDL_CREDENTIAL_EVENTS"
        | "DDL_CRYPTOGRAPHIC_PROVIDER_EVENTS"
        | "DDL_SERVER_AUDIT_EVENTS"
        | "DDL_SERVER_AUDIT_SPECIFICATION_EVENTS"
        | "DDL_SERVICE_MASTER_KEY_EVENTS" => &[],
        _event => return None,
    })
}

/// The events a T-SQL event or event group name covers, each group as SQL
/// Server's "DDL Event Groups" table nests the events under it
/// ([`mssql_group`]); none for a name the run does not read.
fn mssql_events(name: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let mut pending = vec![name];
    while let Some(name) = pending.pop() {
        if let Some(under) = mssql_group(name) {
            pending.extend(under.iter().copied());
            continue;
        }
        let event = match name {
            "RENAME" => Some((EventAction::Ddl(DdlAction::Rename), None, None)),
            // "DDL Statements That Have Server or Database Scope" lists the
            // `_DATABASE` events, "DDL Statements That Have Server Scope"
            // the `_SERVER` ones: a permission at the server's level raises
            // these alone ([`privilege_form`]).
            "GRANT_DATABASE" => Some((
                EventAction::Ddl(DdlAction::Grant),
                None,
                Some(EventForm::Plain),
            )),
            "GRANT_SERVER" => Some((
                EventAction::Ddl(DdlAction::Grant),
                None,
                Some(EventForm::ServerPermission),
            )),
            "DENY_DATABASE" => Some((EventAction::Deny, None, Some(EventForm::Plain))),
            "DENY_SERVER" => Some((EventAction::Deny, None, Some(EventForm::ServerPermission))),
            // An owner changed, at the level of the securable's class, as
            // the permissions are.
            "ALTER_AUTHORIZATION_DATABASE" => {
                Some((EventAction::Authorization, None, Some(EventForm::Plain)))
            }
            "ALTER_AUTHORIZATION_SERVER" => Some((
                EventAction::Authorization,
                None,
                Some(EventForm::ServerPermission),
            )),
            "REVOKE_DATABASE" => Some((
                EventAction::Ddl(DdlAction::Revoke),
                None,
                Some(EventForm::Plain),
            )),
            "REVOKE_SERVER" => Some((
                EventAction::Ddl(DdlAction::Revoke),
                None,
                Some(EventForm::ServerPermission),
            )),
            // The events "DDL Events" lists for a statement form the kind
            // of its object does not tell apart.
            "CREATE_LOGIN" => Some((
                EventAction::Ddl(DdlAction::Create),
                None,
                Some(EventForm::Login),
            )),
            "ALTER_LOGIN" => Some((
                EventAction::Ddl(DdlAction::Alter),
                None,
                Some(EventForm::Login),
            )),
            "DROP_LOGIN" => Some((
                EventAction::Ddl(DdlAction::Drop),
                None,
                Some(EventForm::Login),
            )),
            "CREATE_APPLICATION_ROLE" => Some((
                EventAction::Ddl(DdlAction::Create),
                None,
                Some(EventForm::ApplicationRole),
            )),
            "ALTER_APPLICATION_ROLE" => Some((
                EventAction::Ddl(DdlAction::Alter),
                None,
                Some(EventForm::ApplicationRole),
            )),
            "DROP_APPLICATION_ROLE" => Some((
                EventAction::Ddl(DdlAction::Drop),
                None,
                Some(EventForm::ApplicationRole),
            )),
            "CREATE_SERVER_ROLE" => Some((
                EventAction::Ddl(DdlAction::Create),
                None,
                Some(EventForm::ServerRole),
            )),
            "ALTER_SERVER_ROLE" => Some((
                EventAction::Ddl(DdlAction::Alter),
                None,
                Some(EventForm::ServerRole),
            )),
            "DROP_SERVER_ROLE" => Some((
                EventAction::Ddl(DdlAction::Drop),
                None,
                Some(EventForm::ServerRole),
            )),
            "CREATE_SPATIAL_INDEX" => Some((
                EventAction::Ddl(DdlAction::Create),
                Some(ObjectKind::Index),
                Some(EventForm::SpatialIndex),
            )),
            // Raised by `CREATE [PRIMARY] XML INDEX`, which the parser does
            // not read: by no statement the run reads.
            "CREATE_XML_INDEX" => None,
            "CREATE_FULLTEXT_INDEX" => Some((
                EventAction::Ddl(DdlAction::Create),
                Some(ObjectKind::Index),
                Some(EventForm::FulltextIndex),
            )),
            "ALTER_FULLTEXT_INDEX" => Some((
                EventAction::Ddl(DdlAction::Alter),
                Some(ObjectKind::Index),
                Some(EventForm::FulltextIndex),
            )),
            "DROP_FULLTEXT_INDEX" => Some((
                EventAction::Ddl(DdlAction::Drop),
                Some(ObjectKind::Index),
                Some(EventForm::FulltextIndex),
            )),
            // One event: an action and the kind of object it names, of the
            // plain form.
            _event => name.split_once('_').and_then(|(verb, kind)| {
                Some((
                    action_word(verb)?,
                    Some(kind_words(&kind.replace('_', " "))?),
                    Some(EventForm::Plain),
                ))
            }),
        };
        if let Some(event) = event.filter(|event| !out.contains(event)) {
            out.push(event);
        }
    }
    out
}

/// What `stmt`, a statement of `sql` read under `dialect`, does to a
/// definition: the action and kind of object its DDL plan states, lowered
/// under no session; `None` for a statement that changes no definition the
/// lowering reads. `on_hook`: it defines, changes or drops a database's or
/// the server's trigger, or an event trigger.
pub(super) fn definition_event(
    stmt: &ast::AstStmt,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    on_hook: bool,
) -> Option<DefinitionEvent> {
    // `sp_rename` raises `RENAME` ("Certain system stored procedures that
    // perform DDL-like operations can also fire DDL triggers").
    if sp_renames(stmt, sql) {
        return Some(DefinitionEvent {
            action: EventAction::Ddl(DdlAction::Rename),
            kind: ObjectKind::Table,
            form: EventForm::Plain,
            on_hook,
            drops: false,
            shared: false,
            database: DatabaseIs::NotKnown,
        });
    }
    let EventObject {
        form,
        shared,
        raises,
        own: own_action,
    } = event_object(stmt);
    // A query's `INTO` a new table makes it (PostgreSQL's `SELECT INTO`);
    // `ALTER DEFAULT PRIVILEGES` changes no object of its own, and has no
    // definition plan.
    let own = match form {
        EventForm::SelectInto => Some((EventAction::Ddl(DdlAction::Create), ObjectKind::Table)),
        EventForm::DefaultPrivileges => {
            Some((EventAction::Ddl(DdlAction::Alter), ObjectKind::Generic))
        }
        EventForm::Plain
        | EventForm::TableAs
        | EventForm::ImportForeignSchema
        | EventForm::Login
        | EventForm::ApplicationRole
        | EventForm::ServerRole
        | EventForm::SpatialIndex
        | EventForm::FulltextIndex
        | EventForm::ServerPermission
        | EventForm::PermissionNotRead => None,
    };
    if let Some((action, kind)) = own {
        return Some(DefinitionEvent {
            action,
            kind,
            form,
            on_hook,
            drops: false,
            shared: false,
            database: DatabaseIs::NotKnown,
        });
    }
    let plan = lowered_ddl(stmt, sql, dialect)?;
    let drops_column = plan.schema_mutations.iter().any(|mutation| match mutation {
        ir::ddl_plan::DdlSchemaMutation::DropColumn { .. } => true,
        ir::ddl_plan::DdlSchemaMutation::AddColumn { .. }
        | ir::ddl_plan::DdlSchemaMutation::RenameColumn { .. }
        | ir::ddl_plan::DdlSchemaMutation::PlaceColumn { .. }
        | ir::ddl_plan::DdlSchemaMutation::SetColumnTags { .. }
        | ir::ddl_plan::DdlSchemaMutation::UnsetColumnTags { .. }
        | ir::ddl_plan::DdlSchemaMutation::SetColumnType { .. }
        | ir::ddl_plan::DdlSchemaMutation::ColumnsUnread
        | ir::ddl_plan::DdlSchemaMutation::NamesUnread
        | ir::ddl_plan::DdlSchemaMutation::RenameTo { .. }
        | ir::ddl_plan::DdlSchemaMutation::SwapWith { .. } => false,
    });
    // A constraint an `ALTER TABLE` drops is an object dropped too; a
    // column's `NOT NULL` is none.
    let mut drops_constraint = false;
    if let ast::AstStmt::AlterTable(alter) = stmt {
        drops_constraint = ir::lower_ddl::dropped_declarations(alter, sql)
            .iter()
            .any(|dropped| match dropped {
                crate::catalog::DroppedDeclaration::PrimaryKey
                | crate::catalog::DroppedDeclaration::Constraint(_)
                | crate::catalog::DroppedDeclaration::Index(_) => true,
                // An action not read drops nothing the run reads.
                crate::catalog::DroppedDeclaration::NotNull(_)
                | crate::catalog::DroppedDeclaration::Every => false,
            });
    }
    let drops = match plan.action {
        DdlAction::Drop => true,
        DdlAction::Alter => drops_column || drops_constraint,
        DdlAction::Create
        | DdlAction::Rename
        | DdlAction::BulkLoad
        | DdlAction::Export
        | DdlAction::Truncate
        | DdlAction::Comment
        | DdlAction::Refresh
        | DdlAction::Grant
        | DdlAction::Revoke
        | DdlAction::Execute
        | DdlAction::Configure
        | DdlAction::Inspect
        | DdlAction::Maintenance
        | DdlAction::Lock
        | DdlAction::ControlFlow
        | DdlAction::Transaction
        | DdlAction::Backup
        | DdlAction::Restore => false,
    };
    // A command the matrix lists whatever it names (`REINDEX DATABASE`,
    // which PostgreSQL 17's `ProcessUtilitySlow` takes with no kind check)
    // is on no shared object by its kind.
    let shared = shared
        || (!raises
            && [
                ObjectKind::Database,
                ObjectKind::Role,
                ObjectKind::User,
                ObjectKind::Group,
            ]
            .contains(&plan.object_kind));
    Some(DefinitionEvent {
        action: own_action.unwrap_or(EventAction::Ddl(plan.action)),
        kind: plan.object_kind,
        form,
        on_hook,
        drops,
        shared,
        database: DatabaseIs::NotKnown,
    })
}

/// Whether `kind` is a kind of shared object: a database, a tablespace, a
/// role.
fn shared_object_kind(kind: &ast::AstObjectKind) -> bool {
    [
        ast::AstObjectKind::Database,
        ast::AstObjectKind::Tablespace,
        ast::AstObjectKind::Role,
    ]
    .contains(kind)
}

/// Whether a privilege change `plan` names a shared object: a database, a
/// tablespace, a role (a role granted, or a privilege on one).
fn privilege_on_shared(plan: &ir::privilege_plan::PrivilegePlan) -> bool {
    use ir::privilege_plan::{PrivilegeObject, PrivilegeShape};
    let shared_kind = shared_object_kind;
    let shared = |object: &PrivilegeObject| match object {
        PrivilegeObject::Single { kind, .. }
        | PrivilegeObject::AllInScope { kind, .. }
        | PrivilegeObject::FutureInScope { kind, .. }
        | PrivilegeObject::All { kind }
        | PrivilegeObject::Default { kind } => shared_kind(kind),
        PrivilegeObject::CurrentDatabase { .. } => true,
        PrivilegeObject::Account | PrivilegeObject::Metastore | PrivilegeObject::Nameless(_) => {
            false
        }
    };
    match &plan.shape {
        PrivilegeShape::Privilege { objects, .. } => objects.iter().any(shared),
        PrivilegeShape::Role { .. } | PrivilegeShape::Membership { .. } => true,
        PrivilegeShape::DatabaseRole { .. } | PrivilegeShape::Unparsed { .. } => false,
        PrivilegeShape::Ownership { object, .. } => shared(object),
        PrivilegeShape::Deny { object, .. } => object.as_ref().is_some_and(shared),
    }
}

/// What a privilege change `plan` does to a definition beside its DDL plan
/// ([`event_object`]): of the form [`privilege_form`] gives, on a shared
/// object where [`privilege_on_shared`] says.
fn privilege_event(plan: &ir::privilege_plan::PrivilegePlan) -> EventObject {
    EventObject {
        form: privilege_form(plan),
        shared: privilege_on_shared(plan),
        raises: false,
        own: match plan.shape {
            ir::privilege_plan::PrivilegeShape::Deny { .. } => Some(EventAction::Deny),
            ir::privilege_plan::PrivilegeShape::Ownership { .. } => {
                Some(EventAction::Authorization)
            }
            ir::privilege_plan::PrivilegeShape::Privilege { .. }
            | ir::privilege_plan::PrivilegeShape::Role { .. }
            | ir::privilege_plan::PrivilegeShape::Membership { .. }
            | ir::privilege_plan::PrivilegeShape::DatabaseRole { .. }
            | ir::privilege_plan::PrivilegeShape::Unparsed { .. } => None,
        },
    }
}

/// The form of a privilege change `plan` as SQL Server's events tell it
/// apart: a permission at the server's level ([`EventForm::ServerPermission`])
/// where it is a server permission, written with no `ON` ("GRANT Server
/// Permissions": "Grants permissions on a server"), or one on a securable
/// `sys.server_permissions` holds the permissions of ("Returns one row for
/// each server-level permission", of the classes "SERVER",
/// "SERVER_PRINCIPAL", "ENDPOINT" and "AVAILABILITY GROUP": a login, a
/// server role, an endpoint, an availability group, as
/// [`ir::privilege_plan::securable_level`] places a class); else one of the
/// database's. A change whose securable the parser did not read is of
/// either level.
fn privilege_form(plan: &ir::privilege_plan::PrivilegePlan) -> EventForm {
    use ir::privilege_plan::{PrivilegeObject, PrivilegeShape};
    let server_object = |object: &PrivilegeObject| match object {
        PrivilegeObject::Single { .. } => {
            object.class_level() == Some(ir::privilege_plan::PrincipalNamespace::Server)
        }
        PrivilegeObject::AllInScope { .. }
        | PrivilegeObject::FutureInScope { .. }
        | PrivilegeObject::All { .. }
        | PrivilegeObject::Default { .. }
        | PrivilegeObject::CurrentDatabase { .. }
        | PrivilegeObject::Account
        | PrivilegeObject::Metastore
        | PrivilegeObject::Nameless(_) => false,
    };
    let level = |server: bool| match server {
        true => EventForm::ServerPermission,
        false => EventForm::Plain,
    };
    match &plan.shape {
        // A server permission is written with no `ON`, its securable the
        // server.
        PrivilegeShape::Privilege { objects, .. } => {
            level(objects.is_empty() || objects.iter().any(server_object))
        }
        PrivilegeShape::Deny { object, .. } => level(object.as_ref().is_none_or(server_object)),
        PrivilegeShape::Ownership { object, .. } => level(server_object(object)),
        PrivilegeShape::Unparsed { .. } => EventForm::PermissionNotRead,
        PrivilegeShape::Role { .. }
        | PrivilegeShape::Membership { .. }
        | PrivilegeShape::DatabaseRole { .. } => EventForm::Plain,
    }
}

/// What a statement does to a definition beside its DDL plan
/// ([`event_object`]).
pub(super) struct EventObject {
    /// The form of the object it makes, changes or drops, as SQL Server's
    /// events tell it apart.
    form: EventForm,
    /// It names a shared object its DDL plan's kind does not say: a
    /// tablespace, a privilege on a database or a tablespace, a role
    /// granted, a comment on one.
    shared: bool,
    /// It changes a definition, whatever its class of statement says:
    /// `REFRESH MATERIALIZED VIEW`, `REINDEX`, `SELECT INTO` a new table.
    pub(super) raises: bool,
    /// The action of its events where its plan's does not say it
    /// ([`EventAction`]).
    own: Option<EventAction>,
}

/// What `stmt` does to a definition beside its DDL plan ([`EventObject`]).
pub(super) fn event_object(stmt: &ast::AstStmt) -> EventObject {
    let principal = |kind: ast::PrincipalKind, server: bool| match kind {
        ast::PrincipalKind::Login => EventForm::Login,
        ast::PrincipalKind::ApplicationRole => EventForm::ApplicationRole,
        ast::PrincipalKind::Role => match server {
            true => EventForm::ServerRole,
            false => EventForm::Plain,
        },
        ast::PrincipalKind::User | ast::PrincipalKind::Group | ast::PrincipalKind::DatabaseRole => {
            EventForm::Plain
        }
    };
    let of = |form: EventForm| EventObject {
        form,
        shared: false,
        raises: false,
        own: None,
    };
    let plain = |shared: bool| EventObject {
        form: EventForm::Plain,
        shared,
        raises: false,
        own: None,
    };
    let raising = EventObject {
        raises: true,
        ..plain(false)
    };
    match stmt {
        ast::AstStmt::CreatePrincipal(p) => of(principal(p.principal_kind, p.server_scope)),
        ast::AstStmt::AlterPrincipal(p) => of(principal(p.principal_kind, p.server_scope)),
        ast::AstStmt::DropPrincipal(p) => of(principal(p.principal_kind, p.server_scope)),
        ast::AstStmt::CreateTable(table) => match table.ctas_query {
            Some(_) => of(EventForm::TableAs),
            None => plain(false),
        },
        ast::AstStmt::CreateIndex(index) => match index.mysql_index_kind {
            Some(ast::AstMysqlIndexKind::Spatial) => of(EventForm::SpatialIndex),
            Some(ast::AstMysqlIndexKind::Fulltext) => of(EventForm::FulltextIndex),
            None => plain(false),
        },
        ast::AstStmt::Refresh(..) | ast::AstStmt::Reindex(..) => raising,
        ast::AstStmt::ImportForeignSchema(..) => of(EventForm::ImportForeignSchema),
        // Neither raises an event: `standard_ProcessUtility` handles both,
        // never `ProcessUtilitySlow`; it marks `REASSIGN OWNED` "no event
        // triggers for global objects".
        ast::AstStmt::PgAlterSystem(..) | ast::AstStmt::PgReassignOwned(..) => plain(true),
        // The matrix's row "ALTER DEFAULT PRIVILEGES X X".
        ast::AstStmt::PgAlterDefaultPrivileges(..) => EventObject {
            form: EventForm::DefaultPrivileges,
            ..raising
        },
        // The kind it names, as the parser reads it.
        ast::AstStmt::CommentOn(comment) => {
            plain(comment.kind.as_ref().is_some_and(shared_object_kind))
        }
        ast::AstStmt::Select(select) => match select.into_target.as_deref() {
            Some(ast::AstSelectIntoTarget::NewTable(_)) => EventObject {
                form: EventForm::SelectInto,
                shared: false,
                raises: true,
                own: None,
            },
            Some(
                ast::AstSelectIntoTarget::ScriptingVars { .. }
                | ast::AstSelectIntoTarget::OutFile(_),
            )
            | None => plain(false),
        },
        ast::AstStmt::Grant(grant) => {
            privilege_event(&ir::privilege_plan::lower_grant_to_privilege_plan(grant))
        }
        ast::AstStmt::Revoke(revoke) => {
            privilege_event(&ir::privilege_plan::lower_revoke_to_privilege_plan(revoke))
        }
        ast::AstStmt::Deny(deny) => {
            privilege_event(&ir::privilege_plan::lower_deny_to_privilege_plan(deny))
        }
        ast::AstStmt::AlterAuthorization(alter) => {
            privilege_event(&ir::privilege_plan::lower_alter_authorization_to_privilege_plan(alter))
        }
        ast::AstStmt::PgCreateTablespace(..)
        | ast::AstStmt::PgDropTablespace(..)
        | ast::AstStmt::PgAlterTablespace(..) => plain(true),
        // Each other statement makes, changes or drops an object of no
        // form apart.
        ast::AstStmt::SetSelect(..)
        | ast::AstStmt::ValuesQuery(..)
        | ast::AstStmt::PipeQuery(..)
        | ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MssqlExec(..)
        | ast::AstStmt::MssqlExecuteAs(..)
        | ast::AstStmt::MssqlRevert { .. }
        | ast::AstStmt::MssqlAuditDdl(..)
        | ast::AstStmt::MssqlEventDdl(..)
        | ast::AstStmt::MssqlSecurityObjectDdl(..)
        | ast::AstStmt::MssqlTryCatch(..)
        | ast::AstStmt::MssqlIf(..)
        | ast::AstStmt::MssqlWhile(..)
        | ast::AstStmt::MssqlPrint(..)
        | ast::AstStmt::MssqlThrow(..)
        | ast::AstStmt::MssqlRaiserror(..)
        | ast::AstStmt::MssqlSetOption(..)
        | ast::AstStmt::MysqlSet(..)
        | ast::AstStmt::MysqlUnlockTables(..)
        | ast::AstStmt::MssqlWaitfor(..)
        | ast::AstStmt::MssqlReceive(..)
        | ast::AstStmt::MssqlGoto(..)
        | ast::AstStmt::MssqlLabel(..)
        | ast::AstStmt::CreateMssqlTrigger(..)
        | ast::AstStmt::DropMssqlTrigger(..)
        | ast::AstStmt::MssqlTriggerState(..)
        | ast::AstStmt::Savepoint(..)
        | ast::AstStmt::MssqlBulkInsert(..)
        | ast::AstStmt::MssqlCreateExternalModel(..)
        | ast::AstStmt::MssqlCreateExternalDataSource(..)
        | ast::AstStmt::MssqlAlterExternalDataSource(..)
        | ast::AstStmt::CreateForeignServer(..)
        | ast::AstStmt::AlterForeignServer(..)
        | ast::AstStmt::MssqlAlterServerConfiguration(..)
        | ast::AstStmt::CreateUserMapping(..)
        | ast::AstStmt::AlterUserMapping(..)
        | ast::AstStmt::DropUserMapping(..)
        | ast::AstStmt::CreateForeignTable(..)
        | ast::AstStmt::MssqlAlterExternalModel(..)
        | ast::AstStmt::MssqlDropExternalModel(..)
        | ast::AstStmt::MssqlCreateVectorIndex(..)
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::CreateView(..)
        | ast::AstStmt::CreateDynamicTable(..)
        | ast::AstStmt::CreateTask(..)
        | ast::AstStmt::CreateStage(..)
        | ast::AstStmt::CreateRowAccessPolicy(..)
        | ast::AstStmt::CreateMaskingPolicy(..)
        | ast::AstStmt::CreateNetworkPolicy(..)
        | ast::AstStmt::CreateSessionPolicy(..)
        | ast::AstStmt::CreateAuthenticationPolicy(..)
        | ast::AstStmt::CreateApiIntegration(..)
        | ast::AstStmt::CreateNotificationIntegration(..)
        | ast::AstStmt::CreatePasswordPolicy(..)
        | ast::AstStmt::CreateAggregationPolicy(..)
        | ast::AstStmt::CreateProjectionPolicy(..)
        | ast::AstStmt::CreateStorageIntegration(..)
        | ast::AstStmt::AlterRowAccessPolicy(..)
        | ast::AstStmt::AlterMaskingPolicy(..)
        | ast::AstStmt::AlterNetworkPolicy(..)
        | ast::AstStmt::AlterSessionPolicy(..)
        | ast::AstStmt::AlterSession(..)
        | ast::AstStmt::AlterAuthenticationPolicy(..)
        | ast::AstStmt::AlterUser(..)
        | ast::AstStmt::AlterAccount(..)
        | ast::AstStmt::AlterApiIntegration(..)
        | ast::AstStmt::AlterNotificationIntegration(..)
        | ast::AstStmt::CreateShare(..)
        | ast::AstStmt::AlterShare(..)
        | ast::AstStmt::CreateDatashare(..)
        | ast::AstStmt::AlterDatashare(..)
        | ast::AstStmt::CreateSecurityIntegration(..)
        | ast::AstStmt::AlterSecurityIntegration(..)
        | ast::AstStmt::CreateCatalogIntegration(..)
        | ast::AstStmt::AlterCatalogIntegration(..)
        | ast::AstStmt::CreateMcpServer(..)
        | ast::AstStmt::CreateExternalMcpServer(..)
        | ast::AstStmt::AlterReplicationGroup(..)
        | ast::AstStmt::AlterFailoverGroup(..)
        | ast::AstStmt::AlterPasswordPolicy(..)
        | ast::AstStmt::AlterAggregationPolicy(..)
        | ast::AstStmt::AlterProjectionPolicy(..)
        | ast::AstStmt::AlterStorageIntegration(..)
        | ast::AstStmt::AlterTable(..)
        | ast::AstStmt::AlterView(..)
        | ast::AstStmt::AlterMaterializedView(..)
        | ast::AstStmt::AlterDynamicTable(..)
        | ast::AstStmt::AlterFunction(..)
        | ast::AstStmt::AlterProcedure(..)
        | ast::AstStmt::AlterStage(..)
        | ast::AstStmt::AlterTask(..)
        | ast::AstStmt::Show(..)
        | ast::AstStmt::Describe(..)
        | ast::AstStmt::Use(..)
        | ast::AstStmt::Truncate(..)
        | ast::AstStmt::Drop(..)
        | ast::AstStmt::DropRowAccessPolicy(..)
        | ast::AstStmt::DropAllRowAccessPolicies(..)
        | ast::AstStmt::DropMaskingPolicy(..)
        | ast::AstStmt::DropNetworkPolicy(..)
        | ast::AstStmt::DropSessionPolicy(..)
        | ast::AstStmt::DropAuthenticationPolicy(..)
        | ast::AstStmt::DropApiIntegration(..)
        | ast::AstStmt::DropNotificationIntegration(..)
        | ast::AstStmt::DropPasswordPolicy(..)
        | ast::AstStmt::DropAggregationPolicy(..)
        | ast::AstStmt::DropProjectionPolicy(..)
        | ast::AstStmt::DropStorageIntegration(..)
        | ast::AstStmt::DropTask(..)
        | ast::AstStmt::CreateWarehouse(..)
        | ast::AstStmt::AlterWarehouse(..)
        | ast::AstStmt::DropWarehouse(..)
        | ast::AstStmt::CreatePipe(..)
        | ast::AstStmt::AlterPipe(..)
        | ast::AstStmt::DropPipe(..)
        | ast::AstStmt::CreateTag(..)
        | ast::AstStmt::AlterTag(..)
        | ast::AstStmt::UndropTag(..)
        | ast::AstStmt::CreateFileFormat(..)
        | ast::AstStmt::AlterFileFormat(..)
        | ast::AstStmt::CreateSecret(..)
        | ast::AstStmt::AlterSecret(..)
        | ast::AstStmt::CreateNetworkRule(..)
        | ast::AstStmt::AlterNetworkRule(..)
        | ast::AstStmt::CreateResourceMonitor(..)
        | ast::AstStmt::AlterResourceMonitor(..)
        | ast::AstStmt::CreateComputePool(..)
        | ast::AstStmt::AlterComputePool(..)
        | ast::AstStmt::CreateGitRepository(..)
        | ast::AstStmt::AlterGitRepository(..)
        | ast::AstStmt::CreateImageRepository(..)
        | ast::AstStmt::AlterImageRepository(..)
        | ast::AstStmt::CreateStreamlit(..)
        | ast::AstStmt::AlterStreamlit(..)
        | ast::AstStmt::CreateService(..)
        | ast::AstStmt::AlterService(..)
        | ast::AstStmt::CreateNotebook(..)
        | ast::AstStmt::CreateSnapshot(..)
        | ast::AstStmt::AlterSnapshot(..)
        | ast::AstStmt::CreateContact(..)
        | ast::AstStmt::AlterContact(..)
        | ast::AstStmt::AlterNotebook(..)
        | ast::AstStmt::CreateSemanticView(..)
        | ast::AstStmt::AlterSemanticView(..)
        | ast::AstStmt::CreateCortexSearchService(..)
        | ast::AstStmt::AlterCortexSearchService(..)
        | ast::AstStmt::CreateApplication(..)
        | ast::AstStmt::AlterApplication(..)
        | ast::AstStmt::CreateApplicationPackage(..)
        | ast::AstStmt::AlterApplicationPackage(..)
        | ast::AstStmt::CreateListing(..)
        | ast::AstStmt::AlterListing(..)
        | ast::AstStmt::CreateManagedAccount(..)
        | ast::AstStmt::CreateAccount(..)
        | ast::AstStmt::StageFileCommand(..)
        | ast::AstStmt::CreateAlert(..)
        | ast::AstStmt::AlterAlert(..)
        | ast::AstStmt::CreateJoinPolicy(..)
        | ast::AstStmt::AlterJoinPolicy(..)
        | ast::AstStmt::DropJoinPolicy(..)
        | ast::AstStmt::CreateDataMetricFunction(..)
        | ast::AstStmt::CreateReplicationFailoverGroup(..)
        | ast::AstStmt::CreateExternalAccessIntegration(..)
        | ast::AstStmt::AlterExternalAccessIntegration(..)
        | ast::AstStmt::DropExternalAccessIntegration(..)
        | ast::AstStmt::CreateStream(..)
        | ast::AstStmt::AlterStream(..)
        | ast::AstStmt::DropStream(..)
        | ast::AstStmt::CreateDatabase(..)
        | ast::AstStmt::AlterDatabase(..)
        | ast::AstStmt::DropDatabase(..)
        | ast::AstStmt::UndropDatabase(..)
        | ast::AstStmt::CreateSchema(..)
        | ast::AstStmt::AlterSchema(..)
        | ast::AstStmt::DropSchema(..)
        | ast::AstStmt::UndropSchema(..)
        | ast::AstStmt::UndropTable(..)
        | ast::AstStmt::UndropType(..)
        | ast::AstStmt::Insert(..)
        | ast::AstStmt::ReplaceInto(..)
        | ast::AstStmt::MultiInsert(..)
        | ast::AstStmt::Update(..)
        | ast::AstStmt::Delete(..)
        | ast::AstStmt::Merge(..)
        | ast::AstStmt::Explain(..)
        | ast::AstStmt::PsqlGexec(..)
        | ast::AstStmt::MysqlDo(..)
        | ast::AstStmt::ExecuteTask(..)
        | ast::AstStmt::MysqlCreateLoadableFunction(..)
        | ast::AstStmt::MysqlAdmin(..)
        | ast::AstStmt::CreateSynonym(..)
        | ast::AstStmt::DoBlock(..)
        | ast::AstStmt::Perform(..)
        | ast::AstStmt::Vacuum(..)
        | ast::AstStmt::AnalyzeStmt(..)
        | ast::AstStmt::CreateType(..)
        | ast::AstStmt::AlterType(..)
        | ast::AstStmt::CreateExtension(..)
        | ast::AstStmt::CreateSequence(..)
        | ast::AstStmt::AlterSequence(..)
        | ast::AstStmt::CreatePgTrigger(..)
        | ast::AstStmt::AlterPgTrigger(..)
        | ast::AstStmt::DropPgTrigger(..)
        | ast::AstStmt::PgCreateEventTrigger(..)
        | ast::AstStmt::CreateDomain(..)
        | ast::AstStmt::AlterDomain(..)
        | ast::AstStmt::DropDomain(..)
        | ast::AstStmt::CreatePgPolicy(..)
        | ast::AstStmt::AlterPgPolicy(..)
        | ast::AstStmt::DropPgPolicy(..)
        | ast::AstStmt::AlterIndex(..)
        | ast::AstStmt::PgPrepare(..)
        | ast::AstStmt::PgExecute(..)
        | ast::AstStmt::PgDeallocate(..)
        | ast::AstStmt::PgCopy(..)
        | ast::AstStmt::PgListen(..)
        | ast::AstStmt::PgNotify(..)
        | ast::AstStmt::PgUnlisten(..)
        | ast::AstStmt::PgLockTable(..)
        | ast::AstStmt::PgCreateRule(..)
        | ast::AstStmt::MssqlCreateRule(..)
        | ast::AstStmt::PgCreateAggregate(..)
        | ast::AstStmt::PgCreateOperator(..)
        | ast::AstStmt::PgDropOwned(..)
        | ast::AstStmt::PgDiscard(..)
        | ast::AstStmt::PgCluster(..)
        | ast::AstStmt::PgPublication(..)
        | ast::AstStmt::PgSubscription(..)
        | ast::AstStmt::PgDropExtension(..)
        | ast::AstStmt::PgAlterExtension(..)
        | ast::AstStmt::PgAlterRule(..)
        | ast::AstStmt::PgDropRule(..)
        | ast::AstStmt::PgAlterTableTriggerState(..)
        | ast::AstStmt::PgSet(..)
        | ast::AstStmt::PgDropSequence(..)
        | ast::AstStmt::PgDropType(..)
        | ast::AstStmt::PgDropIndex(..)
        | ast::AstStmt::BqExportData(..)
        | ast::AstStmt::DbxCommand(..)
        | ast::AstStmt::BqLoadData(..)
        | ast::AstStmt::MysqlLoadData(..)
        | ast::AstStmt::MysqlRenameTable(..)
        | ast::AstStmt::CreateEvent(..)
        | ast::AstStmt::AlterEvent(..)
        | ast::AstStmt::CreateMysqlTrigger(..)
        | ast::AstStmt::BqAssert(..)
        | ast::AstStmt::BqCreateSnapshotTable(..)
        | ast::AstStmt::BqDropSnapshotTable(..)
        | ast::AstStmt::BqCreateSearchIndex(..)
        | ast::AstStmt::BqDropSearchIndex(..)
        | ast::AstStmt::BqCreateVectorIndex(..)
        | ast::AstStmt::BqDropVectorIndex(..)
        | ast::AstStmt::BqAlterVectorIndex(..)
        | ast::AstStmt::BqCreateModel(..)
        | ast::AstStmt::BqAlterModel(..)
        | ast::AstStmt::BqExportModel(..)
        | ast::AstStmt::BqDropModel(..)
        | ast::AstStmt::Optimize(..)
        | ast::AstStmt::DescribeHistory(..)
        | ast::AstStmt::Restore(..)
        | ast::AstStmt::MssqlBackup(..)
        | ast::AstStmt::MssqlRestore(..)
        | ast::AstStmt::MssqlDbcc(..)
        | ast::AstStmt::UpdateStatistics(..)
        | ast::AstStmt::CreateStatistics(..)
        | ast::AstStmt::AlterStatistics(..)
        | ast::AstStmt::DropStatistics(..)
        | ast::AstStmt::MssqlKeyManagement(..)
        | ast::AstStmt::MssqlSecurityPolicy(..)
        | ast::AstStmt::MssqlKeyBackup(..)
        | ast::AstStmt::MssqlAssembly(..)
        | ast::AstStmt::MssqlAddSignature(..)
        | ast::AstStmt::MssqlSetuser(..)
        | ast::AstStmt::MssqlAlterServiceMasterKey(..)
        | ast::AstStmt::CacheTable(..)
        | ast::AstStmt::UncacheTable(..)
        | ast::AstStmt::RepairTable(..)
        | ast::AstStmt::CreateCatalog(..)
        | ast::AstStmt::AlterCatalog(..)
        | ast::AstStmt::DropCatalog(..)
        | ast::AstStmt::CreateVolume(..)
        | ast::AstStmt::AlterVolume(..)
        | ast::AstStmt::DropVolume(..)
        | ast::AstStmt::CreateExternalLocation(..)
        | ast::AstStmt::AlterExternalLocation(..)
        | ast::AstStmt::DropExternalLocation(..)
        | ast::AstStmt::CreateStorageCredential(..)
        | ast::AstStmt::AlterStorageCredential(..)
        | ast::AstStmt::DropStorageCredential(..)
        | ast::AstStmt::CreateConnection(..)
        | ast::AstStmt::AlterConnection(..)
        | ast::AstStmt::DropConnection(..)
        | ast::AstStmt::CreateFlow(..)
        | ast::AstStmt::CreateExternalTable(..)
        | ast::AstStmt::CreateExternalSchema(..)
        | ast::AstStmt::SetVariable { .. }
        | ast::AstStmt::PipeChain { .. }
        | ast::AstStmt::Block(..)
        | ast::AstStmt::Assign { .. }
        | ast::AstStmt::If(..)
        | ast::AstStmt::CaseStmt(..)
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
        | ast::AstStmt::DeclareHandler(..)
        | ast::AstStmt::For(..)
        | ast::AstStmt::ForEach(..)
        | ast::AstStmt::While(..)
        | ast::AstStmt::Repeat(..)
        | ast::AstStmt::Loop(..)
        | ast::AstStmt::Async { .. }
        | ast::AstStmt::Await { .. }
        | ast::AstStmt::Cancel { .. }
        | ast::AstStmt::Break { .. }
        | ast::AstStmt::Continue { .. }
        | ast::AstStmt::Null { .. }
        | ast::AstStmt::OpenCursor { .. }
        | ast::AstStmt::FetchCursor { .. }
        | ast::AstStmt::CloseCursor { .. }
        | ast::AstStmt::CreateProcedure(..)
        | ast::AstStmt::CreateFunction(..)
        | ast::AstStmt::CreateTableFunction(..)
        | ast::AstStmt::ExecuteImmediate { .. }
        | ast::AstStmt::ExecuteImmediateFrom(..)
        | ast::AstStmt::CreateExternalFunction(..)
        | ast::AstStmt::BeginTransaction { .. }
        | ast::AstStmt::Commit { .. }
        | ast::AstStmt::Rollback { .. }
        | ast::AstStmt::Call { .. }
        | ast::AstStmt::CopyIntoTable { .. }
        | ast::AstStmt::CopyIntoLocation { .. }
        | ast::AstStmt::Unload { .. }
        | ast::AstStmt::RedshiftCopy { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(..)
        | ast::AstStmt::Error { .. } => plain(false),
    }
}

/// Whether `stmt`, a statement of `sql`, is T-SQL `EXEC sp_rename` of a
/// table or a column of one.
pub(super) fn sp_renames(stmt: &ast::AstStmt, sql: &str) -> bool {
    let ast::AstStmt::MssqlExec(exec) = stmt else {
        return false;
    };
    crate::relations::effects::procedure_rename(exec, sql).is_some()
}

/// The DDL plan of `stmt`, a statement of `sql` read under `dialect`,
/// lowered under no session: each name as written; `None` for a statement
/// the DDL lowering does not read.
pub(super) fn lowered_ddl(
    stmt: &ast::AstStmt,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<ir::ddl_plan::DdlPlan> {
    let functions =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    let session = ir::SessionContext::default();
    let inputs = ir::IrLowerInputs {
        source: sql,
        placeholder_spans: &[],
        holes: crate::template::TemplateHoles::default(),
        strict: ir::StrictMode::Permissive,
        func_catalog: functions,
        session: &session,
        meaning: dialect.syntax_meaning(),
        catalog: None,
        model_catalog: None,
        reasoning: &facts::reasoning::RecognitionOnly,
        flatten_body_into: None,
    };
    ir::lower_ddl_stmt(stmt, &inputs)
}

/// A write into a table as written at a statement, each part the statement
/// leaves out filled as its session fills it there ([`TouchWrite`]); `by`
/// the table hook whose write it is, where one is (rows a parent's write
/// takes into a child).
#[derive(Debug, Clone)]
pub(super) struct FilledWrite {
    pub(super) table: facts::reasoning::TableIdentity,
    pub(super) events: catalog::WriteEvents,
    pub(super) updated: catalog::UpdatedColumns,
    pub(super) only: bool,
    pub(super) by: Option<catalog::Hook>,
}

/// The hooks in force in `live` that run at writes, each on one table
/// ([`catalog::HookView`]), in order: each trigger and rule enabled but
/// those `skip` names, in the order they fire (by their names, `by_name`
/// giving each identity, where the dialect fires them so:
/// [`dialect::TriggerOrder`]; else as they were met), with
/// the routines it runs (where it runs a function it names, the definitions
/// in force of the objects its name bound: [`crate::context_fold::FunctionBinding::bound`]);
/// each body SQL text put in force; and each link of a table to another,
/// the child's hook (its rows are the parent's) and the parent's (a write
/// into it reaches the child: an insert where the child is a partition, an
/// update, a delete, a truncate).
pub(super) fn hook_views(
    live: &PathContext,
    skip: impl Fn(BodyId) -> bool,
    order: HookOrder<'_>,
) -> Vec<catalog::HookView> {
    hook_views_of(live, skip, order).0
}

/// The order a dialect fires the triggers one write runs in
/// ([`dialect::TriggerOrder`]).
#[derive(Debug, Clone, Copy)]
pub(super) enum HookOrder<'k> {
    /// By their names, each identity's in `bodies`.
    Name(&'k Interned<BodyKey>),
    /// As they were created ([`crate::context_fold::path_state::HookIn::follows`]).
    Created,
    NotStated,
}

impl<'k> HookOrder<'k> {
    /// The order `order` states, the identities' names in `bodies`.
    pub(super) fn of(order: dialect::TriggerOrder, bodies: &'k Interned<BodyKey>) -> Self {
        match order {
            dialect::TriggerOrder::Name => HookOrder::Name(bodies),
            dialect::TriggerOrder::Created => HookOrder::Created,
            dialect::TriggerOrder::NotStated => HookOrder::NotStated,
        }
    }
}

/// `held`, triggers of one phase by identity, in the order they were
/// created: each after those it follows
/// ([`crate::context_fold::path_state::HookIn::follows`]), the first
/// identity first among those free to go; where they follow one another
/// round, the first identity.
fn in_created_order(held: &mut Vec<(&BodyId, &crate::context_fold::path_state::HookIn)>) {
    let mut rest = std::mem::take(held);
    while !rest.is_empty() {
        let at = rest
            .iter()
            .position(|(id, hook)| {
                !rest
                    .iter()
                    .any(|(other, _)| other != id && hook.follows.contains(*other))
            })
            .unwrap_or(0);
        held.push(rest.remove(at));
    }
}

/// [`hook_views`], with the trigger or rule in force each view runs, where
/// it runs one.
pub(super) fn hook_views_of(
    live: &PathContext,
    skip: impl Fn(BodyId) -> bool,
    order: HookOrder<'_>,
) -> (Vec<catalog::HookView>, Vec<Option<BodyId>>) {
    let by_name = match order {
        HookOrder::Name(bodies) => Some(bodies),
        HookOrder::Created | HookOrder::NotStated => None,
    };
    let mut views = Vec::new();
    let mut ids = Vec::new();
    let mut push = |on: &std::collections::BTreeSet<RuleKey>,
                    runs_at: &RunsAt,
                    runs: catalog::HookRuns,
                    id: Option<BodyId>| {
        let RunsAt::Writes {
            hook,
            events,
            update_of,
            per_row,
            sets_row,
            timing,
        } = runs_at
        else {
            return;
        };
        for table in on {
            views.push(catalog::HookView {
                hook: *hook,
                table: rule_identity(table),
                events: *events,
                update_of: update_of.clone(),
                per_row: *per_row,
                sets_row: *sets_row,
                timing: *timing,
                runs: runs.clone(),
            });
            ids.push(id);
        }
    };
    // In the order they run: a rule's rewrite, then the triggers before the
    // statement, before each row, in its place, after each row, after the
    // statement; within each, by name or as they were created where the
    // dialect says so.
    let phase = |runs_at: &RunsAt| match runs_at {
        RunsAt::Writes {
            hook,
            timing,
            per_row,
            ..
        } => catalog::hook_phase(*hook, *timing, *per_row),
        RunsAt::Definitions(_) | RunsAt::NotWritten => 0,
    };
    let mut held: Vec<(&BodyId, &crate::context_fold::path_state::HookIn)> =
        live.hooks.iter().filter(|(id, _)| !skip(**id)).collect();
    held.sort_by(|(a, one), (b, other)| {
        let name = |id: &BodyId| {
            by_name
                .and_then(|bodies| bodies.key(id.0))
                .map(|key| &key.name.2)
        };
        phase(&one.runs_at)
            .cmp(&phase(&other.runs_at))
            .then(name(a).cmp(&name(b)))
            .then(a.cmp(b))
    });
    let created = match order {
        HookOrder::Created => true,
        HookOrder::Name(_) | HookOrder::NotStated => false,
    };
    if created {
        let mut placed = Vec::with_capacity(held.len());
        let mut rest = held.into_iter().peekable();
        while let Some(first) = rest.next() {
            let at = phase(&first.1.runs_at);
            let mut one_phase = vec![first];
            while let Some(next) = rest.next_if(|(_, hook)| phase(&hook.runs_at) == at) {
                one_phase.push(next);
            }
            in_created_order(&mut one_phase);
            placed.extend(one_phase);
        }
        held = placed;
    }
    for (id, hook) in held {
        let Some(routines) = live.running.get(id) else {
            continue;
        };
        let routines = match &hook.binding {
            Some(binding) => binding.bound(live),
            None => routines.to_vec(),
        };
        let runs = catalog::HookRuns::Body {
            routines,
            apart: false,
            by_text: false,
            surely: hook.surely,
        };
        push(&hook.on, &hook.runs_at, runs, Some(*id));
    }
    for (place, body) in live.text_bodies.iter() {
        let runs = catalog::HookRuns::Body {
            routines: vec![*place],
            apart: body.apart,
            by_text: true,
            surely: body.surely,
        };
        push(&body.on, &body.runs_at, runs, None);
    }
    for link in live.links.iter() {
        let (child, parent) = (rule_identity(&link.child), rule_identity(&link.parent));
        let (hook, reached) = match link.partition {
            true => (catalog::Hook::Partition, catalog::WriteEvents::INSERT),
            false => (catalog::Hook::Child, catalog::WriteEvents::NONE),
        };
        views.push(catalog::HookView {
            hook,
            table: child.clone(),
            events: catalog::WriteEvents::ANY,
            update_of: Vec::new(),
            per_row: false,
            sets_row: false,
            timing: catalog::HookTiming::Before,
            runs: catalog::HookRuns::Rows(parent.clone()),
        });
        views.push(catalog::HookView {
            hook: catalog::Hook::Parent,
            table: parent,
            events: reached
                .union(catalog::WriteEvents::UPDATE)
                .union(catalog::WriteEvents::DELETE)
                .union(catalog::WriteEvents::TRUNCATE),
            update_of: Vec::new(),
            per_row: false,
            sets_row: false,
            timing: catalog::HookTiming::Before,
            runs: catalog::HookRuns::Rows(child),
        });
        ids.extend([None, None]);
    }
    (views, ids)
}

/// A write a routine's body makes into a table, as written: where a trigger
/// or a rule on the table runs when the routine does
/// ([`crate::context_fold::touches::RoutineTouches::writes`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TouchWrite {
    /// The table, each part as written, normalized.
    pub(super) table: RuleKey,
    pub(super) events: catalog::WriteEvents,
    pub(super) updated: catalog::UpdatedColumns,
    pub(super) only: bool,
    /// Where the statement writing it starts in the text of the fold that
    /// reads it; `None` for a write of a routine another fold defines.
    pub(super) start: Option<u32>,
}

/// The table `write` names, each part as written, normalized; `None` for a
/// name not known where the statement runs (`IDENTIFIER(…)` of a value not
/// known, a file path), which names no table the run knows.
pub(super) fn written_table(write: &TableWrite) -> Option<facts::reasoning::TableIdentity> {
    match write.target.unknown {
        Some(_) => None,
        None => Some(facts::reasoning::TableIdentity::from_components(
            write.target.db.as_deref(),
            write.target.schema.as_deref(),
            &write.target.name,
        )),
    }
}

impl TouchWrite {
    /// `write`, a write of the statement starting at `at`.
    pub(super) fn of(write: &TableWrite, at: u32) -> Option<Self> {
        let table = written_table(write)?;
        Some(Self {
            table: crate::context_fold::keys::rule_key(&table),
            events: write.events,
            updated: write.updated.clone(),
            only: write.only,
            start: Some(at),
        })
    }
}
