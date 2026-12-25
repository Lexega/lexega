// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a trigger or a rule runs at, as its definition writes it, and
//! whether a statement's writes or its change of a definition run it.

use crate::context_fold::keys::RuleKey;
use crate::facts::identity::ObjectKind;
use crate::ir::ddl_plan::DdlAction;
use crate::relations::writes::TableWrite;
use crate::{ast, catalog, dialect, facts, ir, IdentKey};

/// What a body that runs with no call runs at, as the statement defining it
/// writes it.
#[derive(Debug, Clone, PartialEq)]
pub enum RunsAt {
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

impl RunsAt {}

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
pub struct DefinitionEvents {
    pub events: Vec<Event>,
    pub newer: Vec<Event>,
    pub shared_excluded: bool,
    pub not_on_hooks: bool,
    pub drops_only: bool,
    /// Where a T-SQL `ON DATABASE` trigger runs: its database; `None` for
    /// one that runs wherever a statement runs (`ON ALL SERVER`, an event
    /// trigger).
    pub database: Option<DatabaseIs>,
}

/// The database a statement runs in, or a T-SQL `ON DATABASE` trigger is
/// made in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseIs {
    Named(IdentKey),
    /// The run's own: no statement set one.
    RunsOwn,
    /// One a statement set to a value not known.
    NotKnown,
}

/// An event a trigger runs at: an action, on a kind of object (any where
/// `None`), of a form of it (any where `None`).
pub type Event = (EventAction, Option<ObjectKind>, Option<EventForm>);

/// The action an event names: a definition plan's, or one of SQL Server's
/// that raises events of its own the plan's action does not tell apart:
/// `DENY` (`DENY_DATABASE`, `DENY_SERVER`; the plan reads it as a revoke)
/// and `ALTER AUTHORIZATION` (`ALTER_AUTHORIZATION_DATABASE`,
/// `ALTER_AUTHORIZATION_SERVER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventAction {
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
pub enum EventForm {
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
    /// A permission at the server's level: SQL
    /// Server's `GRANT_SERVER`, `DENY_SERVER` and `REVOKE_SERVER`, apart
    /// from the database's `GRANT_DATABASE`, `DENY_DATABASE` and
    /// `REVOKE_DATABASE`, which a permission of the plain form raises.
    ServerPermission,
    /// A permission change whose securable the parser did not read: one of
    /// the two levels, not known which.
    PermissionNotRead,
}

impl EventForm {}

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
            // these alone.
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

/// The DDL plan of `stmt`, a statement of `sql` read under `dialect`,
/// lowered under no session: each name as written; `None` for a statement
/// the DDL lowering does not read.
pub fn lowered_ddl(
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

/// A write a routine's body makes into a table, as written: where a trigger
/// or a rule on the table runs when the routine does
/// ([`crate::context_fold::touches::RoutineTouches::writes`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TouchWrite {
    /// The table, each part as written, normalized.
    pub table: RuleKey,
    pub events: catalog::WriteEvents,
    pub updated: catalog::UpdatedColumns,
    pub only: bool,
    /// Where the statement writing it starts in the text of the fold that
    /// reads it; `None` for a write of a routine another fold defines.
    pub start: Option<u32>,
}

/// The table `write` names, each part as written, normalized; `None` for a
/// name not known where the statement runs (`IDENTIFIER(…)` of a value not
/// known, a file path), which names no table the run knows.
pub fn written_table(write: &TableWrite) -> Option<facts::reasoning::TableIdentity> {
    match write.target.unknown {
        Some(_) => None,
        None => Some(facts::reasoning::TableIdentity::of(&write.target)),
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
