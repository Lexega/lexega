// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! DDL / non-query statement plan.
//!
//! [`DdlPlan`] is the IR-side carrier for every statement that is
//! not a query-bearing relational tree (`SELECT` / `INSERT` /
//! `UPDATE` / `DELETE` / `MERGE`). It is intentionally **a single
//! struct, not an AST mirror**: it captures the small set of facts
//! IR-side analyses and finding emitters consume — verb (action),
//! object (what kind of thing is being acted on), target identity,
//! optional inner body, and a typed options slot — without
//! enumerating one variant per AST statement kind.
//!
//! # Why a struct, not an enum
//!
//! [`super::plan::RelPlan`] is an enum because relational algebra
//! has a closed set of *operators* (Project, Filter, Join, …).
//! DDL has no analogous operator algebra. What IR-side consumers
//! actually need from a DDL statement is:
//!
//! - The **verb** ([`DdlAction`]) — `CREATE` vs `ALTER` vs `DROP`
//!   etc. A small closed enum.
//! - The **object kind** ([`ObjectKind`]) — shared by IR-side
//!   dispatch and YAML-rule emission, so there is one taxonomy.
//! - The **target identity** ([`DdlTarget`]) — `db.schema.name` of
//!   the modified object, when the statement names one.
//! - The **body**, when the statement nests another statement
//!   (e.g. `CREATE VIEW v AS <query>`, `CREATE PROCEDURE p AS <body>`,
//!   `BEGIN .. END` blocks). Recursive: an optional shared
//!   [`super::statement_plan::StatementPlan`], so a procedure body
//!   carries its own plan.
//! - **Options** ([`DdlOptions`]) — `OR REPLACE`, `IF EXISTS`,
//!   `TEMPORARY`, etc. Typed fields, not a string map.
//!
//! Statement-specific facts that don't fit this skeleton (e.g.
//! per-policy predicate trees) live on dedicated typed sibling
//! structs lowered beside the plan — the `PolicyStatementFacts`
//! pattern, scaled out.
//!
//! # Internal types
//!
//! `DdlPlan` and its component enums are internal IR types — they
//! must not appear in user-visible JSON, baseline output, or
//! rule-author surfaces.

use std::rc::Rc;

use crate::ast::{AstOrClause, AstOrWord, NodeId};
use crate::facts::identity::ObjectKind;
use crate::lexer::Span;

use super::statement_plan::StatementPlan;

/// IR plan for a non-query statement.
#[derive(Debug, Clone)]
pub struct DdlPlan {
    /// Abstract verb performed by the statement.
    pub action: DdlAction,
    /// What kind of database object the statement acts on — the
    /// structured object-kind fact. Non-object statements (transaction
    /// control, session config, bulk ops) carry `ObjectKind::Generic`.
    pub object_kind: ObjectKind,
    /// `db.schema.name` of the object, when the statement names
    /// one. `None` for verbs that don't reference a named object
    /// (e.g. `BEGIN TRANSACTION`).
    pub target: Option<DdlTarget>,
    /// The class the object made or dropped is an instance of (Snowflake
    /// `SNOWFLAKE.ML.FORECAST`).
    pub instance_of: Option<DdlTarget>,
    /// Each storage path the statement names, its string quotes included,
    /// and what the statement does with it.
    pub locations: Vec<(Span, crate::facts::LocationAccess)>,
    /// Inner statement plans for statements that nest other
    /// statements (`CREATE VIEW v AS <query>`, `CREATE PROCEDURE p
    /// AS <body>`, `BEGIN .. END`, `IF ... THEN ... ELSE ...`,
    /// `WHILE/FOR/LOOP/REPEAT`, MSSQL `TRY/CATCH`, etc.). Empty
    /// `Vec` means the statement has no body. Single-stmt wrappers
    /// (`CREATE VIEW v AS <SELECT>`) carry one entry; multi-stmt
    /// procedural blocks (`BEGIN s1; s2; END`) carry one entry per
    /// inner statement, in source order. Branch-bearing constructs
    /// (`IF .. ELSEIF .. ELSE`, `CASE .. WHEN .. ELSE`) flatten the
    /// branch bodies and the `ELSE` body into this one slot.
    pub body: Vec<Rc<StatementPlan>>,
    /// Typed flag bag: `OR REPLACE`, `IF EXISTS`, `TEMPORARY`,
    /// etc. All flags default to `false`; reads from any flag
    /// always return a defined value.
    pub options: DdlOptions,
    /// AST node id of the originating statement.
    pub node_id: NodeId,
    /// Source span of the originating statement.
    pub span: Span,
    /// Typed per-element schema mutations for `ALTER` actions that
    /// rename a table or alter its column set. Populated only for
    /// [`DdlAction::Alter`] on table-shaped objects; empty otherwise.
    ///
    /// This is the IR's structural answer to "what did this ALTER
    /// actually do?" — sidestepping the classification
    /// helpers in `super::table_plan::classify_alter_action` that
    /// collapse identity into per-category booleans. Consumers that
    /// track schema state across statements read this directly rather
    /// than re-walking the AST.
    pub schema_mutations: Vec<DdlSchemaMutation>,
    /// The name a `RENAME TO` gives the object the statement alters; `None`
    /// for any other statement.
    pub renamed_to: Option<DdlTarget>,
    /// MSSQL `SET <option> <value>`-specific typed identity. Populated
    /// only when this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::MssqlSetOption`]; `None` for every other
    /// AST kind. Carries the parser-resolved `option_kind` and
    /// `value` so facts projection and rule predicates dispatch on
    /// typed variants instead of re-tokenising `option_span` /
    /// `value_span`.
    pub mssql_set_option: Option<MssqlSetOptionDetail>,
    /// MSSQL `CREATE LOGIN` / `CREATE USER` source-clause typed
    /// identity. Populated only when this `DdlPlan` originated from a
    /// MSSQL `CREATE LOGIN` / `CREATE USER` (carried via
    /// [`crate::ast::AstStmt::CreatePrincipal`] with a non-`None`
    /// `options.mssql_source`); `None` for every other AST kind.
    pub mssql_principal_source: Option<MssqlPrincipalSourceIr>,
    /// Dialect-neutral `CREATE / ALTER { USER | ROLE | LOGIN }` typed
    /// option bag. Populated only when this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::CreatePrincipal`] or
    /// [`crate::ast::AstStmt::AlterPrincipal`]; `None` for every other
    /// AST kind. Carries the [`PrincipalKindIr`] discriminator and any
    /// captured typed clauses (`password_literal`, MySQL `mysql_host`)
    /// so the facts projection can expose them under
    /// `ddl.principal.*` without re-walking the AST.
    pub principal_options: Option<PrincipalOptionsIr>,
    /// Postgres `ALTER DOMAIN` typed action identity. Populated only
    /// when this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::AlterDomain`]; `None` for every other
    /// AST kind. Carries the per-statement list of typed
    /// [`IrDomainAlterAction`] variants so the facts-side projection
    /// can curate them into the public
    /// [`crate::facts::ddl::DomainAlterAction`] vocabulary without
    /// re-walking the AST.
    pub domain: Option<IrDomainDetail>,
    /// What a `CREATE TYPE` defines: a PostgreSQL base type's settings.
    /// `None` for every other statement, and where none are written.
    pub type_definition: Option<IrTypeDefinition>,
    /// `ALTER INDEX` typed action identity. Populated only when this
    /// `DdlPlan` originated from [`crate::ast::AstStmt::AlterIndex`];
    /// `None` for every other AST kind (including `CREATE INDEX`,
    /// which carries no per-action discriminator). Carries the typed
    /// [`IrIndexAlterAction`] so the facts-side projection can curate
    /// it into the public
    /// [`crate::facts::ddl::IndexAlterAction`] vocabulary without
    /// re-walking the AST. Single-action — Postgres `ALTER INDEX`
    /// grammar permits one sub-action per statement.
    pub pg_index: Option<IrIndexDetail>,
    /// `ALTER TRIGGER` typed action identity. Populated only when this
    /// `DdlPlan` originated from [`crate::ast::AstStmt::AlterPgTrigger`];
    /// `None` for every other AST kind (including `CREATE TRIGGER` and
    /// `DROP TRIGGER`, which carry no per-action discriminator). Carries
    /// the typed [`IrTriggerAlterAction`] so the facts-side projection
    /// can curate it into the public
    /// [`crate::facts::ddl::TriggerAlterAction`] vocabulary without
    /// re-walking the AST. Single-action — Postgres `ALTER TRIGGER`
    /// grammar permits one sub-action per statement.
    pub pg_trigger: Option<IrTriggerDetail>,
    /// `ALTER TABLE … {ENABLE|DISABLE} TRIGGER …` and T-SQL
    /// `{ENABLE|DISABLE} TRIGGER … ON …` typed action identity.
    /// Populated only when this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::PgAlterTableTriggerState`] or
    /// [`crate::ast::AstStmt::MssqlTriggerState`]; `None` for every
    /// other AST kind. Carries the typed
    /// [`IrTriggerStateAction`] so the facts-side projection can
    /// curate it into the public
    /// [`crate::facts::ddl::TriggerStateAction`] vocabulary without
    /// re-walking the AST. Distinct from [`Self::pg_trigger`] —
    /// `ALTER TRIGGER` (rename / depends-on-extension) and
    /// `ALTER TABLE … TRIGGER state` are different SQL surfaces with
    /// different action vocabularies; they share the
    /// [`crate::facts::ddl::DdlFacts::trigger`] vs
    /// [`crate::facts::ddl::DdlFacts::trigger_state`] split for the
    /// same reason.
    pub pg_trigger_state: Option<IrTriggerStateDetail>,
    /// The tables a statistics object is on (`CREATE STATISTICS … ON t`,
    /// T-SQL `DROP STATISTICS t.s, …`) and the owner `ALTER STATISTICS …
    /// OWNER TO` gives it; `None` for every other statement.
    pub statistics: Option<IrStatisticsDetail>,
    /// What a statement that defines a trigger says it is on and runs at;
    /// `None` for every other statement, and for MySQL's `CREATE TRIGGER`,
    /// whose plan holds its own.
    pub trigger_definition: Option<Box<IrTriggerDefinition>>,
    /// What a `DROP TRIGGER`'s `ON` names; `None` for every other statement.
    pub drop_trigger: Option<IrDropTriggerDetail>,
    /// BigQuery `ASSERT expr [AS description]` typed identity.
    /// Populated only when this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::BqAssert`]; `None` for every other AST
    /// kind. Carries the boolean flag for the optional `AS description`
    /// clause so the facts-side projection can expose it without
    /// re-walking the AST. New structural facts about ASSERT bodies
    /// (expression shape, referenced tables, …) attach here additively.
    pub bq_assert: Option<IrBqAssertDetail>,
    /// BigQuery `CREATE MODEL` typed identity. Populated only when
    /// this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::BqCreateModel`]; `None` for every other
    /// AST kind. Carries the structural content of the optional
    /// `REMOTE WITH CONNECTION` clause and (when the AS body is a
    /// plain `SELECT`) the body's filter clauses so the facts-side
    /// projection can expose them without re-walking the AST. New
    /// structural facts about CREATE MODEL attach here additively.
    pub bq_create_model: Option<IrBqCreateModelDetail>,
    /// BigQuery `EXPORT DATA` typed identity. Populated only when
    /// this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::BqExportData`]; `None` for every other
    /// AST kind. Carries the structural content of the AS body's
    /// filter clauses so the facts-side projection can expose them
    /// without re-walking the AST. New structural facts about
    /// EXPORT DATA (OPTIONS-derived URI shape, format, …) attach
    /// here additively.
    pub bq_export_data: Option<IrBqExportDataDetail>,
    /// BigQuery / BQ-style credential-bearing options surface. Populated
    /// for any DDL statement that carries an `OPTIONS(key = '<literal>',
    /// …)` clause and/or a `WITH CONNECTION` clause (EXPORT DATA,
    /// LOAD DATA, CREATE/ALTER/EXPORT MODEL, BQ-style CREATE EXTERNAL
    /// TABLE). `None` for Snowflake-style external tables and every
    /// non-BQ DDL kind. Drives the BQ-{EXPORT,LOAD,EXTTBL,MODEL}-
    /// {AWS,PWD,APIKEY,CONNSTR}-LEAK family (secret-leak rules).
    /// Same intent split as CRED-*: structural slots
    /// ([`IrBqOptionsDetail::options`]) for slot-named secrets, flat
    /// literal pool ([`IrBqOptionsDetail::all_literal_values`]) for
    /// content-pattern matching regardless of slot.
    pub bq_options: Option<IrBqOptionsDetail>,
    /// `SHOW [TERSE] <objects> [HISTORY] [LIKE …] [IN …]` typed
    /// recognition. Populated only when this `DdlPlan` originated from
    /// [`crate::ast::AstStmt::Show`]; `None` for every other AST kind.
    /// Carries the normalized object class plus the typed grants
    /// subkind / IN-scope so the facts-side projection can expose them
    /// under `ddl.show.*` without re-walking the AST.
    pub show: Option<ShowPlanIr>,
    /// Present for T-SQL `CREATE SYNONYM`; `None` for every other AST kind.
    /// Carries the referenced base object and its part count so the facts-side
    /// projection can expose `ddl.synonym.*` without re-walking the AST.
    pub synonym: Option<crate::ir::SynonymPlan>,
    /// Each table a `TRUNCATE` lists, in order. Empty for every other AST
    /// kind, and for a `TRUNCATE` whose tables are no list of names or one
    /// with a name not read.
    #[doc(hidden)]
    pub truncated: Vec<TruncatedTable>,
}

/// One table a `TRUNCATE` lists ([`DdlPlan::truncated`]).
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct TruncatedTable {
    pub(crate) target: DdlTarget,
    /// PostgreSQL `ONLY` before it: the table alone, none of a table that
    /// inherits from it.
    pub(crate) only: bool,
}

/// IR-internal typed recognition for a `SHOW` statement. The facts-side
/// projection in `crate::facts::extract` curates this into
/// [`crate::facts::ddl::ShowFacts`] at the facts boundary. Names are
/// normalized recognition primitives (upper-case class / relation /
/// kind strings); which values are risky is a policy (YAML) concern.
#[derive(Debug, Clone, PartialEq)]
pub struct ShowPlanIr {
    /// Normalized object class being listed, e.g. `TABLES`, `GRANTS`,
    /// `MASKING_POLICIES`. The long tail is the upper-cased phrase.
    pub object_class: String,
    /// `SHOW TERSE …`.
    pub terse: bool,
    /// `SHOW … HISTORY`.
    pub history: bool,
    /// Present for `SHOW [FUTURE] GRANTS …`.
    pub grants: Option<ShowGrantsIr>,
    /// Present for the `IN <scope>` filter on non-grants statements.
    pub scope: Option<ShowScopeIr>,
}

/// IR-internal typed recognition of a `SHOW [FUTURE] GRANTS …` clause.
#[derive(Debug, Clone, PartialEq)]
pub struct ShowGrantsIr {
    /// `SHOW FUTURE GRANTS …`.
    pub future: bool,
    /// Which side of the grant graph is enumerated:
    /// `CURRENT_USER` | `ON` | `TO` | `OF` | `IN`.
    pub relation: String,
    /// `SHOW GRANTS ON ACCOUNT`.
    pub on_account: bool,
    /// Kind word after the relation — object class for `ON`, principal
    /// kind (`ROLE`/`USER`/`SHARE`/`DATABASE_ROLE`/…) for `TO`/`OF`, or
    /// container kind for `IN`. Upper-cased.
    pub target_kind: Option<String>,
    /// The target / principal / container name as written, when present.
    pub name: Option<String>,
    /// Source span of [`Self::name`].
    pub name_span: Option<Span>,
}

/// IR-internal typed recognition of a SHOW `IN <scope>` filter.
#[derive(Debug, Clone, PartialEq)]
pub struct ShowScopeIr {
    /// Scope kind: `ACCOUNT` | `DATABASE` | `SCHEMA` | `TABLE` | `VIEW`
    /// | any other keyword, upper-cased.
    pub kind: String,
    /// The scope name as written, when present.
    pub name: Option<String>,
    /// Source span of [`Self::name`].
    pub name_span: Option<Span>,
}

/// IR-internal typed identity of the credential-bearing options
/// surface on BQ DDL statements. Holds raw key text and raw literal
/// content; the facts-side projection in
/// `crate::facts::extract::derive_facts_from_bq_ddl_plan` normalizes
/// keys via [`crate::facts::identity::IdentName`] and wraps literals
/// in [`crate::facts::ddl::BqLiteralValue`] at the facts boundary.
#[derive(Debug, Clone, Default)]
pub struct IrBqOptionsDetail {
    /// Every `<key> '=' '<literal>'` pair extracted from credential-
    /// bearing spans, in source order.
    pub options: Vec<IrBqOptionPair>,
    /// Every string-literal value extracted from credential-bearing
    /// spans, in source order. Includes the values already present
    /// in [`Self::options`]; duplication is intentional so content-
    /// pattern rules don't need to traverse the structured pairs.
    pub all_literal_values: Vec<IrBqLiteral>,
}

/// One string literal of a BQ credential-bearing span.
#[derive(Debug, Clone)]
pub struct IrBqLiteral {
    /// The literal's decoded value.
    pub value: String,
    /// Where the literal is written.
    pub span: Span,
    /// The password of each URL the literal holds with user information,
    /// decoded; one a placeholder overlaps is left out.
    pub url_password_literals: Vec<String>,
}

/// IR-internal typed identity of a single `<key> = '<literal>'` option
/// pair from a BQ credential-bearing span.
#[derive(Debug, Clone)]
pub struct IrBqOptionPair {
    /// Raw key text as it appeared in source (whatever case / quoting).
    pub key_raw: String,
    /// Raw string-literal value with surrounding quotes stripped and
    /// `''` escapes unfolded.
    pub value_literal: String,
    /// Where the value is written.
    pub value_span: Span,
}

/// IR-side typed identity of an MSSQL `SET <option> <value>` statement.
/// Mirrors the AST closed enums verbatim; the facts layer collapses
/// them to the curated public variants at the facts boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MssqlSetOptionDetail {
    pub option_kind: MssqlSetOptionKindIr,
    pub value: MssqlSetOptionValueIr,
    /// For `SET TRANSACTION ISOLATION LEVEL <level>`: the typed level.
    pub isolation_level: Option<MssqlIsolationLevelIr>,
}

/// T-SQL transaction isolation level recognition (IR sibling of
/// [`crate::ast::AstMssqlIsolationLevel`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlIsolationLevelIr {
    ReadUncommitted,
    ReadCommitted,
    RepeatableRead,
    Snapshot,
    Serializable,
}

/// IR-internal mirror of [`crate::ast::AstMssqlSetOptionKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlSetOptionKindIr {
    IdentityInsert,
    NoCount,
    XactAbort,
    AnsiNulls,
    QuotedIdentifier,
    ArithAbort,
    ConcatNullYieldsNull,
    LockTimeout,
    DeadlockPriority,
    RowCount,
    TransactionIsolationLevel,
    Other,
}

/// IR-internal mirror of [`crate::ast::AstMssqlSetOptionValue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlSetOptionValueIr {
    On,
    Off,
    NumericLiteral,
    Identifier,
    Unparsed,
}

/// IR-internal typed identity of a BigQuery `ASSERT` statement.
/// Carries the structural content of the optional `AS '<description>'`
/// clause itself — rules compose existence and (future) content
/// predicates against it. Empty / `None` for ASSERTs with no AS clause.
/// The facts-side projection in
/// `crate::facts::extract::derive_facts_from_bq_ddl_plan` curates this
/// into the public [`crate::facts::ddl::BqAssertFacts`].
#[derive(Debug, Clone)]
pub struct IrBqAssertDetail {
    /// Content of the `AS '<description>'` clause when present.
    pub description: Option<IrBqAssertDescription>,
    /// Table references aggregated from every `Box<AstStmt>` subquery
    /// reachable from the ASSERT's predicate expression
    /// (`InSubquery` / `ExistsSubquery` / `QuantifiedSubquery` /
    /// `ScalarSubquery` / `SubqueryArg`). Each subquery is lowered to a
    /// [`super::plan::RelPlan`] and `tables_read` is collected per the
    /// standard query-side projection — so nested subqueries
    /// (e.g. `EXISTS (SELECT … WHERE x IN (SELECT … FROM t))`)
    /// surface transitively. Empty when the assert's expression carries
    /// no subqueries. Drives the
    /// [`crate::facts::query::QueryFacts::reads_table`] projection on
    /// the resulting [`crate::facts::StatementFacts`].
    pub inner_reads_table: Vec<crate::context::node_metadata::TableRef>,
}

/// IR-internal typed identity of a BigQuery ASSERT description clause.
#[derive(Debug, Clone)]
pub struct IrBqAssertDescription {
    /// Raw source text of the description literal (quotes included).
    pub text: String,
    /// Where the literal is written.
    pub span: Span,
}

/// IR-internal typed identity of a BigQuery `CREATE MODEL` statement.
/// Carries the structural content of the optional `REMOTE WITH
/// CONNECTION conn_id` clause and (when the AS body is a simple
/// outermost SELECT) the body's filter-clause structure itself — rules
/// compose existence and (future) content predicates against either.
/// New rule consumers add fields here additively; the facts-side
/// projection in `crate::facts::extract::derive_facts_from_bq_ddl_plan`
/// curates this into the public
/// [`crate::facts::ddl::BqCreateModelFacts`].
#[derive(Debug, Clone)]
pub struct IrBqCreateModelDetail {
    /// Content of the `REMOTE WITH CONNECTION conn_id` clause when
    /// present (BQML remote model).
    pub remote_connection: Option<IrBqRemoteConnection>,
    /// Structural content of the AS body's filtering clauses, when
    /// the body is a plain `SELECT`. `None` for set-op / VALUES
    /// bodies (acceptable gap; widen additively when a leg-
    /// indexed body becomes useful).
    pub body: Option<IrBqQueryBody>,
}

/// IR-internal typed identity of a BigQuery `REMOTE WITH CONNECTION`
/// clause.
#[derive(Debug, Clone)]
pub struct IrBqRemoteConnection {
    /// Raw source text of the connection identifier.
    pub connection_text: String,
    /// Where the identifier is written.
    pub span: Span,
}

/// IR-internal typed identity of a BigQuery `EXPORT DATA` statement.
/// Carries the structural content of the AS body's filtering clauses
/// itself — rules compose existence and (future) content predicates
/// against the typed clauses. New rule consumers add fields here
/// additively; the facts-side projection in
/// `crate::facts::extract::derive_facts_from_bq_ddl_plan` curates
/// this into the public [`crate::facts::ddl::BqExportDataFacts`].
#[derive(Debug, Clone)]
pub struct IrBqExportDataDetail {
    /// Structural content of the AS body's filtering clauses, when
    /// the body is a plain `SELECT`. `None` for set-op / VALUES
    /// bodies (acceptable gap; widen additively when a leg-
    /// indexed body becomes useful).
    pub body: Option<IrBqQueryBody>,
}

/// IR-internal typed identity of a BigQuery query body's filtering
/// structure: the optional WHERE / HAVING / QUALIFY clauses on the
/// outermost SELECT. Per-clause Optional content is the structural
/// input; the `BQ-EXPORT-UNBOUNDED` / `BQ-MODEL-UNBOUNDED` rules
/// predicate on each clause's `{ exists: false }` independently.
/// Future rules compose orthogonally on the clause text.
#[derive(Debug, Clone)]
pub struct IrBqQueryBody {
    /// Content of the outermost SELECT's `WHERE <expr>` clause when
    /// present.
    pub where_clause: Option<IrBqFilterClause>,
    /// Content of the outermost SELECT's `HAVING <expr>` clause when
    /// present.
    pub having_clause: Option<IrBqFilterClause>,
    /// Content of the outermost SELECT's `QUALIFY <expr>` clause when
    /// present (Snowflake / BigQuery analytic-function filter).
    pub qualify_clause: Option<IrBqFilterClause>,
}

/// IR-internal typed identity of a single filtering clause
/// (WHERE / HAVING / QUALIFY) on a BigQuery query body.
#[derive(Debug, Clone)]
pub struct IrBqFilterClause {
    /// Raw source text of the filter expression (clause body, without
    /// the leading keyword).
    pub text: String,
    /// Where the expression is written.
    pub span: Span,
}

/// IR-internal typed option bag for `CREATE / ALTER { USER | ROLE |
/// LOGIN }`. Mirrors [`crate::ast::types::CreatePrincipalOptions`] but
/// carries owned string content for the password literal (no
/// borrow back into source) so downstream facts/rule layers don't
/// need access to the original SQL text.
#[derive(Debug, Clone)]
pub struct PrincipalOptionsIr {
    /// Which kind of principal this statement targets.
    pub principal_kind: PrincipalKindIr,
    /// Inner content of a `PASSWORD = '<lit>'` / `IDENTIFIED BY '<lit>'`
    /// clause (no surrounding quotes). `None` if the parser saw no
    /// password clause.
    pub password_literal: Option<String>,
    /// A clause that sets the password is written, whatever its value.
    pub password_set: bool,
    /// MySQL `'user'@'host'` host literal content (no surrounding
    /// quotes), and where it is written. `None` for non-MySQL or
    /// unqualified forms.
    pub mysql_host: Option<(String, Span)>,
    /// T-SQL `SERVER ROLE` (vs database `ROLE`).
    pub server_scope: bool,
    /// T-SQL `ADD MEMBER <p>` / `DROP MEMBER <p>` clause on ALTER.
    pub membership: Option<PrincipalMembershipIr>,
    /// T-SQL `ENABLE` / `DISABLE` action (`ALTER LOGIN sa DISABLE`).
    pub enabled_state: Option<PrincipalEnabledStateIr>,
    /// PG `CREATE/ALTER ROLE` capability keywords, in source order.
    pub role_attributes: Vec<RoleAttributeIr>,
    /// Snowflake `CREATE/ALTER USER` governance object-properties, with
    /// value spans resolved to owned content. `None` for non-Snowflake
    /// forms (and Snowflake forms carrying none of the properties).
    pub snowflake_user: Option<SnowflakeUserOptionsIr>,
    /// T-SQL `CREATE/ALTER LOGIN` password-policy options, with `ON`/`OFF`
    /// value spans resolved to `bool`. `None` when neither option is
    /// present.
    pub mssql_login: Option<MssqlLoginOptionsIr>,
}

/// IR mirror of [`crate::ast::types::AstMssqlLoginOptions`]. `ON`/`OFF`
/// value spans are resolved to `bool` (`ON` → `true`); a value that is
/// neither projects to `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MssqlLoginOptionsIr {
    pub check_policy: Option<bool>,
    pub check_expiration: Option<bool>,
}

/// IR mirror of [`crate::ast::types::AstSnowflakeUserOptions`]. Value
/// spans are resolved to owned content; numeric properties are parsed to
/// `u64`; boolean properties to `bool`. A property that fails to parse
/// (non-numeric `MINS_TO_*`, non-`TRUE`/`FALSE` boolean) projects to
/// `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnowflakeUserOptionsIr {
    pub default_role: Option<String>,
    pub default_secondary_roles: Option<SecondaryRolesModeIr>,
    pub must_change_password: Option<bool>,
    pub disabled: Option<bool>,
    pub user_type: Option<String>,
    pub mins_to_bypass_mfa: Option<u64>,
    pub days_to_expiry: Option<u64>,
    pub mins_to_unlock: Option<u64>,
    pub rsa_public_key_set: bool,
    pub rsa_public_key_2_set: bool,
    pub network_policy: Option<String>,
    pub network_policy_unset: bool,
}

/// IR mirror of [`crate::ast::types::AstSecondaryRolesMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondaryRolesModeIr {
    All,
    None,
}

/// IR mirror of [`crate::ast::AstRoleAttribute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleAttributeIr {
    pub kind: RoleAttributeKindIr,
    pub negated: bool,
}

/// IR mirror of [`crate::ast::AstRoleAttributeKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleAttributeKindIr {
    Superuser,
    CreateDb,
    CreateRole,
    Login,
    Inherit,
    Replication,
    BypassRls,
}

/// IR-internal mirror of [`crate::ast::types::AstPrincipalMembership`],
/// with the member name owned (no borrow back into source).
#[derive(Debug, Clone)]
pub struct PrincipalMembershipIr {
    pub action: PrincipalMembershipActionIr,
    /// Member principal name text as spelled (quoting stripped at the
    /// facts projection, not here).
    pub member: String,
}

/// Whether the membership clause adds or removes the member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalMembershipActionIr {
    AddMember,
    DropMember,
}

/// IR-internal mirror of [`crate::ast::types::AstPrincipalEnabledState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalEnabledStateIr {
    Enable,
    Disable,
}

/// IR-internal mirror of [`crate::ast::types::PrincipalKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKindIr {
    User,
    Role,
    Login,
    /// Redshift permission `GROUP` (see [`crate::ast::types::PrincipalKind::Group`]).
    Group,
    /// MSSQL `APPLICATION ROLE` (see
    /// [`crate::ast::types::PrincipalKind::ApplicationRole`]).
    ApplicationRole,
    /// Snowflake `DATABASE ROLE` (see
    /// [`crate::ast::types::PrincipalKind::DatabaseRole`]).
    DatabaseRole,
}

/// IR-internal mirror of [`crate::ast::AstMssqlPrincipalSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlPrincipalSourceIr {
    FromExternalProvider,
    WithPassword,
    FromCertificate,
    FromAsymmetricKey,
    FromWindows,
    ForLogin,
    WithoutLogin,
    Unparsed,
}

impl DdlPlan {
    /// Source span of this DDL plan.
    pub fn span(&self) -> Span {
        self.span
    }

    /// The statement kind the plan's action on its object is. `None` where
    /// several kinds are, or none: a kind that a dialect alone has
    /// (`mssql_drop_login`) is the statement's facts' to tell.
    pub fn statement_kind(&self) -> Option<crate::facts::statement::StatementKind> {
        use crate::facts::statement::StatementKind as K;
        let on = StatementsOn::of(self.object_kind);
        match self.action {
            DdlAction::Create => on.create,
            DdlAction::Alter => on.alter,
            DdlAction::Drop => on.drop,
            DdlAction::Execute => on.execute,
            DdlAction::Truncate => Some(K::Truncate),
            DdlAction::Comment => Some(K::Comment),
            DdlAction::Refresh => Some(K::Refresh),
            DdlAction::Grant => Some(K::Grant),
            // `DESCRIBE` shares the action and has no `show`.
            DdlAction::Inspect => self.show.as_ref().map(|_| K::Show),
            DdlAction::Rename
            | DdlAction::Revoke
            | DdlAction::Configure
            | DdlAction::Maintenance
            | DdlAction::Lock
            | DdlAction::ControlFlow
            | DdlAction::Transaction
            | DdlAction::BulkLoad
            | DdlAction::Export
            | DdlAction::Backup
            | DdlAction::Restore => None,
        }
    }
}

/// The kinds of the statements that make, change, drop and run an object of
/// one kind; `None` where no kind of its own is.
struct StatementsOn {
    create: Option<crate::facts::statement::StatementKind>,
    alter: Option<crate::facts::statement::StatementKind>,
    drop: Option<crate::facts::statement::StatementKind>,
    execute: Option<crate::facts::statement::StatementKind>,
}

impl StatementsOn {
    fn of(object: ObjectKind) -> Self {
        use crate::facts::statement::StatementKind as K;
        use ObjectKind as O;
        let on = |create, alter, drop| StatementsOn {
            create,
            alter,
            drop,
            execute: None,
        };
        match object {
            O::Table => on(
                Some(K::CreateTable),
                Some(K::AlterTable),
                Some(K::DropTable),
            ),
            O::View => on(Some(K::CreateView), Some(K::AlterView), Some(K::DropView)),
            O::MaterializedView => on(
                Some(K::CreateMaterializedView),
                Some(K::AlterMaterializedView),
                Some(K::DropMaterializedView),
            ),
            O::DynamicTable => on(
                Some(K::CreateDynamicTable),
                Some(K::AlterDynamicTable),
                Some(K::DropDynamicTable),
            ),
            O::ExternalTable => on(
                Some(K::CreateExternalTable),
                Some(K::AlterExternalTable),
                Some(K::DropExternalTable),
            ),
            O::Schema => on(
                Some(K::CreateSchema),
                Some(K::AlterSchema),
                Some(K::DropSchema),
            ),
            O::Database => on(
                Some(K::CreateDatabase),
                Some(K::AlterDatabase),
                Some(K::DropDatabase),
            ),
            O::Tag => on(Some(K::CreateTag), Some(K::AlterTag), Some(K::DropTag)),
            O::Procedure => on(
                Some(K::CreateProcedure),
                Some(K::AlterProcedure),
                Some(K::DropProcedure),
            ),
            O::Function => on(
                Some(K::CreateFunction),
                Some(K::AlterFunction),
                Some(K::DropFunction),
            ),
            O::Routine => on(None, Some(K::AlterRoutine), Some(K::DropRoutine)),
            O::Trigger => on(
                Some(K::CreateTrigger),
                Some(K::AlterTrigger),
                Some(K::DropTrigger),
            ),
            O::Stage => on(
                Some(K::CreateStage),
                Some(K::AlterStage),
                Some(K::DropStage),
            ),
            O::FileFormat => on(
                Some(K::CreateFileFormat),
                Some(K::AlterFileFormat),
                Some(K::DropFileFormat),
            ),
            O::Pipe => on(Some(K::CreatePipe), Some(K::AlterPipe), Some(K::DropPipe)),
            O::Flow => on(Some(K::CreateFlow), None, None),
            O::Stream => on(
                Some(K::CreateStream),
                Some(K::AlterStream),
                Some(K::DropStream),
            ),
            O::ApiIntegration => on(
                Some(K::CreateApiIntegration),
                Some(K::AlterApiIntegration),
                Some(K::DropApiIntegration),
            ),
            O::StorageIntegration => on(
                Some(K::CreateStorageIntegration),
                Some(K::AlterStorageIntegration),
                Some(K::DropStorageIntegration),
            ),
            O::ExternalAccessIntegration => on(
                Some(K::CreateExternalAccessIntegration),
                Some(K::AlterExternalAccessIntegration),
                Some(K::DropExternalAccessIntegration),
            ),
            O::NotificationIntegration => on(
                Some(K::CreateNotificationIntegration),
                Some(K::AlterNotificationIntegration),
                Some(K::DropNotificationIntegration),
            ),
            O::SecurityIntegration => on(
                Some(K::CreateSecurityIntegration),
                Some(K::AlterSecurityIntegration),
                Some(K::DropSecurityIntegration),
            ),
            O::CatalogIntegration => on(
                Some(K::CreateCatalogIntegration),
                Some(K::AlterCatalogIntegration),
                Some(K::DropCatalogIntegration),
            ),
            O::Warehouse => on(
                Some(K::CreateWarehouse),
                Some(K::AlterWarehouse),
                Some(K::DropWarehouse),
            ),
            O::Task => StatementsOn {
                execute: Some(K::ExecuteTask),
                ..on(Some(K::CreateTask), Some(K::AlterTask), Some(K::DropTask))
            },
            O::Alert => on(
                Some(K::CreateAlert),
                Some(K::AlterAlert),
                Some(K::DropAlert),
            ),
            O::NetworkRule => on(
                Some(K::CreateNetworkRule),
                Some(K::AlterNetworkRule),
                Some(K::DropNetworkRule),
            ),
            O::ResourceMonitor => on(
                Some(K::CreateResourceMonitor),
                Some(K::AlterResourceMonitor),
                Some(K::DropResourceMonitor),
            ),
            O::Secret => on(
                Some(K::CreateSecret),
                Some(K::AlterSecret),
                Some(K::DropSecret),
            ),
            O::Sequence => on(
                Some(K::CreateSequence),
                Some(K::AlterSequence),
                Some(K::DropSequence),
            ),
            O::Role => on(Some(K::CreateRole), Some(K::AlterRole), Some(K::DropRole)),
            O::User => on(Some(K::CreateUser), Some(K::AlterUser), Some(K::DropUser)),
            O::Share => on(
                Some(K::CreateShare),
                Some(K::AlterShare),
                Some(K::DropShare),
            ),
            O::Recipient => on(
                Some(K::DbxCreateRecipient),
                Some(K::DbxAlterRecipient),
                None,
            ),
            O::Provider => on(None, Some(K::DbxAlterProvider), None),
            O::Account => on(
                Some(K::CreateAccount),
                Some(K::AlterAccount),
                Some(K::DropAccount),
            ),
            O::MaskingPolicy => on(
                Some(K::CreateMaskingPolicy),
                Some(K::AlterMaskingPolicy),
                Some(K::DropMaskingPolicy),
            ),
            O::RowAccessPolicy => on(
                Some(K::CreateRowAccessPolicy),
                Some(K::AlterRowAccessPolicy),
                Some(K::DropRowAccessPolicy),
            ),
            O::NetworkPolicy => on(
                Some(K::CreateNetworkPolicy),
                Some(K::AlterNetworkPolicy),
                Some(K::DropNetworkPolicy),
            ),
            O::SessionPolicy => on(
                Some(K::CreateSessionPolicy),
                Some(K::AlterSessionPolicy),
                Some(K::DropSessionPolicy),
            ),
            O::PasswordPolicy => on(
                Some(K::CreatePasswordPolicy),
                Some(K::AlterPasswordPolicy),
                Some(K::DropPasswordPolicy),
            ),
            O::AggregationPolicy => on(
                Some(K::CreateAggregationPolicy),
                Some(K::AlterAggregationPolicy),
                Some(K::DropAggregationPolicy),
            ),
            O::ProjectionPolicy => on(
                Some(K::CreateProjectionPolicy),
                Some(K::AlterProjectionPolicy),
                Some(K::DropProjectionPolicy),
            ),
            O::JoinPolicy => on(
                Some(K::CreateJoinPolicy),
                Some(K::AlterJoinPolicy),
                Some(K::DropJoinPolicy),
            ),
            O::DataMetricFunction => on(
                Some(K::CreateDataMetricFunction),
                None,
                Some(K::DropDataMetricFunction),
            ),
            O::ReplicationGroup => on(
                Some(K::CreateReplicationGroup),
                Some(K::AlterReplicationGroup),
                Some(K::DropReplicationGroup),
            ),
            O::AuthenticationPolicy => on(
                Some(K::CreateAuthenticationPolicy),
                Some(K::AlterAuthenticationPolicy),
                Some(K::DropAuthenticationPolicy),
            ),
            O::PgExtension => on(
                Some(K::PgCreateExtension),
                Some(K::PgAlterExtension),
                Some(K::PgDropExtension),
            ),
            O::PgDomain => on(
                Some(K::PgCreateDomain),
                Some(K::PgAlterDomain),
                Some(K::PgDropDomain),
            ),
            O::PgType => on(
                Some(K::PgCreateType),
                Some(K::PgAlterType),
                Some(K::PgDropType),
            ),
            O::PgPublication => on(
                Some(K::PgCreatePublication),
                Some(K::PgAlterPublication),
                Some(K::PgDropPublication),
            ),
            O::PgSubscription => on(
                Some(K::PgCreateSubscription),
                Some(K::PgAlterSubscription),
                Some(K::PgDropSubscription),
            ),
            O::PgRule => on(
                Some(K::PgCreateRule),
                Some(K::PgAlterRule),
                Some(K::PgDropRule),
            ),
            O::BqModel => on(
                Some(K::BqCreateModel),
                Some(K::BqAlterModel),
                Some(K::BqDropModel),
            ),
            O::Catalog => on(
                Some(K::CreateCatalog),
                Some(K::AlterCatalog),
                Some(K::DropCatalog),
            ),
            O::Volume => on(
                Some(K::CreateVolume),
                Some(K::AlterVolume),
                Some(K::DropVolume),
            ),
            O::ExternalLocation => on(
                Some(K::CreateExternalLocation),
                Some(K::AlterExternalLocation),
                Some(K::DropExternalLocation),
            ),
            O::StorageCredential => on(
                Some(K::CreateStorageCredential),
                Some(K::AlterStorageCredential),
                Some(K::DropStorageCredential),
            ),
            O::Datashare => on(Some(K::CreateDatashare), Some(K::AlterDatashare), None),
            O::Index => on(
                Some(K::CreateIndex),
                Some(K::AlterIndex),
                Some(K::PgDropIndex),
            ),
            O::Statistics => on(
                Some(K::CreateStatistics),
                Some(K::AlterStatistics),
                Some(K::DropStatistics),
            ),
            O::Group => on(Some(K::CreateGroup), Some(K::AlterGroup), None),
            O::ExternalSchema => on(Some(K::CreateExternalSchema), None, None),
            O::FailoverGroup => on(
                Some(K::CreateFailoverGroup),
                Some(K::AlterFailoverGroup),
                Some(K::DropFailoverGroup),
            ),
            O::Synonym => on(Some(K::CreateSynonym), None, None),
            O::Listing => on(
                Some(K::CreateListing),
                Some(K::AlterListing),
                Some(K::DropListing),
            ),
            O::Notebook => on(
                Some(K::CreateNotebook),
                Some(K::AlterNotebook),
                Some(K::DropNotebook),
            ),
            O::CortexSearchService => on(
                Some(K::CreateCortexSearchService),
                Some(K::AlterCortexSearchService),
                Some(K::DropCortexSearchService),
            ),
            O::GitRepository => on(
                Some(K::CreateGitRepository),
                Some(K::AlterGitRepository),
                Some(K::DropGitRepository),
            ),
            O::ImageRepository => on(
                Some(K::CreateImageRepository),
                Some(K::AlterImageRepository),
                Some(K::DropImageRepository),
            ),
            O::McpServer => on(Some(K::CreateMcpServer), None, Some(K::DropMcpServer)),
            O::ExternalMcpServer => on(
                Some(K::CreateExternalMcpServer),
                None,
                Some(K::DropExternalMcpServer),
            ),
            O::Snapshot => on(
                Some(K::CreateSnapshot),
                Some(K::AlterSnapshot),
                Some(K::DropSnapshot),
            ),
            O::ClassInstance => on(Some(K::CreateClassInstance), None, None),
            O::Contact => on(
                Some(K::CreateContact),
                Some(K::AlterContact),
                Some(K::DropContact),
            ),
            O::Application => on(
                Some(K::CreateApplication),
                Some(K::AlterApplication),
                Some(K::DropApplication),
            ),
            O::ApplicationPackage => on(
                Some(K::CreateApplicationPackage),
                Some(K::AlterApplicationPackage),
                Some(K::DropApplicationPackage),
            ),
            O::ComputePool => on(
                Some(K::CreateComputePool),
                Some(K::AlterComputePool),
                Some(K::DropComputePool),
            ),
            O::Connection => on(
                Some(K::CreateConnection),
                Some(K::AlterConnection),
                Some(K::DropConnection),
            ),
            O::Service => on(
                Some(K::CreateService),
                Some(K::AlterService),
                Some(K::DropService),
            ),
            O::Streamlit => on(
                Some(K::CreateStreamlit),
                Some(K::AlterStreamlit),
                Some(K::DropStreamlit),
            ),
            O::SemanticView => on(
                Some(K::CreateSemanticView),
                Some(K::AlterSemanticView),
                Some(K::DropSemanticView),
            ),
            O::StoragePath
            | O::AccessPolicy
            | O::Session
            | O::ServiceCredential
            | O::Metastore
            | O::AnyFile
            | O::AnonymousFunction
            | O::Workspace
            | O::Agent
            | O::CortexExtension
            | O::Dataset
            | O::DbtProject
            | O::DcmProject
            | O::Experiment
            | O::Gateway
            | O::MaintenancePolicy
            | O::Model
            | O::ModelMonitor
            | O::PackagesPolicy
            | O::PrivacyPolicy
            | O::RestrictedSessionScope
            | O::SnapshotPolicy
            | O::SnapshotSet
            | O::StorageLifecyclePolicy
            | O::ApplicationService
            | O::ArtifactRepository
            | O::OrganizationProfile
            | O::ExternalVolume
            | O::Integration
            | O::Generic => on(None, None, None),
        }
    }
}

/// What a column's definition says of the column.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclaredColumn {
    /// The type, as written.
    pub data_type: Option<String>,
    /// Whether the column may be NULL; `None` where the definition leaves it
    /// to something not read, such as the type.
    pub nullable: Option<bool>,
}

/// Typed per-element ALTER-action identity carried on
/// [`DdlPlan::schema_mutations`].
///
/// Closed enum; adding a variant is a design action. The variants
/// here cover the ALTER actions whose downstream consumers need
/// element identity beyond a per-category boolean:
/// [`AstAlterTableActionKind::RenameTo`],
/// [`AstAlterTableActionKind::AddColumn`],
/// [`AstAlterTableActionKind::DropColumn`],
/// [`AstAlterTableActionKind::RenameColumn`] and a `CHANGE` that renames,
/// a column moved (`FIRST`, `AFTER col`), `SWAP WITH`, a column's `SET TAG`
/// / `UNSET TAG`, and every action whose effect on the columns is not read.
/// The actions read as keeping the columns carry no mutation; they are
/// represented at the IR layer only via their per-category aggregate
/// flags on [`super::table_plan::TableAlterFlags`].
///
/// [`AstAlterTableActionKind::RenameTo`]: crate::ast::AstAlterTableActionKind::RenameTo
/// [`AstAlterTableActionKind::AddColumn`]: crate::ast::AstAlterTableActionKind::AddColumn
/// [`AstAlterTableActionKind::DropColumn`]: crate::ast::AstAlterTableActionKind::DropColumn
/// [`AstAlterTableActionKind::RenameColumn`]: crate::ast::AstAlterTableActionKind::RenameColumn
#[derive(Debug, Clone)]
pub enum DdlSchemaMutation {
    /// `ALTER TABLE x RENAME TO y` — the table identity changes.
    /// `new_target` is the parsed `y` qualified name. `source` is the
    /// renamed table when it differs from the plan target (MySQL
    /// `RENAME TABLE` pairs 2+); `None` means the plan target renames.
    RenameTo {
        new_target: DdlTarget,
        source: Option<DdlTarget>,
    },
    /// `ALTER TABLE x ADD COLUMN col …` — column count grows, the column
    /// put where `placement` says. `column_name` is the un-normalized
    /// identifier text from the AST; normalization happens at consumer
    /// lookup time.
    AddColumn {
        column_name: String,
        placement: ColumnPlacement,
        /// `ADD COLUMN IF NOT EXISTS`: a column there is kept.
        if_not_exists: bool,
        /// Its type and whether it may be NULL, as its definition says.
        declared: DeclaredColumn,
    },
    /// `ALTER TABLE x DROP COLUMN col` — column count shrinks.
    /// `column_name` is the un-normalized identifier text from the
    /// AST; `if_exists`: `DROP COLUMN IF EXISTS`, a column not there drops
    /// nothing.
    DropColumn {
        column_name: String,
        if_exists: bool,
    },
    /// `ALTER TABLE x RENAME COLUMN from TO to` — a column's name
    /// changes. Both names are the un-normalized identifier text from
    /// the AST.
    RenameColumn { from: String, to: String },
    /// MySQL `MODIFY | CHANGE … FIRST | AFTER col`, `ALTER COLUMN col
    /// FIRST | AFTER other`: the column moves where `placement` says and is
    /// otherwise kept. `column_name` is the un-normalized identifier text,
    /// the new name of a column a `CHANGE` renames.
    PlaceColumn {
        column_name: String,
        placement: ColumnPlacement,
    },
    /// `ALTER TABLE x SWAP WITH other` — the two tables exchange
    /// contents, columns included.
    SwapWith { other: DdlTarget },
    /// `ALTER TABLE x {ALTER | MODIFY} [COLUMN] col SET TAG t = 'v', …` —
    /// the column carries each tag, with its value, in place of any tag
    /// of the same name. `column_name` is the un-normalized identifier
    /// text; each tag is as a catalog records one: its name's parts
    /// folded as the dialect folds a name, its value where it is a string.
    SetColumnTags {
        column_name: String,
        tags: Vec<crate::catalog::CatalogTag>,
    },
    /// `ALTER TABLE x {ALTER | MODIFY} [COLUMN] col UNSET TAG t, …` — the
    /// column carries no tag of each name, the parts a name omits
    /// agreeing with any. Each tag is named as in [`Self::SetColumnTags`],
    /// with no value.
    UnsetColumnTags {
        column_name: String,
        tags: Vec<crate::catalog::CatalogTag>,
    },
    /// `ALTER TABLE x ALTER COLUMN col [SET DATA] TYPE t`, T-SQL `ALTER
    /// COLUMN col t`, MySQL `MODIFY | CHANGE`: the column holds values of
    /// type `data_type`, written as a catalog records a type, from then on;
    /// `None` where the new type is not read. `column_name` is the
    /// un-normalized identifier text.
    SetColumnType {
        column_name: String,
        data_type: Option<String>,
    },
    /// An action whose effect on the table's columns is not read: one the
    /// parser keeps as written, or a column action whose names it could
    /// not read. The table's columns are not known to be complete after it.
    ColumnsUnread,
    /// An action that may put the values of one relation under another's
    /// name in a way the plan does not state: a partition switched,
    /// exchanged, attached or detached, a parent inherited, rows appended
    /// from another table, a relation moved to another schema, a schema or
    /// a database renamed or swapped, a view's query replaced, a column
    /// computed from others, or an action kept as written.
    NamesUnread,
}

impl DdlSchemaMutation {
    /// Whether the object, or the one it is swapped with, goes by another
    /// name after it.
    pub fn gives_another_name(&self) -> bool {
        match self {
            Self::RenameTo { .. } | Self::SwapWith { .. } => true,
            Self::AddColumn { .. }
            | Self::DropColumn { .. }
            | Self::RenameColumn { .. }
            | Self::PlaceColumn { .. }
            | Self::SetColumnTags { .. }
            | Self::UnsetColumnTags { .. }
            | Self::SetColumnType { .. }
            | Self::ColumnsUnread
            | Self::NamesUnread => false,
        }
    }
}

/// Where a column goes among a table's columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnPlacement {
    /// After every other column.
    Last,
    /// Before every other column.
    First,
    /// Directly after the column of this name, un-normalized.
    After(String),
}

/// Abstract verb performed by a DDL statement.
///
/// Closed enum — adding a variant is a design action, not a
/// drive-by PR. Variants are kept lean: similar verbs collapse
/// into one entry (e.g. `Configure` covers both `SET` and `USE`)
/// and only split when an emitter actually needs to discriminate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DdlAction {
    /// `CREATE …` — bring an object into existence.
    Create,
    /// `ALTER …` — modify an existing object's properties.
    Alter,
    /// `DROP …` — remove an object.
    Drop,
    /// `RENAME …` (when not folded into `ALTER`).
    Rename,
    /// `TRUNCATE …` — remove all rows without dropping the
    /// container.
    Truncate,
    /// `COMMENT ON …` — attach metadata.
    Comment,
    /// `REFRESH …` — recompute a materialized object.
    Refresh,
    /// `GRANT …` — confer privileges.
    Grant,
    /// `REVOKE …` / `DENY …` — withdraw privileges.
    Revoke,
    /// `EXEC` / `CALL` / `EXECUTE IMMEDIATE` — invoke procedural
    /// or dynamic code.
    Execute,
    /// `SET <option>` / `USE <database|schema|role>` — session or
    /// connection-state change.
    Configure,
    /// `SHOW` / `DESCRIBE` — read the definition or metadata of the
    /// target.
    Inspect,
    /// `REINDEX` — rebuild the target's indexes.
    Maintenance,
    /// `LOCK TABLE` — lock each table listed.
    Lock,
    /// Procedural control flow: `BEGIN .. END` blocks, `IF`,
    /// `WHILE`, `FOR`, `RETURN`, `RAISE` / `SIGNAL` / `RESIGNAL`.
    ControlFlow,
    /// Transaction boundary: `BEGIN TRANSACTION`, `COMMIT`,
    /// `ROLLBACK`, `SAVEPOINT`.
    Transaction,
    /// Bulk data-loading statements (`COPY`, `BULK INSERT`).
    BulkLoad,
    /// A statement that writes files from rows it reads (`COPY INTO
    /// <location>`, `UNLOAD`, `EXPORT DATA`, `COPY t TO`): it changes no
    /// relation; a target is the object it reads.
    Export,
    /// `BACKUP DATABASE` / `BACKUP LOG` — data-protection export.
    Backup,
    /// `RESTORE DATABASE` / `RESTORE LOG` — data-protection import.
    Restore,
}

impl DdlAction {
    /// Whether a statement of this action leaves its object no longer there.
    pub fn takes_away(self) -> bool {
        match self {
            Self::Drop => true,
            Self::Create
            | Self::Alter
            | Self::Rename
            | Self::Truncate
            | Self::Comment
            | Self::Refresh
            | Self::Grant
            | Self::Revoke
            | Self::Execute
            | Self::Configure
            | Self::Inspect
            | Self::Maintenance
            | Self::Lock
            | Self::ControlFlow
            | Self::Transaction
            | Self::BulkLoad
            | Self::Export
            | Self::Backup
            | Self::Restore => false,
        }
    }
}

/// Database-object target of a DDL statement.
///
/// Three-part identity (`db.schema.name`) plus the source span
/// of the name token(s). Components beyond `name` are populated
/// only when the statement spelled them out — qualifier inference
/// from session/env is a consumer concern. A target that names a
/// relation holds each component as written, quotes and case kept, as a
/// table a query reads is; any other target holds each folded.
#[derive(Debug, Clone)]
pub struct DdlTarget {
    /// Bare object name (last identifier component), as written.
    pub name: String,
    /// Schema component when present, as written.
    pub schema: Option<String>,
    /// Database component when present, as written.
    pub db: Option<String>,
    /// Source span of the (qualified) name in the original SQL.
    pub span: Span,
    /// Where the object the name names is found.
    pub scope: NameScope,
}

/// Where the object a name names is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NameScope {
    /// The catalog: a part the name leaves out is the session's database
    /// or schema.
    #[default]
    Catalog,
    /// The session itself: a T-SQL table variable (`@t`), in no database
    /// or schema.
    Session,
    /// A temporary table the dialect keeps in a namespace of its own
    /// (T-SQL `#t`, `##t` in `tempdb.dbo`), whatever database, user or
    /// schema is in force or written on the name.
    Temporary,
}

impl NameScope {
    /// The scope of a name of `kind`.
    pub(crate) fn of(kind: crate::ast::AstTableNameKind) -> Self {
        use crate::ast::AstTableNameKind;
        match kind {
            AstTableNameKind::LocalTemp | AstTableNameKind::GlobalTemp => NameScope::Temporary,
            AstTableNameKind::TableVariable => NameScope::Session,
            AstTableNameKind::Catalog
            | AstTableNameKind::Stage
            | AstTableNameKind::TableStage
            | AstTableNameKind::UserStage
            | AstTableNameKind::Rowset
            | AstTableNameKind::Templated
            | AstTableNameKind::Location
            | AstTableNameKind::StatementResult => NameScope::Catalog,
        }
    }

    /// Place a name of this scope, written with `db` and `schema` where it
    /// names them, under `session`: a catalog's name as
    /// [`crate::ir::SessionContext::place`] does; a temporary table in the
    /// dialect's namespace for them, over any part written; a table
    /// variable nowhere. The parts the name leaves to the session whose
    /// value the session does not know.
    pub fn place(
        self,
        session: &crate::ir::SessionContext,
        db: &mut Option<String>,
        schema: &mut Option<String>,
    ) -> Vec<crate::ir::SessionPart> {
        match self {
            NameScope::Catalog => {
                let unknown = session.unknown_left_out(db, schema);
                session.place(db, schema);
                unknown
            }
            NameScope::Session => Vec::new(),
            NameScope::Temporary => {
                if let Some((database, own)) = self.fixed_place() {
                    *db = Some(database.to_string());
                    *schema = Some(own.to_string());
                }
                Vec::new()
            }
        }
    }

    /// The database and schema a name of this scope is in whatever the
    /// session holds or the name writes: a temporary table's, the dialect's
    /// namespace for them; `None` where they are the name's or the
    /// session's.
    pub fn fixed_place(self) -> Option<(&'static str, &'static str)> {
        match self {
            NameScope::Temporary => {
                crate::ir::normalize::dialect_in_force().temporary_tables_namespace()
            }
            NameScope::Catalog | NameScope::Session => None,
        }
    }
}

/// What a CREATE does where its object exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CreateDisposition {
    /// Fails.
    #[default]
    Create,
    /// `IF NOT EXISTS`: does nothing.
    IfNotExists,
    /// `OR REPLACE`: replaces it.
    OrReplace,
    /// `OR ALTER`: alters it to the definition.
    OrAlter,
    /// `ALTER VIEW … AS`: the view exists, and the statement restates its
    /// definition.
    Alter,
    /// `OR REFRESH`: refreshes it.
    OrRefresh,
}

impl CreateDisposition {
    /// The disposition of a CREATE written with `or_clause` and, where
    /// `if_not_exists`, `IF NOT EXISTS`. A written OR clause decides: it is
    /// the destructive one where both are written.
    pub fn of(or_clause: Option<AstOrClause>, if_not_exists: bool) -> Self {
        match or_clause.map(|clause| clause.word) {
            Some(AstOrWord::Replace) => CreateDisposition::OrReplace,
            Some(AstOrWord::Alter) => CreateDisposition::OrAlter,
            Some(AstOrWord::Refresh) => CreateDisposition::OrRefresh,
            None if if_not_exists => CreateDisposition::IfNotExists,
            None => CreateDisposition::Create,
        }
    }

    /// `OR REPLACE`.
    pub fn or_replace(self) -> bool {
        match self {
            CreateDisposition::OrReplace => true,
            CreateDisposition::Create
            | CreateDisposition::IfNotExists
            | CreateDisposition::OrAlter
            | CreateDisposition::OrRefresh
            | CreateDisposition::Alter => false,
        }
    }

    /// `OR ALTER`.
    pub fn or_alter(self) -> bool {
        match self {
            CreateDisposition::OrAlter => true,
            CreateDisposition::Create
            | CreateDisposition::IfNotExists
            | CreateDisposition::OrReplace
            | CreateDisposition::OrRefresh
            | CreateDisposition::Alter => false,
        }
    }

    /// `OR REFRESH`.
    pub fn or_refresh(self) -> bool {
        match self {
            CreateDisposition::OrRefresh => true,
            CreateDisposition::Create
            | CreateDisposition::IfNotExists
            | CreateDisposition::OrReplace
            | CreateDisposition::OrAlter
            | CreateDisposition::Alter => false,
        }
    }

    /// `IF NOT EXISTS`.
    pub fn if_not_exists(self) -> bool {
        match self {
            CreateDisposition::IfNotExists => true,
            CreateDisposition::Create
            | CreateDisposition::OrReplace
            | CreateDisposition::OrAlter
            | CreateDisposition::OrRefresh
            | CreateDisposition::Alter => false,
        }
    }
}

/// Typed flag bag for DDL options.
///
/// All flags default to `false`. New flags are added inline as
/// statements need them; the flags surface here
/// is the typed alternative to a string-keyed property map.
#[derive(Debug, Clone, Default)]
pub struct DdlOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    /// `CREATE … IF NOT EXISTS` / `DROP … IF EXISTS`.
    pub if_exists: bool,
    /// `CREATE TEMPORARY …` / `CREATE TEMP …`.
    pub temporary: bool,
    /// Snowflake `VOLATILE`: temporary, written with its own keyword (also
    /// `temporary`).
    pub volatile: bool,
    /// `CREATE TRANSIENT …` (Snowflake).
    pub transient: bool,
    /// `CREATE … RECURSIVE` (PG / standard SQL).
    pub recursive: bool,
    /// `EXEC` invocation that takes a string literal/variable
    /// instead of a stored-proc name (dynamic SQL).
    pub dynamic_sql: bool,
    /// `DROP … CASCADE`. Populated by family lowerings that surface
    /// the discriminator on a typed AST node (e.g. `DROP DOMAIN x
    /// CASCADE`). Defaults to `false` for every other lowering path.
    pub cascade: bool,
    /// `DROP … RESTRICT` (the SQL default when neither CASCADE nor
    /// RESTRICT appears). Tracked separately from `!cascade` so the
    /// facts projection can distinguish "explicit RESTRICT" from
    /// "neither keyword present".
    pub restrict: bool,
    /// MySQL `LOAD DATA … REPLACE | IGNORE`: what becomes of a row loaded
    /// that meets a row held on a unique key.
    pub duplicates: Option<crate::ast::AstDuplicateRows>,
    /// Databricks `REFRESH … FULL`.
    pub full_refresh: bool,
    /// Databricks `LOAD DATA … OVERWRITE`.
    pub overwrite: bool,
    /// Snowflake `COPY GRANTS`: the replaced object's grants are kept.
    pub copy_grants: bool,
    /// Snowflake `COPY TAGS`, `COPY = (… TAGS …)`: its tags are kept.
    pub copy_tags: bool,
    /// Snowflake `COPY = (… COMMENTS …)`: its comments are kept.
    pub copy_comments: bool,
    /// Databricks `PRIVATE`: a pipeline's materialized view or streaming
    /// table kept out of the catalog.
    pub private: bool,
}

/// The settings a PostgreSQL base type is defined with (`CREATE TYPE t
/// (INPUT = t_in, OUTPUT = t_out)`), in order.
#[derive(Debug, Clone, PartialEq)]
pub struct IrTypeDefinition {
    pub(crate) properties: Vec<crate::ir::table_plan::IrTableProperty>,
}

/// Typed sibling carrier for `ALTER DOMAIN`. Lives on
/// [`DdlPlan::domain`]; `None` for every other AST kind. The action
/// list is a `Vec` for parallel-shape consistency with
/// [`crate::facts::ddl::SchemaFacts::actions`] /
/// [`crate::facts::ddl::CatalogFacts::actions`], even though
/// Postgres's `ALTER DOMAIN` grammar only permits one action per
/// statement (so the Vec has length 0 or 1 in practice).
#[derive(Debug, Clone, Default)]
pub struct IrDomainDetail {
    pub actions: Vec<IrDomainAlterAction>,
}

/// IR-side typed identity of a single `ALTER DOMAIN <action>` clause.
/// 1:1 mirror of [`crate::ast::AlterDomainAction`] variants; the
/// facts boundary in [`crate::facts::extract`] curates this 11-variant
/// enum down to the public 6-variant
/// [`crate::facts::ddl::DomainAlterAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrDomainAlterAction {
    SetDefault,
    DropDefault,
    SetNotNull,
    DropNotNull,
    AddConstraint,
    /// `DROP CONSTRAINT [IF EXISTS] name [RESTRICT | CASCADE]`. The
    /// `cascade` flag carries the per-action discriminator; the
    /// statement-level [`DdlOptions::cascade`] tracks `DROP DOMAIN x
    /// CASCADE`, which is a different SQL surface.
    DropConstraint {
        cascade: bool,
    },
    RenameConstraint,
    ValidateConstraint,
    OwnerTo,
    RenameTo,
    SetSchema,
}

/// Typed sibling carrier for `ALTER INDEX`. Lives on
/// [`DdlPlan::pg_index`]; `None` for every other AST kind. The
/// `action` is a single value, matching the Postgres grammar (one
/// sub-action per `ALTER INDEX` statement). Parallel-shape sibling of
/// [`IrDomainDetail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrIndexDetail {
    pub action: IrIndexAlterAction,
}

/// IR-side typed identity of a single `ALTER INDEX <action>` clause.
/// 1:1 mirror of [`crate::ast::AlterIndexSubAction`] variants plus the
/// top-level [`crate::ast::AlterIndexAction::AllInTablespace`] form;
/// the facts boundary in [`crate::facts::extract`] curates this
/// 8-variant enum down to the public 2-variant
/// [`crate::facts::ddl::IndexAlterAction`] (`RenameTo` + `Other`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrIndexAlterAction {
    /// `ALTER INDEX … RENAME TO …`. Drives PG-IDX-NAME-CHG.
    RenameTo,
    /// `ALTER INDEX … SET TABLESPACE …`.
    SetTablespace,
    /// `ALTER INDEX … ATTACH PARTITION …`.
    AttachPartition,
    /// `ALTER INDEX … [NO] DEPENDS ON EXTENSION …`.
    DependsOnExtension,
    /// `ALTER INDEX … SET (param = value [, …])`.
    SetParams,
    /// `ALTER INDEX … RESET (param [, …])`.
    ResetParams,
    /// `ALTER INDEX … ALTER [COLUMN] column SET STATISTICS integer`.
    AlterColumnStatistics,
    /// `ALTER INDEX ALL IN TABLESPACE name [OWNED BY role[, …]] SET
    /// TABLESPACE new_ts [NOWAIT]` — bulk tablespace move across all
    /// indexes in a source tablespace.
    AllInTablespace,
    /// T-SQL `ALTER INDEX … ON object REBUILD …`.
    Rebuild,
    /// T-SQL `ALTER INDEX … ON object REORGANIZE …`.
    Reorganize,
    /// T-SQL `ALTER INDEX … ON object DISABLE`.
    Disable,
    /// T-SQL `ALTER INDEX … ON object SET (…)`.
    SetOptions,
}

/// Typed sibling carrier for `ALTER TRIGGER`. Lives on
/// [`DdlPlan::pg_trigger`]; `None` for every other AST kind. The
/// `action` is a single value, matching the Postgres grammar (one
/// sub-action per `ALTER TRIGGER` statement). Parallel-shape sibling
/// of [`IrIndexDetail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrTriggerDetail {
    pub action: IrTriggerAlterAction,
    /// The table the trigger is on; `None` for an event trigger.
    pub table: Option<Span>,
    /// The principal `OWNER TO` names.
    pub new_owner: Option<Span>,
}

/// IR-side typed identity of a single `ALTER TRIGGER <action>` clause.
/// 1:1 mirror of [`crate::ast::PgAlterTriggerAction`] variants; the
/// facts boundary in [`crate::facts::extract`] curates this 2-variant
/// enum down to the public 2-variant
/// [`crate::facts::ddl::TriggerAlterAction`] (`RenameTo` + `Other`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrTriggerAlterAction {
    /// `ALTER TRIGGER … RENAME TO …`. Drives PG-TRIG-NAME-CHG.
    RenameTo,
    /// `ALTER TRIGGER … [NO] DEPENDS ON EXTENSION …`.
    DependsOnExtension,
    /// `ALTER EVENT TRIGGER … OWNER TO …`.
    OwnerTo,
}

/// Typed sibling carrier for `ALTER TABLE … {ENABLE|DISABLE}
/// TRIGGER …` and T-SQL `{ENABLE|DISABLE} TRIGGER … ON …`. Lives on
/// [`DdlPlan::pg_trigger_state`]; `None` for every other AST kind. Parallel-shape sibling of [`IrTriggerDetail`]
/// — different action vocabulary, different SQL surface.
#[derive(Debug, Clone)]
pub struct IrTriggerStateDetail {
    pub action: IrTriggerStateAction,
    pub triggers: IrTriggersNamed,
    /// What the triggers are on.
    pub on: IrTriggerOn,
}

/// The triggers an `ENABLE` or `DISABLE TRIGGER` takes.
#[derive(Debug, Clone)]
pub enum IrTriggersNamed {
    /// Each named, in the order written.
    Named(Vec<Span>),
    All,
    /// PostgreSQL's `USER`: all but those that check a constraint.
    User,
}

/// What a `DROP TRIGGER` names besides the triggers it drops
/// ([`DdlPlan::drop_trigger`]).
#[derive(Debug, Clone)]
pub struct IrDropTriggerDetail {
    /// What its `ON` names, where it writes one.
    pub on: Option<IrTriggerOn>,
}

/// What a trigger is on and when it runs, as the statement defining it says.
#[derive(Debug, Clone)]
pub struct IrTriggerDefinition {
    pub on: IrTriggerOn,
    /// When it runs against the statement that fires it; `None` for a
    /// PostgreSQL event trigger, whose event says so.
    pub timing: Option<crate::catalog::HookTiming>,
    /// The writes of its table it runs at.
    pub events: crate::catalog::WriteEvents,
    /// The events of a database's or the server's trigger, where each is
    /// named.
    pub named_events: Vec<Span>,
    /// The columns of `UPDATE OF`.
    pub update_columns: Vec<Span>,
    /// Whether it runs for each row, else once for each statement; `None`
    /// for one on no table.
    pub per_row: Option<bool>,
}

/// What a `DROP TRIGGER`'s `ON` names.
#[derive(Debug, Clone)]
pub enum IrTriggerOn {
    /// The table the trigger is on.
    Table(DdlTarget),
    /// `ON DATABASE`: a DDL trigger of the database the statement runs in.
    Database,
    /// `ON ALL SERVER`: a DDL or logon trigger of the server.
    Server,
}

/// What a statistics statement names besides the statistics object
/// ([`DdlPlan::statistics`]).
#[derive(Debug, Clone)]
pub struct IrStatisticsDetail {
    /// Each statistics object the statement names, in its order.
    pub objects: Vec<IrStatisticsObject>,
    /// The principal `OWNER TO` names.
    pub new_owner: Option<Span>,
}

/// One statistics object of a statement ([`IrStatisticsDetail`]).
#[derive(Debug, Clone)]
pub struct IrStatisticsObject {
    /// The statistics object, where it is named (PostgreSQL's `CREATE
    /// STATISTICS` may leave it unnamed).
    pub statistics: Option<DdlTarget>,
    /// The table or view it is on, where the statement names it.
    pub on: Option<DdlTarget>,
}

/// IR-side typed identity of a single `ALTER TABLE … TRIGGER state`
/// action. 1:1 mirror of
/// [`crate::ast::PgAlterTableTriggerStateAction`] variants; the facts
/// boundary in [`crate::facts::extract`] curates this 4-variant enum
/// down to the public 2-variant
/// [`crate::facts::ddl::TriggerStateAction`] (`Enable` + `Disable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrTriggerStateAction {
    /// `DISABLE TRIGGER`. Drives PG-TRIG-OFF.
    Disable,
    /// `ENABLE TRIGGER` — default firing.
    Enable,
    /// `ENABLE ALWAYS TRIGGER`.
    EnableAlways,
    /// `ENABLE REPLICA TRIGGER`.
    EnableReplica,
}

/// What a `CLONE` copies, and the point in time it copies it at.
#[derive(Debug, Clone)]
pub struct CloneOrigin {
    /// The source's name.
    pub source: Span,
    pub time_travel: Option<IrTimeTravel>,
}

/// A clone's `AT | BEFORE ( … )`, `TIMESTAMP AS OF …`, `VERSION AS OF …`
/// or `FOR SYSTEM_TIME AS OF …`.
#[derive(Debug, Clone)]
pub struct IrTimeTravel {
    pub position: Option<super::plan::TimePosition>,
    pub point: Option<super::plan::TimePoint>,
    pub range: Option<super::plan::TimeRange>,
    /// Each value's literal (`written_literal`), in the order written.
    pub literals: Vec<Option<(String, Span)>>,
}

impl CloneOrigin {
    /// The origin of a clone of the object `source` names, at `time_travel`.
    pub fn of(
        source: Span,
        time_travel: Option<&crate::ast::AstTimeTravelClause>,
        text: &str,
    ) -> Self {
        Self {
            source,
            time_travel: time_travel.map(|clause| time_travel_of(clause, text)),
        }
    }
}

/// A value written as one literal, or as a cast of one, decoded, and where
/// ([`crate::ast::AstExpr::literal_span`]). `None` for any other expression.
pub(crate) fn written_literal(expr: &crate::ast::AstExpr, text: &str) -> Option<(String, Span)> {
    let span = expr.literal_span()?;
    crate::ir::utils::slice_span(text, span).map(|written| {
        (
            crate::ir::span_extract::literal_value_or_name(written.trim()),
            span,
        )
    })
}

fn time_travel_of(clause: &crate::ast::AstTimeTravelClause, text: &str) -> IrTimeTravel {
    let form = time_travel_form(clause, text);
    IrTimeTravel {
        position: form.position,
        point: form.point,
        range: form.range,
        literals: form
            .values
            .into_iter()
            .map(|value| written_literal(value, text))
            .collect(),
    }
}

/// A time-travel clause's position, point, range and values, as written.
pub(crate) struct TimeTravelForm<'a> {
    pub(crate) position: Option<super::plan::TimePosition>,
    pub(crate) point: Option<super::plan::TimePoint>,
    pub(crate) range: Option<super::plan::TimeRange>,
    pub(crate) values: Vec<&'a crate::ast::AstExpr>,
    pub(crate) span: Span,
}

/// The form of a time-travel clause in any dialect's spelling.
pub(crate) fn time_travel_form<'a>(
    clause: &'a crate::ast::AstTimeTravelClause,
    text: &str,
) -> TimeTravelForm<'a> {
    use super::plan::{TimePoint, TimePosition, TimeRange};
    use crate::ast::{AstSystemTimeRange, AstTimeTravelClause as C, DatabricksTimeTravelKind};
    let at = |point: TimePoint, value: &'a crate::ast::AstExpr, span: Span| TimeTravelForm {
        position: Some(TimePosition::At),
        point: Some(point),
        range: None,
        values: vec![value],
        span,
    };
    match clause {
        C::SnowflakeAtBefore(at_before) => {
            at_before_form(&at_before.kind, at_before.is_before, at_before.span)
        }
        C::ForSystemTime(system_time) => {
            let period = |start: &'a crate::ast::AstExpr, end: &'a crate::ast::AstExpr| {
                (None, Some(TimePoint::Timestamp), vec![start, end])
            };
            let (range, (position, point, values)) = match &system_time.range {
                AstSystemTimeRange::AsOf(value) => (
                    TimeRange::AsOf,
                    (
                        Some(TimePosition::At),
                        Some(TimePoint::Timestamp),
                        vec![value.as_ref()],
                    ),
                ),
                AstSystemTimeRange::FromTo(start, end) => (TimeRange::FromTo, period(start, end)),
                AstSystemTimeRange::Between(start, end) => (TimeRange::Between, period(start, end)),
                AstSystemTimeRange::ContainedIn(start, end) => {
                    (TimeRange::ContainedIn, period(start, end))
                }
                AstSystemTimeRange::All => (TimeRange::All, (None, None, Vec::new())),
            };
            TimeTravelForm {
                position,
                point,
                range: Some(range),
                values,
                span: system_time.span,
            }
        }
        C::DatabricksAsOf(as_of) => {
            let point = match as_of.kind {
                DatabricksTimeTravelKind::Timestamp => TimePoint::Timestamp,
                DatabricksTimeTravelKind::Version => TimePoint::Version,
                // `table@v<n>` names a version; `table@<yyyyMMddHHmmssSSS>` a time.
                DatabricksTimeTravelKind::AtSign => {
                    match crate::ir::utils::slice_span(text, as_of.expr.span()) {
                        Some(written) if written.trim_start().starts_with(['v', 'V']) => {
                            TimePoint::Version
                        }
                        Some(_) | None => TimePoint::Timestamp,
                    }
                }
            };
            at(point, &as_of.expr, as_of.span)
        }
        C::AsOfTimestamp(as_of) => at(TimePoint::Timestamp, &as_of.expr, as_of.span),
    }
}

/// Snowflake `AT | BEFORE ( <point> => <value> )`, before where `before`;
/// also a `CHANGES` clause's `END ( … )`.
pub(crate) fn at_before_form(
    kind: &crate::ast::AstTimeTravelKind,
    before: bool,
    span: Span,
) -> TimeTravelForm<'_> {
    use super::plan::{TimePoint, TimePosition};
    use crate::ast::AstTimeTravelKind as K;
    let (point, value) = match kind {
        K::Timestamp(value) => (TimePoint::Timestamp, value),
        K::Offset(value) => (TimePoint::Offset, value),
        K::Statement(value) => (TimePoint::Statement, value),
        K::Stream(value) => (TimePoint::Stream, value),
        K::Version(value) => (TimePoint::Version, value),
        K::VersionTag(value) => (TimePoint::VersionTag, value),
        K::VersionRef(value) => (TimePoint::VersionRef, value),
    };
    TimeTravelForm {
        position: Some(if before {
            TimePosition::Before
        } else {
            TimePosition::At
        }),
        point: Some(point),
        range: None,
        values: vec![value],
        span,
    }
}
