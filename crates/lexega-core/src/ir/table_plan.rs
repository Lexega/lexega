// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for `CREATE / ALTER / DROP TABLE`, `TRUNCATE`, and
//! the top-level `DROP ALL ROW ACCESS POLICIES <table>` statement.
//!
//! Sibling-tier fact analogous to [`super::DynamicTablePlan`] and
//! [`super::WarehousePlan`]: typed projection of the AST that
//! downstream `derive_facts_from_table_plan` folds into a public
//! `StatementFacts.ddl.table` carrier.
//!
//! The carrier collects per-action typed flags by walking
//! `AstAlterTable.actions`. Each flag corresponds 1:1 with a TBL-*
//! rule condition so YAML rules predicate against
//! the flag directly. The `Drop` variant projects from the generic
//! `AstStmt::Drop` of a table.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AstAlterTable, AstAlterTableActionKind, AstCreateTable, AstDrop, AstDropAllRowAccessPolicies,
    AstMysqlRenameTable, AstTruncate, NodeId,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct TablePlan {
    /// What a `CLONE` copies and when; `None` for anything else.
    pub clone_origin: Option<super::CloneOrigin>,
    /// The name of the table a `LIKE` copies the columns of; `None` for
    /// anything else.
    pub like_source: Option<Span>,
    pub action: TableAction,
    /// The kind of table the statement acts on: an external table for an
    /// `ALTER EXTERNAL TABLE`, a table for any other.
    pub object_kind: crate::facts::ObjectKind,
    pub target: Option<TableTarget>,
    pub options: TableOptions,
    pub alter_flags: TableAlterFlags,
    /// Typed list of `ALTER TABLE` action variants relevant to the
    /// DBX-TBL-* rule corpus, in source order. Empty for non-ALTER
    /// actions. Rules predicate via
    /// `ddl.table.actions: { exists: { kind: <variant> } }` — the
    /// substrate exposes which AST variants matched, not which
    /// rule's verdict fired. Narrower than [`TableAlterFlags`] today;
    /// new rules extend by adding variants here.
    pub(crate) actions: Vec<IrTableAlterAction>,
    /// `CREATE TABLE … {SHALLOW | DEEP} CLONE <source>` shape; `None`
    /// for non-clone CREATE and all other actions. Drives the
    /// DBX-TBL-CLONE-SHALLOW predicate via
    /// `ddl.table.clone.kind: shallow`.
    pub(crate) clone: Option<IrCloneShape>,
    /// Redshift `CREATE TABLE` physical-layout attributes
    /// (DISTSTYLE / DISTKEY / SORTKEY / BACKUP). Empty bag for
    /// non-CREATE actions.
    pub physical: TablePhysicalAttrs,
    /// Snowflake `CREATE { ICEBERG | HYBRID | EVENT } TABLE` variant;
    /// `None` for ordinary tables and all non-CREATE actions.
    pub(crate) kind: Option<IrCreateTableKind>,
    /// `DATA_RETENTION_TIME_IN_DAYS = <n>` resolved from the CREATE
    /// TABLE option clause or an `ALTER TABLE … SET` parameter clause.
    /// `None` when the parameter is absent or its value is not a plain
    /// integer. `Some(0)` means Time Travel is disabled for the table.
    /// Whether a value is dangerous is YAML policy, not recognition.
    pub data_retention_days: Option<i64>,
    /// `RENAME TABLE` pairs, in statement order. Empty for every other
    /// table action.
    pub renames: Vec<TableRenamePairIr>,
    /// The table properties the statement sets (`TBLPROPERTIES (…)`,
    /// `SET TBLPROPERTIES (…)`) or removes (`UNSET TBLPROPERTIES (…)`),
    /// in order.
    pub(crate) properties: Vec<IrTableProperty>,
    /// The pipeline expectations a `CREATE TABLE` declares, in order.
    pub(crate) expectations: Vec<IrExpectation>,
    /// The entries of a data source's `OPTIONS (…)` on `CREATE TABLE`.
    pub(crate) source_options: Vec<IrTableProperty>,
    /// What a `CREATE TABLE` declares, or an `ALTER TABLE` sets: comment,
    /// location, clustering, partitioning, columns.
    pub(crate) attrs: TableAttrs,
    /// Each table a `TRUNCATE` or a `DROP` of a list names, in order; of a
    /// `TRUNCATE` of one table, that one. Empty for every other statement.
    pub(crate) listed: Vec<TableTarget>,
    pub node_id: NodeId,
    pub span: Span,
}

impl TablePlan {
    /// Each table the statement acts on: those a `TRUNCATE` or a `DROP`
    /// lists, else its target.
    pub(crate) fn tables(&self) -> &[TableTarget] {
        if self.listed.is_empty() {
            self.target.as_slice()
        } else {
            &self.listed
        }
    }
}

/// A pipeline expectation: `CONSTRAINT <name> EXPECT (…) [ON VIOLATION …]`.
#[derive(Debug, Clone)]
pub(crate) struct IrExpectation {
    /// The name as written, without quotes.
    pub name: String,
    /// Where the name is written.
    pub name_span: Span,
    pub on_violation: crate::ast::AstExpectationAction,
    /// The condition in its parentheses, where it is one expression.
    pub condition: Option<crate::ast::AstExpr>,
    /// The constraint as written.
    pub span: Span,
}

/// The pipeline expectation `constraint` is, where it is one: a table's or
/// a materialized view's `CONSTRAINT <name> EXPECT (…)`.
pub(crate) fn expectation_of(
    constraint: &crate::ast::AstCreateTableConstraint,
    source: &str,
) -> Option<IrExpectation> {
    let details = constraint.details.as_ref()?;
    match &details.kind {
        crate::ast::AstConstraintKind::Expect {
            on_violation,
            condition,
        } => {
            let name = details.name?;
            Some(IrExpectation {
                name: source
                    .get(name.start as usize..name.end as usize)?
                    .trim_matches(|c| matches!(c, '`' | '"'))
                    .to_string(),
                name_span: name,
                on_violation: *on_violation,
                condition: condition.as_deref().cloned(),
                span: constraint.full_span,
            })
        }
        crate::ast::AstConstraintKind::PrimaryKey { .. }
        | crate::ast::AstConstraintKind::Unique { .. }
        | crate::ast::AstConstraintKind::ForeignKey { .. }
        | crate::ast::AstConstraintKind::Check { .. }
        | crate::ast::AstConstraintKind::Exclude { .. }
        | crate::ast::AstConstraintKind::NotNull { .. }
        | crate::ast::AstConstraintKind::Default { .. }
        | crate::ast::AstConstraintKind::Connection { .. } => None,
    }
}

/// A table property a statement sets or removes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct IrTableProperty {
    /// The key without its quotes.
    pub key: String,
    /// Where the key is written.
    pub key_span: Span,
    /// The statement removes the property.
    pub unset: bool,
    /// The value set, where the entry writes one expression for it.
    pub value: Option<IrPropertyValue>,
}

/// The value a table property is set to.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct IrPropertyValue {
    pub kind: crate::facts::ddl::SettingValueKind,
    /// The text of a string, a number or a bare `true` / `false`, as
    /// written, without a string's quotes.
    pub text: Option<String>,
    /// Where the value is written.
    pub span: Span,
    /// The length in hours of the interval literal the value is, where it
    /// is one and its length is fixed.
    pub hours: Option<f64>,
}

/// The property `key_span` and `value` write.
pub(crate) fn table_property(
    source: &str,
    key_span: Span,
    value: Option<&crate::ast::AstExpr>,
    value_span: Option<Span>,
    unset: bool,
) -> IrTableProperty {
    use crate::facts::ddl::SettingValueKind;
    let written = source
        .get(key_span.start as usize..key_span.end as usize)
        .unwrap_or("");
    let key = written
        .trim_matches(|c| matches!(c, '\'' | '"' | '`'))
        .to_string();
    let value = value.map(|expr| {
        let (kind, text, hours) = property_literal(source, expr);
        IrPropertyValue {
            kind,
            text,
            span: expr.span(),
            hours,
        }
    });
    // A value that is no one expression, as written.
    let value = value.or_else(|| {
        let span = value_span?;
        let raw = source.get(span.start as usize..span.end as usize)?;
        Some(IrPropertyValue {
            kind: SettingValueKind::Other,
            text: Some(raw.trim().to_string()),
            span,
            hours: None,
        })
    });
    IrTableProperty {
        key,
        key_span,
        unset,
        value,
    }
}

/// What `value`, a property's, writes: its kind; its text, a string's without
/// its quotes, any other literal's and a bare word's as written; the length in
/// hours of an interval, where it is fixed. No text for an expression, a bind
/// marker, and a string a template fills in.
fn property_literal(
    source: &str,
    value: &crate::ast::AstExpr,
) -> (
    crate::facts::ddl::SettingValueKind,
    Option<String>,
    Option<f64>,
) {
    use crate::ast::{AstLiteral, AstWritten};
    use crate::facts::ddl::SettingValueKind as Kind;
    let raw = |span: Span| {
        let written = crate::ir::utils::slice_span(source, span);
        written.map(|written| written.trim().to_string())
    };
    if value.typed_literal().is_some() {
        return (Kind::Other, raw(value.span()), None);
    }
    let literal = match value.written() {
        Some(AstWritten::Literal(literal)) => literal,
        Some(AstWritten::Name(name)) => return (Kind::Name, raw(name.span()), None),
        Some(AstWritten::Variable) => return (Kind::Name, None, None),
        None => return (Kind::Other, None, None),
    };
    let written = raw(literal.span());
    match literal {
        AstLiteral::String { .. } | AstLiteral::Adjacent { .. } => (
            Kind::String,
            super::span_extract::string_literal_text(literal, source),
            None,
        ),
        AstLiteral::Number { .. } => {
            let finite = |text: &String| text.parse::<f64>().is_ok_and(f64::is_finite);
            (Kind::Number, written.filter(finite), None)
        }
        AstLiteral::Money { .. } => (Kind::Number, None, None),
        AstLiteral::Boolean { .. } => (Kind::Boolean, written, None),
        AstLiteral::Null { .. } => (Kind::Null, None, None),
        AstLiteral::StringWithJinja { .. } => (Kind::Other, None, None),
        AstLiteral::Interval {
            value,
            leading,
            trailing,
            ..
        } => {
            let length =
                crate::facts::extract::interval_literal_value(source, *value, *leading, *trailing);
            let hours = length.as_ref().and_then(crate::facts::extract::hours_of);
            (Kind::Other, written, hours)
        }
    }
}

/// IR-internal closed enum of `ALTER TABLE` action variants exposed to
/// the rule corpus. Mirrors a narrow slice of
/// [`crate::ast::AstAlterTableActionKind`] — only variants that have a
/// rule today (or a plausibly-near-future one). Public-facts mirror:
/// `src/facts/ddl.rs::TableAlterAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrTableAlterAction {
    /// `ALTER TABLE … SET TBLPROPERTIES (…)`.
    SetTblProperties,
    /// `ALTER TABLE … UNSET TBLPROPERTIES (…)`.
    UnsetTblProperties,
    /// `ALTER TABLE … CLUSTER BY …` — including `CLUSTER BY NONE`.
    /// The `disabled` attribute names the SQL form (true ↔ NONE).
    ClusterBy { disabled: bool },
    /// `ALTER TABLE … SET JOIN POLICY <name> [FORCE]` — attaches (or
    /// replaces) a join policy on the table.
    SetJoinPolicy,
    /// `ALTER TABLE … SET AGGREGATION POLICY <name> [FORCE]` — attaches (or
    /// replaces) an aggregation (privacy) policy on the table.
    SetAggregationPolicy,
    /// `ALTER TABLE … ADD DATA METRIC FUNCTION <name> ON (<cols>)` —
    /// attaches a data-quality metric function to the table.
    AddDataMetricFunction,
    /// `ALTER TABLE … DROP DATA METRIC FUNCTION <name> ON (<cols>)` —
    /// detaches a data-quality metric function from the table.
    DropDataMetricFunction,
    /// PG `ALTER TABLE … [ENABLE|DISABLE|FORCE|NO FORCE] ROW LEVEL SECURITY`.
    RowLevelSecurity { mode: IrRowLevelSecurityMode },
    /// An external table's `REFRESH`.
    RefreshFiles,
    /// An interactive table's `REFRESH`.
    Refresh,
    /// An interactive table's `SUSPEND`.
    SuspendRefresh,
    /// An interactive table's `RESUME`.
    ResumeRefresh,
    /// An external table's `ADD FILES (…)`.
    AddFiles,
    /// An external table's `REMOVE FILES (…)`.
    RemoveFiles,
    /// `ALTER TABLE … SWAP WITH <other>` — exchanges the two tables'
    /// contents and metadata.
    SwapWith,
}

/// IR-internal mirror of [`crate::ast::AstRowLevelSecurityMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrRowLevelSecurityMode {
    Enable,
    Disable,
    Force,
    NoForce,
}

/// IR-internal mirror of [`crate::ast::CloneKind`] plus a `Standard`
/// arm for the Snowflake `CREATE TABLE x CLONE source` shape (no
/// `DEEP` / `SHALLOW` modifier). Public-facts mirror:
/// `src/facts/ddl.rs::CloneShape`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrCloneShape {
    Shallow,
    Deep,
    /// Snowflake / cross-dialect `CREATE TABLE x CLONE source` — no
    /// SHALLOW / DEEP prefix. Snowflake clones are zero-copy and
    /// share storage until modified. Drives INFO-TBL-CLONE.
    Standard,
}

/// IR-internal mirror of [`crate::ast::AstTableKind`] — the Snowflake
/// `CREATE { ICEBERG | HYBRID | EVENT | INTERACTIVE } TABLE` variant. Public-facts
/// mirror: `src/facts/ddl.rs::CreateTableKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrCreateTableKind {
    Iceberg,
    Hybrid,
    Event,
    Interactive,
    FileTable,
    Node,
    Edge,
}

/// IR-internal mirror of [`crate::ast::AstDistStyle`] (Redshift
/// `DISTSTYLE`). Public-facts mirror: `src/facts/ddl.rs::DistStyle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrDistStyle {
    Even,
    Key,
    All,
    Auto,
}

/// IR-internal mirror of [`crate::ast::AstSortKeySpec`] (Redshift
/// `SORTKEY` strategy). Public-facts mirror: `src/facts/ddl.rs::SortKeySpec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrSortKeySpec {
    Compound,
    Interleaved,
    Auto,
}

/// IR-internal mirror of [`crate::ast::AstBackupMode`] (Redshift
/// `BACKUP { YES | NO }`). Public-facts mirror: `src/facts/ddl.rs::BackupMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrBackupMode {
    Yes,
    No,
}

/// Redshift `CREATE TABLE` physical-layout attributes, projected to the
/// public `ddl.table.*` facts that the RS-* rule corpus composes. All
/// fields default to "absent" so non-CREATE table plans carry an empty
/// bag.
#[derive(Debug, Clone, Default)]
pub struct TablePhysicalAttrs {
    pub(crate) dist_style: Option<IrDistStyle>,
    pub(crate) dist_key_present: bool,
    pub(crate) sort_key: Option<IrSortKeySpec>,
    pub(crate) backup: Option<IrBackupMode>,
}

impl TablePhysicalAttrs {
    /// The storage keys a table or a materialized view writes.
    pub(crate) fn written(
        dist_style: Option<crate::ast::AstDistStyle>,
        dist_key_present: bool,
        sort_key: Option<crate::ast::AstSortKeySpec>,
        backup: Option<crate::ast::AstBackupMode>,
    ) -> Self {
        Self {
            dist_style: dist_style.map(|d| match d {
                crate::ast::AstDistStyle::Even => IrDistStyle::Even,
                crate::ast::AstDistStyle::Key => IrDistStyle::Key,
                crate::ast::AstDistStyle::All => IrDistStyle::All,
                crate::ast::AstDistStyle::Auto => IrDistStyle::Auto,
            }),
            dist_key_present,
            sort_key: sort_key.map(|k| match k {
                crate::ast::AstSortKeySpec::Compound => IrSortKeySpec::Compound,
                crate::ast::AstSortKeySpec::Interleaved => IrSortKeySpec::Interleaved,
                crate::ast::AstSortKeySpec::Auto => IrSortKeySpec::Auto,
            }),
            backup: backup.map(|b| match b {
                crate::ast::AstBackupMode::Yes => IrBackupMode::Yes,
                crate::ast::AstBackupMode::No => IrBackupMode::No,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableAction {
    /// `CREATE TABLE`
    Create,
    /// `ALTER TABLE`
    Alter,
    /// `DROP TABLE` — projected from the generic `AstStmt::Drop` of a
    /// table.
    Drop,
    /// `TRUNCATE TABLE`
    Truncate,
    /// MySQL `RENAME TABLE a TO b [, c TO d]` — every pair is carried
    /// in [`TablePlan::renames`]; the plan target is the first pair's
    /// source.
    Rename,
    /// Top-level `DROP ALL ROW ACCESS POLICIES <table>`. Distinct from
    /// the equivalent `ALTER TABLE` action (which surfaces as
    /// `Alter` + `alter_flags.row_access_policy_removed`).
    DropAllRowAccessPolicies,
}

/// One `RENAME TABLE <from> TO <to>` pair. Public-facts mirror:
/// `src/facts/ddl.rs::TableRenamePair`.
#[derive(Debug, Clone)]
pub struct TableRenamePairIr {
    pub from: TableTarget,
    pub to: TableTarget,
}

/// What a `CREATE TABLE` declares, or an `ALTER TABLE` sets, beyond its
/// flags.
#[derive(Debug, Clone, Default)]
pub(crate) struct TableAttrs {
    /// The string of `COMMENT '…'`.
    pub(crate) comment: Option<Span>,
    /// The string of `LOCATION '…'`.
    pub(crate) location: Option<Span>,
    /// The credential `LOCATION '…' WITH (CREDENTIAL <name>)` names.
    pub(crate) location_credential: Option<Span>,
    /// The name `USING` gives.
    pub(crate) data_source: Option<Span>,
    /// Each `CLUSTER BY` key.
    pub(crate) cluster_by: Vec<Span>,
    /// Each partition key.
    pub(crate) partition_by: Vec<Span>,
    /// The tables PostgreSQL's `INHERITS (…)` names.
    pub(crate) inherits: Vec<TableTarget>,
    /// The composite type PostgreSQL's `OF type` takes the columns of.
    pub(crate) of_type: Option<TableTarget>,
    /// The table `PARTITION OF` names, and the partition's bound.
    pub(crate) partition_of: Option<TableTarget>,
    pub(crate) partition_bound: Option<crate::ast::AstPartitionBound>,
    /// The `INCLUDING` / `EXCLUDING` options of the column list's `LIKE`.
    pub(crate) like_options: Vec<crate::ast::AstLikeOption>,
    /// The tables MySQL's `UNION = (…)` names.
    pub(crate) union_of: Vec<TableTarget>,
    /// What MySQL's partition clause writes after its keys.
    pub(crate) partition_layout: Option<crate::ast::AstPartitionLayout>,
    /// MySQL's `START TRANSACTION` before the query.
    pub(crate) start_transaction: bool,
    /// Each `PERIOD FOR name (start, end)` of the column list.
    pub(crate) periods: Vec<crate::ast::AstTablePeriod>,
    /// The table's name is a global temporary table's (T-SQL `##t`).
    pub(crate) global_temporary: bool,
    /// Databricks `REPLACE TABLE`, written without `CREATE OR`.
    pub(crate) replace_without_create: bool,
    /// `EXTERNAL` before `TABLE`.
    pub(crate) external: bool,
    /// Snowflake `READ ONLY` before `TABLE`.
    pub(crate) read_only: bool,
    /// Snowflake `USING TEMPLATE (query)`.
    pub(crate) from_template: bool,
    pub(crate) bucketing: Option<crate::ast::AstBucketing>,
    pub(crate) row_format: Option<crate::ast::AstRowFormat>,
    pub(crate) stored_as: Option<crate::ast::AstStoredAs>,
    /// Each named column the table declares, in order.
    pub(crate) columns: Vec<TableColumnIr>,
    /// The flow a Databricks streaming table's `FLOW` clause defines.
    pub(crate) flow: Option<super::flow_plan::FlowPlan>,
    /// The principal `ALTER TABLE … [SET] OWNER TO <principal>` makes the
    /// table's owner.
    pub(crate) new_owner: Option<super::privilege_plan::PrivilegeGrantee>,
    /// PostgreSQL `ON COMMIT …` of a temporary table.
    pub(crate) on_commit: Option<crate::ast::AstOnCommit>,
    /// `… AS query WITH NO DATA`: the table takes none of the query's rows.
    pub(crate) with_no_data: bool,
    /// The history table `SYSTEM_VERSIONING = ON (HISTORY_TABLE = …)` names.
    pub(crate) history_table: Option<TableTarget>,
    /// The period of its `HISTORY_RETENTION_PERIOD = …`.
    pub(crate) history_retention: Option<Span>,
    /// `REMOTE_DATA_ARCHIVE = ON (MIGRATION_STATE = OUTBOUND)`.
    pub(crate) rows_moved_remote: bool,
    /// `DATA_DELETION = ON (FILTER_COLUMN = c [, RETENTION_PERIOD = p])`:
    /// the column and the period.
    pub(crate) row_retention: Option<(Span, Option<Span>)>,
    /// A key's index option `IGNORE_DUP_KEY = ON`.
    pub(crate) ignore_duplicate_keys: bool,
    /// `DURABILITY = …`.
    pub(crate) durability: Option<crate::facts::ddl::TableDurability>,
    /// The policy `STORAGE LIFECYCLE POLICY name ON (…)` names.
    pub(crate) storage_lifecycle_policy: Option<TableTarget>,
    /// The constraints a `CREATE TABLE` declares, or an `ALTER TABLE`
    /// adds, in the order written; expectations are not among them.
    pub(crate) constraints: Vec<IrConstraint>,
    /// The policies, tags, contacts and options a `CREATE TABLE` declares.
    pub(crate) governance: GovernanceIr,
    /// The collation of Databricks' `DEFAULT COLLATION`.
    pub(crate) default_collation: Option<Span>,
}

/// A constraint a table declares, as read, with the column it is declared
/// on.
#[derive(Debug, Clone)]
pub(crate) struct IrConstraint {
    /// The column a column's own constraint is declared on.
    pub(crate) column: Option<Span>,
    pub(crate) details: crate::ast::AstConstraintDetails,
}

/// The constraints `columns` and `constraints` declare, in the order
/// written: a column's own, each with its column, and the table's. A
/// pipeline expectation is no constraint here.
pub(crate) fn declared_constraints(
    columns: &[crate::ast::AstCreateTableColumn],
    constraints: &[crate::ast::AstCreateTableConstraint],
) -> Vec<IrConstraint> {
    let own = columns.iter().flat_map(|column| {
        column.constraints.iter().map(|details| IrConstraint {
            column: column.name_span,
            details: details.clone(),
        })
    });
    let table = constraints
        .iter()
        .filter_map(|constraint| constraint.details.as_ref())
        .map(|details| IrConstraint {
            column: None,
            details: details.clone(),
        });
    let mut declared: Vec<IrConstraint> = own
        .chain(table)
        .filter(|constraint| !is_expectation(&constraint.details.kind))
        .collect();
    declared.sort_by_key(|constraint| constraint.details.span.start);
    declared
}

/// Whether `kind` is a pipeline expectation.
fn is_expectation(kind: &crate::ast::AstConstraintKind) -> bool {
    match kind {
        crate::ast::AstConstraintKind::Expect { .. } => true,
        crate::ast::AstConstraintKind::PrimaryKey { .. }
        | crate::ast::AstConstraintKind::Unique { .. }
        | crate::ast::AstConstraintKind::ForeignKey { .. }
        | crate::ast::AstConstraintKind::Check { .. }
        | crate::ast::AstConstraintKind::Exclude { .. }
        | crate::ast::AstConstraintKind::NotNull { .. }
        | crate::ast::AstConstraintKind::Default { .. }
        | crate::ast::AstConstraintKind::Connection { .. } => false,
    }
}

/// The entry of `entries` whose key is `key`.
fn option_entry<'e>(
    source: &str,
    entries: &'e [crate::ast::AstTableProperty],
    key: &str,
) -> Option<&'e crate::ast::AstTableProperty> {
    entries.iter().find(|entry| {
        crate::ir::utils::slice_span(source, entry.key_span)
            .is_some_and(|written| written.eq_ignore_ascii_case(key))
    })
}

/// Whether `entry`'s value is the word `word`.
fn option_value_is(source: &str, entry: &crate::ast::AstTableProperty, word: &str) -> bool {
    entry
        .value_span
        .and_then(|span| crate::ir::utils::slice_span(source, span))
        .is_some_and(|written| written.trim().eq_ignore_ascii_case(word))
}

/// The entries of `key`'s list where its switch is `ON` (`KEY = ON (…)`).
fn switched_on<'e>(
    source: &str,
    entries: &'e [crate::ast::AstTableProperty],
    key: &str,
) -> &'e [crate::ast::AstTableProperty] {
    option_entry(source, entries, key)
        .filter(|entry| {
            entry
                .switch
                .is_some_and(|switch| matches_keyword(source, switch, "ON"))
        })
        .map_or(&[], |entry| entry.options.as_slice())
}

/// A column a `CREATE TABLE` declares.
#[derive(Debug, Clone)]
pub(crate) struct TableColumnIr {
    pub(crate) name: Span,
    pub(crate) data_type: Option<Span>,
    /// The type as the type parser reads it, where it does.
    pub(crate) data_type_read: Option<crate::ast::AstDataType>,
    pub(crate) not_null: bool,
    /// A column of the table's primary key: declared `PRIMARY KEY`, or
    /// named by a table `PRIMARY KEY (…)`.
    pub(crate) primary_key: bool,
    pub(crate) default: bool,
    pub(crate) generated: bool,
    pub(crate) identity: bool,
    /// The masking policy or mask function the column names.
    pub(crate) mask: Option<TableTarget>,
    /// The string of the column's `COMMENT`.
    pub(crate) comment: Option<Span>,
    pub(crate) governance: ColumnGovernanceIr,
    /// The expression after `DEFAULT`, where it is one.
    pub(crate) default_value: Option<crate::ast::AstExpr>,
    /// The expression a generated or computed column is computed from.
    pub(crate) generation: Option<crate::ast::AstExpr>,
    /// The collation of its `COLLATE`.
    pub(crate) collation: Option<Span>,
    pub(crate) identity_generation: Option<crate::ast::AstIdentityGeneration>,
    pub(crate) identity_not_for_replication: bool,
    pub(crate) generated_period: Option<crate::ast::AstGeneratedPeriod>,
}

/// The policies, tags, masks and options a column is declared with, as
/// read.
#[derive(Debug, Clone, Default)]
pub(crate) struct ColumnGovernanceIr {
    /// What its masking policy or mask is given (`USING (…)`).
    pub(crate) mask_using: Vec<Span>,
    pub(crate) projection_policy: Option<crate::ast::AstObjectRef>,
    pub(crate) tags: Vec<crate::ast::AstTagRef>,
    /// Its `OPTIONS (…)` entries (BigQuery).
    pub(crate) options: Vec<crate::ast::AstTableProperty>,
    /// The function string of T-SQL's `MASKED WITH (FUNCTION = '…')`.
    pub(crate) masked_with: Option<Span>,
    /// The entries of T-SQL's `ENCRYPTED WITH (…)`.
    pub(crate) encryption: Vec<crate::ast::AstTableProperty>,
    pub(crate) hidden: bool,
}

/// The policies, tags, contacts and options an object is created with, as
/// read.
#[derive(Debug, Clone, Default)]
pub(crate) struct GovernanceIr {
    /// The row access policy or Databricks row filter, and its columns.
    pub(crate) row_access: Option<(crate::ast::AstObjectRef, Vec<Span>)>,
    /// The aggregation policy, and its `ENTITY KEY`.
    pub(crate) aggregation: Option<(crate::ast::AstObjectRef, Vec<Span>)>,
    /// The join policy, and its `ALLOWED JOIN KEYS`.
    pub(crate) join: Option<(crate::ast::AstObjectRef, Vec<Span>)>,
    pub(crate) tags: Vec<crate::ast::AstTagRef>,
    pub(crate) contacts: Vec<crate::ast::AstContact>,
    /// The options written `KEY = value` or in `OPTIONS (…)`.
    pub(crate) options: Vec<crate::ast::AstTableProperty>,
}

impl GovernanceIr {
    /// What `s` declares.
    pub(crate) fn of_table(s: &AstCreateTable) -> Self {
        let policy = |policy: &Option<crate::ast::AstObjectRef>, columns: &[Span]| {
            policy.clone().map(|policy| (policy, columns.to_vec()))
        };
        Self {
            row_access: policy(&s.row_access_policy, &s.row_access_policy_columns)
                .or_else(|| policy(&s.row_filter_function, &s.row_filter_columns)),
            aggregation: policy(&s.aggregation_policy, &s.aggregation_entity_key),
            join: policy(&s.join_policy, &s.join_allowed_keys),
            tags: s.tags.clone(),
            contacts: s.contacts.clone(),
            options: s.properties.clone(),
        }
    }

    /// What `v` declares.
    pub(crate) fn of_view(v: &crate::ast::AstCreateView) -> Self {
        let policy = |policy: &Option<crate::ast::AstObjectRef>, columns: &[Span]| {
            policy.clone().map(|policy| (policy, columns.to_vec()))
        };
        Self {
            row_access: policy(&v.row_access_policy, &v.row_access_policy_columns),
            aggregation: policy(&v.aggregation_policy, &v.aggregation_entity_key),
            join: policy(&v.join_policy, &v.join_allowed_keys),
            tags: v.tags.clone(),
            contacts: v.contacts.clone(),
            options: v.properties.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TableTarget {
    pub name: String,
    pub schema: Option<String>,
    pub db: Option<String>,
    pub span: Span,
    /// The name is a temporary table's (T-SQL `#t`, `##t`).
    pub temporary: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TableOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub temporary: bool,
    /// Snowflake `VOLATILE`: a temporary table written with its own keyword
    /// (also `temporary`).
    pub volatile: bool,
    /// Snowflake `TRANSIENT`: the table persists, without Fail-safe.
    pub transient: bool,
    /// PostgreSQL `UNLOGGED`: the table persists, its writes skip the
    /// write-ahead log.
    pub unlogged: bool,
    /// Snowflake `CREATE PROCEDURE SCOPED { TEMP | TEMPORARY } TABLE …` — a
    /// table scoped to a single stored-procedure execution (also `temporary`).
    pub scoped: bool,
    pub if_exists: bool,
    pub cascade: bool,
    pub restrict: bool,
    /// Snowflake `COPY GRANTS`: the replaced table's grants are kept.
    pub copy_grants: bool,
    /// Snowflake `COPY TAGS`, `COPY = (… TAGS …)`.
    pub copy_tags: bool,
    /// Snowflake `COPY = (… COMMENTS …)`.
    pub copy_comments: bool,
    /// Databricks `PRIVATE`: a pipeline's streaming table kept out of the
    /// catalog.
    pub private: bool,
}

/// Per-category typed flags collected from
/// [`AstAlterTableActionKind`]. Each flag is set when the action list
/// contains at least one matching variant. The flags are projected
/// 1:1 onto the public `TableFacts` typed slot.
#[derive(Debug, Clone, Default)]
pub struct TableAlterFlags {
    pub column_added: bool,
    /// The name of each column `ADD COLUMN` adds.
    pub added_columns: Vec<Span>,
    pub column_dropped: bool,
    /// The name of each column `DROP COLUMN` drops.
    pub dropped_columns: Vec<Span>,
    /// The names of each column renamed: before, after.
    pub renamed_columns: Vec<(Span, Span)>,
    pub not_null_dropped: bool,
    pub columns_replaced: bool,
    pub location_set: bool,
    /// `DROP FEATURE … TRUNCATE HISTORY`.
    pub history_truncated: bool,
    /// The string of each `LOCATION` the ALTER writes, quotes included: the
    /// path `SET LOCATION` moves files to, or one `ADD PARTITION` adds.
    pub locations: Vec<Span>,
    /// Redshift `APPEND FROM source`: the table its rows are moved from.
    pub appended_from: Option<TableTarget>,
    /// Each `ENABLE` or `DISABLE TRIGGER` among the actions, in order.
    pub trigger_states: Vec<crate::ir::ddl_plan::IrTriggerStateDetail>,
    pub renamed: bool,
    /// The name `RENAME TO` gives the table.
    pub renamed_to: Option<TableTarget>,
    /// The table `SWAP WITH` exchanges this one with.
    pub swapped_with: Option<TableTarget>,
    pub row_access_policy_added: bool,
    pub row_access_policy_removed: bool,
    pub masking_policy_added: bool,
    pub masking_policy_removed: bool,
    pub aggregation_policy_removed: bool,
    /// The privacy policy `ADD PRIVACY POLICY` puts on the table.
    pub privacy_policy_added: Option<TableTarget>,
    /// The one `DROP PRIVACY POLICY` takes off it.
    pub privacy_policy_dropped: Option<TableTarget>,
    pub storage_lifecycle_policy_removed: bool,
    pub tag_set: bool,
    pub tag_unset: bool,
}

/// Resolve the integer assigned to `DATA_RETENTION_TIME_IN_DAYS` inside
/// `span` — a CREATE-time option (`DATA_RETENTION_TIME_IN_DAYS = 0`) or a
/// `SET`/`SET PROPERTIES` clause that may carry several comma-separated
/// parameters. `None` when the parameter is absent or its value is not a
/// plain non-negative integer. Matches the parameter name on a word
/// boundary so `MIN_DATA_RETENTION_TIME_IN_DAYS` does not alias it.
/// Shared by the table, schema, and database plans (the single retention
/// value resolver) — see [`super::schema_plan`] and
/// [`super::database_plan`].
pub(crate) fn resolve_data_retention_days(source: &str, span: Span) -> Option<i64> {
    const KEY: &str = "DATA_RETENTION_TIME_IN_DAYS";
    let text = source.get(span.start as usize..span.end as usize)?;
    let upper = text.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = upper.get(from..).and_then(|s| s.find(KEY)) {
        let pos = from + rel;
        let boundary = pos == 0 || {
            let prev = bytes[pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        if boundary {
            if let Some(after) = text.get(pos + KEY.len()..) {
                if let Some(eq) = after.find('=') {
                    let rest = after.get(eq + 1..).map(str::trim_start).unwrap_or("");
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(n) = digits.parse::<i64>() {
                        return Some(n);
                    }
                }
            }
        }
        from = pos + KEY.len();
    }
    None
}

/// Lower a typed [`AstCreateTable`] into a [`TablePlan`].
pub fn lower_create_table_to_table_plan(s: &AstCreateTable, source: &str) -> TablePlan {
    let clone = match (s.clone_kind, s.clone_source_span) {
        (Some(ck), _) => Some(match ck {
            crate::ast::CloneKind::Shallow => IrCloneShape::Shallow,
            crate::ast::CloneKind::Deep => IrCloneShape::Deep,
        }),
        // Snowflake / cross-dialect `CREATE TABLE x CLONE source` —
        // no SHALLOW / DEEP modifier.
        (None, Some(_)) => Some(IrCloneShape::Standard),
        (None, None) => None,
    };
    // A column's own `DISTKEY` / `SORTKEY` keys the table by it; a column
    // sort key is a compound key of one column.
    let column_sort_key = s
        .columns
        .iter()
        .any(|column| column.sort_key_span.is_some())
        .then_some(crate::ast::AstSortKeySpec::Compound);
    let physical = TablePhysicalAttrs::written(
        s.dist_style,
        s.dist_key_present
            || s.columns
                .iter()
                .any(|column| column.dist_key_span.is_some()),
        s.sort_key.or(column_sort_key),
        s.backup,
    );
    TablePlan {
        // `LIKE source`, or the first `LIKE` item of the column list
        // (`CREATE TABLE t (LIKE s INCLUDING ALL)`).
        like_source: s
            .like_source
            .as_ref()
            .map(|like| like.span)
            .or_else(|| s.like_elements.first().map(|item| item.table.span)),
        clone_origin: s
            .clone_source
            .as_ref()
            .map(|clone| super::CloneOrigin::of(clone.span, s.time_travel.as_deref(), source)),
        action: TableAction::Create,
        object_kind: crate::facts::ObjectKind::Table,
        target: Some(target_from_name(source, &s.name)),
        options: TableOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
            temporary: s.persistence.is_some_and(|kind| kind.is_temporary()),
            volatile: s.persistence == Some(crate::ast::AstTablePersistence::Volatile),
            transient: s.persistence.is_some_and(|kind| kind.is_transient()),
            unlogged: s.persistence == Some(crate::ast::AstTablePersistence::Unlogged),
            scoped: s.scoped_span.is_some(),
            if_exists: false,
            cascade: false,
            restrict: false,
            copy_grants: s.copy_grants_span.is_some(),
            copy_tags: s.copy_tags_span.is_some()
                || s.copies.contains(&crate::ast::AstCopiedMetadata::Tags),
            copy_comments: s.copies.contains(&crate::ast::AstCopiedMetadata::Comments),
            private: s.private_span.is_some(),
        },
        // A column mask, a row filter or a tag declared with the table is
        // attached as an ALTER attaches one: BigQuery's column `OPTIONS
        // (data_policies = …)` is a mask, `data_governance_tags = …` tags.
        alter_flags: TableAlterFlags {
            masking_policy_added: s.columns.iter().any(|column| {
                column.masking_policy.is_some()
                    || column.projection_policy.is_some()
                    || column.dynamic_mask.is_some()
                    || column_option(source, column, "data_policies")
            }),
            row_access_policy_added: s.row_filter_function.is_some()
                || s.row_access_policy.is_some(),
            // BigQuery's table `OPTIONS (tags = …)` tags the table as a
            // `WITH TAG` does.
            tag_set: !s.tags.is_empty()
                || option_entry(source, &s.properties, "tags").is_some()
                || s.columns.iter().any(|column| {
                    !column.tags.is_empty() || column_option(source, column, "data_governance_tags")
                }),
            ..TableAlterFlags::default()
        },
        actions: Vec::new(),
        clone,
        physical,
        kind: s.table_kind.map(|k| match k {
            crate::ast::AstTableKind::Iceberg => IrCreateTableKind::Iceberg,
            crate::ast::AstTableKind::Hybrid => IrCreateTableKind::Hybrid,
            crate::ast::AstTableKind::Event => IrCreateTableKind::Event,
            crate::ast::AstTableKind::Interactive => IrCreateTableKind::Interactive,
            crate::ast::AstTableKind::FileTable => IrCreateTableKind::FileTable,
            crate::ast::AstTableKind::Node => IrCreateTableKind::Node,
            crate::ast::AstTableKind::Edge => IrCreateTableKind::Edge,
        }),
        data_retention_days: s
            .data_retention_time_in_days_span
            .and_then(|sp| resolve_data_retention_days(source, sp)),
        renames: Vec::new(),
        properties: s
            .tblproperties
            .iter()
            .chain(&s.properties)
            .map(|entry| {
                table_property(
                    source,
                    entry.key_span,
                    entry.value.as_ref(),
                    entry.value_span,
                    false,
                )
            })
            .collect(),
        source_options: s
            .source_options
            .iter()
            .map(|entry| {
                table_property(
                    source,
                    entry.key_span,
                    entry.value.as_ref(),
                    entry.value_span,
                    false,
                )
            })
            .collect(),
        attrs: TableAttrs {
            storage_lifecycle_policy: s
                .storage_lifecycle_policy
                .as_ref()
                .map(|policy| target_from_name(source, policy)),
            on_commit: s.on_commit,
            with_no_data: s.with_no_data,
            history_table: option_entry(
                source,
                switched_on(source, &s.properties, "SYSTEM_VERSIONING"),
                "HISTORY_TABLE",
            )
            .and_then(|entry| entry.value_span)
            .map(|span| target_from_span(source, span)),
            history_retention: option_entry(
                source,
                switched_on(source, &s.properties, "SYSTEM_VERSIONING"),
                "HISTORY_RETENTION_PERIOD",
            )
            .and_then(|entry| entry.value_span),
            rows_moved_remote: option_entry(
                source,
                switched_on(source, &s.properties, "REMOTE_DATA_ARCHIVE"),
                "MIGRATION_STATE",
            )
            .is_some_and(|entry| option_value_is(source, entry, "OUTBOUND")),
            row_retention: {
                let deletion = switched_on(source, &s.properties, "DATA_DELETION");
                option_entry(source, deletion, "FILTER_COLUMN")
                    .and_then(|entry| entry.value_span)
                    .map(|column| {
                        (
                            column,
                            option_entry(source, deletion, "RETENTION_PERIOD")
                                .and_then(|entry| entry.value_span),
                        )
                    })
            },
            ignore_duplicate_keys: s
                .constraints
                .iter()
                .map(|constraint| &constraint.key_options)
                .chain(s.columns.iter().map(|column| &column.key_options))
                .any(|options| {
                    option_entry(source, options, "IGNORE_DUP_KEY")
                        .is_some_and(|entry| option_value_is(source, entry, "ON"))
                }),
            durability: option_entry(source, &s.properties, "DURABILITY").and_then(|entry| {
                use crate::facts::ddl::TableDurability;
                [
                    ("SCHEMA_ONLY", TableDurability::SchemaOnly),
                    ("SCHEMA_AND_DATA", TableDurability::SchemaAndData),
                ]
                .into_iter()
                .find(|(word, _)| option_value_is(source, entry, word))
                .map(|(_, durability)| durability)
            }),
            comment: s.comment.and_then(|comment| comment.text),
            location: s.location,
            location_credential: s.location_credential,
            data_source: s.data_source,
            cluster_by: s
                .cluster_by_exprs
                .iter()
                .flatten()
                .map(|key| key.span())
                .collect(),
            partition_by: s.partition_keys.clone(),
            inherits: s
                .inherits
                .iter()
                .map(|parent| target_from_name(source, parent))
                .collect(),
            of_type: s
                .of_type
                .as_ref()
                .map(|name| target_from_name(source, name)),
            partition_of: s
                .partition_of
                .as_ref()
                .map(|parent| target_from_name(source, parent)),
            partition_bound: s.partition_bound.clone(),
            like_options: s
                .like_elements
                .first()
                .map(|item| item.options.clone())
                .unwrap_or_default(),
            union_of: s
                .union_of
                .iter()
                .map(|table| target_from_name(source, table))
                .collect(),
            partition_layout: s.partition_layout.clone(),
            start_transaction: s.start_transaction_span.is_some(),
            periods: s.periods.clone(),
            global_temporary: s.name.name_kind == crate::ast::AstTableNameKind::GlobalTemp,
            // `REPLACE TABLE`'s clause is its leading `REPLACE`, the
            // statement's keyword.
            replace_without_create: s
                .or_clause
                .as_ref()
                .is_some_and(|clause| clause.span == s.keyword_span),
            external: s.external_span.is_some(),
            read_only: s.read_only_span.is_some(),
            from_template: s.variant == crate::ast::AstCreateTableVariant::UsingTemplate,
            bucketing: s.bucketing.clone(),
            row_format: s.row_format.clone(),
            stored_as: s.stored_as.clone(),
            columns: s
                .columns
                .iter()
                .filter_map(|column| {
                    let name = column.name_span?;
                    Some(TableColumnIr {
                        name,
                        data_type: column.data_type_span,
                        data_type_read: column.data_type.clone(),
                        not_null: column.not_null || kept_not_null(s, column, name, source),
                        primary_key: column
                            .constraints
                            .iter()
                            .any(|own| own.kind.primary_key().is_some())
                            || table_key_names(s, name, source),
                        default: column.default_expr_span.is_some(),
                        generated: column.virtual_expr_span.is_some(),
                        identity: column.identity_or_autoincrement_span.is_some(),
                        mask: column
                            .masking_policy
                            .as_ref()
                            .map(|policy| target_from_name(source, policy)),
                        comment: column.comment,
                        governance: ColumnGovernanceIr {
                            mask_using: column.masking_policy_using.clone(),
                            projection_policy: column.projection_policy.clone(),
                            tags: column.tags.clone(),
                            options: column.options.clone(),
                            masked_with: column
                                .dynamic_mask
                                .as_ref()
                                .and_then(|mask| mask.function),
                            encryption: column.encryption.clone(),
                            hidden: column.hidden.is_some(),
                        },
                        default_value: column.default_expr.as_deref().cloned(),
                        generation: column.virtual_expr.as_deref().cloned(),
                        collation: column.collation,
                        identity_generation: column.identity_generation,
                        identity_not_for_replication: column.identity_not_for_replication,
                        generated_period: column.generated_period,
                    })
                })
                .collect(),
            flow: s.flow.as_ref().map(|flow| {
                super::flow_plan::lower_table_flow_to_flow_plan(
                    flow,
                    super::lower_ddl::target_from_name(&s.name, source),
                    CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                    s.node_id,
                    source,
                )
            }),
            new_owner: None,
            constraints: declared_constraints(&s.columns, &s.constraints),
            governance: GovernanceIr::of_table(s),
            default_collation: s.default_collation,
        },
        expectations: s
            .constraints
            .iter()
            .filter_map(|constraint| expectation_of(constraint, source))
            .collect(),
        listed: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Whether `column`'s `OPTIONS (…)` sets `key`.
fn column_option(source: &str, column: &crate::ast::AstCreateTableColumn, key: &str) -> bool {
    column.options.iter().any(|entry| {
        crate::ir::utils::slice_span(source, entry.key_span)
            .is_some_and(|written| written.eq_ignore_ascii_case(key))
    })
}

/// Whether a table `PRIMARY KEY (…)` of `s` names the column at `name`.
fn table_key_names(s: &AstCreateTable, name: Span, source: &str) -> bool {
    let details = s.constraints.iter().filter_map(|own| own.details.as_ref());
    let mut keys = details
        .filter_map(|details| details.kind.primary_key())
        .flatten();
    keys.any(|key| same_column(*key, name, source))
}

/// Whether a constraint of `s` or of its `column`, named at `name`, keeps the
/// column from holding NULL. A primary key's is the dialect's to say.
fn kept_not_null(
    s: &AstCreateTable,
    column: &crate::ast::AstCreateTableColumn,
    name: Span,
    source: &str,
) -> bool {
    let table = s.constraints.iter().filter_map(|own| own.details.as_ref());
    column
        .constraints
        .iter()
        .chain(table)
        .filter(|constraint| constraint.kind.primary_key().is_none())
        .flat_map(|constraint| super::lower_ddl::columns_kept_not_null(constraint, None))
        .any(|kept| same_column(kept, name, source))
}

/// Whether the names written at `a` and `b` name one column.
fn same_column(a: Span, b: Span, source: &str) -> bool {
    let key = |span| {
        crate::dialect::normalize_identifier_as(
            crate::ir::utils::slice_span(source, span).unwrap_or_default(),
            crate::dialect::NameKind::Column,
        )
    };
    key(a) == key(b)
}

/// Lower a typed [`AstAlterTable`] into a [`TablePlan`].
///
/// Walks every `action.kind` and sets the matching typed flags via an
/// exhaustive closed-enum classification (no `_ =>` arm).
pub fn lower_alter_table_to_table_plan(s: &AstAlterTable, source: &str) -> TablePlan {
    let mut flags = TableAlterFlags::default();
    let mut actions = Vec::new();
    let mut properties = Vec::new();
    let mut attrs = TableAttrs::default();
    for action in &s.actions {
        classify_alter_action(
            &action.kind,
            source,
            &mut flags,
            &mut actions,
            &mut properties,
            &mut attrs,
        );
    }
    if let Some(table) = crate::ir::lower_ddl::target_from(s.name.span, source) {
        flags.trigger_states = s
            .trigger_states()
            .map(|(action, target)| {
                crate::ir::lower_ddl::trigger_state_detail(action, target, table.clone())
            })
            .collect();
    }
    // `ALTER TABLE … SET DATA_RETENTION_TIME_IN_DAYS = <n>` sets the
    // value. A multi-parameter `SET a = …, b = …` splits its
    // comma-separated parameters across successive actions (only the
    // first rides the `Set` variant; the rest fall through to generic
    // action spans), so resolve from each action's own span rather than
    // a single carrier — position-independent, and precise because only
    // a retention parameter's text contains the key.
    let data_retention_days = s
        .actions
        .iter()
        .find_map(|action| resolve_data_retention_days(source, action.span));

    TablePlan {
        clone_origin: None,
        like_source: None,
        action: TableAction::Alter,
        object_kind: match s.table_kind {
            crate::ast::AstAlteredTable::Table
            | crate::ast::AstAlteredTable::Streaming
            | crate::ast::AstAlteredTable::Iceberg
            | crate::ast::AstAlteredTable::Interactive => crate::facts::ObjectKind::Table,
            crate::ast::AstAlteredTable::External => crate::facts::ObjectKind::ExternalTable,
        },
        target: Some(target_from_name(source, &s.name)),
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary: false,
            volatile: false,
            transient: false,
            unlogged: false,
            scoped: false,
            if_exists: s.if_exists_span.is_some(),
            cascade: false,
            restrict: false,
            copy_grants: false,
            copy_tags: false,
            copy_comments: false,
            private: false,
        },
        alter_flags: flags,
        actions,
        clone: None,
        physical: TablePhysicalAttrs::default(),
        kind: None,
        data_retention_days,
        renames: Vec::new(),
        properties,
        expectations: Vec::new(),
        source_options: Vec::new(),
        attrs,
        listed: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a generic `AstStmt::Drop` of a `TABLE`, or MySQL's `TEMPORARY
/// TABLE` where `temporary` says, into a [`TablePlan`].
pub fn lower_drop_table_to_table_plan(s: &AstDrop, temporary: bool, source: &str) -> TablePlan {
    let target = s
        .target_name
        .as_ref()
        .map(|name| target_from_name(source, name));
    let cascade =
        // Databricks' `FORCE` drops the table with what depends on it, as
        // `CASCADE` does.
        matches!(s.cascade_restrict_span, Some(span)
            if matches_keyword(source, span, "CASCADE") || matches_keyword(source, span, "FORCE"));
    let restrict =
        matches!(s.cascade_restrict_span, Some(span) if matches_keyword(source, span, "RESTRICT"));
    TablePlan {
        clone_origin: None,
        like_source: None,
        action: TableAction::Drop,
        object_kind: crate::facts::ObjectKind::Table,
        target,
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary,
            volatile: false,
            transient: false,
            unlogged: false,
            scoped: false,
            if_exists: s.if_exists_span.is_some(),
            cascade,
            restrict,
            copy_grants: false,
            copy_tags: false,
            copy_comments: false,
            private: false,
        },
        alter_flags: TableAlterFlags::default(),
        actions: Vec::new(),
        clone: None,
        physical: TablePhysicalAttrs::default(),
        kind: None,
        data_retention_days: None,
        renames: Vec::new(),
        properties: Vec::new(),
        expectations: Vec::new(),
        source_options: Vec::new(),
        attrs: TableAttrs::default(),
        listed: match s.targets.as_slice() {
            [] | [_] => Vec::new(),
            several => several
                .iter()
                .map(|dropped| target_from_name(source, &dropped.name))
                .collect(),
        },
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstTruncate`] into a [`TablePlan`]. Always
/// produces `TableAction::Truncate`.
pub fn lower_truncate_to_table_plan(s: &AstTruncate, source: &str) -> TablePlan {
    let target = s
        .target_table
        .as_ref()
        .map(|name| target_from_name(source, name));
    let listed = if s.tables.len() < 2 {
        target.iter().cloned().collect()
    } else {
        s.tables
            .iter()
            .map(|table| target_from_name(source, &table.name))
            .collect()
    };
    TablePlan {
        clone_origin: None,
        like_source: None,
        action: TableAction::Truncate,
        object_kind: crate::facts::ObjectKind::Table,
        target,
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary: false,
            volatile: false,
            transient: false,
            unlogged: false,
            scoped: false,
            if_exists: s.if_exists_span.is_some(),
            cascade: false,
            restrict: false,
            copy_grants: false,
            copy_tags: false,
            copy_comments: false,
            private: false,
        },
        alter_flags: TableAlterFlags::default(),
        actions: Vec::new(),
        clone: None,
        physical: TablePhysicalAttrs::default(),
        kind: None,
        data_retention_days: None,
        renames: Vec::new(),
        properties: Vec::new(),
        expectations: Vec::new(),
        source_options: Vec::new(),
        attrs: TableAttrs::default(),
        listed,
        node_id: s.node_id,
        span: s.span,
    }
}

/// The table a `SELECT … INTO new_table` makes (MSSQL, PostgreSQL), as a
/// [`TablePlan`] creating it: its name, and whether it is temporary
/// (`#t`, `##t`, `TEMP`).
pub fn lower_select_into_to_table_plan(
    into: &crate::ast::AstSelectIntoNewTable,
    node_id: crate::ast::NodeId,
    span: Span,
    source: &str,
) -> TablePlan {
    use crate::ast::AstSelectIntoTempKind as K;
    let temporary = match into.temp_kind {
        K::LocalTemp | K::GlobalTemp | K::Temp => true,
        K::None | K::Unlogged => false,
    };
    TablePlan {
        clone_origin: None,
        like_source: None,
        action: TableAction::Create,
        object_kind: crate::facts::ObjectKind::Table,
        target: Some(target_from_name(source, &into.name)),
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary,
            volatile: false,
            transient: false,
            unlogged: into.temp_kind == K::Unlogged,
            scoped: false,
            if_exists: false,
            cascade: false,
            restrict: false,
            copy_grants: false,
            copy_tags: false,
            copy_comments: false,
            private: false,
        },
        alter_flags: TableAlterFlags::default(),
        actions: Vec::new(),
        clone: None,
        physical: TablePhysicalAttrs::default(),
        kind: None,
        data_retention_days: None,
        renames: Vec::new(),
        properties: Vec::new(),
        expectations: Vec::new(),
        source_options: Vec::new(),
        attrs: TableAttrs::default(),
        listed: Vec::new(),
        node_id,
        span,
    }
}

/// Lower a typed [`AstDropAllRowAccessPolicies`] into a [`TablePlan`].
/// Always produces `TableAction::DropAllRowAccessPolicies`.
pub fn lower_drop_all_row_access_policies_to_table_plan(
    s: &AstDropAllRowAccessPolicies,
    source: &str,
) -> TablePlan {
    TablePlan {
        clone_origin: None,
        like_source: None,
        action: TableAction::DropAllRowAccessPolicies,
        object_kind: crate::facts::ObjectKind::Table,
        target: Some(target_from_span(source, s.table_name_span)),
        options: TableOptions::default(),
        alter_flags: TableAlterFlags::default(),
        actions: Vec::new(),
        clone: None,
        physical: TablePhysicalAttrs::default(),
        kind: None,
        data_retention_days: None,
        renames: Vec::new(),
        properties: Vec::new(),
        expectations: Vec::new(),
        source_options: Vec::new(),
        attrs: TableAttrs::default(),
        listed: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower MySQL `RENAME TABLE a TO b [, c TO d]` into a [`TablePlan`].
/// The plan target is the first pair's source; every pair is carried in
/// `renames` so multi-pair statements keep each rename attributed to its
/// own source table.
pub fn lower_mysql_rename_table_to_table_plan(s: &AstMysqlRenameTable, source: &str) -> TablePlan {
    let renames: Vec<TableRenamePairIr> = s
        .pairs
        .iter()
        .map(|p| TableRenamePairIr {
            from: target_from_span(source, p.from_name_span),
            to: target_from_span(source, p.to_name_span),
        })
        .collect();
    TablePlan {
        clone_origin: None,
        like_source: None,
        action: TableAction::Rename,
        object_kind: crate::facts::ObjectKind::Table,
        target: s
            .pairs
            .first()
            .map(|p| target_from_span(source, p.from_name_span)),
        options: TableOptions::default(),
        alter_flags: TableAlterFlags {
            renamed: true,
            ..TableAlterFlags::default()
        },
        actions: Vec::new(),
        clone: None,
        physical: TablePhysicalAttrs::default(),
        kind: None,
        data_retention_days: None,
        renames,
        properties: Vec::new(),
        expectations: Vec::new(),
        source_options: Vec::new(),
        attrs: TableAttrs::default(),
        listed: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Closed-enum classification of one `AstAlterTableActionKind` into
/// per-category flags. Every variant is matched explicitly — no
/// `_ =>` arm — so introducing a new `AstAlterTableActionKind` variant
/// produces a compile-time gap rather than a silent miss.
fn classify_alter_action(
    kind: &AstAlterTableActionKind,
    source: &str,
    flags: &mut TableAlterFlags,
    actions: &mut Vec<IrTableAlterAction>,
    properties: &mut Vec<IrTableProperty>,
    attrs: &mut TableAttrs,
) {
    use AstAlterTableActionKind as K;
    match kind {
        K::OwnerTo { owner } => {
            attrs.new_owner = Some(super::privilege_plan::unqualified_grantee(*owner));
        }
        // ───────────── Column shape ─────────────
        // A column added with a mask puts one on it.
        K::AddColumn { columns, .. } => {
            let created: Vec<crate::ast::AstCreateTableColumn> = columns
                .iter()
                .filter_map(|column| column.definition.as_deref().cloned())
                .collect();
            attrs
                .constraints
                .extend(declared_constraints(&created, &[]));
            flags.column_added = true;
            let names = columns.iter().filter_map(|column| column.name_span);
            flags.added_columns.extend(names);
            flags.masking_policy_added |= columns.iter().any(|column| {
                column.masking_policy.is_some()
                    || column
                        .definition
                        .as_ref()
                        .is_some_and(|created| created.dynamic_mask.is_some())
            });
        }
        K::DropColumn { columns, .. } => {
            flags.column_dropped = true;
            flags.dropped_columns.extend(columns);
        }
        K::RenameColumn {
            old_name_span,
            new_name_span,
            ..
        } => flags.renamed_columns.push((*old_name_span, *new_name_span)),
        // Redefined under its own name, a column is not renamed.
        K::ChangeColumn {
            old_name_span,
            new_name_span,
            ..
        } => {
            let name = |span: Span| {
                crate::dialect::normalize_identifier_as(
                    source
                        .get(span.start as usize..span.end as usize)
                        .unwrap_or(""),
                    crate::dialect::NameKind::Column,
                )
            };
            if name(*old_name_span) != name(*new_name_span) {
                flags.renamed_columns.push((*old_name_span, *new_name_span));
            }
        }
        K::RenameTo { new_name_span, .. } => {
            flags.renamed = true;
            flags.renamed_to = Some(target_from_span(source, *new_name_span));
        }

        // ───────────── Row Access Policy ─────────────
        // Snowflake `ADD ROW ACCESS POLICY` and Databricks `SET ROW
        // FILTER` both attach a row-access mechanism, so both flip
        // `row_access_policy_added`.
        K::AddRowAccessPolicy(_) | K::SetRowFilter { .. } => flags.row_access_policy_added = true,
        // Snowflake `DROP ROW ACCESS POLICY`, the inline ALTER TABLE
        // form of `DROP ALL ROW ACCESS POLICIES`, and Databricks
        // `DROP ROW FILTER` all detach a row-access mechanism.
        K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::DropRowFilter { .. } => flags.row_access_policy_removed = true,

        // ───────────── Column-level Masking / Projection ─────────────
        // Both masking-policy and projection-policy attachments share
        // one flag; Databricks `SET MASK` joins the same intent.
        K::SetColumnMaskingPolicy(_)
        | K::SetColumnMask { .. }
        | K::AddColumnMasked { .. }
        | K::SetColumnProjectionPolicy(_) => flags.masking_policy_added = true,
        K::UnsetColumnMaskingPolicy { .. }
        | K::DropColumnMask { .. }
        | K::UnsetColumnProjectionPolicy { .. } => flags.masking_policy_removed = true,

        // ───────────── Table-level Aggregation / Join Policy ─────────────
        // `UNSET AGGREGATION POLICY` and `UNSET JOIN POLICY` share
        // one flag: the YAML rule TBL-AGGPOL-RMV unions both
        // surfaces.
        K::UnsetAggregationPolicy { .. } | K::UnsetJoinPolicy { .. } => {
            flags.aggregation_policy_removed = true
        }

        // ───────────── Tags ─────────────
        K::SetTag { .. } | K::SetColumnTag { .. } => flags.tag_set = true,
        K::UnsetTag { .. } | K::UnsetColumnTag { .. } => flags.tag_unset = true,

        // ───────────── Databricks: TBLPROPERTIES + liquid clustering ─────────────
        // Surfaced as typed action variants so DBX-TBL-* rules compose
        // against `actions: { exists: { kind: <variant> } }` rather
        // than per-rule verdict flags.
        K::SetTblProperties {
            properties: set, ..
        } => {
            actions.push(IrTableAlterAction::SetTblProperties);
            properties.extend(set.iter().map(|entry| {
                table_property(
                    source,
                    entry.key_span,
                    entry.value.as_ref(),
                    entry.value_span,
                    false,
                )
            }));
        }
        K::UnsetTblProperties { keys, .. } => {
            actions.push(IrTableAlterAction::UnsetTblProperties);
            properties.extend(
                keys.iter()
                    .map(|key| table_property(source, *key, None, None, true)),
            );
        }
        K::ClusterBy { is_none, exprs, .. } => {
            attrs
                .cluster_by
                .extend(exprs.iter().flatten().map(|key| key.span()));
            actions.push(IrTableAlterAction::ClusterBy { disabled: *is_none })
        }
        K::SetJoinPolicy { .. } => actions.push(IrTableAlterAction::SetJoinPolicy),
        K::SetAggregationPolicy { .. } => actions.push(IrTableAlterAction::SetAggregationPolicy),
        K::AddDataMetricFunction { .. } => actions.push(IrTableAlterAction::AddDataMetricFunction),
        K::DropDataMetricFunction { .. } => {
            actions.push(IrTableAlterAction::DropDataMetricFunction)
        }
        K::RowLevelSecurity { mode, .. } => {
            use crate::ast::AstRowLevelSecurityMode as M;
            let ir_mode = match mode {
                M::Enable => IrRowLevelSecurityMode::Enable,
                M::Disable => IrRowLevelSecurityMode::Disable,
                M::Force => IrRowLevelSecurityMode::Force,
                M::NoForce => IrRowLevelSecurityMode::NoForce,
            };
            actions.push(IrTableAlterAction::RowLevelSecurity { mode: ir_mode })
        }

        // ───────────── Actions that do not map to any TBL-* rule ─────────────
        K::SwapWith {
            other_table_span, ..
        } => {
            actions.push(IrTableAlterAction::SwapWith);
            flags.swapped_with = Some(target_from_span(source, *other_table_span));
        }

        K::AddConstraint {
            details: Some(details),
            ..
        } => {
            if !is_expectation(&details.kind) {
                attrs.constraints.push(IrConstraint {
                    column: None,
                    details: details.clone(),
                });
            }
        }

        K::AlterColumnList { .. }
        | K::AddConstraint { details: None, .. }
        | K::DropConstraint { .. }
        | K::DropClusteringKey { .. }
        | K::SuspendRecluster { .. }
        | K::ResumeRecluster { .. }
        | K::Set { .. }
        | K::Unset { .. }
        | K::AddSearchOptimization { .. }
        | K::DropSearchOptimization { .. }
        | K::SetDataMetricSchedule { .. }
        | K::UnsetDataMetricSchedule { .. }
        | K::SetOptions { .. }
        | K::SetDefaultCollate { .. }
        | K::DropPrimaryKey { .. }
        | K::AlterColumnSetOptions { .. }
        | K::AlterColumnSetDataType { .. }
        | K::AlterColumnSetDefault { .. }
        | K::AlterColumnDropDefault { .. }
        | K::SetSchema { .. }
        | K::AttachPartition { .. }
        | K::DetachPartition { .. }
        | K::SwitchTo { .. }
        | K::TriggerState { .. }
        | K::GovernanceSpan { .. }
        | K::Unknown { .. } => {}

        K::AlterColumn { nullability, .. } => match nullability {
            crate::ast::AstAlteredNullability::NotNullDropped
            | crate::ast::AstAlteredNullability::Redefined {
                null_written: Some(true) | None,
            } => flags.not_null_dropped = true,
            crate::ast::AstAlteredNullability::NotNullSet
            | crate::ast::AstAlteredNullability::Redefined {
                null_written: Some(false),
            }
            | crate::ast::AstAlteredNullability::Kept => {}
        },
        K::AlterColumnDropNotNull { .. } => flags.not_null_dropped = true,
        K::AddStorageLifecyclePolicy {
            policy_name_span, ..
        } => {
            attrs.storage_lifecycle_policy = Some(target_from_span(source, *policy_name_span));
        }
        K::DropStorageLifecyclePolicy { .. } => flags.storage_lifecycle_policy_removed = true,
        K::NamedAction {
            kind,
            name_span,
            location_spans,
            ..
        } => match kind {
            crate::ast::AstNamedTableAction::ReplaceColumns => flags.columns_replaced = true,
            crate::ast::AstNamedTableAction::DropFeature { truncates_history } => {
                flags.history_truncated |= truncates_history;
            }
            crate::ast::AstNamedTableAction::AppendFrom => {
                flags.appended_from = name_span.map(|span| target_from_span(source, span));
            }
            crate::ast::AstNamedTableAction::AddPrivacyPolicy => {
                flags.privacy_policy_added = name_span.map(|span| target_from_span(source, span));
            }
            crate::ast::AstNamedTableAction::DropPrivacyPolicy => {
                flags.privacy_policy_dropped = name_span.map(|span| target_from_span(source, span));
            }
            crate::ast::AstNamedTableAction::SetLocation => {
                flags.location_set = true;
                flags.locations.extend(location_spans.iter().copied());
            }
            crate::ast::AstNamedTableAction::RefreshFiles => {
                actions.push(IrTableAlterAction::RefreshFiles)
            }
            crate::ast::AstNamedTableAction::Refresh => actions.push(IrTableAlterAction::Refresh),
            crate::ast::AstNamedTableAction::SuspendRefresh => {
                actions.push(IrTableAlterAction::SuspendRefresh)
            }
            crate::ast::AstNamedTableAction::ResumeRefresh => {
                actions.push(IrTableAlterAction::ResumeRefresh)
            }
            crate::ast::AstNamedTableAction::AddFiles => actions.push(IrTableAlterAction::AddFiles),
            crate::ast::AstNamedTableAction::RemoveFiles => {
                actions.push(IrTableAlterAction::RemoveFiles)
            }
            crate::ast::AstNamedTableAction::DropConstraint
            | crate::ast::AstNamedTableAction::DropIndex
            | crate::ast::AstNamedTableAction::DropForeignKey
            | crate::ast::AstNamedTableAction::DropCheck
            | crate::ast::AstNamedTableAction::DropPartition
            | crate::ast::AstNamedTableAction::DropPeriod
            | crate::ast::AstNamedTableAction::DropSystemVersioning
            | crate::ast::AstNamedTableAction::IdentifierFields
            | crate::ast::AstNamedTableAction::DropSnapshotName
            | crate::ast::AstNamedTableAction::AddPrimaryKey
            | crate::ast::AstNamedTableAction::AddUnique
            | crate::ast::AstNamedTableAction::AddCheck
            | crate::ast::AstNamedTableAction::AddIndex
            | crate::ast::AstNamedTableAction::AddPeriod
            | crate::ast::AstNamedTableAction::AddDefault
            | crate::ast::AstNamedTableAction::CheckConstraint
            | crate::ast::AstNamedTableAction::NocheckConstraint
            | crate::ast::AstNamedTableAction::EnableTrigger
            | crate::ast::AstNamedTableAction::DisableTrigger
            | crate::ast::AstNamedTableAction::ChangeTracking
            | crate::ast::AstNamedTableAction::FiletableNamespace
            | crate::ast::AstNamedTableAction::Rebuild
            | crate::ast::AstNamedTableAction::RenameIndex
            | crate::ast::AstNamedTableAction::RenameConstraint
            | crate::ast::AstNamedTableAction::AlterIndex
            | crate::ast::AstNamedTableAction::AlterConstraint
            | crate::ast::AstNamedTableAction::ValidateConstraint
            | crate::ast::AstNamedTableAction::TableOption
            | crate::ast::AstNamedTableAction::Inherit
            | crate::ast::AstNamedTableAction::NoInherit
            | crate::ast::AstNamedTableAction::ReplicaIdentity
            | crate::ast::AstNamedTableAction::Distribution
            | crate::ast::AstNamedTableAction::RuleState
            | crate::ast::AstNamedTableAction::SearchOptimization
            | crate::ast::AstNamedTableAction::DropUnique
            | crate::ast::AstNamedTableAction::ResetOptions
            | crate::ast::AstNamedTableAction::RowLevelSecurity
            | crate::ast::AstNamedTableAction::KeysState
            | crate::ast::AstNamedTableAction::PredictiveOptimization
            | crate::ast::AstNamedTableAction::RefreshSchedule => {}
            // A partition's files at the path its `LOCATION` writes.
            crate::ast::AstNamedTableAction::AddPartition
            | crate::ast::AstNamedTableAction::PartitionMaintenance => {
                flags.locations.extend(location_spans.iter().copied())
            }
        },
    }
}

/// Whether `name` is a T-SQL temporary table's (`#t`, `##t`), which the
/// session that made it holds.
pub fn names_a_temporary_table(name: &crate::ast::AstObjectRef) -> bool {
    use crate::ast::AstTableNameKind;
    match name.name_kind {
        AstTableNameKind::LocalTemp | AstTableNameKind::GlobalTemp => true,
        AstTableNameKind::Catalog
        | AstTableNameKind::TableVariable
        | AstTableNameKind::Stage
        | AstTableNameKind::TableStage
        | AstTableNameKind::UserStage
        | AstTableNameKind::Rowset
        | AstTableNameKind::Templated
        | AstTableNameKind::Location
        | AstTableNameKind::StatementResult => false,
    }
}

/// The target `name` names, each part as written; a name the parser did
/// not read as `[[db.]schema.]name` is read from its text.
pub(crate) fn target_from_name(source: &str, name: &crate::ast::AstObjectRef) -> TableTarget {
    let temporary = names_a_temporary_table(name);
    let Some((db, schema, table)) = crate::ir::utils::written_name_parts(source, name) else {
        return TableTarget {
            temporary,
            ..target_from_span(source, name.span)
        };
    };
    TableTarget {
        name: table,
        schema,
        db,
        span: name.span,
        temporary,
    }
}

pub(crate) fn target_from_span(source: &str, span: Span) -> TableTarget {
    let raw = source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
        .trim();
    let (db, schema, name) =
        crate::ir::utils::text_name_parts(raw).unwrap_or_else(|| (None, None, raw.to_string()));
    TableTarget {
        name,
        schema,
        db,
        span,
        temporary: false,
    }
}

pub(crate) fn matches_keyword(source: &str, span: Span, keyword: &str) -> bool {
    source
        .get(span.start as usize..span.end as usize)
        .map(|s| s.trim().eq_ignore_ascii_case(keyword))
        .unwrap_or(false)
}
