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
    /// Each table a `TRUNCATE` truncates, in order: of a list, each table
    /// listed; else its target. Empty for every other table action.
    pub(crate) truncated: Vec<TableTarget>,
    pub node_id: NodeId,
    pub span: Span,
}

impl TablePlan {
    /// Each table the statement acts on: those a `TRUNCATE` truncates,
    /// else its target.
    pub(crate) fn tables(&self) -> &[TableTarget] {
        if self.truncated.is_empty() {
            self.target.as_slice()
        } else {
            &self.truncated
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
        | crate::ast::AstConstraintKind::ForeignKey { .. } => None,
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
}

/// The property `key_span` and `value` write.
pub(crate) fn table_property(
    source: &str,
    key_span: Span,
    value: Option<&crate::ast::AstExpr>,
    unset: bool,
) -> IrTableProperty {
    use crate::facts::ddl::{SettingValueKind, ValueKind};
    let written = source
        .get(key_span.start as usize..key_span.end as usize)
        .unwrap_or("");
    let key = written
        .trim_matches(|c| matches!(c, '\'' | '"' | '`'))
        .to_string();
    let value = value.map(|expr| {
        let span = expr.span();
        let raw = source
            .get(span.start as usize..span.end as usize)
            .unwrap_or("");
        let (shape, _, number) = crate::facts::extract::value_shape(expr, source);
        let boolean = matches!(
            expr,
            crate::ast::AstExpr::Literal {
                literal: crate::ast::AstLiteral::Boolean { .. },
                ..
            }
        );
        let (kind, text) = match (boolean, shape) {
            (true, _) => (SettingValueKind::Boolean, Some(raw.to_string())),
            (false, ValueKind::StringLiteral) => (
                SettingValueKind::String,
                Some(super::span_extract::literal_value_or_text(raw)),
            ),
            (false, ValueKind::Number) => (
                SettingValueKind::Number,
                number.map(|_| raw.trim().to_string()),
            ),
            (false, ValueKind::Null) => (SettingValueKind::Null, None),
            (false, ValueKind::Variable) => (SettingValueKind::Name, None),
            (false, ValueKind::Other) => (SettingValueKind::Other, None),
        };
        IrPropertyValue { kind, text, span }
    });
    IrTableProperty {
        key,
        key_span,
        unset,
        value,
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
/// `CREATE { ICEBERG | HYBRID | EVENT } TABLE` variant. Public-facts
/// mirror: `src/facts/ddl.rs::CreateTableKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrCreateTableKind {
    Iceberg,
    Hybrid,
    Event,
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
    /// Each named column the table declares, in order.
    pub(crate) columns: Vec<TableColumnIr>,
    /// The flow a Databricks streaming table's `FLOW` clause defines.
    pub(crate) flow: Option<super::flow_plan::FlowPlan>,
    /// The principal `ALTER TABLE … [SET] OWNER TO <principal>` makes the
    /// table's owner.
    pub(crate) new_owner: Option<super::privilege_plan::PrivilegeGrantee>,
}

/// A column a `CREATE TABLE` declares.
#[derive(Debug, Clone)]
pub(crate) struct TableColumnIr {
    pub(crate) name: Span,
    pub(crate) data_type: Option<Span>,
    pub(crate) not_null: bool,
    pub(crate) default: bool,
    pub(crate) generated: bool,
    pub(crate) identity: bool,
    /// The masking policy or mask function the column names.
    pub(crate) mask: Option<TableTarget>,
    /// The string of the column's `COMMENT`.
    pub(crate) comment: Option<Span>,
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
    /// Snowflake `TRANSIENT`: the table persists, without Fail-safe.
    pub transient: bool,
    /// Snowflake `CREATE PROCEDURE SCOPED { TEMP | TEMPORARY } TABLE …` — a
    /// table scoped to a single stored-procedure execution (also `temporary`).
    pub scoped: bool,
    pub if_exists: bool,
    pub cascade: bool,
    pub restrict: bool,
    /// Snowflake `COPY GRANTS`: the replaced table's grants are kept.
    pub copy_grants: bool,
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
    pub column_dropped: bool,
    pub not_null_dropped: bool,
    pub columns_replaced: bool,
    pub location_set: bool,
    /// Redshift `APPEND FROM source`: the table its rows are moved from.
    pub appended_from: Option<TableTarget>,
    pub renamed: bool,
    pub row_access_policy_added: bool,
    pub row_access_policy_removed: bool,
    pub masking_policy_added: bool,
    pub masking_policy_removed: bool,
    pub aggregation_policy_removed: bool,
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
    let physical = TablePhysicalAttrs {
        dist_style: s.dist_style.map(|d| match d {
            crate::ast::AstDistStyle::Even => IrDistStyle::Even,
            crate::ast::AstDistStyle::Key => IrDistStyle::Key,
            crate::ast::AstDistStyle::All => IrDistStyle::All,
            crate::ast::AstDistStyle::Auto => IrDistStyle::Auto,
        }),
        dist_key_present: s.dist_key_present,
        sort_key: s.sort_key.map(|k| match k {
            crate::ast::AstSortKeySpec::Compound => IrSortKeySpec::Compound,
            crate::ast::AstSortKeySpec::Interleaved => IrSortKeySpec::Interleaved,
        }),
        backup: s.backup.map(|b| match b {
            crate::ast::AstBackupMode::Yes => IrBackupMode::Yes,
            crate::ast::AstBackupMode::No => IrBackupMode::No,
        }),
    };
    TablePlan {
        clone_origin: s
            .clone_source
            .as_ref()
            .map(|clone| super::CloneOrigin::of(clone.span, s.time_travel.as_deref(), source)),
        action: TableAction::Create,
        object_kind: crate::facts::ObjectKind::Table,
        target: Some(target_from_name(source, &s.name)),
        options: TableOptions {
            disposition: CreateDisposition::of(s.or_clause, false),
            temporary: s.persistence == Some(crate::ast::AstTablePersistence::Temporary),
            transient: s.persistence == Some(crate::ast::AstTablePersistence::Transient),
            scoped: s.scoped_span.is_some(),
            if_exists: false,
            cascade: false,
            restrict: false,
            copy_grants: s.copy_grants_span.is_some(),
            private: s.private_span.is_some(),
        },
        // A column mask or a row filter declared with the table is
        // attached as an ALTER attaches one.
        alter_flags: TableAlterFlags {
            masking_policy_added: s
                .columns
                .iter()
                .any(|column| column.masking_policy.is_some() || column.dynamic_mask.is_some()),
            row_access_policy_added: s.row_filter_function.is_some()
                || s.row_access_policy.is_some(),
            ..TableAlterFlags::default()
        },
        actions: Vec::new(),
        clone,
        physical,
        kind: s.table_kind.map(|k| match k {
            crate::ast::AstTableKind::Iceberg => IrCreateTableKind::Iceberg,
            crate::ast::AstTableKind::Hybrid => IrCreateTableKind::Hybrid,
            crate::ast::AstTableKind::Event => IrCreateTableKind::Event,
        }),
        data_retention_days: s
            .data_retention_time_in_days_span
            .and_then(|sp| resolve_data_retention_days(source, sp)),
        renames: Vec::new(),
        properties: s
            .tblproperties
            .iter()
            .map(|entry| table_property(source, entry.key_span, entry.value.as_ref(), false))
            .collect(),
        source_options: s
            .source_options
            .iter()
            .map(|entry| table_property(source, entry.key_span, entry.value.as_ref(), false))
            .collect(),
        attrs: TableAttrs {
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
            columns: s
                .columns
                .iter()
                .filter_map(|column| {
                    Some(TableColumnIr {
                        name: column.name_span?,
                        data_type: column.data_type_span,
                        not_null: column.not_null,
                        default: column.default_expr_span.is_some(),
                        generated: column.virtual_expr_span.is_some(),
                        identity: column.identity_or_autoincrement_span.is_some(),
                        mask: column
                            .masking_policy
                            .as_ref()
                            .map(|policy| target_from_name(source, policy)),
                        comment: column.comment,
                    })
                })
                .collect(),
            flow: s.flow.as_ref().map(|flow| {
                super::flow_plan::lower_table_flow_to_flow_plan(
                    flow,
                    super::lower_ddl::target_from_name(&s.name, source),
                    CreateDisposition::of(s.or_clause, false),
                    s.node_id,
                    source,
                )
            }),
            new_owner: None,
        },
        expectations: s
            .constraints
            .iter()
            .filter_map(|constraint| expectation_of(constraint, source))
            .collect(),
        truncated: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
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
        action: TableAction::Alter,
        object_kind: match s.table_kind {
            crate::ast::AstAlteredTable::Table | crate::ast::AstAlteredTable::Streaming => {
                crate::facts::ObjectKind::Table
            }
            crate::ast::AstAlteredTable::External => crate::facts::ObjectKind::ExternalTable,
        },
        target: Some(target_from_name(source, &s.name)),
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary: false,
            transient: false,
            scoped: false,
            if_exists: s.if_exists_span.is_some(),
            cascade: false,
            restrict: false,
            copy_grants: false,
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
        truncated: Vec::new(),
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
        matches!(s.cascade_restrict_span, Some(span) if matches_keyword(source, span, "CASCADE"));
    let restrict =
        matches!(s.cascade_restrict_span, Some(span) if matches_keyword(source, span, "RESTRICT"));
    TablePlan {
        clone_origin: None,
        action: TableAction::Drop,
        object_kind: crate::facts::ObjectKind::Table,
        target,
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary,
            transient: false,
            scoped: false,
            if_exists: s.if_exists_span.is_some(),
            cascade,
            restrict,
            copy_grants: false,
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
        truncated: Vec::new(),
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
    let truncated = if s.tables.len() < 2 {
        target.iter().cloned().collect()
    } else {
        s.tables
            .iter()
            .map(|table| target_from_name(source, &table.name))
            .collect()
    };
    TablePlan {
        clone_origin: None,
        action: TableAction::Truncate,
        object_kind: crate::facts::ObjectKind::Table,
        target,
        options: TableOptions {
            disposition: CreateDisposition::Create,
            temporary: false,
            transient: false,
            scoped: false,
            if_exists: s.if_exists_span.is_some(),
            cascade: false,
            restrict: false,
            copy_grants: false,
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
        truncated,
        node_id: s.node_id,
        span: s.span,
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
        truncated: Vec::new(),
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
        truncated: Vec::new(),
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
            flags.column_added = true;
            flags.masking_policy_added |= columns.iter().any(|column| {
                column.masking_policy.is_some()
                    || column
                        .definition
                        .as_ref()
                        .is_some_and(|created| created.dynamic_mask.is_some())
            });
        }
        K::DropColumn { .. } => flags.column_dropped = true,
        K::RenameTo { .. } => flags.renamed = true,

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
            properties.extend(
                set.iter().map(|entry| {
                    table_property(source, entry.key_span, entry.value.as_ref(), false)
                }),
            );
        }
        K::UnsetTblProperties { keys, .. } => {
            actions.push(IrTableAlterAction::UnsetTblProperties);
            properties.extend(
                keys.iter()
                    .map(|key| table_property(source, *key, None, true)),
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
        K::SwapWith { .. } => actions.push(IrTableAlterAction::SwapWith),

        K::RenameColumn { .. }
        | K::ChangeColumn { .. }
        | K::AlterColumnList { .. }
        | K::AddConstraint { .. }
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
        | K::AddStorageLifecyclePolicy { .. }
        | K::DropStorageLifecyclePolicy { .. }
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
        | K::GovernanceSpan { .. }
        | K::Unknown { .. } => {}

        K::AlterColumn { nullability, .. } => match nullability {
            crate::ast::AstAlteredNullability::NotNullDropped
            | crate::ast::AstAlteredNullability::Redefined { not_null: false } => {
                flags.not_null_dropped = true
            }
            crate::ast::AstAlteredNullability::NotNullSet
            | crate::ast::AstAlteredNullability::Redefined { not_null: true }
            | crate::ast::AstAlteredNullability::Kept => {}
        },
        K::AlterColumnDropNotNull { .. } => flags.not_null_dropped = true,
        K::NamedAction {
            kind, name_span, ..
        } => match kind {
            crate::ast::AstNamedTableAction::ReplaceColumns => flags.columns_replaced = true,
            crate::ast::AstNamedTableAction::AppendFrom => {
                flags.appended_from = name_span.map(|span| target_from_span(source, span));
            }
            crate::ast::AstNamedTableAction::SetLocation => flags.location_set = true,
            crate::ast::AstNamedTableAction::RefreshFiles => {
                actions.push(IrTableAlterAction::RefreshFiles)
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
            | crate::ast::AstNamedTableAction::AddPrimaryKey
            | crate::ast::AstNamedTableAction::AddUnique
            | crate::ast::AstNamedTableAction::AddCheck
            | crate::ast::AstNamedTableAction::AddIndex
            | crate::ast::AstNamedTableAction::AddPartition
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
            | crate::ast::AstNamedTableAction::PartitionMaintenance
            | crate::ast::AstNamedTableAction::RuleState
            | crate::ast::AstNamedTableAction::SearchOptimization
            | crate::ast::AstNamedTableAction::DropUnique
            | crate::ast::AstNamedTableAction::ResetOptions
            | crate::ast::AstNamedTableAction::RowLevelSecurity
            | crate::ast::AstNamedTableAction::KeysState
            | crate::ast::AstNamedTableAction::DropFeature
            | crate::ast::AstNamedTableAction::PredictiveOptimization
            | crate::ast::AstNamedTableAction::RefreshSchedule => {}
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
        | AstTableNameKind::Rowset
        | AstTableNameKind::Templated => false,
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

fn matches_keyword(source: &str, span: Span, keyword: &str) -> bool {
    source
        .get(span.start as usize..span.end as usize)
        .map(|s| s.trim().eq_ignore_ascii_case(keyword))
        .unwrap_or(false)
}
