// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `CREATE TABLE`, `CREATE VIEW` and `CREATE DYNAMIC TABLE`, with columns,
//! constraints, partitions and table options.

use super::*;
use crate::lexer::Span;

/// The items of the column list a table's definition writes, by kind.
#[derive(Debug, Clone, Default)]
pub struct AstTableElements {
    pub columns: Vec<AstCreateTableColumn>,
    pub constraints: Vec<AstCreateTableConstraint>,
    /// The `LIKE table [INCLUDING …]` items, which are no columns.
    pub like_elements: Vec<AstTableLikeItem>,
    /// The `PERIOD FOR …` items, which are no columns.
    pub periods: Vec<AstTablePeriod>,
}

/// A table's column-list item `LIKE table [INCLUDING …]`.
#[derive(Debug, Clone)]
pub struct AstTableLikeItem {
    /// The table whose columns it copies.
    pub table: AstObjectRef,
    /// Its `INCLUDING` / `EXCLUDING` options, in order.
    pub options: Vec<AstLikeOption>,
    /// The whole item, `LIKE` through its last token.
    pub span: Span,
    /// The text after its last option.
    pub unread: Option<UnreadText>,
}

/// An `INCLUDING` or `EXCLUDING` option of a `LIKE` item: what it copies
/// of its source.
#[derive(Debug, Clone, Copy)]
pub struct AstLikeOption {
    /// `INCLUDING`; `false` for `EXCLUDING`.
    pub including: bool,
    /// The property: `DEFAULTS`, `IDENTITY`, `ALL`, …
    pub property: Span,
}

/// The bound of a PostgreSQL partition: which of its parent's rows it
/// holds.
#[derive(Debug, Clone)]
pub enum AstPartitionBound {
    /// `DEFAULT`: the rows no other partition holds.
    Default,
    /// `FOR VALUES IN (value, …)`.
    In(Vec<Span>),
    /// `FOR VALUES FROM (value, …) TO (value, …)`.
    Range { from: Vec<Span>, to: Vec<Span> },
    /// `FOR VALUES WITH (MODULUS m, REMAINDER r)`: the number of each.
    Hash {
        modulus: Option<Span>,
        remainder: Option<Span>,
    },
    /// MySQL's `VALUES LESS THAN (value, …)`, or `LESS THAN MAXVALUE`.
    LessThan(Vec<Span>),
}

/// What MySQL's partition clause writes after its keys.
#[derive(Debug, Clone, Default)]
pub struct AstPartitionLayout {
    /// The number of `PARTITIONS n`.
    pub count: Option<Span>,
    /// Each key of `SUBPARTITION BY …`, as written.
    pub subpartition_keys: Vec<Span>,
    /// The number of `SUBPARTITIONS n`.
    pub subpartition_count: Option<Span>,
    /// The partitions it defines, in order.
    pub partitions: Vec<AstPartitionDefinition>,
}

/// A partition a partition clause defines: `PARTITION p0 VALUES LESS THAN
/// (2026)`.
#[derive(Debug, Clone)]
pub struct AstPartitionDefinition {
    pub name: Span,
    /// Which rows it holds; absent where it writes no `VALUES`.
    pub bound: Option<AstPartitionBound>,
}

/// Databricks' `WITH METRICS LANGUAGE <name> AS <body>` of a metric view:
/// its body is a document (YAML) naming its source, dimensions and
/// measures, not a query.
#[derive(Debug, Clone, Copy)]
pub struct AstViewMetrics {
    /// `WITH METRICS`.
    pub with_metrics: Span,
    /// The name of `LANGUAGE <name>`.
    pub language: Option<Span>,
    /// The string after `AS`, where one is written.
    pub body: Option<Span>,
}

/// `FROM ARCHIVE OF name [[AS] alias] WHERE condition` of a Snowflake
/// `CREATE TABLE`.
#[derive(Debug, Clone)]
pub struct AstArchiveSource {
    pub node_id: crate::ast::NodeId,
    /// The table, under its alias.
    pub source: Box<AstTableRef>,
    pub condition: Box<AstExpr>,
    /// The clause, `FROM` through the condition.
    pub span: Span,
}

/// `CURRENT OF [GLOBAL] cursor` after an `UPDATE`'s or a `DELETE`'s
/// `WHERE`: the write is of the row the cursor is on.
#[derive(Debug, Clone, Copy)]
pub struct AstCurrentOf {
    /// T-SQL's `GLOBAL`.
    pub global: Option<Span>,
    /// The cursor's name (a T-SQL `@variable` included).
    pub cursor: Span,
    /// `CURRENT` through the cursor's name.
    pub span: Span,
}

/// A `PERIOD FOR name (start, end)` item of a table's column list.
#[derive(Debug, Clone)]
pub struct AstTablePeriod {
    /// The period's name (`SYSTEM_TIME`).
    pub name: Span,
    /// The column the period starts at and the one it ends at, where the
    /// parentheses hold two names.
    pub columns: Option<(Span, Span)>,
    /// The whole item, `PERIOD` through its last token.
    pub span: Span,
    /// The text after what is read.
    pub unread: Option<UnreadText>,
}

#[derive(Debug, Clone)]
pub struct AstCreateTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub keyword_span: Span,
    /// The `OR <word>` clause, where written; for Databricks `REPLACE TABLE`, the
    /// leading `REPLACE` with the same span as `keyword_span`.
    pub or_clause: Option<AstOrClause>,
    /// Span covering the `PROCEDURE SCOPED` prefix of a Snowflake
    /// procedure-scoped temporary table (`CREATE [OR REPLACE] PROCEDURE
    /// SCOPED { TEMP | TEMPORARY } TABLE …`). Emitted before `temp_kind_span`.
    /// `None` for ordinary tables. The `TEMP`/`TEMPORARY` keyword itself lands
    /// in `temp_kind_span` as usual, so a scoped table is also temporary.
    pub scoped_span: Option<Span>,
    /// Span of the modifiers between `CREATE [OR REPLACE]` and the table
    /// kind: `[ LOCAL | GLOBAL ] { TEMP | TEMPORARY | VOLATILE }`, `TRANSIENT`,
    /// and Databricks `[ STREAMING ] LIVE`. Text the formatter emits;
    /// [`Self::persistence`] says what the modifiers make the table.
    pub temp_kind_span: Option<Span>,
    /// How long the table lives, from its modifiers. `None` for a permanent
    /// table, which a Databricks `LIVE` or `STREAMING` table is.
    pub persistence: Option<AstTablePersistence>,
    /// Databricks `PRIVATE` before `STREAMING TABLE`: a streaming table only
    /// the pipeline that defines it reads, kept out of the catalog.
    pub private_span: Option<Span>,
    /// A Databricks streaming table's `FLOW` clause.
    pub flow: Option<AstTableFlow>,
    /// The kind of table: Snowflake's `ICEBERG` / `HYBRID` / `EVENT` between
    /// the temp modifier and `TABLE`, or T-SQL's `AS FILETABLE` / `AS NODE`
    /// / `AS EDGE` after the columns. `None` for ordinary tables.
    pub table_kind: Option<AstTableKind>,
    /// Span covering the `ICEBERG` / `HYBRID` / `EVENT` keyword (for
    /// byte-exact formatting). Set iff `table_kind` is one written before
    /// `TABLE`.
    pub table_kind_span: Option<Span>,
    pub table_keyword_span: Span,
    /// Span of `IF NOT EXISTS` before the name.
    pub if_not_exists_span: Option<Span>,
    /// The table's name, after any `IF NOT EXISTS`. Where the tokens
    /// before the column list or clause are not one name, a reference with
    /// no parts whose span covers them all.
    pub name: AstObjectRef,
    pub columns_span: Option<Span>,
    /// Span of the opening parenthesis for column definitions
    pub lparen_span: Option<Span>,
    /// Span of the closing parenthesis for column definitions
    pub rparen_span: Option<Span>,
    pub variant: AstCreateTableVariant,
    pub like_source_span: Option<Span>,
    pub clone_source_span: Option<Span>,
    /// The table `LIKE table` copies the columns of.
    pub like_source: Option<AstObjectRef>,
    /// The table `[DEEP | SHALLOW] CLONE table` clones.
    pub clone_source: Option<AstObjectRef>,
    /// The table BigQuery's `COPY table` copies.
    pub copy_source: Option<AstObjectRef>,
    /// The composite type PostgreSQL's `OF type` makes the table of: its
    /// columns are the type's.
    pub of_type: Option<AstObjectRef>,
    /// The parent `PARTITION OF parent` makes the table a partition of; its
    /// clause (through the `FOR VALUES …` bound or `DEFAULT`) is
    /// `partition_by_span`.
    pub partition_of: Option<AstObjectRef>,
    /// The bound of `PARTITION OF`: which of the parent's rows the table
    /// holds.
    pub partition_bound: Option<AstPartitionBound>,
    /// The tables PostgreSQL's `INHERITS (a, b)` names.
    pub inherits: Vec<AstObjectRef>,
    /// The tables MySQL's `UNION = (a, b)` names: the tables a `MERGE`
    /// table holds the rows of.
    pub union_of: Vec<AstObjectRef>,
    /// What MySQL's partition clause writes after its keys: the number of
    /// partitions, the subpartitioning and each partition it defines.
    pub partition_layout: Option<AstPartitionLayout>,
    /// MySQL's `START TRANSACTION` before the query.
    pub start_transaction_span: Option<Span>,
    /// Databricks / Hive `CLUSTERED BY (…) [SORTED BY (…)] INTO n BUCKETS`.
    pub bucketing: Option<AstBucketing>,
    /// Hive's `ROW FORMAT …`: how the table's files hold its rows.
    pub row_format: Option<AstRowFormat>,
    /// Hive's `STORED AS …` or `STORED BY …`: the table's file format.
    pub stored_as: Option<AstStoredAs>,
    /// `EXTERNAL` before `TABLE` (Databricks, Hive).
    pub external_span: Option<Span>,
    /// The column list's `LIKE table [INCLUDING …]` items, which are no
    /// columns.
    pub like_elements: Vec<AstTableLikeItem>,
    /// The column list's `PERIOD FOR name (start, end)` items (T-SQL
    /// `PERIOD FOR SYSTEM_TIME`), which are no columns.
    pub periods: Vec<AstTablePeriod>,
    /// Snowflake's `READ ONLY` before `TABLE`: a clone that refuses DML.
    pub read_only_span: Option<Span>,
    /// Snowflake's `FROM ARCHIVE OF`: the table whose archived rows fill the
    /// table, and the condition that chooses them.
    pub from_archive: Option<AstArchiveSource>,
    /// Databricks DEEP/SHALLOW clone kind
    pub clone_kind: Option<CloneKind>,
    /// Span for DEEP/SHALLOW keyword (Databricks)
    pub clone_kind_span: Option<Span>,
    /// Span for TBLPROPERTIES clause (Databricks)
    pub clone_tblproperties_span: Option<Span>,
    /// Span for LOCATION clause (Databricks)
    pub clone_location_span: Option<Span>,
    /// Span for TIMESTAMP AS OF / VERSION AS OF clause (Databricks)
    pub clone_temporal_span: Option<Span>,
    /// The `AS` before the query. Absent where the statement holds no query
    /// or the query is written without it.
    pub as_span: Option<Span>,
    /// CTAS query: parsed SELECT or SetSelect statement, or unparsed span as fallback
    pub ctas_query: Option<Result<Box<AstStmt>, UnreadText>>,
    /// The query of Snowflake's `USING TEMPLATE (query)`, whose rows
    /// describe the table's columns; its text where it does not parse.
    pub template_query: Option<Result<Box<AstStmt>, UnreadText>>,
    /// PostgreSQL's `WITH [NO] DATA` after the query.
    pub with_data_clause_span: Option<Span>,
    /// That clause is `WITH NO DATA`: the table takes the query's columns
    /// and none of its rows.
    pub with_no_data: bool,
    /// PostgreSQL's `ON COMMIT { PRESERVE ROWS | DELETE ROWS | DROP }` of a
    /// temporary table.
    pub on_commit: Option<AstOnCommit>,
    /// The entries of the table's `TBLPROPERTIES (…)` clause, in order.
    pub tblproperties: Vec<AstTableProperty>,
    /// The entries of a data source's `OPTIONS (…)` (`USING jdbc OPTIONS
    /// (url '…', password '…')`), in order.
    pub source_options: Vec<AstTableProperty>,
    /// The table's other `key = value` options, in order: each option
    /// written `KEY = value` (Snowflake's `CHANGE_TRACKING = TRUE`), and the
    /// entries of an `OPTIONS (…)` written where no `USING` names a data
    /// source (BigQuery).
    pub properties: Vec<AstTableProperty>,
    /// MySQL's `IGNORE` or `REPLACE` before a `CREATE TABLE`'s query: what
    /// a row that duplicates a unique key does.
    pub duplicates: Option<AstDuplicateRows>,
    /// The table's `COMMENT [=] '…'` clause.
    pub comment: Option<AstTableComment>,
    /// The string of Databricks / Hive `LOCATION '…'`, a clone's
    /// included: where the table's files are.
    pub location: Option<Span>,
    /// The name of the storage credential Databricks' `LOCATION '…' WITH
    /// (CREDENTIAL <name>)` reads the location with.
    pub location_credential: Option<Span>,
    /// The name a table's `USING` gives: a Databricks data source
    /// (`USING DELTA`, `USING JDBC`) or a PostgreSQL table access method.
    pub data_source: Option<Span>,
    /// The keys of `PARTITIONED BY (…)` (each column's name) or `PARTITION
    /// BY …` (each expression), in order.
    pub partition_keys: Vec<Span>,
    pub time_travel: Option<Box<AstTimeTravelClause>>,
    pub table_options_span: Option<Span>,
    /// `CLUSTER BY …`, after the column list or, as Snowflake's `GET_DDL`
    /// writes it, before.
    pub cluster_by_span: Option<Span>,
    pub cluster_by_exprs: Option<Vec<AstExpr>>,
    /// Redshift `DISTSTYLE { EVEN | KEY | ALL | AUTO }` (typed value).
    pub dist_style: Option<AstDistStyle>,
    /// Redshift `DISTKEY (col)` clause present.
    pub dist_key_present: bool,
    /// Redshift `[COMPOUND | INTERLEAVED] SORTKEY (...)` strategy.
    pub sort_key: Option<AstSortKeySpec>,
    /// Redshift `BACKUP { YES | NO }` snapshot-inclusion mode.
    pub backup: Option<AstBackupMode>,
    pub partition_by_span: Option<Span>,
    pub copy_grants_span: Option<Span>,
    pub copy_tags_span: Option<Span>,
    pub change_tracking_span: Option<Span>,
    pub data_retention_time_in_days_span: Option<Span>,
    pub max_data_extension_time_in_days_span: Option<Span>,
    pub default_ddl_collation_span: Option<Span>,
    /// The `ROW ACCESS POLICY` clause written without `WITH`; Databricks'
    /// `ROW FILTER` clause written without it.
    pub row_access_policy_span: Option<Span>,
    /// The policy `ROW ACCESS POLICY name ON (…)` names, however it is written.
    pub row_access_policy: Option<AstObjectRef>,
    /// The columns of that policy's `ON (…)`.
    pub row_access_policy_columns: Vec<Span>,
    /// The `WITH AGGREGATION POLICY` clause or the `AGGREGATION POLICY` one.
    pub aggregation_policy_span: Option<Span>,
    /// The policy `AGGREGATION POLICY name` names.
    pub aggregation_policy: Option<AstObjectRef>,
    /// The `WITH JOIN POLICY` clause or the `JOIN POLICY` one.
    pub join_policy_span: Option<Span>,
    /// The policy `JOIN POLICY name` names.
    pub join_policy: Option<AstObjectRef>,
    /// The columns of the aggregation policy's `ENTITY KEY (…)`.
    pub aggregation_entity_key: Vec<Span>,
    /// The columns of the join policy's `ALLOWED JOIN KEYS (…)`.
    pub join_allowed_keys: Vec<Span>,
    /// Snowflake `WITH CONTACT (purpose = contact, …)`, in order.
    pub contacts: Vec<AstContact>,
    /// What `COPY TAGS` or `COPY = (…)` passes on from the object replaced
    /// or copied, in order.
    pub copies: Vec<AstCopiedMetadata>,
    /// The collation of Databricks' `DEFAULT COLLATION <collation>`.
    pub default_collation: Option<Span>,
    /// Databricks `[WITH] ROW FILTER function ON (…)`: the function.
    pub row_filter_function: Option<AstObjectRef>,
    /// The columns of the row filter's `ON (…)`.
    pub row_filter_columns: Vec<Span>,
    pub storage_lifecycle_policy_span: Option<Span>,
    /// The policy Snowflake's `STORAGE LIFECYCLE POLICY name ON (…)` names.
    pub storage_lifecycle_policy: Option<AstObjectRef>,
    /// The columns of its `ON (…)`.
    pub storage_lifecycle_columns: Vec<Span>,
    pub tag_span: Option<Span>,
    /// The tags of the WITH TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    pub enable_schema_evolution_span: Option<Span>,
    /// The `WITH ROW ACCESS POLICY` clause; Databricks' `WITH ROW FILTER`.
    pub with_row_access_policy_span: Option<Span>,
    /// The `WITH <option>` clause no other field holds (`WITH CONTACT = …`).
    pub with_contact_span: Option<Span>,
    /// `USING TEMPLATE (<query>)` and the options after it.
    pub using_template_span: Option<Span>,
    pub from_archive_span: Option<Span>,
    pub from_snapshot_set_span: Option<Span>,
    /// The table's columns: those its column list declares (or a typed
    /// table's or a partition's list, where no column list is written), then
    /// those a `PARTITIONED BY (name type …)` adds.
    pub columns: Vec<AstCreateTableColumn>,
    pub constraints: Vec<AstCreateTableConstraint>,
}

/// A table option `COMMENT [=] value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstTableComment {
    /// From `COMMENT` to the next table option's first word, or to the end
    /// of the options.
    pub span: Span,
    /// The value, where it is a string literal.
    pub text: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstCreateTableColumn {
    pub node_id: crate::ast::NodeId,
    pub full_span: Span,
    pub name_span: Option<Span>,
    pub type_span: Option<Span>,
    /// The type alone: `type_span` without a `MASK` or `PROJECTION POLICY`
    /// clause written in its run.
    pub data_type_span: Option<Span>,
    /// The type as the type parser reads it, where it reads a type that
    /// ends within `data_type_span`; `None` where no type is written or
    /// the parser reads none there.
    pub data_type: Option<AstDataType>,
    /// Redshift's column `DISTKEY`: the table is distributed by it.
    pub dist_key_span: Option<Span>,
    /// Redshift's column `SORTKEY`: the table is sorted by it.
    pub sort_key_span: Option<Span>,
    /// The entries of the column's `OPTIONS (…)` (BigQuery), in order.
    pub options: Vec<AstTableProperty>,
    pub collate_span: Option<Span>,
    pub not_null_span: Option<Span>,
    pub default_expr_span: Option<Span>,
    pub identity_or_autoincrement_span: Option<Span>,
    /// `GENERATED ALWAYS` / `GENERATED BY DEFAULT` prefix; includes the
    /// trailing `AS` when followed by `IDENTITY` (identity, not expression).
    pub generated_always_span: Option<Span>,
    /// Generated/virtual/computed column expression: `AS ( expr )` or
    /// MSSQL `AS expr` — span includes the `AS` keyword.
    pub virtual_expr_span: Option<Span>,
    /// Storage keyword after the expression: `VIRTUAL` | `STORED` | `PERSISTED`.
    pub storage_keyword_span: Option<Span>,
    pub inline_constraint_id: Option<crate::syntax::SyntaxInlineConstraintId>,
    /// The column's own constraints, in order, each of this column alone: a
    /// key's and a check's `columns` are empty, a foreign key's `columns`
    /// are empty and `references_columns` empty where no list is written.
    pub constraints: Vec<AstConstraintDetails>,
    /// The entries of the index options of the column's key (`PRIMARY KEY
    /// WITH (…)`).
    pub key_options: Vec<AstTableProperty>,
    /// T-SQL `HIDDEN` or MySQL `INVISIBLE`: `SELECT *` leaves the column out.
    pub hidden: Option<Span>,
    /// The collation of `COLLATE <collation>`, as written.
    pub collation: Option<Span>,
    /// `GENERATED ALWAYS AS IDENTITY` or `GENERATED BY DEFAULT AS IDENTITY`.
    pub identity_generation: Option<AstIdentityGeneration>,
    /// T-SQL `NOT FOR REPLICATION` after the column's identity.
    pub identity_not_for_replication: bool,
    /// T-SQL `GENERATED ALWAYS AS ROW START` and the like: the system time
    /// or ledger value the column holds.
    pub generated_period: Option<AstGeneratedPeriod>,
    /// The entries of T-SQL's `ENCRYPTED WITH (…)` (Always Encrypted).
    pub encryption: Vec<AstTableProperty>,
    /// Whether the column is declared `NOT NULL`, before or after its
    /// constraint.
    pub not_null: bool,
    pub masking_policy_span: Option<Span>,
    /// The policy a `[WITH] MASKING POLICY name` or Databricks `MASK name`
    /// clause names.
    pub masking_policy: Option<AstObjectRef>,
    /// The columns of the masking policy's `USING (…)` / `USING COLUMNS (…)`.
    pub masking_policy_using: Vec<Span>,
    /// The policy a `[WITH] PROJECTION POLICY name` clause names.
    pub projection_policy: Option<AstObjectRef>,
    /// SQL Server dynamic data masking: `MASKED WITH (FUNCTION = '…')`.
    pub dynamic_mask: Option<AstDynamicMask>,
    pub tag_span: Option<Span>,
    /// The tags of the column's WITH TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    pub comment_span: Option<Span>,
    /// The string of that `COMMENT`.
    pub comment: Option<Span>,
    /// The expression after `DEFAULT`, where its text is one.
    pub default_expr: Option<Box<AstExpr>>,
    /// The generated column's expression after `AS`, where its text is one.
    pub virtual_expr: Option<Box<AstExpr>>,
    /// The text after the column's type and options, up to the end of the
    /// column.
    pub unread: Option<UnreadText>,
}

impl AstCreateTableColumn {
    /// Returns the span for the argument tail that follows an
    /// IDENTITY or AUTOINCREMENT keyword within this column, if any.
    ///
    /// This is derived purely from existing spans:
    /// - If `identity_or_autoincrement_span` is present,
    ///   the tail (if non-empty) starts at its `end` and
    ///   extends through `full_span.end`.
    /// - If the computed tail would be empty or invalid,
    ///   `None` is returned.
    pub fn identity_arg_tail_span(&self) -> Option<Span> {
        let id_span = self.identity_or_autoincrement_span?;
        let start = id_span.end;
        let end = self.full_span.end;
        if start >= end {
            return None;
        }
        Some(Span { start, end })
    }
}

#[derive(Debug, Clone)]
pub struct AstCreateTableConstraint {
    pub node_id: crate::ast::NodeId,
    pub full_span: Span,
    /// Parsed constraint details. None if parsing fell back to span-only.
    pub details: Option<AstConstraintDetails>,
    /// Every expression the constraint holds (a `CHECK`'s condition, an
    /// `EXCLUDE`'s elements and predicate, a T-SQL `DEFAULT … FOR`'s value),
    /// where each is read; `None` where a part holding a literal is not.
    pub expressions: Option<Vec<AstExpr>>,
    /// The entries of a key's index options (`PRIMARY KEY (…) WITH (…)`).
    pub key_options: Vec<AstTableProperty>,
    /// The text after the constraint's or the index's syntax, up to the end
    /// of the item; all of it where it is not written as one.
    pub unread: Option<UnreadText>,
}

/// A constraint of a table, or of one of its columns, as written.
#[derive(Debug, Clone)]
pub struct AstConstraintDetails {
    pub node_id: crate::ast::NodeId,
    /// The name after `CONSTRAINT`, or the index name a MySQL key gives.
    pub name: Option<Span>,
    /// The type and specifics of the constraint
    pub kind: AstConstraintKind,
    /// The constraint's state and options, as written.
    pub state: AstConstraintState,
    /// From its `CONSTRAINT`, else its first word, to its last word.
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum AstConstraintKind {
    /// `PRIMARY KEY [(col1, col2, ...)]`
    PrimaryKey {
        columns: Vec<Span>,
        index: AstKeyIndex,
    },
    /// `UNIQUE [KEY | INDEX] [(col1, col2, ...)]`
    Unique {
        columns: Vec<Span>,
        index: AstKeyIndex,
    },
    /// `[FOREIGN KEY (col1, ...)] REFERENCES ref_table [(ref_col1, ...)]`
    ForeignKey {
        columns: Vec<Span>,
        references_table: AstObjectRef,
        references_columns: Vec<Span>,
        /// `MATCH { FULL | PARTIAL | SIMPLE }`.
        match_kind: Option<AstForeignKeyMatch>,
        /// `ON DELETE action`.
        on_delete: Option<AstReferentialAction>,
        /// `ON UPDATE action`.
        on_update: Option<AstReferentialAction>,
    },
    /// `CHECK [NOT FOR REPLICATION] (condition)`
    Check {
        /// The condition, where the text in its parentheses is one
        /// expression.
        condition: Option<Box<AstExpr>>,
    },
    /// PostgreSQL `EXCLUDE [USING method] (element WITH operator, …)
    /// [WHERE (predicate)]`
    Exclude {
        /// The index method `USING` names.
        method: Option<Span>,
        elements: Vec<AstExclusionElement>,
        /// The predicate of its `WHERE`, where one is written.
        predicate: Option<Box<AstExpr>>,
    },
    /// A named column's `NOT NULL`, or the table constraint `NOT NULL
    /// column`.
    NotNull {
        /// The column the table constraint names.
        column: Option<Span>,
    },
    /// A named column `DEFAULT value`, or T-SQL's table constraint
    /// `DEFAULT value FOR column`.
    Default {
        /// The value, where its text is one expression.
        value: Option<Box<AstExpr>>,
        /// The column the table constraint names.
        column: Option<Span>,
    },
    /// T-SQL's edge constraint `CONNECTION (node TO node, …) [ON DELETE
    /// …]`.
    Connection {
        edges: Vec<AstConnectionEdge>,
        on_delete: Option<AstReferentialAction>,
    },
    /// Databricks `EXPECT (<condition>) [ON VIOLATION {FAIL UPDATE | DROP
    /// ROW}]`: a pipeline expectation on the rows written.
    Expect {
        /// The condition, where the text in its parentheses is one
        /// expression.
        condition: Option<Box<AstExpr>>,
        on_violation: AstExpectationAction,
    },
}

impl AstConstraintKind {
    /// The columns a `PRIMARY KEY` lists: none where it is a column's own.
    /// `None` for any other constraint.
    pub fn primary_key(&self) -> Option<&[Span]> {
        match self {
            AstConstraintKind::PrimaryKey { columns, .. } => Some(columns),
            AstConstraintKind::Unique { .. }
            | AstConstraintKind::ForeignKey { .. }
            | AstConstraintKind::Check { .. }
            | AstConstraintKind::Exclude { .. }
            | AstConstraintKind::NotNull { .. }
            | AstConstraintKind::Default { .. }
            | AstConstraintKind::Connection { .. }
            | AstConstraintKind::Expect { .. } => None,
        }
    }
}

impl AstConstraintKind {
    /// The expressions it holds, where the parser read them: a `CHECK`'s or an
    /// expectation's condition, a default's value, what an exclusion compares
    /// and its predicate.
    pub fn exprs(&self) -> Vec<&AstExpr> {
        match self {
            Self::Check { condition } | Self::Expect { condition, .. } => {
                condition.as_deref().into_iter().collect()
            }
            Self::Default { value, .. } => value.as_deref().into_iter().collect(),
            Self::Exclude {
                elements,
                predicate,
                ..
            } => {
                let elements = elements.iter().map(|element| &element.expr);
                elements.chain(predicate.as_deref()).collect()
            }
            Self::PrimaryKey { .. }
            | Self::Unique { .. }
            | Self::ForeignKey { .. }
            | Self::NotNull { .. }
            | Self::Connection { .. } => Vec::new(),
        }
    }
}

/// The index a key is held by, as its constraint writes it.
#[derive(Debug, Clone, Default)]
pub struct AstKeyIndex {
    /// T-SQL `CLUSTERED` (`true`) or `NONCLUSTERED` (`false`).
    pub clustered: Option<bool>,
    /// The index method: MySQL `USING BTREE | HASH`, T-SQL `NONCLUSTERED
    /// HASH`.
    pub method: Option<Span>,
    /// PostgreSQL `NULLS DISTINCT` (`true`) or `NULLS NOT DISTINCT`
    /// (`false`).
    pub nulls_distinct: Option<bool>,
    /// Databricks: the key column written with `TIMESERIES`.
    pub timeseries: Option<Span>,
}

/// How a foreign key matches a row with a NULL column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstForeignKeyMatch {
    Full,
    Partial,
    Simple,
}

/// What a foreign key does to this table's rows when the row it references
/// is deleted or its key updated.
#[derive(Debug, Clone)]
pub struct AstReferentialAction {
    pub kind: AstReferentialActionKind,
    /// PostgreSQL `SET NULL (col, …)` / `SET DEFAULT (col, …)`: the columns
    /// set.
    pub columns: Vec<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstReferentialActionKind {
    Cascade,
    SetNull,
    SetDefault,
    Restrict,
    NoAction,
}

/// An element of an `EXCLUDE`: no two rows may have values of `expr` that
/// `operator` holds of, for every element.
#[derive(Debug, Clone)]
pub struct AstExclusionElement {
    pub expr: AstExpr,
    /// The operator after `WITH`, as written.
    pub operator: Span,
}

/// A pair an edge constraint allows: an edge from `from` to `to`.
#[derive(Debug, Clone)]
pub struct AstConnectionEdge {
    pub from: AstObjectRef,
    pub to: AstObjectRef,
}

/// The state and options a constraint writes after it, each as written:
/// `None` (or `false`) where it is not written.
#[derive(Debug, Clone, Default)]
pub struct AstConstraintState {
    /// `ENFORCED` / `NOT ENFORCED`.
    pub enforced: Option<bool>,
    /// `DEFERRABLE` / `NOT DEFERRABLE`.
    pub deferrable: Option<bool>,
    /// `INITIALLY DEFERRED` (`true`) / `INITIALLY IMMEDIATE` (`false`).
    pub initially_deferred: Option<bool>,
    /// `RELY` / `NORELY`.
    pub rely: Option<bool>,
    /// `ENABLE` / `DISABLE`.
    pub enabled: Option<bool>,
    /// `VALIDATE` / `NOVALIDATE`, PostgreSQL `NOT VALID`.
    pub validated: Option<bool>,
    /// T-SQL `NOT FOR REPLICATION`.
    pub not_for_replication: bool,
    /// PostgreSQL `NO INHERIT`.
    pub no_inherit: bool,
    /// The string of the constraint's `COMMENT`.
    pub comment: Option<Span>,
}

impl AstConstraintState {
    /// Whether every row written while the constraint stands meets it. One not
    /// validated leaves the rows there before it, of which a table or a column
    /// made with it has none.
    pub fn is_enforced(&self) -> bool {
        self.enforced != Some(false) && self.enabled != Some(false) && !self.not_for_replication
    }
}

/// What a pipeline does with a row that fails an expectation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstExpectationAction {
    /// No `ON VIOLATION`: the row is kept and the failure counted.
    Warn,
    /// `ON VIOLATION DROP ROW`: the row is left out.
    DropRow,
    /// `ON VIOLATION FAIL UPDATE`: the update stops.
    FailUpdate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstCreateTableVariant {
    Plain,
    Like,
    Clone,
    /// BigQuery `CREATE TABLE t COPY source`.
    Copy,
    Ctas,
    UsingTemplate,
    FromArchive,
    FromSnapshotSet,
}

impl AstCreateTableVariant {
    /// Whether the table's options may stand after the source the form
    /// names, past what its own reader takes.
    pub(crate) fn takes_options_after_its_source(&self) -> bool {
        match self {
            Self::Like | Self::Clone | Self::UsingTemplate => true,
            // Its options are read with it: before its query, or, with none,
            // after its columns.
            Self::Plain | Self::Copy | Self::Ctas => false,
            // `… WHERE <expression>` and `… IDENTIFIER '<id>'` end the
            // statement.
            Self::FromArchive | Self::FromSnapshotSet => false,
        }
    }
}

/// Databricks CLONE kind: DEEP or SHALLOW
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneKind {
    Deep,
    Shallow,
}

/// Redshift `DISTSTYLE` table distribution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstDistStyle {
    Even,
    Key,
    All,
    Auto,
}

/// Redshift `SORTKEY` strategy. Bare `SORTKEY` and `COMPOUND SORTKEY` are
/// compound; `INTERLEAVED SORTKEY` is interleaved; `SORTKEY AUTO` leaves
/// the choice to Redshift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSortKeySpec {
    Compound,
    Interleaved,
    Auto,
}

/// Redshift `BACKUP { YES | NO }` snapshot-inclusion mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstBackupMode {
    Yes,
    No,
}

/// Snowflake non-standard table variant declared between the (optional)
/// temp/transient modifier and the `TABLE` keyword:
/// `CREATE { ICEBERG | HYBRID | EVENT } TABLE`. Absent (`None` on
/// [`AstCreateTable::table_kind`]) for an ordinary table.
/// A table that does not persist as an ordinary one does, by its modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstTablePersistence {
    /// `TEMP` or `TEMPORARY`, with or without `LOCAL` / `GLOBAL`: the table
    /// lives for the session (or the procedure, when scoped).
    Temporary,
    /// Snowflake `VOLATILE`, with or without `LOCAL` / `GLOBAL`: a temporary
    /// table written with its own keyword.
    Volatile,
    /// Snowflake `TRANSIENT`: the table persists, without Fail-safe.
    Transient,
    /// PostgreSQL `UNLOGGED`: the table persists, its writes skip the
    /// write-ahead log; it is not replicated and is emptied after a crash.
    Unlogged,
}

impl AstTablePersistence {
    /// Whether the table lives no longer than the session.
    pub fn is_temporary(self) -> bool {
        match self {
            AstTablePersistence::Temporary | AstTablePersistence::Volatile => true,
            AstTablePersistence::Transient | AstTablePersistence::Unlogged => false,
        }
    }

    pub fn is_transient(self) -> bool {
        match self {
            AstTablePersistence::Transient => true,
            AstTablePersistence::Temporary
            | AstTablePersistence::Volatile
            | AstTablePersistence::Unlogged => false,
        }
    }
}

/// What a PostgreSQL temporary table does at each commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstOnCommit {
    /// `ON COMMIT PRESERVE ROWS`: keeps its rows (the default).
    PreserveRows,
    /// `ON COMMIT DELETE ROWS`: loses its rows.
    DeleteRows,
    /// `ON COMMIT DROP`: is dropped.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstTableKind {
    /// `CREATE ICEBERG TABLE` — data stored in an external EXTERNAL VOLUME.
    Iceberg,
    /// `CREATE HYBRID TABLE` — Unistore row-oriented OLTP table.
    Hybrid,
    /// `CREATE EVENT TABLE` — log/trace event-capture table.
    Event,
    /// `CREATE INTERACTIVE TABLE` — a table an interactive warehouse serves,
    /// filled by its query, again and again where it has a `TARGET_LAG`.
    Interactive,
    /// T-SQL `AS FILETABLE`: its rows are the files and directories of a
    /// Windows share.
    FileTable,
    /// T-SQL `AS NODE`: a graph's node table.
    Node,
    /// T-SQL `AS EDGE`: a graph's edge table.
    Edge,
}

/// Databricks / Hive `CLUSTERED BY (…) [SORTED BY (…)] INTO n BUCKETS`.
#[derive(Debug, Clone)]
pub struct AstBucketing {
    /// The columns whose hash picks a row's bucket.
    pub columns: Vec<Span>,
    /// The order of the rows in each bucket.
    pub sorted_by: Vec<AstBucketSort>,
    /// The number of buckets.
    pub buckets: Span,
}

/// A column of `SORTED BY (…)`, and whether it sorts `DESC`.
#[derive(Debug, Clone, Copy)]
pub struct AstBucketSort {
    pub column: Span,
    pub descending: bool,
}

/// How a Databricks view follows changes to the columns its query reads:
/// `WITH SCHEMA …`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstViewSchemaMode {
    Binding,
    Compensation,
    TypeEvolution,
    Evolution,
}

/// Hive's `ROW FORMAT …`.
#[derive(Debug, Clone)]
pub enum AstRowFormat {
    /// `ROW FORMAT DELIMITED …`: each delimiter it sets, in order.
    Delimited(Vec<AstRowDelimiter>),
    /// `ROW FORMAT SERDE 'class' [WITH SERDEPROPERTIES (…)]`.
    Serde {
        class: Span,
        properties: Vec<AstTableProperty>,
    },
}

/// A delimiter of `ROW FORMAT DELIMITED`, and the string it sets.
#[derive(Debug, Clone, Copy)]
pub struct AstRowDelimiter {
    pub kind: AstDelimiterKind,
    pub value: Span,
}

/// What a delimiter of `ROW FORMAT DELIMITED` separates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstDelimiterKind {
    /// `FIELDS TERMINATED BY`
    Fields,
    /// `ESCAPED BY`
    Escape,
    /// `COLLECTION ITEMS TERMINATED BY`
    CollectionItems,
    /// `MAP KEYS TERMINATED BY`
    MapKeys,
    /// `LINES TERMINATED BY`
    Lines,
    /// `NULL DEFINED AS`
    Null,
}

/// Hive's `STORED AS …` or `STORED BY …`.
#[derive(Debug, Clone)]
pub enum AstStoredAs {
    /// `STORED AS format`: `TEXTFILE`, `PARQUET`, …
    Format(Span),
    /// `STORED AS INPUTFORMAT 'class' OUTPUTFORMAT 'class'`.
    InputOutput { input: Span, output: Span },
    /// `STORED BY 'handler' [WITH SERDEPROPERTIES (…)]`.
    Handler {
        class: Span,
        properties: Vec<AstTableProperty>,
    },
}

/// What a T-SQL `GENERATED ALWAYS AS … { START | END }` column holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGeneratedPeriod {
    /// `ROW START`: when the row version became current.
    RowStart,
    /// `ROW END`: when it stopped being current.
    RowEnd,
    /// `TRANSACTION_ID START` of a ledger table.
    TransactionIdStart,
    /// `TRANSACTION_ID END` of a ledger table.
    TransactionIdEnd,
    /// `SEQUENCE_NUMBER START` of a ledger table.
    SequenceNumberStart,
    /// `SEQUENCE_NUMBER END` of a ledger table.
    SequenceNumberEnd,
}

/// MySQL view `SQL SECURITY { DEFINER | INVOKER }` clause — whose privileges
/// the view's query runs under. `Definer` (the MySQL default) runs it with the
/// definer account's rights, so the view can expose data the caller could not
/// read directly; `Invoker` runs it with the caller's own rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewSqlSecurityMode {
    Definer,
    Invoker,
}

/// A parsed `SQL SECURITY { DEFINER | INVOKER }` clause: the typed mode plus the
/// span covering the whole clause (for byte-exact re-emission).
#[derive(Debug, Clone)]
pub struct AstViewSqlSecurity {
    pub span: Span,
    pub mode: ViewSqlSecurityMode,
}

/// The data source of a Databricks `CREATE TEMPORARY VIEW … USING
/// data_source [OPTIONS ( option_key [=] option_value [, …] )]`.
#[derive(Debug, Clone)]
pub struct AstViewSource {
    /// From `USING` to the end of the clause.
    pub span: Span,
    /// The data source's name: `CSV`, `org.apache.spark.sql.json`.
    pub name: Span,
    /// The entries of `OPTIONS (…)`, in order.
    pub options: Vec<AstTableProperty>,
}

/// Represents a Snowflake CREATE VIEW statement with all supported options.
/// Follows the same architectural pattern as AstCreateTable with comprehensive
/// span tracking for all syntactic elements.
#[derive(Debug, Clone)]
pub struct AstCreateView {
    pub node_id: crate::ast::NodeId,
    /// Overall span covering the entire CREATE VIEW statement
    pub span: Span,
    /// Span covering the CREATE keyword
    pub keyword_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional span covering SECURE keyword
    pub secure_span: Option<Span>,
    /// Snowflake `INTERACTIVE` (`CREATE INTERACTIVE MATERIALIZED VIEW`): a
    /// view an interactive warehouse serves.
    pub interactive_span: Option<Span>,
    /// MySQL `ALGORITHM = { UNDEFINED | MERGE | TEMPTABLE }` clause span.
    /// Recognition-only — a view-resolution performance hint with no governance
    /// bearing; captured so the clause round-trips. `None` when absent.
    pub algorithm_span: Option<Span>,
    /// MySQL `DEFINER = { user | CURRENT_USER }` clause. The account the view's
    /// query runs as when `sql_security` is `Definer` (the default). `None`
    /// when absent. See [`AstCreateProcedureStmt::definer`].
    pub definer: Option<AstDefiner>,
    /// MySQL `SQL SECURITY { DEFINER | INVOKER }` clause. `None` when absent.
    pub sql_security: Option<AstViewSqlSecurity>,
    /// Optional span covering temp modifiers (LOCAL/GLOBAL TEMP/TEMPORARY/VOLATILE)
    pub temp_kind_span: Option<Span>,
    /// `GLOBAL` of `GLOBAL TEMPORARY`, where the dialect makes such a view
    /// every session's (Databricks); elsewhere `GLOBAL` changes nothing.
    pub global_temporary_span: Option<Span>,
    /// `VOLATILE` among the temporary keywords `temp_kind_span` covers.
    pub volatile_span: Option<Span>,
    /// Optional span covering RECURSIVE keyword
    pub recursive_span: Option<Span>,
    /// Span covering the VIEW keyword
    pub view_keyword_span: Span,
    /// Optional span covering IF NOT EXISTS clause
    pub if_not_exists_span: Option<Span>,
    /// The view's name. Where the tokens before the column list or clause
    /// are not one name, a reference with no parts whose span covers them
    /// all.
    pub name: AstObjectRef,
    /// Optional span covering the column list with optional comments/policies
    /// Format: `(col1 [COMMENT 'x'] [WITH] MASKING POLICY ..., col2, ...)`
    /// DEPRECATED: Use column_list_id for CST-based formatting
    pub columns_span: Option<Span>,
    /// Optional CST syntax node for the column list with full token tracking
    /// Enables proper trivia preservation for parens, commas, WITH keywords, etc.
    pub column_list_id: Option<crate::syntax::SyntaxViewColumnListId>,
    /// Parsed column definitions from columns_span
    pub columns: Vec<AstCreateViewColumn>,
    /// The constraints its column list holds, read as a table's are: a
    /// Databricks pipeline materialized view's `CONSTRAINT <name> EXPECT
    /// (…)`, a key.
    pub constraints: Vec<AstCreateTableConstraint>,
    /// Optional span covering WITH ROW ACCESS POLICY clause (at view level)
    pub row_access_policy_span: Option<Span>,
    /// The policy `ROW ACCESS POLICY name ON (…)` names.
    pub row_access_policy: Option<AstObjectRef>,
    /// The columns of that policy's `ON (…)`.
    pub row_access_policy_columns: Vec<Span>,
    /// Optional span covering WITH AGGREGATION POLICY clause
    pub aggregation_policy_span: Option<Span>,
    /// The policy `AGGREGATION POLICY name` names.
    pub aggregation_policy: Option<AstObjectRef>,
    /// Optional span covering WITH JOIN POLICY clause
    pub join_policy_span: Option<Span>,
    /// The policy `JOIN POLICY name` names.
    pub join_policy: Option<AstObjectRef>,
    /// The columns of the aggregation policy's `ENTITY KEY (…)`.
    pub aggregation_entity_key: Vec<Span>,
    /// The columns of the join policy's `ALLOWED JOIN KEYS (…)`.
    pub join_allowed_keys: Vec<Span>,
    /// Snowflake `WITH CONTACT (purpose = contact, …)`, in order.
    pub contacts: Vec<AstContact>,
    /// What `COPY TAGS` or `COPY = (…)` passes on from the object replaced
    /// or copied, in order.
    pub copies: Vec<AstCopiedMetadata>,
    /// Snowflake `WITH DATA METRIC FUNCTION (function ON (col, …), …)`, in
    /// order.
    pub data_metric_functions: Vec<AstMetricFunction>,
    /// T-SQL `WITH {ENCRYPTION | SCHEMABINDING | VIEW_METADATA}`, in order.
    pub attributes: Vec<AstViewAttribute>,
    /// The collation of Databricks' `DEFAULT COLLATION <collation>`.
    pub default_collation: Option<Span>,
    /// Optional span covering WITH TAG clause
    pub tag_span: Option<Span>,
    /// The tags of the WITH TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// Optional span covering WITH CONTACT clause
    pub with_contact_span: Option<Span>,
    /// Optional span covering CHANGE_TRACKING = TRUE/FALSE
    pub change_tracking_span: Option<Span>,
    /// Optional span covering COPY GRANTS clause
    pub copy_grants_span: Option<Span>,
    /// Optional span covering COMMENT = '...' clause
    pub comment_span: Option<Span>,
    /// Optional span covering the PostgreSQL `WITH ( option [= value], ... )`
    /// view-option clause (security_invoker, security_barrier, check_option).
    pub with_options_span: Option<Span>,
    /// Typed key/value pairs inside the PostgreSQL `WITH (...)` clause.
    pub with_options: Vec<AstObjectProperty>,
    /// Span covering ALL options between view name/columns and AS keyword
    /// This preserves any unrecognized options to prevent data loss
    /// If None, there were no options. If Some, it covers the entire options region.
    pub options_span: Option<Span>,
    /// The query defining the view (after `AS`), or its text where it does
    /// not parse; `None` for a view with no query (`AS REPLICA OF`, a view
    /// over a data source).
    pub query: Option<Result<Box<AstStmt>, UnreadText>>,

    /// The entries of the view's `TBLPROPERTIES (…)` (Databricks), in
    /// order.
    pub tblproperties: Vec<AstTableProperty>,

    // ---- Materialized view extensions ----
    /// Databricks `PRIVATE` before `MATERIALIZED VIEW`: a materialized view
    /// only the pipeline that defines it reads, kept out of the catalog.
    pub private_span: Option<Span>,
    /// Optional span covering the MATERIALIZED keyword (makes this a CREATE MATERIALIZED VIEW)
    pub materialized_span: Option<Span>,
    /// Optional span covering PARTITION BY clause (BigQuery)
    pub partition_by_span: Option<Span>,
    /// Optional span covering CLUSTER BY clause (BigQuery / Snowflake)
    pub cluster_by_span: Option<Span>,
    /// Each partition key of a materialized view, as written: BigQuery's
    /// `PARTITION BY expr`, a column or transform of `PARTITIONED BY (…)`.
    pub partition_keys: Vec<Span>,
    /// Each `CLUSTER BY` key of a materialized view, as written.
    pub cluster_keys: Vec<Span>,
    /// The string of the view's `COMMENT [=] '…'`.
    pub comment: Option<Span>,
    /// Databricks' `WITH SCHEMA { BINDING | COMPENSATION | [TYPE] EVOLUTION }`.
    pub schema_mode: Option<AstViewSchemaMode>,
    /// Databricks' `NOCOPY *` of `CREATE OR REPLACE VIEW`.
    pub nocopy_span: Option<Span>,
    /// Redshift's `DISTSTYLE { EVEN | KEY | ALL | AUTO }` of a
    /// materialized view.
    pub dist_style: Option<AstDistStyle>,
    /// Redshift's `DISTKEY (column)` of a materialized view.
    pub dist_key_present: bool,
    /// Redshift's `[COMPOUND | INTERLEAVED] SORTKEY (…)` or `SORTKEY AUTO`
    /// of a materialized view.
    pub sort_key: Option<AstSortKeySpec>,
    /// Redshift's `BACKUP { YES | NO }` of a materialized view.
    pub backup: Option<AstBackupMode>,
    /// Optional span covering BigQuery OPTIONS(...) clause
    pub bq_options_span: Option<Span>,
    /// The view's `key = value` options, in order: each option written
    /// `KEY = value` (Snowflake's `CHANGE_TRACKING = TRUE`) and the entries
    /// of its `OPTIONS (…)` (BigQuery) and `TABLE PROPERTIES (…)` (Redshift).
    pub properties: Vec<AstTableProperty>,
    /// Redshift's `USING <format>` of a materialized view: the format its
    /// rows are stored in (`ICEBERG`).
    pub storage_format: Option<Span>,
    /// Databricks' metric view: `WITH METRICS LANGUAGE <name> AS <body>`.
    pub metrics: Option<AstViewMetrics>,
    /// The string of Redshift's `LOCATION '…'` of a materialized view: the
    /// path its files are written at.
    pub location: Option<Span>,
    /// Optional span covering AS REPLICA OF source_view (BigQuery cross-region replication)
    /// When present, `query` is `Err(Span::default())` — the REPLICA OF replaces the query.
    pub replica_of_span: Option<Span>,
    /// The materialized view `AS REPLICA OF` names, read as the table whose
    /// rows the view's are.
    pub replica_of: Option<Box<AstTableRef>>,
    /// Databricks `USING data_source [OPTIONS (…)]`: a temporary view backed
    /// by files instead of a query. When present, `query` is
    /// `Err(Span::default())`.
    pub source: Option<Box<AstViewSource>>,
    /// Optional span covering a trailing `WITH NO SCHEMA BINDING` clause (Redshift
    /// late-binding views). Appears AFTER the AS query, unlike the other WITH clauses.
    pub with_no_schema_binding_span: Option<Span>,
    /// Optional span covering a trailing `WITH [NO] DATA` clause (PostgreSQL
    /// materialized views — whether to populate on creation). Appears AFTER the
    /// AS query, like `WITH NO SCHEMA BINDING`.
    pub with_data_clause_span: Option<Span>,
    /// That clause is `WITH NO DATA`: the view is created empty and its
    /// query is not run.
    pub with_no_data: bool,
    /// Optional span covering a trailing `WITH [CASCADED|LOCAL] CHECK OPTION`
    /// clause (MySQL / PostgreSQL updatable views). Appears AFTER the AS query.
    pub with_check_option_span: Option<Span>,
    /// The CHECK OPTION modifier, when the clause is present.
    pub with_check_option_mode: Option<AstViewCheckOptionMode>,
}

/// Modifier on a trailing `WITH ... CHECK OPTION` view clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstViewCheckOptionMode {
    /// Bare `WITH CHECK OPTION` (CASCADED semantics in MySQL and PostgreSQL).
    Default,
    Local,
    Cascaded,
}

/// PostgreSQL `ROWS FROM (f(…) [AS (…)], …)` ([`AstRowsFromSource`]).
#[derive(Debug, Clone)]
pub struct AstRowsFrom {
    pub node_id: crate::ast::NodeId,
    /// From `ROWS` through the closing `)`.
    pub span: Span,
    pub functions: Vec<AstRowsFromFunction>,
}

/// One function of a `ROWS FROM (…)`.
#[derive(Debug, Clone)]
pub struct AstRowsFromFunction {
    pub call: Box<AstExpr>,
    /// The columns its `AS (…)` declares, in order.
    pub columns: Option<Vec<AstTableFunctionColumn>>,
}

/// How a set operation pairs its branches' columns by name
/// ([`AstSetBranch::pairing`]): the mode written before the operator and
/// the names written after it, either or both.
#[derive(Debug, Clone)]
pub struct AstSetPairing {
    /// BigQuery `INNER`, `FULL [OUTER]` or `LEFT [OUTER]`.
    pub mode: Option<AstSetMode>,
    pub names: Option<AstSetNames>,
}

/// A set operation's mode: which columns it keeps of its inputs.
#[derive(Debug, Clone)]
pub struct AstSetMode {
    pub kind: AstSetModeKind,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSetModeKind {
    /// The columns both inputs have.
    Inner,
    /// Every column of both inputs.
    Full,
    /// The left input's columns.
    Left,
}

/// The names a set operation pairs columns by. Each holds the clause's
/// span.
#[derive(Debug, Clone)]
pub enum AstSetNames {
    /// `BY NAME`.
    ByName { span: Span },
    /// `BY NAME ON (…)`: the columns listed.
    ByNameOn {
        span: Span,
        columns: Vec<AstIdentifier>,
    },
    /// `[STRICT] CORRESPONDING`: the columns every input has.
    Corresponding { span: Span, strict: bool },
    /// `[STRICT] CORRESPONDING BY (…)`: the columns listed.
    CorrespondingBy {
        span: Span,
        strict: bool,
        columns: Vec<AstIdentifier>,
    },
}

impl AstSetNames {
    pub fn span(&self) -> Span {
        match self {
            AstSetNames::ByName { span }
            | AstSetNames::ByNameOn { span, .. }
            | AstSetNames::Corresponding { span, .. }
            | AstSetNames::CorrespondingBy { span, .. } => *span,
        }
    }
}

/// SQL Server dynamic data masking on a column: `MASKED WITH (FUNCTION =
/// '<function>')`.
#[derive(Debug, Clone, Copy)]
pub struct AstDynamicMask {
    /// The `MASKED` keyword.
    pub masked_span: Span,
    /// From `WITH` through the closing parenthesis.
    pub with_span: Span,
    /// The string literal `FUNCTION =` names (`'email()'`,
    /// `'partial(0, "XXX", 4)'`).
    pub function: Option<Span>,
}

/// Represents a column definition in CREATE VIEW column list.
/// Snowflake allows comments and policies on view columns.
#[derive(Debug, Clone)]
pub struct AstCreateViewColumn {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire column definition
    /// BigQuery's `OPTIONS (…)` entries, in order.
    pub options: Vec<AstTableProperty>,
    pub full_span: Span,
    /// Span covering the column name
    pub name_span: Span,
    /// The data type a data source view declares: `CREATE TEMPORARY VIEW
    /// v (a INT) USING parquet`.
    pub data_type: Option<Span>,
    /// That type, as the parser reads it.
    pub data_type_read: Option<AstDataType>,
    /// `NOT NULL` after the data type.
    pub not_null: Option<Span>,
    /// Optional span covering COMMENT clause for this column
    pub comment_span: Option<Span>,
    /// The string literal of that `COMMENT` clause.
    pub comment: Option<Span>,
    /// Optional span covering MASKING POLICY clause
    pub masking_policy_span: Option<Span>,
    /// The policy that clause names.
    pub masking_policy: Option<AstObjectRef>,
    /// The columns of the masking policy's `USING (…)`.
    pub masking_policy_using: Vec<Span>,
    /// Optional span covering PROJECTION POLICY clause
    pub projection_policy_span: Option<Span>,
    /// The policy that clause names.
    pub projection_policy: Option<AstObjectRef>,
    /// Optional span covering TAG clause for this column
    pub tag_span: Option<Span>,
    /// The tags of the column's TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// The text after the column's syntax, up to the end of the item.
    pub unread: Option<UnreadText>,
}

// ============================================================================
// CREATE DYNAMIC TABLE
// ============================================================================

/// CREATE DYNAMIC TABLE statement
/// Dynamic tables are materialized views that automatically refresh based on TARGET_LAG
///
/// Syntax:
/// ```sql
/// CREATE [OR REPLACE] [TRANSIENT] DYNAMIC TABLE [IF NOT EXISTS] <name> (column_defs)
///   TARGET_LAG = { '<duration>' | DOWNSTREAM }
///   WAREHOUSE = <warehouse_name>
///   [REFRESH_MODE = { AUTO | FULL | INCREMENTAL }]
///   [INITIALIZE = { ON_CREATE | ON_SCHEDULE }]
///   [CLUSTER BY (expr, ...)]
///   [... other options ...]
///   AS <query>
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateDynamicTable {
    pub node_id: crate::ast::NodeId,
    /// Overall span covering the entire CREATE DYNAMIC TABLE statement
    pub span: Span,
    /// Span covering the CREATE keyword
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional span covering TRANSIENT keyword
    pub transient_span: Option<Span>,
    /// Span covering DYNAMIC keyword
    pub dynamic_span: Span,
    /// Optional span covering ICEBERG keyword (for DYNAMIC ICEBERG TABLE)
    pub iceberg_span: Option<Span>,
    /// Span covering TABLE keyword
    pub table_span: Span,
    /// Optional span covering IF NOT EXISTS clause
    pub if_not_exists_span: Option<Span>,
    /// The table's name.
    pub name: AstObjectRef,
    /// `CLONE <source> [ { AT | BEFORE } ( … ) ]`, through its time travel.
    pub clone_span: Option<Span>,
    /// The dynamic table `CLONE` copies.
    pub clone_source: Option<AstObjectRef>,
    /// The point in time `CLONE … AT | BEFORE ( … )` copies it at.
    pub clone_time_travel: Option<Box<AstTimeTravelClause>>,
    /// Optional span covering the column definitions (parenthesized list)
    pub columns_span: Option<Span>,
    /// What that list holds.
    pub elements: Option<AstTableElements>,
    /// Span covering TARGET_LAG = ...
    pub target_lag_span: Option<Span>,
    /// Span covering WAREHOUSE = ...
    pub warehouse_span: Option<Span>,
    /// The warehouse `WAREHOUSE = name` names.
    pub warehouse: Option<Span>,
    /// Optional span covering INITIALIZATION_WAREHOUSE = ...
    pub init_warehouse_span: Option<Span>,
    /// The warehouse `INITIALIZATION_WAREHOUSE = name` names.
    pub init_warehouse: Option<Span>,
    /// Optional span covering REFRESH_MODE = ...
    pub refresh_mode_span: Option<Span>,
    /// Optional span covering INITIALIZE = ...
    pub initialize_span: Option<Span>,
    /// Optional span covering CLUSTER BY (...)
    pub cluster_by_span: Option<Span>,
    /// Each `CLUSTER BY` key, as written.
    pub cluster_keys: Vec<Span>,
    /// Optional span covering DATA_RETENTION_TIME_IN_DAYS = ...
    pub data_retention_span: Option<Span>,
    /// Optional span covering MAX_DATA_EXTENSION_TIME_IN_DAYS = ...
    pub max_data_extension_span: Option<Span>,
    /// Optional span covering COMMENT = '...'
    pub comment_span: Option<Span>,
    /// Optional span covering COPY GRANTS
    pub copy_grants_span: Option<Span>,
    /// Optional span covering ROW ACCESS POLICY clause
    pub row_access_policy_span: Option<Span>,
    /// The policy `ROW ACCESS POLICY name ON (…)` names.
    pub row_access_policy: Option<AstObjectRef>,
    /// The columns of that policy's `ON (…)`.
    pub row_access_policy_columns: Vec<Span>,
    /// Optional span covering AGGREGATION POLICY clause
    pub aggregation_policy_span: Option<Span>,
    /// The policy `AGGREGATION POLICY name` names.
    pub aggregation_policy: Option<AstObjectRef>,
    /// Optional span covering TAG clause
    pub tag_span: Option<Span>,
    /// The tags of the clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// Optional span covering REQUIRE USER
    pub require_user_span: Option<Span>,
    /// Optional span covering IMMUTABLE WHERE (...)
    pub immutable_where_span: Option<Span>,
    /// Optional span covering BACKFILL FROM ...
    pub backfill_from_span: Option<Span>,
    /// Span covering the AS keyword
    pub as_span: Option<Span>,
    /// The SELECT statement defining the dynamic table (after AS keyword):
    /// Ok(parsed) or Err(span) for an unparseable query. `None` for a clone.
    pub query: Option<Result<Box<AstStmt>, UnreadText>>,
    /// Span covering all options between name and AS (for defensive parsing)
    pub options_span: Option<Span>,
}
