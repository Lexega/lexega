// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Statements that stand alone: `EXPLAIN`, `CREATE INDEX`, synonyms, `COMMENT
//! ON`, `DO`, `VACUUM`, `ANALYZE`, types, extensions, sequences, and MySQL's
//! administration statements, and statistics.

use super::*;
use crate::lexer::Span;

/// A MySQL administration statement ([`AstStmt::MysqlAdmin`]).
#[derive(Debug, Clone)]
pub struct AstMysqlAdmin {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstMysqlAdminKind,
}

/// What a MySQL administration statement does.
#[derive(Debug, Clone)]
pub enum AstMysqlAdminKind {
    /// `{ANALYZE | OPTIMIZE | CHECK | CHECKSUM | REPAIR} [NO_WRITE_TO_BINLOG |
    /// LOCAL] TABLE t, … [options]`.
    TableMaintenance {
        operation: AstMysqlTableOperation,
        tables: Vec<Span>,
        /// ANALYZE's `UPDATE | DROP HISTOGRAM ON …`, CHECK's, CHECKSUM's and
        /// REPAIR's options.
        options_span: Option<Span>,
    },
    /// `FLUSH [NO_WRITE_TO_BINLOG | LOCAL] option, …` or `FLUSH TABLES
    /// [t, …] [WITH READ LOCK | FOR EXPORT]`; `tables` the ones named.
    Flush { tables: Vec<Span> },
    /// `KILL [CONNECTION | QUERY] id`.
    Kill { id: Span },
    /// `ALTER INSTANCE action`.
    AlterInstance,
    /// `XA {START | BEGIN | END | PREPARE | COMMIT | ROLLBACK | RECOVER} …`.
    Xa,
    /// `RENAME USER a TO b, …`.
    RenameUser { renames: Vec<AstMysqlUserRename> },
}

/// The table operation of [`AstMysqlAdminKind::TableMaintenance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMysqlTableOperation {
    Analyze,
    Optimize,
    Check,
    Checksum,
    Repair,
}

/// One rename of `RENAME USER`: the accounts, each with its `@host`.
#[derive(Debug, Clone, Copy)]
pub struct AstMysqlUserRename {
    pub from: Span,
    pub to: Span,
}

/// MySQL `CREATE [AGGREGATE] FUNCTION [IF NOT EXISTS] name RETURNS {STRING |
/// INTEGER | REAL | DECIMAL} SONAME 'lib'`
/// ([`AstStmt::MysqlCreateLoadableFunction`]).
#[derive(Debug, Clone)]
pub struct AstMysqlCreateLoadableFunction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    pub aggregate_span: Option<Span>,
    pub function_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name: Span,
    /// `RETURNS type`.
    pub returns_span: Span,
    pub soname_span: Span,
    /// The shared library's name, the string literal.
    pub library: Span,
}

/// Snowflake `EXECUTE TASK name [RETRY LAST]` ([`AstStmt::ExecuteTask`]).
#[derive(Debug, Clone)]
pub struct AstExecuteTask {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// `EXECUTE TASK`.
    pub keyword_span: Span,
    pub name: Span,
    /// `RETRY LAST`: reruns the task's last failed graph run.
    pub retry_last_span: Option<Span>,
}

/// MySQL `DO expr [, …]` ([`AstStmt::MysqlDo`]).
#[derive(Debug, Clone)]
pub struct AstMysqlDo {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub keyword_span: Span,
    pub exprs: Vec<AstExpr>,
}

/// A query psql's `\gexec` sends: the query runs, then each value of each
/// row it returns runs as a statement, text the script does not hold.
#[derive(Debug, Clone)]
pub struct AstPsqlGexec {
    pub node_id: crate::ast::NodeId,
    /// The query's span; the command follows it.
    pub span: Span,
    pub query: Box<AstStmt>,
    /// The `\gexec` as written.
    pub command_span: Span,
}

/// `EXPLAIN` of a statement: its plan shown, and with `ANALYZE` on, the
/// statement run.
///
/// Syntax forms:
/// - `EXPLAIN SELECT ...`
/// - `EXPLAIN ANALYZE VERBOSE SELECT ...` (PostgreSQL's older form)
/// - `EXPLAIN (ANALYZE, COSTS, VERBOSE, FORMAT JSON) SELECT ...`
/// - `EXPLAIN (ANALYZE false) SELECT ...`
/// - `EXPLAIN ANALYZE FORMAT = TREE SELECT ...` (MySQL)
/// - `EXPLAIN FORMATTED SELECT ...` (Databricks)
#[derive(Debug, Clone)]
pub struct AstExplain {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the EXPLAIN keyword
    pub explain_span: Span,
    /// Span covering the options portion (ANALYZE keyword or parenthesized options list),
    /// if present. None for bare `EXPLAIN SELECT ...`.
    pub options_span: Option<Span>,
    /// Its `ANALYZE` option, where one is written.
    pub analyze: Option<AstExplainAnalyze>,
    /// The inner statement being explained
    pub inner_stmt: Box<AstStmt>,
}

impl AstExplain {
    /// Whether the statement it explains runs: its `ANALYZE` option is on.
    pub fn runs_statement(&self) -> bool {
        self.analyze.is_some_and(|analyze| analyze.on)
    }
}

/// An `EXPLAIN`'s `ANALYZE` option (PostgreSQL, MySQL). PostgreSQL: it
/// "causes the statement to be actually executed, not only planned".
#[derive(Debug, Clone, Copy)]
pub struct AstExplainAnalyze {
    /// The option as written, its value included: `ANALYZE`, `ANALYSE`,
    /// `ANALYZE false`.
    pub span: Span,
    /// Whether it is on: written alone, or with any value but `false`,
    /// `off` or `0`.
    pub on: bool,
}

/// T-SQL index-type modifier between `CREATE [UNIQUE]` and `INDEX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIndexClustering {
    Clustered,
    NonClustered,
}

/// MySQL index-kind modifier between `CREATE` and `INDEX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMysqlIndexKind {
    Fulltext,
    Spatial,
}

/// PostgreSQL CREATE INDEX statement
///
/// `CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS] name ON table
///     [USING method] (columns) [INCLUDE (columns)] [WHERE predicate]`
#[derive(Debug, Clone)]
pub struct AstCreateIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxCreateIndexStmtId>,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// True if `UNIQUE` modifier is present
    pub unique: bool,
    /// T-SQL index-type modifier: `CLUSTERED` / `NONCLUSTERED` (None if unspecified)
    pub clustered: Option<AstIndexClustering>,
    /// True if `COLUMNSTORE` modifier is present (T-SQL columnstore index)
    pub columnstore: bool,
    /// MySQL index-kind modifier: `FULLTEXT` / `SPATIAL` (None if unspecified)
    pub mysql_index_kind: Option<AstMysqlIndexKind>,
    /// True if `CONCURRENTLY` modifier is present
    pub concurrently: bool,
    /// True if `IF NOT EXISTS` is present
    pub if_not_exists: bool,
    /// The index name (may be omitted for anonymous indexes on some dialects)
    pub index_name: Option<Span>,
    /// The target table name (everything from the identifier after ON up to USING/LParen)
    pub table_name: Span,
    /// The USING method name span (e.g., `btree`, `hash`, `gin`, `gist`)
    pub using_method: Option<Span>,
    /// Span covering the parenthesized column list `(col1, col2 DESC, ...)`
    pub columns_span: Span,
    /// The key expression of each element of the column list, in order,
    /// without its `ASC` / `DESC`, `NULLS …`, operator class or `COLLATE`
    /// (a MySQL prefix length `col(10)` is no call: the key is the column).
    /// Empty where the list did not parse (`columns_span` still covers it).
    pub column_exprs: Vec<AstExpr>,
    /// Span covering `INCLUDE (col, ...)` if present
    pub include_span: Option<Span>,
    /// Parsed WHERE predicate expression (uses the expression parser)
    pub where_predicate: Option<Box<crate::ast::AstExpr>>,
}

/// T-SQL CREATE SYNONYM statement
///
/// `CREATE SYNONYM [schema.]synonym_name FOR [server.][database.][schema.]object_name`
#[derive(Debug, Clone)]
pub struct AstCreateSynonym {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the CREATE keyword
    pub create_span: Span,
    /// Span of the SYNONYM keyword (an identifier in our lexer)
    pub synonym_keyword_span: Span,
    /// Span of the synonym name (possibly schema-qualified)
    pub name_span: Span,
    /// Span of the FOR keyword
    pub for_span: Span,
    /// Span of the referenced base object (1–4 part name)
    pub target_span: Span,
}

/// COMMENT ON statement
///
/// `COMMENT [IF EXISTS] ON {TABLE | COLUMN | INDEX | SCHEMA | DATABASE | FUNCTION | TYPE | ...}
///     object IS {'text' | NULL}`
#[derive(Debug, Clone)]
pub struct AstCommentOn {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxCommentOnStmtId>,
    /// Snowflake's `IF EXISTS`
    pub if_exists: bool,
    /// The object kind span (e.g., TABLE, COLUMN, FOREIGN DATA WRAPPER, or
    /// a Snowflake class's name)
    pub object_kind: Span,
    /// The kind those words name, where they are a kind's phrase whole;
    /// `None` for one the parser has no phrase of (`ACCESS METHOD`,
    /// `EVENT TRIGGER`).
    pub kind: Option<AstObjectKind>,
    /// The object as written between its kind and `IS`: its name and what
    /// follows it (`audit ON orders`, `total(integer)`), or the text in
    /// place of a name (`(text AS int4)`)
    pub object: Span,
    /// The object name span (may be qualified: `schema.table.column`);
    /// `None` for an operator, a cast, a large object, a transform and a
    /// type that is not written as a name (`double precision`)
    pub object_name: Option<Span>,
    /// The comment value span: a string, NULL, or the placeholder, bind
    /// variable or template in its place
    pub comment_value: Span,
}

/// PostgreSQL DO anonymous block
///
/// `DO [LANGUAGE lang] $$ body $$`
///
/// The body is a single dollar-quoted string literal token from the lexer.
#[derive(Debug, Clone)]
pub struct AstDoBlock {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxDoBlockStmtId>,
    /// The language name span if `LANGUAGE lang` is present
    pub language: Option<Span>,
    /// The dollar-quoted body span, covering the whole `$$ … $$` region
    /// (delimiters included) for byte-exact formatting.
    pub body_span: Span,
    /// The sub-parsed body block when the dollar body is a closed
    /// `BEGIN … END` / `DECLARE … END` scripting block, so the anonymous
    /// block's statements are analyzed (shared with CREATE PROCEDURE).
    /// `None` for opaque/non-block bodies. Not used by the formatter, which
    /// emits [`Self::body_span`] verbatim.
    pub body_stmt: Option<Box<AstStmt>>,
    /// The text between the block, and the `;` after it, and the closing
    /// delimiter: no statement of the script.
    pub unread: Option<UnreadText>,
}

/// PL/pgSQL `PERFORM query`
///
/// A `SELECT` with the word `PERFORM` written for `SELECT`: the query runs
/// and its rows are discarded.
#[derive(Debug, Clone)]
pub struct AstPerform {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The query: an `AstQuery::Select` whose `select_span` is the `PERFORM`
    /// word, or an `AstQuery::Set` whose first operand is that select.
    pub query: Box<AstQuery>,
    /// The `;` that ends the statement.
    pub semicolon_token: crate::cst::TokenId,
}

/// VACUUM statement (PostgreSQL + Databricks)
///
/// PostgreSQL:
/// `VACUUM [FULL] [FREEZE] [VERBOSE] [ANALYZE] [table [(column, ...)]]`
/// `VACUUM (option [, ...]) [table [(column, ...)]]`
///
/// Databricks (Delta Lake):
/// `VACUUM table_name [RETAIN num HOURS] [DRY RUN]`
///
/// Databricks (Iceberg):
/// `VACUUM table_name { FULL | LITE } [DRY RUN]`
#[derive(Debug, Clone)]
pub struct AstVacuum {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxVacuumStmtId>,
    /// Span covering parenthesized options `(VERBOSE, ANALYZE)` if present
    pub options_span: Option<Span>,
    /// True if bare FULL flag is present (PG non-parenthesized form, or Databricks Iceberg FULL)
    pub full: bool,
    /// True if bare FREEZE flag is present (non-parenthesized form)
    pub freeze: bool,
    /// True if bare VERBOSE flag is present (non-parenthesized form)
    pub verbose: bool,
    /// True if bare ANALYZE flag is present (non-parenthesized form)
    pub analyze: bool,
    /// Redshift `VACUUM DELETE ONLY` — reclaim deleted rows without re-sorting.
    pub delete_only: bool,
    /// Redshift `VACUUM SORT ONLY` — re-sort without reclaiming space.
    pub sort_only: bool,
    /// Redshift `VACUUM REINDEX` — re-analyze + re-sort interleaved sort keys.
    pub reindex: bool,
    /// Redshift `VACUUM RECLUSTER` — partial re-sort of recently changed rows.
    pub recluster: bool,
    /// The target table name span if present
    pub table_name: Option<Span>,
    /// Span covering parenthesized column list after table name
    pub columns_span: Option<Span>,
    // --- Databricks-specific fields ---
    /// Retention value in hours from `RETAIN num HOURS` clause (Databricks Delta Lake)
    pub retain_hours: Option<u64>,
    /// Span covering the full `RETAIN num HOURS` clause
    pub retain_span: Option<Span>,
    /// True if DRY RUN flag is present (Databricks)
    pub dry_run: bool,
    /// True if LITE mode is specified (Databricks Iceberg)
    pub lite: bool,
}

/// PostgreSQL ANALYZE (utility) statement
///
/// `ANALYZE [VERBOSE] [table [(column, ...)]]`
///
/// Named `AstAnalyzeStmt` to avoid collision with `EXPLAIN ANALYZE`.
#[derive(Debug, Clone)]
pub struct AstAnalyzeStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxAnalyzeStmtId>,
    /// True if VERBOSE flag is present
    pub verbose: bool,
    /// True if the Redshift `COMPRESSION` mode is present
    /// (`ANALYZE COMPRESSION [table]` — column-encoding recommendation pass).
    pub compression: bool,
    /// The target table name span if present
    pub table_name: Option<Span>,
    /// Span covering parenthesized column list after table name
    pub columns_span: Option<Span>,
}

/// PostgreSQL CREATE TYPE statement
///
/// `CREATE TYPE name AS ENUM ('val1', 'val2', ...)`
/// `CREATE TYPE name AS (attr type, ...)`
/// `CREATE TYPE name AS RANGE (SUBTYPE = type, ...)`
/// T-SQL: `CREATE TYPE name FROM base_type [NULL | NOT NULL]`
#[derive(Debug, Clone)]
pub struct AstCreateType {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxCreateTypeStmtId>,
    /// The type name
    pub type_name: Span,
    /// Span covering the inner content of the parenthesized body (between parens)
    pub body_inner_span: Option<Span>,
    /// T-SQL `FROM <base type> [NULL | NOT NULL]`: the type is an alias of
    /// a base type. `None` for every other form.
    pub alias: Option<AstTypeAlias>,
    /// What a T-SQL table type (`AS TABLE (…)`) lists; `None` for every other
    /// form.
    pub elements: Option<AstTableElements>,
    /// The settings of a PostgreSQL base type (`CREATE TYPE t (INPUT =
    /// t_in, OUTPUT = t_out)`), in order; empty for every other form.
    pub properties: Vec<AstTableProperty>,
    /// The labels of a PostgreSQL enum (`AS ENUM ('a', 'b')`), each a string
    /// literal, in order; `None` for every other form, and where its list holds
    /// anything else.
    pub labels: Option<Vec<Span>>,
}

/// The `FROM <base type> [NULL | NOT NULL]` of a T-SQL alias type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstTypeAlias {
    pub from_span: Span,
    /// The base type, with its length, precision or scale where written.
    pub base_type_span: Span,
    /// `NULL` or `NOT NULL`, where written.
    pub nullability: Option<AstTypeAliasNullability>,
}

/// Whether a T-SQL alias type says it holds `NULL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstTypeAliasNullability {
    /// True for `NOT NULL`, false for `NULL`.
    pub not_null: bool,
    pub span: Span,
}

/// PostgreSQL ALTER TYPE statement
///
/// `ALTER TYPE name ADD VALUE [IF NOT EXISTS] 'value' [BEFORE | AFTER 'value']`
/// `ALTER TYPE name RENAME TO new_name`
/// `ALTER TYPE name ADD ATTRIBUTE attr type`
/// `ALTER TYPE name SET SCHEMA schema`
/// `ALTER TYPE name OWNER TO owner`
/// `ALTER TYPE name RENAME VALUE 'old' TO 'new'`
#[derive(Debug, Clone)]
pub struct AstAlterType {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxAlterTypeStmtId>,
    /// The type name being altered
    pub type_name: Span,
    /// The new owner `OWNER TO` names, where the statement changes it.
    pub owner: Option<Span>,
}

/// PostgreSQL CREATE EXTENSION statement
///
/// `CREATE EXTENSION [IF NOT EXISTS] name [WITH] [SCHEMA schema] [VERSION version] [CASCADE]`
#[derive(Debug, Clone)]
pub struct AstCreateExtension {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxCreateExtensionStmtId>,
    /// True if `IF NOT EXISTS` is present
    pub if_not_exists: bool,
    /// The extension name
    pub extension_name: Span,
    /// The schema name span if `SCHEMA schema` is present
    pub schema_name: Option<Span>,
    /// The version string span if `VERSION 'x.y'` is present
    pub version: Option<Span>,
    /// True if CASCADE is present
    pub cascade: bool,
}

/// PostgreSQL CREATE SEQUENCE statement
///
/// `CREATE [TEMPORARY | TEMP | UNLOGGED] SEQUENCE [IF NOT EXISTS] name
///     [AS data_type] [INCREMENT [BY] n] [MINVALUE n | NO MINVALUE]
///     [MAXVALUE n | NO MAXVALUE] [[NO] CYCLE] [START [WITH] n]
///     [CACHE n] [OWNED BY table.column | NONE]`
#[derive(Debug, Clone)]
pub struct AstCreateSequence {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxCreateSequenceStmtId>,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// True if TEMPORARY or TEMP keyword present
    pub temporary: bool,
    /// True if UNLOGGED keyword present
    pub unlogged: bool,
    /// True if IF NOT EXISTS is present
    pub if_not_exists: bool,
    /// The sequence name span (optionally schema-qualified)
    pub name: Span,
    /// Span covering all options after the name (AS type, INCREMENT, etc.)
    pub options_span: Option<Span>,
    /// The table of `OWNED BY table.column`.
    pub owned_by_table: Option<AstObjectRef>,
    /// The column of `OWNED BY table.column`.
    pub owned_by_column: Option<Span>,
}

/// PostgreSQL ALTER SEQUENCE statement
///
/// `ALTER SEQUENCE [IF EXISTS] name ... (options, RENAME TO, SET SCHEMA, OWNER TO, etc.)`
#[derive(Debug, Clone)]
pub struct AstAlterSequence {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxAlterSequenceStmtId>,
    /// True if IF EXISTS is present
    pub if_exists: bool,
    /// The sequence name span (optionally schema-qualified)
    pub name: Span,
    /// Span covering all clauses after the name
    pub options_span: Option<Span>,
    /// The sequence's new name, from `RENAME TO new_name`.
    pub rename_to: Option<Span>,
}

// ============================================================================
// Statistics: UPDATE, CREATE, ALTER and DROP STATISTICS
// ============================================================================

/// `UPDATE STATISTICS table [ name | ( name [, …] ) ] [ WITH option [, …]
/// ]`: the query optimizer's statistics on a table or indexed view
/// computed again.
#[derive(Debug, Clone)]
pub struct AstUpdateStatistics {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// `UPDATE STATISTICS`.
    pub keyword_span: Span,
    /// The table or indexed view.
    pub table: AstObjectRef,
    /// The statistics or indexes updated; empty where every one is.
    pub statistics: Vec<AstIdentifier>,
    /// The options after `WITH`, in order.
    pub options: Vec<AstStatisticsOption>,
}

/// `CREATE STATISTICS`: a statistics object on a table. Where the dialect
/// names statistics by their table
/// ([`crate::dialect::Dialect::statistics_named_by_table`]) it is `name ON
/// table ( column [, …] ) [ WHERE filter ] [ WITH option [, …] ]`;
/// elsewhere `[ [ IF NOT EXISTS ] name ] [ ( kind [, …] ) ] ON item [, …]
/// FROM table`.
#[derive(Debug, Clone)]
pub struct AstCreateStatistics {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// `CREATE STATISTICS`.
    pub keyword_span: Span,
    pub if_not_exists: bool,
    /// The statistics object's name, its schema where written; `None`
    /// where the database chooses one.
    pub name: Option<AstObjectRef>,
    /// The kinds computed (`ndistinct`, `dependencies`, `mcv`); empty for
    /// every kind.
    pub kinds: Vec<AstIdentifier>,
    /// The columns and expressions covered, in order.
    pub items: Vec<AstExpr>,
    /// The table, view or external table.
    pub table: AstObjectRef,
    /// The `WHERE` filter: the rows the statistics are computed over.
    pub filter: Option<AstExpr>,
    /// The options after `WITH`, in order.
    pub options: Vec<AstStatisticsOption>,
}

/// `ALTER STATISTICS name action`.
#[derive(Debug, Clone)]
pub struct AstAlterStatistics {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The statistics object's name.
    pub name: AstObjectRef,
    pub action: AstAlterStatisticsAction,
}

/// `DROP STATISTICS [ IF EXISTS ] statistics [, …] [ CASCADE | RESTRICT ]`,
/// each statistics object named with the table it is on where the dialect
/// names statistics by their table (`table.statistics_name`,
/// [`crate::dialect::Dialect::statistics_named_by_table`]).
#[derive(Debug, Clone)]
pub struct AstDropStatistics {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// `DROP STATISTICS`.
    pub keyword_span: Span,
    pub if_exists: bool,
    /// The statistics dropped, in the order written.
    pub statistics: Vec<AstDroppedStatistics>,
    pub cascade: Option<AstCascadeMode>,
}

/// A statistics object `DROP STATISTICS` names.
#[derive(Debug, Clone)]
pub struct AstDroppedStatistics {
    /// The table or view it is on, where the dialect names statistics by
    /// their table.
    pub table: Option<AstObjectRef>,
    /// Its name: after its table where the dialect names it so, else whole
    /// with its schema.
    pub name: Span,
}

/// What `ALTER STATISTICS` changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAlterStatisticsAction {
    /// `OWNER TO { new_owner | CURRENT_ROLE | CURRENT_USER | SESSION_USER }`.
    OwnerTo { owner: Span },
    /// `RENAME TO new_name`.
    RenameTo { name: Span },
    /// `SET SCHEMA new_schema`.
    SetSchema { schema: Span },
    /// `SET STATISTICS new_target`: how much the statistics sample.
    SetStatistics { target: Span },
}

/// An option of `UPDATE STATISTICS` or `CREATE STATISTICS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstStatisticsOption {
    pub span: Span,
    pub kind: AstStatisticsOptionKind,
}

/// What a statistics option sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstStatisticsOptionKind {
    /// `FULLSCAN`: every row read.
    FullScan,
    /// `SAMPLE number { PERCENT | ROWS }`: the rows read.
    Sample { number: Span, unit: AstSampleUnit },
    /// `RESAMPLE [ ON PARTITIONS ( … ) ]`: each statistic's last sample
    /// rate, on the partitions listed (none where every one is).
    Resample { partitions: Vec<AstPartitionRange> },
    /// `ALL`, `COLUMNS` or `INDEX`: which of the table's statistics are
    /// updated.
    Which(AstUpdatedStatistics),
    /// `NORECOMPUTE`: the statistics are no longer updated automatically.
    NoRecompute,
    /// `setting = value`.
    Setting {
        setting: AstStatisticsSetting,
        value: Span,
    },
}

/// A partition of `ON PARTITIONS ( … )`: its number, or `first TO last`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstPartitionRange {
    pub first: Span,
    pub last: Option<Span>,
}

/// The rows `SAMPLE number` counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSampleUnit {
    /// `PERCENT`.
    Percent,
    /// `ROWS`.
    Rows,
}

/// Which statistics `ALL`, `COLUMNS` or `INDEX` updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstUpdatedStatistics {
    /// `ALL`: every statistic.
    All,
    /// `COLUMNS`: those created on columns.
    Columns,
    /// `INDEX`: those created for indexes.
    Index,
}

/// A statistics option written `setting = value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstStatisticsSetting {
    /// `PERSIST_SAMPLE_PERCENT = { ON | OFF }`.
    PersistSamplePercent,
    /// `INCREMENTAL = { ON | OFF }`.
    Incremental,
    /// `MAXDOP = n`.
    Maxdop,
    /// `AUTO_DROP = { ON | OFF }`.
    AutoDrop,
    /// `STATS_STREAM = stream`.
    StatsStream,
    /// `ROWCOUNT = n`.
    Rowcount,
    /// `PAGECOUNT = n`.
    Pagecount,
}
