// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Databases, schemas, `UNDROP`, tags and file formats.

use super::*;
use crate::lexer::Span;

// ============================================================================
// DATABASE AND SCHEMA STATEMENTS
// ============================================================================

/// CREATE DATABASE statement.
///
/// Snowflake syntax variants:
/// - `CREATE [OR REPLACE] [TRANSIENT] DATABASE [IF NOT EXISTS] name [CLONE source [AT|BEFORE (...)]] [properties...]`
/// - CREATE DATABASE name FROM SHARE provider.share_name
/// - `CREATE DATABASE name FROM LISTING listing_name [FILTERS]`
/// - CREATE DATABASE name AS REPLICA OF account.db
///
/// T-SQL:
/// - `CREATE DATABASE name [CONTAINMENT = …] [ON … [LOG ON …]] [COLLATE c] [WITH option, …]`
/// - `CREATE DATABASE name ON … FOR {ATTACH [WITH …] | ATTACH_REBUILD_LOG}`
/// - `CREATE DATABASE name ON … AS SNAPSHOT OF source`
/// - `CREATE DATABASE name [COLLATE c] [(option, …)] [WITH option, …]` and
///   `CREATE DATABASE name AS COPY OF [server.]source [(…)] [WITH (…)]` (Azure SQL)
///
/// PostgreSQL and Redshift: `CREATE DATABASE name [WITH] [OWNER [=] user] …`
#[derive(Debug, Clone)]
pub struct AstCreateDatabase {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE DATABASE statement
    pub span: Span,
    /// Span covering CREATE keyword
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional TRANSIENT span
    pub transient_span: Option<Span>,
    /// Span covering DATABASE keyword
    pub database_span: Span,
    /// Optional IF NOT EXISTS span
    pub if_not_exists_span: Option<Span>,
    /// Span covering the database name
    pub name_span: Span,
    /// The creation variant
    pub variant: AstCreateDatabaseVariant,
    /// Each list of files T-SQL writes, in order.
    pub files: Vec<AstDatabaseFiles>,
    /// Each property written (`DATA_RETENTION_TIME_IN_DAYS = 1`,
    /// `TRUSTWORTHY ON`, `OWNER bob`, …), in order.
    pub properties: Vec<Span>,
    /// Optional COMMENT clause span
    pub comment_span: Option<Span>,
    /// Optional TAG clause span
    pub tag_span: Option<Span>,
    /// The tags of the TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// Unknown properties/clauses (defensive design)
    pub extras: Vec<AstUnknownClause>,
}

/// One list of files of a T-SQL `CREATE DATABASE`.
#[derive(Debug, Clone)]
pub struct AstDatabaseFiles {
    /// Span covering the list and the words before it
    pub span: Span,
    /// What the files are of
    pub of: AstDatabaseFilesOf,
    /// Each `(NAME = …, FILENAME = …, …)`, in order
    pub files: Vec<Span>,
}

/// What a list of [`AstDatabaseFiles`] is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstDatabaseFilesOf {
    /// `ON [PRIMARY]`: the primary filegroup
    Primary,
    /// `FILEGROUP name [CONTAINS {FILESTREAM | MEMORY_OPTIMIZED_DATA}] [DEFAULT]`
    Filegroup {
        /// Span covering the filegroup's name
        name_span: Span,
        /// Span covering `CONTAINS …`
        contains_span: Option<Span>,
        /// True if DEFAULT is present
        is_default: bool,
    },
    /// `LOG ON`: the log
    Log,
}

/// Variants for CREATE DATABASE
#[derive(Debug, Clone)]
pub enum AstCreateDatabaseVariant {
    /// Standard CREATE DATABASE (no CLONE, FROM SHARE, etc.)
    Standard,
    /// T-SQL CREATE DATABASE ... ON ... FOR ATTACH or FOR ATTACH_REBUILD_LOG
    Attach {
        /// Span covering FOR ATTACH or FOR ATTACH_REBUILD_LOG
        for_attach_span: Span,
        /// True for ATTACH_REBUILD_LOG
        rebuild_log: bool,
    },
    /// T-SQL CREATE DATABASE ... ON ... AS SNAPSHOT OF source
    Snapshot {
        /// Span covering AS SNAPSHOT OF keywords
        as_snapshot_span: Span,
        /// Span covering the source database name
        source_span: Span,
    },
    /// Azure SQL CREATE DATABASE ... AS COPY OF [server.]source
    Copy {
        /// Span covering AS COPY OF keywords
        as_copy_span: Span,
        /// Span covering the source database reference
        source_span: Span,
    },
    /// Redshift CREATE DATABASE ... [WITH PERMISSIONS] FROM DATASHARE share OF [ACCOUNT id] NAMESPACE id
    FromDatashare {
        /// Span covering WITH PERMISSIONS
        permissions_span: Option<Span>,
        /// Span covering FROM DATASHARE keywords
        from_datashare_span: Span,
        /// Span covering the datashare's name
        share_name_span: Span,
        /// Span covering the producer after OF
        producer_span: Span,
    },
    /// CREATE DATABASE ... CLONE source [AT|BEFORE (...)] [IGNORE TABLES WITH INSUFFICIENT DATA RETENTION]
    Clone {
        /// Span covering CLONE keyword
        clone_span: Span,
        /// Span covering the source database name
        source_span: Span,
        /// Optional time travel clause
        time_travel: Option<Box<AstTimeTravelClause>>,
        /// Optional IGNORE TABLES WITH INSUFFICIENT DATA RETENTION span
        ignore_tables_span: Option<Span>,
    },
    /// CREATE DATABASE ... FROM SHARE provider.share_name
    FromShare {
        /// Span covering FROM SHARE keywords
        from_share_span: Span,
        /// Span covering the share reference (provider.share_name)
        share_name_span: Span,
    },
    /// `CREATE DATABASE ... FROM LISTING listing_global_name [FILTERS]`
    FromListing {
        /// Span covering FROM LISTING keywords
        from_listing_span: Span,
        /// Span covering the listing global name
        listing_name_span: Span,
    },
    /// CREATE DATABASE ... AS REPLICA OF account.db
    AsReplica {
        /// Span covering AS REPLICA OF keywords
        as_replica_span: Span,
        /// Span covering the source database reference
        source_db_span: Span,
    },
    /// CREATE DATABASE ... FROM BACKUP SET ...
    FromBackup {
        /// Span covering FROM BACKUP SET keywords
        from_backup_span: Span,
        /// Span covering the backup specification
        backup_spec_span: Span,
    },
}

/// ALTER DATABASE statement.
#[derive(Debug, Clone)]
pub struct AstAlterDatabase {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER DATABASE statement
    pub span: Span,
    /// Span covering ALTER keyword
    pub alter_span: Span,
    /// Span covering DATABASE keyword
    pub database_span: Span,
    /// Optional IF EXISTS span
    pub if_exists_span: Option<Span>,
    /// Span covering the database name
    pub name_span: Span,
    /// The alter action
    pub action: AstAlterDatabaseAction,
    /// Unknown properties/clauses (defensive design)
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER DATABASE action
#[derive(Debug, Clone)]
pub struct AstAlterDatabaseAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    pub kind: AstAlterDatabaseActionKind,
}

/// ALTER DATABASE action kinds
#[derive(Debug, Clone)]
pub enum AstAlterDatabaseActionKind {
    /// RENAME TO new_name
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// SWAP WITH other_db
    SwapWith {
        swap_span: Span,
        with_span: Span,
        other_db_span: Span,
    },
    /// SET property = value [, ...]
    SetProperties {
        set_span: Span,
        /// Span covering all property assignments
        properties_span: Span,
    },
    /// UNSET property [, ...]
    UnsetProperties {
        unset_span: Span,
        /// Span covering the property names
        properties_span: Span,
    },
    /// SET TAG tag = value [, ...]
    SetTag {
        set_span: Span,
        tag_span: Span,
        /// Span covering tag assignments
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG tag [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        /// Span covering tag names
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// SET COMMENT = '...'
    SetComment { set_span: Span, comment_span: Span },
    /// UNSET COMMENT
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },
    /// ENABLE REPLICATION TO ACCOUNTS account [, ...] [IGNORE EDITION CHECK]
    EnableReplication {
        enable_span: Span,
        replication_span: Span,
        to_accounts_span: Span,
        /// Optional IGNORE EDITION CHECK span
        ignore_edition_span: Option<Span>,
    },
    /// DISABLE REPLICATION [TO ACCOUNTS account [, ...]]
    DisableReplication {
        disable_span: Span,
        replication_span: Span,
        /// Optional TO ACCOUNTS clause span
        to_accounts_span: Option<Span>,
    },
    /// REFRESH
    Refresh { refresh_span: Span },
    /// ENABLE FAILOVER TO ACCOUNTS account [, ...]
    EnableFailover {
        enable_span: Span,
        failover_span: Span,
        to_accounts_span: Span,
    },
    /// DISABLE FAILOVER [TO ACCOUNTS account [, ...]]
    DisableFailover {
        disable_span: Span,
        failover_span: Span,
        /// Optional TO ACCOUNTS clause span
        to_accounts_span: Option<Span>,
    },
    /// PRIMARY
    Primary { primary_span: Span },
    /// SQL Server `MODIFY NAME = new_name`: the database renamed.
    ModifyName {
        modify_span: Span,
        /// The `NAME` keyword.
        name_keyword_span: Span,
        new_name_span: Span,
    },
    /// Unknown action (defensive design)
    Unknown(AstUnknownClause),
}

/// DROP DATABASE statement.
#[derive(Debug, Clone)]
pub struct AstDropDatabase {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP DATABASE statement
    pub span: Span,
    /// Span covering DROP keyword
    pub drop_span: Span,
    /// Span covering DATABASE keyword
    pub database_span: Span,
    /// Optional IF EXISTS span
    pub if_exists_span: Option<Span>,
    /// Span covering the database name
    pub name_span: Span,
    /// Optional CASCADE or RESTRICT span
    pub cascade_restrict_span: Option<Span>,
    /// Which of `CASCADE` or `RESTRICT` is written, where one is.
    pub cascade: Option<AstCascadeMode>,
}

/// UNDROP DATABASE statement.
#[derive(Debug, Clone)]
pub struct AstUndropDatabase {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire UNDROP DATABASE statement
    pub span: Span,
    /// Span covering UNDROP keyword
    pub undrop_span: Span,
    /// Span covering DATABASE keyword
    pub database_span: Span,
    /// Span covering the database name
    pub name_span: Span,
}

/// CREATE SCHEMA statement.
///
/// Snowflake syntax variants:
/// - `CREATE [OR REPLACE] [TRANSIENT] SCHEMA [IF NOT EXISTS] name [CLONE source [AT|BEFORE (...)]] [WITH MANAGED ACCESS] [properties...]`
#[derive(Debug, Clone)]
pub struct AstCreateSchema {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE SCHEMA statement
    pub span: Span,
    /// Span covering CREATE keyword
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional TRANSIENT span
    pub transient_span: Option<Span>,
    /// Span covering SCHEMA keyword
    pub schema_span: Span,
    /// Optional IF NOT EXISTS span
    pub if_not_exists_span: Option<Span>,
    /// Span covering the schema name (may be qualified: db.schema). Where
    /// the statement writes `AUTHORIZATION owner` and no schema name, the
    /// owner's name, which the schema takes.
    pub name_span: Span,
    /// The creation variant
    pub variant: AstCreateSchemaVariant,
    /// Each `KEY = value` property (`DATA_RETENTION_TIME_IN_DAYS = 1`, …), in
    /// order, on either side of `WITH MANAGED ACCESS`.
    pub properties: Vec<Span>,
    /// Optional WITH MANAGED ACCESS span (Snowflake)
    pub with_managed_access_span: Option<Span>,
    /// Optional MANAGED LOCATION clause span (Databricks Unity Catalog)
    pub managed_location_span: Option<Span>,
    /// Optional LOCATION clause span (Databricks Hive metastore)
    pub location_span: Option<Span>,
    /// The path string of each of those clauses, quotes included, in the
    /// order written; one whose path is no string has none.
    pub location_strings: Vec<Span>,
    /// Optional DEFAULT COLLATION clause span (Databricks)
    pub default_collation_span: Option<Span>,
    /// Optional WITH DBPROPERTIES clause span (Databricks)
    pub dbproperties_span: Option<Span>,
    /// Optional COMMENT clause span
    pub comment_span: Option<Span>,
    /// Optional TAG clause span
    pub tag_span: Option<Span>,
    /// The tags of the TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// The owner named by `AUTHORIZATION owner` (T-SQL, PostgreSQL), as
    /// written.
    pub authorization: Option<Span>,
    /// The schema elements written after the statement with no terminator
    /// between, from the first to the last: each is a statement of its own
    /// in the script, and makes and names its objects in the new schema.
    /// `None` where there are none, and in a statement parsed alone.
    pub elements: Option<Span>,
    /// Unknown properties/clauses (defensive design)
    pub extras: Vec<AstUnknownClause>,
}

/// Variants for CREATE SCHEMA
#[derive(Debug, Clone)]
pub enum AstCreateSchemaVariant {
    /// Standard CREATE SCHEMA (no CLONE)
    Standard,
    /// CREATE SCHEMA ... CLONE source [AT|BEFORE (...)] [IGNORE TABLES WITH INSUFFICIENT DATA RETENTION]
    Clone {
        /// Span covering CLONE keyword
        clone_span: Span,
        /// Span covering the source schema name
        source_span: Span,
        /// Optional time travel clause
        time_travel: Option<Box<AstTimeTravelClause>>,
        /// Optional IGNORE TABLES WITH INSUFFICIENT DATA RETENTION span
        ignore_tables_span: Option<Span>,
    },
}

/// ALTER SCHEMA statement.
#[derive(Debug, Clone)]
pub struct AstAlterSchema {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER SCHEMA statement
    pub span: Span,
    /// Span covering ALTER keyword
    pub alter_span: Span,
    /// Span covering SCHEMA keyword
    pub schema_span: Span,
    /// Optional IF EXISTS span
    pub if_exists_span: Option<Span>,
    /// Span covering the schema name (may be qualified)
    pub name_span: Span,
    /// The alter action
    pub action: AstAlterSchemaAction,
    /// Unknown properties/clauses (defensive design)
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER SCHEMA action
#[derive(Debug, Clone)]
pub struct AstAlterSchemaAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    pub kind: AstAlterSchemaActionKind,
}

/// ALTER SCHEMA action kinds
#[derive(Debug, Clone)]
pub enum AstAlterSchemaActionKind {
    /// RENAME TO new_name
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// SWAP WITH other_schema
    SwapWith {
        swap_span: Span,
        with_span: Span,
        other_schema_span: Span,
    },
    /// SET property = value [, ...]
    SetProperties {
        set_span: Span,
        /// Span covering all property assignments
        properties_span: Span,
    },
    /// UNSET property [, ...]
    UnsetProperties {
        unset_span: Span,
        /// Span covering the property names
        properties_span: Span,
    },
    /// SET TAG tag = value [, ...]
    SetTag {
        set_span: Span,
        tag_span: Span,
        /// Span covering tag assignments
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG tag [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        /// Span covering tag names
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// SET COMMENT = '...'
    SetComment { set_span: Span, comment_span: Span },
    /// UNSET COMMENT
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },
    /// ENABLE MANAGED ACCESS
    EnableManagedAccess {
        enable_span: Span,
        managed_access_span: Span,
    },
    /// DISABLE MANAGED ACCESS
    DisableManagedAccess {
        disable_span: Span,
        managed_access_span: Span,
    },
    /// SET MANAGED ACCESS (Snowflake alternate spelling to ENABLE MANAGED ACCESS)
    SetManagedAccess {
        set_span: Span,
        managed_access_span: Span,
    },
    /// UNSET MANAGED ACCESS (Snowflake alternate spelling to DISABLE MANAGED ACCESS)
    UnsetManagedAccess {
        unset_span: Span,
        managed_access_span: Span,
    },
    /// Databricks `SET MANAGED LOCATION '<path>'`: where the schema's
    /// managed tables are stored.
    SetManagedLocation {
        set_span: Span,
        /// The path's string literal.
        location_span: Span,
    },
    /// SET DBPROPERTIES (key = val, ...) (Databricks)
    SetDbProperties {
        set_span: Option<Span>,
        dbproperties_span: Span,
    },
    /// `[SET] OWNER TO principal` (Databricks)
    OwnerTo {
        set_span: Option<Span>,
        owner_span: Span,
        to_span: Span,
        principal_span: Span,
    },
    /// {ENABLE | DISABLE | INHERIT} PREDICTIVE OPTIMIZATION (Databricks)
    PredictiveOptimization {
        /// Span of ENABLE, DISABLE, or INHERIT keyword
        action_span: Span,
        /// Span covering PREDICTIVE OPTIMIZATION
        predictive_optimization_span: Span,
    },
    /// DEFAULT COLLATION name (Databricks)
    DefaultCollation {
        default_span: Span,
        collation_span: Span,
        collation_name_span: Span,
    },
    /// SET TAGS (Databricks - note: TAGS is Identifier, not Keyword)
    SetTags {
        set_span: Span,
        tags_span: Span,
        assignments_span: Span,
    },
    /// UNSET TAGS (Databricks - note: TAGS is Identifier, not Keyword)
    UnsetTags {
        unset_span: Span,
        tags_span: Span,
        tag_list_span: Span,
    },
    /// T-SQL `TRANSFER [<entity type> ::] securable`: a securable moved
    /// into the schema from the schema its name is written with.
    Transfer {
        transfer_span: Span,
        /// The entity type written before `::`; `None` where the statement
        /// writes none, which T-SQL reads as an object.
        entity: Option<AstSchemaTransferEntity>,
        /// The securable's name, with the schema it leaves.
        securable_span: Span,
    },
    /// Unknown action (defensive design)
    Unknown(AstUnknownClause),
}

impl AstAlterSchema {
    /// The object T-SQL's `TRANSFER [<entity> ::] <object>` moves into the
    /// schema, with the entity type written.
    pub fn transferred(&self) -> Option<(Option<AstSchemaTransferEntity>, Span)> {
        use AstAlterSchemaActionKind as Kind;
        match &self.action.kind {
            Kind::Transfer {
                entity,
                securable_span,
                ..
            } => Some((*entity, *securable_span)),
            Kind::RenameTo { .. }
            | Kind::SwapWith { .. }
            | Kind::SetProperties { .. }
            | Kind::UnsetProperties { .. }
            | Kind::SetTag { .. }
            | Kind::UnsetTag { .. }
            | Kind::SetComment { .. }
            | Kind::UnsetComment { .. }
            | Kind::EnableManagedAccess { .. }
            | Kind::DisableManagedAccess { .. }
            | Kind::SetManagedAccess { .. }
            | Kind::UnsetManagedAccess { .. }
            | Kind::SetManagedLocation { .. }
            | Kind::SetDbProperties { .. }
            | Kind::OwnerTo { .. }
            | Kind::PredictiveOptimization { .. }
            | Kind::DefaultCollation { .. }
            | Kind::SetTags { .. }
            | Kind::UnsetTags { .. }
            | Kind::Unknown(_) => None,
        }
    }
}

/// The entity type of a T-SQL `ALTER SCHEMA … TRANSFER`, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstSchemaTransferEntity {
    pub kind: AstSchemaTransferEntityKind,
    /// The entity type's words and the `::` after them.
    pub span: Span,
}

/// Which class of securable a T-SQL `ALTER SCHEMA … TRANSFER` moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSchemaTransferEntityKind {
    /// `OBJECT`: a table, view, routine, synonym or queue.
    Object,
    /// `TYPE`: a user-defined type.
    Type,
    /// `XML SCHEMA COLLECTION`.
    XmlSchemaCollection,
}

/// DROP SCHEMA statement.
#[derive(Debug, Clone)]
pub struct AstDropSchema {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP SCHEMA statement
    pub span: Span,
    /// Span covering DROP keyword
    pub drop_span: Span,
    /// Span covering SCHEMA keyword
    pub schema_span: Span,
    /// Optional IF EXISTS span
    pub if_exists_span: Option<Span>,
    /// Span covering the schema name (may be qualified)
    pub name_span: Span,
    /// Optional CASCADE or RESTRICT span
    pub cascade_restrict_span: Option<Span>,
    /// Which of `CASCADE` or `RESTRICT` is written, where one is.
    pub cascade: Option<AstCascadeMode>,
}

/// UNDROP SCHEMA statement.
#[derive(Debug, Clone)]
pub struct AstUndropSchema {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire UNDROP SCHEMA statement
    pub span: Span,
    /// Span covering UNDROP keyword
    pub undrop_span: Span,
    /// Span covering SCHEMA keyword
    pub schema_span: Span,
    /// Span covering the schema name (may be qualified)
    pub name_span: Span,
}

/// UNDROP TABLE statement. Databricks also restores a materialized view
/// with it, and names the relation by its id.
#[derive(Debug, Clone)]
pub struct AstUndropTable {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire UNDROP TABLE statement
    pub span: Span,
    /// Span covering UNDROP keyword
    pub undrop_span: Span,
    /// Span covering the `TABLE` keyword, `MATERIALIZED VIEW` or `VOLUME`
    pub table_span: Span,
    /// What the statement restores.
    pub object: AstUndropObject,
    /// The relation the statement restores.
    pub target: AstUndropTarget,
}

/// What an `UNDROP TABLE`, `UNDROP MATERIALIZED VIEW` or Databricks
/// `UNDROP VOLUME` restores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstUndropObject {
    Table,
    MaterializedView,
    Volume,
}

/// How an `UNDROP` names its relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstUndropTarget {
    /// By name (may be qualified): the name's span.
    Name(Span),
    /// `WITH ID '<id>'`: the span of the id string.
    Id(Span),
}

/// Snowflake UNDROP TYPE statement
///
/// `UNDROP TYPE <name>`
#[derive(Debug, Clone)]
pub struct AstUndropType {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire UNDROP TYPE statement
    pub span: Span,
    /// Span covering UNDROP keyword
    pub undrop_span: Span,
    /// Span covering TYPE keyword
    pub type_span: Span,
    /// Span covering the type name (may be qualified)
    pub name_span: Span,
}

// ============================================================================
// END DATABASE AND SCHEMA STATEMENTS
// ============================================================================

// ============================================================================
// TAG STATEMENTS (Snowflake object tagging)
// ============================================================================

/// CREATE TAG statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] TAG [IF NOT EXISTS] <name>
///     [ALLOWED_VALUES '<v1>' [, ...]]
///     [PROPAGATE = <mode> [ON_CONFLICT = <resolution>]]
///     [COMMENT = '<string>']
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateTag {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE TAG statement
    pub span: Span,

    // Keyword spans
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub tag_span: Span,
    pub if_not_exists_span: Option<Span>,

    /// Span covering the tag name (may be qualified: db.schema.name)
    pub name_span: Span,

    /// `ALLOWED_VALUES '<v1>' [, ...]` clause if present
    pub allowed_values: Option<AstTagAllowedValues>,
    /// `PROPAGATE = <mode>` clause if present
    pub propagate: Option<AstTagPropagate>,
    /// `ON_CONFLICT = <resolution>` clause if present
    pub on_conflict: Option<AstTagOnConflict>,
    /// Span covering `COMMENT = '<string>'` if present
    pub comment_span: Option<Span>,

    /// Defensive design for future Snowflake additions
    pub extras: Vec<AstUnknownClause>,
}

/// `ALLOWED_VALUES '<v1>' [, ...]` clause, its list bare or in
/// parentheses. No `=` between the keyword and the value list.
#[derive(Debug, Clone)]
pub struct AstTagAllowedValues {
    /// Span covering the ALLOWED_VALUES keyword (Identifier token)
    pub keyword_span: Span,
    /// Span covering the full comma-separated literal list, its parentheses
    /// included
    pub values_span: Span,
    /// Span of each string literal in the list
    pub value_spans: Vec<Span>,
}

/// `PROPAGATE = <mode>` clause. Mode is a bare identifier
/// (ON_DEPENDENCY_AND_DATA_MOVEMENT | ON_DEPENDENCY | ON_DATA_MOVEMENT).
#[derive(Debug, Clone)]
pub struct AstTagPropagate {
    /// Span covering the PROPAGATE keyword (Identifier token)
    pub keyword_span: Span,
    /// Span covering the mode identifier
    pub value_span: Span,
}

/// `ON_CONFLICT = <resolution>` clause. Resolution is either a bare
/// identifier (ALLOWED_VALUES_SEQUENCE) or a string literal.
#[derive(Debug, Clone)]
pub struct AstTagOnConflict {
    /// Span covering the ON_CONFLICT keyword (Identifier token)
    pub keyword_span: Span,
    /// Span covering the resolution value
    pub value_span: Span,
}

/// ALTER TAG statement (Snowflake).
///
/// Syntax variants:
/// - `ALTER TAG [IF EXISTS] <name> RENAME TO <new_name>`
/// - `ALTER TAG [IF EXISTS] <name> {ADD | DROP} ALLOWED_VALUES '<v1>' [, ...]`
/// - `ALTER TAG [IF EXISTS] <name> SET [ALLOWED_VALUES ...] [PROPAGATE = ...] [COMMENT = ...]`
/// - `ALTER TAG [IF EXISTS] <name> UNSET {ALLOWED_VALUES | PROPAGATE | ON_CONFLICT | COMMENT}`
/// - `ALTER TAG [IF EXISTS] <name> SET MASKING POLICY <p> [, MASKING POLICY <p2> ...] [FORCE]`
/// - `ALTER TAG [IF EXISTS] <name> UNSET MASKING POLICY <p> [, MASKING POLICY <p2> ...]`
/// - `ALTER TAG [IF EXISTS] <name> UNSET DCM PROJECT`
#[derive(Debug, Clone)]
pub struct AstAlterTag {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER TAG statement
    pub span: Span,

    // Keyword spans
    pub alter_span: Span,
    pub tag_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the tag name (may be qualified)
    pub name_span: Span,

    /// Span covering the action portion of the statement
    pub action_span: Span,
    /// The action to perform
    pub action: AstAlterTagAction,
}

/// A single action within an ALTER TAG statement.
#[derive(Debug, Clone)]
pub struct AstAlterTagAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering this action
    pub span: Span,
    /// The kind of action
    pub kind: AstAlterTagActionKind,
}

/// The kind of action in an ALTER TAG statement.
#[derive(Debug, Clone)]
pub enum AstAlterTagActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `ADD ALLOWED_VALUES '<v1>' [, ...]`
    AddAllowedValues {
        add_span: Span,
        values: AstTagAllowedValues,
    },

    /// `DROP ALLOWED_VALUES '<v1>' [, ...]`
    DropAllowedValues {
        drop_span: Span,
        values: AstTagAllowedValues,
    },

    /// SET [ALLOWED_VALUES ...] [PROPAGATE = ... [ON_CONFLICT = ...]] [COMMENT = ...]
    /// Clauses may co-occur in a single SET.
    Set {
        set_span: Span,
        allowed_values: Option<AstTagAllowedValues>,
        propagate: Option<AstTagPropagate>,
        on_conflict: Option<AstTagOnConflict>,
        /// Span covering `COMMENT = '<string>'` if present
        comment_span: Option<Span>,
    },

    /// UNSET {ALLOWED_VALUES | PROPAGATE | ON_CONFLICT | COMMENT}
    Unset {
        unset_span: Span,
        property: AstTagUnsetProperty,
    },

    /// `SET MASKING POLICY <p> [, MASKING POLICY <p2> ...] [FORCE]`
    SetMaskingPolicies {
        set_span: Span,
        policies: Vec<AstTagPolicyRef>,
        force_span: Option<Span>,
    },

    /// `UNSET MASKING POLICY <p> [, MASKING POLICY <p2> ...]`
    UnsetMaskingPolicies {
        unset_span: Span,
        policies: Vec<AstTagPolicyRef>,
    },

    /// UNSET DCM PROJECT
    UnsetDcmProject {
        unset_span: Span,
        /// Span covering the DCM PROJECT tokens
        dcm_project_span: Span,
    },
}

/// Tag property named by an UNSET action.
#[derive(Debug, Clone)]
pub enum AstTagUnsetProperty {
    AllowedValues { span: Span },
    Propagate { span: Span },
    OnConflict { span: Span },
    Comment { span: Span },
}

/// One `MASKING POLICY <name>` element in a SET/UNSET MASKING POLICY list.
#[derive(Debug, Clone)]
pub struct AstTagPolicyRef {
    /// Span covering the MASKING POLICY keyword pair
    pub masking_policy_span: Span,
    /// Span covering the policy name (may be qualified)
    pub name_span: Span,
}

/// Snowflake UNDROP TAG statement
///
/// `UNDROP TAG <name>`
#[derive(Debug, Clone)]
pub struct AstUndropTag {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire UNDROP TAG statement
    pub span: Span,
    /// Span covering UNDROP keyword
    pub undrop_span: Span,
    /// Span covering TAG keyword
    pub tag_span: Span,
    /// Span covering the tag name (may be qualified)
    pub name_span: Span,
}

/// Snowflake CREATE FILE FORMAT statement.
///
/// `CREATE [OR REPLACE] [{TEMP | TEMPORARY | VOLATILE}] FILE FORMAT
///  [IF NOT EXISTS] <name> [TYPE = <type>] [<formatTypeOptions>] [COMMENT = '<s>']`
///
/// `TYPE`, `COMPRESSION`, `COMMENT`, and the format-type options are all
/// captured uniformly as [`AstObjectProperty`] `KEY = value` pairs (no
/// delimiter between pairs; `COMPRESSION`/`TYPE`/`COMMENT` lex as keywords).
#[derive(Debug, Clone)]
pub struct AstCreateFileFormat {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE FILE FORMAT statement
    pub span: Span,

    // Keyword spans
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span of the TEMP / TEMPORARY / VOLATILE transience keyword, if present
    pub transient_span: Option<Span>,
    /// True when the transience keyword was VOLATILE (no Fail-safe), as
    /// distinct from TEMP / TEMPORARY.
    pub volatile: bool,
    /// Span covering the `FILE FORMAT` keyword pair
    pub file_format_span: Span,
    pub if_not_exists_span: Option<Span>,

    /// Span covering the file-format name (may be qualified: db.schema.name)
    pub name_span: Span,

    /// `KEY = value` property bag (TYPE, COMPRESSION, format options, COMMENT)
    pub properties: Vec<AstObjectProperty>,
}

/// Snowflake ALTER FILE FORMAT statement.
///
/// `ALTER FILE FORMAT [IF EXISTS] <name> RENAME TO <new_name>`
/// `ALTER FILE FORMAT [IF EXISTS] <name> SET <formatTypeOptions> [COMMENT = '<s>']`
#[derive(Debug, Clone)]
pub struct AstAlterFileFormat {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER FILE FORMAT statement
    pub span: Span,

    // Keyword spans
    pub alter_span: Span,
    pub file_format_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the file-format name (may be qualified)
    pub name_span: Span,

    /// Span covering the action portion of the statement
    pub action_span: Span,
    /// The action to perform
    pub action: AstAlterFileFormatActionKind,
}

/// The kind of action in an ALTER FILE FORMAT statement.
#[derive(Debug, Clone)]
pub enum AstAlterFileFormatActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `SET <formatTypeOptions> [COMMENT = '<s>']`
    Set {
        set_span: Span,
        properties: Vec<AstObjectProperty>,
    },
}
