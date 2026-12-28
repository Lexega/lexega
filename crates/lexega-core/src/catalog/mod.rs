// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

pub mod definitions;
pub mod provider;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use crate::context::node_metadata::{IdentKey, TableRef};
use crate::context_fold::RoutinePlace;
use crate::ir::normalize::{keys_read_alike, scoped_folding, NameKind, QuotedHandling};
use crate::ir::normalize_identifier_as;
pub use definitions::{
    AgentJobStep, CatalogDefinition, DefinedParameter, DefinedRoutine, DefinitionKind,
    DefinitionName, DefinitionPlace, DefinitionStore, DefinitionText, RunsAs, TextForm, TextHeld,
    UnreadDefinitions, WhyUnavailable,
};
pub use provider::{
    builtin_provider_names, default_provider, provider_by_name, CatalogProvider, UnquotedIdentCase,
};

/// The schema version of a snapshot that holds no definitions.
pub const CATALOG_SCHEMA_VERSION: u32 = 2;

/// The schema version of a snapshot that holds object definitions.
pub const CATALOG_SCHEMA_VERSION_WITH_DEFINITIONS: u32 = 3;

#[derive(Debug)]
pub enum CatalogError {
    Io(std::io::Error),
    Parse(String),
    Serialize(serde_json::Error),
    SchemaVersionMismatch {
        expected: u32,
        found: u32,
    },
    DuplicateEntry {
        kind: &'static str,
        key: String,
    },
    /// A definition's text is not the one the snapshot refers to.
    Corrupt {
        sha256: String,
        reason: String,
    },
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogError::Io(e) => write!(f, "I/O error: {e}"),
            CatalogError::Parse(e) => write!(f, "Parse error: {e}"),
            CatalogError::Serialize(e) => write!(f, "Serialization error: {e}"),
            CatalogError::SchemaVersionMismatch { expected, found } => write!(
                f,
                "Catalog schema version mismatch: expected {expected} or \
                 {CATALOG_SCHEMA_VERSION_WITH_DEFINITIONS}, found {found}"
            ),
            CatalogError::Corrupt { sha256, reason } => {
                write!(f, "The definition {sha256} cannot be used: {reason}")
            }
            CatalogError::DuplicateEntry { kind, key } => {
                write!(f, "Duplicate catalog entry ({kind}): {key}")
            }
        }
    }
}

impl std::error::Error for CatalogError {}

impl From<std::io::Error> for CatalogError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// A name in the catalog snapshot with explicit case-sensitivity.
///
/// Snowflake semantics:
/// - Unquoted identifiers are effectively case-insensitive (folded to UPPERCASE).
/// - Quoted identifiers are case-sensitive.
///
/// The snapshot generator should set `case_sensitive=true` for quoted identifiers.
/// During deserialization, if `case_sensitive: true`, the name is wrapped in quotes
/// so that `normalize_identifier()` will preserve its case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct CatalogIdent {
    pub name: String,
}

// Custom deserializer to handle EITHER:
// - A plain string: "MY_TABLE" (case-insensitive)
// - An object: { "name": "...", "case_sensitive": bool }
// For case_sensitive=true, the name is wrapped in quotes for normalize_identifier() to work correctly
impl<'de> serde::Deserialize<'de> for CatalogIdent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};

        struct CatalogIdentVisitor;

        impl<'de> Visitor<'de> for CatalogIdentVisitor {
            type Value = CatalogIdent;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string or an object with 'name' field")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CatalogIdent {
                    name: v.to_string(),
                })
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CatalogIdent { name: v })
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut name: Option<String> = None;
                let mut case_sensitive: bool = false;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            name = Some(map.next_value()?);
                        }
                        "case_sensitive" => {
                            case_sensitive = map.next_value()?;
                        }
                        _ => {
                            // Skip unknown fields
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }

                let raw_name = name.ok_or_else(|| de::Error::missing_field("name"))?;

                // A case-sensitive name is held as a statement writes it, in
                // quotes, unless the catalog wrote it so.
                let final_name = match case_sensitive && !is_double_quoted(&raw_name) {
                    true => double_quoted(&raw_name),
                    false => raw_name,
                };

                Ok(CatalogIdent { name: final_name })
            }
        }

        deserializer.deserialize_any(CatalogIdentVisitor)
    }
}

/// `name` as a statement writes it in double quotes.
fn double_quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Whether `name` is written in double quotes: every quote between the first
/// and the last is written twice.
fn is_double_quoted(name: &str) -> bool {
    name.starts_with('"')
        && crate::dialect::quoted_name_text(name).is_some_and(|text| double_quoted(&text) == name)
}

impl CatalogIdent {
    /// Get the normalized key for lookups (Snowflake default: uppercase unquoted).
    ///
    /// For provider-aware normalization, use [`key_for`](Self::key_for) instead.
    pub fn key(&self) -> String {
        normalize_identifier_as(&self.name, crate::dialect::NameKind::Relation)
    }

    /// Get the normalized key using a specific provider's identifier rules.
    ///
    /// This is the preferred method when a `CatalogProvider` is available.
    pub fn key_for(&self, provider: &dyn CatalogProvider) -> String {
        provider.normalize_identifier(&self.name)
    }

    /// The normalized key of a column's name under `provider`'s rules for
    /// columns.
    pub fn column_key_for(&self, provider: &dyn CatalogProvider) -> String {
        provider.normalize_column(&self.name)
    }

    /// The relation's, schema's or database's name as the dialect of the
    /// analysis running on the thread reads it. The double quotes the catalog
    /// keeps a case-sensitive name in are no part of it where that dialect
    /// reads them as no quotes (BigQuery, MySQL).
    #[doc(hidden)]
    pub fn relation_key(&self) -> IdentKey {
        let kind = crate::dialect::NameKind::Relation;
        match crate::dialect::identifier_quoted_inner(self.name.trim()) {
            Some(_) => IdentKey::new_as(&self.name, kind),
            None => IdentKey::new_as(&self.display_name(), kind),
        }
    }

    /// Get the display name (quotes stripped, original case preserved for quoted identifiers).
    /// Use this for finding generation and user-facing output.
    pub fn display_name(&self) -> std::borrow::Cow<'_, str> {
        provider::strip_quoting(self.name.trim()).0
    }

    pub fn from_name(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    /// Build a `CatalogIdent` from a raw SQL identifier token.
    ///
    /// Preserves quotes if present - normalize_identifier() will detect them
    /// and handle case sensitivity appropriately.
    pub fn from_sql_ident(raw: &str) -> Self {
        Self {
            name: raw.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSnapshot {
    pub schema_version: u32,

    #[serde(default)]
    pub generated_at: Option<DateTime<Utc>>,

    /// Free-form source descriptor (e.g., "snowsql", "python-connector", "dbt").
    #[serde(default)]
    pub source: Option<String>,

    /// The data platform that produced this snapshot.
    ///
    /// Determines identifier normalization rules (e.g., Snowflake → uppercase,
    /// PostgreSQL → lowercase, BigQuery → preserve case).
    ///
    /// When absent, defaults to `"snowflake"` for backward compatibility.
    #[serde(default)]
    pub provider: Option<String>,

    #[serde(default)]
    pub databases: Vec<CatalogDatabase>,

    /// Governance policies extracted from ACCOUNT_USAGE.
    ///
    /// These are account-level objects (not scoped to a single database).
    #[serde(default)]
    pub policies: Vec<CatalogPolicy>,

    /// Policy-to-table/column bindings from POLICY_REFERENCES.
    #[serde(default)]
    pub policy_references: Vec<CatalogPolicyReference>,

    /// Grant graph for effective access analysis.
    ///
    /// Contains role hierarchy, object privileges, and user-role assignments.
    /// Used to compute transitive access impact when analyzing GRANT/REVOKE statements.
    #[serde(default)]
    pub grants: Option<CatalogGrants>,

    /// The definitions of the objects that carry SQL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub definitions: Vec<CatalogDefinition>,

    /// The kinds of object that could not be listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub definitions_unread: Vec<UnreadDefinitions>,

    /// When the listing of the definitions started, by the database's own
    /// clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed_at: Option<DateTime<Utc>>,

    /// What the snapshot lists of the warehouse. Not read from or written
    /// to a catalog file: a snapshot read from one is an inventory.
    #[serde(skip)]
    pub listing: CatalogListing,
}

/// What a [`CatalogSnapshot`] lists of the warehouse.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CatalogListing {
    /// Every table of the schemas it holds, and every column of each
    /// table that lists any: a table or column it does not list is not
    /// there.
    #[default]
    Inventory,
    /// Only the tables and columns some declaration names: a table it
    /// does not list is not known to be missing, and the columns of one
    /// it lists are not known to be all it has.
    Named,
}

// ============================================================================
// Grant Graph Types (for effective access analysis)
// ============================================================================

/// Grant graph for computing effective access changes.
///
/// This enables pre-execution analysis of GRANT/REVOKE statements by modeling
/// the full role hierarchy and privilege graph.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogGrants {
    /// Role hierarchy edges: role A granted to role B (B inherits A's privileges).
    #[serde(default)]
    pub role_hierarchy: Vec<CatalogRoleEdge>,

    /// Object privilege edges: role has privilege on object.
    #[serde(default)]
    pub object_privileges: Vec<CatalogObjectPrivilege>,

    /// User-to-role assignments.
    #[serde(default)]
    pub user_roles: Vec<CatalogUserRole>,
}

/// A role hierarchy edge: GRANT ROLE parent TO ROLE child.
///
/// A role or user name of the grant graph is a [`CatalogIdent`], as a
/// table's is: a plain string is matched as the dialect folds a bare name,
/// and one marked `case_sensitive` (a role created quoted, such as
/// `"Data Eng"`) by its exact text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogRoleEdge {
    /// Role being granted (the parent in the hierarchy).
    #[serde(rename = "parent")]
    pub parent_role: CatalogIdent,

    /// Role receiving the grant (the child, inherits parent's privileges).
    #[serde(rename = "child")]
    pub child_role: CatalogIdent,

    /// WITH GRANT OPTION modifier.
    #[serde(default)]
    pub grant_option: bool,
}

/// An object privilege grant: role has privilege on object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogObjectPrivilege {
    /// Role with the privilege.
    pub role: CatalogIdent,

    /// Privilege type (SELECT, INSERT, USAGE, OWNERSHIP, etc.).
    pub privilege: String,

    /// Object type (TABLE, VIEW, SCHEMA, DATABASE, etc.).
    pub object_type: String,

    /// Fully qualified object name (DB.SCHEMA.OBJECT).
    #[serde(rename = "object")]
    pub object_fqn: String,
}

/// A user-to-role assignment: user has role.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogUserRole {
    /// User name.
    pub user: CatalogIdent,

    /// Role assigned to the user.
    pub role: CatalogIdent,
}

/// Governance-as-code input to [`CatalogSnapshot::enrich_column_tags`]:
/// one source column's declared tags, addressed by resolved
/// `database.schema.table`. Kept catalog-local so this layer never
/// depends on the dbt front-end (the caller maps its own type in).
#[derive(Debug, Clone)]
pub struct ColumnTagOverlay {
    /// `db.schema.table` or `schema.table`.
    pub full_ref: String,
    pub column: String,
    pub tag_names: Vec<String>,
}

impl CatalogSnapshot {
    /// Content identity of the snapshot, including any tag overlay unioned
    /// in before index build. Deterministic for structs (no maps); compact
    /// serialization.
    pub fn sha256_hex(&self) -> Result<String, serde_json::Error> {
        let json = serde_json::to_vec(self)?;
        let mut hasher = Sha256::new();
        hasher.update(&json);
        Ok(format!("{:x}", hasher.finalize()))
    }

    pub fn validate_version(&self) -> Result<(), CatalogError> {
        let read = [
            CATALOG_SCHEMA_VERSION,
            CATALOG_SCHEMA_VERSION_WITH_DEFINITIONS,
        ];
        if !read.contains(&self.schema_version) {
            return Err(CatalogError::SchemaVersionMismatch {
                expected: CATALOG_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        Ok(())
    }

    pub fn load_from_path(path: &Path) -> Result<Self, CatalogError> {
        let content = fs::read_to_string(path)?;
        let content = crate::extract::strip_bom(&content);
        let snapshot: CatalogSnapshot = if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        {
            serde_yaml_ng::from_str(content)
                .map_err(|e| CatalogError::Parse(format!("YAML: {e}")))?
        } else {
            serde_json::from_str(content).map_err(|e| CatalogError::Parse(format!("JSON: {e}")))?
        };

        snapshot.validate_version()?;
        Ok(snapshot)
    }

    /// Union governance-as-code column tags into the snapshot before the
    /// index is built. A name is matched as an index built with `provider`
    /// finds it ([`CatalogIdent::key_for`]); warehouse tags already present
    /// are never dropped, and a tag already on the column is not duplicated.
    /// Returns the number of `(column, tag)` pairs newly applied.
    pub fn enrich_column_tags(
        &mut self,
        overlay: &[ColumnTagOverlay],
        provider: &dyn CatalogProvider,
    ) -> usize {
        let key = |name: &str| provider.normalize_identifier(name);
        let mut applied = 0;
        for entry in overlay {
            // `db.schema.table` or `schema.table`; anything else is skipped
            // rather than guessed at.
            let parts: Vec<&str> = entry.full_ref.split('.').collect();
            let (want_db, want_schema, want_table) = if parts.len() == 3 {
                (Some(key(parts[0])), key(parts[1]), key(parts[2]))
            } else if parts.len() == 2 {
                (None, key(parts[0]), key(parts[1]))
            } else {
                continue;
            };
            let want_col = provider.normalize_column(&entry.column);

            for db in &mut self.databases {
                if let Some(ref wdb) = want_db {
                    if db.name.key_for(provider) != *wdb {
                        continue;
                    }
                }
                for schema in &mut db.schemas {
                    if schema.name.key_for(provider) != want_schema {
                        continue;
                    }
                    for table in &mut schema.tables {
                        if table.name.key_for(provider) != want_table {
                            continue;
                        }
                        for column in &mut table.columns {
                            if column.name.column_key_for(provider) != want_col {
                                continue;
                            }
                            for tag_name in &entry.tag_names {
                                if column.tags.iter().any(|t| t.tag_name == *tag_name) {
                                    continue;
                                }
                                column.tags.push(CatalogTag {
                                    tag_database: None,
                                    tag_schema: None,
                                    tag_name: tag_name.clone(),
                                    tag_value: None,
                                });
                                applied += 1;
                            }
                        }
                    }
                }
            }
        }
        applied
    }

    /// Synthesize a minimal snapshot from governance-as-code column tags alone,
    /// for when no warehouse `--catalog` is supplied but the dbt project
    /// declares source-column tags. Only the `database.schema.table.column`
    /// entries named in `overlay` (and their tags) are fabricated — nothing is
    /// invented beyond what the project declared. A 2-part `schema.table` ref is
    /// qualified with `default_database` (the dbt target database); without one
    /// it cannot be placed and is skipped. Two names are one entry where an
    /// index built with `provider` finds them as one ([`CatalogIdent::key_for`]);
    /// index the result with that provider. Its listing is
    /// [`CatalogListing::Named`].
    pub fn from_source_column_tags(
        overlay: &[ColumnTagOverlay],
        default_database: Option<&str>,
        provider: &dyn CatalogProvider,
    ) -> Self {
        let key = |name: &str| provider.normalize_identifier(name);
        let mut databases: Vec<CatalogDatabase> = Vec::new();

        for entry in overlay {
            // Same decomposition as `enrich_column_tags`; anything else skipped.
            let parts: Vec<&str> = entry.full_ref.split('.').collect();
            let (db_name, schema_name, table_name) = if parts.len() == 3 {
                (parts[0], parts[1], parts[2])
            } else if parts.len() == 2 {
                match default_database {
                    Some(db) => (db, parts[0], parts[1]),
                    None => continue,
                }
            } else {
                continue;
            };

            let db_key = key(db_name);
            let db_idx = match databases
                .iter()
                .position(|d| d.name.key_for(provider) == db_key)
            {
                Some(i) => i,
                None => {
                    databases.push(CatalogDatabase {
                        name: CatalogIdent::from_name(db_name),
                        schemas: Vec::new(),
                    });
                    databases.len() - 1
                }
            };

            let schema_key = key(schema_name);
            let schema_idx = match databases[db_idx]
                .schemas
                .iter()
                .position(|s| s.name.key_for(provider) == schema_key)
            {
                Some(i) => i,
                None => {
                    databases[db_idx].schemas.push(CatalogSchema {
                        name: CatalogIdent::from_name(schema_name),
                        tables: Vec::new(),
                    });
                    databases[db_idx].schemas.len() - 1
                }
            };

            let table_key = key(table_name);
            let table_idx = match databases[db_idx].schemas[schema_idx]
                .tables
                .iter()
                .position(|t| t.name.key_for(provider) == table_key)
            {
                Some(i) => i,
                None => {
                    databases[db_idx].schemas[schema_idx]
                        .tables
                        .push(CatalogTable {
                            format: None,
                            name: CatalogIdent::from_name(table_name),
                            kind: CatalogTableKind::Table,
                            columns: Vec::new(),
                            row_count_estimate: None,
                            row_count_estimate_as_of: None,
                            bytes_estimate: None,
                            bytes_estimate_as_of: None,
                            constraints: Vec::new(),
                            comment: None,
                            tags: Vec::new(),
                            columns_in_order: false,
                        });
                    databases[db_idx].schemas[schema_idx].tables.len() - 1
                }
            };

            let table = &mut databases[db_idx].schemas[schema_idx].tables[table_idx];
            let col_key = provider.normalize_column(&entry.column);
            let col_idx = match table
                .columns
                .iter()
                .position(|c| c.name.column_key_for(provider) == col_key)
            {
                Some(i) => i,
                None => {
                    table.columns.push(CatalogColumn {
                        declared: Default::default(),
                        name: CatalogIdent::from_name(entry.column.as_str()),
                        data_type: None,
                        nullable: None,
                        tags: Vec::new(),
                    });
                    table.columns.len() - 1
                }
            };

            let col_tags = &mut table.columns[col_idx].tags;
            for tag_name in &entry.tag_names {
                if col_tags.iter().any(|t| t.tag_name == *tag_name) {
                    continue;
                }
                col_tags.push(CatalogTag {
                    tag_database: None,
                    tag_schema: None,
                    tag_name: tag_name.clone(),
                    tag_value: None,
                });
            }
        }

        CatalogSnapshot {
            definitions: Vec::new(),
            definitions_unread: Vec::new(),
            listed_at: None,
            schema_version: CATALOG_SCHEMA_VERSION,
            generated_at: None,
            source: Some("dbt".to_string()),
            provider: None,
            databases,
            policies: Vec::new(),
            policy_references: Vec::new(),
            grants: None,
            listing: CatalogListing::Named,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogDatabase {
    pub name: CatalogIdent,

    #[serde(default)]
    pub schemas: Vec<CatalogSchema>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSchema {
    pub name: CatalogIdent,

    #[serde(default)]
    pub tables: Vec<CatalogTable>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CatalogTableKind {
    Table,
    View,
    MaterializedView,
    ExternalTable,
    /// Session-scoped temporary table. Catalogs that surface
    /// declared TEMPORARY tables (e.g. dbt's
    /// `materialized='temporary_table'` config) populate this;
    /// per-session auto-created temp tables are typically not in
    /// catalog metadata. Drives `Q-TBL-TEMP-REF-CENH`.
    Temporary,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogTable {
    pub name: CatalogIdent,

    #[serde(default)]
    pub kind: CatalogTableKind,

    #[serde(default)]
    pub columns: Vec<CatalogColumn>,

    /// Whether `columns` lists the table's columns in the order the table
    /// declares them, so that a position (`$1`, an alias's column list)
    /// reads the column listed there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub columns_in_order: bool,

    /// Optional statistics provided by the snapshot generator.
    ///
    /// For Snowflake, this is typically best-effort/approximate and can be stale.
    #[serde(default)]
    pub row_count_estimate: Option<u64>,

    /// Timestamp for when `row_count` was captured (if known).
    #[serde(default)]
    pub row_count_estimate_as_of: Option<DateTime<Utc>>,

    /// Best-effort/approximate bytes (scan bytes) from Snowflake metadata (optional).
    #[serde(default)]
    pub bytes_estimate: Option<u64>,

    /// Timestamp for when `bytes_estimate` was captured (if known).
    #[serde(default)]
    pub bytes_estimate_as_of: Option<DateTime<Utc>>,

    /// Constraints for the table (optional; may be incomplete depending on privileges).
    #[serde(default)]
    pub constraints: Vec<CatalogConstraint>,

    #[serde(default)]
    pub comment: Option<String>,

    /// Tags attached to this table from ACCOUNT_USAGE.TAG_REFERENCES.
    #[serde(default)]
    pub tags: Vec<CatalogTag>,

    /// How the table stores its data, where the platform's catalog says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<CatalogTableFormat>,
}

/// How a table stores its data ([`CatalogTable::format`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogTableFormat {
    /// Delta Lake: Databricks' `DELTA`, and its Delta tables that also write
    /// Iceberg or Hudi metadata (`DELTA_UNIFORM_ICEBERG`,
    /// `DELTA_UNIFORM_HUDI`).
    Delta,
    /// Another format, as the catalog names it (`PARQUET`, `CSV`, …).
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CatalogConstraintKind {
    PrimaryKey,
    Unique,
    ForeignKey,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogObjectName {
    pub database: CatalogIdent,
    pub schema: CatalogIdent,
    pub name: CatalogIdent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogConstraint {
    #[serde(default)]
    pub kind: CatalogConstraintKind,

    #[serde(default)]
    pub name: Option<String>,

    #[serde(default)]
    pub columns: Vec<CatalogIdent>,

    /// Referenced table (for foreign keys).
    #[serde(default)]
    pub ref_table: Option<CatalogObjectName>,

    /// Referenced columns (for foreign keys).
    #[serde(default)]
    pub ref_columns: Vec<CatalogIdent>,

    /// Whether the constraint is enforced (Snowflake constraints can be informational).
    #[serde(default)]
    pub enforced: Option<bool>,

    /// Whether the constraint is relied on for rewrite.
    #[serde(default)]
    pub rely: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CatalogColumn {
    pub name: CatalogIdent,

    /// Snowflake type name / display type (snapshot generator decides the exact format).
    #[serde(default)]
    pub data_type: Option<String>,

    /// Nullability if known.
    #[serde(default)]
    pub nullable: Option<bool>,

    /// Tags attached to this column from ACCOUNT_USAGE.TAG_REFERENCES.
    #[serde(default)]
    pub tags: Vec<CatalogTag>,

    /// What declares the type and the nullability above; a catalog file's
    /// are the catalog's.
    #[serde(skip)]
    pub declared: ColumnDeclaredFrom,
}

/// What declares the parts of a [`CatalogColumn`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ColumnDeclaredFrom {
    pub data_type: crate::facts::catalog::DeclaredFrom,
    pub nullable: crate::facts::catalog::DeclaredFrom,
}

// Custom deserializer to allow plain strings for columns (just name, no type info)
impl<'de> serde::Deserialize<'de> for CatalogColumn {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};

        struct CatalogColumnVisitor;

        impl<'de> Visitor<'de> for CatalogColumnVisitor {
            type Value = CatalogColumn;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string (column name) or an object with 'name' field")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CatalogColumn {
                    declared: Default::default(),
                    name: CatalogIdent {
                        name: v.to_string(),
                    },
                    data_type: None,
                    nullable: None,
                    tags: Vec::new(),
                })
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CatalogColumn {
                    declared: Default::default(),
                    name: CatalogIdent { name: v },
                    data_type: None,
                    nullable: None,
                    tags: Vec::new(),
                })
            }

            fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                // Delegate to the derived deserializer for full object format
                #[derive(serde::Deserialize)]
                struct CatalogColumnFull {
                    pub name: CatalogIdent,
                    #[serde(default)]
                    pub data_type: Option<String>,
                    #[serde(default)]
                    pub nullable: Option<bool>,
                    #[serde(default)]
                    pub tags: Vec<CatalogTag>,
                }

                let full =
                    CatalogColumnFull::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(CatalogColumn {
                    declared: Default::default(),
                    name: full.name,
                    data_type: full.data_type,
                    nullable: full.nullable,
                    tags: full.tags,
                })
            }
        }

        deserializer.deserialize_any(CatalogColumnVisitor)
    }
}

// ============================================================================
// Tags
// ============================================================================

/// A tag attached to a Snowflake object (table or column).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogTag {
    /// Database where the tag is defined.
    #[serde(default)]
    pub tag_database: Option<String>,

    /// Schema where the tag is defined.
    #[serde(default)]
    pub tag_schema: Option<String>,

    /// Tag name (e.g., "PII", "SENSITIVE").
    pub tag_name: String,

    /// Tag value (e.g., "EMAIL", "SSN").
    #[serde(default)]
    pub tag_value: Option<String>,
}

impl CatalogTag {
    /// Fully-qualified tag name, joining `tag_database`, `tag_schema`,
    /// and `tag_name` with `'.'` when those parts are present.
    ///
    /// Examples:
    ///   - `tag_database = Some("GOV"), tag_schema = Some("TAGS"), tag_name = "PII"`
    ///     → `"GOV.TAGS.PII"`
    ///   - `tag_database = None, tag_schema = Some("TAGS"), tag_name = "PII"`
    ///     → `"TAGS.PII"`
    ///   - both `None` → `"PII"`
    ///
    /// Used by the IR catalog bridge in `src/ir/lower/` to build
    /// [`crate::ir::catalog_context::TagRef::qualified_name`] when
    /// seeding scan column metadata from a [`CatalogSnapshot`].
    pub fn qualified_name(&self) -> String {
        match (self.tag_database.as_deref(), self.tag_schema.as_deref()) {
            (Some(db), Some(sch)) => format!("{}.{}.{}", db, sch, self.tag_name),
            (None, Some(sch)) => format!("{}.{}", sch, self.tag_name),
            (Some(db), None) => format!("{}.{}", db, self.tag_name),
            (None, None) => self.tag_name.clone(),
        }
    }
}

// ============================================================================
// Governance Policies
// ============================================================================

/// Kind of governance policy extracted from Snowflake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CatalogPolicyKind {
    MaskingPolicy,
    RowAccessPolicy,
    AggregationPolicy,
    ProjectionPolicy,
    #[default]
    Unknown,
}

/// A governance policy definition extracted from Snowflake ACCOUNT_USAGE.
///
/// This includes the policy body DDL which can be parsed to extract
/// table dependencies (e.g., lookup tables referenced in CASE expressions).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogPolicy {
    /// Fully-qualified name: database.schema.policy_name
    pub name: CatalogObjectName,

    /// Kind of policy (masking, row access, etc.)
    #[serde(default)]
    pub kind: CatalogPolicyKind,

    /// The policy body expression (the SQL after "AS" in CREATE ... POLICY).
    ///
    /// Example for masking policy: `CASE WHEN current_role() IN ('ADMIN') THEN val ELSE '***' END`
    /// Example for row access policy: `EXISTS (SELECT 1 FROM auth_users WHERE ...)`
    #[serde(default)]
    pub body: Option<String>,

    /// Full DDL if available (from GET_DDL or reconstructed).
    #[serde(default)]
    pub ddl: Option<String>,

    /// Signature (argument types) for the policy.
    #[serde(default)]
    pub signature: Option<String>,

    /// Return type of the policy.
    #[serde(default)]
    pub return_type: Option<String>,

    /// Tables that this policy's body references (extracted by parsing the body).
    ///
    /// This is the key differentiator: "this masking policy depends on ADMIN_USERS table"
    #[serde(default)]
    pub body_table_dependencies: Vec<CatalogObjectName>,

    /// Comment on the policy if any.
    #[serde(default)]
    pub comment: Option<String>,

    /// When the policy was created.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,

    /// When the policy was last modified.
    #[serde(default)]
    pub last_modified_at: Option<DateTime<Utc>>,

    /// Owner role.
    #[serde(default)]
    pub owner: Option<String>,
}

/// A reference binding a policy to a table/column.
///
/// From SNOWFLAKE.ACCOUNT_USAGE.POLICY_REFERENCES.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogPolicyReference {
    /// The policy being referenced.
    pub policy_name: CatalogObjectName,

    /// Kind of policy.
    #[serde(default)]
    pub policy_kind: CatalogPolicyKind,

    /// The table the policy is applied to.
    pub ref_table: CatalogObjectName,

    /// For masking policies: the column the policy is applied to.
    /// For row access policies: None (applies to whole table).
    #[serde(default)]
    pub ref_column: Option<CatalogIdent>,

    /// Whether the policy is enabled/active.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// A derived lookup structure for a loaded snapshot.
///
/// This index is intentionally conservative for now:
/// - All lookups are by normalized keys (case-folded when case_sensitive=false).
/// - Duplicate entries are treated as errors to avoid silent ambiguity.
#[derive(Debug, Clone)]
pub struct CatalogIndex {
    /// Shared with every other index built from the same snapshot.
    snapshot: Arc<CatalogSnapshot>,

    /// The catalog provider that controls identifier normalization and feature flags.
    provider: Arc<dyn CatalogProvider>,

    databases_by_key: HashMap<String, usize>,
    schemas_by_key: HashMap<(usize, String), usize>,
    tables_by_key: HashMap<(usize, usize, String), usize>,
    columns_by_key: HashMap<(usize, usize, usize, String), usize>,

    /// Reverse lookup: table name key -> candidate (db_idx, schema_idx, table_idx) locations.
    ///
    /// Keys are normalized using the provider's identifier rules.
    table_locations_by_key: HashMap<String, Vec<(usize, usize, usize)>>,

    /// Grant graph for effective access analysis.
    ///
    /// Built from `snapshot.grants` if present. Used by the analyzer to compute
    /// the impact of GRANT/REVOKE statements.

    /// SHA-256 of the snapshot content, computed once at index build so
    /// per-statement report assembly never re-serializes the snapshot.
    snapshot_sha256: String,

    /// Whether quoted names were folded when the keys were made, the one
    /// part of the thread's folding the provider's keys depend on, and only
    /// through the snapshot's quoted names; `None` when it holds none or was
    /// built outside every dialect scope.
    keyed_quoted: Option<QuotedHandling>,
}

impl CatalogIndex {
    /// A debug build refuses a lookup made under a folding that keys quoted
    /// names otherwise than the index's keys were made.
    fn check_folding(&self) {
        debug_assert!(
            keys_read_alike(&self.keyed_quoted, |folding| folding.quoted),
            "a catalog index was read under a folding its keys were not made under"
        );
    }

    pub fn snapshot(&self) -> &CatalogSnapshot {
        &self.snapshot
    }

    /// Content identity of the loaded snapshot (see CatalogSnapshot::sha256_hex).
    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }

    /// Get the catalog provider for this index.
    pub fn provider(&self) -> &dyn CatalogProvider {
        &*self.provider
    }

    /// Normalize an identifier using this index's provider rules.
    pub fn normalize_ident(&self, name: &str) -> String {
        self.check_folding();
        self.provider.normalize_identifier(name)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, CatalogError> {
        let snapshot = CatalogSnapshot::load_from_path(path)?;
        Self::from_snapshot(snapshot)
    }

    /// Build an index from a snapshot, auto-detecting the provider from the
    /// snapshot's `provider` field (defaults to Snowflake). An
    /// `Arc<CatalogSnapshot>` is shared, not copied.
    pub fn from_snapshot(snapshot: impl Into<Arc<CatalogSnapshot>>) -> Result<Self, CatalogError> {
        let snapshot = snapshot.into();
        let provider = snapshot
            .provider
            .as_deref()
            .and_then(provider_by_name)
            .unwrap_or_else(default_provider);
        Self::from_snapshot_with_provider(snapshot, provider)
    }

    /// Build an index with an explicit provider (overrides the snapshot's
    /// `provider` field). An `Arc<CatalogSnapshot>` is shared, not copied.
    pub fn from_snapshot_with_provider(
        snapshot: impl Into<Arc<CatalogSnapshot>>,
        provider: Arc<dyn CatalogProvider>,
    ) -> Result<Self, CatalogError> {
        let snapshot = snapshot.into();
        snapshot.validate_version()?;

        let mut databases_by_key: HashMap<String, usize> = HashMap::new();
        let mut schemas_by_key: HashMap<(usize, String), usize> = HashMap::new();
        let mut tables_by_key: HashMap<(usize, usize, String), usize> = HashMap::new();
        let mut columns_by_key: HashMap<(usize, usize, usize, String), usize> = HashMap::new();
        let mut table_locations_by_key: HashMap<String, Vec<(usize, usize, usize)>> =
            HashMap::new();
        // Whether a key was made from a quoted name, the one kind of key the
        // thread's folding decides.
        let mut any_quoted = false;
        // Each name keyed by `key`: a relation's part, or a column's.
        let mut key_of =
            |ident: &CatalogIdent, key: fn(&CatalogIdent, &dyn CatalogProvider) -> String| {
                any_quoted |= provider::strip_quoting(ident.name.trim()).1;
                key(ident, &*provider)
            };

        for (db_idx, db) in snapshot.databases.iter().enumerate() {
            let db_key = key_of(&db.name, CatalogIdent::key_for);
            if databases_by_key.insert(db_key.clone(), db_idx).is_some() {
                return Err(CatalogError::DuplicateEntry {
                    kind: "database",
                    key: db_key,
                });
            }

            for (schema_idx, schema) in db.schemas.iter().enumerate() {
                let schema_key = key_of(&schema.name, CatalogIdent::key_for);
                let schema_map_key = (db_idx, schema_key.clone());
                if schemas_by_key
                    .insert(schema_map_key.clone(), schema_idx)
                    .is_some()
                {
                    return Err(CatalogError::DuplicateEntry {
                        kind: "schema",
                        key: format!("{}.{}", db.name.name, schema.name.name),
                    });
                }

                for (table_idx, table) in schema.tables.iter().enumerate() {
                    let table_key = key_of(&table.name, CatalogIdent::key_for);
                    let table_map_key = (db_idx, schema_idx, table_key.clone());
                    if tables_by_key
                        .insert(table_map_key.clone(), table_idx)
                        .is_some()
                    {
                        return Err(CatalogError::DuplicateEntry {
                            kind: "table",
                            key: format!(
                                "{}.{}.{}",
                                db.name.name, schema.name.name, table.name.name
                            ),
                        });
                    }

                    table_locations_by_key
                        .entry(table_key.clone())
                        .or_default()
                        .push((db_idx, schema_idx, table_idx));

                    for (col_idx, col) in table.columns.iter().enumerate() {
                        let col_key = key_of(&col.name, CatalogIdent::column_key_for);
                        let col_map_key = (db_idx, schema_idx, table_idx, col_key.clone());
                        if columns_by_key.insert(col_map_key, col_idx).is_some() {
                            return Err(CatalogError::DuplicateEntry {
                                kind: "column",
                                key: format!(
                                    "{}.{}.{}.{}",
                                    db.name.name, schema.name.name, table.name.name, col.name.name
                                ),
                            });
                        }
                    }
                }
            }
        }

        let snapshot_sha256 = snapshot.sha256_hex().map_err(CatalogError::Serialize)?;

        Ok(Self {
            snapshot,
            provider,
            databases_by_key,
            schemas_by_key,
            tables_by_key,
            columns_by_key,
            table_locations_by_key,
            snapshot_sha256,
            keyed_quoted: scoped_folding()
                .filter(|_| any_quoted)
                .map(|folding| folding.quoted),
        })
    }

    pub fn table_location_candidates_by_key(
        &self,
        table_key: &str,
    ) -> Option<&Vec<(usize, usize, usize)>> {
        self.check_folding();
        self.table_locations_by_key.get(table_key)
    }

    pub fn get_table(
        &self,
        db: &CatalogIdent,
        schema: &CatalogIdent,
        table: &CatalogIdent,
    ) -> Option<&CatalogTable> {
        self.check_folding();
        let db_idx = *self.databases_by_key.get(&db.key_for(&*self.provider))?;
        let schema_idx = *self
            .schemas_by_key
            .get(&(db_idx, schema.key_for(&*self.provider)))?;
        let table_idx =
            *self
                .tables_by_key
                .get(&(db_idx, schema_idx, table.key_for(&*self.provider)))?;
        self.snapshot
            .databases
            .get(db_idx)
            .and_then(|d| d.schemas.get(schema_idx))
            .and_then(|s| s.tables.get(table_idx))
    }

    /// Convenience lookup for typical (case-insensitive) Snowflake identifiers.
    pub fn get_table_by_name(&self, db: &str, schema: &str, table: &str) -> Option<&CatalogTable> {
        let db_ident = CatalogIdent::from_name(db);
        let schema_ident = CatalogIdent::from_name(schema);
        let table_ident = CatalogIdent::from_name(table);
        self.get_table(&db_ident, &schema_ident, &table_ident)
    }

    pub fn get_column(
        &self,
        db: &CatalogIdent,
        schema: &CatalogIdent,
        table: &CatalogIdent,
        column: &CatalogIdent,
    ) -> Option<&CatalogColumn> {
        self.check_folding();
        let db_idx = *self.databases_by_key.get(&db.key_for(&*self.provider))?;
        let schema_idx = *self
            .schemas_by_key
            .get(&(db_idx, schema.key_for(&*self.provider)))?;
        let table_idx =
            *self
                .tables_by_key
                .get(&(db_idx, schema_idx, table.key_for(&*self.provider)))?;
        let col_idx = *self.columns_by_key.get(&(
            db_idx,
            schema_idx,
            table_idx,
            column.column_key_for(&*self.provider),
        ))?;

        self.snapshot
            .databases
            .get(db_idx)
            .and_then(|d| d.schemas.get(schema_idx))
            .and_then(|s| s.tables.get(table_idx))
            .and_then(|t| t.columns.get(col_idx))
    }

    /// Convenience lookup for typical (case-insensitive) Snowflake identifiers.
    pub fn get_column_by_name(
        &self,
        db: &str,
        schema: &str,
        table: &str,
        column: &str,
    ) -> Option<&CatalogColumn> {
        let db_ident = CatalogIdent::from_name(db);
        let schema_ident = CatalogIdent::from_name(schema);
        let table_ident = CatalogIdent::from_name(table);
        let column_ident = CatalogIdent::from_name(column);
        self.get_column(&db_ident, &schema_ident, &table_ident, &column_ident)
    }

    /// Infer the unique location (db, schema) of an unqualified or partially qualified table.
    ///
    /// If `db` is provided, filters to that database.
    /// If `schema` is provided, filters to that schema.
    /// Returns Some((db, schema)) only if exactly one match is found.
    /// Returns None if no matches or ambiguous (multiple matches).
    pub fn infer_unique_table_location(
        &self,
        db: Option<&str>,
        schema: Option<&str>,
        table: &str,
    ) -> Option<(CatalogIdent, CatalogIdent)> {
        // Normalize table name for lookup using provider's rules
        let table_key = self.normalize_ident(table);
        let candidates = self.table_location_candidates_by_key(&table_key)?;
        let db_key = db.map(|name| self.normalize_ident(name));
        let schema_key = schema.map(|name| self.normalize_ident(name));

        // A candidate's part is keyed only where the name writes that part.
        let key_where = |written: &Option<String>, name: &CatalogIdent| {
            written.as_ref().map(|_| name.key_for(&*self.provider))
        };
        let located = candidates
            .iter()
            .map(|&(db_idx, schema_idx, _table_idx)| {
                let db_entry = self.snapshot.databases.get(db_idx)?;
                let schema_entry = db_entry.schemas.get(schema_idx)?;
                Some((
                    (&db_entry.name, &schema_entry.name),
                    key_where(&db_key, &db_entry.name),
                    key_where(&schema_key, &schema_entry.name),
                ))
            })
            .collect::<Option<Vec<_>>>()?;
        let (db_name, schema_name) = unique_location_named_by(
            db_key.as_deref(),
            schema_key.as_deref(),
            located.iter().map(|(names, db_part, schema_part)| {
                (*names, db_part.as_deref(), schema_part.as_deref())
            }),
        )?;
        Some((db_name.clone(), schema_name.clone()))
    }

    /// Look up a table, inferring the location from catalog if not fully qualified.
    ///
    /// This handles the common case of unqualified table names in SQL by searching
    /// the catalog for where the table exists.
    pub fn get_table_inferred(
        &self,
        db: Option<&str>,
        schema: Option<&str>,
        table: &str,
    ) -> Option<&CatalogTable> {
        self.get_table_located(db, schema, table)
            .map(|(_, table)| table)
    }

    /// The table [`Self::get_table_inferred`] finds, with its database and
    /// schema: as written where both are, else as the catalog infers them.
    fn get_table_located(
        &self,
        db: Option<&str>,
        schema: Option<&str>,
        table: &str,
    ) -> Option<((CatalogIdent, CatalogIdent), &CatalogTable)> {
        let (db, schema) = match (db, schema) {
            (Some(d), Some(s)) => (CatalogIdent::from_name(d), CatalogIdent::from_name(s)),
            (Some(_), None) | (None, Some(_)) | (None, None) => {
                self.infer_unique_table_location(db, schema, table)?
            }
        };
        let found = self.get_table(&db, &schema, &CatalogIdent::from_name(table))?;
        Some(((db, schema), found))
    }

    /// Whether the snapshot lists every table of the schemas it holds and
    /// every column of each ([`CatalogListing::Inventory`]).
    fn lists_everything(&self) -> bool {
        match self.snapshot.listing {
            CatalogListing::Inventory => true,
            CatalogListing::Named => false,
        }
    }

    /// The table `table_ref` names under `session`, and where it is: the
    /// session's defaults fill the parts the reference omits, and the
    /// catalog infers the rest where one table answers.
    #[doc(hidden)]
    pub fn catalogued_place(
        &self,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<(RelationPlace, &CatalogTable)> {
        let (written_db, written_schema) =
            crate::ir::span_extract::session_default_parts(table_ref, session);
        let db = written_db.map(catalog_spelling);
        let schema = written_schema.map(catalog_spelling);
        let ((db, schema), table) = self.get_table_located(
            db.as_deref(),
            schema.as_deref(),
            &catalog_spelling(&table_ref.name),
        )?;
        // Where the table is, as the run reads the name: the part as written
        // or given by the session, the catalog's own where it inferred one
        // (never the spelling the catalog was asked with).
        let key = |written: Option<&str>, found: &CatalogIdent| match written {
            Some(written) => IdentKey::new_as(written, crate::dialect::NameKind::Relation),
            None => found.relation_key(),
        };
        let place = RelationPlace {
            database: Some(key(written_db, &db)),
            schema: Some(key(written_schema, &schema)),
            session_temporary: false,
        };
        Some((place, table))
    }

    /// Whether the table `table` names is in the catalog, `found` being what
    /// a lookup of the name found: `None` where it found none and the
    /// snapshot cannot say the table is missing, listing only named tables, or
    /// where the table is the system's own, whose schema no snapshot lists.
    pub(crate) fn table_presence(
        &self,
        table: &TableRef,
        found: Option<&CatalogTable>,
    ) -> Option<bool> {
        if found.is_some() {
            return Some(true);
        }
        let is_systems = crate::ir::normalize::dialect_in_force().is_system_relation(
            table.db.as_deref(),
            table.schema.as_deref(),
            &table.name,
        );
        (self.lists_everything() && !is_systems).then_some(false)
    }

    /// Whether the snapshot says which unique keys its tables have: an
    /// inventory does, by each table's constraints; a snapshot that
    /// lists only named columns lists no keys.
    pub(crate) fn lists_keys(&self) -> bool {
        self.lists_everything()
    }

    /// The kind of `table`, one of the snapshot's tables, as an inventory
    /// records it; `None` where the snapshot lists only named columns,
    /// which say nothing of the kind.
    pub(crate) fn listed_kind(&self, table: &CatalogTable) -> Option<CatalogTableKind> {
        self.lists_everything().then_some(table.kind)
    }

    /// The columns of `table`, one of the snapshot's tables, as an
    /// inventory lists them; `None` where the snapshot lists only named
    /// columns, so the table's columns are not known.
    #[doc(hidden)]
    pub fn listed_columns<'t>(&self, table: &'t CatalogTable) -> Option<&'t [CatalogColumn]> {
        self.lists_everything().then_some(table.columns.as_slice())
    }

    /// How many tables of an inventory list their columns without
    /// recording their order (`columns_in_order`); none where the snapshot
    /// lists only named columns, whose order no read takes.
    pub(crate) fn tables_without_column_order(&self) -> usize {
        if !self.lists_everything() {
            return 0;
        }
        self.snapshot
            .databases
            .iter()
            .flat_map(|db| &db.schemas)
            .flat_map(|schema| &schema.tables)
            .filter(|table| !table.columns.is_empty() && !table.columns_in_order)
            .count()
    }
}

/// `part`, a part of a name as a statement writes it, as the catalog is
/// asked for it: bare where the script's dialect folds the name written
/// bare and reads the quoted name as that one (PostgreSQL's `"orders"` and
/// `orders`), so the catalog folds it as its own names; quoted where the
/// dialect compares it as written (a quoted name that keeps its case, a
/// MySQL table's name written bare), so the catalog takes it as written.
fn catalog_spelling(part: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = part.trim();
    let key = |name: &str| IdentKey::new_as(name, NameKind::Relation);
    // The dialect folds a bare name: its key is the same in any case.
    let folds = |name: &str| {
        key(name) == key(&name.to_ascii_uppercase()) && key(name) == key(&name.to_ascii_lowercase())
    };
    match crate::dialect::identifier_quoted_inner(trimmed) {
        Some(inner) if !inner.is_empty() && key(trimmed) == key(&inner) && folds(&inner) => {
            std::borrow::Cow::Owned(inner.into_owned())
        }
        Some(_) => std::borrow::Cow::Borrowed(part),
        None if folds(trimmed) => std::borrow::Cow::Borrowed(part),
        None => std::borrow::Cow::Owned(double_quoted(trimmed)),
    }
}

/// The relations a script's statements create, rename, alter and drop, in
/// script order: what a statement finds that the catalog does not have, a
/// table made in place of one it has, and the catalog's tables as the
/// script's column changes leave them.
/// Each relation a statement makes is a catalog table of no stated kind,
/// its columns those the statement that made it writes, none where it
/// writes none; a table of the catalog renamed is that table under its new
/// name.
#[derive(Debug, Clone, Default)]
pub struct ScriptRelations {
    /// The relations the scripts run before leave in force, and where their
    /// statements named one, as the reading of the last left them.
    #[doc(hidden)]
    pub in_force: crate::script_reader::ReadingState,
    /// [`Self::in_force`] holds a relation a statement changed.
    #[doc(hidden)]
    pub changed: bool,
    /// By the normalized name of a relation, the names a relation whose
    /// query, run on each read, reads one of that name is ever kept under
    /// ([`ScriptTable::reruns`]).
    #[doc(hidden)]
    pub rerunning: im::OrdMap<IdentKey, std::sync::Arc<std::collections::BTreeSet<IdentKey>>>,
    /// The tables and columns the scripts run before left removed, holding
    /// from the script's start.
    #[doc(hidden)]
    pub earlier: crate::facts::reasoning::EarlierRemovals,
    /// Of SQL text a script runs, what the script holds removed there
    /// ([`crate::facts::reasoning::ScriptReasoning::removed_at`]).
    #[doc(hidden)]
    pub removed_here: Option<crate::script_reader::ReadingState>,
    /// The name a statement may write for the session's own schema of
    /// temporary tables ([`crate::dialect::TemporaryTables::SessionSchema`]).
    #[doc(hidden)]
    pub session_schema: Option<&'static str>,
    /// What each of this script's statements that drops a table drops, by
    /// the statement's span.
    #[doc(hidden)]
    pub table_drops:
        std::collections::HashMap<crate::lexer::Span, crate::facts::reasoning::TableDrop>,
    /// The routines this script and the scripts run before define, each
    /// with the relations its body changes.
    #[doc(hidden)]
    pub routines: std::sync::Arc<Vec<RoutineChanges>>,
    /// The names this script's statements, wherever they stand in it, and
    /// those of the scripts run before give a column beyond its own.
    #[doc(hidden)]
    pub names: crate::facts::secrets::ColumnNames,
    /// Of SQL text a script runs, the values the statement running it binds
    /// to its placeholders, in order.
    #[doc(hidden)]
    pub bound: Vec<BoundValue>,
    /// The functions the triggers of this script and of the scripts run
    /// before run at a write.
    #[doc(hidden)]
    pub trigger_functions: std::sync::Arc<Vec<TriggerFunction>>,
}

/// A function a trigger runs at a write into its table (PostgreSQL's
/// `EXECUTE FUNCTION`).
#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub struct TriggerFunction {
    pub function: crate::facts::reasoning::TableIdentity,
    pub table: TableRef,
    /// The transition tables `REFERENCING` names, each with whether it is
    /// the rows as the write leaves them.
    pub transition: Vec<(IdentKey, bool)>,
}

/// A name that stands, in a trigger's body, for the rows of the table the
/// trigger is on: T-SQL's `inserted` and `deleted`, `NEW` and `OLD`, the
/// transition tables PostgreSQL's `REFERENCING` names; or, in a data metric
/// function's, for those of the table it is called on.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct RowName {
    /// The statement whose body reads it.
    pub within: crate::lexer::Span,
    /// The name, read in any case where it is the dialect's own.
    pub name: RowNamed,
    /// The rows as the write leaves them (`NEW`), else as it found them.
    pub written: bool,
    /// The table, or, of a function several triggers run, each one's; none
    /// where it is not said.
    pub tables: Vec<TableRef>,
}

/// How a [`RowName`] is written.
#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub enum RowNamed {
    /// By the dialect, in any case.
    Keyword(&'static str),
    /// By the statement.
    Written(IdentKey),
}

impl RowName {
    /// Whether a body assigns columns of the row by this name: `NEW`.
    fn is_the_row_assigned(&self) -> bool {
        self.written
            && match self.name {
                RowNamed::Keyword(_) => true,
                RowNamed::Written(_) => false,
            }
    }

    /// Whether the bare name `written`, read at `at`, is this one.
    fn is_read_by(&self, written: &str, at: u32) -> bool {
        let named = match &self.name {
            RowNamed::Keyword(keyword) => written.eq_ignore_ascii_case(keyword),
            RowNamed::Written(name) => IdentKey::new_as(written, NameKind::Relation) == *name,
        };
        named && self.within.start <= at && at < self.within.end
    }
}

/// Every [`RowName`] of a script.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct RowNames(pub std::sync::Arc<Vec<RowName>>);

impl RowNames {
    /// The name `written` reads at `at`: of a body in another's, the inner's.
    fn read_by(&self, written: &str, at: u32) -> Option<&RowName> {
        self.0
            .iter()
            .filter(|name| name.is_read_by(written, at))
            .max_by_key(|name| name.within.start)
    }

    /// The statements whose bodies read the rows of several tables by one
    /// name.
    pub fn of_several_tables(&self) -> Vec<crate::lexer::Span> {
        let several = self.0.iter().filter(|name| name.tables.len() > 1);
        let mut within: Vec<_> = several.map(|name| name.within).collect();
        within.dedup();
        within
    }

    /// What the name `written`, read at `at`, stands for where the write
    /// running the body gives `fired`, the row of each table it writes
    /// (`None` for a body read where it is defined), and the body has
    /// `assigned` columns of it.
    pub fn rows_read<'a>(
        &'a self,
        written: &str,
        at: u32,
        fired: Option<impl Iterator<Item = &'a FiredRow>>,
        assigned: Option<&'a AssignedRow>,
    ) -> Option<TriggerRows<'a>> {
        let name = self.read_by(written, at)?;
        let is_of = |row: &&FiredRow| {
            name.tables.iter().any(|table| {
                row.table
                    .partial_match(&crate::facts::reasoning::TableIdentity::of(table))
            })
        };
        let read = match fired {
            None => RowsRead::Any,
            Some(rows) => {
                let mut of = rows.filter(is_of);
                match (of.next(), of.next()) {
                    (Some(row), None) => RowsRead::Fired(row),
                    (None, _) | (Some(_), Some(_)) => RowsRead::NotKnown,
                }
            }
        };
        Some(TriggerRows {
            name,
            read,
            assigned: assigned.filter(|_| name.is_the_row_assigned()),
        })
    }
}

impl PartialEq for RowNames {
    /// The names of one script.
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0) || (self.0.is_empty() && other.0.is_empty())
    }
}

/// The row a write into a table gives the triggers it fires there, by what
/// is known of it.
#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub struct FiredRow {
    pub table: crate::facts::reasoning::TableIdentity,
    /// The value the write gives each column it names; `None` where that is
    /// not known.
    pub columns: Vec<(IdentKey, Option<MadeValue>)>,
    pub rest: RestOfRow,
    /// What the statements before the write left in the table's columns,
    /// where one did.
    pub before: Option<std::sync::Arc<ScriptTable>>,
}

/// What a column a write does not name holds in the row it leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RestOfRow {
    /// Its default: the row is new.
    Default,
    /// What the table held: the row is changed in place.
    Held,
    NotKnown,
}

/// The rows a name of a trigger's body stands for ([`RowName`]).
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct TriggerRows<'a> {
    pub name: &'a RowName,
    pub read: RowsRead<'a>,
    /// What the body has assigned of the row so far.
    pub assigned: Option<&'a AssignedRow>,
}

/// What a trigger's body has assigned of the row it is given (`NEW`).
#[derive(Debug, Clone, Default, PartialEq)]
#[doc(hidden)]
pub struct AssignedRow {
    /// Each column assigned, with what it holds since, and what it held
    /// before the first assignment.
    pub columns: Vec<AssignedColumn>,
    /// The row itself was assigned: a column not in `columns` holds a value
    /// not known.
    pub whole: bool,
}

/// A column of [`AssignedRow`].
#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub struct AssignedColumn {
    pub name: IdentKey,
    pub value: MadeValue,
    pub before: MadeValue,
}

/// What a column of a trigger's row holds.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum RowValue<'a> {
    /// What its table's column does.
    Own,
    Made(&'a MadeValue),
    NotKnown,
}

impl RowValue<'_> {
    /// It as a value, `None` for the table's own.
    fn made(self) -> Option<MadeValue> {
        match self {
            RowValue::Own => None,
            RowValue::Made(value) => Some(value.clone()),
            RowValue::NotKnown => Some(MadeValue::not_known()),
        }
    }
}

impl<'a> TriggerRows<'a> {
    /// What the column `name` holds.
    pub(crate) fn column(self, name: &IdentKey) -> Option<MadeValue> {
        let assigned = self
            .assigned
            .and_then(|row| row.columns.iter().find(|column| column.name == *name));
        match (assigned, self.assigned.is_some_and(|row| row.whole)) {
            (Some(column), _) => Some(column.value.clone()),
            (None, true) => Some(MadeValue::not_known()),
            (None, false) => self.given(name).made(),
        }
    }

    /// What the column `name` holds before the body assigns it.
    #[doc(hidden)]
    pub fn given(self, name: &IdentKey) -> RowValue<'a> {
        let row = match self.read {
            RowsRead::Any => return RowValue::Own,
            RowsRead::NotKnown => return RowValue::NotKnown,
            RowsRead::Fired(row) => row,
        };
        let before = || row.before.as_ref()?.value(name);
        let given = row.columns.iter().find(|(given, _)| given == name);
        match (self.name.written, given, row.rest) {
            (true, Some((_, value)), _) => {
                value.as_ref().map_or(RowValue::NotKnown, RowValue::Made)
            }
            (true, None, RestOfRow::Default) => RowValue::Own,
            (true, None, RestOfRow::NotKnown) => RowValue::NotKnown,
            (true, None, RestOfRow::Held) | (false, _, _) => {
                before().map_or(RowValue::Own, RowValue::Made)
            }
        }
    }

    /// What the row read whole holds: every value of it a statement gave, or
    /// the body assigned; `None` where that is its table's own columns.
    pub(crate) fn whole(self) -> Option<MadeValue> {
        let mut values: Vec<&MadeValue> = Vec::new();
        let mut known = !self.assigned.is_some_and(|row| row.whole);
        let assigned = self.assigned.map_or(&[][..], |row| row.columns.as_slice());
        values.extend(assigned.iter().map(|column| &column.value));
        let reassigned = |name: &IdentKey| assigned.iter().any(|column| column.name == *name);
        match self.read {
            RowsRead::Any => {}
            RowsRead::NotKnown => known = false,
            RowsRead::Fired(row) => {
                let given = row.columns.as_slice();
                let held = row.before.iter().flat_map(|table| &table.values);
                let not_known = row
                    .before
                    .as_ref()
                    .is_some_and(|table| table.rows_not_known);
                match (self.name.written, row.rest) {
                    (true, rest) => {
                        for (_, value) in given.iter().filter(|(name, _)| !reassigned(name)) {
                            known &= value.is_some();
                            values.extend(value);
                        }
                        match rest {
                            RestOfRow::Default => {}
                            RestOfRow::Held => {
                                known &= !not_known;
                                values.extend(
                                    held.filter(|(name, _)| {
                                        !reassigned(name)
                                            && !given.iter().any(|(on, _)| on == *name)
                                    })
                                    .map(|(_, value)| value),
                                )
                            }
                            RestOfRow::NotKnown => known = false,
                        }
                    }
                    (false, _) => {
                        known &= !not_known;
                        values.extend(held.map(|(_, value)| value))
                    }
                }
            }
        }
        if values.is_empty() && known {
            return None;
        }
        Some(MadeValue::of_several(&values, known))
    }

    /// The tables the rows are of: the one written, where a write runs the
    /// body.
    pub(crate) fn tables(self) -> impl Iterator<Item = &'a TableRef> {
        self.name
            .tables
            .iter()
            .filter(move |table| match self.read {
                RowsRead::Any | RowsRead::NotKnown => true,
                RowsRead::Fired(row) => row
                    .table
                    .partial_match(&crate::facts::reasoning::TableIdentity::of(table)),
            })
    }
}

/// Which rows a trigger's body is read over.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum RowsRead<'a> {
    /// Any its table is given: the body is read where it is defined.
    Any,
    /// Those of a write of the script that runs it.
    Fired(&'a FiredRow),
    /// Those of a write that runs it, not known.
    NotKnown,
}

/// A value a statement binds to a placeholder of the SQL text it runs: the
/// name it is bound under, where it writes one, and what it holds; `None`
/// where that is not known.
#[doc(hidden)]
pub type BoundValue = (Option<IdentKey>, Option<HeldVariable>);

/// A routine a script defines, and the relations its body changes, which
/// a call of it changes; the script's paths say which a call runs.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct RoutineChanges {
    /// Where the script's paths hold it.
    #[doc(hidden)]
    pub place: RoutinePlace,
    /// Its parameters in order; `None` where they are not read.
    #[doc(hidden)]
    pub params: Option<Vec<RoutineParam>>,
    /// The end of the statement defining it, which its body's statements
    /// hold to; `None` for one a script run
    /// before defines.
    #[doc(hidden)]
    pub end: Option<u32>,
    /// Its body is read: one in a language Lexega does not read changes
    /// nothing the run reads.
    #[doc(hidden)]
    pub read: bool,
    /// Each relation its body changes, named as written, under the
    /// namespace in force there.
    #[doc(hidden)]
    pub changes: Vec<RoutineChange>,
    /// The columns of the row a trigger is given its body assigns.
    #[doc(hidden)]
    pub row: RowAssigned,
    /// Its body runs SQL text whose read statements change a relation,
    /// which the relations do not follow.
    #[doc(hidden)]
    pub not_followed: bool,
    /// What is found, by position, of each column of the rows its body's
    /// queries return to the caller: of the rows of every such query, only
    /// the tags any carries. `None` where no query returns rows.
    #[doc(hidden)]
    pub results: Option<Vec<MadeValue>>,
}

/// A parameter of a routine, as a call passes it an argument.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct RoutineParam {
    /// Its name, normalized; `None` where none is written.
    #[doc(hidden)]
    pub name: Option<IdentKey>,
    /// The routine assigns the argument passed to it (`OUT`, `INOUT`).
    #[doc(hidden)]
    pub assigns: bool,
}

/// A relation a routine's body changes, which a call of it changes.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct RoutineChange {
    /// The relation, named as written.
    #[doc(hidden)]
    pub target: TableRef,
    /// The namespace in force at the statement changing it.
    #[doc(hidden)]
    pub session: crate::ir::SessionContext,
    /// What the statement does to it.
    #[doc(hidden)]
    pub change: RoutineChangeKind,
    /// The columns its update assigns.
    #[doc(hidden)]
    pub updated: UpdatedColumns,
}

/// What a statement of a routine's body does to a relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RoutineChangeKind {
    /// Writes rows into it, by the events written.
    Rows(WriteEvents),
    /// Removes rows from it, writing none: what held of every row holds,
    /// and each trigger on it for the events written runs.
    Removes(WriteEvents),
    /// Makes, replaces, alters, renames or drops it.
    Relation,
}

/// The kinds of write a statement makes into a table, or a trigger runs
/// at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct WriteEvents {
    #[doc(hidden)]
    pub insert: bool,
    #[doc(hidden)]
    pub update: bool,
    #[doc(hidden)]
    pub delete: bool,
    #[doc(hidden)]
    pub truncate: bool,
}

impl WriteEvents {
    #[doc(hidden)]
    pub const NONE: Self = Self {
        insert: false,
        update: false,
        delete: false,
        truncate: false,
    };
    #[doc(hidden)]
    pub const ANY: Self = Self {
        insert: true,
        update: true,
        delete: true,
        truncate: true,
    };
    #[doc(hidden)]
    pub const INSERT: Self = Self {
        insert: true,
        ..Self::NONE
    };
    #[doc(hidden)]
    pub const UPDATE: Self = Self {
        update: true,
        ..Self::NONE
    };
    #[doc(hidden)]
    pub const DELETE: Self = Self {
        delete: true,
        ..Self::NONE
    };
    #[doc(hidden)]
    pub const TRUNCATE: Self = Self {
        truncate: true,
        ..Self::NONE
    };

    #[doc(hidden)]
    pub fn union(self, other: Self) -> Self {
        Self {
            insert: self.insert || other.insert,
            update: self.update || other.update,
            delete: self.delete || other.delete,
            truncate: self.truncate || other.truncate,
        }
    }
}

/// The columns an update a write makes assigns: a trigger run only at an
/// update of some columns runs where one of them is assigned.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum UpdatedColumns {
    /// These columns, by normalized name; none where the write updates
    /// no row.
    Named(Vec<IdentKey>),
    /// Columns not read.
    Unknown,
}

impl UpdatedColumns {
    /// No column: of a write that updates no row.
    #[doc(hidden)]
    pub const NONE: Self = Self::Named(Vec::new());
}

/// The kind of write a statement makes into a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum WriteKind {
    /// Adds rows.
    Insert,
    /// Adds rows, updating in place each row held that one meets on a key
    /// instead (`ON CONFLICT … DO UPDATE`, `ON DUPLICATE KEY UPDATE`).
    InsertOrUpdate,
    /// Adds rows, first deleting each row held that one meets on a key
    /// (MySQL `REPLACE`, `LOAD DATA … REPLACE`, Databricks `INSERT …
    /// REPLACE`).
    Replace,
    /// Puts its rows in place of every row held (`INSERT OVERWRITE`).
    Overwrite,
    /// Changes rows in place.
    Update,
    /// Removes rows.
    Delete,
    /// Removes every row.
    Truncate,
}

impl WriteKind {
    /// The events a write of this kind raises: the triggers it runs.
    pub(crate) fn events(self) -> WriteEvents {
        match self {
            WriteKind::Insert => WriteEvents::INSERT,
            WriteKind::InsertOrUpdate => WriteEvents::INSERT.union(WriteEvents::UPDATE),
            WriteKind::Replace => WriteEvents::INSERT.union(WriteEvents::DELETE),
            WriteKind::Overwrite => WriteEvents::INSERT.union(WriteEvents::TRUNCATE),
            WriteKind::Update => WriteEvents::UPDATE,
            WriteKind::Delete => WriteEvents::DELETE,
            WriteKind::Truncate => WriteEvents::TRUNCATE,
        }
    }
}

/// The columns of the row a trigger is given that a routine's body
/// assigns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct RowAssigned {
    /// Each column, by normalized name.
    #[doc(hidden)]
    pub columns: Vec<IdentKey>,
    /// The row itself is assigned: every column.
    #[doc(hidden)]
    pub whole: bool,
}

impl RowAssigned {}

/// What sets a write into a table running something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum Hook {
    Trigger,
    /// A PostgreSQL rule.
    Rule,
    /// The table inherits from others: its rows are theirs.
    Child,
    /// The table is a partition of others: its rows are theirs, and their
    /// row triggers run on its rows.
    Partition,
    /// The table is a parent of others, or partitioned: a write of its
    /// rows writes theirs, at the events the hook runs at.
    Parent,
}

/// When a trigger runs against the statement that writes its table: before
/// it, in its place (`INSTEAD OF`), or after it. A rule rewrites the
/// statement before it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum HookTiming {
    Before,
    InsteadOf,
    After,
}

impl Hook {}

/// The query a relation runs on each read (a view), as its statement
/// writes it: read again when a relation it reads is written.
#[derive(Debug)]
#[doc(hidden)]
pub struct RelationQuery {
    #[doc(hidden)]
    pub stmt: crate::ast::AstStmt,
    /// The text of the script holding the statement, which its spans index.
    #[doc(hidden)]
    pub sql: std::sync::Arc<str>,
    /// The namespace in force at the statement.
    #[doc(hidden)]
    pub session: crate::ir::SessionContext,
}

impl ScriptRelations {}

/// A script with no relations: what a statement lowered outside a
/// script's order finds, the catalog alone.
struct NoRelations;

/// A relation as a statement left it.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ScriptTable {
    #[doc(hidden)]
    pub table: CatalogTable,
    #[doc(hidden)]
    pub origin: RelationOrigin,
    #[doc(hidden)]
    pub listing: ColumnListing,
    /// By column, what reasoning found of the value a statement made it
    /// with ([`MadeValue`]).
    #[doc(hidden)]
    pub values: std::collections::BTreeMap<IdentKey, MadeValue>,
    /// By column, the tags of its own a statement wrote, each part folded
    /// as the statement wrote it; any other tag of the column is as the
    /// catalog records it.
    #[doc(hidden)]
    pub written: std::collections::BTreeMap<IdentKey, Vec<CatalogTag>>,
    /// A temporary table, which the session that made it holds and a script
    /// run after does not find.
    #[doc(hidden)]
    pub temporary: bool,
    /// Of a relation that runs its query on each read (a view), the
    /// relations its query reads, by normalized name and place: a write
    /// into one of them, or a change of it, changes what is known of its
    /// columns too.
    #[doc(hidden)]
    pub reruns: Vec<(IdentKey, RelationPlace)>,
    /// Of such a relation, its query, read again at a write into one of
    /// `reruns`.
    #[doc(hidden)]
    pub query: Option<std::sync::Arc<RelationQuery>>,
    /// Its rows hold none: a filter of the query that made it contradicted
    /// what its input held. Every column's reading carries it; `values`
    /// keep the claims that query made.
    #[doc(hidden)]
    pub holds_no_row: bool,
    /// A statement wrote rows not known into it: a column with no value of
    /// its own in `values` may hold what they do.
    #[doc(hidden)]
    pub rows_not_known: bool,
    /// The path its files are at, where a statement made it over one
    /// (`LOCATION '…'`) or moved it there.
    #[doc(hidden)]
    pub location: Option<TableLocation>,
    /// How it holds its columns' values.
    #[doc(hidden)]
    pub made_as: crate::ir::made_from::MadeAs,
}

impl ScriptTable {
    /// What the statements before left in `column`; `None` where they left
    /// what was there.
    #[doc(hidden)]
    pub fn value(&self, column: &IdentKey) -> Option<&MadeValue> {
        static NOT_KNOWN: std::sync::OnceLock<MadeValue> = std::sync::OnceLock::new();
        self.values.get(column).or_else(|| {
            self.rows_not_known
                .then(|| NOT_KNOWN.get_or_init(MadeValue::not_known))
        })
    }
}

impl PartialEq for ScriptTable {
    /// The same relation: each field equal, the query the same one.
    fn eq(&self, other: &Self) -> bool {
        let same_query = match (&self.query, &other.query) {
            (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a, b),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        same_query
            && self.table == other.table
            && self.origin == other.origin
            && self.listing == other.listing
            && self.values == other.values
            && self.written == other.written
            && self.temporary == other.temporary
            && self.reruns == other.reruns
            && self.holds_no_row == other.holds_no_row
            && self.rows_not_known == other.rows_not_known
            && self.location == other.location
            && self.made_as == other.made_as
    }
}

/// What reasoning found of the value a statement gave a column of a
/// relation it made, beside the column's own tags. Nothing with
/// recognition alone.
#[derive(Debug, Clone, Default, PartialEq)]
#[doc(hidden)]
pub struct MadeValue {
    /// The tags reaching the value: those reasoning finds along the
    /// query's lineage.
    #[doc(hidden)]
    pub tags: Vec<CatalogTag>,
    /// How much of the tagged value the column holds, where that is not
    /// the value itself: of a count of a tagged column, the count.
    #[doc(hidden)]
    pub exposure: Option<crate::facts::catalog::ValueExposure>,
    /// What the query's rows meet in the column.
    #[doc(hidden)]
    pub constraints: crate::ir::constraint_types::IrColumnConstraints,
    /// Whether the column may be NULL; `None` where reasoning cannot say.
    #[doc(hidden)]
    pub nullable: Option<bool>,
    /// No two of the query's rows hold one value in the column.
    #[doc(hidden)]
    pub unique: bool,
    /// Where the value comes from; `None` where reasoning cannot say, and
    /// for a column whose values are its own.
    #[doc(hidden)]
    pub from: Option<crate::ir::made_from::MadeFrom>,
}

impl MadeValue {
    /// A value not known, beside the column's own.
    #[doc(hidden)]
    pub fn not_known() -> Self {
        Self {
            from: Some(crate::ir::made_from::MadeFrom::beside_unknown(None)),
            ..Self::default()
        }
    }

    /// One value holding each of `values`, and no other where `every`.
    fn of_several(values: &[&Self], every: bool) -> Self {
        use crate::ir::made_from::MadeFrom;
        let mut tags: Vec<CatalogTag> = Vec::new();
        for tag in values.iter().flat_map(|value| &value.tags) {
            if !tags.contains(tag) {
                tags.push(tag.clone());
            }
        }
        let from = values.iter().fold(None, |held, value| {
            MadeFrom::both(held.as_ref(), value.from.as_ref())
        });
        Self {
            tags,
            from: match every {
                true => from,
                false => Some(MadeFrom::beside_unknown(from.as_ref())),
            },
            ..Self::default()
        }
    }
}

/// What the statements before a point left in a variable, each way a
/// statement may read it; `None` where what that reading gives is not known.
#[derive(Debug, Clone, Default, PartialEq)]
#[doc(hidden)]
pub struct HeldVariable {
    /// Read as one value.
    #[doc(hidden)]
    pub value: Option<MadeValue>,
    /// Read field by field, as a row (a loop's, a record's, a cursor's), or
    /// as the rows of a query (a `RESULTSET`).
    #[doc(hidden)]
    pub row: Option<HeldRow>,
    /// Of a cursor, the query it runs where it is opened.
    #[doc(hidden)]
    pub cursor: Option<CursorQuery>,
}

/// The query a cursor runs.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct CursorQuery(#[doc(hidden)] pub std::sync::Arc<crate::ast::AstStmt>);

impl PartialEq for CursorQuery {
    /// The one query.
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

/// The columns of a query's rows, in its order.
#[derive(Debug, Clone, Default, PartialEq)]
#[doc(hidden)]
pub struct HeldRow {
    /// Each with its name, where it has one.
    #[doc(hidden)]
    pub fields: Vec<(Option<IdentKey>, MadeValue)>,
    /// Whether they are every one it has, in order.
    #[doc(hidden)]
    pub every: bool,
}

impl HeldVariable {
    /// The value a read of the variable gives, or of its `field`.
    pub(crate) fn read(&self, field: Option<&IdentKey>) -> Option<&MadeValue> {
        match field {
            None => self.value.as_ref(),
            Some(field) => self
                .row
                .as_ref()?
                .fields
                .iter()
                .find(|(name, _)| name.as_ref() == Some(field))
                .map(|(_, value)| value),
        }
    }
}

/// Whether a relation's listed columns are all it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ColumnListing {
    /// They are, where the catalog lists every column.
    Every,
    /// A statement changed the columns in a way not read: the listed
    /// columns are the table's, and a name not listed may be one too.
    Some,
}

/// What a relation of the script stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RelationOrigin {
    /// A relation a statement made, or a table renamed to its name. One
    /// made at the catalog's place of its name stands for that table.
    Made,
    /// The catalog's table of its name and place, with the columns
    /// statements added, renamed and dropped.
    Catalogued,
    /// A table statements write rows into that neither the script makes nor
    /// the catalog has, with the columns they name: what its columns hold is
    /// known, never that it exists or what else it has.
    Written,
}

impl RelationOrigin {
    /// Whether its column list is what the catalog lists, with what the
    /// statements change of it.
    pub fn is_the_catalogs(self) -> bool {
        match self {
            Self::Catalogued => true,
            Self::Made | Self::Written => false,
        }
    }

    /// Whether its column list grows by each column a write names.
    pub fn grows_by_writes(self) -> bool {
        match self {
            Self::Written => true,
            Self::Made | Self::Catalogued => false,
        }
    }
}

/// What a statement does to the relations a schema or database holds.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum NamespaceChange {
    /// They go: a drop that takes what it holds, a replacement.
    Dropped(NamespaceName),
    /// They move with it to its new name.
    Moved {
        from: NamespaceName,
        to: NamespaceName,
    },
    /// Each side's move to the other's name.
    Swapped(NamespaceName, NamespaceName),
}

/// A schema, or a whole database where `schema` is `None`, its parts as
/// the session fills them, normalized.
#[derive(Debug, Clone)]
pub struct NamespaceName {
    pub database: Option<IdentKey>,
    pub schema: Option<IdentKey>,
}

impl NamespaceName {}

/// A relation's database and schema, as the session fills the parts its
/// name omits, normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelationPlace {
    pub database: Option<IdentKey>,
    pub schema: Option<IdentKey>,
    /// The session's own schema of temporary tables
    /// ([`crate::dialect::TemporaryTables::SessionSchema`]), which only a
    /// name written without a database or schema reaches, before any
    /// other.
    pub session_temporary: bool,
}

impl RelationPlace {
    /// Where `table` stands under `session`: a schema the name omits and
    /// the session's search path gives is the path's first.
    pub fn of(table: &TableRef, session: &crate::ir::SessionContext) -> Self {
        let (database, schema) = crate::ir::span_extract::session_default_parts(table, session);
        let first = searched(table, session).and_then(<[String]>::first);
        Self {
            database: database.map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            schema: schema
                .or(first.map(String::as_str))
                .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            session_temporary: false,
        }
    }
}

/// The schemas `table` is looked for in under `session`, in order: the
/// session's search path, where neither the name nor the session's schema
/// places it ([`crate::ir::SessionContext::search_path`]); `None` where one
/// does, or the path is not known.
pub fn searched<'s>(
    table: &TableRef,
    session: &'s crate::ir::SessionContext,
) -> Option<&'s [String]> {
    let (_, schema) = crate::ir::span_extract::session_default_parts(table, session);
    (schema.is_none() && !session.search_path.is_empty()).then_some(session.search_path.as_slice())
}

/// The names the catalog looks for `table` under, under `session`: in
/// each schema of the session's search path, where neither the name nor
/// the session's schema places it; else at the parts the session fills.
pub(crate) fn searched_names(
    table: &TableRef,
    session: &crate::ir::SessionContext,
) -> Vec<TableRef> {
    let (database, schema) = crate::ir::span_extract::session_default_parts(table, session);
    let placed = TableRef {
        db: database.map(str::to_string),
        schema: schema.map(str::to_string),
        ..table.clone()
    };
    match searched(table, session) {
        Some(path) if !path.is_empty() => path
            .iter()
            .map(|schema| in_schema(&placed, schema))
            .collect(),
        Some(_) | None => vec![placed],
    }
}

/// `table` with its schema written `schema`.
/// The tables a name may be ([`RelationsAt::resolution`]).
#[derive(Debug, Clone)]
pub enum Resolution {
    /// The one table it names.
    One(TableRef),
    /// One of these, the run cannot tell which.
    Among(Vec<TableRef>),
    /// The table of its name in any schema.
    Any(TableRef),
}

pub fn in_schema(table: &TableRef, schema: &str) -> TableRef {
    TableRef {
        schema: Some(schema.to_string()),
        ..table.clone()
    }
}

/// The path a table's files are at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLocation {
    /// The path, its string's value.
    pub text: String,
    /// Where the text being read writes it, its string's quotes included;
    /// `None` for one a text run before left.
    pub at: Option<crate::lexer::Span>,
}

impl TableLocation {}

impl ScriptRelations {
    /// Whether no statement changed a relation, none removed a table or a
    /// column, and none defined a routine.
    pub(crate) fn is_empty(&self) -> bool {
        !self.changed
            && self.earlier == crate::facts::reasoning::EarlierRemovals::default()
            && self.routines.is_empty()
    }

    /// The names the statements of this script and of the scripts run
    /// before give a column beyond its own.
    pub(crate) fn column_names(&self) -> &crate::facts::secrets::ColumnNames {
        &self.names
    }
}

/// A script's relations as the statement starting at a point finds them.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct RelationsAt<'a> {
    #[doc(hidden)]
    pub state: &'a dyn RelationState,
    #[doc(hidden)]
    pub at: u32,
}

impl std::fmt::Debug for RelationsAt<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelationsAt").field("at", &self.at).finish()
    }
}

impl RelationsAt<'static> {
    /// No relation.
    pub(crate) fn none() -> Self {
        RelationsAt {
            state: &NoRelations,
            at: 0,
        }
    }
}

impl<'a> RelationsAt<'a> {
    /// The relations of `state` as the statement starting at `at` finds
    /// them.
    #[doc(hidden)]
    pub fn of(state: &'a dyn RelationState, at: u32) -> Self {
        RelationsAt { state, at }
    }

    /// [`RelationState::location`].
    pub(crate) fn location(
        self,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'a TableLocation> {
        self.state.location(self.at, table_ref, session)
    }

    /// [`RelationState::catalogued_table`].
    #[doc(hidden)]
    pub fn catalogued_table(
        self,
        catalog: Option<&'a CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'a CatalogTable> {
        self.state
            .catalogued_table(self.at, catalog, table_ref, session)
    }

    /// [`RelationState::names`].
    pub(crate) fn names(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> bool {
        self.state.names(self.at, catalog, table_ref, session)
    }

    /// [`RelationState::temporary`].
    #[doc(hidden)]
    pub fn temporary(self, table_ref: &TableRef, session: &crate::ir::SessionContext) -> bool {
        self.state.temporary(self.at, table_ref, session)
    }

    /// [`RelationState::place`].
    pub(crate) fn place(
        self,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'a RelationPlace> {
        self.state.place(self.at, table_ref, session)
    }

    /// [`RelationState::trigger_rows`].
    pub(crate) fn trigger_rows(self, written: &str) -> Option<TriggerRows<'a>> {
        self.state.trigger_rows(self.at, written)
    }

    /// [`RelationState::written_table`].
    pub(crate) fn written_table(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'a CatalogTable> {
        self.state
            .written_table(self.at, catalog, table_ref, session)
    }

    /// [`RelationState::lists_every_column`].
    #[doc(hidden)]
    pub fn lists_every_column(self, table: &CatalogTable) -> bool {
        self.state.lists_every_column(self.at, table)
    }

    /// [`RelationState::column_value`].
    pub(crate) fn column_value(
        self,
        table: &CatalogTable,
        column: &IdentKey,
    ) -> Option<&'a MadeValue> {
        self.state.column_value(self.at, table, column)
    }

    /// [`RelationState::variable`].
    #[doc(hidden)]
    pub fn variable(
        self,
        variable: &crate::ir::variable::FlowVariable,
    ) -> Option<&'a HeldVariable> {
        self.state.variable(self.at, variable)
    }

    /// [`RelationState::holds_no_row`].
    pub(crate) fn holds_no_row(self, table: &CatalogTable) -> bool {
        self.state.holds_no_row(self.at, table)
    }

    /// [`RelationState::made_as`].
    pub(crate) fn made_as(self, table: &CatalogTable) -> crate::ir::made_from::MadeAs {
        self.state.made_as(self.at, table)
    }

    /// [`RelationState::table_presence`].
    pub(crate) fn table_presence(
        self,
        catalog: &CatalogIndex,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<bool> {
        self.state
            .table_presence(self.at, catalog, table_ref, session)
    }

    /// [`RelationState::resolved`].
    #[doc(hidden)]
    pub fn resolved(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> TableRef {
        self.state.resolved(self.at, catalog, table_ref, session)
    }

    /// [`RelationState::found_on_path`].
    pub(crate) fn found_on_path(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<TableRef> {
        self.state
            .found_on_path(self.at, catalog, table_ref, session)
    }

    /// [`RelationState::resolution`].
    #[doc(hidden)]
    pub fn resolution(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Resolution {
        self.state.resolution(self.at, catalog, table_ref, session)
    }
}

/// A script's relations as its statements leave them, each question asked
/// at the statement starting at `at` ([`RelationsAt`]).
#[doc(hidden)]
pub trait RelationState {
    /// The path the files of the table `table_ref` names under `session`
    /// are at, where an earlier statement made it over one or moved it
    /// there and none dropped it since.
    fn location<'s>(
        &'s self,
        at: u32,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s TableLocation>;
    /// The table `table_ref` names under `session`: one an earlier
    /// statement made or changed, else `catalog`'s.
    fn catalogued_table<'s>(
        &'s self,
        at: u32,
        catalog: Option<&'s CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s CatalogTable>;
    /// What the bare name `written` stands for of the rows of a trigger's
    /// table, read in the trigger's body.
    fn trigger_rows<'s>(&'s self, at: u32, written: &str) -> Option<TriggerRows<'s>>;
    /// The table `table_ref` names under `session` where only the rows
    /// earlier statements wrote into it are known
    /// ([`RelationOrigin::Written`]).
    fn written_table<'s>(
        &'s self,
        at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s CatalogTable>;
    /// Whether the name `table_ref` names a relation an earlier statement
    /// made, changed or dropped.
    fn names(
        &self,
        at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> bool;
    /// Where the relation `table_ref` names under `session` stands, one an
    /// earlier statement made or changed.
    fn place<'s>(
        &'s self,
        at: u32,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s RelationPlace>;
    /// Whether `table_ref` names a temporary table an earlier statement
    /// made.
    fn temporary(&self, at: u32, table_ref: &TableRef, session: &crate::ir::SessionContext)
        -> bool;
    /// Whether `table`'s columns are every column it has.
    fn lists_every_column(&self, at: u32, table: &CatalogTable) -> bool;
    /// The value an earlier statement left in `table`'s `column`.
    fn column_value<'s>(
        &'s self,
        at: u32,
        table: &CatalogTable,
        column: &IdentKey,
    ) -> Option<&'s MadeValue>;
    /// What the statements before left in `variable`; `None` where that is
    /// not known.
    fn variable<'s>(
        &'s self,
        at: u32,
        variable: &crate::ir::variable::FlowVariable,
    ) -> Option<&'s HeldVariable>;
    /// Whether `table` holds no row.
    fn holds_no_row(&self, at: u32, table: &CatalogTable) -> bool;
    /// How `table` holds its columns' values.
    fn made_as(&self, at: u32, table: &CatalogTable) -> crate::ir::made_from::MadeAs;
    /// Whether the table `table_ref` names is in `catalog` or made by an
    /// earlier statement.
    fn table_presence(
        &self,
        at: u32,
        catalog: &CatalogIndex,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<bool>;
    /// `table_ref` resolved to the relation it names.
    fn resolved(
        &self,
        at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> TableRef;
    /// `table_ref` in the schema of the session's search path the run knows it
    /// in ([`ScriptRelationsAt::found_on_path`]).
    fn found_on_path(
        &self,
        at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<TableRef>;
    /// The tables `table_ref` may be.
    fn resolution(
        &self,
        at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Resolution;
}

/// What gives a [`RelationsInForce`] view of itself: it answers each
/// question of [`RelationState`] through that view, whatever the point.
#[doc(hidden)]
pub trait InForceView {
    type View<'a>: RelationsInForce<'a>
    where
        Self: 'a;
    /// The relations in force, as [`ScriptRelationsAt`] reads them.
    fn view(&self) -> Self::View<'_>;
}

impl InForceView for NoRelations {
    type View<'a> = NoChanges<'a>;

    fn view(&self) -> NoChanges<'_> {
        NoChanges { names: None }
    }
}

/// A script whose relations are not read, by the names its triggers' bodies
/// read rows by.
impl InForceView for RowNames {
    type View<'a> = NoChanges<'a>;

    fn view(&self) -> NoChanges<'_> {
        NoChanges { names: Some(self) }
    }
}

impl<T: InForceView> RelationState for T {
    fn location<'s>(
        &'s self,
        _at: u32,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s TableLocation> {
        ScriptRelationsAt::new(self.view()).location(table_ref, session)
    }

    fn catalogued_table<'s>(
        &'s self,
        _at: u32,
        catalog: Option<&'s CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s CatalogTable> {
        ScriptRelationsAt::new(self.view()).catalogued_table(catalog, table_ref, session)
    }

    fn trigger_rows<'s>(&'s self, at: u32, written: &str) -> Option<TriggerRows<'s>> {
        self.view().trigger_rows(at, written)
    }

    fn written_table<'s>(
        &'s self,
        _at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s CatalogTable> {
        let relations = ScriptRelationsAt::new(self.view());
        let table_ref = relations.resolved(catalog, table_ref, session);
        let (_, held) = relations.find_written(&table_ref, session)?;
        Some(&held.table)
    }

    fn names(
        &self,
        _at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> bool {
        ScriptRelationsAt::new(self.view()).names(catalog, table_ref, session)
    }

    fn temporary(
        &self,
        _at: u32,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> bool {
        ScriptRelationsAt::new(self.view()).temporary(table_ref, session)
    }

    fn place<'s>(
        &'s self,
        _at: u32,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'s RelationPlace> {
        let found = ScriptRelationsAt::new(self.view()).find(table_ref, session);
        found.map(|(place, _)| place)
    }

    fn lists_every_column(&self, _at: u32, table: &CatalogTable) -> bool {
        ScriptRelationsAt::new(self.view()).lists_every_column(table)
    }

    fn column_value<'s>(
        &'s self,
        _at: u32,
        table: &CatalogTable,
        column: &IdentKey,
    ) -> Option<&'s MadeValue> {
        ScriptRelationsAt::new(self.view()).column_value(table, column)
    }

    fn variable<'s>(
        &'s self,
        _at: u32,
        variable: &crate::ir::variable::FlowVariable,
    ) -> Option<&'s HeldVariable> {
        self.view().variable(variable)
    }

    fn holds_no_row(&self, _at: u32, table: &CatalogTable) -> bool {
        ScriptRelationsAt::new(self.view()).holds_no_row(table)
    }

    fn made_as(&self, _at: u32, table: &CatalogTable) -> crate::ir::made_from::MadeAs {
        ScriptRelationsAt::new(self.view()).made_as(table)
    }

    fn table_presence(
        &self,
        _at: u32,
        catalog: &CatalogIndex,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<bool> {
        ScriptRelationsAt::new(self.view()).table_presence(catalog, table_ref, session)
    }

    fn resolved(
        &self,
        _at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> TableRef {
        ScriptRelationsAt::new(self.view()).resolved(catalog, table_ref, session)
    }

    fn found_on_path(
        &self,
        _at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<TableRef> {
        ScriptRelationsAt::new(self.view()).found_on_path(catalog, table_ref, session)
    }

    fn resolution(
        &self,
        _at: u32,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Resolution {
        ScriptRelationsAt::new(self.view()).resolution(catalog, table_ref, session)
    }
}

/// What a script's relations are where a statement reads them, place by
/// place: what [`ScriptRelationsAt`] reads.
#[doc(hidden)]
pub trait RelationsInForce<'a>: Copy {
    /// At each place where a change of a relation of the normalized name
    /// `name` reaches this point, what it left there: `None` where it
    /// dropped the relation or renamed it away.
    fn in_force(self, name: &IdentKey) -> Vec<(&'a RelationPlace, Option<&'a ScriptTable>)>;
    /// Each place a statement before this point, or a script run before,
    /// named a relation of the normalized name `name` at
    /// ([`ScriptRelationsAt::names`]).
    fn named(self, name: &IdentKey) -> Vec<&'a RelationPlace>;
    /// The relation in force here that `table` is the catalog table of.
    fn holding(self, table: &CatalogTable) -> Option<&'a ScriptTable>;
    /// What the bare name `written`, read at `at`, stands for of the rows of
    /// a trigger's table.
    fn trigger_rows(self, at: u32, written: &str) -> Option<TriggerRows<'a>>;
    /// Each table of the normalized name `name` known here only by the rows
    /// statements write into it ([`RelationOrigin::Written`]); none of them
    /// is among [`Self::in_force`].
    fn written(self, name: &IdentKey) -> Vec<(&'a RelationPlace, &'a ScriptTable)>;
    /// The name a statement may write for the session's own schema of
    /// temporary tables ([`crate::dialect::TemporaryTables::SessionSchema`]).
    fn session_schema(self) -> Option<&'static str>;
    /// [`RelationState::variable`].
    fn variable(self, variable: &crate::ir::variable::FlowVariable) -> Option<&'a HeldVariable>;
}

/// No statement changed a relation: the catalog alone.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct NoChanges<'a> {
    /// The names the script's triggers read rows by.
    names: Option<&'a RowNames>,
}

impl<'a> RelationsInForce<'a> for NoChanges<'a> {
    fn in_force(self, _name: &IdentKey) -> Vec<(&'a RelationPlace, Option<&'a ScriptTable>)> {
        Vec::new()
    }

    fn named(self, _name: &IdentKey) -> Vec<&'a RelationPlace> {
        Vec::new()
    }

    fn holding(self, _table: &CatalogTable) -> Option<&'a ScriptTable> {
        None
    }

    fn written(self, _name: &IdentKey) -> Vec<(&'a RelationPlace, &'a ScriptTable)> {
        Vec::new()
    }

    fn trigger_rows(self, at: u32, written: &str) -> Option<TriggerRows<'a>> {
        self.names?
            .rows_read(written, at, None::<std::iter::Empty<_>>, None)
    }

    fn session_schema(self) -> Option<&'static str> {
        None
    }

    fn variable(self, _variable: &crate::ir::variable::FlowVariable) -> Option<&'a HeldVariable> {
        None
    }
}

/// A script's relations as a statement finds them, read through `V`
/// ([`RelationsInForce`]).
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct ScriptRelationsAt<V> {
    view: V,
}

impl<'a, V: RelationsInForce<'a>> ScriptRelationsAt<V> {
    /// The relations `view` gives.
    #[doc(hidden)]
    pub fn new(view: V) -> Self {
        ScriptRelationsAt { view }
    }

    /// Whether `table` is named in the session's own schema of temporary
    /// tables by the name a statement may write for it.
    #[doc(hidden)]
    pub fn in_session_schema(self, table: &TableRef) -> bool {
        match (self.view.session_schema(), &table.db, &table.schema) {
            (Some(session), None, Some(schema)) => {
                IdentKey::new_as(schema, crate::dialect::NameKind::Relation)
                    == IdentKey::new_as(session, crate::dialect::NameKind::Relation)
            }
            (Some(_), Some(_), _) | (Some(_), None, None) | (None, _, _) => false,
        }
    }

    /// What the change in force here to a relation of the normalized name
    /// `name` at `place` left there: `Some(None)` where it dropped it or
    /// renamed it away, `None` where no statement changed one there.
    #[doc(hidden)]
    pub fn latest(self, name: &IdentKey, place: &RelationPlace) -> Option<Option<&'a ScriptTable>> {
        self.view
            .in_force(name)
            .into_iter()
            .find(|(at, _)| *at == place)
            .map(|(_, held)| held)
    }

    /// The relation `table` names under `session` here, where an earlier
    /// statement made one, and where it is: of the relations of the name
    /// here, the one every part the name writes agrees with, as the catalog
    /// infers a location. A name the session leaves to its search path is
    /// looked for in each schema of it in turn.
    #[doc(hidden)]
    pub fn find(
        self,
        table: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<(&'a RelationPlace, &'a ScriptTable)> {
        if table.server.is_some() {
            return None;
        }
        // What the change in force at each place left.
        let latest = self.view.in_force(&IdentKey::new_as(
            &table.name,
            crate::dialect::NameKind::Relation,
        ));
        // A name written without a database or schema reaches the
        // session's temporary table of the name first; one written in the
        // session's schema reaches no other.
        let in_session_schema = self.in_session_schema(table);
        if (table.db.is_none() && table.schema.is_none()) || in_session_schema {
            let temporary = latest
                .iter()
                .find_map(|(place, held)| place.session_temporary.then_some((*place, *held)));
            if let Some((place, Some(held))) = temporary {
                return Some((place, held));
            }
        }
        if in_session_schema {
            return None;
        }
        if let Some(path) = searched(table, session) {
            return path
                .iter()
                .find_map(|schema| self.find(&in_schema(table, schema), session));
        }
        let written = RelationPlace::of(table, session);
        unique_location_named_by(
            written.database.as_ref(),
            written.schema.as_ref(),
            latest.into_iter().filter_map(|(place, held)| {
                if place.session_temporary {
                    return None;
                }
                Some((
                    (place, held?),
                    place.database.as_ref(),
                    place.schema.as_ref(),
                ))
            }),
        )
    }

    /// The table `table` names under `session` here, and where it is, where
    /// only the rows statements before wrote into it are known.
    #[doc(hidden)]
    pub fn find_written(
        self,
        table: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<(&'a RelationPlace, &'a ScriptTable)> {
        if table.server.is_some() {
            return None;
        }
        let named = RelationPlace::of(table, session);
        let name = IdentKey::new_as(&table.name, crate::dialect::NameKind::Relation);
        unique_location_named_by(
            named.database.as_ref(),
            named.schema.as_ref(),
            self.view.written(&name).into_iter().map(|(place, held)| {
                (
                    (place, held),
                    place.database.as_ref(),
                    place.schema.as_ref(),
                )
            }),
        )
    }

    /// The relation in force here that `table` is the catalog table of.
    #[doc(hidden)]
    pub fn holding(self, table: &CatalogTable) -> Option<&'a ScriptTable> {
        self.view.holding(table)
    }

    /// The path the files of the table
    /// `table_ref` names under `session` are at, where an earlier statement
    /// made it over one or moved it there and none dropped it since.
    pub(crate) fn location(
        self,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'a TableLocation> {
        let table_ref = &self.resolved(None, table_ref, session);
        self.find(table_ref, session)
            .and_then(|(_, held)| held.location.as_ref())
    }

    /// The table `table_ref` names under `session`: one an earlier
    /// statement made at the catalog's place of the name, or in the
    /// session's own schema of temporary tables, from that statement on;
    /// else the one `catalog`, where one is attached, has, as the script's
    /// column changes leave it, unless a statement dropped it or renamed it
    /// away; else one an earlier statement made ([`ScriptRelations`]).
    #[doc(hidden)]
    pub fn catalogued_table(
        self,
        catalog: Option<&'a CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<&'a CatalogTable> {
        let table_ref = &self.resolved(catalog, table_ref, session);
        let held = self.find(table_ref, session);
        let catalogued = catalog.and_then(|catalog| catalog.catalogued_place(table_ref, session));
        match (catalogued, held) {
            (
                Some(_),
                Some((
                    _,
                    ScriptTable {
                        table,
                        origin: RelationOrigin::Catalogued,
                        ..
                    },
                )),
            )
            | (
                None,
                Some((
                    _,
                    ScriptTable {
                        table,
                        origin: RelationOrigin::Made | RelationOrigin::Catalogued,
                        ..
                    },
                )),
            ) => Some(table),
            (
                Some((place, catalogued)),
                Some((
                    held_place,
                    ScriptTable {
                        table: made,
                        origin: RelationOrigin::Made,
                        ..
                    },
                )),
            ) => Some(if held_place.session_temporary || *held_place == place {
                made
            } else {
                catalogued
            }),
            (
                Some((place, table)),
                None
                | Some((
                    _,
                    ScriptTable {
                        origin: RelationOrigin::Written,
                        ..
                    },
                )),
            ) => (!self.removed(table_ref, &place)).then_some(table),
            (
                None,
                None
                | Some((
                    _,
                    ScriptTable {
                        origin: RelationOrigin::Written,
                        ..
                    },
                )),
            ) => None,
        }
    }

    /// Whether one of the script's own statements before this point made,
    /// replaced, altered the columns of, renamed or dropped the relation
    /// `table_ref` names under `session`, whatever is known of it, or a
    /// script run before it left the name to the run:
    /// what the name denotes here is the run's to say, not that of another
    /// script that makes a relation of the name.
    pub(crate) fn names(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> bool {
        if table_ref.server.is_some() {
            return false;
        }
        let table_ref = &self.resolved(catalog, table_ref, session);
        let named = self.view.named(&IdentKey::new_as(
            &table_ref.name,
            crate::dialect::NameKind::Relation,
        ));
        let bare = table_ref.db.is_none() && table_ref.schema.is_none();
        let written = RelationPlace::of(table_ref, session);
        let agrees = |written: &Option<IdentKey>, part: &Option<IdentKey>| match (written, part) {
            (Some(written), Some(part)) => written == part,
            (Some(_), None) | (None, Some(_)) | (None, None) => true,
        };
        named
            .into_iter()
            .any(|place| match place.session_temporary {
                true => bare,
                false => {
                    agrees(&written.database, &place.database)
                        && agrees(&written.schema, &place.schema)
                }
            })
    }

    /// Whether the relation `table_ref` names under `session` here is a
    /// temporary table an earlier statement of the script made, on every
    /// path into this point.
    #[doc(hidden)]
    pub fn temporary(self, table_ref: &TableRef, session: &crate::ir::SessionContext) -> bool {
        self.find(table_ref, session)
            .is_some_and(|(_, held)| held.temporary)
    }

    /// Whether `table`, as [`Self::catalogued_table`] answered it, has no
    /// column but those it lists, as far as the script's statements say:
    /// false where one changed its columns in a way not read.
    #[doc(hidden)]
    pub fn lists_every_column(self, table: &CatalogTable) -> bool {
        !self
            .view
            .holding(table)
            .is_some_and(|held| matches!(held.listing, ColumnListing::Some))
    }

    /// What reasoning found of the value of the column `column` (a
    /// normalized column name) of `table`, as [`Self::catalogued_table`]
    /// answered it, where a statement made it from a query ([`MadeValue`]).
    pub(crate) fn column_value(
        self,
        table: &CatalogTable,
        column: &IdentKey,
    ) -> Option<&'a MadeValue> {
        self.view.holding(table).and_then(|held| held.value(column))
    }

    /// Whether the rows of `table`, as [`Self::catalogued_table`] answered
    /// it, hold none: a filter of the query a statement made it from
    /// contradicted what its input held ([`ScriptTable::holds_no_row`]).
    #[doc(hidden)]
    pub fn holds_no_row(self, table: &CatalogTable) -> bool {
        self.view
            .holding(table)
            .is_some_and(|held| held.holds_no_row)
    }

    /// How `table`, as [`Self::catalogued_table`] answered it, holds its
    /// columns' values: a table of the catalog as a table does.
    pub(crate) fn made_as(self, table: &CatalogTable) -> crate::ir::made_from::MadeAs {
        self.view
            .holding(table)
            .map(|held| held.made_as)
            .unwrap_or_default()
    }

    /// Whether `table_ref` names a table under `session`: one an earlier
    /// statement made, else as `catalog` answers ([`CatalogIndex::table_presence`])
    /// where no statement dropped its table or renamed it away.
    pub(crate) fn table_presence(
        self,
        catalog: &CatalogIndex,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<bool> {
        let table_ref = &self.resolved(Some(catalog), table_ref, session);
        if self.find(table_ref, session).is_some() {
            return Some(true);
        }
        match catalog.catalogued_place(table_ref, session) {
            Some((place, _)) if self.removed(table_ref, &place) => Some(false),
            Some((_, table)) => catalog.table_presence(table_ref, Some(table)),
            None => catalog.table_presence(table_ref, None),
        }
    }

    /// `table_ref` as a reader finds it under `session`: where the session
    /// leaves its schema to its search path, in the first schema of the
    /// path where a statement before made the name or `catalog` has it and
    /// no statement dropped it, else in the path's first; as written where
    /// it names a temporary table of the session's own.
    #[doc(hidden)]
    pub fn resolved(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> TableRef {
        let first = searched(table_ref, session).and_then(<[String]>::first);
        let temporary = self
            .find(table_ref, session)
            .is_some_and(|(place, _)| place.session_temporary);
        let Some(first) = first.filter(|_| !temporary) else {
            return table_ref.clone();
        };
        self.found_on_path(catalog, table_ref, session)
            .unwrap_or_else(|| in_schema(table_ref, first))
    }

    /// `table_ref` in the first schema of the session's search path where a
    /// statement before made the name or `catalog` has it and no statement
    /// dropped it; `None` where the session does not leave its schema to the
    /// path, or the run knows it in none of them.
    #[doc(hidden)]
    pub fn found_on_path(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Option<TableRef> {
        let path = searched(table_ref, session)?;
        let temporary = self
            .find(table_ref, session)
            .is_some_and(|(place, _)| place.session_temporary);
        if temporary {
            return None;
        }
        let holds = |candidate: &TableRef| {
            self.find(candidate, session).is_some()
                || catalog
                    .and_then(|catalog| catalog.catalogued_place(candidate, session))
                    .is_some_and(|(place, _)| !self.removed(candidate, &place))
        };
        path.iter()
            .map(|schema| in_schema(table_ref, schema))
            .find(|candidate| holds(candidate))
    }

    /// Where the name `table_ref` may resolve under `session`
    /// ([`Resolution`]): as written, where it names its schema; else each
    /// schema of the session's search path up to the first the run knows
    /// to hold it, the one schema where that is the first; any schema
    /// where the path names none, or names the session's user (`$user`),
    /// whose schema the run does not know.
    #[doc(hidden)]
    pub fn resolution(
        self,
        catalog: Option<&CatalogIndex>,
        table_ref: &TableRef,
        session: &crate::ir::SessionContext,
    ) -> Resolution {
        let Some(path) = searched(table_ref, session) else {
            return Resolution::One(table_ref.clone());
        };
        let temporary = self
            .find(table_ref, session)
            .is_some_and(|(place, _)| place.session_temporary);
        if temporary {
            return Resolution::One(table_ref.clone());
        }
        let holds = |candidate: &TableRef| {
            self.find(candidate, session).is_some()
                || catalog
                    .and_then(|catalog| catalog.catalogued_place(candidate, session))
                    .is_some_and(|(place, _)| !self.removed(candidate, &place))
        };
        let mut among = Vec::new();
        for schema in path {
            let unquoted = schema.trim_matches(|c| c == '"' || c == '\'');
            if unquoted.eq_ignore_ascii_case("$user") {
                return Resolution::Any(table_ref.clone());
            }
            let candidate = in_schema(table_ref, schema);
            let held = holds(&candidate);
            among.push(candidate);
            if held {
                break;
            }
        }
        match among.len() {
            0 => Resolution::Any(table_ref.clone()),
            1 => Resolution::One(among.remove(0)),
            _ => Resolution::Among(among),
        }
    }

    /// Whether the last statement before this point that changed the
    /// relation `table_ref` names at `place` dropped it or renamed it away.
    fn removed(self, table_ref: &TableRef, place: &RelationPlace) -> bool {
        matches!(
            self.latest(
                &IdentKey::new_as(&table_ref.name, crate::dialect::NameKind::Relation),
                place
            ),
            Some(None)
        )
    }
}

/// Of `candidates` (each a location's database and schema, already of the
/// name's last part), the one that agrees with every part `database` and
/// `schema` write; `None` when none or more than one does. A part the name
/// does not write agrees with any; one it writes agrees only with a
/// location that has that part, equal to it.
pub fn unique_location_named_by<'k, C, K: PartialEq + ?Sized + 'k>(
    database: Option<&K>,
    schema: Option<&K>,
    candidates: impl IntoIterator<Item = (C, Option<&'k K>, Option<&'k K>)>,
) -> Option<C> {
    let agrees = |written: Option<&K>, part: Option<&K>| match written {
        Some(written) => part == Some(written),
        None => true,
    };
    let mut agreeing = candidates
        .into_iter()
        .filter(|(_, db, sc)| agrees(database, *db) && agrees(schema, *sc))
        .map(|(location, _, _)| location);
    match (agreeing.next(), agreeing.next()) {
        (Some(only), None) => Some(only),
        (Some(_), Some(_)) | (None, _) => None,
    }
}

// ============================================================================
// Policy Body Parsing Utilities
// ============================================================================

/// Extract table references from a policy body expression.
///
/// Policy bodies contain SQL expressions like:
/// - Masking: `CASE WHEN EXISTS (SELECT 1 FROM auth_table WHERE ...) THEN val ELSE '***' END`
/// - Row Access: `EXISTS (SELECT 1 FROM lookup.allowed_users WHERE ...)`
///
/// This function wraps the body in a synthetic SELECT, parses it, and extracts
/// table references from subqueries, table functions, etc.
///
/// Returns a list of table names found in the policy body. Names are returned
/// in the format found in the source (may need normalization by caller).
pub fn extract_tables_from_policy_body(policy_body: &str) -> Vec<CatalogObjectName> {
    // Wrap in synthetic SELECT to make it parseable as a statement
    let synthetic_sql = format!("SELECT {} AS __policy_result__", policy_body);

    // Try to parse
    let (script, source) = match crate::try_parse_script_from_str(&synthetic_sql) {
        Ok(s) => (s, synthetic_sql.as_str()),
        Err(_) => {
            // If parsing fails, try alternative wrapping for boolean expressions
            let alt_sql = format!("SELECT 1 WHERE {}", policy_body);
            match crate::try_parse_script_from_str(&alt_sql) {
                Ok(s) => {
                    // Need to handle the lifetime - use the alt_sql
                    let mut tables = Vec::new();
                    for stmt in &s.stmts {
                        extract_tables_from_query(stmt, &alt_sql, &mut tables);
                    }
                    return tables;
                }
                Err(_) => return Vec::new(), // Can't parse, return empty
            }
        }
    };

    // Walk the AST to find table references
    let mut tables = Vec::new();

    for stmt in &script.stmts {
        extract_tables_from_query(stmt, source, &mut tables);
    }

    tables
}

/// Extract table references from a query, in any form.
fn extract_tables_from_query(
    query: &crate::ast::AstStmt,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    if let Some(query) = query.as_query() {
        extract_tables_from_query_form(query, source, tables);
    }
}

fn extract_tables_from_query_form(
    query: &crate::ast::AstQuery,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    use crate::ast::{AstPipeInput, AstQuery};
    // A query nested deeper than the stack lets the analyzer walk is not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match query {
        AstQuery::Select(select) => extract_tables_from_select_recursive(select, source, tables),
        AstQuery::Set(set) => {
            for query in set.queries() {
                extract_tables_from_query_form(query, source, tables);
            }
        }
        AstQuery::Values(_) => {
            let rows = query.row_lists();
            for value in rows.iter().filter_map(|row| row.values()).flatten() {
                extract_tables_from_expr(value, source, tables);
            }
        }
        AstQuery::Pipe(pipe) => match &pipe.input {
            AstPipeInput::Query(input) => extract_tables_from_query_form(input, source, tables),
            AstPipeInput::From { items, .. } => {
                for item in items {
                    extract_tables_from_from_item(item, source, tables);
                }
            }
        },
    }
}

/// Recursively extract table references from a SELECT statement.
fn extract_tables_from_select_recursive(
    select: &crate::ast::AstSelect,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    // Check FROM clause items
    for from_item in &select.from {
        extract_tables_from_from_item(from_item, source, tables);
    }

    // Check WHERE clause for subqueries
    if let Some(ref where_clause) = select.where_clause {
        extract_tables_from_expr(&where_clause.expr, source, tables);
    }

    // Check projection items for scalar subqueries
    match &select.projection.kind {
        crate::ast::AstProjectionKind::Columns(items) => {
            for item in items {
                match &item.kind {
                    crate::ast::ProjectionItemKind::SelectItem(item) => {
                        extract_tables_from_expr(&item.expr, source, tables);
                    }
                    // A policy's body is stored as SQL: no template is in it.
                    crate::ast::ProjectionItemKind::JinjaBlock(_) => {}
                }
            }
        }
        crate::ast::AstProjectionKind::Star(_) => {}
    }

    // Check HAVING clause
    if let Some(ref having) = select.having {
        extract_tables_from_expr(&having.expr, source, tables);
    }

    // Check QUALIFY clause
    if let Some(ref qualify) = select.qualify {
        extract_tables_from_expr(&qualify.expr, source, tables);
    }
}

/// Extract tables from a FROM clause item (handles joins, subqueries, Jinja blocks)
fn extract_tables_from_from_item(
    from_item: &crate::ast::FromItem,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    use crate::ast::FromItemKind;

    // A query nested deeper than the stack lets the analyzer walk is not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match &from_item.kind {
        FromItemKind::TableRef(table_ref) => {
            extract_tables_from_table_ref(table_ref, source, tables);
        }
        FromItemKind::JinjaBlock(jinja_block) => {
            // Recursively extract from then_items
            for item in &jinja_block.then_items {
                extract_tables_from_from_item(item, source, tables);
            }
            // Handle elif branches
            for elif in &jinja_block.elif_branches {
                for item in &elif.items {
                    extract_tables_from_from_item(item, source, tables);
                }
            }
            // Handle else branch
            if let Some(ref else_branch) = jinja_block.else_branch {
                for item in &else_branch.items {
                    extract_tables_from_from_item(item, source, tables);
                }
            }
        }
        FromItemKind::JinjaTableName(_) => {
            // Jinja-generated table name - we can't resolve it without rendering
        }
    }
}

/// Extract tables from a table reference (handles joins, subqueries, etc.)
fn extract_tables_from_table_ref(
    table_ref: &crate::ast::AstTableRef,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    // Joins nested deeper than the stack lets the analyzer walk are not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match &table_ref.source {
        // A reference that names a table, or a stage.
        crate::ast::AstTableSource::Named(name) => {
            if name.span.start != name.span.end {
                tables.push(object_ref_to_catalog_name(name, source));
            }
        }
        crate::ast::AstTableSource::Stage(stage) => {
            tables.push(object_ref_to_catalog_name(&stage.name, source));
        }
        crate::ast::AstTableSource::SemanticView(semantic) => {
            tables.push(object_ref_to_catalog_name(&semantic.view, source));
        }
        crate::ast::AstTableSource::RowsFrom(rows_from) => {
            for function in &rows_from.rows_from.functions {
                extract_tables_from_expr(&function.call, source, tables);
            }
        }
        // Check for subquery (derived table)
        crate::ast::AstTableSource::Subquery(subquery) => {
            extract_tables_from_query(&subquery.query, source, tables);
        }
        // Check for table function
        crate::ast::AstTableSource::TableFunction(function) => {
            if let Some(call) = &function.call {
                extract_tables_from_expr(call, source, tables);
            }
        }
        crate::ast::AstTableSource::Values(_) => {}
        // The tables of a group read as one source.
        crate::ast::AstTableSource::Joined(joined) => {
            extract_tables_from_table_ref(&joined.table, source, tables);
        }
    }

    // Process joins
    for join in table_ref.joins.iter() {
        extract_tables_from_table_ref(&join.right, source, tables);

        // Check join constraint for subqueries
        if let crate::ast::AstJoinConstraint::On(ref expr) = join.constraint {
            extract_tables_from_expr(expr, source, tables);
        }
    }
}

/// Extract tables from an expression (handles subqueries, EXISTS, IN, etc.)
fn extract_tables_from_expr(
    expr: &crate::ast::AstExpr,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    use crate::ast::AstExpr;

    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match expr {
        AstExpr::ExistsSubquery { subquery, .. } | AstExpr::ScalarSubquery { subquery, .. } => {
            extract_tables_from_query(subquery, source, tables);
        }
        AstExpr::InSubquery {
            subquery,
            expr: inner,
            ..
        } => {
            extract_tables_from_query(subquery, source, tables);
            extract_tables_from_expr(inner, source, tables);
        }
        AstExpr::QuantifiedSubquery { subquery, left, .. } => {
            extract_tables_from_query(subquery, source, tables);
            extract_tables_from_expr(left, source, tables);
        }
        AstExpr::QuantifiedArray { left, array, .. }
        | AstExpr::InUnnest {
            expr: left, array, ..
        } => {
            extract_tables_from_expr(left, source, tables);
            extract_tables_from_expr(array, source, tables);
        }
        AstExpr::BinaryOp { left, right, .. } => {
            extract_tables_from_expr(left, source, tables);
            extract_tables_from_expr(right, source, tables);
        }
        AstExpr::LogicalChain { operands, .. } | AstExpr::OperatorChain { operands, .. } => {
            for operand in operands {
                extract_tables_from_expr(operand, source, tables);
            }
        }
        AstExpr::Case {
            operand,
            whens,
            else_expr,
            ..
        } => {
            if let Some(op) = operand {
                extract_tables_from_expr(op, source, tables);
            }
            for when_clause in whens {
                extract_tables_from_expr(&when_clause.cond, source, tables);
                extract_tables_from_expr(&when_clause.result, source, tables);
            }
            if let Some(else_e) = else_expr {
                extract_tables_from_expr(else_e, source, tables);
            }
        }
        AstExpr::FunctionCall { args, .. } => {
            for arg in args {
                extract_tables_from_function_arg(arg, source, tables);
            }
        }
        AstExpr::WindowFn { args, .. } => {
            for arg in args {
                extract_tables_from_function_arg(arg, source, tables);
            }
        }
        AstExpr::InList {
            expr: inner, list, ..
        } => {
            extract_tables_from_expr(inner, source, tables);
            for item in list {
                extract_tables_from_expr(item, source, tables);
            }
        }
        AstExpr::Between {
            expr: inner,
            lower,
            upper,
            ..
        } => {
            extract_tables_from_expr(inner, source, tables);
            extract_tables_from_expr(lower, source, tables);
            extract_tables_from_expr(upper, source, tables);
        }
        AstExpr::Array { elements, .. } => {
            for elem in elements {
                extract_tables_from_expr(elem, source, tables);
            }
        }
        AstExpr::Object { entries, .. } => {
            for (k, v) in entries {
                extract_tables_from_expr(k, source, tables);
                extract_tables_from_expr(v, source, tables);
            }
        }
        // Not read for the tables they name.
        AstExpr::Ident { .. }
        | AstExpr::Literal { .. }
        | AstExpr::Placeholder { .. }
        | AstExpr::JinjaPlaceholder { .. }
        | AstExpr::DbtRef { .. }
        | AstExpr::DbtSource { .. }
        | AstExpr::DbtVar { .. }
        | AstExpr::DbtConfig { .. }
        | AstExpr::DbtThis { .. }
        | AstExpr::PositionRef { .. }
        | AstExpr::GraphMatch { .. }
        | AstExpr::IdentifierName { .. }
        | AstExpr::Spread { .. }
        | AstExpr::WindowExpr { .. }
        | AstExpr::TvfWithSchema { .. }
        | AstExpr::ScriptingVarRef { .. }
        | AstExpr::SessionVarRef { .. }
        | AstExpr::QualifiedStar { .. }
        | AstExpr::UnqualifiedStar { .. }
        | AstExpr::Prior { .. }
        | AstExpr::ConnectByRoot { .. }
        | AstExpr::IsNull { .. }
        | AstExpr::IsPredicate { .. }
        | AstExpr::IsDistinctFrom { .. }
        | AstExpr::Like { .. }
        | AstExpr::SimilarTo { .. }
        | AstExpr::Cast { .. }
        | AstExpr::TryCast { .. }
        | AstExpr::SafeCast { .. }
        | AstExpr::TypeCast { .. }
        | AstExpr::Extract { .. }
        | AstExpr::Position { .. }
        | AstExpr::MatchAgainst { .. }
        | AstExpr::FullTextPredicate { .. }
        | AstExpr::Trim { .. }
        | AstExpr::Substring { .. }
        | AstExpr::Collate { .. }
        | AstExpr::SubqueryArg { .. }
        | AstExpr::Parenthesized { .. }
        | AstExpr::RowConstructor { .. }
        | AstExpr::ArraySubscript { .. }
        | AstExpr::ArraySlice { .. }
        | AstExpr::ObjectFieldColon { .. }
        | AstExpr::ObjectFieldBracket { .. }
        | AstExpr::ObjectFieldDot { .. }
        | AstExpr::MethodCall { .. }
        | AstExpr::StaticMethodCall { .. }
        | AstExpr::NextValueFor { .. }
        | AstExpr::QualifiedStarFromExpr { .. }
        | AstExpr::JinjaConditional { .. }
        | AstExpr::AtTimeZone { .. }
        | AstExpr::TypedStringLiteral { .. }
        | AstExpr::Error { .. } => {}
    }
}

/// Extract tables from a function argument
fn extract_tables_from_function_arg(
    arg: &crate::ast::AstFunctionArg,
    source: &str,
    tables: &mut Vec<CatalogObjectName>,
) {
    use crate::ast::AstFunctionArg;

    match arg {
        AstFunctionArg::Positional(expr) => {
            extract_tables_from_expr(expr, source, tables);
        }
        AstFunctionArg::Named { value, .. } => {
            extract_tables_from_expr(value, source, tables);
        }
        AstFunctionArg::Lambda { body, .. } => {
            extract_tables_from_expr(body, source, tables);
        }
        AstFunctionArg::AliasedArg { value, .. } => {
            extract_tables_from_expr(value, source, tables);
        }
        AstFunctionArg::BulkArg { value, .. }
        | AstFunctionArg::Introduced {
            value: crate::ast::AstIntroducedValue::Expr(value),
            ..
        } => {
            extract_tables_from_expr(value, source, tables);
        }
        AstFunctionArg::Unparsed { .. }
        | AstFunctionArg::DataType { .. }
        | AstFunctionArg::NonValue { .. }
        | AstFunctionArg::Stage { .. }
        | AstFunctionArg::Introduced {
            value:
                crate::ast::AstIntroducedValue::DataType { .. }
                | crate::ast::AstIntroducedValue::Name(_),
            ..
        } => {}
        AstFunctionArg::Table {
            name,
            partition_by,
            order_by,
            ..
        } => {
            tables.push(object_ref_to_catalog_name(name, source));
            for expr in partition_by {
                extract_tables_from_expr(expr, source, tables);
            }
            for item in order_by {
                extract_tables_from_expr(&item.expr, source, tables);
            }
        }
    }
}

/// Convert an AstObjectRef to CatalogObjectName by extracting text from source
fn object_ref_to_catalog_name(
    obj_ref: &crate::ast::AstObjectRef,
    source: &str,
) -> CatalogObjectName {
    let start = obj_ref.span.start as usize;
    let end = obj_ref.span.end as usize;

    // Extract the raw text from source
    let raw_name = if start < source.len() && end <= source.len() && start < end {
        &source[start..end]
    } else {
        ""
    };

    // Split by '.' to get parts (database.schema.table)
    let parts: Vec<&str> = raw_name.split('.').collect();

    match parts.len() {
        1 => CatalogObjectName {
            database: CatalogIdent::from_name(""),
            schema: CatalogIdent::from_name(""),
            name: CatalogIdent::from_sql_ident(parts[0].trim()),
        },
        2 => CatalogObjectName {
            database: CatalogIdent::from_name(""),
            schema: CatalogIdent::from_sql_ident(parts[0].trim()),
            name: CatalogIdent::from_sql_ident(parts[1].trim()),
        },
        3 => CatalogObjectName {
            database: CatalogIdent::from_sql_ident(parts[0].trim()),
            schema: CatalogIdent::from_sql_ident(parts[1].trim()),
            name: CatalogIdent::from_sql_ident(parts[2].trim()),
        },
        _ => CatalogObjectName {
            database: CatalogIdent::from_name(""),
            schema: CatalogIdent::from_name(""),
            name: CatalogIdent::from_name(raw_name.to_string()),
        },
    }
}

/// Enrich a CatalogSnapshot by parsing policy bodies and populating table dependencies.
///
/// This is called after loading a snapshot to fill in `body_table_dependencies`
/// for each policy that has a `body` field.
pub fn enrich_policy_dependencies(snapshot: &mut CatalogSnapshot) {
    for policy in &mut snapshot.policies {
        if let Some(ref body) = policy.body {
            let deps = extract_tables_from_policy_body(body);
            policy.body_table_dependencies = deps;
        }
    }
}

#[cfg(test)]
mod unique_location_tests {
    use super::unique_location_named_by;

    const LOCATIONS: [(&str, Option<&str>, Option<&str>); 3] = [
        ("prod.a", Some("PROD"), Some("A")),
        ("prod.b", Some("PROD"), Some("B")),
        ("a", None, Some("A")),
    ];

    #[test]
    fn a_name_is_the_one_location_that_agrees_with_every_part_it_writes() {
        let named = |database: Option<&str>, schema: Option<&str>| {
            unique_location_named_by(database, schema, LOCATIONS)
        };
        assert_eq!(named(Some("PROD"), Some("A")), Some("prod.a"));
        assert_eq!(named(Some("PROD"), Some("B")), Some("prod.b"));
        // `a.t` is `prod.a.t` and the database-less `a.t` alike.
        assert_eq!(named(None, Some("A")), None);
        assert_eq!(named(None, Some("B")), Some("prod.b"));
        assert_eq!(named(Some("PROD"), None), None);
        assert_eq!(named(None, None), None);
        assert_eq!(named(Some("DEV"), None), None);
        assert_eq!(named(None, Some("C")), None);
    }
}

#[cfg(test)]
mod synth_tests {
    use super::*;

    fn overlay(full_ref: &str, column: &str, tags: &[&str]) -> ColumnTagOverlay {
        ColumnTagOverlay {
            full_ref: full_ref.to_string(),
            column: column.to_string(),
            tag_names: tags.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn synth_three_part_fully_qualified() {
        let _folding = crate::ir::normalize::default_folding();
        let ov = vec![overlay("ANALYTICS.PUBLIC.USERS", "EMAIL", &["pii"])];
        let snap = CatalogSnapshot::from_source_column_tags(&ov, None, &*default_provider());
        assert_eq!(snap.schema_version, CATALOG_SCHEMA_VERSION);
        assert_eq!(snap.source.as_deref(), Some("dbt"));
        assert_eq!(snap.listing, CatalogListing::Named);
        assert_eq!(snap.databases.len(), 1);
        let tbl = &snap.databases[0].schemas[0].tables[0];
        assert_eq!(snap.databases[0].name.name, "ANALYTICS");
        assert_eq!(snap.databases[0].schemas[0].name.name, "PUBLIC");
        assert_eq!(tbl.name.name, "USERS");
        assert_eq!(tbl.columns.len(), 1);
        assert_eq!(tbl.columns[0].name.name, "EMAIL");
        assert_eq!(tbl.columns[0].tags.len(), 1);
        assert_eq!(tbl.columns[0].tags[0].tag_name, "pii");
        // Resolves through the same index path as a real catalog.
        assert!(CatalogIndex::from_snapshot(snap).is_ok());
    }

    #[test]
    fn a_snapshot_file_neither_gives_nor_takes_a_listing() {
        let ov = vec![overlay("ANALYTICS.PUBLIC.USERS", "EMAIL", &["pii"])];
        let named = CatalogSnapshot::from_source_column_tags(&ov, None, &*default_provider());
        let written = serde_json::to_value(&named).expect("serialize");
        assert!(written.get("listing").is_none(), "{written}");
        let read: CatalogSnapshot = serde_json::from_value(written).expect("deserialize");
        assert_eq!(read.listing, CatalogListing::Inventory);
        let file = format!(r#"{{"schema_version": {CATALOG_SCHEMA_VERSION}, "listing": "Named"}}"#);
        let read: CatalogSnapshot = serde_json::from_str(&file).expect("deserialize");
        assert_eq!(read.listing, CatalogListing::Inventory);
    }

    #[test]
    fn synth_two_part_uses_default_database() {
        let _folding = crate::ir::normalize::default_folding();
        let ov = vec![overlay("PUBLIC.USERS", "EMAIL", &["pii"])];
        let snap =
            CatalogSnapshot::from_source_column_tags(&ov, Some("ANALYTICS"), &*default_provider());
        assert_eq!(snap.databases.len(), 1);
        assert_eq!(snap.databases[0].name.name, "ANALYTICS");
        assert_eq!(snap.databases[0].schemas[0].name.name, "PUBLIC");
        assert_eq!(snap.databases[0].schemas[0].tables[0].name.name, "USERS");
    }

    #[test]
    fn synth_two_part_without_default_database_is_skipped() {
        let ov = vec![overlay("PUBLIC.USERS", "EMAIL", &["pii"])];
        let snap = CatalogSnapshot::from_source_column_tags(&ov, None, &*default_provider());
        assert!(snap.databases.is_empty());
    }

    #[test]
    fn synth_names_are_one_table_where_the_providers_index_finds_them_as_one() {
        let _folding = crate::ir::normalize::default_folding();
        let ov = vec![
            overlay("ANALYTICS.PUBLIC.Orders", "EMAIL", &["pii"]),
            overlay("ANALYTICS.PUBLIC.ORDERS", "PHONE", &["pii"]),
        ];
        for (provider, tables) in [
            (default_provider(), 1),
            (provider_by_name("bigquery").expect("provider"), 2),
        ] {
            let snap = CatalogSnapshot::from_source_column_tags(&ov, None, &*provider);
            assert_eq!(snap.databases[0].schemas[0].tables.len(), tables);
            let index = CatalogIndex::from_snapshot_with_provider(snap, provider).expect("index");
            for table in ["Orders", "ORDERS"] {
                assert!(index
                    .get_table_by_name("ANALYTICS", "PUBLIC", table)
                    .is_some());
            }
        }
    }

    #[test]
    fn synth_merges_columns_and_dedups_tags() {
        let _folding = crate::ir::normalize::default_folding();
        let ov = vec![
            overlay("ANALYTICS.PUBLIC.USERS", "EMAIL", &["pii", "pii"]),
            overlay("ANALYTICS.PUBLIC.USERS", "SSN", &["pii"]),
        ];
        let snap = CatalogSnapshot::from_source_column_tags(&ov, None, &*default_provider());
        assert_eq!(snap.databases.len(), 1);
        let tbl = &snap.databases[0].schemas[0].tables[0];
        assert_eq!(tbl.columns.len(), 2);
        let email = tbl
            .columns
            .iter()
            .find(|c| c.name.name == "EMAIL")
            .expect("EMAIL column present");
        assert_eq!(email.tags.len(), 1);
    }
}

#[cfg(test)]
mod folding_tests {
    use super::*;
    use crate::ir::normalize::set_normalization_dialect;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    const QUOTED: &str = r#"{"schema_version": 2, "databases": [{"name": "ANALYTICS", "schemas": [{"name": "PUBLIC", "tables": [{"name": {"name": "MyTable", "case_sensitive": true}, "kind": "Table", "columns": []}]}]}]}"#;

    #[test]
    fn an_index_is_read_under_the_folding_its_keys_were_made_under() {
        let snapshot: CatalogSnapshot = serde_json::from_str(QUOTED).expect("snapshot");
        let databricks = set_normalization_dialect("databricks");
        let index = CatalogIndex::from_snapshot(snapshot).expect("index");
        assert!(index
            .get_table_by_name("analytics", "public", "`MYTABLE`")
            .is_some());
        drop(databricks);

        // Snowflake keys a quoted name by its case; the index was not.
        let snowflake = set_normalization_dialect("snowflake");
        let read = catch_unwind(AssertUnwindSafe(|| {
            index
                .get_table_by_name("ANALYTICS", "PUBLIC", "\"MyTable\"")
                .is_some()
        }));
        assert_eq!(read.is_err(), cfg!(debug_assertions));
        drop(snowflake);

        // Nor MySQL: its quoted names keep their case.
        let _mysql = set_normalization_dialect("mysql");
        let read = catch_unwind(AssertUnwindSafe(|| index.normalize_ident("`MyTable`")));
        assert_eq!(read.is_err(), cfg!(debug_assertions));
    }

    #[test]
    fn a_column_tag_is_matched_where_an_index_with_its_provider_finds_the_table() {
        let catalog = QUOTED
            .replace("MyTable", "MYTABLE")
            .replace(r#""columns": []"#, r#""columns": [{"name": "ID"}]"#);
        let overlay = [ColumnTagOverlay {
            full_ref: "analytics.public.MYTABLE".to_string(),
            column: "id".to_string(),
            tag_names: vec!["pii".to_string()],
        }];
        // MySQL reads no quote in the catalog's `"MYTABLE"`; the index does.
        let _mysql = set_normalization_dialect("mysql");
        for (provider, found) in [
            (default_provider(), true),
            (provider_by_name("postgresql").expect("provider"), false),
        ] {
            let mut snapshot: CatalogSnapshot = serde_json::from_str(&catalog).expect("snapshot");
            snapshot.enrich_column_tags(&overlay, &*provider);
            let tagged = !snapshot.databases[0].schemas[0].tables[0].columns[0]
                .tags
                .is_empty();
            let index =
                CatalogIndex::from_snapshot_with_provider(snapshot, provider).expect("index");
            assert_eq!(
                index
                    .get_table_by_name("analytics", "public", "MYTABLE")
                    .is_some(),
                found
            );
            assert_eq!(tagged, found);
        }
    }

    fn column_tags(index: &CatalogIndex, column: &str) -> Vec<String> {
        index
            .get_column_by_name("ANALYTICS", "PUBLIC", "ORDERS", column)
            .map(|c| c.tags.iter().map(|t| t.tag_name.clone()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn a_column_tag_lands_on_the_column_an_index_with_its_provider_finds() {
        let _snowflake = set_normalization_dialect("snowflake");
        let tag = |column: &str, tag: &str| ColumnTagOverlay {
            full_ref: "ANALYTICS.PUBLIC.ORDERS".to_string(),
            column: column.to_string(),
            tag_names: vec![tag.to_string()],
        };
        // A case-sensitive catalog column beside an unquoted one; and a
        // BigQuery column, whose name is compared in any case (BigQuery
        // refuses two columns that differ only in case): a tag on either
        // spelling lands on it.
        for (provider, columns, overlay, expected, declared_columns) in [
            (
                "postgresql",
                r#"[{"name": "EMAIL"}, {"name": {"name": "Email", "case_sensitive": true}}]"#,
                vec![tag("email", "folded"), tag("\"Email\"", "kept")],
                [("email", vec!["folded"]), ("\"Email\"", vec!["kept"])],
                2,
            ),
            (
                "bigquery",
                r#"[{"name": "email"}]"#,
                vec![tag("email", "lower"), tag("EMAIL", "upper")],
                [
                    ("email", vec!["lower", "upper"]),
                    ("EMAIL", vec!["lower", "upper"]),
                ],
                1,
            ),
        ] {
            let provider = provider_by_name(provider).expect("provider");
            let catalog = QUOTED
                .replace(
                    r#"{"name": "MyTable", "case_sensitive": true}"#,
                    r#""ORDERS""#,
                )
                .replace(r#""columns": []"#, &format!(r#""columns": {columns}"#));
            let mut snapshot: CatalogSnapshot = serde_json::from_str(&catalog).expect("snapshot");
            assert_eq!(snapshot.enrich_column_tags(&overlay, &*provider), 2);
            let index = CatalogIndex::from_snapshot_with_provider(snapshot, provider.clone())
                .expect("index");
            for (column, tags) in &expected {
                assert_eq!(column_tags(&index, column), *tags, "{column}");
            }

            // The same declarations with no warehouse catalog.
            let synthesized = CatalogSnapshot::from_source_column_tags(&overlay, None, &*provider);
            let declared = &synthesized.databases[0].schemas[0].tables[0].columns;
            assert_eq!(declared.len(), declared_columns);
            let index =
                CatalogIndex::from_snapshot_with_provider(synthesized, provider).expect("index");
            for (column, tags) in &expected {
                assert_eq!(column_tags(&index, column), *tags, "{column}");
            }
        }

        // A provider that folds both spellings to one name merges them.
        let overlay = [tag("email", "lower"), tag("EMAIL", "upper")];
        let synthesized =
            CatalogSnapshot::from_source_column_tags(&overlay, None, &*default_provider());
        assert_eq!(
            synthesized.databases[0].schemas[0].tables[0].columns.len(),
            1
        );
        let index = CatalogIndex::from_snapshot(synthesized).expect("index");
        assert_eq!(column_tags(&index, "Email"), ["lower", "upper"]);
    }

    #[test]
    fn an_index_of_unquoted_names_is_read_under_any_folding() {
        let unquoted = QUOTED.replace(r#"{"name": "MyTable", "case_sensitive": true}"#, r#""T""#);
        let snapshot: CatalogSnapshot = serde_json::from_str(&unquoted).expect("snapshot");
        let databricks = set_normalization_dialect("databricks");
        let index = CatalogIndex::from_snapshot(snapshot).expect("index");
        drop(databricks);
        let _snowflake = set_normalization_dialect("snowflake");
        assert!(index
            .get_table_by_name("ANALYTICS", "PUBLIC", "t")
            .is_some());
    }
}
