// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! File I/O, URI handling, and BOM stripping.
//!
//! Functions:
//! - strip_bom
//! - resolve_uri
//! - write_uri
//! - list_uri
//! - list_uri_recursive
//! - is_cloud_uri
//! - is_yaml_uri
//! - has_jinja_syntax
//! - load_variable_context
//! - yaml_to_json
//! - load_struct_from_json_or_yaml
//! - collect_sql_files
//! - collect_embedded_files

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use lexega_core::analyzer::coverage::{Coverage, CoverageEntry, Unread};
use lexega_core::analyzer::{FileChange, GoverningFile, GoverningFileChange};
use lexega_core::catalog::{
    CatalogColumn, CatalogError, CatalogIndex, CatalogProvider, CatalogSnapshot, ColumnTagOverlay,
};
use lexega_core::dialect::DialectRef;
use lexega_core::ir::SessionContext;
use lexega_core::template::context::LexegaConfig;
use lexega_core::template::profile::ProjectReading;
use lexega_core::template::{
    lexically_normal, macro_path_owner, project_root_above, CommandLineOnlyKey, MacroPathOwner,
    ProjectPaths, ProjectTree, ProjectsOnDisk, RunHooks, SnowsqlConfigRead, SubstitutionConfig,
    SubstitutionSettings, SubstitutionSyntax, VariableContext, VariableSource, PROJECT_FILE,
};
use serde::de::DeserializeOwned;
use walkdir::WalkDir;

use crate::options::{Choice, Fold, ValueSet};

/// A SQL file's text, read as its byte-order mark says (UTF-8, or UTF-16
/// of either byte order), and the encoding to write it back in.
pub fn read_sql_file(path: &Path) -> Result<lexega_core::extract::SourceText, ReadError> {
    let bytes = fs::read(path).map_err(ReadError::Io)?;
    lexega_core::extract::decode_source(&bytes).map_err(ReadError::NotText)
}

/// Why a file's text could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// The file could not be read.
    Io(std::io::Error),
    /// Its bytes are not text.
    NotText(lexega_core::extract::SourceDecodeError),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Io(e) => e.fmt(f),
            ReadError::NotText(e) => write!(f, "the file is {}", e),
        }
    }
}

impl std::error::Error for ReadError {}

/// The sentence a report gives for a file whose bytes are not text, read
/// from the working tree or from a commit.
pub(crate) fn not_text_reason(e: &lexega_core::extract::SourceDecodeError) -> String {
    format!("The file is {e}")
}

pub use lexega_core::extract::strip_bom;

/// The dialects `--dialect` names, as `lexega_core::dialect::dialect_from_name`
/// reads them, each with the function that makes it.
pub const DIALECTS: ValueSet<fn() -> DialectRef> = ValueSet::new(
    Fold::AsciiLowercase,
    &[
        (
            lexega_core::dialect::snowflake,
            Choice::new("snowflake").aliases(&["sf"]),
        ),
        (
            lexega_core::dialect::postgres,
            Choice::new("postgresql").aliases(&["postgres", "pg"]),
        ),
        (
            lexega_core::dialect::bigquery,
            Choice::new("bigquery").aliases(&["bq"]),
        ),
        (lexega_core::dialect::mysql, Choice::new("mysql")),
        (
            lexega_core::dialect::mssql,
            Choice::new("mssql").aliases(&["tsql", "sqlserver"]),
        ),
        (
            lexega_core::dialect::databricks,
            Choice::new("databricks").aliases(&["dbx", "spark", "sparksql"]),
        ),
        (
            lexega_core::dialect::redshift,
            Choice::new("redshift").aliases(&["rs"]),
        ),
    ],
);

/// The dialects, as an "Unknown dialect" error and help list them.
pub fn dialect_options() -> String {
    DIALECTS.listed().join(", ")
}

/// The dialect `name` names, if any.
pub fn resolve_dialect(name: &str) -> Option<DialectRef> {
    DIALECTS.read(name).map(|dialect| dialect())
}

/// What the run says as it first reads the dbt project at `root` as
/// `reading` gives: that it reads it in its profile's adapter's dialect,
/// where that is not the default, or in the one `--dialect` gives over it.
pub fn project_reading_note(root: &Path, reading: &ProjectReading) -> Option<String> {
    match reading {
        ProjectReading::Adapter { adapter, dialect } => (dialect.name() != dialect_key(&None))
            .then(|| {
                format!(
                    "Reading the dbt project at {} as {}, its profile's adapter `{adapter}`; --dialect reads it as another.",
                    root.display(),
                    dialect.name(),
                )
            }),
        ProjectReading::GivenOverAdapter { .. } => project_reading_run_note(root, reading),
        ProjectReading::Given(_) | ProjectReading::NotKnown { .. } => None,
    }
}

/// What every report of the run says of reading the dbt project at `root`
/// as `reading` gives: that `--dialect` reads it in a dialect other than
/// the one its profile's adapter writes.
pub fn project_reading_run_note(root: &Path, reading: &ProjectReading) -> Option<String> {
    match reading {
        ProjectReading::GivenOverAdapter {
            given,
            adapter,
            written_in,
        } => Some(format!(
            "--dialect reads the dbt project at {} as {}. Its profile's adapter `{adapter}` writes {} SQL.",
            root.display(),
            given.name(),
            written_in.name(),
        )),
        ProjectReading::Given(_)
        | ProjectReading::Adapter { .. }
        | ProjectReading::NotKnown { .. } => None,
    }
}

/// The run's gap of the dbt project whose project file reports name
/// `project_file`, read as `reading` gives: one where no dialect is known
/// for it, so it was read in the default.
pub fn project_reading_gap(
    project_file: String,
    reading: &ProjectReading,
) -> Option<CoverageEntry> {
    match reading {
        ProjectReading::NotKnown { adapter } => Some(CoverageEntry::new(
            project_file,
            Coverage::NotCovered {
                reason: Unread::DialectNotKnown {
                    adapter: adapter.clone(),
                    read_as: dialect_key(&None).to_string(),
                },
            },
        )),
        ProjectReading::Given(_)
        | ProjectReading::GivenOverAdapter { .. }
        | ProjectReading::Adapter { .. } => None,
    }
}

/// The catalog providers `--provider` names, as
/// `lexega_core::catalog_provider_by_name` reads them, by their names.
pub const CATALOG_PROVIDERS: ValueSet<&str> = ValueSet::new(
    Fold::AsciiLowercase,
    &[
        ("snowflake", Choice::new("snowflake").aliases(&["sf"])),
        (
            "postgresql",
            Choice::new("postgresql").aliases(&["postgres", "pg"]),
        ),
        ("bigquery", Choice::new("bigquery").aliases(&["bq"])),
        (
            "databricks",
            Choice::new("databricks").aliases(&["dbx", "unity"]),
        ),
        ("mysql", Choice::new("mysql")),
        (
            "mssql",
            Choice::new("mssql").aliases(&["sqlserver", "sql_server"]),
        ),
        ("redshift", Choice::new("redshift").aliases(&["rs"])),
    ],
);

/// Resolve a URI to file content.
///
/// Supports multiple URI schemes:
/// - Local paths (default): Read directly from filesystem
/// - `s3://bucket/key`: Fetch via AWS CLI (`aws s3 cp`)
/// - `gs://bucket/key`: Fetch via Google Cloud CLI (`gsutil cp`)
/// - `az://container/blob`: Fetch via Azure CLI (`az storage blob download`)
/// - `https://...`: Fetch via curl (supports pre-signed URLs)
///
/// Cloud URIs require the respective CLI to be installed and authenticated.
/// This is the standard pattern for CI/CD where runners are pre-configured.
///
/// The text comes back without a leading UTF-8 byte-order mark.
pub fn resolve_uri(uri: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(strip_bom(&fetch_uri(uri)?).to_string())
}

fn fetch_uri(uri: &str) -> Result<String, Box<dyn std::error::Error>> {
    // S3 URI: s3://bucket/path/to/file.yaml
    if uri.starts_with("s3://") {
        let output = Command::new("aws")
            .args(["s3", "cp", uri, "-"])
            .output()
            .map_err(|e| format!("Failed to execute 'aws s3 cp'. Is AWS CLI installed? {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("aws s3 cp failed for '{}': {}", uri, stderr).into());
        }
        return Ok(String::from_utf8(output.stdout)?);
    }

    // GCS URI: gs://bucket/path/to/file.yaml
    if uri.starts_with("gs://") {
        let output = Command::new("gsutil")
            .args(["cp", uri, "-"])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'gsutil cp'. Is Google Cloud SDK installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("gsutil cp failed for '{}': {}", uri, stderr).into());
        }
        return Ok(String::from_utf8(output.stdout)?);
    }

    // Azure Blob URI: az://container/path/to/file.yaml
    // Note: Azure uses different URL formats; we support az:// as a shorthand
    if let Some(path) = uri.strip_prefix("az://") {
        // Parse az://container/blob/path -> container and blob path
        let (container, blob_path) = path.split_once('/').ok_or_else(|| {
            format!(
                "Invalid Azure URI '{}': expected az://container/blob/path",
                uri
            )
        })?;

        // The Azure CLI downloads only to a file it can seek in.
        let staged = StagedUpload::new()?;
        let downloaded = staged.path("blob");
        let output = Command::new("az")
            .args([
                "storage",
                "blob",
                "download",
                "--container-name",
                container,
                "--name",
                blob_path,
                "--no-progress",
                "--file",
            ])
            .arg(&downloaded)
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'az storage blob download'. Is Azure CLI installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(
                format!("az storage blob download failed for '{}': {}", uri, stderr).into(),
            );
        }
        return Ok(String::from_utf8(fs::read(&downloaded)?)?);
    }

    // A web address: a pre-signed URL or a public endpoint.
    if is_web_uri(uri) {
        let response = shared_http_client()
            .send(&HttpRequest {
                method: HttpMethod::Get,
                url: uri,
                headers: &[],
                body: None,
                timeout: None,
                body_limit: None,
            })
            .map_err(|e| format!("Cannot fetch '{}': {}", uri, e))?;
        let status = response.status;
        if !(200..=299).contains(&status) {
            return Err(format!("Cannot fetch '{}': HTTP {}", uri, status).into());
        }
        let body = response
            .read_body()
            .map_err(|e| format!("Cannot fetch '{}': {}", uri, e))?;
        return Ok(String::from_utf8(body)?);
    }

    // Default: local file path
    fs::read_to_string(uri).map_err(|e| format!("Failed to read '{}': {}", uri, e).into())
}

/// Load a CatalogIndex from a URI (local path or cloud storage).
///
/// This handles all URI schemes supported by `resolve_uri` and automatically
/// detects JSON vs YAML format based on extension or content.
///
/// An optional `provider_name` can be given to override the provider stored in the
/// snapshot.  When `None`, the provider is auto-detected from the snapshot's
/// `provider` field, falling back to Snowflake.
///
/// `dialect` is the one the run analyses under (Snowflake when `None`):
/// the index is built under it, so the catalog's names are keyed as the
/// run's statements look them up.
pub fn load_catalog_index_from_uri(
    uri: &str,
    provider_name: Option<&str>,
    dialect: &Option<DialectRef>,
) -> Result<CatalogIndex, String> {
    load_catalog_index_from_uri_with_overlay(uri, provider_name, &[], dialect)
}

/// Like [`load_catalog_index_from_uri`], but adds the column tags in
/// `tag_overlay` to the snapshot before the index is built.
pub fn load_catalog_index_from_uri_with_overlay(
    uri: &str,
    provider_name: Option<&str>,
    tag_overlay: &[ColumnTagOverlay],
    dialect: &Option<DialectRef>,
) -> Result<CatalogIndex, String> {
    let mut snapshot = read_catalog_snapshot(uri)?;
    let named = provider_name.map(catalog_provider_named).transpose()?;
    let provider = index_provider(named, snapshot.provider.as_deref());

    // The overlay and the index fold the catalog's names.
    let _dialect = lexega_core::Engine::recognition().apply_dialect(dialect);
    if !tag_overlay.is_empty() {
        snapshot.enrich_column_tags(tag_overlay, &*provider);
    }

    CatalogIndex::from_snapshot_with_provider(snapshot, provider)
        .map_err(|e| format!("Catalog index error for '{}': {}", uri, e))
}

/// The catalog snapshot at `uri`, JSON or YAML by extension or content,
/// checked for its schema version.
fn read_catalog_snapshot(uri: &str) -> Result<CatalogSnapshot, String> {
    let content = resolve_uri(uri).map_err(|e| e.to_string())?;

    // Detect format by extension or content
    let is_yaml = uri.ends_with(".yaml")
        || uri.ends_with(".yml")
        || content.trim_start().starts_with("schema_version:");

    let snapshot: CatalogSnapshot = if is_yaml {
        serde_yaml_ng::from_str(&content)
            .map_err(|e| format!("YAML parse error for '{}': {}", uri, e))?
    } else {
        serde_json::from_str(&content)
            .map_err(|e| format!("JSON parse error for '{}': {}", uri, e))?
    };

    snapshot
        .validate_version()
        .map_err(|e| format!("Catalog version error for '{}': {}", uri, e))?;
    Ok(snapshot)
}

/// The catalog provider named `name`.
fn catalog_provider_named(name: &str) -> Result<Arc<dyn CatalogProvider>, String> {
    CATALOG_PROVIDERS
        .read(name)
        .and_then(lexega_core::catalog_provider_by_name)
        .ok_or_else(|| {
            let valid = CATALOG_PROVIDERS.listed().join(", ");
            format!(
                "Unknown catalog provider '{}'. Valid providers: {}",
                name, valid
            )
        })
}

/// The provider a catalog is indexed with and its column tags are matched
/// with: `named`, else the one the snapshot names (`snapshot_names`), else
/// the default, as [`CatalogIndex::from_snapshot`] picks it.
fn index_provider(
    named: Option<Arc<dyn CatalogProvider>>,
    snapshot_names: Option<&str>,
) -> Arc<dyn CatalogProvider> {
    named
        .or_else(|| snapshot_names.and_then(lexega_core::catalog_provider_by_name))
        .unwrap_or_else(lexega_core::default_catalog_provider)
}

/// A catalog index for one dialect, by the dialect's name, or why it
/// cannot be built.
type DialectIndex = (String, Result<Arc<CatalogIndex>, String>);

/// A session's catalog, indexed under each dialect the session analyses in.
///
/// The catalog is read once. A dialect's index is built from it the first
/// time that dialect is selected, under that dialect, with any column tags
/// matched as that dialect reads names. Without column tags every index
/// shares the catalog as read; with them the loaded dialect's index shares
/// it and each other dialect's index holds its own copy. An index is read
/// only under the dialect it was built under.
pub struct SessionCatalogs {
    source: CatalogSource,
    /// The provider every index is built with and its tags matched with.
    provider: Arc<dyn CatalogProvider>,
    /// The dialect the catalog was loaded under, and its index.
    loaded_under: String,
    loaded: Arc<CatalogIndex>,
    /// The index of each other dialect selected, or why it cannot be built.
    others: Vec<DialectIndex>,
    /// Which of `others` is selected; `None` is `loaded`.
    current: Option<usize>,
    /// The index of each dialect a file was read in that `others` does not
    /// hold, built the first time ([`Self::index_for`]), or why it cannot be.
    by_file: std::sync::Mutex<Vec<DialectIndex>>,
}

/// What a session's catalog is made from.
enum CatalogSource {
    /// A catalog as read with `tag_overlay`'s tags added as the loaded
    /// dialect reads names; `tagged_columns` holds each column they were
    /// added to and how many tags it had as read.
    Snapshot {
        snapshot: Arc<CatalogSnapshot>,
        tag_overlay: Vec<ColumnTagOverlay>,
        tagged_columns: Vec<(ColumnAt, usize)>,
    },
    /// A catalog of the tagged columns alone; a two-part table name is
    /// placed in `default_database`.
    ColumnTags {
        tag_overlay: Vec<ColumnTagOverlay>,
        default_database: Option<String>,
    },
}

impl SessionCatalogs {
    /// The catalog at `uri` (any scheme [`resolve_uri`] reads), with
    /// `tag_overlay`'s tags added, indexed under `dialect` (Snowflake when
    /// `None`) with the provider named `provider_name`, else the one the
    /// snapshot names.
    pub fn load(
        uri: &str,
        provider_name: Option<&str>,
        tag_overlay: &[ColumnTagOverlay],
        dialect: &Option<DialectRef>,
    ) -> Result<Self, String> {
        let mut snapshot = read_catalog_snapshot(uri)?;
        let named = provider_name.map(catalog_provider_named).transpose()?;
        let provider = index_provider(named, snapshot.provider.as_deref());
        let tagged_columns = {
            let _dialect = lexega_core::Engine::recognition().apply_dialect(dialect);
            add_column_tags(&mut snapshot, tag_overlay, &*provider)
        };
        let source = CatalogSource::Snapshot {
            snapshot: Arc::new(snapshot),
            tag_overlay: tag_overlay.to_vec(),
            tagged_columns,
        };
        let loaded = build_index(&source, &provider, dialect_key(dialect), dialect)
            .map_err(|e| format!("Catalog index error for '{}': {}", uri, e))?;
        Ok(Self::loaded(source, provider, loaded, dialect))
    }

    /// A catalog of only the columns `tag_overlay` tags, with their tags,
    /// indexed as [`Self::load`] indexes one.
    pub fn from_column_tags(
        tag_overlay: &[ColumnTagOverlay],
        default_database: Option<&str>,
        provider_name: Option<&str>,
        dialect: &Option<DialectRef>,
    ) -> Result<Self, String> {
        let source = CatalogSource::ColumnTags {
            tag_overlay: tag_overlay.to_vec(),
            default_database: default_database.map(str::to_string),
        };
        // A catalog made from the project's own tags is its warehouse's: read
        // as the run's dialect reads names, where no provider is named.
        let named = provider_name.map(catalog_provider_named).transpose()?;
        let run = dialect
            .as_ref()
            .and_then(|dialect| lexega_core::catalog_provider_by_name(dialect.name()));
        let provider = index_provider(named.or(run), None);
        let loaded = build_index(&source, &provider, dialect_key(dialect), dialect)
            .map_err(|e| format!("Synthesized catalog index error: {}", e))?;
        Ok(Self::loaded(source, provider, loaded, dialect))
    }

    fn loaded(
        source: CatalogSource,
        provider: Arc<dyn CatalogProvider>,
        loaded: CatalogIndex,
        dialect: &Option<DialectRef>,
    ) -> Self {
        Self {
            source,
            provider,
            loaded_under: dialect_key(dialect).to_string(),
            loaded: Arc::new(loaded),
            others: Vec::new(),
            current: None,
            by_file: std::sync::Mutex::default(),
        }
    }

    /// `dialect`'s index, for a file read in it: the loaded one, one
    /// selected before, or one built the first time it is asked for.
    pub fn index_for(&self, dialect: &Option<DialectRef>) -> Result<Arc<CatalogIndex>, String> {
        let name = dialect_key(dialect);
        if name == self.loaded_under {
            return Ok(Arc::clone(&self.loaded));
        }
        if let Some((_, index)) = self.others.iter().find(|(other, _)| other == name) {
            return index.clone();
        }
        let mut built = self
            .by_file
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some((_, index)) = built.iter().find(|(other, _)| other == name) {
            return index.clone();
        }
        let index = build_index(&self.source, &self.provider, &self.loaded_under, dialect)
            .map(Arc::new)
            .map_err(|e| format!("Failed to load catalog: Catalog index error under {name}: {e}"));
        built.push((name.to_string(), index.clone()));
        index
    }

    /// Make `dialect`'s index the one [`Self::current`] hands out, building
    /// it the first time that dialect is selected.
    pub fn select(&mut self, dialect: &Option<DialectRef>) {
        let name = dialect_key(dialect);
        if name == self.loaded_under {
            self.current = None;
            return;
        }
        let at = match self.others.iter().position(|(other, _)| other == name) {
            Some(at) => at,
            None => {
                let index = build_index(&self.source, &self.provider, &self.loaded_under, dialect)
                    .map(Arc::new)
                    .map_err(|e| {
                        format!(
                            "Failed to load catalog: Catalog index error under {}: {}",
                            name, e
                        )
                    });
                self.others.push((name.to_string(), index));
                self.others.len() - 1
            }
        };
        self.current = Some(at);
    }

    /// The index of the dialect last selected (the one loaded under until
    /// another is), or why it cannot be built.
    pub fn current(&self) -> Result<&Arc<CatalogIndex>, String> {
        match self.current.and_then(|at| self.others.get(at)) {
            Some((_, index)) => index.as_ref().map_err(String::clone),
            None => Ok(&self.loaded),
        }
    }
}

/// The name a dialect's index is kept under; `None` reads as Snowflake.
fn dialect_key(dialect: &Option<DialectRef>) -> &str {
    dialect.as_ref().map_or("snowflake", |d| d.name())
}

/// `source`'s catalog indexed under `dialect` with `provider`, its column
/// tags matched there too; `loaded_under` is the dialect a catalog's tags
/// were added under when it was read.
fn build_index(
    source: &CatalogSource,
    provider: &Arc<dyn CatalogProvider>,
    loaded_under: &str,
    dialect: &Option<DialectRef>,
) -> Result<CatalogIndex, CatalogError> {
    let _dialect = lexega_core::Engine::recognition().apply_dialect(dialect);
    let snapshot = match source {
        CatalogSource::Snapshot {
            snapshot,
            tag_overlay,
            tagged_columns,
        } => {
            if tag_overlay.is_empty() || dialect_key(dialect) == loaded_under {
                Arc::clone(snapshot)
            } else {
                let mut tagged = CatalogSnapshot::clone(snapshot);
                remove_added_tags(&mut tagged, tagged_columns);
                tagged.enrich_column_tags(tag_overlay, &**provider);
                Arc::new(tagged)
            }
        }
        CatalogSource::ColumnTags {
            tag_overlay,
            default_database,
        } => Arc::new(CatalogSnapshot::from_source_column_tags(
            tag_overlay,
            default_database.as_deref(),
            &**provider,
        )),
    };
    CatalogIndex::from_snapshot_with_provider(snapshot, Arc::clone(provider))
}

/// A column's place in a catalog: database, schema, table and column, each
/// by its position in its parent.
type ColumnAt = (usize, usize, usize, usize);

/// Every column of `snapshot`, with its place.
fn columns_of(snapshot: &CatalogSnapshot) -> impl Iterator<Item = (ColumnAt, &CatalogColumn)> {
    snapshot
        .databases
        .iter()
        .enumerate()
        .flat_map(|(d, database)| {
            database
                .schemas
                .iter()
                .enumerate()
                .flat_map(move |(s, schema)| {
                    schema
                        .tables
                        .iter()
                        .enumerate()
                        .flat_map(move |(t, table)| {
                            table
                                .columns
                                .iter()
                                .enumerate()
                                .map(move |(c, column)| ((d, s, t, c), column))
                        })
                })
        })
}

/// Adds `tag_overlay`'s tags to `snapshot` as an index built with
/// `provider` under the thread's dialect finds names. Returns each column a
/// tag was added to, with how many tags it had before: matching only
/// appends.
fn add_column_tags(
    snapshot: &mut CatalogSnapshot,
    tag_overlay: &[ColumnTagOverlay],
    provider: &dyn CatalogProvider,
) -> Vec<(ColumnAt, usize)> {
    if tag_overlay.is_empty() {
        return Vec::new();
    }
    let before: Vec<usize> = columns_of(snapshot)
        .map(|(_, column)| column.tags.len())
        .collect();
    snapshot.enrich_column_tags(tag_overlay, provider);
    columns_of(snapshot)
        .zip(before)
        .filter(|((_, column), before)| column.tags.len() > *before)
        .map(|((at, _), before)| (at, before))
        .collect()
}

/// Gives each column of `tagged_columns` back the tags it had before
/// [`add_column_tags`] added to it.
fn remove_added_tags(snapshot: &mut CatalogSnapshot, tagged_columns: &[(ColumnAt, usize)]) {
    for &((d, s, t, c), before) in tagged_columns {
        let column = snapshot
            .databases
            .get_mut(d)
            .and_then(|database| database.schemas.get_mut(s))
            .and_then(|schema| schema.tables.get_mut(t))
            .and_then(|table| table.columns.get_mut(c));
        if let Some(column) = column {
            column.tags.truncate(before);
        }
    }
}

/// Write content to a URI.
///
/// Supports multiple URI schemes:
/// - Local paths (default): Write directly to filesystem
/// - `s3://bucket/key`: Upload via AWS CLI (`aws s3 cp`)
/// - `gs://bucket/key`: Upload via Google Cloud CLI (`gsutil cp`)
/// - `az://container/blob`: Upload via Azure CLI (`az storage blob upload`)
///
/// Cloud URIs require the respective CLI to be installed and authenticated.
pub fn write_uri(uri: &str, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    listed_or_written(uri)?;
    // S3 URI: s3://bucket/path/to/file.json
    if uri.starts_with("s3://") {
        let mut child = Command::new("aws")
            .args(["s3", "cp", "-", uri])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to execute 'aws s3 cp'. Is AWS CLI installed? {}", e))?;

        use std::io::Write;
        if let Some(ref mut stdin) = child.stdin {
            stdin.write_all(content.as_bytes())?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("aws s3 cp failed for '{}': {}", uri, stderr).into());
        }
        return Ok(());
    }

    // GCS URI: gs://bucket/path/to/file.json
    if uri.starts_with("gs://") {
        let mut child = Command::new("gsutil")
            .args(["cp", "-", uri])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!(
                    "Failed to execute 'gsutil cp'. Is Google Cloud SDK installed? {}",
                    e
                )
            })?;

        use std::io::Write;
        if let Some(ref mut stdin) = child.stdin {
            stdin.write_all(content.as_bytes())?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("gsutil cp failed for '{}': {}", uri, stderr).into());
        }
        return Ok(());
    }

    // Azure Blob URI: az://container/path/to/file.json
    if let Some(path) = uri.strip_prefix("az://") {
        // Parse az://container/blob/path -> container and blob path
        let (container, blob_path) = path.split_once('/').ok_or_else(|| {
            format!(
                "Invalid Azure URI '{}': expected az://container/blob/path",
                uri
            )
        })?;

        // Azure CLI requires a file, so stage the content in one.
        let staged = StagedUpload::new()?;
        let staged_file = staged.write("report", content.as_bytes())?;

        // `az storage blob upload --file` takes a path string; surface a
        // typed error when the system temp dir resolves to non-UTF-8 bytes
        // rather than crashing inside the argv builder.
        let temp_file_str = staged_file.to_str().ok_or_else(|| {
            format!(
                "Temp file path is not valid UTF-8 (cannot pass to `az`): {}",
                staged_file.display()
            )
        })?;

        let output = Command::new("az")
            .args([
                "storage",
                "blob",
                "upload",
                "--container-name",
                container,
                "--name",
                blob_path,
                "--file",
                temp_file_str,
                "--overwrite",
                "--no-progress",
            ])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'az storage blob upload'. Is Azure CLI installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("az storage blob upload failed for '{}': {}", uri, stderr).into());
        }
        return Ok(());
    }

    // Default: local file path
    // Create parent directories if needed
    let path = Path::new(uri);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory '{}': {}", parent.display(), e))?;
        }
    }
    fs::write(uri, content).map_err(|e| format!("Failed to write '{}': {}", uri, e).into())
}

/// What [`write_new_uri`] found at its URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewObject {
    /// Nothing was there, and the content now is.
    Written,
    /// Something was already there, and is left as it was.
    AlreadyThere,
}

/// Write `content` at `uri` only where nothing is there yet: an object or
/// file already at `uri` is never replaced. The schemes are those of
/// [`write_uri`]; S3 takes a conditional write, Cloud Storage `cp -n`, and
/// Azure an upload that does not overwrite.
pub fn write_new_uri(uri: &str, content: &str) -> Result<NewObject, Box<dyn std::error::Error>> {
    listed_or_written(uri)?;
    if is_web_uri(uri) {
        return Err(format!("'{}' is a web address; nothing is written to one", uri).into());
    }
    let staged_path = |staged: &StagedUpload| -> Result<String, Box<dyn std::error::Error>> {
        let file = staged.write("object", content.as_bytes())?;
        Ok(file
            .to_str()
            .ok_or_else(|| {
                format!(
                    "Temp file path is not valid UTF-8 (cannot pass to the CLI): {}",
                    file.display()
                )
            })?
            .to_string())
    };

    if let Some(path) = uri.strip_prefix("s3://") {
        let (bucket, key) = path
            .split_once('/')
            .ok_or_else(|| format!("Invalid S3 URI '{}': expected s3://bucket/key", uri))?;
        let staged = StagedUpload::new()?;
        let file = staged_path(&staged)?;
        let output = Command::new("aws")
            .args([
                "s3api",
                "put-object",
                "--bucket",
                bucket,
                "--key",
                key,
                "--body",
                &file,
                "--if-none-match",
                "*",
            ])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'aws s3api put-object'. Is AWS CLI installed? {}",
                    e
                )
            })?;
        if output.status.success() {
            return Ok(NewObject::Written);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("PreconditionFailed") || stderr.contains("(412)") {
            return Ok(NewObject::AlreadyThere);
        }
        return Err(format!("aws s3api put-object failed for '{}': {}", uri, stderr).into());
    }

    if uri.starts_with("gs://") {
        let staged = StagedUpload::new()?;
        let file = staged_path(&staged)?;
        let output = Command::new("gsutil")
            .args(["cp", "-n", &file, uri])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'gsutil cp'. Is Google Cloud SDK installed? {}",
                    e
                )
            })?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!("gsutil cp -n failed for '{}': {}", uri, stderr).into());
        }
        return Ok(if stderr.contains("Skipping existing item") {
            NewObject::AlreadyThere
        } else {
            NewObject::Written
        });
    }

    if let Some(path) = uri.strip_prefix("az://") {
        let (container, blob_path) = path.split_once('/').ok_or_else(|| {
            format!(
                "Invalid Azure URI '{}': expected az://container/blob/path",
                uri
            )
        })?;
        let staged = StagedUpload::new()?;
        let file = staged_path(&staged)?;
        let output = Command::new("az")
            .args([
                "storage",
                "blob",
                "upload",
                "--container-name",
                container,
                "--name",
                blob_path,
                "--file",
                &file,
                "--overwrite",
                "false",
                "--no-progress",
            ])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'az storage blob upload'. Is Azure CLI installed? {}",
                    e
                )
            })?;
        if output.status.success() {
            return Ok(NewObject::Written);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("BlobAlreadyExists") || stderr.contains("already exists") {
            return Ok(NewObject::AlreadyThere);
        }
        return Err(format!("az storage blob upload failed for '{}': {}", uri, stderr).into());
    }

    let path = Path::new(uri);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory '{}': {}", parent.display(), e))?;
        }
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(content.as_bytes())
                .map_err(|e| format!("Failed to write '{}': {}", uri, e))?;
            Ok(NewObject::Written)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(NewObject::AlreadyThere),
        Err(e) => Err(format!("Failed to write '{}': {}", uri, e).into()),
    }
}

/// Whether `uri` is a web address, which inputs are fetched from and
/// outputs are never written to.
pub fn is_web_uri(uri: &str) -> bool {
    ["https://", "http://"].iter().any(|scheme| {
        uri.get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })
}

/// A private directory for the files a command reads or writes by path. It
/// has an unpredictable name and only its owner can enter it, and the files
/// in it are created exclusively, so a link planted at a name is never
/// followed. It and what it holds are removed when this is dropped, whether
/// the command succeeded or not.
pub struct StagedUpload {
    dir: PathBuf,
}

impl StagedUpload {
    pub fn new() -> std::io::Result<Self> {
        use std::hash::{BuildHasher, Hasher};

        let root = std::env::temp_dir();
        for _ in 0..16 {
            // `RandomState` is seeded from the system's randomness.
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u32(std::process::id());
            let dir = root.join(format!("lexega-upload-{:016x}", hasher.finish()));
            match private_directory().create(&dir) {
                Ok(()) => return Ok(StagedUpload { dir }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "no private staging directory could be made",
        ))
    }

    /// Where a file called `name` is, or will be made by a command.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Make the file `name` holding `content`; it must not exist.
    pub fn write(&self, name: &str, content: &[u8]) -> std::io::Result<PathBuf> {
        use std::io::Write;

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let path = self.path(name);
        options.open(&path)?.write_all(content)?;
        Ok(path)
    }
}

/// A builder of a directory only its owner can use, where the platform has
/// such modes.
#[cfg(unix)]
fn private_directory() -> fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

#[cfg(not(unix))]
fn private_directory() -> fs::DirBuilder {
    fs::DirBuilder::new()
}

impl Drop for StagedUpload {
    fn drop(&mut self) {
        // Nothing to report: a directory already gone is the aim.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The method of an HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// One HTTP request.
#[derive(Debug, Clone, Copy)]
pub struct HttpRequest<'a> {
    pub method: HttpMethod,
    pub url: &'a str,
    /// Header fields, each a name and its value.
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<&'a [u8]>,
    /// The longest the whole exchange may take; `None` sets no limit.
    pub timeout: Option<std::time::Duration>,
    /// The most body bytes read before reading fails; `None` sets no limit.
    pub body_limit: Option<u64>,
}

/// Makes HTTP requests. TLS is rustls's, certificates are checked against
/// the operating system's store, and requests go through the proxy that
/// `ALL_PROXY`, `HTTPS_PROXY` or `HTTP_PROXY` names (HTTP or SOCKS), except
/// for the hosts `NO_PROXY` lists and for this machine, which is always
/// reached directly. Redirects are not followed. Clones share one pool of
/// kept-alive connections.
#[derive(Clone)]
pub struct HttpClient {
    /// Through the environment's proxy, when one is named.
    proxied: ureq::Agent,
    /// For this machine: a proxy would carry its traffic elsewhere.
    direct: ureq::Agent,
}

/// Why there is no client that trusts one certificate alone.
#[derive(Debug)]
pub enum OneCertificateError {
    /// The certificate could not be fetched, or is none.
    NotRead(String),
    /// The server gives none: it answered with this status and body.
    NotGiven { status: u16, body: Vec<u8> },
    /// The one fetched has this SHA-256 digest.
    Another([u8; 32]),
}

impl std::fmt::Display for OneCertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRead(reason) => f.write_str(reason),
            Self::NotGiven { status, .. } => {
                write!(f, "it didn't send a certificate (it answered {status})")
            }
            Self::Another(digest) => {
                let pairs: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
                let pairs = pairs.join(":");
                write!(
                    f,
                    "its certificate has a different SHA-256 fingerprint: {pairs}"
                )
            }
        }
    }
}

impl std::error::Error for OneCertificateError {}

/// The certificates a client takes.
enum Trusted {
    /// Those the operating system trusts.
    TheSystems,
    One(ureq::tls::Certificate<'static>),
    /// Any: only to fetch a certificate whose digest is then compared.
    Any,
}

/// The longest a file with one certificate may be.
const CERTIFICATE_BYTES: u64 = 64 * 1024;

/// How long making a connection may take.
const HTTP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    pub fn new() -> Self {
        Self::with_proxy(ureq::Proxy::try_from_env())
    }

    /// A client that trusts the certificate `url` gives and no other, for a
    /// server whose certificate no authority signed. The certificate is taken
    /// only where `digest` is its SHA-256 digest, and nothing is sent before.
    pub fn trusting_only(url: &str, digest: &[u8; 32]) -> Result<Self, OneCertificateError> {
        use sha2::{Digest, Sha256};
        let not_read = OneCertificateError::NotRead;
        let proxy = ureq::Proxy::try_from_env();
        let fetched = Self::trusting(proxy.clone(), &Trusted::Any).send(&HttpRequest {
            method: HttpMethod::Get,
            url,
            headers: &[],
            body: None,
            timeout: Some(HTTP_CONNECT_TIMEOUT),
            body_limit: Some(CERTIFICATE_BYTES),
        });
        let fetched = fetched.map_err(not_read)?;
        let status = fetched.status;
        let held = fetched.read_body().map_err(not_read)?;
        if status != 200 {
            return Err(OneCertificateError::NotGiven { status, body: held });
        }
        let certificate = ureq::tls::Certificate::from_pem(&held);
        let certificate = certificate.map_err(|e| not_read(e.to_string()))?;
        let own: [u8; 32] = Sha256::digest(certificate.der()).into();
        if own != *digest {
            return Err(OneCertificateError::Another(own));
        }
        Ok(Self::trusting(proxy, &Trusted::One(certificate)))
    }

    fn with_proxy(proxy: Option<ureq::Proxy>) -> Self {
        Self::trusting(proxy, &Trusted::TheSystems)
    }

    fn trusting(proxy: Option<ureq::Proxy>, trusted: &Trusted) -> Self {
        HttpClient {
            proxied: Self::agent(proxy, trusted),
            direct: Self::agent(None, trusted),
        }
    }

    fn agent(proxy: Option<ureq::Proxy>, trusted: &Trusted) -> ureq::Agent {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        let roots = match trusted {
            Trusted::TheSystems | Trusted::Any => RootCerts::PlatformVerifier,
            Trusted::One(certificate) => {
                RootCerts::new_with_certs(std::slice::from_ref(certificate))
            }
        };
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(roots)
            .disable_verification(matches!(trusted, Trusted::Any))
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        ureq::Agent::config_builder()
            .tls_config(tls)
            .proxy(proxy)
            // A status is the caller's to judge.
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(HTTP_CONNECT_TIMEOUT))
            .user_agent(concat!("lexega/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent()
    }

    /// Send `request` and return once the response's status and headers
    /// have arrived.
    pub fn send(&self, request: &HttpRequest<'_>) -> Result<HttpResponse, String> {
        let agent = if is_this_machine(request.url) {
            &self.direct
        } else {
            &self.proxied
        };
        let response = match request.method {
            HttpMethod::Get => self.without_body(agent.get(request.url), request),
            HttpMethod::Delete => self.without_body(agent.delete(request.url), request),
            HttpMethod::Post => self.with_body(agent.post(request.url), request),
            HttpMethod::Put => self.with_body(agent.put(request.url), request),
            HttpMethod::Patch => self.with_body(agent.patch(request.url), request),
        }
        .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let (parts, body) = response.into_parts();
        let body = match request.body_limit {
            Some(limit) => body.into_with_config().limit(limit).reader(),
            None => body.into_reader(),
        };
        Ok(HttpResponse {
            status,
            headers: parts.headers,
            body,
        })
    }

    fn without_body(
        &self,
        mut builder: ureq::RequestBuilder<ureq::typestate::WithoutBody>,
        request: &HttpRequest<'_>,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        // Names go out as written: some servers compare them by case.
        for (name, value) in request.headers {
            builder = builder.header_raw(name, value.as_bytes());
        }
        if let Some(timeout) = request.timeout {
            builder = builder.config().timeout_global(Some(timeout)).build();
        }
        builder.call()
    }

    fn with_body(
        &self,
        mut builder: ureq::RequestBuilder<ureq::typestate::WithBody>,
        request: &HttpRequest<'_>,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        // Names go out as written: some servers compare them by case.
        for (name, value) in request.headers {
            builder = builder.header_raw(name, value.as_bytes());
        }
        if let Some(timeout) = request.timeout {
            builder = builder.config().timeout_global(Some(timeout)).build();
        }
        builder.send(request.body.unwrap_or_default())
    }
}

/// Whether `url` names this machine: `localhost` or a loopback address.
fn is_this_machine(url: &str) -> bool {
    let Ok(uri) = url.parse::<ureq::http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// One client for the process, so its requests share kept-alive
/// connections.
pub fn shared_http_client() -> &'static HttpClient {
    static CLIENT: std::sync::OnceLock<HttpClient> = std::sync::OnceLock::new();
    CLIENT.get_or_init(HttpClient::new)
}

/// A response whose status and headers have arrived. Reading it reads the
/// body as it arrives.
pub struct HttpResponse {
    pub status: u16,
    headers: ureq::http::HeaderMap,
    body: ureq::BodyReader<'static>,
}

impl HttpResponse {
    /// The value of the header `name`, matched without regard to case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The whole body.
    pub fn read_body(mut self) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let mut body = Vec::new();
        self.body
            .read_to_end(&mut body)
            .map_err(|e| format!("cannot read the response body: {}", e))?;
        Ok(body)
    }
}

impl std::io::Read for HttpResponse {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.body.read(buf)
    }
}

/// Check if a URI is a cloud storage URI (not a local path)
/// Refuses `uri` where it names a scheme (`ftp://…`) other than the cloud
/// stores this lists and writes: such a location is no local path.
pub(crate) fn listed_or_written(uri: &str) -> Result<(), String> {
    let scheme = uri
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .filter(|scheme| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
    match scheme {
        Some(scheme) if !is_cloud_uri(uri) => Err(format!(
            "{scheme}:// is not a location Lexega lists or writes: give a local path or an \
             s3://, gs:// or az:// location"
        )),
        Some(_) | None => Ok(()),
    }
}

pub fn is_cloud_uri(uri: &str) -> bool {
    uri.starts_with("s3://") || uri.starts_with("gs://") || uri.starts_with("az://")
}

/// List files in a URI (cloud storage or local directory).
///
/// Returns a list of filenames (not full paths) in the directory/prefix.
/// For cloud storage, only lists files matching the optional suffix filter.
///
/// Supports:
/// - Local paths: Uses std::fs::read_dir
/// - `s3://bucket/prefix/`: Uses `aws s3 ls`
/// - `gs://bucket/prefix/`: Uses `gsutil ls`
/// - `az://container/prefix/`: Uses `az storage blob list`
pub fn list_uri(
    uri: &str,
    suffix_filter: Option<&str>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    listed_or_written(uri)?;
    // Ensure URI ends with / for directory listing
    let uri = if uri.ends_with('/') {
        uri.to_string()
    } else {
        format!("{}/", uri)
    };

    // S3 URI: s3://bucket/path/
    if uri.starts_with("s3://") {
        let output = Command::new("aws")
            .args(["s3", "ls", &uri])
            .output()
            .map_err(|e| format!("Failed to execute 'aws s3 ls'. Is AWS CLI installed? {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("aws s3 ls failed for '{}': {}", uri, stderr).into());
        }

        let stdout = String::from_utf8(output.stdout)?;
        let files: Vec<String> = stdout
            .lines()
            .filter_map(|line| {
                // aws s3 ls output format: "2024-01-15 10:30:00    12345 filename.json"
                // or for directories: "                           PRE dirname/"
                let parts: Vec<&str> = line.split_whitespace().collect();
                parts.last().map(|s| s.to_string())
            })
            .filter(|name| !name.ends_with('/')) // Skip directories
            .filter(|name| suffix_filter.is_none_or(|s| name.ends_with(s)))
            .collect();
        return Ok(files);
    }

    // GCS URI: gs://bucket/path/
    if uri.starts_with("gs://") {
        let output = Command::new("gsutil")
            .args(["ls", &uri])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'gsutil ls'. Is Google Cloud SDK installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("gsutil ls failed for '{}': {}", uri, stderr).into());
        }

        let stdout = String::from_utf8(output.stdout)?;
        let files: Vec<String> = stdout
            .lines()
            .filter_map(|line| {
                // gsutil ls returns full paths: gs://bucket/path/filename.json
                line.rsplit('/').next().map(|s| s.to_string())
            })
            .filter(|name| !name.is_empty())
            .filter(|name| suffix_filter.is_none_or(|s| name.ends_with(s)))
            .collect();
        return Ok(files);
    }

    // Azure Blob URI: az://container/prefix/
    if let Some(path_with_slash) = uri.strip_prefix("az://") {
        let path = path_with_slash.trim_end_matches('/');
        let (container, prefix) = path.split_once('/').unwrap_or((path, ""));

        let output = Command::new("az")
            .args([
                "storage",
                "blob",
                "list",
                "--container-name",
                container,
                "--prefix",
                prefix,
                "--query",
                "[].name",
                "-o",
                "tsv",
            ])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'az storage blob list'. Is Azure CLI installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("az storage blob list failed for '{}': {}", uri, stderr).into());
        }

        let stdout = String::from_utf8(output.stdout)?;
        let prefix_len = if prefix.is_empty() {
            0
        } else {
            prefix.len() + 1
        }; // +1 for trailing /
        let files: Vec<String> = stdout
            .lines()
            .map(|line| {
                // Azure returns full blob paths, strip prefix to get filename
                if line.len() > prefix_len {
                    line[prefix_len..].to_string()
                } else {
                    line.to_string()
                }
            })
            .filter(|name| !name.contains('/')) // Only direct children, not nested
            .filter(|name| suffix_filter.is_none_or(|s| name.ends_with(s)))
            .collect();
        return Ok(files);
    }

    // Default: local directory
    let path = Path::new(uri.trim_end_matches('/'));
    if !path.exists() {
        return Ok(Vec::new());
    }

    let files: Vec<String> = fs::read_dir(path)?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            if suffix_filter.is_none_or(|s| name.ends_with(s)) {
                Some(name)
            } else {
                None
            }
        })
        .collect();

    Ok(files)
}

/// List files recursively in a URI (cloud storage or local directory).
///
/// Returns a list of relative paths from the base URI.
/// For cloud storage, lists ALL files under the prefix recursively.
///
/// Supports:
/// - Local paths: Uses walkdir for recursive traversal
/// - `s3://bucket/prefix/`: Uses `aws s3 ls --recursive`
/// - `gs://bucket/prefix/`: Uses `gsutil ls -r`
/// - `az://container/prefix/`: Uses `az storage blob list` (inherently recursive)
pub fn list_uri_recursive(
    uri: &str,
    suffix_filter: Option<&str>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    listed_or_written(uri)?;
    // Normalize URI - ensure no trailing slash for consistent handling
    let base_uri = uri.trim_end_matches('/');

    // S3 URI: s3://bucket/path/
    if let Some(without_scheme) = base_uri.strip_prefix("s3://") {
        // aws s3 ls --recursive s3://bucket/prefix/
        let ls_uri = format!("{}/", base_uri);
        let output = Command::new("aws")
            .args(["s3", "ls", "--recursive", &ls_uri])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'aws s3 ls --recursive'. Is AWS CLI installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Empty prefix returns error, treat as empty
            if stderr.contains("NoSuchKey")
                || stderr.contains("does not exist")
                || stderr.is_empty()
            {
                return Ok(Vec::new());
            }
            return Err(
                format!("aws s3 ls --recursive failed for '{}': {}", ls_uri, stderr).into(),
            );
        }

        let stdout = String::from_utf8(output.stdout)?;
        if stdout.trim().is_empty() {
            return Ok(Vec::new());
        }

        // Recursive output format: "2024-01-15 10:30:00      12345 prefix/team-a/file.json"
        // The path is the 4th whitespace-separated field (0-indexed: date, time, size, path)
        // `without_scheme` was bound at the outer `if let` above and holds
        // the URI with the `s3://` prefix already stripped (e.g. `bucket/prefix`).
        let bucket_end = without_scheme.find('/').unwrap_or(without_scheme.len());
        let key_prefix = if bucket_end < without_scheme.len() {
            &without_scheme[bucket_end + 1..]
        } else {
            ""
        };

        let files: Vec<String> = stdout
            .lines()
            .filter_map(|line| {
                // Use split_whitespace and take the 4th element (the object key)
                line.split_whitespace().nth(3).map(|s| s.to_string())
            })
            .filter(|path| !path.is_empty())
            .filter_map(|path| {
                // Strip the key prefix to get relative path
                if key_prefix.is_empty() {
                    Some(path)
                } else {
                    // A path outside the expected prefix is skipped.
                    path.strip_prefix(key_prefix)
                        .map(|relative| relative.trim_start_matches('/').to_string())
                }
            })
            .filter(|name| !name.is_empty())
            .filter(|name| suffix_filter.is_none_or(|s| name.ends_with(s)))
            .collect();
        return Ok(files);
    }

    // GCS URI: gs://bucket/path/
    if base_uri.starts_with("gs://") {
        // gsutil ls -r gs://bucket/path/ for recursive listing
        let ls_uri = format!("{}/", base_uri);
        let output = Command::new("gsutil")
            .args(["ls", "-r", &ls_uri])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'gsutil ls -r'. Is Google Cloud SDK installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Empty/non-existent prefix - treat as empty
            if stderr.contains("matched no objects")
                || stderr.contains("CommandException")
                || stderr.contains("NotFoundError")
            {
                return Ok(Vec::new());
            }
            return Err(format!("gsutil ls -r failed for '{}': {}", ls_uri, stderr).into());
        }

        let stdout = String::from_utf8(output.stdout)?;
        // gsutil ls -r returns full paths: gs://bucket/path/subdir/filename.json
        // Also returns directory markers ending with : or /
        let base_with_slash = format!("{}/", base_uri);
        let files: Vec<String> = stdout
            .lines()
            .filter(|line| !line.ends_with('/') && !line.ends_with(':')) // Skip directories
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| {
                // Strip base URI to get relative path
                if let Some(relative) = line.strip_prefix(&base_with_slash) {
                    Some(relative.to_string())
                } else {
                    line.strip_prefix(base_uri)
                        .map(|relative| relative.trim_start_matches('/').to_string())
                }
            })
            .filter(|name| !name.is_empty())
            .filter(|name| suffix_filter.is_none_or(|s| name.ends_with(s)))
            .collect();
        return Ok(files);
    }

    // Azure Blob URI: az://container/prefix/
    // Azure blob list is inherently recursive (returns all blobs with prefix)
    if let Some(path) = base_uri.strip_prefix("az://") {
        let (container, prefix) = path.split_once('/').unwrap_or((path, ""));

        // Ensure prefix ends with / for proper prefix matching (if not empty)
        let prefix_with_slash = if prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", prefix.trim_end_matches('/'))
        };

        let output = Command::new("az")
            .args([
                "storage",
                "blob",
                "list",
                "--container-name",
                container,
                "--prefix",
                &prefix_with_slash,
                "--query",
                "[].name",
                "-o",
                "tsv",
            ])
            .output()
            .map_err(|e| {
                format!(
                    "Failed to execute 'az storage blob list'. Is Azure CLI installed? {}",
                    e
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(
                format!("az storage blob list failed for '{}': {}", base_uri, stderr).into(),
            );
        }

        let stdout = String::from_utf8(output.stdout)?;
        let prefix_len = prefix_with_slash.len();
        let files: Vec<String> = stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| {
                // Azure returns full blob paths (relative to container), strip prefix
                if prefix_len > 0 && line.starts_with(&prefix_with_slash) {
                    Some(line[prefix_len..].to_string())
                } else if prefix_len == 0 {
                    Some(line.to_string())
                } else {
                    None
                }
            })
            .filter(|name| !name.is_empty())
            .filter(|name| suffix_filter.is_none_or(|s| name.ends_with(s)))
            .collect();
        return Ok(files);
    }

    // Default: local directory - use walkdir for recursive traversal
    let base_path = Path::new(base_uri);
    if !base_path.exists() {
        return Ok(Vec::new());
    }

    let files: Vec<String> = WalkDir::new(base_path)
        .into_iter()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_file())
        .filter_map(|entry| {
            let path = entry.path();
            let relative = path.strip_prefix(base_path).ok()?;
            let name = relative.to_string_lossy().to_string();
            if suffix_filter.is_none_or(|s| name.ends_with(s)) {
                Some(name)
            } else {
                None
            }
        })
        .collect();

    Ok(files)
}

/// Check if content looks like YAML based on URI extension
pub fn is_yaml_uri(uri: &str) -> bool {
    let lower = uri.to_lowercase();
    lower.ends_with(".yaml") || lower.ends_with(".yml")
}

/// Detect Jinja template syntax — the single detection predicate for every
/// render surface (see `template::has_jinja_syntax`).
pub use lexega_core::template::has_jinja_syntax;

/// Whether `text`, read in `dialect`, is a Jinja template, as analysis
/// decides it: it holds a Jinja delimiter outside its SQL comments
/// ([`lexega_core::parser::jinja_expr::writes_jinja`]), and its Jinja is
/// well formed ([`lexega_core::parser::jinja_expr::jinja_syntax`]). A `{{`
/// in a SQL comment, or one in a string literal that is no Jinja, as in
/// `LIKE '%{{%'`, makes no template.
pub fn is_jinja_template(text: &str, dialect: &dyn lexega_core::dialect::Dialect) -> bool {
    has_jinja_syntax(text)
        && lexega_core::parser::jinja_expr::writes_jinja(text, dialect)
        && lexega_core::parser::jinja_expr::jinja_syntax(text, dialect).is_ok()
}

/// Load variable context from CLI arguments, files, and the environment
/// allowlist (`--var-env`).
pub fn load_variable_context(
    cli_vars: &[(String, String)],
    var_files: &[String],
    snowsql_configs: &[String],
    env_allowlist: &[String],
) -> Result<VariableContext, Box<dyn std::error::Error>> {
    let mut context = VariableContext::new();

    // Load from files first (lower priority)
    for file_path in var_files {
        let content = fs::read_to_string(file_path)
            .map_err(|e| format!("Failed to read variable file '{}': {}", file_path, e))?;
        let content = strip_bom(&content);
        let not_an_object = || {
            format!(
                "Variable file '{}' must be an object of NAME: value pairs",
                file_path
            )
        };

        // Detect format by extension
        let lower = file_path.to_lowercase();
        if lower.ends_with(".json") {
            let vars: serde_json::Value = serde_json::from_str(content)
                .map_err(|e| format!("Variable file '{}' is not valid JSON: {}", file_path, e))?;
            let serde_json::Value::Object(map) = vars else {
                return Err(not_an_object().into());
            };
            for (key, value) in map {
                context.set(key, value, VariableSource::VarFile);
            }
        } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
            let vars: serde_yaml_ng::Value = serde_yaml_ng::from_str(content)
                .map_err(|e| format!("Variable file '{}' is not valid YAML: {}", file_path, e))?;
            let serde_yaml_ng::Value::Mapping(map) = vars else {
                return Err(not_an_object().into());
            };
            for (key, value) in map {
                let serde_yaml_ng::Value::String(name) = key else {
                    let written = serde_yaml_ng::to_string(&key).unwrap_or_default();
                    return Err(format!(
                        "Variable file '{}' has a name that is not a string: {}",
                        file_path,
                        written.trim_end()
                    )
                    .into());
                };
                // Convert YAML value to JSON value
                context.set(name, yaml_to_json(value), VariableSource::VarFile);
            }
        } else {
            return Err(format!(
                "Variable file '{}' must be a .json, .yaml or .yml file holding an object of NAME: value pairs",
                file_path
            )
            .into());
        }
    }

    // Load SnowSQL config `[variables]` sections (priority below --var/--var-file,
    // above .lexega.toml; precedence resolved by VariableSource).
    for config_path in snowsql_configs {
        let read = context.load_from_snowsql_config(std::path::Path::new(config_path))?;
        if read == SnowsqlConfigRead::NoVariablesSection {
            eprintln!(
                "Warning: SnowSQL config '{}' has no [variables] section: it supplies no variables",
                config_path
            );
        }
    }

    // Allowlisted environment values (priority between --var-file and the
    // SnowSQL config; precedence resolved by VariableSource).
    context.load_from_env_allowlist(env_allowlist);

    // Load CLI vars (higher priority)
    for (key, value) in cli_vars {
        // Try to parse as JSON first, fall back to string
        let json_value = serde_json::from_str(value)
            .unwrap_or_else(|_| serde_json::Value::String(value.clone()));
        context.set(key.clone(), json_value, VariableSource::Cli);
    }

    Ok(context)
}

/// Resolve the deployment-variable substitution setup. The marker syntaxes
/// are the presets `.lexega.toml` `[template.substitution]` selects (walk-up
/// discovered; the default preset set when it selects none) followed by the
/// `--var-syntax` values. The environment allowlist is the `--var-env` names
/// and nothing else.
pub fn resolve_substitution(
    cli_syntaxes: &[String],
    cli_env: &[String],
) -> Result<(SubstitutionConfig, Vec<String>), String> {
    let settings = discover_substitution_settings()?;
    let mut syntaxes: Vec<SubstitutionSyntax> = Vec::new();
    match settings.as_ref().and_then(|s| s.presets.as_ref()) {
        Some(names) => {
            for name in names {
                syntaxes
                    .push(SubstitutionSyntax::from_preset_name(name).map_err(|e| e.to_string())?);
            }
        }
        None => syntaxes.extend(SubstitutionConfig::default().syntaxes),
    }
    for value in cli_syntaxes {
        let syntax = SubstitutionSyntax::from_cli_value(value).map_err(|e| e.to_string())?;
        if !syntaxes.contains(&syntax) {
            syntaxes.push(syntax);
        }
    }
    let mut env: Vec<String> = Vec::new();
    for name in cli_env {
        if !env.contains(name) {
            env.push(name.clone());
        }
    }
    Ok((SubstitutionConfig { syntaxes }, env))
}

/// Walk up from the current directory for `.lexega.toml` and read its
/// `[template.substitution]` table, if any. A missing file is `Ok(None)`;
/// an unreadable or malformed file is an error — the user wrote config
/// that must load. So is a table that sets a command-line-only key: the
/// file sits in the tree being analyzed, and a run that ignored the key
/// would analyze something other than what its author configured.
fn discover_substitution_settings() -> Result<Option<SubstitutionSettings>, String> {
    let Some((config_path, config)) = discover_lexega_config()? else {
        return Ok(None);
    };
    let settings = config.template.and_then(|t| t.substitution);
    if let Some(key) = settings
        .as_ref()
        .and_then(|s| s.command_line_only_keys().into_iter().next())
    {
        return Err(format!(
            "{}: [template.substitution] `{}` is not read from a configuration file. {}",
            config_path.display(),
            key.name(),
            command_line_spelling(key)
        ));
    }
    Ok(settings)
}

/// The `.lexega.toml` nearest the current directory, walking up, and what
/// it says; `None` where there is none. An unreadable or malformed file is
/// an error.
fn discover_lexega_config() -> Result<Option<(std::path::PathBuf, LexegaConfig)>, String> {
    let mut current =
        std::env::current_dir().map_err(|e| format!("Failed to get current directory: {}", e))?;
    loop {
        let config_path = current.join(".lexega.toml");
        if config_path.exists() {
            let content = fs::read_to_string(&config_path)
                .map_err(|e| format!("Failed to read {}: {}", config_path.display(), e))?;
            let config: LexegaConfig = toml::from_str(&content)
                .map_err(|e| format!("Failed to parse {}: {}", config_path.display(), e))?;
            return Ok(Some((config_path, config)));
        }
        if !current.pop() {
            return Ok(None);
        }
    }
}

/// The database and schema a table named without them is looked for in,
/// until the script's own `USE` or `SET search_path` changes them:
/// `--default-schema`'s value (`flag`), else `.lexega.toml`'s `[session]
/// default_schema`; each `SCHEMA` or `DATABASE.SCHEMA`. `None` where
/// neither gives one: a dbt profile's, else the dialect's default, holds.
pub fn resolve_default_schema(flag: Option<&str>) -> Result<Option<SessionContext>, String> {
    let named = |written: &str, from: &str| {
        SessionContext::named(written).ok_or_else(|| {
            format!("{from} takes SCHEMA or DATABASE.SCHEMA; '{written}' is neither")
        })
    };
    if let Some(written) = flag {
        return named(written, "--default-schema").map(Some);
    }
    let Some((config_path, config)) = discover_lexega_config()? else {
        return Ok(None);
    };
    config
        .session
        .and_then(|session| session.default_schema)
        .map(|written| {
            named(
                &written,
                &format!("{}: [session] default_schema", config_path.display()),
            )
        })
        .transpose()
}

/// The database and schema a run's statements start in: each part the run
/// gives (`given`, [`resolve_default_schema`]), else the dbt profile's
/// (`profile`).
pub fn session_parts(
    given: Option<&SessionContext>,
    profile: (Option<String>, Option<String>),
) -> (Option<String>, Option<String>) {
    let (profile_db, profile_schema) = profile;
    (
        given.and_then(|session| session.db.clone()).or(profile_db),
        given
            .and_then(|session| session.schema.clone())
            .or(profile_schema),
    )
}

/// The root of the dbt project the file at `file` is in, found by walking
/// up from its directory ([`project_root_above`]): the one detection of the
/// project a file belongs to. `None` outside every project. `projects` is
/// the run's reading of the projects.
pub fn project_of(file: &Path, projects: &ProjectsOnDisk) -> Result<Option<PathBuf>, String> {
    let file = dunce::canonicalize(file)
        .or_else(|_| std::path::absolute(file))
        .map_err(|e| format!("Cannot locate '{}': {}", file.display(), e))?;
    let dir = file.parent().unwrap_or(&file);
    Ok(project_root_above(dir, projects))
}

/// How to give on the command line what `key` would have set.
fn command_line_spelling(key: CommandLineOnlyKey) -> &'static str {
    match key {
        CommandLineOnlyKey::Env => {
            "Name each environment variable with --var-env NAME on the command line."
        }
        CommandLineOnlyKey::Custom => {
            "Give each delimiter pair as a marker shape on the command line, e.g. --var-syntax '%%NAME%%'."
        }
    }
}

/// Convert YAML value to JSON value
fn yaml_to_json(yaml: serde_yaml_ng::Value) -> serde_json::Value {
    match yaml {
        serde_yaml_ng::Value::Null => serde_json::Value::Null,
        serde_yaml_ng::Value::Bool(b) => serde_json::Value::Bool(b),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(serde_json::Value::Number)
                    .unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::Null
            }
        }
        serde_yaml_ng::Value::String(s) => serde_json::Value::String(s),
        serde_yaml_ng::Value::Sequence(seq) => {
            serde_json::Value::Array(seq.into_iter().map(yaml_to_json).collect())
        }
        serde_yaml_ng::Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                if let serde_yaml_ng::Value::String(key) = k {
                    obj.insert(key, yaml_to_json(v));
                }
            }
            serde_json::Value::Object(obj)
        }
        serde_yaml_ng::Value::Tagged(tagged) => yaml_to_json(tagged.value),
    }
}

pub fn load_struct_from_json_or_yaml<T: DeserializeOwned>(
    uri: &str,
) -> Result<T, Box<dyn std::error::Error>> {
    let content = resolve_uri(uri)?;
    Ok(parse_struct_from_json_or_yaml(uri, &content)?)
}

/// Why the text of a JSON or YAML file did not give the struct it is read
/// as.
#[derive(Debug)]
pub enum StructuredTextError {
    /// The text is not YAML.
    Yaml(serde_yaml_ng::Error),
    /// The text is not JSON, or its value is not the struct.
    Json(serde_json::Error),
}

impl std::fmt::Display for StructuredTextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StructuredTextError::Yaml(e) => e.fmt(f),
            StructuredTextError::Json(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for StructuredTextError {}

/// The struct `content`, the text of the file `uri` names, holds: YAML
/// where `uri` names a YAML file ([`is_yaml_uri`]), JSON otherwise.
pub fn parse_struct_from_json_or_yaml<T: DeserializeOwned>(
    uri: &str,
    content: &str,
) -> Result<T, StructuredTextError> {
    if is_yaml_uri(uri) {
        // Parse to YAML Value first, then convert to JSON value.
        // This avoids relying on serde_yaml_ng generic parsing support.
        let value: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(content).map_err(StructuredTextError::Yaml)?;
        serde_json::from_value(yaml_to_json(value)).map_err(StructuredTextError::Json)
    } else {
        serde_json::from_str(content).map_err(StructuredTextError::Json)
    }
}

/// Why a value was not written as YAML.
#[derive(Debug)]
pub enum YamlWriteError {
    /// The value has no JSON document, such as a map whose keys are not
    /// text.
    Json(serde_json::Error),
    /// The YAML writer refused the document.
    Yaml(serde_yaml_ng::Error),
}

impl std::fmt::Display for YamlWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            YamlWriteError::Json(e) => e.fmt(f),
            YamlWriteError::Yaml(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for YamlWriteError {}

/// `value` as YAML: the document its JSON holds, each enum variant a field
/// as JSON writes it and never a YAML tag (`!name`), so a YAML reader that
/// knows none of Lexega's types reads what the JSON output holds. Every
/// YAML output is written with it.
pub fn yaml_text<T: serde::Serialize + ?Sized>(value: &T) -> Result<String, YamlWriteError> {
    let document = serde_json::to_value(value).map_err(YamlWriteError::Json)?;
    serde_yaml_ng::to_string(&document).map_err(YamlWriteError::Yaml)
}

/// Why a file a scan found is left unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// A dbt project's path makes the file a macro file
    /// ([`macro_path_owner`]): it holds Jinja macro definitions, not
    /// statements. The project's root is as reports name it.
    MacroDirectory(MacroPathOwner),
    /// The entry is a symbolic link. A scan reads the files that live in
    /// the directory it was given, wherever a link in it points.
    SymbolicLink,
    /// A directory the scan could not list: it may hold SQL the run does
    /// not read.
    UnreadableDirectory,
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SkipReason::MacroDirectory(owner) => macro_owner(owner).fmt(f),
            SkipReason::SymbolicLink => {
                write!(f, "symbolic link: a directory scan does not follow links")
            }
            SkipReason::UnreadableDirectory => write!(f, "a directory the scan could not read"),
        }
    }
}

/// `owner` as a coverage ledger names it: by its project file, as reports
/// name it.
pub(crate) fn macro_owner(owner: &MacroPathOwner) -> lexega_core::analyzer::MacroOwner {
    lexega_core::analyzer::MacroOwner {
        project_file: slash_separated(&owner.root().join(PROJECT_FILE)),
        installed_package: match owner {
            MacroPathOwner::Project(_) => false,
            MacroPathOwner::InstalledPackage(_) => true,
        },
    }
}

/// The dbt project whose path makes `path` a macro file, as `owner` finds
/// it: dbt reads only the `.sql` files of a macro path, so a file of
/// another SQL name there is SQL.
pub(crate) fn macro_file_owner(
    path: &Path,
    owner: impl FnOnce(&Path) -> Option<MacroPathOwner>,
) -> Option<MacroPathOwner> {
    has_sql_extension(path).then(|| owner(path)).flatten()
}

/// A file a scan found and left unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFile {
    pub path: PathBuf,
    pub reason: SkipReason,
}

/// What a scan found: the files to read and the files it will not read.
/// Every file the scan matches is in one of the two, so nothing it leaves
/// unread goes unreported.
#[derive(Debug, Default)]
pub struct FoundFiles {
    pub files: Vec<PathBuf>,
    pub skipped: Vec<SkippedFile>,
}

impl FoundFiles {
    fn skip(&mut self, path: PathBuf, reason: SkipReason) {
        self.skipped.push(SkippedFile { path, reason });
    }

    /// The files and the skipped files in path order, whatever order the
    /// file system listed them in.
    fn in_path_order(mut self) -> Self {
        self.files.sort();
        self.skipped.sort_by(|a, b| a.path.cmp(&b.path));
        self
    }

    /// Whether the scan matched nothing at all.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.skipped.is_empty()
    }
}

/// Whether `path` names a SQL file. The extension matches in any case.
pub(crate) fn has_sql_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"))
}

/// The extensions of the files a run reads as SQL by default, matched in
/// any case.
const SQL_EXTENSIONS: &[&str] = &[
    "sql", "pgsql", "psql", "tsql", "ddl", "dml", "prc", "vw", "udf", "fnc", "trg", "hql",
];

/// The endings of the SQL templates a run reads as SQL by default, matched
/// in any case: read as a `.sql` file holding Jinja is.
const SQL_TEMPLATE_ENDINGS: &[&str] = &[".sql.j2", ".sql.jinja"];

/// Whether a run reads `path` as SQL by its name alone.
pub(crate) fn has_sql_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    SQL_TEMPLATE_ENDINGS
        .iter()
        .any(|ending| lower.ends_with(ending))
        || Path::new(&lower)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| SQL_EXTENSIONS.contains(&ext))
}

/// Which files a run reads as SQL: those `has_sql_name` names, those a
/// `[files] read_as_sql` glob of `.lexega.toml` matches, and those named
/// outright.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SqlNames {
    /// Each glob, with the directory its paths are from: in the working
    /// tree an absolute directory, for a range one from the repository root.
    globs: Vec<(PathBuf, glob::Pattern)>,
    /// The files named outright, as the caller names paths.
    named: std::collections::BTreeSet<PathBuf>,
    /// What a run notes of reading its `.lexega.toml`: a base commit's that
    /// could not be read or parsed.
    notes: Vec<String>,
}

/// How a `read_as_sql` glob matches: `*` within one directory, `**/` at any
/// depth.
const GLOB_MATCH: glob::MatchOptions = glob::MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

impl SqlNames {
    /// The files a run of the working tree reads as SQL: the globs of the
    /// `.lexega.toml` nearest the working directory. An unreadable or
    /// malformed file, or a glob that does not parse, is an error.
    pub fn of_working_tree() -> Result<Self, String> {
        let mut names = Self::default();
        if let Some((config_path, config)) = discover_lexega_config()? {
            let dir = written_absolute(config_path.parent().unwrap_or(Path::new(".")));
            names.globs = globs_of(&config_path.display().to_string(), &dir, &config)?;
        }
        Ok(names)
    }

    /// The files a run of a commit range reads as SQL: the globs of the
    /// `.lexega.toml` at `base` and at `head` together, at the path of the
    /// one nearest the working directory, else at the repository root; and
    /// each of `paths`, path arguments as `git diff` reads them, that names
    /// a file rather than a directory or a pattern. A base's file that
    /// cannot be read or parsed gives no glob, and a note says so, so a
    /// change can fix it; a head's is an error.
    pub fn of_range(base: &str, head: &str, paths: &[String]) -> Result<Self, String> {
        let prefix = super::git::working_prefix().map_err(|e| e.to_string())?;
        let config_path = match discover_lexega_config()? {
            Some((found, _)) => super::git::get_git_repo_root()
                .and_then(|root| {
                    absolute(&found)
                        .strip_prefix(absolute(&root))
                        .ok()
                        .map(Path::to_path_buf)
                })
                .unwrap_or_else(|| PathBuf::from(".lexega.toml")),
            None => PathBuf::from(".lexega.toml"),
        };
        let mut names = Self::default();
        let dir = config_path.parent().unwrap_or(Path::new("")).to_path_buf();
        let at = slash_separated(&config_path);
        for (commit, is_base) in [(base, true), (head, false)] {
            let label = format!("{} at {}", at, commit);
            let globs = match super::git::read_file_at_commit(commit, &at) {
                Ok(text) => toml::from_str::<LexegaConfig>(&text)
                    .map_err(|e| format!("Failed to parse {}: {}", label, e))
                    .and_then(|config| globs_of(&label, &dir, &config)),
                Err(super::git::FileAtCommitError::Absent(_)) => Ok(Vec::new()),
                Err(super::git::FileAtCommitError::Unreadable(reason)) => {
                    Err(format!("Failed to read {}: {}", label, reason))
                }
            };
            match globs {
                Ok(globs) => names.globs.extend(globs),
                Err(e) if is_base => names.notes.push(format!(
                    "{}. The base commit's [files] read_as_sql patterns were not used.",
                    e.trim_end()
                )),
                Err(e) => return Err(e),
            }
        }
        names.named = paths
            .iter()
            .filter(|path| !path.contains(['*', '?', '[']))
            .map(|path| lexically_normal(&Path::new(&prefix).join(path)))
            .collect();
        Ok(names)
    }

    /// What the run notes of reading its `.lexega.toml`.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Whether a run of the working tree reads the file at `path` as SQL.
    pub(crate) fn reads_from_tree(&self, path: &Path) -> bool {
        self.is_sql(&written_absolute(path))
    }

    /// Whether a run reads `path` as SQL: in the working tree an absolute
    /// path, for a range one from the repository root.
    pub fn is_sql(&self, path: &Path) -> bool {
        has_sql_name(path)
            || self.named.contains(&lexically_normal(path))
            || self.globs.iter().any(|(dir, pattern)| {
                path.strip_prefix(dir)
                    .is_ok_and(|relative| pattern.matches_path_with(relative, GLOB_MATCH))
            })
    }
}

/// The `read_as_sql` globs of `config`, read from `label`, each matched
/// against paths from `dir`.
fn globs_of(
    label: &str,
    dir: &Path,
    config: &LexegaConfig,
) -> Result<Vec<(PathBuf, glob::Pattern)>, String> {
    config
        .files
        .as_ref()
        .map(|files| files.read_as_sql.as_slice())
        .unwrap_or_default()
        .iter()
        .map(|written| {
            glob::Pattern::new(written)
                .map(|pattern| (dir.to_path_buf(), pattern))
                .map_err(|e| {
                    format!(
                        "{}: [files] read_as_sql '{}' is not a glob: {}",
                        label, written, e
                    )
                })
        })
        .collect()
}

/// `path` from the root of the file system as written, without `.` or
/// `..` parts and following no link.
fn written_absolute(path: &Path) -> PathBuf {
    lexically_normal(&std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()))
}

/// Absolute form of a file a scan will read (dunce strips `\\?\` on Windows).
pub(crate) fn absolute(path: &Path) -> PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Names files by the path every report, decision and policy exception
/// names them by: from the run's one root, the root SARIF declares as
/// `%SRCROOT%`.
pub(crate) struct ReportedPaths {
    /// The working directory, absolute; `None` where it cannot be read.
    cwd: Option<PathBuf>,
    /// The root of the git repository the working directory is in, else
    /// the working directory; absolute.
    root: Option<PathBuf>,
}

impl ReportedPaths {
    pub(crate) fn new() -> Self {
        let cwd = std::env::current_dir().ok().map(|dir| absolute(&dir));
        let root = cwd.as_deref().map(|cwd| {
            super::git::repository_root_of(cwd)
                .map(|root| absolute(&root))
                .unwrap_or_else(|| cwd.to_path_buf())
        });
        Self { cwd, root }
    }

    /// The path `path` is reported by, `/`-separated and without `.` or
    /// `..` parts: its path from the run's root (the root of the git
    /// repository the working directory is in, as `review` names a changed
    /// file, else the working directory) when it lies under it, whatever
    /// repository or project of its own it is in; its absolute path
    /// otherwise. The path is read as written, then with its directory
    /// resolved; a symbolic link it names is never followed.
    pub(crate) fn name(&self, path: &Path) -> String {
        if let Some(relative) = self.path_from_root(path) {
            return relative;
        }
        match self.cwd.as_deref() {
            Some(cwd) => slash_separated(&lexically_normal(&cwd.join(path))),
            None => slash_separated(&lexically_normal(path)),
        }
    }

    /// `path`'s path from the run's root, as [`name`](Self::name) writes
    /// it, where it lies under the root; `None` where it does not, or the
    /// working directory cannot be read.
    pub(crate) fn path_from_root(&self, path: &Path) -> Option<String> {
        let (cwd, root) = (self.cwd.as_deref()?, self.root.as_deref()?);
        let written = lexically_normal(&cwd.join(path));
        let resolved = match (written.parent(), written.file_name()) {
            (Some(dir), Some(name)) => Some(absolute(dir).join(name)),
            (None, _) | (_, None) => None,
        };
        let under = |file: &Path| {
            file.strip_prefix(root)
                .ok()
                .filter(|relative| !relative.as_os_str().is_empty())
                .map(Path::to_path_buf)
        };
        under(&written)
            .or_else(|| resolved.as_deref().and_then(under))
            .map(|relative| slash_separated(&relative))
    }
}

/// The folders and files `--exclude` names. What is in them is read, so
/// the rest of a run knows what they define, and is not checked.
#[derive(Debug, Default)]
pub(crate) struct LeftOut {
    /// Each as given, and by the path the run reports it by.
    given: Vec<(String, String)>,
}

impl LeftOut {
    /// Those of `paths`, or why one names no folder or file.
    pub(crate) fn of(paths: &[String], names: &ReportedPaths) -> Result<Self, String> {
        let given =
            paths.iter().map(
                |path| match path.trim().is_empty() || path.contains(['*', '?']) {
                    true => Err(format!(
                    "--exclude takes a folder or a file, such as `--exclude archive`, not '{path}'"
                )),
                    false => Ok((path.clone(), names.name(Path::new(path)))),
                },
            );
        Ok(Self {
            given: given.collect::<Result<_, _>>()?,
        })
    }

    /// Those that hold the file reported as `name`.
    fn holding<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        let holds = move |at: &str| {
            name.strip_prefix(at)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let given = self.given.iter().filter(move |(_, at)| holds(at));
        given.map(|(given, _)| given.as_str())
    }

    /// Whether the file reported as `name` is left out.
    pub(crate) fn holds(&self, name: &str) -> bool {
        self.holding(name).next().is_some()
    }

    /// Which of them, as given, hold one of `files`, and which hold none.
    pub(crate) fn split<'a>(
        &'a self,
        files: &'a std::collections::BTreeSet<String>,
    ) -> (Vec<&'a str>, Vec<&'a str>) {
        let holding: std::collections::BTreeSet<&str> =
            files.iter().flat_map(|file| self.holding(file)).collect();
        let given = self.given.iter().map(|(given, _)| given.as_str());
        given.partition(|given| holding.contains(given))
    }
}

/// `path` as text with `/` between its parts on every platform.
pub fn slash_separated(path: &Path) -> String {
    let text = path.display().to_string();
    if std::path::MAIN_SEPARATOR == '/' {
        text
    } else {
        text.replace(std::path::MAIN_SEPARATOR, "/")
    }
}

/// A directory walk's `entry` under `root`, or none, with the directory it
/// could not read listed as skipped.
fn walked(
    entry: walkdir::Result<walkdir::DirEntry>,
    root: &Path,
    found: &mut FoundFiles,
) -> Option<walkdir::DirEntry> {
    entry
        .map_err(|e| {
            let unread = e.path().unwrap_or(root).to_path_buf();
            found.skip(unread, SkipReason::UnreadableDirectory);
        })
        .ok()
}

/// The entries of `dir`, or none, with `dir` listed as skipped, where it
/// cannot be read.
fn list_directory(dir: &Path, found: &mut FoundFiles) -> Vec<fs::DirEntry> {
    match fs::read_dir(dir).and_then(|entries| entries.collect::<Result<Vec<_>, _>>()) {
        Ok(entries) => entries,
        Err(_) => {
            found.skip(dir.to_path_buf(), SkipReason::UnreadableDirectory);
            Vec::new()
        }
    }
}

/// The SQL files under each of `paths`, in their order: each a glob
/// pattern, a directory or a single file.
///
/// A scan never follows a symbolic link it comes across — the link is listed
/// as skipped — so it reads nothing outside the directory it was given. A
/// path named outright is the caller's own choice and is followed. A
/// directory scanned recursively lists as skipped the macro files
/// ([`macro_path_owner`]) of the dbt projects `projects`, the run's
/// reading, holds. Every project a path reaches, those above it and those
/// its walk meets, is read before any file is sorted, so the order of
/// `paths` does not matter.
pub fn collect_sql_files(
    paths: &[&str],
    recursive: bool,
    projects: &ProjectsOnDisk,
) -> Vec<FoundFiles> {
    collect_files_read_as_sql(paths, recursive, projects, has_sql_extension)
}

/// [`collect_sql_files`], reading as SQL the files `names` says.
pub fn collect_sql_files_named(
    paths: &[&str],
    recursive: bool,
    projects: &ProjectsOnDisk,
    names: &SqlNames,
) -> Vec<FoundFiles> {
    collect_files_read_as_sql(paths, recursive, projects, |path: &Path| {
        names.reads_from_tree(path)
    })
}

/// The files under each of `paths` that `is_sql` says a run reads as SQL,
/// as [`collect_sql_files`] finds them.
fn collect_files_read_as_sql(
    paths: &[&str],
    recursive: bool,
    projects: &ProjectsOnDisk,
    is_sql: impl Fn(&Path) -> bool,
) -> Vec<FoundFiles> {
    let walks: Vec<(FoundFiles, Vec<WalkedFile>)> = paths
        .iter()
        .map(|path| walk_sql_files(path, recursive, projects, &is_sql))
        .collect();
    let names = ReportedPaths::new();
    walks
        .into_iter()
        .map(|(mut found, walked)| {
            for WalkedFile { path, file } in walked {
                match macro_file_owner(&file, |file| macro_path_owner(projects, file)) {
                    Some(owner) => {
                        let owner = reported_owner(owner, &names);
                        found.skip(path, SkipReason::MacroDirectory(owner));
                    }
                    None => found.files.push(file),
                }
            }
            found.in_path_order()
        })
        .collect()
}

/// `owner` with its project's root as reports name it ([`ReportedPaths`]).
fn reported_owner(owner: MacroPathOwner, names: &ReportedPaths) -> MacroPathOwner {
    let reported = |root: &Path| {
        let file = PathBuf::from(names.name(&root.join(PROJECT_FILE)));
        file.parent().map(Path::to_path_buf).unwrap_or_default()
    };
    match owner {
        MacroPathOwner::Project(root) => MacroPathOwner::Project(reported(&root)),
        MacroPathOwner::InstalledPackage(root) => MacroPathOwner::InstalledPackage(reported(&root)),
    }
}

/// A SQL file a recursive walk met: the path walked, and the file's
/// absolute path.
struct WalkedFile {
    path: PathBuf,
    file: PathBuf,
}

/// The SQL files under `path`, and apart from them the files a recursive
/// walk of it met, to be sorted once every path is walked; each
/// `dbt_project.yml` above the walked directory or met by the walk is read
/// into `projects`.
fn walk_sql_files(
    path: &str,
    recursive: bool,
    projects: &ProjectsOnDisk,
    is_sql: &impl Fn(&Path) -> bool,
) -> (FoundFiles, Vec<WalkedFile>) {
    let mut found = FoundFiles::default();
    let mut walked_files = Vec::new();
    let path_obj = Path::new(path);

    if path.contains('*') || path.contains('?') {
        match glob::glob(path) {
            Ok(paths) => {
                for entry in paths {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => {
                            found.skip(e.path().to_path_buf(), SkipReason::UnreadableDirectory);
                            continue;
                        }
                    };
                    if !is_sql(&entry) {
                        continue;
                    }
                    match fs::symlink_metadata(&entry) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            found.skip(entry, SkipReason::SymbolicLink)
                        }
                        Ok(meta) if meta.is_file() => found.files.push(absolute(&entry)),
                        Ok(_) | Err(_) => {}
                    }
                }
            }
            Err(e) => {
                eprintln!("Invalid glob pattern: {}", e);
            }
        }
    } else if path_obj.is_dir() {
        if recursive {
            let walked_dir = absolute(path_obj);
            let mut within = None;
            for dir in walked_dir.ancestors().skip(1) {
                if let Some(paths) = projects.project_at(dir) {
                    within.get_or_insert((dir.to_path_buf(), paths));
                }
            }
            // A dbt project's run hooks run with every run of its resources:
            // the project file of the project whose source path the walked
            // folder lies in, and of each project the walk meets, is read
            // where it may hold one.
            let in_source_path = |(root, paths): &(PathBuf, ProjectPaths)| {
                walked_dir.strip_prefix(root).is_ok_and(|relative| {
                    let relative = lexically_normal(relative);
                    paths
                        .source_paths()
                        .any(|source| relative.starts_with(lexically_normal(Path::new(source))))
                })
            };
            if let Some((root, _)) = within.filter(in_source_path) {
                if RunHooks::at(&root).may_run_sql() {
                    let file = root.join(PROJECT_FILE);
                    walked_files.push(WalkedFile {
                        path: file.clone(),
                        file,
                    });
                }
            }
            for entry in WalkDir::new(path).follow_links(false) {
                let Some(entry) = walked(entry, path_obj, &mut found) else {
                    continue;
                };
                let entry_path = entry.path();
                let runs_hooks =
                    if entry_path.file_name() == Some(std::ffi::OsStr::new(PROJECT_FILE)) {
                        let Some(dir) = entry_path.parent().map(absolute) else {
                            continue;
                        };
                        projects.project_at(&dir);
                        RunHooks::at(&dir).may_run_sql()
                    } else {
                        false
                    };
                if !runs_hooks && !is_sql(entry_path) {
                    continue;
                }
                let file_type = entry.file_type();
                if file_type.is_symlink() {
                    found.skip(entry_path.to_path_buf(), SkipReason::SymbolicLink);
                } else if file_type.is_file() {
                    walked_files.push(WalkedFile {
                        path: entry_path.to_path_buf(),
                        file: absolute(entry_path),
                    });
                }
            }
        } else {
            for entry in list_directory(path_obj, &mut found) {
                let entry_path = entry.path();
                if !is_sql(&entry_path) {
                    continue;
                }
                match entry.file_type() {
                    Ok(file_type) if file_type.is_symlink() => {
                        found.skip(entry_path, SkipReason::SymbolicLink)
                    }
                    Ok(file_type) if file_type.is_file() => found.files.push(absolute(&entry_path)),
                    Ok(_) | Err(_) => {}
                }
            }
        }
    } else if path_obj.is_file() {
        found.files.push(absolute(path_obj));
    }

    (found, walked_files)
}

/// Whether `path` is a Python source or notebook file.
pub(crate) fn has_embedded_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext == "py" || ext == "ipynb")
}

/// Python and notebook files for embedded SQL extraction (`--scan-embedded`):
/// the `.py` / `.ipynb` files under a directory, or a single such file.
/// Symbolic links are treated as in [`collect_sql_files`].
pub fn collect_embedded_files(path: &str, recursive: bool) -> FoundFiles {
    let mut found = FoundFiles::default();
    let path_obj = Path::new(path);

    if path_obj.is_dir() {
        if recursive {
            for entry in WalkDir::new(path).follow_links(false) {
                let Some(entry) = walked(entry, path_obj, &mut found) else {
                    continue;
                };
                let entry_path = entry.path();
                if !has_embedded_extension(entry_path) {
                    continue;
                }
                // Skip common virtual environments and build directories
                if let Some(path_str) = entry_path.to_str() {
                    if path_str.contains("/.venv/")
                        || path_str.contains("/venv/")
                        || path_str.contains("/node_modules/")
                        || path_str.contains("/__pycache__/")
                        || path_str.contains("/.ipynb_checkpoints/")
                    {
                        continue;
                    }
                }
                let file_type = entry.file_type();
                if file_type.is_symlink() {
                    found.skip(entry_path.to_path_buf(), SkipReason::SymbolicLink);
                } else if file_type.is_file() {
                    found.files.push(absolute(entry_path));
                }
            }
        } else {
            for entry in list_directory(path_obj, &mut found) {
                let entry_path = entry.path();
                if !has_embedded_extension(&entry_path) {
                    continue;
                }
                match entry.file_type() {
                    Ok(file_type) if file_type.is_symlink() => {
                        found.skip(entry_path, SkipReason::SymbolicLink)
                    }
                    Ok(file_type) if file_type.is_file() => found.files.push(absolute(&entry_path)),
                    Ok(_) | Err(_) => {}
                }
            }
        }
    } else if path_obj.is_file() && has_embedded_extension(path_obj) {
        found.files.push(absolute(path_obj));
    }

    found.in_path_order()
}

/// The strict mode a run uses: `flag`, the `--strict` option as given, or
/// else `LEXEGA_STRICT`. Exit with code 1 when the variable names no mode.
pub fn strict_mode_or_exit(flag: Option<lexega_core::StrictMode>) -> lexega_core::StrictMode {
    flag.unwrap_or_else(|| {
        lexega_core::strict_mode_from_env().unwrap_or_else(|value| {
            eprintln!(
                "Error: LEXEGA_STRICT='{}' is not a strict mode (off|strict|pedantic)",
                value
            );
            std::process::exit(1);
        })
    })
}

/// The rules a run evaluates: the built-in rules when `builtins`, with the
/// custom rules `custom` holds, loaded from the file it names, layered over
/// them. Says on stderr what each custom entry under a former id does: it
/// applies to the built-in rule that absorbed the id, or, with no built-in
/// rules, is reported under that rule's id; and that a `masking:` the file
/// sets does nothing.
pub fn rule_corpus(
    custom: Option<(&str, lexega_core::rules::LoadedRuleset)>,
    builtins: bool,
) -> Result<Vec<lexega_core::rules::Rule>, lexega_core::rules::MergeError> {
    let Some((uri, loaded)) = custom else {
        return lexega_core::rules::build_v1_rule_corpus(Default::default(), builtins);
    };
    if loaded.sets_masking() {
        eprintln!(
            "Note: `masking:` in {uri} no longer does anything: reports print values as written and mask only a value that is a secret. You can delete it."
        );
    }
    let overrides = loaded.former_id_overrides().to_vec();
    let corpus = lexega_core::rules::build_v1_rule_corpus(loaded, builtins)?;
    for entry in &overrides {
        if builtins {
            eprintln!(
                "{} is now {}; the override in {} applies to it",
                entry.former_id, entry.canonical_id, uri
            );
        } else {
            eprintln!(
                "{} is now {}; the rule in {} is reported as {}",
                entry.former_id, entry.canonical_id, uri, entry.canonical_id
            );
        }
    }
    Ok(corpus)
}

/// Load a customer `--custom-rules` file as a classified v1 rule
/// corpus: the one rule-file schema, written as YAML (`.yaml`, `.yml`),
/// JSON (`.json`) or TOML (`.toml`) as the extension says. The returned
/// [`lexega_core::rules::LoadedRuleset`] carries both full rules and
/// partial overrides — built-in merging, partial-override resolution,
/// and `--no-builtin` handling happen at the CLI seam via [`rule_corpus`].
pub fn load_custom_rules(uri: &str) -> Result<lexega_core::rules::LoadedRuleset, String> {
    let parse = custom_rules_parser(uri)?;
    let content = resolve_uri(uri)
        .map_err(|e| format!("Failed to load custom rules from '{}': {}", uri, e))?;
    parse(&content).map_err(|e| format!("Failed to parse v1 rules from '{}': {}", uri, e))
}

/// The custom rules `rules` holds, read as [`load_custom_rules`] reads the
/// file `rules.uri` names.
pub fn parse_custom_rules(
    rules: &GoverningText,
) -> Result<lexega_core::rules::LoadedRuleset, String> {
    let parse = custom_rules_parser(&rules.uri)?;
    parse(&rules.text).map_err(|e| format!("Failed to parse v1 rules from '{}': {}", rules.uri, e))
}

/// A parser of a custom rules file's text.
type RulesParser =
    fn(&str) -> Result<lexega_core::rules::LoadedRuleset, lexega_core::rules::LoadError>;

/// How a custom rules file is parsed, by `uri`'s extension.
fn custom_rules_parser(uri: &str) -> Result<RulesParser, String> {
    use lexega_core::rules::{load_v1_rules, load_v1_rules_from_json, load_v1_rules_from_toml};

    let lower = uri.to_lowercase();
    if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        Ok(load_v1_rules)
    } else if lower.ends_with(".json") {
        Ok(|text| load_v1_rules_from_json(text.as_bytes()))
    } else if lower.ends_with(".toml") {
        Ok(load_v1_rules_from_toml)
    } else {
        Err("Custom rules file must have a .yaml, .yml, .json or .toml extension".to_string())
    }
}

/// A governing file ([`GoverningFile`]) as a run read it.
#[derive(Debug, Clone)]
pub struct GoverningText {
    /// The file as the command line names it: what messages call it, and
    /// what its format is read from.
    pub uri: String,
    /// The text the run is judged by.
    pub text: String,
    /// How the run's commit range changes the file; `None` for a run over
    /// no range, and for a file the range leaves as it is or neither of
    /// its commits has.
    pub change: Option<GoverningFileChange>,
}

/// Why a governing file could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoverningReadError {
    /// The file as given, a URI or a path neither commit of the range has,
    /// could not be read.
    Given(String),
    /// A commit of the range has something at the file's path that cannot
    /// be read as a file.
    AtCommit {
        path: String,
        commit: String,
        reason: String,
    },
}

impl std::fmt::Display for GoverningReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GoverningReadError::Given(reason) => f.write_str(reason),
            GoverningReadError::AtCommit {
                path,
                commit,
                reason,
            } => write!(f, "{path} cannot be read as {commit} has it: {reason}"),
        }
    }
}

impl std::error::Error for GoverningReadError {}

/// Read the governing file `uri` names. A run over `range` reads a file the
/// repository has at the range's base as the base has it, so a change is
/// not judged by terms it rewrites, and says how the range changes it. Any
/// other file is read as given, as a run of the base would read it: a URI,
/// a path outside the repository, and a path the base does not have, such
/// as a file the operator's pipeline writes or one the range adds.
pub fn read_governing_file(
    file: GoverningFile,
    uri: &str,
    range: Option<&super::git::CommitRange>,
) -> Result<GoverningText, GoverningReadError> {
    let read = read_as_the_base_has_it(uri, range)?;
    Ok(GoverningText {
        uri: uri.to_string(),
        text: read.text,
        change: read
            .change
            .map(|(path, change)| GoverningFileChange { file, path, change }),
    })
}

/// A file as the base of a range has it.
#[derive(Debug)]
pub struct ReadAtBase {
    pub text: String,
    /// The file's path in the repository, and what the range does to it.
    pub change: Option<(String, FileChange)>,
}

/// Read the file `uri` names as [`read_governing_file`] does.
pub fn read_as_the_base_has_it(
    uri: &str,
    range: Option<&super::git::CommitRange>,
) -> Result<ReadAtBase, GoverningReadError> {
    use super::git::{read_file_at_commit, FileAtCommitError};

    let given = || {
        resolve_uri(uri)
            .map(|text| ReadAtBase { text, change: None })
            .map_err(|e| GoverningReadError::Given(e.to_string()))
    };
    let Some(range) = range else {
        return given();
    };
    if is_cloud_uri(uri) || is_web_uri(uri) {
        return given();
    }
    // A range run is in a repository, whose root is the run's root.
    let Some(path) = ReportedPaths::new().path_from_root(Path::new(uri)) else {
        return given();
    };
    let at = |commit: &str| match read_file_at_commit(commit, &path) {
        Ok(text) => Ok(Some(text)),
        Err(FileAtCommitError::Absent(_)) => Ok(None),
        Err(FileAtCommitError::Unreadable(reason)) => Err(GoverningReadError::AtCommit {
            path: path.clone(),
            commit: commit.to_string(),
            reason: reason.to_string(),
        }),
    };
    let changed = |change| Some((path.clone(), change));
    // Something at the head that is not a readable file is not the base's
    // version, and is a file the range adds where the base has none.
    let head = at(&range.head);
    match at(&range.base)? {
        Some(base) => {
            let change = match head {
                Ok(Some(head)) if head == base => None,
                Ok(Some(_)) | Err(_) => changed(FileChange::Modified),
                Ok(None) => changed(FileChange::Removed),
            };
            Ok(ReadAtBase { text: base, change })
        }
        None => {
            let change = match head {
                Ok(Some(_)) | Err(_) => changed(FileChange::Added),
                Ok(None) => None,
            };
            given().map(|given| ReadAtBase { change, ..given })
        }
    }
}

/// The files that govern a run, as it is judged by them.
#[derive(Debug, Default)]
pub struct GoverningFiles {
    pub policy: Option<GoverningText>,
    pub exceptions: Option<GoverningText>,
    pub custom_rules: Option<GoverningText>,
    /// How the run's commit range changes the files named, in that order.
    pub changes: Vec<GoverningFileChange>,
}

/// Read the files `policy`, `exceptions` and `custom_rules` name, each as
/// [`read_governing_file`] reads it, or exit with code 1 saying why one
/// could not be read.
pub fn read_governing_files_or_exit(
    policy: Option<&str>,
    exceptions: Option<&str>,
    custom_rules: Option<&str>,
    range: Option<&super::git::CommitRange>,
) -> GoverningFiles {
    let read = |file: GoverningFile, uri: Option<&str>| {
        uri.map(|uri| read_governing_file_or_exit(file, uri, range))
    };
    let policy = read(GoverningFile::Policy, policy);
    let exceptions = read(GoverningFile::Exceptions, exceptions);
    let custom_rules = read(GoverningFile::CustomRules, custom_rules);
    let changes = [&policy, &exceptions, &custom_rules]
        .into_iter()
        .flatten()
        .filter_map(|read| read.change.clone())
        .collect();
    GoverningFiles {
        policy,
        exceptions,
        custom_rules,
        changes,
    }
}

/// [`read_governing_file`], or exit with code 1 saying why the file could
/// not be read.
fn read_governing_file_or_exit(
    file: GoverningFile,
    uri: &str,
    range: Option<&super::git::CommitRange>,
) -> GoverningText {
    read_governing_file(file, uri, range).unwrap_or_else(|e| {
        match file {
            GoverningFile::Policy => eprintln!("Error reading policy file '{}': {}", uri, e),
            GoverningFile::Exceptions => {
                eprintln!("Error reading exceptions file '{}': {}", uri, e)
            }
            GoverningFile::CustomRules => eprintln!(
                "Error loading custom rules from '{uri}': Failed to load custom rules from '{uri}': {e}"
            ),
        }
        std::process::exit(1);
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_new_write_never_replaces_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("day/record.json");
        let uri = path.to_str().unwrap();
        assert_eq!(write_new_uri(uri, "first").unwrap(), NewObject::Written);
        assert_eq!(
            write_new_uri(uri, "second").unwrap(),
            NewObject::AlreadyThere
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");
        assert!(write_new_uri("https://example.com/x", "x").is_err());
    }
    use super::*;

    /// One table, declared with a quoted mixed-case name.
    const QUOTED_NAME_CATALOG: &str = r#"{"schema_version": 2, "generated_at": "2026-01-01T00:00:00Z", "source": "test", "databases": [{"name": "ANALYTICS", "schemas": [{"name": "PUBLIC", "tables": [{"name": {"name": "MyTable", "case_sensitive": true}, "kind": "Table", "columns_in_order": true, "columns": [{"name": "ID", "data_type": "NUMBER", "nullable": false}]}]}]}]}"#;

    fn catalog_file() -> (tempfile::TempDir, String) {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("catalog.json");
        fs::write(&path, QUOTED_NAME_CATALOG).expect("write catalog");
        let uri = path.to_str().expect("utf-8 path").to_string();
        (dir, uri)
    }

    /// Every tag on every column of `index`'s catalog.
    fn column_tags(index: &CatalogIndex) -> Vec<String> {
        index
            .snapshot()
            .databases
            .iter()
            .flat_map(|database| &database.schemas)
            .flat_map(|schema| &schema.tables)
            .flat_map(|table| &table.columns)
            .flat_map(|column| column.tags.iter().map(|tag| tag.tag_name.clone()))
            .collect()
    }

    #[test]
    fn every_dialects_index_shares_the_catalog_as_read() {
        let (_dir, uri) = catalog_file();
        let snowflake = resolve_dialect("snowflake");
        let mut catalogs =
            SessionCatalogs::load(&uri, None, &[], &snowflake).expect("catalog loads");
        let loaded = Arc::clone(catalogs.current().expect("loaded index"));

        catalogs.select(&resolve_dialect("databricks"));
        let databricks = Arc::clone(catalogs.current().expect("databricks index"));
        assert!(!Arc::ptr_eq(&loaded, &databricks));
        assert!(std::ptr::eq(loaded.snapshot(), databricks.snapshot()));

        catalogs.select(&snowflake);
        assert!(Arc::ptr_eq(
            &loaded,
            catalogs.current().expect("loaded index")
        ));
    }

    #[test]
    fn column_tags_are_matched_as_each_indexs_dialect_reads_names() {
        let (_dir, uri) = catalog_file();
        let overlay = [ColumnTagOverlay {
            full_ref: "analytics.public.mytable".to_string(),
            column: "id".to_string(),
            tag_names: vec!["pii".to_string()],
        }];
        // A tag lands where the dialect's index finds the table: Databricks
        // finds `mytable` as the catalog's `"MyTable"`, PostgreSQL does not.
        let postgresql = resolve_dialect("postgresql");
        let databricks = resolve_dialect("databricks");
        let mut catalogs =
            SessionCatalogs::load(&uri, None, &overlay, &postgresql).expect("catalog loads");
        for (dialect, found) in [
            (&postgresql, false),
            (&databricks, true),
            (&postgresql, false),
        ] {
            catalogs.select(dialect);
            let index = catalogs.current().expect("index");
            let _scope = lexega_core::Engine::recognition().apply_dialect(dialect);
            assert_eq!(
                index
                    .get_table_by_name("analytics", "public", "mytable")
                    .is_some(),
                found
            );
            let expected: &[&str] = if found { &["pii"] } else { &[] };
            assert_eq!(column_tags(index), expected);
        }
    }

    #[test]
    fn a_column_tag_is_matched_to_a_case_sensitive_name_as_the_index_finds_it() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("catalog.json");
        fs::write(&path, QUOTED_NAME_CATALOG.replace("MyTable", "MYTABLE")).expect("write catalog");
        let uri = path.to_str().expect("utf-8 path");
        let overlay = [ColumnTagOverlay {
            full_ref: "analytics.public.MYTABLE".to_string(),
            column: "id".to_string(),
            tag_names: vec!["pii".to_string()],
        }];
        for name in [
            "snowflake",
            "postgresql",
            "databricks",
            "mysql",
            "bigquery",
            "mssql",
        ] {
            let dialect = resolve_dialect(name);
            let catalogs =
                SessionCatalogs::load(uri, None, &overlay, &dialect).expect("catalog loads");
            let index = catalogs.current().expect("index");
            let _scope = lexega_core::Engine::recognition().apply_dialect(&dialect);
            assert!(
                index
                    .get_table_by_name("analytics", "public", "MYTABLE")
                    .is_some(),
                "{name}"
            );
            assert_eq!(column_tags(index), ["pii"], "{name}");
        }
    }

    #[test]
    fn with_column_tags_the_loaded_index_shares_the_sessions_catalog() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("catalog.json");
        fs::write(&path, QUOTED_NAME_CATALOG.replace("MyTable", "MYTABLE")).expect("write catalog");
        let uri = path.to_str().expect("utf-8 path");
        let overlay = [ColumnTagOverlay {
            full_ref: "analytics.public.mytable".to_string(),
            column: "id".to_string(),
            tag_names: vec!["pii".to_string()],
        }];
        let catalogs = SessionCatalogs::load(uri, None, &overlay, &resolve_dialect("snowflake"))
            .expect("catalog loads");
        let loaded = catalogs.current().expect("loaded index");
        assert_eq!(column_tags(loaded), ["pii"]);
        let CatalogSource::Snapshot { snapshot, .. } = &catalogs.source else {
            panic!("a catalog read from a file is a snapshot");
        };
        assert!(std::ptr::eq(&**snapshot, loaded.snapshot()));
    }

    #[test]
    fn another_dialects_index_holds_only_the_tags_it_matches() {
        let (_dir, uri) = catalog_file();
        // Databricks reads `"mytable"` as the catalog's `"MyTable"`;
        // Snowflake does not.
        let overlay = [ColumnTagOverlay {
            full_ref: "analytics.public.\"mytable\"".to_string(),
            column: "id".to_string(),
            tag_names: vec!["pii".to_string()],
        }];
        let databricks = resolve_dialect("databricks");
        let mut catalogs =
            SessionCatalogs::load(&uri, None, &overlay, &databricks).expect("catalog loads");
        assert_eq!(
            column_tags(catalogs.current().expect("loaded index")),
            ["pii"]
        );

        catalogs.select(&resolve_dialect("snowflake"));
        assert!(column_tags(catalogs.current().expect("snowflake index")).is_empty());

        catalogs.select(&databricks);
        assert_eq!(
            column_tags(catalogs.current().expect("loaded index")),
            ["pii"]
        );
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;

    #[test]
    fn this_machine_is_localhost_or_a_loopback_address() {
        for url in [
            "http://localhost:8080/mcp",
            "http://LOCALHOST/",
            "http://127.0.0.1/",
            "http://127.9.9.9:1/x",
            "http://[::1]:9000/mcp",
        ] {
            assert!(is_this_machine(url), "{url}");
        }
        for url in [
            "https://example.com/",
            "http://127.0.0.1.example.com/",
            "http://localhost.example.com/",
            "http://10.0.0.1/",
            "not a url",
        ] {
            assert!(!is_this_machine(url), "{url}");
        }
    }

    #[test]
    fn this_machine_is_reached_directly_whatever_the_proxy() {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            (&stream)
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        // A proxy that notes each connection and closes it.
        let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxied = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&proxied);
        std::thread::spawn(move || {
            for stream in proxy_listener.incoming() {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });
        let proxy = ureq::Proxy::new(&format!("http://127.0.0.1:{proxy_port}")).unwrap();
        let client = HttpClient::with_proxy(Some(proxy));
        let get = |url: &str| {
            client.send(&HttpRequest {
                method: HttpMethod::Get,
                url,
                headers: &[],
                body: None,
                timeout: Some(std::time::Duration::from_secs(10)),
                body_limit: None,
            })
        };
        let local = get(&format!("http://127.0.0.1:{port}/")).expect("reached directly");
        assert_eq!(local.read_body().unwrap(), b"ok");
        assert_eq!(proxied.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(get("http://lexega.invalid/").is_err());
        assert_eq!(
            proxied.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "another host goes through the proxy"
        );
    }
}
