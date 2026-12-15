// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A dbt project's connection profile, read as dbt reads `profiles.yml`:
//! the target a run connects with, the keys of it dbt's `target` holds, and
//! the database and schema its connection opens in. A value holding a
//! template is rendered by the [`ProfileRenderer`] the caller supplies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// What a [`ProfileRenderer`] makes of a value holding a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedValue {
    /// The text it renders to.
    Text(String),
    /// Its render rests on a value the run does not know.
    NotKnown,
    /// It does not render, for the reason given.
    NotRendered(String),
}

/// Renders the values of `profiles.yml` that hold a template, as dbt
/// renders a profile's values.
pub trait ProfileRenderer {
    /// `text`, a value holding a template, rendered.
    fn render(&mut self, text: &str) -> RenderedValue;
}

/// A value of the selected target, under the connection key it stands for,
/// as dbt renders it.
#[derive(Debug, Clone, PartialEq)]
pub enum ProfileValue {
    /// The value dbt reads: a string as it renders, any other value as the
    /// target gives it.
    Known(serde_yaml_ng::Value),
    /// A value the run does not know: its render rests on one or does not
    /// render, or the key is given under two of its names, which dbt
    /// refuses.
    NotKnown,
}

impl ProfileValue {
    /// The text it holds, where the run knows it.
    pub fn known_text(&self) -> Option<&str> {
        match self {
            ProfileValue::Known(serde_yaml_ng::Value::String(text)) => Some(text),
            ProfileValue::Known(_) | ProfileValue::NotKnown => None,
        }
    }
}

/// Why a profile's target could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// No `profiles.yml` is where dbt looks for one
    /// ([`super::profiles_file`]).
    NotLocated,
    /// The `dbt_project.yml` naming the profile could not be read.
    ProjectUnreadable(String),
    /// The `dbt_project.yml` naming the profile does not parse.
    ProjectDoesNotParse(String),
    /// No file is at the path.
    NotFound(PathBuf),
    /// The file could not be read.
    Unreadable(String),
    /// The file does not parse.
    DoesNotParse(String),
    /// The file holds no profile of the name.
    NoProfile(String),
    /// The profile has no `outputs:`.
    NoOutputs(String),
    /// The profile's `outputs:` hold no target of the name.
    NoTarget { profile: String, target: String },
    /// The profile's `target:` does not render, for the reason given where
    /// the renderer gave one.
    TargetNotRendered {
        profile: String,
        why: Option<String>,
    },
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProfileError::NotLocated => {
                f.write_str("Could not determine home directory for profiles.yml")
            }
            ProfileError::ProjectUnreadable(error) => {
                write!(f, "Failed to read dbt_project.yml: {error}")
            }
            ProfileError::ProjectDoesNotParse(error) => {
                write!(f, "Failed to parse dbt_project.yml: {error}")
            }
            ProfileError::NotFound(path) => {
                write!(f, "profiles.yml not found at {}", path.display())
            }
            ProfileError::Unreadable(error) => write!(f, "Failed to read profiles.yml: {error}"),
            ProfileError::DoesNotParse(error) => write!(f, "Failed to parse profiles.yml: {error}"),
            ProfileError::NoProfile(profile) => {
                write!(f, "Profile '{profile}' not found in profiles.yml")
            }
            ProfileError::NoOutputs(profile) => {
                write!(f, "No 'outputs' section in profile '{profile}'")
            }
            ProfileError::NoTarget { profile, target } => {
                write!(f, "Target '{target}' not found in profile '{profile}'")
            }
            ProfileError::TargetNotRendered { profile, why } => {
                write!(f, "The target of profile '{profile}' does not render")?;
                match why {
                    Some(why) => write!(f, ": {why}"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for ProfileError {}

/// A `profiles.yml`, read as dbt reads it.
#[derive(Debug, Clone)]
pub struct ProfilesFile {
    profiles: serde_yaml_ng::Value,
}

impl ProfilesFile {
    /// The file at `path`.
    pub fn read(path: &Path) -> Result<Self, ProfileError> {
        if !path.exists() {
            return Err(ProfileError::NotFound(path.to_path_buf()));
        }
        let content = std::fs::read_to_string(path)
            .map_err(|error| ProfileError::Unreadable(error.to_string()))?;
        Self::parse(&content)
    }

    /// The file whose text is `content`.
    pub fn parse(content: &str) -> Result<Self, ProfileError> {
        let profiles = super::load_yaml_value(content)
            .map_err(|error| ProfileError::DoesNotParse(error.to_string()))?;
        Ok(Self { profiles })
    }

    /// Its profile `name`.
    pub fn profile(&self, name: &str) -> Result<Profile<'_>, ProfileError> {
        self.profiles
            .get(name)
            .map(|entry| Profile {
                name: name.to_string(),
                entry,
            })
            .ok_or_else(|| ProfileError::NoProfile(name.to_string()))
    }
}

/// A profile of a [`ProfilesFile`].
#[derive(Debug, Clone)]
pub struct Profile<'f> {
    name: String,
    entry: &'f serde_yaml_ng::Value,
}

impl Profile<'_> {
    /// The target the profile selects where the run names none: its
    /// `target:`, rendered by `renderer`; `dev` where it gives none, or a
    /// value that is not text.
    pub fn default_target(
        &self,
        renderer: &mut impl ProfileRenderer,
    ) -> Result<String, ProfileError> {
        let Some(target) = self.entry.get("target") else {
            return Ok("dev".to_string());
        };
        let not_rendered = |why| ProfileError::TargetNotRendered {
            profile: self.name.clone(),
            why,
        };
        match rendered(renderer, target) {
            Ok(ProfileValue::Known(serde_yaml_ng::Value::String(name))) => Ok(name),
            Ok(ProfileValue::Known(_)) => Ok("dev".to_string()),
            Ok(ProfileValue::NotKnown) => Err(not_rendered(None)),
            Err(why) => Err(not_rendered(Some(why))),
        }
    }

    /// Its target `target`: the keys of it dbt's `target` holds, each under
    /// the connection key it stands for under the adapter its `type:` names
    /// and rendered by `renderer`; a key given under two of its names is
    /// not known. Its other keys (a password, a token) are neither read nor
    /// rendered.
    pub fn target(
        &self,
        target: &str,
        renderer: &mut impl ProfileRenderer,
    ) -> Result<ProfileTarget, ProfileError> {
        let outputs = self
            .entry
            .get("outputs")
            .ok_or_else(|| ProfileError::NoOutputs(self.name.clone()))?;
        let entry = outputs.get(target).ok_or_else(|| ProfileError::NoTarget {
            profile: self.name.clone(),
            target: target.to_string(),
        })?;
        let empty = serde_yaml_ng::Mapping::new();
        let written = entry.as_mapping().unwrap_or(&empty);

        let mut keys = BTreeMap::new();
        let mut not_rendered = Vec::new();
        let mut read = |key: &str, value: &serde_yaml_ng::Value| {
            rendered(renderer, value).unwrap_or_else(|why| {
                not_rendered.push(NotRendered {
                    profile: self.name.clone(),
                    target: target.to_string(),
                    key: key.to_string(),
                    why,
                });
                ProfileValue::NotKnown
            })
        };
        if let Some(value) = written.get("type") {
            keys.insert("type".to_string(), read("type", value));
        }
        let adapter_type = keys
            .get("type")
            .and_then(ProfileValue::known_text)
            .map(str::to_string);
        for (name, value) in written {
            let Some(key) = name
                .as_str()
                .filter(|name| *name != "type")
                .and_then(|name| target_key(adapter_type.as_deref().unwrap_or(""), name))
            else {
                continue;
            };
            let value = if keys.contains_key(key) {
                ProfileValue::NotKnown
            } else {
                read(key, value)
            };
            keys.insert(key.to_string(), value);
        }
        Ok(ProfileTarget {
            profile: self.name.clone(),
            target: target.to_string(),
            adapter_type,
            keys,
            not_rendered,
        })
    }
}

/// `value`, a value of a profile, as dbt renders it: a string holding a
/// template through `renderer`, any other value as it is; why it does not
/// render where it does not.
fn rendered(
    renderer: &mut impl ProfileRenderer,
    value: &serde_yaml_ng::Value,
) -> Result<ProfileValue, String> {
    match value {
        serde_yaml_ng::Value::String(text) if super::has_jinja_syntax(text) => {
            match renderer.render(text) {
                RenderedValue::Text(text) => {
                    Ok(ProfileValue::Known(serde_yaml_ng::Value::String(text)))
                }
                RenderedValue::NotKnown => Ok(ProfileValue::NotKnown),
                RenderedValue::NotRendered(why) => Err(why),
            }
        }
        serde_yaml_ng::Value::Null
        | serde_yaml_ng::Value::Bool(_)
        | serde_yaml_ng::Value::Number(_)
        | serde_yaml_ng::Value::String(_)
        | serde_yaml_ng::Value::Sequence(_)
        | serde_yaml_ng::Value::Mapping(_)
        | serde_yaml_ng::Value::Tagged(_) => Ok(ProfileValue::Known(value.clone())),
    }
}

/// A key of a target whose value does not render. dbt stops on it; a run
/// says so and reads the value as one it does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRendered {
    pub profile: String,
    pub target: String,
    /// The connection key the value is under.
    pub key: String,
    pub why: String,
}

impl std::fmt::Display for NotRendered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "dbt profile '{}', target '{}': `{}` does not render: {}",
            self.profile, self.target, self.key, self.why
        )
    }
}

/// A target of a profile, as [`Profile::target`] reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileTarget {
    pub profile: String,
    pub target: String,
    /// The adapter its `type:` names, where the run knows it.
    pub adapter_type: Option<String>,
    /// Its keys dbt's `target` holds, by connection key.
    pub keys: BTreeMap<String, ProfileValue>,
    /// Each of its keys whose value does not render.
    pub not_rendered: Vec<NotRendered>,
}

/// A connection key [`ProfileTarget::session_namespace`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceKey {
    /// `type`: whether the connection opens in the database and schema.
    Adapter,
    /// The database.
    Database,
    /// The schema.
    Schema,
}

impl NamespaceKey {
    /// The key `key` is, where it is one.
    fn of(key: &str) -> Option<Self> {
        match key {
            "type" => Some(NamespaceKey::Adapter),
            "database" => Some(NamespaceKey::Database),
            "schema" => Some(NamespaceKey::Schema),
            _ => None,
        }
    }
}

impl ProfileTarget {
    /// The text of its key `key`, where the run knows it.
    pub fn known_text(&self, key: &str) -> Option<&str> {
        self.keys.get(key).and_then(ProfileValue::known_text)
    }

    /// The database and schema a connection with it opens in
    /// ([`session_namespace`]).
    pub fn session_namespace(&self) -> (Option<String>, Option<String>) {
        session_namespace(
            self.adapter_type.as_deref(),
            self.known_text("database"),
            self.known_text("schema"),
        )
    }

    /// The keys [`Self::session_namespace`] reads whose value does not
    /// render, each with which it is.
    pub fn namespace_not_rendered(&self) -> impl Iterator<Item = (NamespaceKey, &NotRendered)> {
        self.not_rendered
            .iter()
            .filter_map(|refused| Some((NamespaceKey::of(&refused.key)?, refused)))
    }
}

/// The `profile:` a `dbt_project.yml`, `project_file`, names; `None` where
/// it names none.
pub fn project_profile(project_file: &str) -> Result<Option<String>, serde_yaml_ng::Error> {
    #[derive(Deserialize)]
    struct ProfileKey {
        #[serde(default)]
        profile: Option<String>,
    }
    super::load_yaml_text::<ProfileKey>(project_file).map(|key| key.profile)
}

/// The target a run of the dbt project at `root` connects with: the profile
/// its `dbt_project.yml` names, in the `profiles.yml` dbt reads for it
/// ([`super::profiles_file`]), under the profile's own target, its values
/// rendered by `renderer`. `None` where the project names no profile.
pub fn project_target(
    root: &Path,
    renderer: &mut impl ProfileRenderer,
) -> Result<Option<ProfileTarget>, ProfileError> {
    let project_file = std::fs::read_to_string(root.join(super::PROJECT_FILE))
        .map_err(|error| ProfileError::ProjectUnreadable(error.to_string()))?;
    let Some(name) = project_profile(&project_file)
        .map_err(|error| ProfileError::ProjectDoesNotParse(error.to_string()))?
    else {
        return Ok(None);
    };
    let path = super::profiles_file(Some(root)).ok_or(ProfileError::NotLocated)?;
    let file = ProfilesFile::read(&path)?;
    let profile = file.profile(&name)?;
    let target = profile.default_target(renderer)?;
    profile.target(&target, renderer).map(Some)
}

/// Whether a connection of the adapter `adapter_type` opens in its target's
/// database and schema, so a table named without them is one of those:
/// dbt-snowflake's and dbt-databricks' do.
pub fn opens_in_target_namespace(adapter_type: &str) -> bool {
    ["snowflake", "databricks"]
        .iter()
        .any(|adapter| adapter.eq_ignore_ascii_case(adapter_type))
}

/// The dialect, by the name `--dialect` takes, that the SQL of a dbt project
/// whose profile's target is of the adapter `adapter_type` is written in:
/// dbt-snowflake, dbt-databricks and dbt-spark (`databricks`), dbt-bigquery,
/// dbt-postgres (`postgresql`), dbt-redshift, dbt-sqlserver, dbt-fabric and
/// dbt-synapse (`mssql`), and dbt-mysql's `mysql` and `mysql5`. `None` for an
/// adapter no dialect reads, such as `duckdb` or `trino`.
pub fn adapter_dialect(adapter_type: &str) -> Option<&'static str> {
    const DIALECTS: [(&str, &str); 11] = [
        ("snowflake", "snowflake"),
        ("databricks", "databricks"),
        ("spark", "databricks"),
        ("bigquery", "bigquery"),
        ("postgres", "postgresql"),
        ("redshift", "redshift"),
        ("sqlserver", "mssql"),
        ("fabric", "mssql"),
        ("synapse", "mssql"),
        ("mysql", "mysql"),
        ("mysql5", "mysql"),
    ];
    DIALECTS
        .iter()
        .find(|(adapter, _)| adapter.eq_ignore_ascii_case(adapter_type))
        .map(|(_, dialect)| *dialect)
}

/// The dialect the SQL of a dbt project is read in: the one the run gives,
/// else that of its profile's adapter, else the default.
#[derive(Debug, Clone)]
pub enum ProjectReading {
    /// The run gives the dialect: the adapter's own, or the adapter's is not
    /// known.
    Given(crate::dialect::DialectRef),
    /// The run gives a dialect other than the one the adapter's SQL is
    /// written in.
    GivenOverAdapter {
        given: crate::dialect::DialectRef,
        adapter: String,
        written_in: crate::dialect::DialectRef,
    },
    /// The run gives none: the dialect of the profile's adapter.
    Adapter {
        adapter: String,
        dialect: crate::dialect::DialectRef,
    },
    /// The run gives none and no dialect is known for the project: its
    /// adapter is one no dialect reads, or (`None`) no profile gives one.
    /// The project is read in the default dialect.
    NotKnown { adapter: Option<String> },
}

impl ProjectReading {
    /// The reading of a project whose profile's adapter is `adapter`, the
    /// run giving `given`.
    pub fn new(given: Option<&crate::dialect::DialectRef>, adapter: Option<&str>) -> Self {
        let written_in = adapter
            .and_then(adapter_dialect)
            .and_then(crate::dialect::dialect_from_name);
        match (given, adapter, written_in) {
            (Some(given), Some(adapter), Some(written_in)) if given.name() != written_in.name() => {
                ProjectReading::GivenOverAdapter {
                    given: given.clone(),
                    adapter: adapter.to_string(),
                    written_in,
                }
            }
            (Some(given), _, _) => ProjectReading::Given(given.clone()),
            (None, Some(adapter), Some(dialect)) => ProjectReading::Adapter {
                adapter: adapter.to_string(),
                dialect,
            },
            (None, adapter, None) => ProjectReading::NotKnown {
                adapter: adapter.map(str::to_string),
            },
            (None, None, Some(_)) => ProjectReading::NotKnown { adapter: None },
        }
    }

    /// The dialect the project is read in; `None`: the default.
    pub fn dialect(&self) -> Option<crate::dialect::DialectRef> {
        match self {
            ProjectReading::Given(dialect)
            | ProjectReading::GivenOverAdapter { given: dialect, .. }
            | ProjectReading::Adapter { dialect, .. } => Some(dialect.clone()),
            ProjectReading::NotKnown { .. } => None,
        }
    }
}

/// The database and schema a table named without them is one of under a
/// target of the adapter `adapter_type` naming `database` and `schema`:
/// those, where the adapter's connection opens there
/// ([`opens_in_target_namespace`]); none otherwise.
pub fn session_namespace(
    adapter_type: Option<&str>,
    database: Option<&str>,
    schema: Option<&str>,
) -> (Option<String>, Option<String>) {
    if adapter_type.is_some_and(opens_in_target_namespace) {
        (database.map(str::to_string), schema.map(str::to_string))
    } else {
        (None, None)
    }
}

/// The type an adapter's credentials class declares a connection key as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Text,
    Int,
    Bool,
    /// A value dbt converts or rewrites from what the profile writes (an
    /// enum, a list, a mapping), so not known.
    Converted,
}

/// What a connection key dbt-postgres 1.8.0 declares holds where the
/// profile does not write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwritten {
    /// dbt does not load the profile.
    Required,
    Null,
    Text(&'static str),
    Int(i64),
}

/// `PostgresCredentials._connection_keys()`, in its order, with each
/// key's type and value where the profile does not write it
/// (dbt-postgres 1.8.0, `dbt/adapters/postgres/connections.py:21-65`).
pub const POSTGRES_CONNECTION_KEYS: &[(&str, KeyType, Unwritten)] = &[
    ("host", KeyType::Text, Unwritten::Required),
    ("port", KeyType::Int, Unwritten::Required),
    ("user", KeyType::Text, Unwritten::Required),
    ("database", KeyType::Text, Unwritten::Required),
    ("schema", KeyType::Text, Unwritten::Required),
    ("connect_timeout", KeyType::Int, Unwritten::Int(10)),
    ("role", KeyType::Text, Unwritten::Null),
    ("search_path", KeyType::Text, Unwritten::Null),
    ("keepalives_idle", KeyType::Int, Unwritten::Int(0)),
    ("sslmode", KeyType::Text, Unwritten::Null),
    ("sslcert", KeyType::Text, Unwritten::Null),
    ("sslkey", KeyType::Text, Unwritten::Null),
    ("sslrootcert", KeyType::Text, Unwritten::Null),
    ("application_name", KeyType::Text, Unwritten::Text("dbt")),
    ("retries", KeyType::Int, Unwritten::Int(1)),
];

/// `PostgresCredentials._ALIASES` (dbt-postgres 1.8.0,
/// `dbt/adapters/postgres/connections.py:38`): an alias and the name it
/// stands for.
const POSTGRES_ALIASES: &[(&str, &str)] = &[("dbname", "database"), ("pass", "password")];

/// The key `key`, as a `profiles.yml` target writes it, stands for under the
/// adapter `adapter_type`: the name an alias of the adapter's credentials
/// class gives, else `key`; `None` where dbt's `target` holds no member for
/// it (a password, a private key, a token, a key the class does not
/// declare). The target holds `type` and `threads` under every adapter, and
/// under an adapter no table here states, the database and schema.
pub fn target_key<'a>(adapter_type: &str, key: &'a str) -> Option<&'a str> {
    if matches!(key, "type" | "threads") {
        return Some(key);
    }
    if adapter_type == "postgres" {
        let key = POSTGRES_ALIASES
            .iter()
            .find(|(alias, _)| *alias == key)
            .map_or(key, |&(_, canonical)| canonical);
        return POSTGRES_CONNECTION_KEYS
            .iter()
            .any(|&(name, _, _)| name == key)
            .then_some(key);
    }
    match adapter_credentials(adapter_type) {
        Some(credentials) => {
            let key = credentials.canonical(key);
            credentials
                .connection_keys
                .iter()
                .any(|&(name, _)| credentials.canonical(name) == key)
                .then_some(key)
        }
        None => matches!(key, "database" | "schema").then_some(key),
    }
}

/// The keys an adapter's credentials class puts in dbt's `target`.
#[derive(Debug)]
pub struct AdapterCredentials {
    /// The profile's `type:`.
    pub adapter: &'static str,
    /// `_connection_keys()`, in its order, with each key's declared type.
    pub connection_keys: &'static [(&'static str, KeyType)],
    /// `_ALIASES`, in its order: an alias and the name it stands for.
    pub aliases: &'static [(&'static str, &'static str)],
}

impl AdapterCredentials {
    /// The name `key` stands for, where it is an alias.
    pub fn canonical<'a>(&self, key: &'a str) -> &'a str {
        self.aliases
            .iter()
            .find(|(alias, _)| *alias == key)
            .map_or(key, |&(_, canonical)| canonical)
    }
}

/// The credentials of the adapter `adapter_type`, where it is one other than
/// postgres that `ADAPTER_CREDENTIALS` states.
pub fn adapter_credentials(adapter_type: &str) -> Option<&'static AdapterCredentials> {
    ADAPTER_CREDENTIALS
        .iter()
        .find(|credentials| credentials.adapter == adapter_type)
}

/// The credentials of the adapters other than postgres whose target a
/// profile is read for (dbt-snowflake, dbt-bigquery, dbt-redshift,
/// dbt-databricks and dbt-sqlserver 1.8.0). No key here holds a password, a
/// private key, a token or a client secret: dbt's `target` leaves them out.
const ADAPTER_CREDENTIALS: &[AdapterCredentials] = &[
    // `SnowflakeCredentials` (`dbt/adapters/snowflake/connections.py:71-142`)
    AdapterCredentials {
        adapter: "snowflake",
        connection_keys: &[
            ("account", KeyType::Text),
            ("user", KeyType::Text),
            ("database", KeyType::Text),
            ("warehouse", KeyType::Text),
            ("role", KeyType::Text),
            ("schema", KeyType::Text),
            ("authenticator", KeyType::Text),
            ("oauth_client_id", KeyType::Text),
            ("query_tag", KeyType::Text),
            ("client_session_keep_alive", KeyType::Bool),
            ("host", KeyType::Text),
            ("port", KeyType::Int),
            ("proxy_host", KeyType::Text),
            ("proxy_port", KeyType::Int),
            ("protocol", KeyType::Text),
            ("connect_retries", KeyType::Int),
            ("connect_timeout", KeyType::Int),
            ("retry_on_database_errors", KeyType::Bool),
            ("retry_all", KeyType::Bool),
            ("insecure_mode", KeyType::Bool),
            ("reuse_connections", KeyType::Bool),
        ],
        aliases: &[],
    },
    // `BigQueryCredentials` (`dbt/adapters/bigquery/connections.py:110-206`)
    AdapterCredentials {
        adapter: "bigquery",
        connection_keys: &[
            ("method", KeyType::Converted),
            ("database", KeyType::Text),
            ("execution_project", KeyType::Text),
            ("schema", KeyType::Text),
            ("location", KeyType::Text),
            ("priority", KeyType::Converted),
            ("maximum_bytes_billed", KeyType::Int),
            ("impersonate_service_account", KeyType::Text),
            ("job_retry_deadline_seconds", KeyType::Int),
            ("job_retries", KeyType::Int),
            ("job_creation_timeout_seconds", KeyType::Int),
            ("job_execution_timeout_seconds", KeyType::Int),
            ("timeout_seconds", KeyType::Int),
            ("client_id", KeyType::Text),
            ("token_uri", KeyType::Text),
            ("dataproc_region", KeyType::Text),
            ("dataproc_cluster_name", KeyType::Text),
            ("gcs_bucket", KeyType::Text),
            ("dataproc_batch", KeyType::Converted),
        ],
        aliases: &[
            ("project", "database"),
            ("dataset", "schema"),
            ("target_project", "target_database"),
            ("target_dataset", "target_schema"),
            ("retries", "job_retries"),
            ("timeout_seconds", "job_execution_timeout_seconds"),
        ],
    },
    // `RedshiftCredentials` (`dbt/adapters/redshift/connections.py:103-153`)
    AdapterCredentials {
        adapter: "redshift",
        connection_keys: &[
            ("host", KeyType::Text),
            ("user", KeyType::Text),
            ("port", KeyType::Int),
            ("database", KeyType::Text),
            ("method", KeyType::Text),
            ("cluster_id", KeyType::Text),
            ("iam_profile", KeyType::Text),
            ("schema", KeyType::Text),
            ("sslmode", KeyType::Converted),
            ("region", KeyType::Text),
            ("autocreate", KeyType::Bool),
            ("db_groups", KeyType::Converted),
            ("ra3_node", KeyType::Bool),
            ("connect_timeout", KeyType::Int),
            ("role", KeyType::Text),
            ("retries", KeyType::Int),
            ("autocommit", KeyType::Bool),
        ],
        aliases: &[("dbname", "database"), ("pass", "password")],
    },
    // `DatabricksCredentials` (`dbt/adapters/databricks/credentials.py:45-74`,
    // `:213-229`, its keys with aliases)
    AdapterCredentials {
        adapter: "databricks",
        connection_keys: &[
            ("host", KeyType::Text),
            ("http_path", KeyType::Text),
            ("database", KeyType::Text),
            ("schema", KeyType::Text),
            ("session_properties", KeyType::Converted),
        ],
        aliases: &[
            ("catalog", "database"),
            ("target_catalog", "target_database"),
        ],
    },
    // `SQLServerCredentials` over dbt-fabric 1.8.0's `FabricCredentials`
    // (`dbt/adapters/sqlserver/sqlserver_credentials.py:8-22`,
    // `dbt/adapters/fabric/fabric_credentials.py:8-70`); listing its keys
    // rewrites `authentication`
    AdapterCredentials {
        adapter: "sqlserver",
        connection_keys: &[
            ("server", KeyType::Text),
            ("database", KeyType::Text),
            ("schema", KeyType::Text),
            ("UID", KeyType::Text),
            ("client_id", KeyType::Text),
            ("authentication", KeyType::Converted),
            ("encrypt", KeyType::Bool),
            ("trust_cert", KeyType::Bool),
            ("retries", KeyType::Int),
            ("login_timeout", KeyType::Int),
            ("query_timeout", KeyType::Int),
            ("port", KeyType::Int),
        ],
        aliases: &[
            ("user", "UID"),
            ("username", "UID"),
            ("pass", "PWD"),
            ("password", "PWD"),
            ("server", "host"),
            ("trusted_connection", "windows_login"),
            ("auth", "authentication"),
            ("app_id", "client_id"),
            ("app_secret", "client_secret"),
            ("TrustServerCertificate", "trust_cert"),
            ("schema_auth", "schema_authorization"),
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Renders nothing, as a build that renders no template does.
    struct NoTemplates;

    impl ProfileRenderer for NoTemplates {
        fn render(&mut self, _text: &str) -> RenderedValue {
            RenderedValue::NotRendered("not rendered here".to_string())
        }
    }

    // A Databricks target's `catalog` is its database, and its connection
    // opens there; a Postgres target's does not.
    #[test]
    fn a_databricks_target_opens_in_its_catalog_and_schema_and_a_postgres_one_does_not() {
        let file = ProfilesFile::parse(
            "p:\n  target: dev\n  outputs:\n    dev:\n      type: databricks\n      catalog: analytics\n      schema: dbt\n      token: secret\n    pg:\n      type: postgres\n      dbname: analytics\n      schema: public\n",
        )
        .unwrap();
        let profile = file.profile("p").unwrap();
        let target = profile.default_target(&mut NoTemplates).unwrap();
        let dev = profile.target(&target, &mut NoTemplates).unwrap();
        assert_eq!(
            dev.session_namespace(),
            (Some("analytics".to_string()), Some("dbt".to_string()))
        );
        assert!(!dev.keys.contains_key("token"));
        let pg = profile.target("pg", &mut NoTemplates).unwrap();
        assert_eq!(pg.known_text("database"), Some("analytics"));
        assert_eq!(pg.session_namespace(), (None, None));
    }

    // A templated schema the renderer does not render is not known and is
    // said; the database beside it still holds.
    #[test]
    fn a_schema_that_does_not_render_is_not_known_and_is_said() {
        let file = ProfilesFile::parse(
            "p:\n  outputs:\n    dev:\n      type: snowflake\n      database: analytics\n      schema: \"{{ env_var('DBT_SCHEMA', 'dbt') }}\"\n      warehouse: \"{{ env_var('WH') }}\"\n",
        )
        .unwrap();
        let profile = file.profile("p").unwrap();
        assert_eq!(profile.default_target(&mut NoTemplates).unwrap(), "dev");
        let dev = profile.target("dev", &mut NoTemplates).unwrap();
        assert_eq!(dev.keys.get("schema"), Some(&ProfileValue::NotKnown));
        assert_eq!(
            dev.session_namespace(),
            (Some("analytics".to_string()), None)
        );
        let said: Vec<String> = dev
            .namespace_not_rendered()
            .map(|(key, refused)| format!("{key:?}: {refused}"))
            .collect();
        assert_eq!(
            said,
            ["Schema: dbt profile 'p', target 'dev': `schema` does not render: not rendered here"]
        );
        assert_eq!(dev.not_rendered.len(), 2);
    }

    // A templated `target:` that does not render selects no target.
    #[test]
    fn a_target_that_does_not_render_selects_none() {
        let file = ProfilesFile::parse(
            "p:\n  target: \"{{ env_var('DBT_TARGET', 'dev') }}\"\n  outputs:\n    dev:\n      type: snowflake\n",
        )
        .unwrap();
        assert_eq!(
            file.profile("p")
                .unwrap()
                .default_target(&mut NoTemplates)
                .map_err(|error| error.to_string()),
            Err("The target of profile 'p' does not render: not rendered here".to_string())
        );
    }

    #[test]
    fn a_project_names_its_profile() {
        assert_eq!(
            project_profile("name: shop\nprofile: 'shop_profile'\n").unwrap(),
            Some("shop_profile".to_string())
        );
        assert_eq!(project_profile("name: shop\n").unwrap(), None);
        assert!(project_profile("name: shop\nprofile: [a]\n").is_err());
    }
}
