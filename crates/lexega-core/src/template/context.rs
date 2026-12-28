// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Variable context management for template rendering
//!
//! Supports loading variables from multiple sources with priority ordering:
//! 1. CLI flags (--var key=value) - highest priority
//! 2. Variable file (--var-file vars.json)
//! 3. Environment allowlist (`--var-env NAME`)
//! 4. SnowSQL config (`[variables]` section)
//! 5. Config file (`.lexega.toml` `[template.vars]`)
//! 6. dbt profile (profiles.yml) - lowest priority

use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Arc;

/// Variable context for template rendering
#[derive(Debug, Clone, Default)]
pub struct VariableContext {
    /// Variables from all sources (merged with priority)
    variables: HashMap<String, Value>,

    /// Track which source each variable came from (for debugging)
    sources: HashMap<String, VariableSource>,

    /// The environment variables the run may read, as read.
    env: EnvAllowlist,
}

/// The environment variables a run may read (`--var-env`), each with the
/// value the environment gave it when it was read. Nothing else of the
/// environment is read.
#[derive(Debug, Clone, Default)]
pub struct EnvAllowlist {
    /// By name; `None` where the environment does not set it.
    values: Arc<BTreeMap<String, Option<String>>>,
}

/// What a run reads of one environment variable ([`EnvAllowlist::get`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvRead<'a> {
    /// The run does not read it.
    NotListed,
    /// The run reads it, and the environment does not set it.
    Unset,
    /// The run reads it, and this is its value.
    Set(&'a str),
}

impl EnvAllowlist {
    /// Read each of `names` not read yet from the environment, once.
    fn extend(&mut self, names: &[String]) {
        let unread: Vec<&String> = names
            .iter()
            .filter(|name| !self.values.contains_key(name.as_str()))
            .collect();
        if unread.is_empty() {
            return;
        }
        let values = Arc::make_mut(&mut self.values);
        for name in unread {
            values.insert(name.clone(), std::env::var(name).ok());
        }
    }

    /// What the run reads of `name`, spelled exactly.
    pub fn get(&self, name: &str) -> EnvRead<'_> {
        match self.values.get(name) {
            None => EnvRead::NotListed,
            Some(None) => EnvRead::Unset,
            Some(Some(value)) => EnvRead::Set(value),
        }
    }

    /// Each name listed and the value the environment set it to.
    fn set_values(&self) -> impl Iterator<Item = (&str, &str)> {
        self.values
            .iter()
            .filter_map(|(name, value)| value.as_deref().map(|value| (name.as_str(), value)))
    }

    /// The values read, which every report masks.
    pub fn withheld(&self) -> super::WithheldTexts {
        super::WithheldTexts::new(self.set_values().map(|(_, value)| value.to_string()))
    }

    /// These names and `other`'s; a name both list keeps this list's value.
    fn merge(&mut self, other: &Self) {
        if other
            .values
            .keys()
            .all(|name| self.values.contains_key(name))
        {
            return;
        }
        let values = Arc::make_mut(&mut self.values);
        for (name, value) in other.values.iter() {
            values.entry(name.clone()).or_insert_with(|| value.clone());
        }
    }
}

/// What a SnowSQL config gave [`VariableContext::load_from_snowsql_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnowsqlConfigRead {
    /// It has a `[variables]` section, which was read.
    Variables,
    /// It has none, so it supplies no variable.
    NoVariablesSection,
}

/// The section of a SnowSQL config a line falls in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IniSection {
    BeforeAny,
    Variables,
    Options,
    Other,
}

/// Source of a template variable
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableSource {
    Cli,
    VarFile,
    EnvAllowlist,
    SnowsqlConfig,
    ConfigFile,
    DbtProfile,
}

impl VariableSource {
    pub fn priority(&self) -> u8 {
        match self {
            VariableSource::Cli => 0, // Highest priority
            VariableSource::VarFile => 1,
            // Allowlisted environment values: below the explicit per-invocation
            // inputs, above every static config file — in CI the environment is
            // the deployment target's actual truth.
            VariableSource::EnvAllowlist => 2,
            // SnowSQL `[variables]`: below the explicit Lexega flags, matching
            // SnowSQL's own `-D`-overrides-config precedence.
            VariableSource::SnowsqlConfig => 3,
            VariableSource::ConfigFile => 4,
            VariableSource::DbtProfile => 5, // Lowest priority
        }
    }
}

/// Configuration for dbt integration
#[derive(Debug, Clone, Deserialize)]
pub struct DbtConfig {
    /// dbt profile name (from profiles.yml)
    pub profile: Option<String>,

    /// dbt target name (e.g., "dev", "prod")
    pub target: Option<String>,
}

/// Template configuration from .lexega.toml
#[derive(Debug, Clone, Deserialize)]
pub struct TemplateConfig {
    /// Template variables
    #[serde(default)]
    pub vars: HashMap<String, Value>,

    /// dbt configuration
    #[serde(default)]
    pub dbt: Option<DbtConfig>,

    /// Deployment-variable substitution (`[template.substitution]`)
    #[serde(default)]
    pub substitution: Option<SubstitutionSettings>,
}

/// `[template.substitution]` in .lexega.toml — which built-in marker syntaxes
/// the deployment-variable pre-pass recognizes.
///
/// The file is found in the tree being analyzed, so it only chooses among
/// the built-in syntaxes. Which environment variables are read and which
/// delimiters make a marker are decided on the command line: a file that
/// could name either would let the analyzed tree read the environment into
/// a report, or mark runnable SQL as a variable and hide it from analysis.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SubstitutionSettings {
    /// Preset names (`"dollar-brace"`, `"dollar-paren"`). `None` keeps the
    /// default (`["dollar-brace"]`); an explicit `[]` disables the presets.
    pub presets: Option<Vec<String>>,

    /// Parsed only so [`Self::command_line_only_keys`] can report it.
    #[serde(default)]
    env: Option<toml::Value>,

    /// Parsed only so [`Self::command_line_only_keys`] can report it.
    #[serde(default)]
    custom: Option<toml::Value>,
}

impl SubstitutionSettings {
    /// The keys this table sets that a configuration file may not.
    pub fn command_line_only_keys(&self) -> Vec<CommandLineOnlyKey> {
        let mut keys = Vec::new();
        if self.env.is_some() {
            keys.push(CommandLineOnlyKey::Env);
        }
        if self.custom.is_some() {
            keys.push(CommandLineOnlyKey::Custom);
        }
        keys
    }
}

/// A `[template.substitution]` key whose setting belongs to the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandLineOnlyKey {
    /// `env` — environment variables to read values from.
    Env,
    /// `custom` — delimiter pairs beyond the presets.
    Custom,
}

impl CommandLineOnlyKey {
    /// The key as written in the table.
    pub fn name(self) -> &'static str {
        match self {
            CommandLineOnlyKey::Env => "env",
            CommandLineOnlyKey::Custom => "custom",
        }
    }
}

/// Root configuration structure
#[derive(Debug, Clone, Deserialize)]
pub struct LexegaConfig {
    #[serde(default)]
    pub template: Option<TemplateConfig>,
    /// `[session]`: the namespace a run starts in.
    #[serde(default)]
    pub session: Option<SessionSettings>,
    /// `[files]`: which files beyond the SQL file names a run knows it reads
    /// as SQL.
    #[serde(default)]
    pub files: Option<FileSettings>,
}

/// `[files]` in .lexega.toml.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSettings {
    /// Glob patterns, from the directory of the `.lexega.toml`, of files
    /// read as SQL whatever their names.
    #[serde(default)]
    pub read_as_sql: Vec<String>,
}

/// `[session]` in .lexega.toml: where a table named without a database or
/// schema is looked for until the script's own `USE` or `SET search_path`
/// changes it, as the command line's `--default-schema` says it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSettings {
    /// `SCHEMA` or `DATABASE.SCHEMA`, each part as SQL writes it.
    pub default_schema: Option<String>,
}

/// Render a variable value as substitution text — a JSON string emits its
/// contents (no quotes), everything else its canonical form.
pub(crate) fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Error during variable context loading
#[derive(Debug, Clone)]
pub struct ContextError {
    pub message: String,
}

impl ContextError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ContextError {}

impl VariableContext {
    /// Create an empty context
    pub fn new() -> Self {
        Self::default()
    }

    /// Get a variable value
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.variables.get(key)
    }

    /// Get a variable value, falling back to the first ASCII-case-insensitive
    /// key match when no exact key exists. An exact match always wins.
    pub(crate) fn get_ci(&self, key: &str) -> Option<&Value> {
        self.get(key).or_else(|| {
            self.variables
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v)
        })
    }

    /// Set a variable value with source tracking
    pub fn set(&mut self, key: String, value: Value, source: VariableSource) {
        // Only override if new source has higher priority
        if let Some(existing_source) = self.sources.get(&key) {
            if source.priority() > existing_source.priority() {
                // Existing source has higher priority, don't override
                return;
            }
        }

        self.variables.insert(key.clone(), value);
        self.sources.insert(key, source);
    }

    /// Get all variables
    pub fn variables(&self) -> &HashMap<String, Value> {
        &self.variables
    }

    /// Get the source of a variable
    pub fn source_of(&self, key: &str) -> Option<VariableSource> {
        self.sources.get(key).copied()
    }

    /// Load from CLI arguments (--var key=value)
    pub fn load_from_cli_args(&mut self, args: &[String]) -> Result<(), ContextError> {
        for arg in args {
            let parts: Vec<&str> = arg.splitn(2, '=').collect();
            if parts.len() != 2 {
                return Err(ContextError::new(format!(
                    "Invalid variable format '{}'. Expected 'key=value'",
                    arg
                )));
            }

            let key = parts[0].to_string();
            let value_str = parts[1];

            // Try to parse as JSON, fall back to string
            let value = match serde_json::from_str(value_str) {
                Ok(v) => v,
                Err(_) => Value::String(value_str.to_string()),
            };

            self.set(key, value, VariableSource::Cli);
        }

        Ok(())
    }

    /// Load values for an explicit allowlist of environment variable names
    /// (`--var-env NAME`), each read once: the names are those a template's
    /// `env_var` reads ([`Self::env`]), and the value of each the
    /// environment sets is a variable. Values stay strings (environment
    /// values are text, never JSON-coerced); a name absent from the
    /// environment gives no variable — the substitution pass's
    /// unresolved-marker degradation reports it.
    pub fn load_from_env_allowlist(&mut self, names: &[String]) {
        self.env.extend(names);
        let env = self.env.clone();
        for name in names {
            match env.get(name) {
                EnvRead::Set(value) => self.set(
                    name.clone(),
                    Value::String(value.to_string()),
                    VariableSource::EnvAllowlist,
                ),
                EnvRead::Unset | EnvRead::NotListed => {}
            }
        }
    }

    /// The environment variables the run may read, as read.
    pub fn env(&self) -> &EnvAllowlist {
        &self.env
    }

    /// Load variables from the `[variables]` section of a SnowSQL config file
    /// (`~/.snowsql/config`, INI-style). ONLY `[variables]` is read; every other
    /// section — including `[connections]` credentials — is ignored. This is the
    /// native source for SnowSQL `&var` substitution.
    ///
    /// SnowSQL only substitutes when `variable_substitution` is enabled, so an
    /// explicit `variable_substitution = false` in `[options]` discards this
    /// config's variables (they would be inert at the warehouse).
    pub fn load_from_snowsql_config(
        &mut self,
        path: &Path,
    ) -> Result<SnowsqlConfigRead, ContextError> {
        let content = fs::read_to_string(path).map_err(|e| {
            ContextError::new(format!(
                "Failed to read SnowSQL config {}: {}",
                path.display(),
                e
            ))
        })?;
        self.load_snowsql_variables_section(crate::extract::strip_bom(&content))
            .map_err(|problem| {
                ContextError::new(format!(
                    "SnowSQL config {} is malformed: {}",
                    path.display(),
                    problem
                ))
            })
    }

    /// Parse the `[variables]` section out of SnowSQL INI config text. A line
    /// that is no section header, comment or `key = value` pair (`:` also
    /// delimits, as in configparser) is an error where the section is read or
    /// precedes every section; other sections are not checked.
    /// Keys are lowercased (configparser semantics; SnowSQL names are
    /// case-insensitive). A bare value is JSON-coerced like `--var` (so `n=5` is a
    /// number); an explicitly quoted value stays a string. A whitespace-preceded
    /// `#`/`;` starts an inline comment; one glued to the value is literal.
    fn load_snowsql_variables_section(
        &mut self,
        content: &str,
    ) -> Result<SnowsqlConfigRead, String> {
        let mut section = IniSection::BeforeAny;
        let mut saw_variables = false;
        // `[options]` may follow `[variables]`, so collect first and only commit
        // if substitution isn't explicitly disabled.
        let mut substitution_disabled = false;
        let mut pending: Vec<(String, Value)> = Vec::new();
        for (index, line) in content.lines().enumerate() {
            let number = index + 1;
            let trimmed = line.trim();
            // Full-line INI comments and blank lines.
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            // Section header (case-insensitive).
            if trimmed.starts_with('[') {
                let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                else {
                    return Err(format!(
                        "line {number}: the section header '{trimmed}' is not closed with ']'"
                    ));
                };
                let name = inner.trim();
                section = if name.eq_ignore_ascii_case("variables") {
                    saw_variables = true;
                    IniSection::Variables
                } else if name.eq_ignore_ascii_case("options") {
                    IniSection::Options
                } else {
                    IniSection::Other
                };
                continue;
            }
            match section {
                IniSection::BeforeAny => {
                    return Err(format!(
                        "line {number}: '{trimmed}' comes before any [section]"
                    ));
                }
                IniSection::Variables => {
                    let (key, value) = ini_pair(number, trimmed)?;
                    let (value, quoted) = strip_ini_quotes(strip_inline_comment(value).trim());
                    // Explicitly quoted → literal string; bare → JSON-coerce (numbers /
                    // bools) to match `--var`, falling back to a string.
                    let parsed = if quoted {
                        Value::String(value.to_string())
                    } else {
                        serde_json::from_str(value)
                            .unwrap_or_else(|_| Value::String(value.to_string()))
                    };
                    pending.push((key.to_ascii_lowercase(), parsed));
                }
                IniSection::Options => {
                    let (key, value) = ini_pair(number, trimmed)?;
                    // Honor an explicit `variable_substitution = false`.
                    if key.eq_ignore_ascii_case("variable_substitution") {
                        let (v, _) = strip_ini_quotes(strip_inline_comment(value).trim());
                        if matches!(
                            v.to_ascii_lowercase().as_str(),
                            "false" | "0" | "off" | "no"
                        ) {
                            substitution_disabled = true;
                        }
                    }
                }
                IniSection::Other => {}
            }
        }
        if !saw_variables {
            return Ok(SnowsqlConfigRead::NoVariablesSection);
        }
        if !substitution_disabled {
            for (key, value) in pending {
                self.set(key, value, VariableSource::SnowsqlConfig);
            }
        }
        Ok(SnowsqlConfigRead::Variables)
    }

    /// Load from .lexega.toml config file
    pub fn load_from_config_file(&mut self, path: &Path) -> Result<(), ContextError> {
        let content = fs::read_to_string(path).map_err(|e| {
            ContextError::new(format!(
                "Failed to read config file {}: {}",
                path.display(),
                e
            ))
        })?;

        let config: LexegaConfig = toml::from_str(&content).map_err(|e| {
            ContextError::new(format!(
                "Failed to parse config file {} as TOML: {}",
                path.display(),
                e
            ))
        })?;

        if let Some(template) = config.template {
            for (key, value) in template.vars {
                self.set(key, value, VariableSource::ConfigFile);
            }

            // If dbt config present, try to load from profiles.yml, as
            // dbt reads it for the project the config file is in: the
            // nearest folder at or above it holding a `dbt_project.yml`.
            if let Some(dbt_config) = template.dbt {
                let project_root = path.parent().and_then(|dir| {
                    dir.ancestors()
                        .find(|dir| dir.join(super::PROJECT_FILE).is_file())
                });
                self.load_from_dbt_profile(dbt_config, project_root)?;
            }
        }

        Ok(())
    }

    /// Load from the dbt `profiles.yml` dbt reads for the project whose
    /// root is `project_root` ([`super::profiles_file`]).
    fn load_from_dbt_profile(
        &mut self,
        dbt_config: DbtConfig,
        project_root: Option<&Path>,
    ) -> Result<(), ContextError> {
        let profiles_path = super::profiles_file(project_root).ok_or_else(|| {
            ContextError::new(
                "Could not locate dbt profiles directory. Set DBT_PROFILES_DIR or ensure ~/.dbt exists",
            )
        })?;

        if !profiles_path.exists() {
            return Err(ContextError::new(format!(
                "dbt profiles.yml not found at {}",
                profiles_path.display()
            )));
        }

        let content = fs::read_to_string(&profiles_path)
            .map_err(|e| ContextError::new(format!("Failed to read dbt profiles.yml: {}", e)))?;

        let profiles: serde_json::Value = super::load_yaml_text(&content)
            .map_err(|e| ContextError::new(format!("Failed to parse dbt profiles.yml: {}", e)))?;

        // Extract variables from the specified profile and target
        let profile_name = dbt_config
            .profile
            .as_deref()
            .ok_or_else(|| ContextError::new("dbt profile name not specified in config"))?;

        let target_name = dbt_config.target.as_deref().unwrap_or("dev");

        let profile = profiles.get(profile_name).ok_or_else(|| {
            ContextError::new(format!(
                "Profile '{}' not found in profiles.yml",
                profile_name
            ))
        })?;

        let outputs = profile.get("outputs").ok_or_else(|| {
            ContextError::new(format!(
                "No 'outputs' section in profile '{}'",
                profile_name
            ))
        })?;

        let target = outputs.get(target_name).ok_or_else(|| {
            ContextError::new(format!(
                "Target '{}' not found in profile '{}'",
                target_name, profile_name
            ))
        })?;

        // Extract vars if present
        if let Some(vars) = target.get("vars") {
            if let Some(vars_obj) = vars.as_object() {
                for (key, value) in vars_obj {
                    self.set(key.clone(), value.clone(), VariableSource::DbtProfile);
                }
            }
        }

        Ok(())
    }

    /// Auto-discover and load from .lexega.toml in current directory or ancestors
    pub fn load_from_auto_config(&mut self) -> Result<(), ContextError> {
        let mut current = std::env::current_dir()
            .map_err(|e| ContextError::new(format!("Failed to get current directory: {}", e)))?;

        loop {
            let config_path = current.join(".lexega.toml");
            if config_path.exists() {
                return self.load_from_config_file(&config_path);
            }

            if !current.pop() {
                break;
            }
        }

        // No config file found - not an error
        Ok(())
    }

    /// Merge another context into this one, respecting priority
    pub fn merge(&mut self, other: Self) {
        self.env.merge(&other.env);
        for (key, value) in other.variables {
            let source = other
                .sources
                .get(&key)
                .copied()
                .unwrap_or(VariableSource::ConfigFile);
            self.set(key, value, source);
        }
    }
}

/// Strip one whitespace-preceded inline `#`/`;` comment from a raw INI value
/// (configparser's `inline_comment_prefixes` convention). A `#`/`;` glued to the
/// value (no preceding space) is kept literally.
fn strip_inline_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let mut i = 1;
    while i < b.len() {
        if (b[i] == b'#' || b[i] == b';') && b[i - 1].is_ascii_whitespace() {
            return &s[..i];
        }
        i += 1;
    }
    s
}

/// The key and the value of `line`, line `number` of a SnowSQL config: the
/// key trimmed, the value as written.
fn ini_pair(number: usize, line: &str) -> Result<(&str, &str), String> {
    let Some(at) = line.find(['=', ':']) else {
        return Err(format!(
            "line {number}: '{line}' is neither a [section], a key = value pair nor a comment"
        ));
    };
    let (key, value) = (line[..at].trim(), &line[at + 1..]);
    if key.is_empty() {
        return Err(format!("line {number}: '{line}' has no key"));
    }
    Ok((key, value))
}

/// Strip one layer of matching surrounding single/double quotes. Returns the
/// inner text and whether a quote pair was removed.
fn strip_ini_quotes(s: &str) -> (&str, bool) {
    let b = s.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[0] == b[b.len() - 1] {
        (&s[1..s.len() - 1], true)
    } else {
        (s, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_variable_priority() {
        let mut ctx = VariableContext::new();

        // Lower priority first
        ctx.set(
            "region".to_string(),
            Value::String("EU".to_string()),
            VariableSource::DbtProfile,
        );
        assert_eq!(ctx.get("region"), Some(&Value::String("EU".to_string())));

        // Higher priority overrides
        ctx.set(
            "region".to_string(),
            Value::String("US".to_string()),
            VariableSource::Cli,
        );
        assert_eq!(ctx.get("region"), Some(&Value::String("US".to_string())));

        // Lower priority doesn't override
        ctx.set(
            "region".to_string(),
            Value::String("ASIA".to_string()),
            VariableSource::ConfigFile,
        );
        assert_eq!(ctx.get("region"), Some(&Value::String("US".to_string())));
    }

    #[test]
    fn test_env_allowlist_loading() {
        // Unique name so parallel tests can't collide on it.
        let name = "LEXEGA_TEST_ENV_ALLOWLIST_ELT_DB";
        std::env::set_var(name, "ELT");
        let mut ctx = VariableContext::new();
        ctx.load_from_env_allowlist(&[name.to_string(), "LEXEGA_TEST_ENV_ABSENT".to_string()]);
        assert_eq!(ctx.get(name), Some(&Value::String("ELT".to_string())));
        assert_eq!(ctx.source_of(name), Some(VariableSource::EnvAllowlist));
        // An absent name gives no variable, and stays listed.
        assert_eq!(ctx.get("LEXEGA_TEST_ENV_ABSENT"), None);
        assert_eq!(ctx.env().get("LEXEGA_TEST_ENV_ABSENT"), EnvRead::Unset);
        assert_eq!(ctx.env().get(name), EnvRead::Set("ELT"));
        assert_eq!(
            ctx.env().get("LEXEGA_TEST_ENV_UNLISTED"),
            EnvRead::NotListed
        );
        assert_eq!(
            ctx.env().withheld(),
            crate::template::WithheldTexts::new(["ELT".to_string()])
        );
        // Explicit --var beats the environment; environment beats config file.
        ctx.set(
            name.to_string(),
            Value::String("CLI".to_string()),
            VariableSource::Cli,
        );
        assert_eq!(ctx.get(name), Some(&Value::String("CLI".to_string())));
        std::env::remove_var(name);
    }

    #[test]
    fn test_env_allowlist_beats_config_file() {
        let name = "LEXEGA_TEST_ENV_ALLOWLIST_PRIORITY";
        std::env::set_var(name, "FROM_ENV");
        let mut ctx = VariableContext::new();
        ctx.set(
            name.to_string(),
            Value::String("FROM_CONFIG".to_string()),
            VariableSource::ConfigFile,
        );
        ctx.load_from_env_allowlist(&[name.to_string()]);
        assert_eq!(ctx.get(name), Some(&Value::String("FROM_ENV".to_string())));
        std::env::remove_var(name);
    }

    #[test]
    fn test_substitution_settings_toml() {
        let toml_str = r#"
[template.substitution]
presets = ["dollar-brace", "dollar-paren"]
env = ["ELT_DB"]

[[template.substitution.custom]]
prefix = "%%"
suffix = "%%"
"#;
        let config: LexegaConfig = toml::from_str(toml_str).expect("valid toml");
        let sub = config
            .template
            .expect("template section")
            .substitution
            .expect("substitution section");
        assert_eq!(
            sub.presets,
            Some(vec!["dollar-brace".to_string(), "dollar-paren".to_string()])
        );
        assert_eq!(
            sub.command_line_only_keys(),
            vec![CommandLineOnlyKey::Env, CommandLineOnlyKey::Custom]
        );
    }

    #[test]
    fn test_substitution_settings_presets_alone() {
        let config: LexegaConfig =
            toml::from_str("[template.substitution]\npresets = [\"dollar-paren\"]\n")
                .expect("valid toml");
        let sub = config
            .template
            .expect("template section")
            .substitution
            .expect("substitution section");
        assert_eq!(sub.presets, Some(vec!["dollar-paren".to_string()]));
        assert!(sub.command_line_only_keys().is_empty());
    }

    // The `[template.dbt]` profile's `vars` are read as dbt reads
    // `profiles.yml`: a merge key gives a target the entries it does not
    // write itself, and a key named twice takes its later entry.
    #[test]
    fn a_dbt_profiles_merge_keys_and_doubled_keys_are_read_as_dbt_reads_them() {
        let dir =
            std::env::temp_dir().join(format!("lexega-core-dbt-profile-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("profiles.yml"),
            "defaults: &defaults\n  type: snowflake\n  vars:\n    region: EU\np:\n  outputs:\n    dev:\n      <<: *defaults\n      schema: s\n    ci:\n      type: snowflake\n      vars:\n        region: US\n        region: APAC\n",
        )
        .unwrap();
        std::env::set_var("DBT_PROFILES_DIR", &dir);
        let read = |target: &str| {
            let config = dir.join(format!("{target}.lexega.toml"));
            fs::write(
                &config,
                format!("[template.dbt]\nprofile = \"p\"\ntarget = \"{target}\"\n"),
            )
            .unwrap();
            let mut ctx = VariableContext::new();
            ctx.load_from_config_file(&config)
                .map(|()| ctx.get("region").cloned())
                .map_err(|e| e.message)
        };
        let read = [read("dev"), read("ci")];
        std::env::remove_var("DBT_PROFILES_DIR");
        assert_eq!(
            read,
            [
                Ok(Some(Value::String("EU".to_string()))),
                Ok(Some(Value::String("APAC".to_string())))
            ]
        );
    }

    #[test]
    fn test_cli_args_parsing() {
        let mut ctx = VariableContext::new();
        let args = vec![
            "region=US".to_string(),
            "active=true".to_string(),
            "count=42".to_string(),
        ];

        ctx.load_from_cli_args(&args).unwrap();

        assert_eq!(ctx.get("region"), Some(&Value::String("US".to_string())));
        assert_eq!(ctx.get("active"), Some(&Value::Bool(true)));
        assert_eq!(ctx.get("count"), Some(&Value::Number(42.into())));
    }

    #[test]
    fn test_cli_args_invalid_format() {
        let mut ctx = VariableContext::new();
        let args = vec!["invalid".to_string()];

        let result = ctx.load_from_cli_args(&args);
        assert!(result.is_err());
    }

    #[test]
    fn snowsql_config_reads_only_variables_section() {
        let config = "\
[connections]
accountname = myaccount
password = hunter2

[options]
variable_substitution = True

[variables]
tablename=CENUSTRACKONE
db=PROD
";
        let mut ctx = VariableContext::new();
        ctx.load_snowsql_variables_section(config)
            .expect("a well-formed config");

        assert_eq!(
            ctx.get("tablename"),
            Some(&Value::String("CENUSTRACKONE".to_string()))
        );
        assert_eq!(ctx.get("db"), Some(&Value::String("PROD".to_string())));
        // Credential and option keys must never leak in as variables.
        assert_eq!(ctx.get("accountname"), None);
        assert_eq!(ctx.get("password"), None);
        assert_eq!(ctx.get("variable_substitution"), None);
    }

    #[test]
    fn snowsql_config_strips_matching_quotes() {
        let config = "[variables]\nq1=\"DOUBLE\"\nq2='SINGLE'\nbare=PLAIN\nmismatch=\"x'\n";
        let mut ctx = VariableContext::new();
        ctx.load_snowsql_variables_section(config)
            .expect("a well-formed config");

        assert_eq!(ctx.get("q1"), Some(&Value::String("DOUBLE".to_string())));
        assert_eq!(ctx.get("q2"), Some(&Value::String("SINGLE".to_string())));
        assert_eq!(ctx.get("bare"), Some(&Value::String("PLAIN".to_string())));
        // Non-matching quotes are not stripped.
        assert_eq!(
            ctx.get("mismatch"),
            Some(&Value::String("\"x'".to_string()))
        );
    }

    #[test]
    fn snowsql_config_yields_to_cli_var() {
        // `-D`/`--var` (Cli) must override a config `[variables]` entry; the
        // config in turn overrides a dbt-profile value.
        let mut ctx = VariableContext::new();
        ctx.set(
            "db".to_string(),
            Value::String("FROM_DBT".to_string()),
            VariableSource::DbtProfile,
        );
        ctx.load_snowsql_variables_section("[variables]\ndb=FROM_CONFIG\n")
            .expect("a well-formed config");
        assert_eq!(
            ctx.get("db"),
            Some(&Value::String("FROM_CONFIG".to_string()))
        );

        ctx.set(
            "db".to_string(),
            Value::String("FROM_CLI".to_string()),
            VariableSource::Cli,
        );
        assert_eq!(ctx.get("db"), Some(&Value::String("FROM_CLI".to_string())));
    }

    #[test]
    fn snowsql_config_honors_variable_substitution_false() {
        // `[options]` may appear after `[variables]`; an explicit false discards
        // the section's variables (SnowSQL would not substitute them).
        let mut ctx = VariableContext::new();
        ctx.load_snowsql_variables_section(
            "[variables]\nx=A\n[options]\nvariable_substitution = False\n",
        )
        .expect("a well-formed config");
        assert_eq!(ctx.get("x"), None);

        // Enabled (or absent) keeps them.
        let mut on = VariableContext::new();
        on.load_snowsql_variables_section(
            "[options]\nvariable_substitution=true\n[variables]\nx=A\n",
        )
        .expect("a well-formed config");
        assert_eq!(on.get("x"), Some(&Value::String("A".to_string())));
    }

    #[test]
    fn snowsql_config_coerces_bare_scalars_like_var() {
        let mut ctx = VariableContext::new();
        ctx.load_snowsql_variables_section(
            "[variables]\ncount=5\nratio=1.5\nflag=true\nname=PROD\nquoted=\"5\"\n",
        )
        .expect("a well-formed config");
        assert_eq!(ctx.get("count"), Some(&Value::Number(5.into())));
        assert_eq!(ctx.get("flag"), Some(&Value::Bool(true)));
        assert_eq!(ctx.get("name"), Some(&Value::String("PROD".to_string())));
        // An explicitly quoted scalar stays a string.
        assert_eq!(ctx.get("quoted"), Some(&Value::String("5".to_string())));
        assert!(matches!(ctx.get("ratio"), Some(Value::Number(_))));
    }

    #[test]
    fn snowsql_config_lowercases_keys_and_strips_inline_comments() {
        let mut ctx = VariableContext::new();
        ctx.load_snowsql_variables_section(
            "[variables]\nDB=PROD\ngrantee=PUBLIC ; role note\nTbl=CUSTOMERS  # the table\nglued=a#b\n",
        )
        .expect("a well-formed config");
        assert_eq!(ctx.get("db"), Some(&Value::String("PROD".to_string())));
        assert_eq!(
            ctx.get("grantee"),
            Some(&Value::String("PUBLIC".to_string()))
        );
        assert_eq!(
            ctx.get("tbl"),
            Some(&Value::String("CUSTOMERS".to_string()))
        );
        // A `#` glued to the value (no preceding space) is literal.
        assert_eq!(ctx.get("glued"), Some(&Value::String("a#b".to_string())));
    }

    #[test]
    fn snowsql_config_last_case_variant_wins_deterministically() {
        // configparser collapses `DB` and `db`; lowercasing makes the later line
        // win by file order instead of HashMap iteration order.
        let mut ctx = VariableContext::new();
        ctx.load_snowsql_variables_section("[variables]\nDB=first\ndb=second\n")
            .expect("a well-formed config");
        assert_eq!(ctx.get("db"), Some(&Value::String("second".to_string())));
    }

    #[test]
    fn snowsql_config_says_when_it_has_no_variables_and_refuses_what_it_cannot_read() {
        let mut ctx = VariableContext::new();
        assert_eq!(
            ctx.load_snowsql_variables_section("[connections]\naccountname = x\n  continued\n"),
            Ok(SnowsqlConfigRead::NoVariablesSection)
        );
        assert_eq!(
            ctx.load_snowsql_variables_section("[variables]\nschema: prod\n"),
            Ok(SnowsqlConfigRead::Variables)
        );
        assert_eq!(ctx.get("schema"), Some(&Value::String("prod".to_string())));
        for (config, line) in [
            ("[variables]\nschema prod\n", 2),
            ("[variables\nschema=prod\n", 1),
            ("schema=prod\n[variables]\n", 1),
            ("[variables]\n=prod\n", 2),
            ("[options]\nvariable_substitution\n", 2),
        ] {
            let error = VariableContext::new()
                .load_snowsql_variables_section(config)
                .expect_err("malformed");
            assert!(
                error.starts_with(&format!("line {line}:")),
                "{config:?}: {error}"
            );
        }
    }
}
