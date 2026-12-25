// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The recognition build: every source is analyzed with the facts its own
//! structure determines, and templates are analyzed as written.

use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;

use lexega_core::analyzer::{AnalysisConfig, AnalysisReport};
use lexega_core::dialect::DialectRef;
use lexega_core::ir::DialectCatalogs;
use lexega_core::rules::Rule;
use lexega_core::template::profile::{
    project_target, NamespaceKey, ProfileError, ProfileRenderer, ProfileTarget, ProjectReading,
    RenderedValue,
};
use lexega_core::template::{
    has_jinja_syntax, project_root_above, render_substituted, ProjectsOnDisk, RenderArtifacts,
    SubstitutionConfig, UnresolvedVariables, VariableContext, PROJECT_FILE,
};
use lexega_core::Engine;

use crate::extension::{
    Capability, Extension, FormatRenderOptions, FormatRenderer, PolicyGate, PolicySetup, Session,
    SessionOptions,
};
use crate::io::{
    load_variable_context, project_of, project_reading_note, resolve_dialect, session_parts,
    SessionCatalogs,
};
use crate::usage::top_help;

/// Why a template comes back unrendered.
const NOT_RENDERED: &str = "this build does not render templates";

/// Commands this build refuses by name, each with what it does: the
/// commands the full build adds.
pub const FULL_BUILD_COMMANDS: &[(&str, &str)] = &[
    ("diff", "Semantic diff between two commits"),
    (
        "init",
        "Project setup (a baseline report, a policy and a CI workflow)",
    ),
    ("policy", "Policy enforcement"),
    (
        "policy-init",
        "Generating a starter policy from a risk report",
    ),
    ("policy-lint", "Policy file validation"),
    ("dashboard", "The local results dashboard"),
    ("serve", "The self-hosted server for a team"),
    (
        "decisions",
        "Verifying, signing and summarizing decision records",
    ),
    ("mcp", "The MCP server that gates SQL for AI agents"),
    ("license", "License management"),
];

/// The extension of the recognition build. It provides no [`Capability`].
pub struct Recognition;

impl Extension for Recognition {
    fn version(&self) -> String {
        format!("lexega {} (recognition)", env!("CARGO_PKG_VERSION"))
    }

    fn tool_name(&self) -> &'static str {
        "lexega"
    }

    fn offers(&self, _capability: Capability) -> bool {
        false
    }

    fn authorize(&self, _program: &str, needs: &[Capability]) {
        let mut missing: Vec<Capability> = Vec::new();
        for capability in needs {
            if !missing.contains(capability) {
                missing.push(*capability);
            }
        }
        if missing.is_empty() {
            return;
        }
        eprintln!("Error: this run uses features this build does not include:");
        for capability in &missing {
            eprintln!("  - {}", capability.label());
        }
        eprintln!();
        eprintln!("They are part of the full build: https://lexega.com");
        process::exit(1);
    }

    fn open_session(&self, options: SessionOptions<'_>) -> Result<Box<dyn Session>, String> {
        Ok(Box::new(RecognitionSession::open(options)?))
    }

    fn policy_gate(&self, _setup: &PolicySetup<'_>) -> Result<Box<dyn PolicyGate>, String> {
        Err("this build has no policy gate".to_string())
    }

    fn format_renderer(
        &self,
        _options: &FormatRenderOptions<'_>,
    ) -> Result<Box<dyn FormatRenderer>, String> {
        Ok(Box::new(Unrendered))
    }

    fn reads_dialect(&self, command: &str) -> bool {
        FULL_BUILD_COMMANDS.iter().any(|(name, _)| *name == command)
    }

    /// Recognition does not render a model's `config()` calls, where
    /// `persist_docs` may be set: it cannot tell.
    fn persists_docs(
        &self,
        _commit: &str,
        _project_root: &std::path::Path,
        resources: &[crate::extension::DocumentedResource],
    ) -> Vec<Option<bool>> {
        vec![None; resources.len()]
    }

    fn run_command(&self, command: &str, _args: &[String]) -> bool {
        let Some((_, what)) = FULL_BUILD_COMMANDS
            .iter()
            .find(|(name, _)| *name == command)
        else {
            return false;
        };
        eprintln!("Error: `{}` is not a command of this build.", command);
        eprintln!();
        eprintln!("{} is part of the full build: https://lexega.com", what);
        process::exit(1);
    }

    fn top_help(&self, program: &str) -> String {
        top_help(program, self)
    }
}

/// The profile renderer of a build that renders no templates: a templated
/// value of `profiles.yml` is one it does not render.
struct NoTemplates;

impl ProfileRenderer for NoTemplates {
    fn render(&mut self, _text: &str) -> RenderedValue {
        RenderedValue::NotRendered(NOT_RENDERED.to_string())
    }
}

/// The `fmt` renderer of a build that renders no templates.
struct Unrendered;

impl FormatRenderer for Unrendered {
    fn render(&mut self, _path: Option<&Path>, _source: &str) -> Result<String, String> {
        Err(NOT_RENDERED.to_string())
    }
}

/// A session over the recognition engine.
pub struct RecognitionSession {
    vars: VariableContext,
    substitution: SubstitutionConfig,
    unresolved: UnresolvedVariables,
    custom_rules: Option<Arc<[Rule]>>,
    /// The dialects' function catalogs every analysis of the run reads.
    function_catalogs: DialectCatalogs,
    trace_mode: bool,
    trace_keeps: lexega_core::analyzer::TraceKeeps,
    verbose_mode: bool,
    catalog: Option<SessionCatalogs>,
    /// Where a table named without a database or schema is looked for,
    /// where the run says: each part it gives before a dbt profile's.
    default_schema: Option<lexega_core::ir::SessionContext>,
    /// The dialect `--dialect` gives; `None` where the run gives none, each
    /// file then read in its dbt project's ([`Self::dialect_of`]).
    dialect: Option<DialectRef>,
    /// The run's reading of the dbt projects on disk, by which each file's
    /// project is found.
    projects: ProjectsOnDisk,
    /// What the profile of each dbt project gives, by the project's root
    /// (`None`: outside every project), read once a run.
    profiles: RefCell<BTreeMap<Option<PathBuf>, ProjectProfile>>,
    /// The dialect each dbt project the run read was read in, by its root.
    readings: RefCell<BTreeMap<PathBuf, ProjectReading>>,
}

/// What a dbt project's profile gives the run.
#[derive(Debug, Clone, Default)]
struct ProjectProfile {
    /// The database and schema its connection opens in.
    namespace: (Option<String>, Option<String>),
    /// Its target's adapter (`type`), where the profile gives one.
    adapter: Option<String>,
}

impl RecognitionSession {
    pub fn open(options: SessionOptions<'_>) -> Result<Self, String> {
        let vars = load_variable_context(
            options.jinja_vars,
            options.jinja_var_files,
            options.snowsql_configs,
            options.env_allowlist,
        )
        .map_err(|e| format!("Error loading variables: {}", e))?;
        let dialect = options.dialect_name.and_then(resolve_dialect);
        let catalog = match options.catalog_path {
            Some(path) => Some(
                SessionCatalogs::load(path, options.catalog_provider, &[], &dialect)
                    .map_err(|e| format!("Failed to load catalog: {}", e))?,
            ),
            None => None,
        };
        Ok(Self {
            vars,
            substitution: options.substitution.clone(),
            unresolved: UnresolvedVariables::default(),
            custom_rules: options.custom_rules.map(Arc::from),
            function_catalogs: DialectCatalogs::default(),
            trace_mode: options.trace_mode,
            trace_keeps: options.trace_keeps,
            verbose_mode: options.verbose_mode,
            catalog,
            default_schema: options.default_schema.cloned(),
            dialect: None,
            projects: options.projects.clone(),
            profiles: RefCell::default(),
            readings: RefCell::default(),
        })
    }

    /// The root of the dbt project the file `source_file` names is in, or
    /// the working directory's where it names none, and what its profile
    /// gives. What the profile gives that this build cannot read is said
    /// once, and is not taken.
    fn project_profile(&self, source_file: Option<&str>) -> (Option<PathBuf>, ProjectProfile) {
        let file = source_file.map(Path::new).filter(|path| path.is_file());
        let root = match file {
            Some(file) => project_of(file, &self.projects).ok().flatten(),
            None => std::env::current_dir()
                .ok()
                .and_then(|here| project_root_above(&here, &self.projects)),
        };
        if let Some(read) = self.profiles.borrow().get(&root) {
            return (root, read.clone());
        }
        let read = match &root {
            Some(root) => read_project_profile(root),
            None => ProjectProfile::default(),
        };
        self.profiles
            .borrow_mut()
            .insert(root.clone(), read.clone());
        (root, read)
    }

    /// The database and schema a source starts in by its dbt project's
    /// profile ([`Self::project_profile`]).
    fn profile_namespace(&self, source_file: Option<&str>) -> (Option<String>, Option<String>) {
        self.project_profile(source_file).1.namespace
    }

    /// The dialect `source_file` is read in: outside every dbt project,
    /// `--dialect`'s; in one, as its [`ProjectReading`] gives, which the
    /// run records, and says ([`project_reading_note`]), the first time.
    fn dialect_of(&self, source_file: Option<&str>) -> Option<DialectRef> {
        let (Some(root), profile) = self.project_profile(source_file) else {
            return self.dialect.clone();
        };
        let reading = ProjectReading::new(self.dialect.as_ref(), profile.adapter.as_deref());
        let dialect = reading.dialect();
        if let Entry::Vacant(first) = self.readings.borrow_mut().entry(root) {
            if let Some(told) = project_reading_note(first.key(), &reading) {
                eprintln!("{told}");
            }
            first.insert(reading);
        }
        dialect
    }
}

/// What the profile of the dbt project at `root` gives: the database and
/// schema its connection opens in, and its adapter. A part the profile
/// gives as a template is not taken, and the run says so; a project with no
/// profile, or none this build can read, gives none.
fn read_project_profile(root: &Path) -> ProjectProfile {
    match project_target(root, &mut NoTemplates) {
        Ok(Some(target)) => {
            say_namespace_not_taken(&target);
            ProjectProfile {
                namespace: target.session_namespace(),
                adapter: target.adapter_type.clone(),
            }
        }
        Err(error @ ProfileError::TargetNotRendered { .. }) => {
            eprintln!("⚠️  {error}. The run does not start in this profile's database and schema.");
            ProjectProfile::default()
        }
        Ok(None)
        | Err(
            ProfileError::NotLocated
            | ProfileError::ProjectUnreadable(_)
            | ProfileError::ProjectDoesNotParse(_)
            | ProfileError::NotFound(_)
            | ProfileError::Unreadable(_)
            | ProfileError::DoesNotParse(_)
            | ProfileError::NoProfile(_)
            | ProfileError::NoOutputs(_)
            | ProfileError::NoTarget { .. },
        ) => ProjectProfile::default(),
    }
}

/// Say each part of the database and schema `target` names that this build
/// cannot read, and that the run does not start in it.
fn say_namespace_not_taken(target: &ProfileTarget) {
    for (key, refused) in target.namespace_not_rendered() {
        let part = match key {
            NamespaceKey::Adapter => "database and schema",
            NamespaceKey::Database => "database",
            NamespaceKey::Schema => "schema",
        };
        eprintln!("⚠️  {refused}. The run does not start in this profile's {part}.");
    }
}

impl Session for RecognitionSession {
    fn dialect(&self) -> Option<DialectRef> {
        self.dialect.clone()
    }

    fn set_dialect(&mut self, dialect: Option<DialectRef>) {
        if let Some(catalog) = self.catalog.as_mut() {
            catalog.select(&dialect);
        }
        self.dialect = dialect;
    }

    fn renders_templates(&self) -> bool {
        false
    }

    fn compares_changes(&self) -> bool {
        false
    }

    fn render(&self, input: &str) -> Result<RenderArtifacts, String> {
        let in_project = self.project_profile(None).0.is_some();
        self.render_in(input, &self.dialect_of(None), in_project)
    }

    fn render_file(&self, path: Option<&Path>, input: &str) -> Result<RenderArtifacts, String> {
        // A project file's SQL is its run hooks, which dbt renders as
        // templates; its own text is not SQL.
        if path.and_then(Path::file_name) == Some(std::ffi::OsStr::new(PROJECT_FILE)) {
            return Err(NOT_RENDERED.to_string());
        }
        let file = path.and_then(Path::to_str);
        let in_project = self.project_profile(file).0.is_some();
        self.render_in(input, &self.dialect_of(file), in_project)
    }

    fn analyze(
        &self,
        render: &RenderArtifacts,
        source_file: Option<&str>,
    ) -> Result<AnalysisReport, String> {
        let (session_db, session_schema) = session_parts(
            self.default_schema.as_ref(),
            self.profile_namespace(source_file),
        );
        let dialect = self.dialect_of(source_file);
        let catalog = self
            .catalog
            .as_ref()
            .map(|catalog| catalog.index_for(&dialect))
            .transpose()?;
        let config = AnalysisConfig {
            custom_rules: self.custom_rules.clone(),
            function_catalogs: self.function_catalogs.clone(),
            trace_mode: self.trace_mode,
            trace_keeps: self.trace_keeps,
            verbose_mode: self.verbose_mode,
            session_db,
            session_schema,
            session_unknown: Vec::new(),
            dialect,
            parameters: Vec::new(),
            relations_before: None,
        };
        Engine::recognition()
            .analyze_risk_with_source_map(render, &config, catalog.as_deref(), source_file)
            .map_err(|e| format!("Analysis error: {}", e))
    }

    fn project_readings(&self) -> Vec<(PathBuf, ProjectReading)> {
        self.readings
            .borrow()
            .iter()
            .map(|(root, reading)| (root.clone(), reading.clone()))
            .collect()
    }
}

impl RecognitionSession {
    /// `input`'s variables substituted as `dialect` reads them; a template
    /// is not rendered. In a dbt project (`in_project`) every Jinja
    /// delimiter makes a template, one in a SQL comment too, as dbt renders
    /// the whole file; outside one, only a delimiter outside the comments
    /// (`writes_jinja`).
    fn render_in(
        &self,
        input: &str,
        dialect: &Option<DialectRef>,
        in_project: bool,
    ) -> Result<RenderArtifacts, String> {
        render_substituted(
            input,
            dialect,
            &self.substitution,
            Some(&self.vars),
            |unresolved| {
                if let Some(warning) = self.unresolved.warning(unresolved) {
                    eprintln!("{}", warning);
                }
            },
            |sql| {
                let reading = dialect
                    .clone()
                    .unwrap_or_else(lexega_core::dialect::snowflake);
                if !has_jinja_syntax(sql)
                    || (!in_project
                        && !lexega_core::parser::jinja_expr::writes_jinja(sql, reading.as_ref()))
                {
                    return Ok(RenderArtifacts::raw(sql.to_string()));
                }
                // A text that is not Jinja is read as SQL.
                Ok(
                    match lexega_core::parser::jinja_expr::jinja_syntax(sql, reading.as_ref()) {
                        Ok(()) => {
                            RenderArtifacts::not_rendered(sql.to_string(), NOT_RENDERED.to_string())
                        }
                        Err(why) => {
                            let at = why.at() as usize;
                            let line = sql.get(..at).unwrap_or_default().matches('\n').count() + 1;
                            RenderArtifacts::not_jinja(
                                sql.to_string(),
                                format!("the text is not a Jinja template: {why} (line {line})"),
                                reading.as_ref(),
                            )
                        }
                    },
                )
            },
        )
    }
}
