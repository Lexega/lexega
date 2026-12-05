// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Git operations for the commands that read a commit range.
//!
//! Functions:
//! - get_git_repo_root
//! - repository_root_of
//! - make_absolute_path
//! - get_changed_files
//! - files_at_commit_under
//! - get_file_at_commit
//! - read_file_at_commit
//! - repo_slug_from_remote

use std::path::{Path, PathBuf};

use lexega_core::analyzer::coverage::{At, Coverage, CoverageEntry, Unread};
use lexega_core::template::{
    dbt_config_project, macro_path_owner, macro_path_owners, MacroPathOwner, ProjectPaths,
    ProjectTree, PROJECT_FILE,
};

use super::io::{
    has_embedded_extension, has_sql_extension, macro_file_owner, slash_separated, SkipReason,
    SkippedFile, SqlNames,
};
use crate::extension::{DocumentedKind, DocumentedPart, DocumentedResource};

/// Repository slug (`owner/repo`) derived from the `origin` remote.
/// Handles `git@host:owner/repo.git` and `http(s)://host/owner/repo[.git]`.
/// Used as the last-resort repo identity for artifact stamping when neither
/// `--repo` nor a CI environment provides one.
pub fn repo_slug_from_remote() -> Option<String> {
    use std::process::Command;

    let output = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let url = String::from_utf8(output.stdout).ok()?;
    slug_from_remote_url(url.trim())
}

fn slug_from_remote_url(url: &str) -> Option<String> {
    // scp-like: git@host:owner/repo(.git) — path follows the first ':'.
    // URL forms: scheme://[user@]host[:port]/owner/repo(.git).
    let path = if let Some(rest) = url.split_once("://").map(|(_, r)| r) {
        rest.split_once('/').map(|(_, p)| p)?
    } else {
        url.split_once(':').map(|(_, p)| p)?
    };
    let path = path.trim_matches('/').trim_end_matches(".git");
    // Keep the last two segments: deep paths (GitLab subgroups, ADO
    // collection/project/_git/repo) still end in something repo-like.
    let segments: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != "_git")
        .collect();
    match segments.as_slice() {
        [] => None,
        [single] => Some((*single).to_string()),
        [.., owner, name] => Some(format!("{}/{}", owner, name)),
    }
}

#[cfg(test)]
mod git_tests {
    use super::slug_from_remote_url;

    /// The files a `git diff --name-status -z` listing changes, sorted, in
    /// a repository whose root is a dbt project of dbt's default paths.
    fn changed_files(listing: &[u8]) -> Result<super::ChangedFiles, String> {
        let projects = super::ProjectsAtCommit::of_files(&[("dbt_project.yml", "name: 'p'\n")]);
        changed_files_among(listing, &projects)
    }

    /// `listing`, as `git diff --name-status -z` prints it, as `git diff
    /// --raw -z` does: each entry headed by its modes, objects and status.
    fn raw(listing: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut fields = listing.split(|byte| *byte == 0).filter(|f| !f.is_empty());
        while let Some(status) = fields.next() {
            out.extend_from_slice(b":100644 100644 0000000 0000000 ");
            out.extend_from_slice(status);
            out.push(0);
            let paths = if matches!(status.first(), Some(b'R' | b'C')) {
                2
            } else {
                1
            };
            for path in fields.by_ref().take(paths) {
                out.extend_from_slice(path);
                out.push(0);
            }
        }
        out
    }

    /// The files a listing changes, sorted, among `projects`.
    fn changed_files_among(
        listing: &[u8],
        projects: &super::ProjectsAtCommit,
    ) -> Result<super::ChangedFiles, String> {
        let names = super::SqlNames::default();
        let sorting = super::Sorting {
            names: &names,
            macro_owner: |path: &std::path::Path| {
                lexega_core::template::macro_path_owner(projects, path)
            },
            config_project: |path: &std::path::Path| {
                lexega_core::template::dbt_config_project(projects, path)
            },
            listing: super::Listing::Every,
        };
        let listing = raw(listing);
        super::listed(&listing)
            .and_then(|entries| super::sort_changed(entries, &sorting))
            .map_err(|e| e.to_string())
    }

    fn other_paths(changed: &super::ChangedFiles) -> Vec<String> {
        changed
            .others
            .iter()
            .map(|entry| format!("{}: {}", entry.path, entry.reasons().join("; ")))
            .collect()
    }

    // Every path a listing changes is sorted: a path not read as SQL, a
    // submodule entry and a dbt project's YAML configuration are listed
    // apart from the files read.
    #[test]
    fn every_changed_path_is_listed_with_what_a_run_makes_of_it() {
        let names = "M\0README.md\0M\0models/schema.yml\0A\0seeds/s.csv\0\
                     M\0packages.yml\0M\0etc/conf.yml\0M\0f.pgsql\0M\0g.sql.j2\0";
        let changed = changed_files(names.as_bytes()).expect("names are UTF-8");
        assert_eq!(changed.sql.files, ["f.pgsql", "g.sql.j2"]);
        assert_eq!(
            other_paths(&changed),
            [
                "README.md: ",
                "models/schema.yml: dbt configuration (project file dbt_project.yml): compared only through the SQL, hooks and grants of the models it configures",
                "seeds/s.csv: ",
                "packages.yml: dbt configuration (project file dbt_project.yml): compared only through the SQL, hooks and grants of the models it configures",
                "etc/conf.yml: ",
            ]
        );
        let listing = b":160000 160000 0000000 0000000 M\0vendor/lib\0";
        let names = super::SqlNames::default();
        let sorting = super::Sorting {
            names: &names,
            macro_owner: |_: &std::path::Path| None,
            config_project: |_: &std::path::Path| None,
            listing: super::Listing::Every,
        };
        let changed = super::listed(listing)
            .and_then(|entries| super::sort_changed(entries, &sorting))
            .expect("listing reads");
        assert_eq!(
            other_paths(&changed),
            ["vendor/lib: submodule: its files are not in this repository"]
        );
    }

    #[test]
    fn slug_parses_common_remote_forms() {
        assert_eq!(
            slug_from_remote_url("git@github.com:acme/data-models.git"),
            Some("acme/data-models".to_string())
        );
        assert_eq!(
            slug_from_remote_url("https://github.com/acme/data-models"),
            Some("acme/data-models".to_string())
        );
        assert_eq!(
            slug_from_remote_url("https://gitlab.com/acme/platform/data-models.git"),
            Some("platform/data-models".to_string())
        );
        assert_eq!(
            slug_from_remote_url("https://dev.azure.com/acme/Data/_git/models"),
            Some("Data/models".to_string())
        );
        assert_eq!(slug_from_remote_url(""), None);
    }

    #[test]
    fn every_changed_sql_file_is_read_or_listed_as_skipped() {
        let names = "M\0models/plain.sql\0M\0models/café.sql\0A\0models/quo\"te.sql\0\
                     M\0models/upper.SQL\0M\0tests/assert_positive.sql\0\
                     M\0dbt_packages/pkg/models/m.sql\0M\0macros/grants.sql\0\
                     D\0models/macros/helper.sql\0M\0README.md\0M\0jobs/load.py\0";
        let changed = changed_files(names.as_bytes()).expect("names are UTF-8");
        assert_eq!(changed.embedded, ["jobs/load.py"]);
        let changed = changed.sql;
        assert_eq!(
            changed.files,
            [
                "models/plain.sql",
                "models/café.sql",
                "models/quo\"te.sql",
                "models/upper.SQL",
                "tests/assert_positive.sql",
                "dbt_packages/pkg/models/m.sql",
                // A folder named `macros` under the model path holds models.
                "models/macros/helper.sql",
            ]
        );
        let skipped: Vec<_> = changed
            .skipped
            .iter()
            .map(|s| (s.path.to_string_lossy().into_owned(), s.reason.to_string()))
            .collect();
        assert_eq!(
            skipped,
            [(
                "macros/grants.sql".to_string(),
                "in a macro path of dbt_project.yml: macro definitions, not statements".to_string()
            )]
        );
    }

    // A changed file is a macro file where a dbt project the commit holds
    // says: under its `macro-paths`, wherever they point, an installed
    // package's own read from the package's `dbt_project.yml`, a project
    // nested in a package its own. A file no project's macro path holds is
    // none.
    #[test]
    fn a_changed_file_is_a_macro_file_where_its_project_says() {
        let projects = super::ProjectsAtCommit::of_files(&[
            (
                "transform/shop/dbt_project.yml",
                "name: 'shop'\nmacro-paths: [\"my_macros\", \"./shared/macros/\", \"../common/macros\"]\npackages-install-path: vendor\n",
            ),
            (
                "transform/shop/vendor/pkg/dbt_project.yml",
                "name: 'pkg'\nmacro-paths: [\"pmacros\"]\n",
            ),
            (
                "transform/shop/vendor/pkg/integration_tests/dbt_project.yml",
                "name: 'pkg_tests'\n",
            ),
        ]);
        let names = "M\0transform/shop/my_macros/a.sql\0M\0transform/shop/shared/macros/b.sql\0\
                     M\0transform/shop/macros/c.sql\0M\0transform/shop/vendor/pkg/pmacros/d.sql\0\
                     M\0transform/shop/vendor/pkg/macros/e.sql\0M\0transform/shop/vendor/bare/macros/f.sql\0\
                     M\0transform/shop/models/g.sql\0M\0scripts/macros/h.sql\0\
                     M\0transform/shop/vendor/pkg/integration_tests/macros/i.sql\0\
                     M\0transform/common/macros/j.sql\0M\0transform/common/models/k.sql\0";
        let changed = changed_files_among(names.as_bytes(), &projects).expect("names are UTF-8");
        let skipped: Vec<_> = changed
            .sql
            .skipped
            .iter()
            .map(|s| s.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            skipped,
            [
                "transform/shop/my_macros/a.sql",
                "transform/shop/shared/macros/b.sql",
                "transform/shop/vendor/pkg/pmacros/d.sql",
                // A package without a `dbt_project.yml` has dbt's default.
                "transform/shop/vendor/bare/macros/f.sql",
                "transform/shop/vendor/pkg/integration_tests/macros/i.sql",
                "transform/common/macros/j.sql",
            ]
        );
        assert_eq!(
            changed.sql.files,
            [
                "transform/shop/macros/c.sql",
                "transform/shop/vendor/pkg/macros/e.sql",
                "transform/shop/models/g.sql",
                "scripts/macros/h.sql",
                "transform/common/models/k.sql",
            ]
        );
    }

    // A commit's project whose macro path is `..` takes no file another
    // project is around, nor a file in no project: it holds only its own
    // project's files, and the skip names it.
    #[test]
    fn a_parent_macro_path_at_a_commit_claims_only_its_own_projects_files() {
        let names = "A\0tools/dbt_project.yml\0M\0shop/models/m.sql\0M\0shop/macros/a.sql\0\
                     M\0scripts/load.sql\0M\0tools/t.sql\0";
        let projects = super::ProjectsAtCommit::of_files(&[
            ("shop/dbt_project.yml", "name: 'shop'\n"),
            (
                "tools/dbt_project.yml",
                "name: 'tools'\nmacro-paths: [\"..\"]\n",
            ),
        ]);
        let changed = changed_files_among(names.as_bytes(), &projects).expect("names are UTF-8");
        assert_eq!(changed.sql.files, ["shop/models/m.sql", "scripts/load.sql"]);
        let skipped: Vec<_> = changed
            .sql
            .skipped
            .iter()
            .map(|s| format!("{}: {}", s.path.display(), s.reason))
            .collect();
        assert_eq!(
            skipped,
            [
                "shop/macros/a.sql: in a macro path of shop/dbt_project.yml: macro definitions, not statements",
                "tools/t.sql: in a macro path of tools/dbt_project.yml: macro definitions, not statements",
            ]
        );
    }

    // dbt reads only `.sql` files of a macro path: a file of another SQL
    // name there is SQL.
    #[test]
    fn only_a_sql_file_of_a_macro_path_is_a_macro_file() {
        let changed =
            changed_files(b"M\0macros/m.sql\0M\0macros/grant.pgsql\0").expect("names are UTF-8");
        assert_eq!(changed.sql.files, ["macros/grant.pgsql"]);
        let skipped: Vec<_> = changed
            .sql
            .skipped
            .iter()
            .map(|s| s.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(skipped, ["macros/m.sql"]);
    }

    #[test]
    fn a_changed_name_that_is_not_utf8_is_an_error() {
        let error = changed_files(b"M\0models/\xff.sql\0").expect_err("not UTF-8");
        assert!(error.contains("not valid UTF-8"), "{error}");
        let error = changed_files(b"M\0jobs/\xff.py\0").expect_err("not UTF-8");
        assert!(error.contains("not valid UTF-8"), "{error}");
    }

    #[test]
    fn a_name_that_is_not_utf8_of_a_file_no_run_reads_is_listed_as_written() {
        let changed = changed_files(b"M\0assets/caf\xe9.png\0A\0x.sq\xff\0M\0models/a.sql\0")
            .expect("only names of files read must be UTF-8");
        assert_eq!(changed.sql.files, ["models/a.sql"]);
        assert!(changed.sql.skipped.is_empty());
        assert!(changed.embedded.is_empty());
        assert_eq!(
            other_paths(&changed),
            ["assets/caf\u{fffd}.png: ", "x.sq\u{fffd}: "]
        );
    }

    #[test]
    fn a_moved_sql_file_keeps_its_former_path_and_a_file_moved_off_sql_is_removed() {
        let listing = b"R100\0legacy.sql\0archive/legacy.sql\0\
                        R087\0q.sql\0q.txt\0\
                        R100\0notes.txt\0n.sql\0\
                        R095\0macros/m.sql\0models/m.sql\0\
                        C090\0a.sql\0b.sql\0";
        let changed = changed_files(listing).expect("names are UTF-8");
        assert_eq!(
            changed.sql.files,
            [
                "archive/legacy.sql",
                "q.sql",
                "n.sql",
                "models/m.sql",
                "b.sql"
            ]
        );
        assert_eq!(
            changed.sql.renamed_from.into_iter().collect::<Vec<_>>(),
            [("archive/legacy.sql".to_string(), "legacy.sql".to_string())]
        );
        let skipped: Vec<_> = changed
            .sql
            .skipped
            .iter()
            .map(|s| s.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(skipped, ["macros/m.sql"]);
    }
}

/// The root of the git repository the working directory is in.
pub fn get_git_repo_root() -> Option<PathBuf> {
    repository_root_of(Path::new("."))
}

/// The root of the git repository `dir` is in, as git names it; `None`
/// outside any repository or where git cannot be run.
pub(crate) fn repository_root_of(dir: &Path) -> Option<PathBuf> {
    use std::process::Command;

    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8(output.stdout).ok()?;
    let path = stdout.trim();
    if path.is_empty() {
        None
    } else {
        Some(PathBuf::from(path))
    }
}

/// Convert a git-relative path to an absolute path using the repo root
pub fn make_absolute_path(relative_path: &str, git_root: Option<&Path>) -> String {
    if let Some(root) = git_root {
        root.join(relative_path).display().to_string()
    } else {
        // Fallback: try to use current dir
        if let Ok(cwd) = std::env::current_dir() {
            cwd.join(relative_path).display().to_string()
        } else {
            relative_path.to_string()
        }
    }
}

/// The two commits a `base..head` or `base...head` argument names, as git
/// reads it: a side left empty is `HEAD`, and `base...head` is the range
/// from the merge base of the two to `head`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRange {
    pub base: String,
    pub head: String,
}

/// Why a commit range, or what it changes, could not be read from git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeError {
    /// The argument is not `base..head` or `base...head`.
    Malformed(String),
    /// The command does not run in a git repository.
    NotARepository,
    /// A side names no commit the repository holds; `shallow` when the
    /// repository is a shallow clone, which holds only part of its history.
    MissingCommit { rev: String, shallow: bool },
    /// Git could not give the merge base of a `base...head` range.
    MergeBase {
        base: String,
        head: String,
        reason: String,
    },
    /// A path argument matches no file at either commit of the range.
    PathMatchesNothing {
        path: String,
        base: String,
        head: String,
    },
    /// The name of a changed file a run reads is not UTF-8.
    NameNotUtf8(String),
    /// Git could not be run, or failed.
    Git(String),
}

impl std::fmt::Display for RangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RangeError::Malformed(range) => write!(
                f,
                "commit range must be in format 'base..head' or 'base...head' (e.g., main..HEAD), not '{}'",
                range
            ),
            RangeError::NotARepository => f.write_str(
                "not a git repository: a commit range is read from the repository the command runs in",
            ),
            RangeError::MissingCommit { rev, shallow: true } => write!(
                f,
                "'{}' is not a commit in this clone, which is shallow: fetch the history the range needs (GitHub actions/checkout: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`; Bitbucket Pipelines: `clone: depth: full`; Azure Pipelines checkout: `fetchDepth: 0`)",
                rev
            ),
            RangeError::MissingCommit {
                rev,
                shallow: false,
            } => write!(
                f,
                "'{}' names no commit in this repository: fetch it (`git fetch origin <branch>`) or name a commit the repository holds",
                rev
            ),
            RangeError::PathMatchesNothing { path, base, head } => write!(
                f,
                "'{}' matches no file at {} or {}",
                path, base, head
            ),
            RangeError::NameNotUtf8(name) => {
                write!(f, "changed file name is not valid UTF-8: {}", name)
            }
            RangeError::Git(reason) => f.write_str(reason),
            RangeError::MergeBase { base, head, reason } => write!(
                f,
                "no merge base of '{}' and '{}': {}",
                base, head, reason
            ),
        }
    }
}

impl std::error::Error for RangeError {}

impl CommitRange {
    /// The range `range` names.
    pub fn resolve(range: &str) -> Result<Self, RangeError> {
        let (base, head, symmetric) = match range.split_once("...") {
            Some((base, head)) => (base, head, true),
            None => match range.split_once("..") {
                Some((base, head)) => (base, head, false),
                None => return Err(RangeError::Malformed(range.to_string())),
            },
        };
        if base.is_empty() && head.is_empty() {
            return Err(RangeError::Malformed(range.to_string()));
        }
        let side = |rev: &str| if rev.is_empty() { "HEAD" } else { rev }.to_string();
        let (base, head) = (side(base), side(head));
        if !git_succeeds(&["rev-parse", "--git-dir"])? {
            return Err(RangeError::NotARepository);
        }
        for rev in [&base, &head] {
            if !holds_commit(rev)? {
                return Err(RangeError::MissingCommit {
                    rev: rev.clone(),
                    shallow: is_shallow()?,
                });
            }
        }
        let base = if symmetric {
            merge_base(&base, &head)?
        } else {
            base
        };
        Ok(CommitRange { base, head })
    }

    /// Refuse the first of `paths` that matches no file the range holds at
    /// its base or its head, read as `git diff` reads a path argument.
    pub fn check_paths(&self, paths: &[String]) -> Result<(), RangeError> {
        if paths.is_empty() {
            return Ok(());
        }
        let empty = empty_tree()?;
        for path in paths {
            if !holds_under(&empty, &self.head, path)? && !holds_under(&empty, &self.base, path)? {
                return Err(RangeError::PathMatchesNothing {
                    path: path.clone(),
                    base: self.base.clone(),
                    head: self.head.clone(),
                });
            }
        }
        Ok(())
    }
}

/// A git failure, from what it wrote on stderr.
fn git_failed(command: &str, stderr: &[u8]) -> RangeError {
    RangeError::Git(format!(
        "git {} failed: {}",
        command,
        String::from_utf8_lossy(stderr)
    ))
}

/// A git process that could not be started.
fn git_not_run(e: std::io::Error) -> RangeError {
    RangeError::Git(format!("Failed to run git: {}", e))
}

/// Whether `rev` names a commit the repository holds.
pub fn holds_commit(rev: &str) -> Result<bool, RangeError> {
    let commit = format!("{}^{{commit}}", rev);
    git_succeeds(&[
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        &commit,
    ])
}

/// Whether git exits with success on `args`, its output discarded.
fn git_succeeds(args: &[&str]) -> Result<bool, RangeError> {
    use std::process::{Command, Stdio};

    Command::new("git")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .map_err(git_not_run)
}

/// Whether the repository is a shallow clone.
fn is_shallow() -> Result<bool, RangeError> {
    use std::process::Command;

    let output = Command::new("git")
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .map_err(git_not_run)?;
    Ok(String::from_utf8_lossy(&output.stdout).trim() == "true")
}

/// The commit `git merge-base` gives for `base` and `head`.
fn merge_base(base: &str, head: &str) -> Result<String, RangeError> {
    use std::process::Command;

    let failed = |reason: String| RangeError::MergeBase {
        base: base.to_string(),
        head: head.to_string(),
        reason,
    };
    let output = Command::new("git")
        .args(["merge-base", "--end-of-options", base, head])
        .output()
        .map_err(|e| failed(format!("Failed to run git: {}", e)))?;
    let found = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || found.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(failed(if stderr.is_empty() {
            "the two share no history".to_string()
        } else {
            stderr
        }));
    }
    Ok(found)
}

/// The SQL files a commit range changes, as paths from the repository root:
/// those to read, and the macro files of the dbt projects the commits hold
/// ([`macro_path_owner`]), which are listed as skipped. Every changed SQL
/// file is in one of the two. A file of `files` the range moves from another
/// SQL file's path has that path at the base in `renamed_from`.
#[derive(Debug, Default)]
pub struct ChangedSqlFiles {
    pub files: Vec<String>,
    pub skipped: Vec<SkippedFile>,
    pub renamed_from: std::collections::BTreeMap<String, String>,
}

impl ChangedSqlFiles {
    /// Whether the range changes no SQL file at all.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.skipped.is_empty()
    }
}

/// Whether the range changes a SQL file under `paths`, a macro file among
/// them, read from the listing alone.
pub fn changes_sql_files(base: &str, head: &str, paths: &[String]) -> Result<bool, RangeError> {
    let listing = raw_listing(base, head, paths, None)?;
    Ok(listed(&listing)?.iter().any(|entry| {
        std::iter::once(entry.name)
            .chain(entry.from)
            .any(|name| has_sql_extension(Path::new(String::from_utf8_lossy(name).as_ref())))
    }))
}

/// Every path a commit range changes, as git lists it: the SQL files a run
/// reads ([`SqlNames`]) and the macro files beside them; the Python and
/// notebook files `--scan-embedded` extracts SQL from; and every other path,
/// each with what a run makes of it.
#[derive(Debug, Default)]
pub struct ChangedFiles {
    pub sql: ChangedSqlFiles,
    pub embedded: Vec<String>,
    /// Each other path: not read as SQL, a submodule entry, or a dbt
    /// project's configuration, which is not compared.
    pub others: Vec<CoverageEntry>,
    /// The path at the base of each path the range moves without changing
    /// its kind, by its path at the head.
    pub moved_from: std::collections::BTreeMap<String, String>,
}

/// For each of the resources, of the dbt project at a root (from the
/// repository root) as a commit holds it, whether dbt writes that
/// documentation into the warehouse as comments; `None` where it cannot be
/// told ([`Extension::persists_docs`](crate::extension::Extension::persists_docs)).
pub type PersistsDocs<'a> = &'a dyn Fn(&str, &Path, &[DocumentedResource]) -> Vec<Option<bool>>;

/// The files changed between two commits under `paths`, as
/// [`ChangedFiles`] sorts them, `names` saying which are SQL; `persists`
/// tells whether a description a properties file changes is written into
/// the warehouse.
pub fn get_changed_files(
    base: &str,
    head: &str,
    paths: &[String],
    names: &SqlNames,
    persists: PersistsDocs<'_>,
) -> Result<ChangedFiles, RangeError> {
    changed_between(base, head, paths, names, Listing::Every, persists)
}

/// What a listing of paths keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// Every path, each with what a run makes of it.
    Every,
    /// The SQL, macro and embedded files alone: no dbt project is read for
    /// a path of any other kind.
    Read,
}

/// The paths changed between two commits under `paths`, as [`ChangedFiles`]
/// sorts them, keeping what `listing` says.
fn changed_between(
    base: &str,
    head: &str,
    paths: &[String],
    names: &SqlNames,
    listing: Listing,
    persists: PersistsDocs<'_>,
) -> Result<ChangedFiles, RangeError> {
    let listing_text = raw_listing(base, head, paths, None)?;
    let mut entries = listed(&listing_text)?;
    // A file moved into the paths from outside them is listed there as
    // added; the moves of the whole tree give the path it had at the base.
    // A listing of the whole tree holds every move already.
    let moves = if entries
        .iter()
        .any(|entry| entry.status == ListedStatus::Added)
        && !names_whole_tree(paths)?
    {
        raw_listing(base, head, &[], Some("--diff-filter=R"))?
    } else {
        Vec::new()
    };
    let moved_from: std::collections::BTreeMap<&[u8], &[u8]> = listed(&moves)?
        .into_iter()
        .filter_map(|entry| Some((entry.name, entry.from?)))
        .collect();
    for entry in entries
        .iter_mut()
        .filter(|entry| entry.status == ListedStatus::Added)
    {
        entry.from = moved_from.get(entry.name).copied();
    }
    // A file is a macro file, or a project's configuration, where it is one
    // at either commit. A macro path may point anywhere, so a `.sql` file
    // reads every project of the tree; a path no run reads as SQL reads only
    // the projects above it.
    let named: Vec<PathBuf> = entries
        .iter()
        .flat_map(|entry| std::iter::once(entry.name).chain(entry.from))
        .map(|name| PathBuf::from(String::from_utf8_lossy(name).as_ref()))
        .collect();
    let sql: Vec<PathBuf> = named
        .iter()
        .filter(|path| has_sql_extension(path))
        .cloned()
        .collect();
    let others: Vec<PathBuf> = match listing {
        Listing::Every => named
            .into_iter()
            .filter(|path| !names.is_sql(path) && !has_embedded_extension(path))
            .collect(),
        Listing::Read => Vec::new(),
    };
    let projects_at = |commit: &str| match sql.is_empty() {
        false => ProjectsAtCommit::read(commit, &sql),
        true => ProjectsAtCommit::read_above(commit, &others),
    };
    let (at_base, at_head) = (projects_at(base)?, projects_at(head)?);
    let sorting = Sorting {
        names,
        macro_owner: |path: &Path| {
            macro_path_owner(&at_base, path).or_else(|| macro_path_owner(&at_head, path))
        },
        // A change to a project's YAML that only rewords its documentation
        // changes nothing a run compares.
        config_project: |path: &Path| {
            dbt_config_project(&at_base, path)
                .or_else(|| dbt_config_project(&at_head, path))
                .filter(|root| !documentation_only(base, head, path, root, persists))
        },
        listing,
    };
    sort_changed(entries, &sorting)
}

/// Whether the YAML file `path`, of the dbt project at `root`, differs
/// between `base` and `head` only in the documentation it gives
/// ([`without_documentation`]), none of which dbt writes into the warehouse
/// at either commit (`persists`). A file either commit does not hold, or
/// that is not YAML, differs in more.
fn documentation_only(
    base: &str,
    head: &str,
    path: &Path,
    root: &Path,
    persists: PersistsDocs<'_>,
) -> bool {
    let Some(name) = path.to_str() else {
        return false;
    };
    let read = |commit: &str| {
        let text = read_file_at_commit(commit, name).ok()?;
        serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&text).ok()
    };
    let (Some(at_base), Some(at_head)) = (read(base), read(head)) else {
        return false;
    };
    let file = DbtYaml::of(path, root);
    if without_documentation(file, at_base.clone()) != without_documentation(file, at_head.clone())
    {
        return false;
    }
    let described = match file {
        DbtYaml::Properties => described_changes(&at_base, &at_head),
        DbtYaml::Project | DbtYaml::Other => Vec::new(),
    };
    described.is_empty()
        || [base, head].into_iter().all(|commit| {
            persists(commit, root, &described)
                .into_iter()
                .all(|persisted| persisted == Some(false))
        })
}

/// What a YAML file of a dbt project is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DbtYaml {
    /// `dbt_project.yml`.
    Project,
    /// A properties file.
    Properties,
    /// `packages.yml` or `dependencies.yml`.
    Other,
}

impl DbtYaml {
    fn of(path: &Path, root: &Path) -> Self {
        let at_root = path.parent() == Some(root);
        match path.file_name().and_then(|name| name.to_str()) {
            Some(PROJECT_FILE) if at_root => DbtYaml::Project,
            Some("packages.yml" | "dependencies.yml") if at_root => DbtYaml::Other,
            Some(_) | None => DbtYaml::Properties,
        }
    }
}

/// The lists of a properties file whose entries are resources dbt reads
/// documentation of (dbt-core's `schema_file_keys_to_resource_types`, and
/// `groups` and `unit_tests`).
const DOCUMENTED_LISTS: [&str; 13] = [
    "models",
    "seeds",
    "snapshots",
    "sources",
    "macros",
    "analyses",
    "exposures",
    "metrics",
    "semantic_models",
    "saved_queries",
    "functions",
    "groups",
    "unit_tests",
];

/// The lists inside a properties entry whose entries carry documentation
/// of their own: columns, model versions, a source's tables, a semantic
/// model's dimensions, entities and measures, a macro's arguments.
const DOCUMENTED_CHILDREN: [&str; 7] = [
    "columns",
    "versions",
    "tables",
    "dimensions",
    "entities",
    "measures",
    "arguments",
];

/// `value`, a YAML file of a dbt project, with the documentation it gives
/// left out: in a properties file, each `description` and `docs` of an
/// entry and of the entries it lists, and the `docs` of their `config`; in
/// `dbt_project.yml`, each `+docs` config of its `models`, `seeds` and
/// `snapshots` blocks.
fn without_documentation(file: DbtYaml, value: serde_yaml_ng::Value) -> serde_yaml_ng::Value {
    use serde_yaml_ng::Value;
    let Value::Mapping(mut top) = value else {
        return value;
    };
    match file {
        DbtYaml::Properties => {
            for list in DOCUMENTED_LISTS {
                if let Some(Value::Sequence(entries)) = top.get_mut(list) {
                    entries.iter_mut().for_each(without_entry_documentation);
                }
            }
        }
        DbtYaml::Project => {
            for block in ["models", "seeds", "snapshots"] {
                if let Some(block) = top.get_mut(block) {
                    without_docs_config(block);
                }
            }
        }
        DbtYaml::Other => {}
    }
    Value::Mapping(top)
}

/// `entry`, an entry of a properties file, without its documentation.
fn without_entry_documentation(entry: &mut serde_yaml_ng::Value) {
    use serde_yaml_ng::Value;
    let Value::Mapping(entry) = entry else {
        return;
    };
    entry.remove("description");
    entry.remove("docs");
    if let Some(Value::Mapping(config)) = entry.get_mut("config") {
        config.remove("docs");
    }
    for list in DOCUMENTED_CHILDREN {
        if let Some(Value::Sequence(children)) = entry.get_mut(list) {
            children.iter_mut().for_each(without_entry_documentation);
        }
    }
}

/// `level`, a level of a `dbt_project.yml` block, without its `+docs`
/// configs, at every level under it.
fn without_docs_config(level: &mut serde_yaml_ng::Value) {
    use serde_yaml_ng::Value;
    let Value::Mapping(level) = level else {
        return;
    };
    level.retain(|key, _| key.as_str().map(str::trim) != Some("+docs"));
    for (_, value) in level.iter_mut() {
        without_docs_config(value);
    }
}

/// The models, seeds and snapshots whose description, or whose columns'
/// descriptions, `head` changes from `base`, two versions of a properties
/// file whose entries are the same apart from their documentation.
fn described_changes(
    base: &serde_yaml_ng::Value,
    head: &serde_yaml_ng::Value,
) -> Vec<DocumentedResource> {
    use serde_yaml_ng::Value;
    let entries = |file: &'_ Value, list: &str| -> Vec<Value> {
        match file.get(list) {
            Some(Value::Sequence(entries)) => entries.clone(),
            Some(_) | None => Vec::new(),
        }
    };
    let mut changed = Vec::new();
    for (list, kind) in [
        ("models", DocumentedKind::Model),
        ("seeds", DocumentedKind::Seed),
        ("snapshots", DocumentedKind::Snapshot),
    ] {
        for (at_base, at_head) in entries(base, list).iter().zip(&entries(head, list)) {
            let Some(name) = at_head.get("name").and_then(|name| name.as_str()) else {
                continue;
            };
            let versions = |entry: &Value| match entry.get("versions") {
                Some(Value::Sequence(versions)) => versions.clone(),
                Some(_) | None => Vec::new(),
            };
            let mut relation = at_base.get("description") != at_head.get("description");
            let mut columns = column_descriptions(at_base) != column_descriptions(at_head);
            for (version_base, version_head) in versions(at_base).iter().zip(&versions(at_head)) {
                relation |= version_base.get("description") != version_head.get("description");
                columns |= column_descriptions(version_base) != column_descriptions(version_head);
            }
            for (differs, part) in [
                (relation, DocumentedPart::Relation),
                (columns, DocumentedPart::Columns),
            ] {
                if differs {
                    changed.push(DocumentedResource {
                        kind,
                        name: name.to_string(),
                        part,
                    });
                }
            }
        }
    }
    changed
}

/// The description of each column `entry` lists, in order.
fn column_descriptions(entry: &serde_yaml_ng::Value) -> Vec<Option<serde_yaml_ng::Value>> {
    match entry.get("columns") {
        Some(serde_yaml_ng::Value::Sequence(columns)) => columns
            .iter()
            .map(|column| column.get("description").cloned())
            .collect(),
        Some(_) | None => Vec::new(),
    }
}

/// The roots of the dbt projects `commit` holds whose paths make one of the
/// SQL files of `files` a macro file ([`macro_path_owners`]); each file and
/// root a path from the repository root. No tree is read where `files`
/// holds no SQL file.
pub fn projects_holding_macros(
    commit: &str,
    files: &[PathBuf],
) -> Result<Vec<PathBuf>, RangeError> {
    let sql: Vec<PathBuf> = files
        .iter()
        .filter(|file| has_sql_extension(file))
        .cloned()
        .collect();
    let projects = ProjectsAtCommit::read(commit, &sql)?;
    let mut roots: Vec<PathBuf> = sql
        .iter()
        .flat_map(|file| macro_path_owners(&projects, file))
        .map(|owner| owner.root().to_path_buf())
        .collect();
    roots.sort();
    roots.dedup();
    Ok(roots)
}

/// The dbt projects of a commit: the paths each `dbt_project.yml` it holds
/// names, by its directory, from the repository root.
pub(crate) struct ProjectsAtCommit {
    projects: std::collections::BTreeMap<PathBuf, ProjectPaths>,
}

impl ProjectsAtCommit {
    /// The projects `commit` holds, read where one of `files` may be a
    /// macro file of one; none where `files` is empty. A `dbt_project.yml`
    /// the commit holds and that cannot be read makes a project of dbt's
    /// default paths.
    fn read(commit: &str, files: &[PathBuf]) -> Result<Self, RangeError> {
        use std::process::Command;

        let mut projects = std::collections::BTreeMap::new();
        if files.is_empty() {
            return Ok(ProjectsAtCommit { projects });
        }
        // Each entry `<mode> <type> <object>\t<path>` of the whole tree: a
        // macro path may point anywhere in it.
        let output = Command::new("git")
            .args(["ls-tree", "--full-tree", "-r", "-z", commit])
            .output()
            .map_err(git_not_run)?;
        if !output.status.success() {
            return Err(git_failed("ls-tree", &output.stderr));
        }
        for name in output
            .stdout
            .split(|byte| *byte == 0)
            .filter_map(|entry| std::str::from_utf8(entry).ok())
            .filter_map(|entry| entry.split_once('\t'))
            .filter(|(object, _)| object.split(' ').nth(1) == Some("blob"))
            .map(|(_, name)| name)
            .filter(|name| Path::new(name).file_name() == Some(std::ffi::OsStr::new(PROJECT_FILE)))
        {
            let Some(dir) = Path::new(name).parent() else {
                continue;
            };
            let text = read_file_at_commit(commit, name).ok();
            projects.insert(dir.to_path_buf(), ProjectPaths::read(text.as_deref()));
        }
        Ok(ProjectsAtCommit { projects })
    }

    /// The projects `commit` holds whose `dbt_project.yml` is in a directory
    /// above one of `files`, each a path from the repository root: one git
    /// listing of those files alone, none where `files` is empty.
    fn read_above(commit: &str, files: &[PathBuf]) -> Result<Self, RangeError> {
        use std::process::Command;

        let mut projects = std::collections::BTreeMap::new();
        let candidates: std::collections::BTreeSet<String> = files
            .iter()
            .flat_map(|file| file.ancestors().skip(1))
            .map(|dir| slash_separated(&dir.join(PROJECT_FILE)))
            .collect();
        if candidates.is_empty() {
            return Ok(ProjectsAtCommit { projects });
        }
        let output = Command::new("git")
            .args([
                "--literal-pathspecs",
                "ls-tree",
                "--full-tree",
                "-z",
                commit,
                "--",
            ])
            .args(&candidates)
            .output()
            .map_err(git_not_run)?;
        if !output.status.success() {
            return Err(git_failed("ls-tree", &output.stderr));
        }
        for name in output
            .stdout
            .split(|byte| *byte == 0)
            .filter_map(|entry| std::str::from_utf8(entry).ok())
            .filter_map(|entry| entry.split_once('\t'))
            .filter(|(object, _)| object.split(' ').nth(1) == Some("blob"))
            .map(|(_, name)| name)
        {
            let Some(dir) = Path::new(name).parent() else {
                continue;
            };
            let text = read_file_at_commit(commit, name).ok();
            projects.insert(dir.to_path_buf(), ProjectPaths::read(text.as_deref()));
        }
        Ok(ProjectsAtCommit { projects })
    }

    /// The projects of `files`, each a path from the repository root and
    /// its text.
    #[cfg(test)]
    fn of_files(files: &[(&str, &str)]) -> Self {
        let projects = files
            .iter()
            .filter_map(|(name, text)| {
                let dir = Path::new(name).parent()?;
                Some((dir.to_path_buf(), ProjectPaths::read(Some(text))))
            })
            .collect();
        ProjectsAtCommit { projects }
    }
}

impl ProjectTree for ProjectsAtCommit {
    fn project_at(&self, dir: &Path) -> Option<ProjectPaths> {
        self.projects.get(dir).cloned()
    }

    fn projects(&self) -> Vec<(PathBuf, ProjectPaths)> {
        self.projects
            .iter()
            .map(|(root, paths)| (root.clone(), paths.clone()))
            .collect()
    }
}

/// What `git diff --raw -z` prints for the range under `paths`, with
/// `filter` its `--diff-filter` option where one is given.
fn raw_listing(
    base: &str,
    head: &str,
    paths: &[String],
    filter: Option<&str>,
) -> Result<Vec<u8>, RangeError> {
    use std::process::Command;

    // `-z` makes git print each name as it is, NUL-terminated. Without it a
    // name with a non-ASCII byte, a quote or a backslash comes back quoted
    // and escaped, which is not the name of the file. A moved file is listed
    // with the path it had at the base, and a submodule whose commit changes
    // is listed, whatever the user's git config.
    let mut cmd = Command::new("git");
    cmd.args([
        "diff",
        "--raw",
        "--find-renames",
        "--ignore-submodules=none",
        "-z",
    ]);
    cmd.args(filter);
    cmd.args([&format!("{}..{}", base, head), "--"]);
    cmd.args(paths);

    let output = cmd.output().map_err(git_not_run)?;
    if !output.status.success() {
        return Err(git_failed("diff", &output.stderr));
    }
    Ok(output.stdout)
}

/// The directory the working directory is, from the repository's top
/// directory, as git names it: empty at the top, else ending in `/`.
pub(crate) fn working_prefix() -> Result<String, RangeError> {
    use std::process::Command;

    let output = Command::new("git")
        .args(["rev-parse", "--show-prefix"])
        .output()
        .map_err(git_not_run)?;
    if !output.status.success() {
        return Err(git_failed("rev-parse", &output.stderr));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Whether `paths` name the whole tree: none, or `.` alone run from the
/// repository's top directory.
fn names_whole_tree(paths: &[String]) -> Result<bool, RangeError> {
    if paths.iter().any(|path| path != ".") {
        return Ok(false);
    }
    if paths.is_empty() {
        return Ok(true);
    }
    Ok(working_prefix()?.is_empty())
}

/// The files `commit` holds under `paths` that `listing` keeps, by kind,
/// as paths from the repository root, `names` saying which are SQL: its SQL
/// files (`sql.files`, a macro file of a dbt project left among
/// `sql.skipped`, as a commit range's listing leaves it unread), its
/// embedded files and, listing every path, each other file. Path arguments
/// are read as `git diff` reads them. An error where git cannot list the
/// commit, or where a SQL file's name is not UTF-8.
pub fn files_at_commit_under(
    commit: &str,
    paths: &[String],
    names: &SqlNames,
    listing: Listing,
) -> Result<ChangedFiles, RangeError> {
    // The listing keeps no project configuration, so whether a description
    // is written into the warehouse is never asked.
    let persists =
        |_: &str, _: &Path, resources: &[DocumentedResource]| vec![None; resources.len()];
    changed_between(&empty_tree()?, commit, paths, names, listing, &persists)
}

/// The tree that holds no file: every file a commit holds is a change from
/// it.
fn empty_tree() -> Result<String, RangeError> {
    use std::process::Command;

    let empty = Command::new("git")
        .args(["hash-object", "-t", "tree", "--stdin"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(git_not_run)?;
    if !empty.status.success() {
        return Err(git_failed("hash-object", &empty.stderr));
    }
    Ok(String::from_utf8_lossy(&empty.stdout).trim().to_string())
}

/// Whether `commit` holds a file `path` matches; `empty` is the empty tree.
fn holds_under(empty: &str, commit: &str, path: &str) -> Result<bool, RangeError> {
    use std::process::{Command, Stdio};

    // `--quiet` exits 1 where the path holds a file and 0 where it holds
    // none, listing nothing.
    let output = Command::new("git")
        .args(["diff", "--quiet", empty, commit, "--", path])
        .stdout(Stdio::null())
        .output()
        .map_err(git_not_run)?;
    match output.status.code() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        Some(_) | None => Err(git_failed("diff", &output.stderr)),
    }
}

/// What a review makes of a changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChangedKind {
    /// A SQL file to read.
    Sql,
    /// A macro file of the dbt project whose path decided, listed as
    /// skipped.
    Macro(MacroPathOwner),
    /// A Python or notebook file `--scan-embedded` reads.
    Embedded,
    /// A submodule entry: its files are not in this repository.
    Submodule,
    /// A configuration file of the dbt project at this root.
    DbtConfig(PathBuf),
    /// Any other path, not read as SQL.
    Other,
}

/// What sorts the paths of a listing: which names are SQL, the projects
/// that make a path a macro file or a project's configuration, and what the
/// listing keeps.
struct Sorting<'a, M, C> {
    names: &'a SqlNames,
    macro_owner: M,
    config_project: C,
    listing: Listing,
}

impl ChangedKind {
    /// The kind of the path `name`, a submodule entry where `submodule`.
    fn of<M, C>(name: &[u8], submodule: bool, sorting: &Sorting<'_, M, C>) -> Self
    where
        M: Fn(&Path) -> Option<MacroPathOwner>,
        C: Fn(&Path) -> Option<PathBuf>,
    {
        if submodule {
            return ChangedKind::Submodule;
        }
        // An extension that is not UTF-8 is none of these, so the lossy form
        // tells the files read from the rest.
        let lossy = String::from_utf8_lossy(name);
        let path = Path::new(lossy.as_ref());
        if has_embedded_extension(path) {
            ChangedKind::Embedded
        } else if sorting.names.is_sql(path) {
            macro_file_owner(path, &sorting.macro_owner)
                .map_or(ChangedKind::Sql, ChangedKind::Macro)
        } else if let Some(root) = (sorting.config_project)(path) {
            ChangedKind::DbtConfig(root)
        } else {
            ChangedKind::Other
        }
    }

    /// Whether `self` and `other` are the same kind, whichever project
    /// owns a macro file or a configuration file.
    fn is_kind_of(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

impl ChangedFiles {
    /// List `name`, a path of `kind`, where its kind belongs, a path no run
    /// reads only where the listing keeps every path. A file read whose name
    /// is not UTF-8 is an error; any other path is listed by its name with
    /// each byte that is not UTF-8 replaced.
    fn push(&mut self, name: &[u8], kind: ChangedKind, listing: Listing) -> Result<(), RangeError> {
        let lossy = || String::from_utf8_lossy(name).into_owned();
        match (&kind, listing) {
            (
                ChangedKind::Submodule | ChangedKind::DbtConfig(_) | ChangedKind::Other,
                Listing::Read,
            ) => return Ok(()),
            (
                ChangedKind::Sql | ChangedKind::Macro(_) | ChangedKind::Embedded,
                Listing::Every | Listing::Read,
            )
            | (
                ChangedKind::Submodule | ChangedKind::DbtConfig(_) | ChangedKind::Other,
                Listing::Every,
            ) => {}
        }
        match kind {
            ChangedKind::Sql => self.sql.files.push(utf8_name(name)?.to_string()),
            ChangedKind::Macro(owner) => self.sql.skipped.push(SkippedFile {
                path: Path::new(utf8_name(name)?).to_path_buf(),
                reason: SkipReason::MacroDirectory(owner),
            }),
            ChangedKind::Embedded => self.embedded.push(utf8_name(name)?.to_string()),
            ChangedKind::Submodule => self.others.push(CoverageEntry::new(
                lossy(),
                Coverage::NotCovered {
                    reason: Unread::Submodule,
                },
            )),
            ChangedKind::DbtConfig(root) => self.others.push(CoverageEntry::new(
                lossy(),
                Coverage::NotCovered {
                    reason: Unread::DbtConfig {
                        project_file: slash_separated(&root.join(PROJECT_FILE)),
                    },
                },
            )),
            ChangedKind::Other => self
                .others
                .push(CoverageEntry::new(lossy(), Coverage::NotSql)),
        }
        Ok(())
    }
}

fn utf8_name(name: &[u8]) -> Result<&str, RangeError> {
    std::str::from_utf8(name)
        .map_err(|_| RangeError::NameNotUtf8(String::from_utf8_lossy(name).into_owned()))
}

/// How `git diff --raw` says an entry changed, as far as a run reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListedStatus {
    /// `A`: the head adds the file.
    Added,
    /// `R`: the file moved from another path.
    Renamed,
    /// `C`: the file was copied from another path, which keeps it.
    Copied,
    /// Any other: modified, deleted, its type changed, unmerged.
    Changed,
}

impl ListedStatus {
    fn of(field: &[u8]) -> Self {
        match field.first() {
            Some(b'A') => ListedStatus::Added,
            Some(b'R') => ListedStatus::Renamed,
            Some(b'C') => ListedStatus::Copied,
            Some(_) | None => ListedStatus::Changed,
        }
    }
}

/// One entry `git diff --raw -z` prints: its status, whether a side of it
/// is a submodule, its path, and for a moved file the path it had at the
/// base.
struct Listed<'a> {
    status: ListedStatus,
    submodule: bool,
    from: Option<&'a [u8]>,
    name: &'a [u8],
}

/// The mode git gives a submodule entry.
const SUBMODULE_MODE: &[u8] = b"160000";

/// The entries of a `git diff --raw -z` listing: each a header
/// `:<mode> <mode> <object> <object> <status>`, then its path, or for a move
/// or a copy its two paths.
fn listed(listing: &[u8]) -> Result<Vec<Listed<'_>>, RangeError> {
    let unreadable =
        || RangeError::Git("git diff listing holds an entry it cannot read".to_string());
    let mut entries = Vec::new();
    let mut fields = listing.split(|byte| *byte == 0).filter(|f| !f.is_empty());
    while let Some(header) = fields.next() {
        let header = header.strip_prefix(b":").ok_or_else(unreadable)?;
        let parts: Vec<&[u8]> = header.split(|byte| *byte == b' ').collect();
        let [base_mode, head_mode, _, _, status] = parts.as_slice() else {
            return Err(unreadable());
        };
        let submodule = *base_mode == SUBMODULE_MODE || *head_mode == SUBMODULE_MODE;
        let mut path = || {
            fields
                .next()
                .ok_or_else(|| RangeError::Git("git diff listing ends inside an entry".to_string()))
        };
        let status = ListedStatus::of(status);
        // A move names its former path first; a copy leaves its source
        // where it was.
        let (from, name) = match status {
            ListedStatus::Renamed => (Some(path()?), path()?),
            ListedStatus::Copied => {
                path()?;
                (None, path()?)
            }
            ListedStatus::Added | ListedStatus::Changed => (None, path()?),
        };
        entries.push(Listed {
            status,
            submodule,
            from,
            name,
        });
    }
    Ok(entries)
}

/// Sort `entries` as `sorting` says: the SQL files to read, the macro files
/// to list as skipped, the Python and notebook files, and every other path.
/// A SQL, Python or notebook file whose name is not UTF-8 is an error. A SQL
/// file moved from another SQL file's path is read at the base under that
/// path; a file moved to a name of another kind leaves its former path
/// removed.
fn sort_changed<M, C>(
    entries: Vec<Listed<'_>>,
    sorting: &Sorting<'_, M, C>,
) -> Result<ChangedFiles, RangeError>
where
    M: Fn(&Path) -> Option<MacroPathOwner>,
    C: Fn(&Path) -> Option<PathBuf>,
{
    let mut changed = ChangedFiles::default();
    for Listed {
        from,
        name,
        submodule,
        ..
    } in entries
    {
        let kind = ChangedKind::of(name, submodule, sorting);
        let Some(from) = from else {
            changed.push(name, kind, sorting.listing)?;
            continue;
        };
        let from_kind = ChangedKind::of(from, submodule, sorting);
        if kind == ChangedKind::Sql && from_kind == ChangedKind::Sql {
            changed
                .sql
                .renamed_from
                .insert(utf8_name(name)?.to_string(), utf8_name(from)?.to_string());
        }
        let moved_across_kinds = !kind.is_kind_of(&from_kind);
        if !moved_across_kinds {
            changed.moved_from.insert(
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(from).into_owned(),
            );
        }
        changed.push(name, kind, sorting.listing)?;
        if moved_across_kinds {
            changed.push(from, from_kind, sorting.listing)?;
        }
    }
    Ok(changed)
}

/// Get file content at a specific commit
pub fn get_file_at_commit(commit: &str, file_path: &str) -> Result<String, String> {
    read_file_at_commit(commit, file_path).map_err(|e| e.to_string())
}

/// Why a file could not be read at a commit.
#[derive(Debug, Clone)]
pub enum FileAtCommitError {
    /// The commit does not hold the file.
    Absent(String),
    /// The commit holds something at the path and it could not be read as
    /// a file.
    Unreadable(UnreadAtCommit),
}

/// What a commit holds at a path that cannot be read as a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnreadAtCommit {
    /// A symbolic link, which is not followed.
    SymbolicLink,
    /// A submodule, whose files are not in this repository.
    Submodule,
    /// A file whose bytes are not text, as the message says.
    NotText(String),
    /// Git failed, as the message says.
    Git(String),
}

impl UnreadAtCommit {
    /// Why the file's SQL was not read, as a coverage ledger records it;
    /// `at` the side of the change, for the base side.
    pub fn unread(self, at: Option<At>) -> Unread {
        match self {
            UnreadAtCommit::SymbolicLink => Unread::SymbolicLink {
                at,
                detail: UnreadAtCommit::SymbolicLink.to_string(),
            },
            UnreadAtCommit::Submodule => Unread::Submodule,
            UnreadAtCommit::NotText(detail) => Unread::NotText { at, detail },
            UnreadAtCommit::Git(detail) => Unread::Unreadable { at, detail },
        }
    }
}

impl std::fmt::Display for UnreadAtCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnreadAtCommit::SymbolicLink => {
                f.write_str("symbolic link: a committed link is not followed")
            }
            UnreadAtCommit::Submodule => {
                f.write_str("submodule: its files are not in this repository")
            }
            UnreadAtCommit::NotText(message) | UnreadAtCommit::Git(message) => f.write_str(message),
        }
    }
}

impl std::fmt::Display for FileAtCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileAtCommitError::Absent(reason) => f.write_str(reason),
            FileAtCommitError::Unreadable(reason) => reason.fmt(f),
        }
    }
}

impl std::error::Error for FileAtCommitError {}

/// The text of `file_path` as of `commit`, telling a file the commit does
/// not hold from one it holds and cannot read. A symbolic link and a
/// submodule are held and not read: the text of a link is its target's
/// path, and a submodule's files are not in this repository.
pub fn read_file_at_commit(commit: &str, file_path: &str) -> Result<String, FileAtCommitError> {
    read_source_at_commit(commit, file_path).map(|source| source.text)
}

/// [`read_file_at_commit`], with the encoding the committed bytes are in.
pub(crate) fn read_source_at_commit(
    commit: &str,
    file_path: &str,
) -> Result<lexega_core::extract::SourceText, FileAtCommitError> {
    use std::process::Command;

    // What the commit holds at the path, by its mode: `<mode> <type>
    // <object>\t<path>`, nothing when it holds nothing there. The path is
    // taken as written, not as a pattern.
    let listed = Command::new("git")
        .args([
            "--literal-pathspecs",
            "ls-tree",
            "--full-tree",
            "-z",
            commit,
            "--",
            file_path,
        ])
        .output()
        .map_err(|e| {
            FileAtCommitError::Unreadable(UnreadAtCommit::Git(format!(
                "Failed to run git ls-tree: {}",
                e
            )))
        })?;
    if !listed.status.success() {
        return Err(FileAtCommitError::Unreadable(UnreadAtCommit::Git(format!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&listed.stderr)
        ))));
    }
    let entry = String::from_utf8_lossy(&listed.stdout);
    match entry.split(' ').next().filter(|mode| !mode.is_empty()) {
        None => {
            return Err(FileAtCommitError::Absent(format!(
                "{} does not hold {}",
                commit, file_path
            )))
        }
        // A directory stands where the file was.
        Some("040000") => {
            return Err(FileAtCommitError::Absent(format!(
                "{} holds a directory at {}",
                commit, file_path
            )))
        }
        Some("120000") => return Err(FileAtCommitError::Unreadable(UnreadAtCommit::SymbolicLink)),
        Some("160000") => return Err(FileAtCommitError::Unreadable(UnreadAtCommit::Submodule)),
        Some(_) => {}
    }

    let object = format!("{}:{}", commit, file_path);
    let output = Command::new("git")
        .args(["show", &object])
        .output()
        .map_err(|e| {
            FileAtCommitError::Unreadable(UnreadAtCommit::Git(format!(
                "Failed to run git show: {}",
                e
            )))
        })?;

    if !output.status.success() {
        return Err(FileAtCommitError::Unreadable(UnreadAtCommit::Git(format!(
            "git show failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ))));
    }

    lexega_core::extract::decode_source(&output.stdout).map_err(|e| {
        FileAtCommitError::Unreadable(UnreadAtCommit::NotText(super::io::not_text_reason(&e)))
    })
}
