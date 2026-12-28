// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `ci` — CI entry point that selects the analysis scope from
//! the pipeline's own event context.
//!
//! Pull/merge-request events run a change-scoped `review` against the
//! detected base; push and scheduled events run a snapshot `analyze`.
//! Options are forwarded verbatim to the underlying command, so `ci`
//! supports exactly what those commands support and can never lag them.
//! Outside CI it exits with guidance instead of guessing.

use super::ci_env::CiPlatform;
use super::cmd_analyze::{AnalyzeOption, ANALYZE_OPTIONS};
use super::cmd_review::REVIEW_OPTIONS;
use super::extension::Extension;
use super::options::{
    fail, refuse, split_at_end_of_options, Arg, Arity, Declaration, Grammar, Missing, OptionTable,
    Parser, HELP,
};
use crate::option_table;
use std::env;
use std::process;

/// An option `ci` reads itself, with its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CiArg {
    Snapshot,
    Range(String),
    Help,
}

option_table! {
    /// The options `ci` reads itself; every other argument goes on to
    /// `review` or `analyze`.
    pub enum CiOption for CiArg in CI_OPTIONS {
        Snapshot = Declaration::flag("--snapshot")
            .help(&["Force snapshot mode (skip detection)"]),
        Range(text) = Declaration::text(
            "--range",
            "<BASE..HEAD>",
            Missing::Says("--range requires a value (BASE..HEAD)"),
        )
        .once()
        .help(&["Force change mode with an explicit range"]),
        Help = HELP,
    }
}

/// What the CI event tells us to measure.
enum CiMode {
    /// PR/MR event — review `base..HEAD`.
    Change { range: String, detail: String },
    /// Push/schedule — snapshot of the checked-out tree.
    Snapshot { detail: String },
}

/// What a run of `ci` measures, with its own options taken out of what it
/// was given.
struct CiRun {
    mode: CiMode,
    paths: Vec<String>,
    options: Vec<String>,
}

/// The commit range a run of `ci` given `args` reviews; `None` where it
/// analyzes the tree as it is. Exits as the run would where it is given
/// what `ci` refuses, or runs outside CI.
pub fn reviewed_range(args: &[String], ext: &dyn Extension) -> Option<String> {
    match run_of(args, ext).mode {
        CiMode::Change { range, .. } => Some(range),
        CiMode::Snapshot { .. } => None,
    }
}

/// Whether `args` ask for the help of `ci`.
pub fn asks_for_help(args: &[String]) -> bool {
    CI_OPTIONS.mentions(&args[2..], CiOption::Help)
}

pub fn handle_ci_command(args: &[String], ext: &dyn Extension) {
    if asks_for_help(args) {
        super::usage::print_ci_usage(&args[0], ext);
        return;
    }
    let CiRun {
        mode,
        paths,
        options,
    } = run_of(args, ext);
    let recursion = recursion_flag(&options);
    match mode {
        CiMode::Change { range, detail } => {
            eprintln!("ci: {} → reviewing {}", detail, range);
            let mut forwarded = vec![args[0].clone(), "review".to_string(), range];
            forwarded.extend(paths);
            forwarded.extend(recursion);
            forwarded.extend(options);
            crate::dispatch(&forwarded, ext);
        }
        CiMode::Snapshot { detail } => {
            eprintln!("ci: {} → analyzing current state", detail);
            let mut forwarded = vec![args[0].clone(), "analyze".to_string()];
            forwarded.extend(snapshot_paths(paths, &options));
            forwarded.extend(recursion);
            let (options, dropped) = strip_review_only_options(options);
            for flag in dropped {
                eprintln!("ci: no pull request on this run — ignoring {}", flag);
            }
            forwarded.extend(options);
            crate::dispatch(&forwarded, ext);
        }
    }
}

fn run_of(args: &[String], ext: &dyn Extension) -> CiRun {
    // ci-only overrides — consumed here, never forwarded.
    let mut forced_snapshot = false;
    let mut forced_range: Option<String> = None;
    let mut remaining: Vec<String> = Vec::new();
    for arg in Parser::new(args, 2, Grammar::PASS_THROUGH, |arg| CI_OPTIONS.find(arg)) {
        match arg {
            Ok(Arg::Positional(arg)) => remaining.push(arg.to_string()),
            Ok(Arg::Option(arg)) => match arg {
                CiArg::Snapshot => forced_snapshot = true,
                CiArg::Range(range) => forced_range = Some(range),
                CiArg::Help => {
                    super::usage::print_ci_usage(&args[0], ext);
                    process::exit(0);
                }
            },
            Err(error) => refuse(&error, || super::usage::print_ci_usage(&args[0], ext)),
        }
    }
    if forced_snapshot && forced_range.is_some() {
        fail("--snapshot and --range are mutually exclusive");
    }

    let (paths, options) = split_paths_and_options(&remaining);

    // A path after the options started would be forwarded as an EXTRA
    // positional and double-analyze the tree — refuse instead of guessing.
    if let Some(stray) = find_misplaced_positional(&options) {
        eprintln!(
            "Error: '{}' looks like a path but appears after the options started.",
            stray
        );
        eprintln!(
            "Paths must come before options: {} ci [PATHS...] [OPTIONS]",
            args[0]
        );
        process::exit(1);
    }

    let mode = if forced_snapshot {
        CiMode::Snapshot {
            detail: "--snapshot".to_string(),
        }
    } else if let Some(range) = forced_range {
        CiMode::Change {
            range,
            detail: "--range".to_string(),
        }
    } else {
        match detect_ci_mode() {
            Some(mode) => mode,
            None => {
                eprintln!("Error: no CI environment detected.");
                eprintln!();
                eprintln!("`ci` selects between change review and snapshot analysis from the");
                eprintln!("pipeline's event context (GitHub Actions, GitLab CI, Azure DevOps,");
                eprintln!("Bitbucket Pipelines). Outside CI, run the underlying command:");
                eprintln!("  {} review <BASE..HEAD> [PATHS...]    # changes", args[0]);
                eprintln!(
                    "  {} analyze [PATHS...]                # current state",
                    args[0]
                );
                eprintln!("Or force a mode here with --snapshot / --range <BASE..HEAD>.");
                process::exit(1);
            }
        }
    };

    CiRun {
        mode,
        paths,
        options,
    }
}

/// The options `review` reads and `analyze` does not. A dual-trigger
/// workflow carries one `ci` line for both legs, so on a snapshot run these
/// are dropped (with a note) instead of failing the push build over an
/// option that only means something on a pull request.
fn review_only_options() -> Vec<&'static Declaration> {
    REVIEW_OPTIONS
        .declarations()
        .into_iter()
        .filter(|declaration| ANALYZE_OPTIONS.find(declaration.long).is_none())
        .collect()
}

/// Remove review-only options, with their values, from a snapshot run's
/// forwarded options. Returns the surviving options and the options that
/// were dropped.
fn strip_review_only_options(options: Vec<String>) -> (Vec<String>, Vec<&'static str>) {
    let review_only = review_only_options();
    let dropped: Vec<&'static str> = review_only
        .iter()
        .filter(|declaration| options.iter().any(|o| declaration.spells(o)))
        .map(|declaration| declaration.long)
        .collect();
    let mut kept = Vec::with_capacity(options.len());
    let mut options = options.into_iter().peekable();
    while let Some(option) = options.next() {
        match review_only
            .iter()
            .find(|declaration| declaration.spells(&option))
        {
            Some(declaration) => match declaration.value.arity() {
                Arity::Flag => {}
                Arity::Always => {
                    options.next();
                }
                // The next argument is its value only where it is one of them.
                Arity::Optional => {
                    let values = declaration.value.values();
                    options.next_if(|word| {
                        values.is_some_and(|values| values.name_of(word).is_some())
                    });
                }
            },
            None => kept.push(option),
        }
    }
    (kept, dropped)
}

/// `-r` unless the options already ask for recursion: a directory `ci` is
/// given is read with everything under it, on a change and a snapshot run
/// alike.
fn recursion_flag(options: &[String]) -> Option<String> {
    if ANALYZE_OPTIONS.mentions(options, AnalyzeOption::Recursive) {
        return None;
    }
    ANALYZE_OPTIONS
        .declaration(AnalyzeOption::Recursive)
        .map(|declaration| declaration.short.unwrap_or(declaration.long).to_string())
}

/// Leading non-flag arguments are paths; everything from the first flag
/// onward is forwarded verbatim, so flag VALUES are never misread as
/// paths.
pub fn split_paths_and_options(args: &[String]) -> (Vec<String>, Vec<String>) {
    let split = args
        .iter()
        .position(|a| a.starts_with('-'))
        .unwrap_or(args.len());
    let (paths, options) = args.split_at(split);
    (paths.to_vec(), options.to_vec())
}

/// The paths a snapshot run analyzes: `paths`, or, where neither they nor
/// paths after `--` in `options` name any, the whole repository, from any
/// folder in it.
fn snapshot_paths(paths: Vec<String>, options: &[String]) -> Vec<String> {
    let explicit_after_dashes = split_at_end_of_options(options)
        .1
        .is_some_and(|after| !after.is_empty());
    if paths.is_empty() && !explicit_after_dashes {
        vec![repository_top()]
    } else {
        paths
    }
}

/// The repository's top directory from the working directory (`..`,
/// `../..`); `.` at the top, and where git names no repository (outside
/// one, or git not run), the working directory being the tree.
pub fn repository_top() -> String {
    let depth = super::git::working_prefix().map_or(0, |prefix| {
        prefix.split('/').filter(|part| !part.is_empty()).count()
    });
    if depth == 0 {
        ".".to_string()
    } else {
        vec![".."; depth].join("/")
    }
}

/// A token that neither starts with `-` nor directly follows a flag can't
/// be a flag value — it's a misplaced positional. (Every value-taking
/// option in `analyze`/`review` takes exactly one value, so a legitimate
/// value always has a `-`-leading predecessor.)
fn find_misplaced_positional(options: &[String]) -> Option<&str> {
    let (options, _) = split_at_end_of_options(options);
    options.windows(2).find_map(|w| {
        if !w[0].starts_with('-') && !w[1].starts_with('-') {
            Some(w[1].as_str())
        } else {
            None
        }
    })
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

/// Detect the run mode from the CI platform's event context. Platform
/// detection is shared (`ci_env::detect_ci_platform`); only the event
/// interpretation lives here.
fn detect_ci_mode() -> Option<CiMode> {
    match super::ci_env::detect_ci_platform()? {
        CiPlatform::GitHub => {
            let event = var("GITHUB_EVENT_NAME").unwrap_or_else(|| "push".to_string());
            if event == "pull_request" || event == "pull_request_target" {
                let pull_request = github_pull_request();
                let base = pull_request
                    .as_ref()
                    .and_then(|pr| pull_request_sha(pr, "base"))
                    .or_else(|| var("GITHUB_BASE_REF").map(|b| format!("origin/{}", b)));
                let Some(base) = base else {
                    eprintln!(
                        "Error: GitHub Actions {} event but neither the event payload nor GITHUB_BASE_REF provides a base ref.",
                        event
                    );
                    process::exit(1);
                };
                // On `pull_request_target` the workflow checks out the base
                // branch: the pull request's head is the commit the event
                // names, read from git whatever is checked out.
                let head = if event == "pull_request_target" {
                    let Some(pr) = pull_request.as_ref() else {
                        refuse_target_without_head();
                    };
                    let Some(head) = pull_request_sha(pr, "head") else {
                        refuse_target_without_head();
                    };
                    // A fork's head is fetched by no checkout of the base
                    // repository's branches: it is under the pull request's
                    // own ref.
                    let held = super::git::holds_commit(&head).unwrap_or_else(|e| {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    });
                    if !held {
                        let fetch = pr
                            .get("number")
                            .and_then(|n| n.as_u64())
                            .map_or_else(|| head.clone(), |n| format!("pull/{}/head", n));
                        eprintln!(
                            "Error: the pull request's head commit {} is not in this clone: on pull_request_target the checkout is the base branch. Fetch the head before `ci`: `git fetch origin {}`.",
                            head, fetch
                        );
                        process::exit(1);
                    }
                    head
                } else {
                    "HEAD".to_string()
                };
                return Some(CiMode::Change {
                    range: format!("{}..{}", base, head),
                    detail: format!("GitHub Actions {} event", event),
                });
            }
            Some(CiMode::Snapshot {
                detail: format!("GitHub Actions {} event", event),
            })
        }
        CiPlatform::GitLab => {
            if var("CI_MERGE_REQUEST_IID").is_some() {
                // The diff-base SHA is an ancestor of the fetched MR head, so
                // it exists even though GitLab runners fetch a narrow refspec
                // (origin/<target-branch> usually is NOT fetched).
                let base = var("CI_MERGE_REQUEST_DIFF_BASE_SHA").or_else(|| {
                    var("CI_MERGE_REQUEST_TARGET_BRANCH_NAME").map(|b| format!("origin/{}", b))
                });
                return match base {
                    Some(base) => Some(CiMode::Change {
                        range: format!("{}..HEAD", base),
                        detail: "GitLab CI merge-request pipeline".to_string(),
                    }),
                    None => {
                        eprintln!("Error: GitLab merge-request pipeline without CI_MERGE_REQUEST_DIFF_BASE_SHA.");
                        process::exit(1);
                    }
                };
            }
            Some(CiMode::Snapshot {
                detail: "GitLab CI branch pipeline".to_string(),
            })
        }
        CiPlatform::Bitbucket => {
            if var("BITBUCKET_PR_ID").is_some() {
                return match var("BITBUCKET_PR_DESTINATION_BRANCH") {
                    Some(branch) => Some(CiMode::Change {
                        range: format!("origin/{}..HEAD", branch),
                        detail: "Bitbucket Pipelines pull request".to_string(),
                    }),
                    None => {
                        eprintln!(
                            "Error: Bitbucket PR pipeline without BITBUCKET_PR_DESTINATION_BRANCH."
                        );
                        process::exit(1);
                    }
                };
            }
            Some(CiMode::Snapshot {
                detail: "Bitbucket Pipelines branch build".to_string(),
            })
        }
        CiPlatform::AzureDevOps => {
            if var("SYSTEM_PULLREQUEST_PULLREQUESTID").is_some() {
                return match var("SYSTEM_PULLREQUEST_TARGETBRANCH") {
                    Some(target) => Some(CiMode::Change {
                        range: format!("origin/{}..HEAD", strip_refs_heads(&target)),
                        detail: "Azure DevOps pull request build".to_string(),
                    }),
                    None => {
                        eprintln!(
                            "Error: Azure DevOps PR build without SYSTEM_PULLREQUEST_TARGETBRANCH."
                        );
                        process::exit(1);
                    }
                };
            }
            Some(CiMode::Snapshot {
                detail: "Azure DevOps branch build".to_string(),
            })
        }
    }
}

/// The `pull_request` object of the GitHub event payload.
fn github_pull_request() -> Option<serde_json::Value> {
    let event_path = var("GITHUB_EVENT_PATH")?;
    let content = std::fs::read_to_string(&event_path).ok()?;
    let mut event: serde_json::Value = serde_json::from_str(&content).ok()?;
    Some(event.get_mut("pull_request")?.take())
}

/// The commit of the pull request's `side` (`base` or `head`). Its base is
/// more precise than `origin/<base-branch>`, which may have advanced past
/// the recorded merge base since the event fired.
fn pull_request_sha(pull_request: &serde_json::Value, side: &str) -> Option<String> {
    pull_request
        .get(side)
        .and_then(|b| b.get("sha"))
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
}

/// Stop a `pull_request_target` run whose payload names no head commit.
fn refuse_target_without_head() -> ! {
    eprintln!(
        "Error: GitHub Actions pull_request_target event but the event payload gives no pull_request.head.sha: on this event the checkout is the base branch, and the pull request's head is the commit the payload names."
    );
    process::exit(1);
}

/// `refs/heads/main` → `main`; already-bare branch names pass through.
fn strip_refs_heads(branch_ref: &str) -> &str {
    branch_ref.strip_prefix("refs/heads/").unwrap_or(branch_ref)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn split_names_no_path_where_none_is_given() {
        let (paths, options) = split_paths_and_options(&v(&["--policy", "p.yml"]));
        assert!(paths.is_empty(), "{paths:?}");
        assert_eq!(options, v(&["--policy", "p.yml"]));
    }

    #[test]
    fn a_snapshot_reads_the_paths_given_before_or_after_the_options() {
        assert_eq!(
            snapshot_paths(v(&["models/"]), &v(&["--env", "prod"])),
            v(&["models/"])
        );
        assert!(snapshot_paths(Vec::new(), &v(&["--env", "prod", "--", "a.sql"])).is_empty());
        assert_eq!(snapshot_paths(Vec::new(), &v(&["--env", "prod"])).len(), 1);
    }

    #[test]
    fn every_path_is_read_recursively_unless_the_options_say_so() {
        assert_eq!(
            recursion_flag(&v(&["--env", "prod"])),
            Some("-r".to_string())
        );
        assert_eq!(recursion_flag(&v(&["-r", "--env", "prod"])), None);
        assert_eq!(recursion_flag(&v(&["--recursive"])), None);
    }

    #[test]
    fn split_keeps_leading_paths_and_forwards_flag_values_untouched() {
        let (paths, options) =
            split_paths_and_options(&v(&["models/", "macros/", "--env", "prod"]));
        assert_eq!(paths, v(&["models/", "macros/"]));
        assert_eq!(options, v(&["--env", "prod"]));
    }

    #[test]
    fn split_never_reads_flag_values_as_paths() {
        // `prod` is --env's value; it must stay in the forwarded options.
        let (paths, options) = split_paths_and_options(&v(&["--env", "prod", "models/"]));
        assert!(paths.is_empty(), "{paths:?}");
        assert_eq!(options, v(&["--env", "prod", "models/"]));
    }

    #[test]
    fn misplaced_path_after_options_is_caught() {
        // `models/` after --env's value would double-analyze — flagged.
        assert_eq!(
            find_misplaced_positional(&v(&["--env", "prod", "models/"])),
            Some("models/")
        );
        // Flag values and repeated flag/value pairs are legitimate.
        assert_eq!(
            find_misplaced_positional(&v(&["--var", "a=1", "--var", "b=2", "--env", "prod"])),
            None
        );
    }

    #[test]
    fn strip_refs_heads_handles_both_forms() {
        assert_eq!(strip_refs_heads("refs/heads/main"), "main");
        assert_eq!(strip_refs_heads("main"), "main");
    }

    #[test]
    fn snapshot_runs_drop_pr_comment_but_keep_everything_else() {
        let (kept, dropped) =
            strip_review_only_options(v(&["--pr-comment", "--policy", "p.yml", "--env", "prod"]));
        assert_eq!(kept, v(&["--policy", "p.yml", "--env", "prod"]));
        assert_eq!(dropped, ["--pr-comment"]);

        let (kept, dropped) = strip_review_only_options(v(&["--policy", "p.yml"]));
        assert_eq!(kept, v(&["--policy", "p.yml"]));
        assert!(dropped.is_empty());

        let (kept, dropped) = strip_review_only_options(v(&["--impact", "-r"]));
        assert_eq!(kept, v(&["-r"]));
        assert_eq!(dropped, ["--impact"]);

        let (kept, dropped) = strip_review_only_options(v(&[
            "--min-change-severity",
            "info",
            "--min-severity",
            "low",
        ]));
        assert_eq!(kept, v(&["--min-severity", "low"]));
        assert_eq!(dropped, ["--min-change-severity"]);
    }
}
