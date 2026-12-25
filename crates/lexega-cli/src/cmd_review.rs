// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `review` command: `analyze` scoped to the SQL files a commit range
//! changes, read at the range's head, with an optional pull-request
//! comment.

use std::process;

use super::cmd_analyze::{
    run, AnalyzeArg, Scope, FORMAT, MIN_SEVERITY, MIN_SEVERITY_HELP, RISK_LEVELS,
};
use super::extension::{Capability, Extension};
use super::git::CommitRange;
use super::options::{Declaration, Missing, Refusal, HELP};
use super::usage::print_review_usage;
use crate::option_table;

option_table! {
    /// The options `review` declares itself; it reads the options of
    /// `analyze` too ([`super::cmd_analyze::ANALYZE_OPTIONS`]).
    pub enum ReviewOption for AnalyzeArg in REVIEW_OPTIONS {
        PrComment = Declaration::flag("--pr-comment")
            .help(&["Post the review as a pull/merge-request comment (CI)"]),
        Impact = Declaration::flag("--impact")
            .help(&["Name the columns downstream and the statements that still need a column, a table or a view the change removes, drops or renames: for a dbt model, from the project's models; otherwise from the SQL files under the paths at HEAD"])
            .offered(Capability::Impact),
        Format(text) = FORMAT
            .help(&["Stdout format: markdown (default), text, json, yaml, sarif, gl-sast, both"]),
        MinSeverity(text) = MIN_SEVERITY.help(&[MIN_SEVERITY_HELP]),
        MinChangeSeverity(text) = Declaration::one_of(
            "--min-change-severity",
            "<LEVEL>",
            &RISK_LEVELS,
            Missing::Says("--min-change-severity requires a risk level (info|low|medium|high|critical)"),
        )
        .once()
        .help_offered(
            Capability::PolicyGate,
            &[
                "Lowest level of change findings shown and counted (info|low|medium|high|critical)",
                "[default: the --min-severity level]",
                "(a policy decides on every finding the change introduces)",
            ],
            &[
                "Lowest level of change findings shown and counted (info|low|medium|high|critical)",
                "[default: the --min-severity level]",
            ],
        ),
        Help = HELP,
    }
    refused {
        Refusal {
            spellings: &["--stdin"],
            why: "does not apply to review: it reads the files the range changes",
        },
    }
}

pub fn handle_review_command(args: &[String], ext: &dyn Extension) {
    if REVIEW_OPTIONS.mentions(args, ReviewOption::Help) {
        print_review_usage(&args[0], ext);
        return;
    }
    let Some(range) = args.get(2) else {
        print_review_usage(&args[0], ext);
        process::exit(1);
    };
    let range = CommitRange::resolve(range).unwrap_or_else(|e| {
        eprintln!("Error: {}", e);
        process::exit(1);
    });
    run(args, ext, Scope::Change(range));
}
