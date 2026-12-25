// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Usage and help text.

use super::cmd_analyze::{AnalyzeOption, ANALYZE_OPTIONS};
use super::cmd_catalog::{CatalogOption, CatalogPullOption, CATALOG_OPTIONS, CATALOG_PULL_OPTIONS};
use super::cmd_ci::{CiOption, CI_OPTIONS};
use super::cmd_fmt::{FmtOption, FMT_OPTIONS};
use super::cmd_review::{ReviewOption, REVIEW_OPTIONS};
use super::extension::{Capability, Extension};
use super::options::HelpText;
use super::{TopOption, TOP_OPTIONS};

/// The program's own options, as every build's top-level usage lists them.
pub fn global_options(help: &mut HelpText<'_>) {
    help.line("Global Options:");
    help.column(23);
    help.options(
        &TOP_OPTIONS,
        &[
            TopOption::Dialect,
            TopOption::Help,
            TopOption::Version,
            TopOption::Licenses,
        ],
    );
}

pub fn top_help(program: &str, ext: &dyn Extension) -> String {
    let mut h = HelpText::new(ext, 23);
    h.line(&format!("Usage: {} <COMMAND> [OPTIONS]", program));
    h.blank();
    h.line("Pre-execution SQL analysis for Snowflake, Databricks, BigQuery, PostgreSQL, MySQL, SQL Server and Redshift");
    h.blank();
    h.line("Commands:");
    h.line(&format!(
        "  analyze      Pre-execution risk analysis (see: {} analyze --help)",
        program
    ));
    h.line(&format!(
        "  review       Analyze the SQL files a commit range changes (see: {} review --help)",
        program
    ));
    h.line(&format!(
        "  ci           CI entry point — review (PRs) or analyze (pushes), picked from the pipeline event (see: {} ci --help)",
        program
    ));
    h.line(&format!(
        "  catalog      Catalog snapshot operations (see: {} catalog --help)",
        program
    ));
    h.line(&format!(
        "  fmt          Format SQL files (see: {} fmt --help)",
        program
    ));
    h.blank();
    global_options(&mut h);
    h.blank();
    h.line("Examples:");
    h.line(&format!("  {} analyze query.sql", program));
    h.line(&format!(
        "  {} analyze models/ -r --format sarif > results.sarif",
        program
    ));
    h.line(&format!("  {} review main...HEAD --pr-comment", program));
    h.line(&format!("  {} fmt query.sql", program));
    h.into_string()
}

pub fn fmt_help(program: &str, ext: &dyn Extension) -> String {
    let renders = ext.offers(Capability::TemplateRendering);
    let mut h = HelpText::new(ext, 26);
    h.line(&format!(
        "Usage: {} fmt [OPTIONS] <FILE|DIRECTORY|GLOB>...",
        program
    ));
    h.blank();
    h.line("Format SQL files");
    h.blank();
    h.line("Options:");
    h.options(
        &FMT_OPTIONS,
        &[
            FmtOption::Dialect,
            FmtOption::Stdin,
            FmtOption::Output,
            FmtOption::Recursive,
            FmtOption::Write,
            FmtOption::Jobs,
            #[cfg(debug_assertions)]
            FmtOption::Config,
            #[cfg(debug_assertions)]
            FmtOption::NoConfig,
            FmtOption::Style,
            #[cfg(debug_assertions)]
            FmtOption::KeywordCase,
            #[cfg(debug_assertions)]
            FmtOption::IdentifierCase,
            #[cfg(debug_assertions)]
            FmtOption::AliasAlignMaxWidth,
            #[cfg(debug_assertions)]
            FmtOption::NormalizeQuotedIdentifiers,
            FmtOption::Check,
            FmtOption::VerifyOnly,
            FmtOption::Quiet,
            #[cfg(debug_assertions)]
            FmtOption::Verify,
            #[cfg(debug_assertions)]
            FmtOption::NoVerify,
            FmtOption::DebugTokens,
            FmtOption::DebugStmts,
            FmtOption::UseCst,
            FmtOption::Help,
        ],
    );
    h.blank();
    h.line("Styles:");
    h.line("  compact        Minimal whitespace, longer lines");
    h.line("  readable       Balanced formatting (default)");
    h.line("  ultra          Maximum clarity with extra indentation");
    h.blank();
    #[cfg(debug_assertions)]
    {
        h.line("Casing:");
        h.line("  upper          UPPERCASE (default for keywords)");
        h.line("  lower          lowercase");
        h.line("  title          TitleCase (keywords only)");
        h.line("  preserve       Keep original casing (default for identifiers)");
        h.blank();
    }
    if renders {
        h.line("Jinja/dbt Template Support:");
    } else {
        h.line("Jinja Template Support:");
    }
    h.column(28);
    h.options(
        &FMT_OPTIONS,
        &[
            FmtOption::Jinja,
            FmtOption::RenderJinja,
            FmtOption::DbtProject,
            FmtOption::DbtProfile,
            FmtOption::LoadMacros,
            FmtOption::FailOnMissingPackages,
            FmtOption::Var,
            FmtOption::VarFile,
            #[cfg(debug_assertions)]
            FmtOption::JinjaPreserve,
            #[cfg(debug_assertions)]
            FmtOption::JinjaFormatSql,
            #[cfg(debug_assertions)]
            FmtOption::JinjaIndentDelim,
            #[cfg(debug_assertions)]
            FmtOption::JinjaContentIndent,
        ],
    );
    h.blank();
    h.line("Safety:");
    h.line("  --check        CI mode: Check if formatting would change files (no writes)");
    h.line("  --verify-only  Verify formatting safety only (checks token/comment preservation)");
    #[cfg(not(debug_assertions))]
    {
        h.line("  Verification   Always enabled in release builds to prevent data loss.");
        h.line("                 Release builds refuse to write output if formatting cannot be proven safe.");
    }
    #[cfg(debug_assertions)]
    h.line("  --verify       Enable verification (default). Use --no-verify to skip for testing.");
    h.blank();
    #[cfg(debug_assertions)]
    {
        h.line("Configuration:");
        h.line("  Lexega automatically discovers .lexega.toml in your project directory.");
        h.line("  All 89 formatting options available via .lexega.toml configuration.");
        h.line("  Use the 3 style presets (compact, readable, ultra) as starting points.");
        h.blank();
        h.line("  Debug builds: Use --config <path> for custom config file location");
        h.line("               Use --no-config to disable auto-discovery");
        h.line("               All granular CLI flags available for testing");
        h.blank();
    }
    h.blank();
    h.line("Examples:");
    h.line(&format!(
        "  {} fmt query.sql                      Format to stdout",
        program
    ));
    h.line(&format!(
        "  {} fmt query.sql -o formatted.sql     Format to file",
        program
    ));
    h.line(&format!(
        "  {} fmt query.sql -w                   Format in-place",
        program
    ));
    h.line(&format!(
        "  {} fmt models/ -r -w                  Format directory recursively",
        program
    ));
    h.line(&format!(
        "  {} fmt query.sql --verify-only        Verify formatting is safe",
        program
    ));
    h.line(&format!(
        "  {} fmt query.sql -s compact           Use compact style",
        program
    ));
    h.line(&format!(
        "  {} fmt query.sql -s ultra             Ultra style",
        program
    ));
    h.line(&format!(
        "  cat query.sql | {} fmt --stdin        Read from stdin",
        program
    ));
    #[cfg(debug_assertions)]
    h.line(&format!(
        "  {} fmt query.sql -s ultra -Q          Ultra style, normalize quoted IDs",
        program
    ));
    if renders {
        h.line(&format!(
            "  {} fmt model.sql --jinja --var region=US",
            program
        ));
        h.line("                                       Format Jinja template with variable");
    }
    h.line(&format!(
        "  {} fmt models/ -r -w --jinja          Format dbt project",
        program
    ));
    h.into_string()
}

pub fn print_fmt_usage(program: &str, ext: &dyn Extension) {
    eprint!("{}", fmt_help(program, ext));
}

pub fn catalog_help(program: &str, ext: &dyn Extension) -> String {
    let mut h = HelpText::new(ext, 21);
    h.line(&format!("Usage: {} catalog <COMMAND> [ARGS]", program));
    h.blank();
    h.line("Manage multi-provider catalog snapshots for metadata-aware analysis");
    h.blank();
    h.line("Commands:");
    h.line("  pull     Generate a catalog snapshot by invoking the sidecar (networked)");
    h.line("  inspect  Show a deterministic summary of a snapshot (offline)");
    h.line("  diff     Show a deterministic diff summary between snapshots (offline)");
    h.blank();
    h.line("Options:");
    h.options(
        &CATALOG_PULL_OPTIONS,
        &[
            CatalogPullOption::Out,
            CatalogPullOption::Sidecar,
            CatalogPullOption::Provider,
        ],
    );
    h.options(&CATALOG_OPTIONS, &[CatalogOption::Help]);
    h.blank();
    h.line("Examples:");
    h.line(&format!(
        "  {} catalog inspect .lexega/catalog.json",
        program
    ));
    h.line(&format!("  {} catalog diff old.json new.json", program));
    h.line(&format!("  {} catalog pull --provider snowflake --out catalog.json -- --account ACCT --user USER --auth externalbrowser", program));
    h.into_string()
}

pub fn print_catalog_usage(program: &str, ext: &dyn Extension) {
    eprint!("{}", catalog_help(program, ext));
}

pub fn ci_help(program: &str, ext: &dyn Extension) -> String {
    let mut h = HelpText::new(ext, 26);
    h.line(&format!("Usage: {} ci [PATHS...] [OPTIONS]", program));
    h.blank();
    h.line("CI entry point: selects the analysis scope from the pipeline's event,");
    h.line("so the same command line works under every trigger:");
    h.blank();
    h.line("  Pull/merge request events  ->  review <detected-base>..HEAD");
    h.line("  Push and scheduled events  ->  analyze (snapshot of the tree)");
    h.blank();
    h.line("Paths must come BEFORE options. With no paths, the whole repository is");
    h.line("checked recursively, from any folder in it. All OPTIONS are forwarded");
    h.line(&format!(
        "unchanged to the underlying command (see: {} analyze --help / review --help).",
        program
    ));
    h.blank();
    h.line("ci-only options:");
    h.options(
        &CI_OPTIONS,
        &[CiOption::Snapshot, CiOption::Range, CiOption::Help],
    );
    h.blank();
    h.line("Review-only options (a push or --snapshot run drops them, with a note):");
    h.options(
        &REVIEW_OPTIONS,
        &[
            ReviewOption::PrComment,
            ReviewOption::Impact,
            ReviewOption::MinChangeSeverity,
        ],
    );
    h.blank();
    h.line("Supported platforms: GitHub Actions, GitLab CI, Azure DevOps,");
    h.line("Bitbucket Pipelines. Outside CI, ci exits with guidance instead of");
    h.line("guessing; use analyze or review directly.");
    h.blank();
    h.line("Examples:");
    if ext.offers(Capability::PolicyGate) {
        h.line(&format!(
            "  {} ci --policy .lexega/policy.yml --env prod --decision-out s3://bucket/lexega-data/decisions/$GITHUB_RUN_ID/",
            program
        ));
        h.line(&format!("  {} ci models/ --pr-comment", program));
    } else {
        h.line(&format!("  {} ci --pr-comment", program));
        h.line(&format!(
            "  {} ci models/ --report-out results.sarif",
            program
        ));
    }
    h.into_string()
}

pub fn print_ci_usage(program: &str, ext: &dyn Extension) {
    print!("{}", ci_help(program, ext));
}

pub fn analyze_help(program: &str, ext: &dyn Extension) -> String {
    let gates = ext.offers(Capability::PolicyGate);
    let renders = ext.offers(Capability::TemplateRendering);
    let mut h = HelpText::new(ext, 27);
    h.line(&format!(
        "Usage: {} analyze [OPTIONS] <FILE|DIRECTORY>...",
        program
    ));
    h.blank();
    h.line("Analyze SQL for pre-execution risk assessment");
    h.blank();
    h.line("Input:");
    h.line("  <FILE|DIRECTORY>...      SQL files, directories or globs to analyze (several are one batch)");
    h.options(
        &ANALYZE_OPTIONS,
        &[
            AnalyzeOption::Stdin,
            AnalyzeOption::Recursive,
            AnalyzeOption::Detail,
            AnalyzeOption::CrossScript,
            AnalyzeOption::ScanEmbedded,
            AnalyzeOption::Exclude,
        ],
    );
    h.blank();
    h.line("Dialect:");
    h.options(&ANALYZE_OPTIONS, &[AnalyzeOption::Dialect]);
    h.blank();
    h.line("Strict Analysis (experimental):");
    h.options(&ANALYZE_OPTIONS, &[AnalyzeOption::Strict]);
    h.blank();
    h.line("Output:");
    h.options(
        &ANALYZE_OPTIONS,
        &[
            AnalyzeOption::Format,
            AnalyzeOption::Color,
            AnalyzeOption::NoColor,
            AnalyzeOption::ReportArtifactFormat,
            AnalyzeOption::DecisionArtifactFormat,
            AnalyzeOption::ReportOut,
            AnalyzeOption::Trace,
            AnalyzeOption::RenderDiagnostics,
        ],
    );
    h.blank();
    h.line("Output Filtering:");
    h.options(&ANALYZE_OPTIONS, &[AnalyzeOption::MinSeverity]);
    h.blank();
    if gates {
        h.line("Policy Enforcement (the only way to block - set LEXEGA_CI=1 for strict mode):");
        h.options(
            &ANALYZE_OPTIONS,
            &[
                AnalyzeOption::Policy,
                AnalyzeOption::Env,
                AnalyzeOption::DecisionOut,
                AnalyzeOption::Exceptions,
                AnalyzeOption::Mode,
            ],
        );
        h.blank();
    }
    h.line("Custom Rules:");
    h.options(
        &ANALYZE_OPTIONS,
        &[
            AnalyzeOption::CustomRules,
            AnalyzeOption::NoBuiltin,
            AnalyzeOption::BuiltinRules,
            AnalyzeOption::RuleSyntax,
            AnalyzeOption::ExplainFindings,
            AnalyzeOption::ExplainFacts,
            AnalyzeOption::Verbose,
        ],
    );
    h.blank();
    if renders {
        h.line("Jinja/dbt:");
    } else {
        h.line("Variables:");
    }
    h.options(
        &ANALYZE_OPTIONS,
        &[
            AnalyzeOption::DbtProject,
            AnalyzeOption::DbtProfile,
            AnalyzeOption::LoadMacros,
            AnalyzeOption::FailOnMissingPackages,
            AnalyzeOption::Var,
            AnalyzeOption::VarFile,
            AnalyzeOption::SnowsqlConfig,
            AnalyzeOption::VarEnv,
            AnalyzeOption::VarSyntax,
        ],
    );
    h.blank();
    h.line("Catalog:");
    h.options(
        &ANALYZE_OPTIONS,
        &[
            AnalyzeOption::Catalog,
            AnalyzeOption::Provider,
            AnalyzeOption::DefaultSchema,
        ],
    );
    h.blank();
    if gates {
        h.line("Policy Metadata (optional):");
    } else {
        h.line("Report Metadata (optional):");
    }
    h.options(
        &ANALYZE_OPTIONS,
        &[
            AnalyzeOption::Team,
            AnalyzeOption::JobType,
            AnalyzeOption::ChangeId,
            AnalyzeOption::Repo,
            AnalyzeOption::Commit,
            AnalyzeOption::RunId,
        ],
    );
    h.line("  (metadata flags are auto-detected from the CI environment when omitted; --repo also falls back to the git remote)");
    h.blank();
    h.options(
        &ANALYZE_OPTIONS,
        &[AnalyzeOption::Quiet, AnalyzeOption::Help],
    );
    h.blank();
    h.line("Examples:");
    h.line(&format!("  {} analyze query.sql", program));
    h.line(&format!("  {} analyze models/ -r", program));
    h.line(&format!(
        "  {} analyze models/ -r --scan-embedded     # Also scan .py/.ipynb files",
        program
    ));
    h.line(&format!("  cat query.sql | {} analyze", program));
    h.line(&format!(
        "  {} analyze --format json --min-severity high query.sql",
        program
    ));
    h.line(&format!(
        "  {} analyze --format sarif query.sql > results.sarif",
        program
    ));
    h.line(&format!(
        "  {} analyze --format gl-sast models/ -r > gl-sast-report.json",
        program
    ));
    h.line(&format!(
        "  {} analyze --custom-rules org_rules.yaml query.sql",
        program
    ));
    if gates {
        h.line(&format!("  {} analyze --policy policy.yaml --env prod --decision-out .lexega/decisions/$GITHUB_RUN_ID/ query.sql", program));
    }
    h.blank();
    h.line("Schema Documentation (for IDE validation):");
    if gates {
        h.line("  Policy:     https://lexega.com/schemas/v1/policy.schema.json");
    }
    h.line("  Rules:      https://lexega.com/schemas/v2/custom_rules.schema.json");
    if gates {
        h.line("  Exceptions: https://lexega.com/schemas/v1/exceptions.schema.json");
        h.line("  Decision:   https://lexega.com/schemas/v2/decision.schema.json");
    }
    h.into_string()
}

pub fn print_risk_usage(program: &str, ext: &dyn Extension) {
    print!("{}", analyze_help(program, ext));
}

pub fn review_help(program: &str, ext: &dyn Extension) -> String {
    let mut h = HelpText::new(ext, 27);
    h.line(&format!(
        "Usage: {} review <BASE..HEAD> [PATH...] [OPTIONS]",
        program
    ));
    h.blank();
    h.line("Analyze the SQL files a commit range changes, as of its head commit");
    h.blank();
    let decides = if ext.offers(Capability::PolicyGate) {
        " A --policy decides only on the findings shown."
    } else {
        ""
    };
    h.line(&format!("Each file's report shows the findings the change introduces. A finding that BASE already has, with the same rule and message on a statement with the same text, is left out and counted.{decides} When a file can't be compared with BASE, all its findings show and the coverage section says why."));
    h.blank();
    h.line("Arguments:");
    h.line("  <BASE..HEAD>             Commit range. BASE...HEAD (three dots) reviews only what HEAD changed since it left BASE: a pull request's own changes. BASE..HEAD compares the two trees, so changes BASE made since then are reviewed too");
    h.line("  [PATH...]                Limit the review to these paths (default: the whole repository, from any folder in it)");
    h.blank();
    h.line("Options:");
    h.options(
        &REVIEW_OPTIONS,
        &[
            ReviewOption::PrComment,
            ReviewOption::Impact,
            ReviewOption::Format,
            ReviewOption::MinSeverity,
            ReviewOption::MinChangeSeverity,
            ReviewOption::Help,
        ],
    );
    h.blank();
    h.line(&format!(
        "The options of `{} analyze` apply here too, except --stdin (see: {} analyze --help).",
        program, program
    ));
    h.line("--scan-embedded also reads the Python and notebook files the range changes.");
    let governing = if ext.offers(Capability::PolicyGate) {
        "A --policy, --exceptions or --custom-rules file"
    } else {
        "A --custom-rules file"
    };
    h.line(&format!(
        "{governing} in the repository is read as BASE has it, so a change can't edit what it is checked against. The report says when the range edits one."
    ));
    h.blank();
    h.line("Examples:");
    h.line(&format!("  {} review main...HEAD", program));
    h.line(&format!(
        "  {} review origin/main...HEAD models/ --pr-comment",
        program
    ));
    h.into_string()
}

pub fn print_review_usage(program: &str, ext: &dyn Extension) {
    print!("{}", review_help(program, ext));
}

/// Print the custom-rule authoring primer (`--rule-syntax`).
///
/// Built-in rules are identified by `rule_id` (e.g. `DML-WRITE-UNBOUNDED`,
/// `GRT-TO-PUBLIC`). Customers author rules in YAML whose `triggers:`
/// predicate against extracted facts. This help text documents the
/// predicate DSL and points at the full schemas / rule catalog.
pub fn print_rule_syntax(program: &str, ext: &dyn Extension) {
    let gates = ext.offers(Capability::PolicyGate);
    println!("Custom Rule Syntax");
    println!("==================");
    println!();
    println!("Lexega rules raise findings identified by `rule_id` (e.g.");
    println!("DML-WRITE-UNBOUNDED, Q-NULL-NOTIN, GRT-TO-PUBLIC). Use");
    println!("`--explain-findings` to see which rules fire on a given query.");
    println!();
    println!("Authoring custom rules:");
    println!();
    println!("  - id: MY-CUSTOM-001");
    println!("    risk_level: high");
    println!("    message: \"Avoid SELECT * in production models\"");
    println!("    triggers:");
    println!("      all_of:");
    println!("        - kind: select");
    println!("        - query.scopes:");
    println!("            exists:");
    println!("              star_projections:");
    println!("                count: {{ gt: 0 }}");
    println!();

    println!("TRIGGERS");
    println!("========");
    println!();
    println!("  kind:              Statement kind: select, insert, update,");
    println!("                     delete, merge, grant, revoke, ...");
    println!("  all_of: [P1, P2]   Every sub-predicate must match.");
    println!("  any_of: [P1, P2]   At least one sub-predicate must match.");
    println!("  not: P             Sub-predicate must not match.");
    println!();

    println!("SCALAR OPS");
    println!("==========");
    println!();
    println!("Paths walk the public StatementFacts surface. Examples:");
    println!();
    println!("  kind: grant                          # equality sugar");
    println!("  kind: {{ in: [grant, revoke] }}        # set membership");
    println!("  ddl.target.name.database.normalized: {{ matches: 'PROD_*' }}");
    println!("                                       # glob (* is the only wildcard)");
    println!("  query.implicit_cross_product_estimate: {{ gt: 1000000 }}");
    println!("                                       # gt / lt / gte / lte");
    println!("  ddl.target.name.database: {{ exists: true }}");
    println!("                                       # path resolves non-null");
    println!("  mssql_exec.procedure_name: {{ not_in_list: my_procs }}");
    println!("                                       # named list (see LISTS); in_list is");
    println!("                                       # the converse");
    println!("  kind: {{ in: [call, mssql_exec] }}     # a CALL or a T-SQL EXEC of a routine:");
    println!("  ddl.target.name.canonical: {{ not_in_list: approved_procs }}");
    println!("                                       # the routine called; its arguments");
    println!("                                       # are call.arguments (position, name,");
    println!("                                       # value_kind, value_literal, value_number)");
    println!();
    println!("Both list operators read strings only: an absent or non-string value");
    println!("makes both false.");
    println!();
    println!("Identifier matches: predicate against `name.normalized`, never");
    println!("`name.raw` — normalization is dialect-aware (Snowflake upper-folds,");
    println!("PostgreSQL lower-folds, etc.). A literal on a `normalized` or `canonical`");
    println!("path folds the same way, so `orders` matches any unquoted spelling; quote");
    println!("it ('\"MyDomain\"') to name a case-sensitive object.");
    println!();

    println!("LISTS");
    println!("=====");
    println!();
    println!("A rule file may declare named lists of values and glob patterns beside");
    println!("`rules:`, and a file may hold only `lists:`:");
    println!();
    println!("  lists:");
    println!("    my_refs:");
    println!("      values: [SET_BY_DEPLOY]");
    println!("      patterns: [\"{{{{*secrets.*}}}}\"]");
    println!("    credential_references:       # add to a built-in list");
    println!("      extend:");
    println!("        patterns: [\"vault://*\"]");
    println!("    credential_dummies:          # or swap its contents");
    println!("      replace:");
    println!("        values: [\"\", CHANGEME]");
    println!("    rebuilt_schemas:             # schemas your jobs empty and refill");
    println!("      extend:");
    println!("        values: [STG]");
    println!();
    println!("Built-in lists: credential_dummies, credential_references, rebuilt_schemas,");
    println!("rebuilt_tables.");
    println!("Against a `normalized` or `canonical` name each item folds as a literal");
    println!("does (quote it to keep its case); against any other field a list ignores");
    println!("case.");
    println!("Items must be strings (quote a number such as 1234); a pattern of only");
    println!("`*` is rejected.");
    println!();
    println!("QUANTIFIERS (over Vec paths)");
    println!("============================");
    println!();
    println!("  privilege.privileges:");
    println!("    contains: ownership               # Vec contains literal");
    println!();
    println!("  privilege.grantees:");
    println!("    exists:                           # at least one element matches");
    println!("      kind: share");
    println!();
    println!("  query.scopes:");
    println!("    all:                              # every element matches");
    println!("      where_predicates:");
    println!("        count: {{ gt: 0 }}              # element count");
    println!();
    println!("  privilege.grantees:");
    println!("    none:                             # no element matches");
    println!("      name.normalized: PUBLIC");
    println!();
    println!("  query.scopes:");
    println!("    each:                             # one finding per item");
    println!("      has_distinct: true");
    println!();

    println!("DISCOVERY");
    println!("=========");
    println!();
    println!("  1. {} analyze query.sql --explain-findings", program);
    println!("     Lists matched rule_ids per statement.");
    println!();
    println!("  2. {} analyze query.sql --explain-facts", program);
    println!("     Dumps the structured facts each rule predicates against.");
    println!();
    println!("  3. Author your rule against those same paths.");
    println!();

    println!("REFERENCE");
    println!("=========");
    println!();
    println!("  Rule catalog:   https://lexega.com/docs/rule-reference");
    println!("  Authoring:      https://lexega.com/docs/custom-rules");
    println!("  Custom rules:   https://lexega.com/schemas/v2/custom_rules.schema.json");
    if gates {
        println!("  Policy schema:  https://lexega.com/schemas/v1/policy.schema.json");
        println!("  Exceptions:     https://lexega.com/schemas/v1/exceptions.schema.json");
    }
}
