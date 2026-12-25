// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Format command handler.
//!
//! Handles the `fmt` subcommand for SQL formatting with Jinja/dbt support.
//!
//! Functions:
//! - handle_fmt_command
//! - format_batch

use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process;

use lexega_core::context::RenderContext;
use lexega_core::formatter::config::{FormatterConfig, LineBreak};
use lexega_core::formatter::Formatter;
#[cfg(debug_assertions)]
use lexega_core::lexer;
use lexega_core::parse_sql_with_jinja;

use super::extension::{Capability, Extension, FormatRenderOptions, FormatRenderer};

use super::cmd_analyze::DIALECT;
use super::io::{collect_sql_files, is_jinja_template, resolve_dialect, strip_bom};
#[cfg(debug_assertions)]
use super::options::Table;
use super::options::{
    fail, refuse, Arg, Choice, Declaration, Fold, Found, Grammar, Missing, ParseError, Parser,
    ValueSet, HELP,
};
use super::usage::print_fmt_usage;
use crate::option_table;

#[allow(clippy::too_many_arguments)] // one argument per `fmt` option the batch applies
pub fn format_batch(
    files: Vec<PathBuf>,
    config: &FormatterConfig,
    write_back: bool,
    check_mode: bool,
    verify_only_mode: bool,
    verify_mode: bool,
    enable_jinja: bool,
    force_render_jinja: bool,
    jinja_preserve: bool,
    jinja_vars: &[(String, String)],
    jinja_var_files: &[String],
    dbt_profile: Option<String>,
    dbt_project_path: Option<String>,
    fail_on_missing_packages: bool,
    quiet_mode: bool,
    ext: &dyn Extension,
    projects: &lexega_core::template::ProjectsOnDisk,
) -> Result<(), Box<dyn std::error::Error>> {
    let total = files.len();
    if !quiet_mode {
        eprintln!("Formatting {} file(s)...", total);
    }

    // One renderer for the whole batch, opened only when templates may be
    // rendered.
    let mut shared_renderer: Option<Box<dyn FormatRenderer>> = if enable_jinja
        || force_render_jinja
        || !jinja_vars.is_empty()
        || !jinja_var_files.is_empty()
    {
        Some(ext.format_renderer(&FormatRenderOptions {
            jinja_vars,
            jinja_var_files,
            dbt_project_path: dbt_project_path.as_deref(),
            dbt_profile: dbt_profile.as_deref(),
            fail_on_missing_packages,
            quiet: quiet_mode,
            dialect: &config.dialect,
            batch: true,
            projects,
        })?)
    } else {
        None
    };

    // Process files sequentially to avoid memory explosion
    let mut formatted_count = 0;
    let mut error_count = 0;

    for (idx, path) in files.iter().enumerate() {
        let path_str = path.to_string_lossy().to_string();

        // Progress indicator (like analyze batch)
        if !quiet_mode {
            eprint!("\r  [{}/{}] {}", idx + 1, total, path_str);
        }

        // Read file
        let source = match super::io::read_sql_file(path) {
            Ok(source) => source,
            Err(e) => {
                if !quiet_mode {
                    eprintln!();
                    eprintln!("ERROR {}: Read error: {}", path_str, e);
                }
                error_count += 1;
                continue;
            }
        };

        let input = source.text.as_str();

        // Template/rendering path
        let has_jinja = enable_jinja || is_jinja_template(input, config.dialect.as_ref());
        let should_render_jinja = !jinja_preserve
            && has_jinja
            && (force_render_jinja || !jinja_vars.is_empty() || !jinja_var_files.is_empty());

        let input_for_formatting = if should_render_jinja {
            if let Some(ref mut renderer) = shared_renderer {
                match renderer.render(Some(path.as_path()), input) {
                    Ok(sql) => sql,
                    Err(e) => {
                        eprintln!();
                        eprintln!("ERROR {}: Jinja render error: {}", path_str, e);
                        error_count += 1;
                        continue;
                    }
                }
            } else {
                // No shared renderer - shouldn't happen if should_render_jinja is true
                eprintln!();
                eprintln!("ERROR {}: Internal error: missing renderer", path_str);
                error_count += 1;
                continue;
            }
        } else {
            input.to_string()
        };

        let input_for_parse = input_for_formatting.as_str();
        // A template kept as written reads its delimiters as Jinja; any other
        // text, rendered SQL included, reads them as text.
        let config = &FormatterConfig {
            jinja: template_reading(has_jinja && !should_render_jinja),
            ..config.clone()
        };

        // Parse (use dialect from config)
        let script =
            match parse_sql_with_jinja(input_for_parse, config.dialect.as_ref(), config.jinja) {
                Ok(script) => script,
                Err(e) => {
                    let (start, _end) = lexega_core::span_to_line_col(input, e.span);
                    let error_msg = if start.line == 1 && start.col <= 3 {
                        let first_chars: String = input.chars().take(3).collect();
                        if first_chars
                            .chars()
                            .any(|c| !c.is_ascii() && c != '\u{FEFF}')
                        {
                            format!(
                                "{}:{}:{}: {} (possible encoding/BOM issue)",
                                path_str,
                                start.line,
                                start.col,
                                e.kind.message()
                            )
                        } else {
                            format!(
                                "{}:{}:{}: {}",
                                path_str,
                                start.line,
                                start.col,
                                e.kind.message()
                            )
                        }
                    } else {
                        format!(
                            "{}:{}:{}: {}",
                            path_str,
                            start.line,
                            start.col,
                            e.kind.message()
                        )
                    };
                    eprintln!();
                    eprintln!("ERROR {}", error_msg);
                    error_count += 1;
                    continue;
                }
            };

        // Format
        let mut fmt_ctx = RenderContext::from_source(input_for_parse);
        if has_jinja {
            fmt_ctx = fmt_ctx.mark_as_template();
        }
        let ending = LineEnding::of(input_for_parse, config);
        let formatter = Formatter::with_config(config.clone());
        let rendered = match formatter.format_script(fmt_ctx, &script) {
            Ok(rendered) => rendered,
            Err(e) => {
                eprintln!();
                eprintln!("ERROR {}: Format error: {}", path_str, e);
                error_count += 1;
                continue;
            }
        };
        let Some(formatted_ctx) = rendered.formatted() else {
            eprintln!();
            eprintln!(
                "ERROR {}: Formatting failed - no output generated",
                path_str
            );
            error_count += 1;
            continue;
        };
        let formatted = ending.file_text(formatted_ctx.formatted_sql());

        // The text to be written must read as the input, every span copied as
        // written byte for byte, before it is checked, counted as verified or
        // written.
        if !config.skip_verification {
            let verified = lexega_core::verify_formatting_safe_reading(
                input_for_parse,
                &formatted,
                config.dialect.as_ref(),
                config.jinja,
            )
            .and_then(|()| {
                lexega_core::verify_copied_spans(
                    input_for_parse,
                    &formatted,
                    formatted_ctx.copied_spans(),
                )
            });
            if let Err(msg) = verified {
                eprintln!();
                eprintln!("ERROR {}: Formatting verification failed:", path_str);
                eprintln!("{}", msg);
                error_count += 1;
                continue;
            }
        }

        // Verify if requested
        if verify_mode
            && parse_sql_with_jinja(&formatted, config.dialect.as_ref(), config.jinja).is_err()
        {
            eprintln!();
            eprintln!(
                "ERROR {}: Verification failed - formatted output doesn't parse!",
                path_str
            );
            error_count += 1;
            continue;
        }

        // Check mode - just report if different
        if check_mode {
            if !ending.already_formatted(input_for_parse, &formatted) {
                eprintln!();
                eprintln!("ERROR {}: Would reformat", path_str);
                error_count += 1;
                continue;
            }
            formatted_count += 1;
            continue;
        }

        // Verify-only mode
        if verify_only_mode {
            formatted_count += 1;
            continue;
        }

        // Write back if requested
        if write_back {
            // Written back in the encoding it was read in.
            if let Err(e) = fs::write(path, source.encoding.encode(&formatted)) {
                eprintln!();
                eprintln!("ERROR {}: Write error: {}", path_str, e);
                error_count += 1;
                continue;
            }
        }

        formatted_count += 1;
    }

    // Clear progress line
    if !quiet_mode {
        eprintln!();
    }

    // Print comprehensive summary
    if !quiet_mode {
        eprintln!();
        eprintln!("Summary:");
        eprintln!("  {} file(s) checked", total);

        if check_mode {
            if error_count > 0 {
                eprintln!("  {} file(s) would be reformatted", error_count);
            } else {
                eprintln!("  All files are already formatted");
            }
        } else {
            eprintln!("  {} file(s) formatted successfully", formatted_count);

            if error_count > 0 {
                eprintln!("  {} parse error(s)", error_count);
            }
        }
    }

    if check_mode && error_count > 0 {
        process::exit(1);
    }
    if error_count > 0 {
        process::exit(1);
    }

    Ok(())
}

/// The line ending a file is written with.
#[derive(Clone, Copy)]
enum LineEnding {
    Lf,
    Crlf,
}

impl LineEnding {
    /// The ending the formatter writes `text` with under `config`.
    fn of(text: &str, config: &FormatterConfig) -> Self {
        let tokens =
            lexega_core::lexer::tokenize_with_jinja(text, config.dialect.as_ref(), config.jinja)
                .tokens;
        match config.newline_style.resolve(text, &tokens) {
            LineBreak::Crlf => Self::Crlf,
            LineBreak::Lf => Self::Lf,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }

    /// `formatted`, the formatter's text, as a file's text: one final line
    /// break is added where it has none.
    fn file_text(self, formatted: &str) -> String {
        let mut text = formatted.to_string();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push_str(self.as_str());
        }
        text
    }

    /// Whether `source` is already `formatted`, a missing final line break
    /// aside.
    fn already_formatted(self, source: &str, formatted: &str) -> bool {
        let expected = self.file_text(formatted);
        self.without_final_break(&expected) == self.without_final_break(source)
    }

    fn without_final_break(self, text: &str) -> &str {
        text.strip_suffix(self.as_str()).unwrap_or(text)
    }
}

/// Whether `a` and `b` name the same existing file.
fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((dunce::canonicalize(a), dunce::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// Whether `path` is a glob pattern.
fn is_glob(path: &str) -> bool {
    path.contains('*') || path.contains('?')
}

fn compact_style(_: FormatterConfig) -> FormatterConfig {
    FormatterConfig::compact()
}

fn readable_style(_: FormatterConfig) -> FormatterConfig {
    FormatterConfig::readable()
}

fn ultra_style(_: FormatterConfig) -> FormatterConfig {
    FormatterConfig::ultra_readable()
}

fn default_style(_: FormatterConfig) -> FormatterConfig {
    FormatterConfig::default()
}

/// The configuration as loaded.
fn custom_style(config: FormatterConfig) -> FormatterConfig {
    config
}

/// The styles `--style` takes, each with how it sets the configuration
/// loaded from `.lexega.toml`.
pub const STYLES: ValueSet<fn(FormatterConfig) -> FormatterConfig> = ValueSet::new(
    Fold::Exact,
    &[
        (compact_style, Choice::new("compact").aliases(&["c"])),
        (readable_style, Choice::new("readable").aliases(&["r"])),
        (
            ultra_style,
            Choice::new("ultra").aliases(&["u", "ultra-readable", "ultra_readable"]),
        ),
        (default_style, Choice::new("default").hidden()),
        (custom_style, Choice::new("custom").hidden()),
    ],
);

/// The casings `--keyword-case` takes.
#[cfg(debug_assertions)]
const KEYWORD_CASES: ValueSet<lexega_core::KeywordCase> = ValueSet::new(
    Fold::Lowercase,
    &[
        (lexega_core::KeywordCase::Upper, Choice::new("upper")),
        (lexega_core::KeywordCase::Lower, Choice::new("lower")),
        (lexega_core::KeywordCase::Title, Choice::new("title")),
        (lexega_core::KeywordCase::Preserve, Choice::new("preserve")),
    ],
);

/// The casings `--identifier-case` takes.
#[cfg(debug_assertions)]
const IDENTIFIER_CASES: ValueSet<lexega_core::IdentifierCase> = ValueSet::new(
    Fold::Lowercase,
    &[
        (lexega_core::IdentifierCase::Upper, Choice::new("upper")),
        (lexega_core::IdentifierCase::Lower, Choice::new("lower")),
        (
            lexega_core::IdentifierCase::Preserve,
            Choice::new("preserve"),
        ),
    ],
);

/// An option of `fmt`, with its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FmtArg {
    Dialect(String),
    Stdin,
    Output(String),
    Recursive,
    Write,
    Jobs(String),
    #[cfg(debug_assertions)]
    Config(String),
    #[cfg(debug_assertions)]
    NoConfig,
    Style(String),
    #[cfg(debug_assertions)]
    KeywordCase(String),
    #[cfg(debug_assertions)]
    IdentifierCase(String),
    #[cfg(debug_assertions)]
    AliasAlignMaxWidth(String),
    #[cfg(debug_assertions)]
    NormalizeQuotedIdentifiers,
    Check,
    VerifyOnly,
    Quiet,
    #[cfg(debug_assertions)]
    Verify,
    #[cfg(debug_assertions)]
    NoVerify,
    DebugTokens,
    DebugStmts,
    UseCst,
    Help,
    Jinja,
    RenderJinja,
    DbtProject(String),
    DbtProfile(String),
    LoadMacros,
    FailOnMissingPackages,
    Var(String),
    VarFile(String),
    #[cfg(debug_assertions)]
    JinjaPreserve,
    #[cfg(debug_assertions)]
    JinjaFormatSql(String),
    #[cfg(debug_assertions)]
    JinjaIndentDelim(String),
    #[cfg(debug_assertions)]
    JinjaContentIndent(String),
    /// A formatter setting a debug build takes on the command line.
    #[cfg(debug_assertions)]
    Setting(settings::FormatSetting, String),
}

option_table! {
    /// The options of `fmt`.
    pub enum FmtOption for FmtArg in FMT_OPTIONS {
        Dialect(text) = DIALECT,
        Stdin = Declaration::flag("--stdin")
            .help(&["Read SQL from stdin (auto-detected when piped)"]),
        Output(text) = Declaration::text("--output", "<file>", Missing::SaysWithUsage("--output requires a filename"))
            .short("-o")
            .help(&["Write output to file instead of stdout"]),
        Recursive = Declaration::flag("--recursive")
            .short("-r")
            .help(&["Recursively format all *.sql files in directory"]),
        Write = Declaration::flag("--write")
            .short("-w")
            .help(&["Write formatted output back to source files"]),
        Jobs(text) = Declaration::text("--jobs", "<n>", Missing::SaysWithUsage("--jobs requires a number"))
            .short("-j")
            .help(&["Parallel jobs (default: CPU count)"]),
        #[cfg(debug_assertions)]
        Config(text) = Declaration::text(
            "--config",
            "<file>",
            Missing::SaysWithUsage("--config requires a path to .lexega.toml"),
        )
        .help(&["Use specific .lexega.toml config file"])
        .debug_builds(),
        #[cfg(debug_assertions)]
        NoConfig = Declaration::flag("--no-config")
            .help(&["Ignore .lexega.toml config file"])
            .debug_builds(),
        Style(text) = Declaration::one_of(
            "--style",
            "<style>",
            &STYLES,
            Missing::SaysWithUsage("--style/--preset requires a style name (compact, readable, ultra)"),
        )
        .short("-s")
        .aliases(&["--preset"])
        .help(&["Formatting style (compact, readable, ultra)"]),
        #[cfg(debug_assertions)]
        KeywordCase(text) = Declaration::one_of(
            "--keyword-case",
            "<case>",
            &KEYWORD_CASES,
            Missing::SaysWithUsage("--keyword-case requires a value (upper, lower, title, preserve)"),
        )
        .help(&["Keyword casing (upper, lower, title, preserve)"])
        .debug_builds(),
        #[cfg(debug_assertions)]
        IdentifierCase(text) = Declaration::one_of(
            "--identifier-case",
            "<case>",
            &IDENTIFIER_CASES,
            Missing::SaysWithUsage("--identifier-case requires a value (upper, lower, preserve)"),
        )
        .help(&["Identifier casing (upper, lower, preserve)"])
        .debug_builds(),
        #[cfg(debug_assertions)]
        AliasAlignMaxWidth(text) = Declaration::text(
            "--alias-align-max-width",
            "<n>",
            Missing::SaysWithUsage("--alias-align-max-width requires a numeric value"),
        )
        .help(&["Max width for alias alignment (0=unlimited, default=60)"])
        .debug_builds(),
        #[cfg(debug_assertions)]
        NormalizeQuotedIdentifiers = Declaration::flag("--normalize-quoted-identifiers")
            .short("-Q")
            .help(&[
                "Apply identifier casing to quoted identifiers",
                "(matches QUOTED_IDENTIFIERS_IGNORE_CASE=TRUE)",
            ])
            .debug_builds(),
        Check = Declaration::flag("--check")
            .help(&["Check if files would be reformatted (CI mode, exit 0=no changes, 1=would change)"]),
        VerifyOnly = Declaration::flag("--verify-only")
            .help(&["Verify formatting safety without writing (exit 0=safe, 1=unsafe)"]),
        Quiet = Declaration::flag("--quiet")
            .short("-q")
            .help(&["Suppress progress output (for scripting)"]),
        #[cfg(debug_assertions)]
        Verify = Declaration::flag("--verify")
            .help(&["Enable verification (always on in release builds)"])
            .debug_builds(),
        #[cfg(debug_assertions)]
        NoVerify = Declaration::flag("--no-verify")
            .help(&["Skip verification step (faster, less safe)"])
            .debug_builds(),
        DebugTokens = Declaration::flag("--debug-tokens")
            .help(&["Dump lexer tokens and trivia for debugging"])
            .debug_builds(),
        DebugStmts = Declaration::flag("--debug-stmts")
            .help(&["Dump parsed statements with spans and types"])
            .debug_builds(),
        UseCst = Declaration::flag("--use-cst")
            .aliases(&["--v2", "--use-cst-formatter"])
            .help(&["Accepted: the CST formatter is the only formatter"]),
        Help = HELP,
        Jinja = Declaration::flag("--jinja")
            .help(&["Enable Jinja template support (preserves templates in output)"]),
        RenderJinja = Declaration::flag("--render-jinja")
            .aliases(&["--render"])
            .help(&["Render/execute Jinja templates (converts to pure SQL)"])
            .offered(Capability::TemplateRendering),
        DbtProject(text) = Declaration::text(
            "--dbt-project",
            "<path>",
            Missing::SaysWithUsage("--dbt-project requires a directory path"),
        )
        .help(&["dbt project to render every file under (default: the one each file is in)"])
        .offered(Capability::TemplateRendering),
        DbtProfile(text) = Declaration::text(
            "--dbt-profile",
            "<name>",
            Missing::SaysWithUsage("--dbt-profile requires a profile name"),
        )
        .help(&["Use specific dbt profile"])
        .offered(Capability::TemplateRendering),
        LoadMacros = Declaration::flag("--load-macros")
            .help(&["Accepted: the project's macros and dbt_packages/ always load"])
            .offered(Capability::TemplateRendering),
        FailOnMissingPackages = Declaration::flag("--fail-on-missing-packages")
            .help(&["Fail if required dbt package macros are missing"])
            .offered(Capability::TemplateRendering),
        Var(text) = Declaration::text("--var", "KEY=VALUE", Missing::SaysWithUsage("--var requires KEY=VALUE"))
            .help(&["Set Jinja variable (repeatable, auto-enables rendering)"])
            .offered(Capability::TemplateRendering),
        VarFile(text) = Declaration::text("--var-file", "<file>", Missing::SaysWithUsage("--var-file requires a filename"))
            .help(&["Load variables from JSON/YAML"])
            .offered(Capability::TemplateRendering),
        #[cfg(debug_assertions)]
        JinjaPreserve = Declaration::flag("--jinja-preserve")
            .help(&["Preserve original Jinja block formatting"])
            .debug_builds(),
        #[cfg(debug_assertions)]
        JinjaFormatSql(text) = Declaration::text(
            "--jinja-format-sql",
            "<v>",
            Missing::Says("--jinja-format-sql requires true/false"),
        )
        .help(&["Format SQL inside Jinja blocks (true/false)"])
        .debug_builds(),
        #[cfg(debug_assertions)]
        JinjaIndentDelim(text) = Declaration::text(
            "--jinja-indent-delim",
            "<v>",
            Missing::Says("--jinja-indent-delim requires true/false"),
        )
        .help(&["Indent {% %} relative to SQL (true/false)"])
        .debug_builds(),
        #[cfg(debug_assertions)]
        JinjaContentIndent(text) = Declaration::text(
            "--jinja-content-indent",
            "N",
            Missing::Says("--jinja-content-indent requires a number"),
        )
        .help(&["Extra indent for SQL in Jinja branches"])
        .debug_builds(),
    }
}

/// The formatter settings a debug build's `fmt` takes on the command line.
#[cfg(debug_assertions)]
pub(crate) fn format_settings() -> &'static Table<settings::FormatSetting, FmtArg> {
    &settings::FORMAT_SETTINGS
}

/// What a `fmt` command line names: an option, or in a debug build a
/// formatter setting.
fn find_fmt_arg(arg: &str) -> Option<Found<FmtArg>> {
    let found = FMT_OPTIONS.find(arg);
    #[cfg(debug_assertions)]
    let found = found.or_else(|| settings::FORMAT_SETTINGS.find(arg));
    found
}

/// Stop on a command line `fmt` does not take.
fn refuse_fmt_line(program: &str, ext: &dyn Extension, error: &ParseError<'_>) -> ! {
    match error {
        ParseError::Unknown(arg) => {
            eprintln!("Error: Unknown option: {}", arg);
            eprintln!("Run '{} fmt --help' for usage information.", program);
            process::exit(1);
        }
        ParseError::Missing { .. } | ParseError::Repeated(_) | ParseError::Refused { .. } => {
            refuse(error, || print_fmt_usage(program, ext))
        }
    }
}

/// Handle the `fmt` subcommand for SQL formatting
pub fn handle_fmt_command(args: &[String], ext: &dyn Extension) {
    // Parse arguments (skip program name and "fmt" subcommand)
    let mut inputs: Vec<String> = Vec::new();
    let mut output_file: Option<String> = None;
    let mut style: Option<String> = None;
    #[cfg(debug_assertions)]
    let mut keyword_case: Option<String> = None;
    #[cfg(debug_assertions)]
    let mut identifier_case: Option<String> = None;
    #[cfg(debug_assertions)]
    let mut alias_align_max_width: Option<usize> = None;
    #[cfg(not(debug_assertions))]
    let alias_align_max_width: Option<usize> = None;
    let mut check_mode = false;
    let mut verify_only_mode = false;
    #[cfg(debug_assertions)]
    let mut verify_mode = false;
    #[cfg(not(debug_assertions))]
    let verify_mode = false; // Always false in release (verification always on)
    #[cfg(debug_assertions)]
    let mut no_verify = false;
    #[cfg(not(debug_assertions))]
    let no_verify = false;
    #[cfg(debug_assertions)]
    let mut debug_tokens = false;
    #[cfg(not(debug_assertions))]
    let debug_tokens = false;
    #[cfg(debug_assertions)]
    let mut debug_stmts = false;
    #[cfg(debug_assertions)]
    let mut normalize_quoted_identifiers = false;
    #[cfg(not(debug_assertions))]
    let normalize_quoted_identifiers = false;
    let mut use_stdin = false;
    let mut recursive = false;
    let mut write_back = false;
    let mut jobs: Option<usize> = None;
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut config_file: Option<String> = None;
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut no_config = false;
    let mut quiet_mode = false;

    // Jinja/template rendering options
    let mut enable_jinja = false;
    let mut force_render_jinja = false;
    #[cfg(debug_assertions)]
    let mut jinja_preserve = false;
    #[cfg(not(debug_assertions))]
    let jinja_preserve = false;
    #[cfg(debug_assertions)]
    let mut jinja_format_sql: Option<bool> = None;
    #[cfg(not(debug_assertions))]
    let jinja_format_sql: Option<bool> = None;
    #[cfg(debug_assertions)]
    let mut jinja_indent_delimiters: Option<bool> = None;
    #[cfg(not(debug_assertions))]
    let jinja_indent_delimiters: Option<bool> = None;
    #[cfg(debug_assertions)]
    let mut jinja_content_indent: Option<usize> = None;
    #[cfg(not(debug_assertions))]
    let jinja_content_indent: Option<usize> = None;
    let mut jinja_vars: Vec<(String, String)> = Vec::new();
    let mut jinja_var_files: Vec<String> = Vec::new();
    let mut dbt_profile: Option<String> = None;
    let mut dbt_project_path: Option<String> = None;
    // `--load-macros` is accepted and has no effect: macros load whenever
    // a project is found.
    let mut _load_macros = false;
    let mut fail_on_missing_packages = false;

    // SQL dialect (defaults to Snowflake)
    let mut dialect_name: Option<String> = None;

    // Formatter settings a debug build takes on the command line, applied
    // in order after everything else.
    #[cfg(debug_assertions)]
    let mut setting_overrides: Vec<(settings::FormatSetting, String)> = Vec::new();

    // After the program name and `fmt`.
    let parser = Parser::new(args, 2, Grammar::NO_END, find_fmt_arg);
    for arg in parser {
        let arg = match arg {
            Ok(Arg::Positional(input)) => {
                inputs.push(input.to_string());
                continue;
            }
            Ok(Arg::Option(arg)) => arg,
            Err(error) => refuse_fmt_line(&args[0], ext, &error),
        };
        match arg {
            #[cfg(debug_assertions)]
            FmtArg::Setting(setting, value) => setting_overrides.push((setting, value)),
            FmtArg::Stdin => use_stdin = true,
            FmtArg::Output(value) => output_file = Some(value),
            FmtArg::Style(value) => style = Some(value),
            #[cfg(debug_assertions)]
            FmtArg::KeywordCase(value) => keyword_case = Some(value),
            #[cfg(debug_assertions)]
            FmtArg::IdentifierCase(value) => identifier_case = Some(value),
            #[cfg(debug_assertions)]
            FmtArg::AliasAlignMaxWidth(value) => match value.parse::<usize>() {
                Ok(n) => alias_align_max_width = Some(n),
                Err(_) => fail("--alias-align-max-width must be a number"),
            },
            FmtArg::Check => check_mode = true,
            FmtArg::VerifyOnly => verify_only_mode = true,
            #[cfg(debug_assertions)]
            FmtArg::Verify => verify_mode = true,
            // The CST formatter is the only one.
            FmtArg::UseCst => {}
            FmtArg::Recursive => recursive = true,
            FmtArg::Write => write_back = true,
            FmtArg::Jobs(value) => match value.parse::<usize>() {
                Ok(n) if n > 0 => jobs = Some(n),
                _ => fail("--jobs must be a positive number"),
            },
            #[cfg(debug_assertions)]
            FmtArg::Config(value) => config_file = Some(value),
            #[cfg(debug_assertions)]
            FmtArg::NoConfig => no_config = true,
            #[cfg(debug_assertions)]
            FmtArg::NormalizeQuotedIdentifiers => normalize_quoted_identifiers = true,
            #[cfg(debug_assertions)]
            FmtArg::NoVerify => no_verify = true,
            FmtArg::Jinja => enable_jinja = true,
            // Renders the template even with no variable given.
            FmtArg::RenderJinja => {
                enable_jinja = true;
                force_render_jinja = true;
            }
            #[cfg(debug_assertions)]
            FmtArg::JinjaPreserve => jinja_preserve = true,
            #[cfg(debug_assertions)]
            FmtArg::JinjaFormatSql(value) => {
                jinja_format_sql = Some(matches!(
                    value.to_lowercase().as_str(),
                    "true" | "1" | "yes"
                ));
            }
            #[cfg(debug_assertions)]
            FmtArg::JinjaIndentDelim(value) => {
                jinja_indent_delimiters = Some(matches!(
                    value.to_lowercase().as_str(),
                    "true" | "1" | "yes"
                ));
            }
            #[cfg(debug_assertions)]
            FmtArg::JinjaContentIndent(value) => match value.parse::<usize>() {
                Ok(n) => jinja_content_indent = Some(n),
                Err(_) => fail("--jinja-content-indent requires a number"),
            },
            FmtArg::Var(pair) => match pair.split_once('=') {
                Some((key, value)) => jinja_vars.push((key.to_string(), value.to_string())),
                None => fail(format!("--var requires KEY=VALUE format (got '{}')", pair)),
            },
            FmtArg::VarFile(value) => jinja_var_files.push(value),
            FmtArg::DbtProfile(value) => dbt_profile = Some(value),
            FmtArg::DbtProject(value) => dbt_project_path = Some(value),
            FmtArg::LoadMacros => _load_macros = true,
            FmtArg::FailOnMissingPackages => fail_on_missing_packages = true,
            FmtArg::Dialect(value) => dialect_name = Some(value),
            FmtArg::DebugTokens => {
                #[cfg(debug_assertions)]
                {
                    debug_tokens = true;
                }
                #[cfg(not(debug_assertions))]
                {
                    eprintln!("Error: --debug-tokens is only available in debug builds.");
                    process::exit(2);
                }
            }
            FmtArg::DebugStmts => {
                #[cfg(debug_assertions)]
                {
                    debug_stmts = true;
                }
                #[cfg(not(debug_assertions))]
                {
                    eprintln!("Error: --debug-stmts is only available in debug builds.");
                    process::exit(2);
                }
            }
            FmtArg::Help => {
                print_fmt_usage(&args[0], ext);
                process::exit(0);
            }
            FmtArg::Quiet => quiet_mode = true,
        }
    }

    // The first input names where `.lexega.toml` is looked for and, with one
    // input, what is read.
    let input_file = inputs.first().cloned();

    // Rendering templates is up to the build.
    if force_render_jinja
        || !jinja_vars.is_empty()
        || !jinja_var_files.is_empty()
        || dbt_project_path.is_some()
        || dbt_profile.is_some()
    {
        ext.authorize(&args[0], &[Capability::TemplateRendering]);
    }

    // A rendering run writes rendered SQL: over its source it would destroy
    // the template.
    if !jinja_preserve
        && (force_render_jinja || !jinja_vars.is_empty() || !jinja_var_files.is_empty())
    {
        if write_back {
            eprintln!("Error: --write would replace the templates with their rendered SQL.");
            eprintln!("Drop --var, --var-file and --render-jinja to format the templates as written, or write the rendered SQL of one file elsewhere with -o <file>.");
            process::exit(1);
        }
        if let (Some(out), Some(input)) = (&output_file, &input_file) {
            if is_same_file(Path::new(out), Path::new(input)) {
                eprintln!("Error: --output names the input file, which would be replaced by its rendered SQL.");
                eprintln!("Drop --var, --var-file and --render-jinja to format the template as written, or write the rendered SQL to another file.");
                process::exit(1);
            }
        }
    }

    // Load base configuration from file or use default
    let mut config = if let Some(ref config_path) = config_file {
        // Explicit --config flag provided
        match FormatterConfig::from_toml_file(std::path::Path::new(config_path)) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("Error loading config file '{}': {}", config_path, e);
                process::exit(1);
            }
        }
    } else if !no_config {
        // Auto-discover .lexega.toml from the first input, or the working
        // directory when the input is standard input
        let start = input_file
            .as_deref()
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok());
        match start.as_deref().and_then(FormatterConfig::discover) {
            Some(discovered_path) => match FormatterConfig::from_toml_file(&discovered_path) {
                Ok(cfg) => {
                    eprintln!("Using config file: {}", discovered_path.display());
                    cfg
                }
                Err(e) => {
                    eprintln!(
                        "Error loading config file '{}': {}",
                        discovered_path.display(),
                        e
                    );
                    process::exit(1);
                }
            },
            None => FormatterConfig::default(),
        }
    } else {
        // --no-config flag provided, skip config file loading
        FormatterConfig::default()
    };

    // Apply style preset (overrides config file settings)
    config = match style.as_deref() {
        Some(name) => match STYLES.read(name) {
            Some(apply) => apply(config),
            None => fail(format!(
                "Unknown style '{}'. Valid styles: compact, readable, ultra, default, custom",
                name
            )),
        },
        None => config, // Keep loaded config
    };

    // Apply keyword casing override (takes precedence over config file)
    #[cfg(debug_assertions)]
    if let Some(case) = keyword_case {
        config.keyword_case = KEYWORD_CASES.read(&case).unwrap_or_else(|| {
            fail(format!(
                "Invalid keyword case '{}'. Valid options: upper, lower, title, preserve",
                case
            ))
        });
    }

    // Apply identifier casing override (takes precedence over config file)
    #[cfg(debug_assertions)]
    if let Some(case) = identifier_case {
        config.identifier_case = IDENTIFIER_CASES.read(&case).unwrap_or_else(|| {
            fail(format!(
                "Invalid identifier case '{}'. Valid options: upper, lower, preserve",
                case
            ))
        });
    }

    // Apply alias alignment width override
    if let Some(width) = alias_align_max_width {
        config.alias_align_max_width = width;
    }

    // Apply CLI flag overrides
    // `--normalize-quoted-identifiers` is accepted and not applied.
    if normalize_quoted_identifiers {
        eprintln!("Warning: --normalize-quoted-identifiers not yet supported");
    }

    // Apply Jinja/dbt formatting flags
    if jinja_preserve {
        config.jinja_preserve_original = true;
    }
    if let Some(v) = jinja_format_sql {
        config.jinja_format_sql_content = v;
    }
    if let Some(v) = jinja_indent_delimiters {
        config.jinja_indent_delimiters = v;
    }
    if let Some(n) = jinja_content_indent {
        config.jinja_content_indent_level = n;
    }

    // Apply dialect override (takes precedence over config file)
    if let Some(ref name) = dialect_name {
        match resolve_dialect(name) {
            Some(d) => config.dialect = d,
            None => {
                eprintln!(
                    "Error: Unknown dialect '{}'. Valid options: {}",
                    name,
                    super::io::dialect_options()
                );
                process::exit(1);
            }
        }
    }

    // Apply debug/verification flags
    if no_verify {
        config.skip_verification = true;
    }

    // Apply the formatter settings given on the command line.
    #[cfg(debug_assertions)]
    for (setting, value) in setting_overrides {
        settings::apply(&mut config, setting, &value);
    }

    // The run's one reading of the dbt projects it finds on disk.
    let projects = lexega_core::template::ProjectsOnDisk::default();

    // Batch mode: several inputs, a directory or a glob pattern
    let is_batch = inputs.len() > 1
        || inputs
            .iter()
            .any(|path| Path::new(path).is_dir() || is_glob(path));

    if is_batch {
        if write_back && check_mode {
            eprintln!("Error: --write and --check are mutually exclusive");
            process::exit(1);
        }
        if write_back && verify_only_mode {
            eprintln!("Error: --write and --verify-only are mutually exclusive");
            process::exit(1);
        }

        if output_file.is_some() {
            eprintln!(
                "Error: --output cannot be used with several files or directory/glob batch formatting"
            );
            process::exit(1);
        }

        if !(write_back || check_mode || verify_only_mode) {
            eprintln!("Error: formatting several files needs --write to rewrite them, --check to test them or --verify-only to verify them");
            process::exit(1);
        }

        // The pool runs the parser: give workers the parser's documented
        // minimum stack (rayon's 2 MiB default is below the parse stack
        // budget, so the graceful depth trip could not fire before the
        // guard page).
        let mut pool_builder =
            rayon::ThreadPoolBuilder::new().stack_size(lexega_core::MIN_PARSE_STACK_BYTES);
        if let Some(n) = jobs {
            pool_builder = pool_builder.num_threads(n);
        }
        pool_builder.build_global().unwrap_or_else(|e| {
            eprintln!("Warning: Could not set thread pool size: {}", e);
        });

        let mut files: Vec<PathBuf> = Vec::new();
        for path in &inputs {
            if !is_glob(path) && !Path::new(path).exists() {
                eprintln!("Error: '{}' does not exist", path);
                process::exit(1);
            }
        }
        let inputs_read: Vec<&str> = inputs.iter().map(String::as_str).collect();
        for found in collect_sql_files(&inputs_read, recursive, &projects) {
            if !quiet_mode {
                for skipped in &found.skipped {
                    eprintln!(
                        "  - {} - skipped ({})",
                        skipped.path.display(),
                        skipped.reason
                    );
                }
            }
            files.extend(found.files);
        }
        files.sort();
        files.dedup();

        if files.is_empty() {
            eprintln!("No SQL files found matching: {}", inputs.join(" "));
            process::exit(1);
        }

        match format_batch(
            files,
            &config,
            write_back,
            check_mode,
            verify_only_mode,
            verify_mode,
            enable_jinja,
            force_render_jinja,
            jinja_preserve,
            &jinja_vars,
            &jinja_var_files,
            dbt_profile.clone(),
            dbt_project_path.clone(),
            fail_on_missing_packages,
            quiet_mode,
            ext,
            &projects,
        ) {
            Ok(_) => return,
            Err(e) => {
                eprintln!("Batch formatting failed: {}", e);
                process::exit(1);
            }
        }
    }

    // Single-file mode (stdin or single file path)
    // Auto-detect stdin: if no file provided and stdin is piped (not a TTY), read from stdin
    let use_stdin = use_stdin || (input_file.is_none() && !io::stdin().is_terminal());

    // The encoding a file written out is in: the input file's.
    let mut input_encoding = lexega_core::extract::SourceEncoding::Utf8;
    // Read input: either from stdin or from the specified file
    let input = if use_stdin {
        let mut buffer = String::new();
        io::stdin().read_to_string(&mut buffer).unwrap_or_else(|e| {
            eprintln!("Error reading from stdin: {}", e);
            process::exit(1);
        });
        buffer
    } else if let Some(ref file_path) = input_file {
        let source = super::io::read_sql_file(Path::new(file_path)).unwrap_or_else(|e| {
            eprintln!("Error reading file '{}': {}", file_path, e);
            process::exit(1);
        });
        input_encoding = source.encoding;
        source.text
    } else {
        eprintln!("Error: No input provided. Provide a filename or pipe input.");
        print_fmt_usage(&args[0], ext);
        process::exit(1);
    };

    // Strip UTF-8 BOM if present
    let input = strip_bom(&input);

    let has_jinja_in_input = enable_jinja || is_jinja_template(input, config.dialect.as_ref());

    // Determine if we should render Jinja or format as-is
    // By default, only render if user explicitly provided variables (--var or --var-file).
    // If --render is provided, force rendering even with no explicit variables.
    // If --jinja-preserve is provided, always preserve (never render).
    let should_render_jinja = !jinja_preserve
        && has_jinja_in_input
        && (force_render_jinja || !jinja_vars.is_empty() || !jinja_var_files.is_empty());

    // After rendering, formatted_input is pure SQL (no Jinja), so track that
    let (formatted_input, has_jinja) = if should_render_jinja {
        if !debug_tokens {
            if force_render_jinja && jinja_vars.is_empty() && jinja_var_files.is_empty() {
                eprintln!("🔧 Jinja template detected, rendering (--render-jinja)");
            } else {
                eprintln!("🔧 Jinja template detected with variables provided, rendering automatically...");
            }
        }

        let mut renderer = match ext.format_renderer(&FormatRenderOptions {
            jinja_vars: &jinja_vars,
            jinja_var_files: &jinja_var_files,
            dbt_project_path: dbt_project_path.as_deref(),
            dbt_profile: dbt_profile.as_deref(),
            fail_on_missing_packages,
            quiet: debug_tokens,
            dialect: &config.dialect,
            batch: false,
            projects: &projects,
        }) {
            Ok(renderer) => renderer,
            Err(e) => {
                eprintln!("Error setting up dbt environment: {}", e);
                process::exit(1);
            }
        };

        let read_from = input_file.as_deref().filter(|_| !use_stdin).map(Path::new);
        match renderer.render(read_from, input) {
            Ok(sql) => {
                if !debug_tokens {
                    eprintln!("✓ Template rendered successfully");
                    eprintln!("ℹ️  Formatting rendered SQL (Jinja structure not preserved)");
                }
                // After rendering, the output is pure SQL (no Jinja)
                (sql, false)
            }
            Err(e) => {
                eprintln!("Error rendering Jinja template: {}", e);
                eprintln!();
                eprintln!("Template rendering failed. Common issues:");
                eprintln!("  - Undefined variables (use --var KEY=VALUE)");
                eprintln!("  - Syntax errors in Jinja expressions");
                eprintln!("  - Missing dbt project (for ref/source functions)");
                process::exit(1);
            }
        }
    } else if has_jinja_in_input {
        if !debug_tokens {
            eprintln!("🔧 Jinja template detected, formatting with Jinja preserved");
            eprintln!("ℹ️  To render and format, use --render (or provide variables with --var/--var-file)");
        }
        // Jinja preserved in output
        (input.to_string(), true)
    } else {
        // No Jinja, process as-is
        (input.to_string(), false)
    };

    // Use the prepared input for formatting
    let input = formatted_input.as_str();
    // A template kept as written reads its delimiters as Jinja; any other
    // text, rendered SQL included, reads them as text.
    config.jinja = template_reading(has_jinja);

    // Determine output path
    let output_path = output_file.clone();

    // If requested, dump tokens/trivia for debugging and exit (debug builds only)
    #[cfg(debug_assertions)]
    if debug_tokens {
        let tokens =
            lexer::tokenize_with_jinja(input, config.dialect.as_ref(), config.jinja).tokens;
        for (idx, tok) in tokens.iter().enumerate() {
            eprintln!(
                "{}: {:?} '{}' [{}..{}]",
                idx,
                tok.kind,
                tok.lexeme(input),
                tok.span.start,
                tok.span.end
            );
            use lexega_core::lexer::TriviaKind;
            for trivia in &tok.leading_trivia {
                match trivia.kind {
                    TriviaKind::LineComment
                    | TriviaKind::BlockComment
                    | TriviaKind::JinjaComment
                    | TriviaKind::MysqlVersionComment => {
                        eprintln!(
                            "    leading {:?} [{}..{}]",
                            trivia.kind, trivia.span.start, trivia.span.end
                        );
                    }
                    _ => {}
                }
            }
            for trivia in &tok.trailing_trivia {
                match trivia.kind {
                    TriviaKind::LineComment
                    | TriviaKind::BlockComment
                    | TriviaKind::JinjaComment
                    | TriviaKind::MysqlVersionComment => {
                        eprintln!(
                            "    trailing {:?} [{}..{}]",
                            trivia.kind, trivia.span.start, trivia.span.end
                        );
                    }
                    _ => {}
                }
            }
        }
        return;
    }

    // If requested, dump parsed statements for debugging and exit (debug builds only)
    #[cfg(debug_assertions)]
    if debug_stmts {
        match parse_sql_with_jinja(input, config.dialect.as_ref(), config.jinja) {
            Ok(script) => {
                eprintln!("=== Parsed {} statement(s) ===", script.stmts.len());
                eprintln!();
                for (idx, stmt) in script.stmts.iter().enumerate() {
                    let span = stmt.span();
                    let stmt_text = &input[span.start as usize..span.end as usize];
                    let preview: String = stmt_text.chars().take(80).collect();
                    let preview = if stmt_text.len() > 80 {
                        format!("{}...", preview)
                    } else {
                        preview
                    };
                    // Clean up preview for display
                    let preview = preview.replace('\n', "↵").replace('\r', "");

                    // Get statement type name from AST variant using Debug output
                    let debug_str = format!("{:?}", stmt);
                    // Extract just the variant name (first word before '(' or '{' or whitespace)
                    let stmt_type = debug_str
                        .split(|c: char| c == '(' || c == '{' || c.is_whitespace())
                        .next()
                        .unwrap_or("Unknown");

                    eprintln!(
                        "Statement {}: {} [{}..{}] ({} bytes)",
                        idx,
                        stmt_type,
                        span.start,
                        span.end,
                        span.end - span.start
                    );
                    eprintln!("  Preview: {}", preview);

                    // Show line numbers
                    let (start_loc, end_loc) = lexega_core::span_to_line_col(input, span);
                    eprintln!(
                        "  Lines: {}:{} - {}:{}",
                        start_loc.line, start_loc.col, end_loc.line, end_loc.col
                    );
                    eprintln!();
                }

                // Also show overlapping spans if any
                let spans: Vec<_> = script.stmts.iter().map(|s| s.span()).collect();
                let mut overlaps = Vec::new();
                for i in 0..spans.len() {
                    for j in (i + 1)..spans.len() {
                        // Check if spans overlap (not just adjacent)
                        if spans[i].start < spans[j].end && spans[j].start < spans[i].end {
                            overlaps.push((i, j));
                        }
                    }
                }
                if !overlaps.is_empty() {
                    eprintln!(
                        "⚠️  WARNING: {} overlapping span pairs detected:",
                        overlaps.len()
                    );
                    for (i, j) in overlaps {
                        eprintln!(
                            "  Statement {} [{}..{}] overlaps Statement {} [{}..{}]",
                            i, spans[i].start, spans[i].end, j, spans[j].start, spans[j].end
                        );
                    }
                    eprintln!();
                }
            }
            Err(e) => {
                eprintln!("Parse error: {}", e.kind.message());
                eprintln!("  Span: {}..{}", e.span.start, e.span.end);
                let (loc, _) = lexega_core::span_to_line_col(input, e.span);
                eprintln!("  Location: line {}, col {}", loc.line, loc.col);
                process::exit(1);
            }
        }
        return;
    }

    let ending = LineEnding::of(input, &config);

    // Try to parse as a script (multiple statements) first using Result-based API
    let (formatted, copied) = match parse_sql_with_jinja(
        input,
        config.dialect.as_ref(),
        config.jinja,
    ) {
        Ok(script) => {
            // Format
            let mut fmt_ctx = RenderContext::from_source(input);
            if has_jinja {
                fmt_ctx = fmt_ctx.mark_as_template();
            }
            let formatter = Formatter::with_config(config.clone());
            let rendered = formatter
                .format_script(fmt_ctx, &script)
                .unwrap_or_else(|e| {
                    eprintln!("Format error: {}", e);
                    process::exit(1);
                });
            let formatted_ctx = rendered.formatted().unwrap_or_else(|| {
                eprintln!("Format error: no output generated");
                process::exit(1);
            });
            (
                ending.file_text(formatted_ctx.formatted_sql()),
                formatted_ctx.copied_spans().to_vec(),
            )
        }
        Err(script_err) => {
            // Script parsing failed - use rich error formatting
            let file_display = input_file.as_deref();
            let rich_error = script_err.format_rich(input, file_display);
            eprint!("{}", rich_error);

            // Check for encoding issues at start of file
            let (start, _) = lexega_core::span_to_line_col(input, script_err.span);
            if start.line == 1 && start.col <= 3 {
                let first_chars: String = input.chars().take(3).collect();
                if first_chars
                    .chars()
                    .any(|c| !c.is_ascii() && c != '\u{FEFF}')
                {
                    eprintln!("⚠️  Warning: File starts with non-ASCII characters - possible encoding/BOM issue.");
                    eprintln!("   Ensure file is saved as UTF-8 without BOM.\n");
                }
            }

            eprintln!("The input contains syntax errors that must be fixed before formatting.");
            eprintln!("This prevents partial formatting that could corrupt your SQL.");
            process::exit(1);
        }
    };

    // Perform verification AFTER formatting to catch any data loss
    // ALWAYS verify in both debug and release builds unless explicitly skipped
    // This catches token loss and data corruption before outputting malformed SQL
    let verification_needed = !config.skip_verification;

    if verification_needed {
        // The text to be written must read as the input, every span copied as
        // written byte for byte.
        let verified = lexega_core::verify_formatting_safe_reading(
            input,
            &formatted,
            config.dialect.as_ref(),
            config.jinja,
        )
        .and_then(|()| lexega_core::verify_copied_spans(input, &formatted, &copied));
        match verified {
            Ok(()) => {
                if verify_only_mode {
                    if has_jinja {
                        eprintln!("✓ Jinja template formatting verified safe");
                    } else {
                        eprintln!("✓ Formatting verified safe");
                    }
                    process::exit(0);
                } else if check_mode {
                    // Check mode: verify formatting is safe AND check if content would change
                    if !ending.already_formatted(input, &formatted) {
                        eprintln!(
                            "Would reformat: {}",
                            input_file.as_deref().unwrap_or("<stdin>")
                        );
                        process::exit(1);
                    }
                    if has_jinja {
                        eprintln!("✓ Already formatted (Jinja template)");
                    } else {
                        eprintln!("✓ Already formatted");
                    }
                    process::exit(0);
                }
            }
            Err(msg) => {
                eprintln!("❌ Formatting verification failed:");
                eprintln!("{}", msg);
                eprintln!("\nThis indicates potential data loss or corruption.");
                eprintln!("Original SQL was NOT modified.");
                process::exit(1);
            }
        }
    } else if verify_only_mode {
        // Verify-only mode but verification is skipped (debug with --no-verify)
        eprintln!("⚠ Verification skipped (--no-verify)");
        process::exit(0);
    } else if check_mode {
        // Check mode without verification - still check if content would change
        if !ending.already_formatted(input, &formatted) {
            eprintln!(
                "Would reformat: {}",
                input_file.as_deref().unwrap_or("<stdin>")
            );
            process::exit(1);
        }
        eprintln!("✓ Already formatted (verification skipped)");
        process::exit(0);
    }

    if check_mode {
        // Check mode but no verification (release build without check/verify flags)
        eprintln!("✓ Formatting completed (verification skipped in release mode)");
        process::exit(0);
    }

    // Determine where to write output
    // Priority: -o flag > -w flag (write back to input) > stdout
    let write_path = if let Some(ref out_path) = output_path {
        Some(out_path.clone())
    } else if write_back {
        // Write back to input file (single file mode)
        input_file.clone()
    } else {
        None
    };

    if let Some(out_path) = write_path {
        fs::write(&out_path, input_encoding.encode(&formatted)).unwrap_or_else(|e| {
            eprintln!("Error writing to '{}': {}", out_path, e);
            process::exit(1);
        });
        if !quiet_mode {
            eprintln!("Formatted SQL written to '{}'", out_path);
        }
    } else {
        // Use print! to avoid double newlines, but ensure output ends with newline
        if formatted.ends_with('\n') {
            print!("{}", formatted);
        } else {
            println!("{}", formatted);
        }
    }
}

/// The formatter settings a debug build takes on the command line, for
/// tests: `.lexega.toml` sets them otherwise.
#[cfg(debug_assertions)]
pub(crate) mod settings {
    use lexega_core::formatter::config::FormatterConfig;

    use super::FmtArg;
    use crate::option_table;
    use crate::options::{Declaration, Missing};

    /// Why help leaves the settings out.
    const UNLISTED: &str = "a formatter setting for tests; .lexega.toml sets it";

    /// A setting that takes a number; another value leaves it as it is.
    const fn number(long: &'static str) -> Declaration {
        Declaration::text(long, "<n>", Missing::RequiresValue).unlisted(UNLISTED)
    }

    /// A setting that is on for `true`, `1` or `yes`, and off for any other
    /// value.
    const fn boolean(long: &'static str) -> Declaration {
        Declaration::text(long, "<true|false>", Missing::RequiresValue).unlisted(UNLISTED)
    }

    /// A setting that takes one of `styles`; another value gives the
    /// setting's default style.
    const fn choice(long: &'static str, styles: &'static str) -> Declaration {
        Declaration::text(long, styles, Missing::RequiresValue).unlisted(UNLISTED)
    }

    option_table! {
        /// The formatter settings of `fmt`, each read as text.
        pub enum FormatSetting for FmtArg::Setting in FORMAT_SETTINGS {
            IndentWidth(text) = number("--indent-width"),
            MaxLineLength(text) = number("--max-line-length"),
            CommaStyle(text) = choice("--comma-style", "<trailing|leading>"),
            TrailingComma(text) = boolean("--trailing-comma"),
            ClausesOnNewlines(text) = boolean("--clauses-on-newlines"),
            SelectItemsOnNewlines(text) = boolean("--select-items-on-newlines"),
            WhereConditionsOnNewlines(text) = boolean("--where-conditions-on-newlines"),
            JoinsOnNewlines(text) = boolean("--joins-on-newlines"),
            GroupByItemsOnNewlines(text) = boolean("--group-by-items-on-newlines"),
            OrderByItemsOnNewlines(text) = boolean("--order-by-items-on-newlines"),
            FromTablesOnNewlines(text) = boolean("--from-tables-on-newlines"),
            SpacesAroundOperators(text) = boolean("--spaces-around-operators"),
            SpaceAfterComma(text) = boolean("--space-after-comma"),
            AlignSelectAliases(text) = boolean("--align-select-aliases").aliases(&["--align-select-items"]),
            AlignJoins(text) = boolean("--align-joins"),
            AlignJoinConditions(text) = boolean("--align-join-conditions"),
            JoinOnClauseOnNewline(text) = boolean("--join-on-clause-on-newline"),
            IndentJoinOnClause(text) = boolean("--indent-join-on-clause"),
            BooleanOperatorPosition(text) = choice("--boolean-operator-position", "<end|start>"),
            AlignColumnDefinitions(text) = boolean("--align-column-definitions"),
            AlignUpdateSet(text) = boolean("--align-update-set"),
            IndentClauses(text) = boolean("--indent-clauses"),
            IndentSubqueries(text) = boolean("--indent-subqueries"),
            UppercaseBooleanOperators(text) = boolean("--uppercase-boolean-operators"),
            SemicolonOnNewline(text) = boolean("--semicolon-on-newline"),
            IndentCaseThen(text) = boolean("--indent-case-then"),
            ParenthesizedExprStyle(text) = choice("--parenthesized-expr-style", "<compact|expanded>"),
            NormalizeJoinKeywords(text) = boolean("--normalize-join-keywords"),
            ScriptingStatementSpacing(text) = boolean("--scripting-statement-spacing"),
            CompactSimpleSelect(text) = boolean("--compact-simple-select"),
            CaseWhenAligned(text) = boolean("--case-when-aligned"),
            CaseStyleCompact(text) = boolean("--case-style-compact"),
            CaseExpressionOnNewline(text) = boolean("--case-expression-on-newline"),
            InListThreshold(text) = number("--in-list-threshold"),
            InListItemsPerLine(text) = number("--in-list-items-per-line"),
            InListStyle(text) = choice("--in-list-style", "<compact|oneperline>"),
            WindowFunctionOnNewline(text) = boolean("--window-function-on-newline"),
            PartitionByOnNewline(text) = boolean("--partition-by-on-newline"),
            OrderByInWindowOnNewline(text) = boolean("--order-by-in-window-on-newline"),
            WindowFrameStyle(text) = choice("--window-frame-style", "<compact|expanded>"),
            CteNameOnNewline(text) = boolean("--cte-name-on-newline"),
            CteIndentStyle(text) = choice("--cte-indent-style", "<standard|flushleft|doubleindent>"),
            SubqueryParenStyle(text) = choice("--subquery-paren-style", "<sameline|newline|newlineclosing>"),
            FlattenStyle(text) = choice("--flatten-style", "<inline|stacked>"),
            CopyIntoOptionsStyle(text) = choice("--copy-into-options-style", "<inline|stacked|grouped>"),
            MatchRecognizeFormat(text) = choice("--match-recognize-format", "<compact|expanded>"),
            MatchRecognizeMeasuresStyle(text) = choice("--match-recognize-measures-style", "<inline|oneperline|threshold>"),
            MatchRecognizeDefineStyle(text) = choice("--match-recognize-define-style", "<inline|oneperline|threshold>"),
            ArrayLiteralStyle(text) = choice("--array-literal-style", "<inline|multiline>"),
            MatchRecognizeOnNewline(text) = boolean("--match-recognize-on-newline"),
            ArrayLiteralThreshold(text) = number("--array-literal-threshold"),
            ObjectLiteralStyle(text) = choice("--object-literal-style", "<inline|multiline>"),
        }
    }

    /// Set `setting` of `config` to `value`. A number that does not parse
    /// leaves the setting as it is; a word a style does not name gives the
    /// style's default.
    pub(super) fn apply(config: &mut FormatterConfig, setting: FormatSetting, value: &str) {
        let value = value.to_lowercase();
        let value = value.as_str();
        let on = matches!(value, "true" | "1" | "yes");
        match setting {
            FormatSetting::IndentWidth => {
                if let Ok(n) = value.parse::<usize>() {
                    config.indent_style = lexega_core::IndentStyle::Spaces(n);
                }
            }
            FormatSetting::MaxLineLength => {
                if let Ok(n) = value.parse::<usize>() {
                    config.max_line_length = n;
                }
            }
            FormatSetting::TrailingComma => config.trailing_commas = on,
            FormatSetting::ClausesOnNewlines => config.clauses_on_newlines = on,
            FormatSetting::SelectItemsOnNewlines => config.select_items_on_newlines = on,
            FormatSetting::WhereConditionsOnNewlines => config.where_conditions_on_newlines = on,
            FormatSetting::JoinsOnNewlines => config.joins_on_newlines = on,
            FormatSetting::GroupByItemsOnNewlines => config.group_by_items_on_newlines = on,
            FormatSetting::OrderByItemsOnNewlines => config.order_by_items_on_newlines = on,
            FormatSetting::FromTablesOnNewlines => config.from_tables_on_newlines = on,
            FormatSetting::SpacesAroundOperators => config.spaces_around_operators = on,
            FormatSetting::SpaceAfterComma => config.space_after_comma = on,
            FormatSetting::AlignSelectAliases => config.align_select_aliases = on,
            FormatSetting::AlignJoins => config.align_joins = on,
            FormatSetting::AlignJoinConditions => config.align_join_conditions = on,
            FormatSetting::JoinOnClauseOnNewline => config.join_on_clause_on_newline = on,
            FormatSetting::IndentJoinOnClause => config.indent_join_on_clause = on,
            FormatSetting::BooleanOperatorPosition => {
                use lexega_core::BooleanOperatorPosition;
                config.boolean_operator_position = match value {
                    "start" | "s" => BooleanOperatorPosition::Start,
                    _ => BooleanOperatorPosition::End,
                };
            }
            FormatSetting::AlignColumnDefinitions => config.align_column_definitions = on,
            FormatSetting::AlignUpdateSet => config.align_update_set = on,
            FormatSetting::IndentClauses => {
                config.indent_select_items = on;
                config.indent_from_tables = on;
                config.indent_group_by_items = on;
                config.indent_order_by_items = on;
            }
            FormatSetting::IndentSubqueries => config.indent_subqueries = on,
            FormatSetting::UppercaseBooleanOperators => config.uppercase_boolean_operators = on,
            FormatSetting::SemicolonOnNewline => config.semicolon_on_newline = on,
            FormatSetting::IndentCaseThen => config.indent_case_then = on,
            FormatSetting::ParenthesizedExprStyle => {
                use lexega_core::ParenthesizedExprStyle;
                config.parenthesized_expr_style = match value {
                    "expanded" | "e" => ParenthesizedExprStyle::Expanded,
                    _ => ParenthesizedExprStyle::Compact,
                };
            }
            FormatSetting::NormalizeJoinKeywords => config.normalize_join_keywords = on,
            FormatSetting::ScriptingStatementSpacing => config.scripting_statement_spacing = on,
            FormatSetting::CompactSimpleSelect => config.compact_simple_select = on,
            FormatSetting::CaseWhenAligned => config.case_when_aligned = on,
            FormatSetting::CaseStyleCompact => config.case_style_compact = on,
            FormatSetting::CaseExpressionOnNewline => config.case_expression_on_newline = on,
            FormatSetting::InListThreshold => {
                if let Ok(n) = value.parse::<usize>() {
                    config.in_list_threshold = n;
                }
            }
            FormatSetting::InListItemsPerLine => {
                if let Ok(n) = value.parse::<usize>() {
                    config.in_list_items_per_line = n;
                }
            }
            // Items per line: five for compact, one for one per line; any
            // other word leaves it as it is.
            FormatSetting::InListStyle => match value {
                "compact" | "c" => config.in_list_items_per_line = 5,
                "oneperline" | "one-per-line" | "o" => config.in_list_items_per_line = 1,
                _ => {}
            },
            FormatSetting::WindowFunctionOnNewline => config.window_function_on_newline = on,
            FormatSetting::PartitionByOnNewline => config.partition_by_on_newline = on,
            FormatSetting::OrderByInWindowOnNewline => config.order_by_in_window_on_newline = on,
            FormatSetting::WindowFrameStyle => {
                use lexega_core::WindowFrameStyle;
                config.window_frame_style = match value {
                    "expanded" | "e" => WindowFrameStyle::Expanded,
                    _ => WindowFrameStyle::Compact,
                };
            }
            FormatSetting::CteNameOnNewline => config.cte_name_on_newline = on,
            FormatSetting::CteIndentStyle => {
                use lexega_core::CteIndentStyle;
                config.cte_indent_style = match value {
                    "flushleft" | "flush-left" | "f" => CteIndentStyle::FlushLeft,
                    "doubleindent" | "double-indent" | "d" => CteIndentStyle::DoubleIndent,
                    _ => CteIndentStyle::Standard,
                };
            }
            FormatSetting::SubqueryParenStyle => {
                use lexega_core::SubqueryParenStyle;
                config.subquery_paren_style = match value {
                    "newline" | "new-line" | "n" => SubqueryParenStyle::NewLine,
                    "newlineclosing" | "new-line-closing" | "c" => {
                        SubqueryParenStyle::NewLineClosing
                    }
                    _ => SubqueryParenStyle::SameLine,
                };
            }
            FormatSetting::FlattenStyle => {
                use lexega_core::FlattenStyle;
                config.flatten_style = match value {
                    "stacked" | "s" => FlattenStyle::Stacked,
                    _ => FlattenStyle::Inline,
                };
            }
            FormatSetting::CopyIntoOptionsStyle => {
                use lexega_core::CopyIntoOptionsStyle;
                config.copy_into_options_style = match value {
                    "inline" | "i" => CopyIntoOptionsStyle::Inline,
                    "grouped" | "g" => CopyIntoOptionsStyle::Grouped,
                    _ => CopyIntoOptionsStyle::Stacked,
                };
            }
            FormatSetting::MatchRecognizeFormat => {
                use lexega_core::MatchRecognizeFormat;
                config.match_recognize_format = match value {
                    "expanded" | "e" => MatchRecognizeFormat::Expanded,
                    _ => MatchRecognizeFormat::Compact,
                };
            }
            FormatSetting::MatchRecognizeOnNewline => config.match_recognize_on_newline = on,
            FormatSetting::MatchRecognizeMeasuresStyle => {
                use lexega_core::MatchRecognizeMeasuresStyle;
                config.match_recognize_measures_style = match value {
                    "inline" | "i" => MatchRecognizeMeasuresStyle::Inline,
                    "oneperline" | "one-per-line" | "o" => MatchRecognizeMeasuresStyle::OnePerLine,
                    _ => MatchRecognizeMeasuresStyle::Threshold(3),
                };
            }
            FormatSetting::MatchRecognizeDefineStyle => {
                use lexega_core::MatchRecognizeDefineStyle;
                config.match_recognize_define_style = match value {
                    "inline" | "i" => MatchRecognizeDefineStyle::Inline,
                    "oneperline" | "one-per-line" | "o" => MatchRecognizeDefineStyle::OnePerLine,
                    _ => MatchRecognizeDefineStyle::Threshold(2),
                };
            }
            FormatSetting::ArrayLiteralStyle => {
                use lexega_core::ArrayLiteralStyle;
                config.array_literal_style = match value {
                    "multiline" | "m" => ArrayLiteralStyle::Multiline,
                    _ => ArrayLiteralStyle::Inline,
                };
            }
            FormatSetting::ArrayLiteralThreshold => {
                if let Ok(n) = value.parse::<usize>() {
                    config.array_literal_threshold = n;
                }
            }
            FormatSetting::ObjectLiteralStyle => {
                use lexega_core::ObjectLiteralStyle;
                config.object_literal_style = match value {
                    "multiline" | "m" => ObjectLiteralStyle::Multiline,
                    _ => ObjectLiteralStyle::Inline,
                };
            }
            FormatSetting::CommaStyle => {
                use lexega_core::CommaStyle;
                config.comma_style = match value {
                    "leading" | "l" => CommaStyle::Leading,
                    _ => CommaStyle::Trailing,
                };
            }
        }
    }
}

/// How a text reads its `{{`, `{%` and `{#`: as Jinja in a template kept
/// as written, as text in any other.
fn template_reading(template: bool) -> lexega_core::lexer::JinjaDelimiters {
    match template {
        true => lexega_core::lexer::JinjaDelimiters::Blocks,
        false => lexega_core::lexer::JinjaDelimiters::Text,
    }
}
