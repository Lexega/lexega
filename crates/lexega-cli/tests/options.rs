// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The option tables of the open binary's commands.

use lexega_cli::cmd_analyze::{RISK_LEVELS, STRICT, STRICT_ALONE, STRICT_MODES};
use lexega_cli::io::{CATALOG_PROVIDERS, DIALECTS};
use lexega_cli::options::{table_problems, Choice, Value};
use lexega_cli::recognition::Recognition;

// Every table is well formed, and each command's help lists exactly the
// options its table lists.
#[test]
fn every_command_table_is_well_formed_and_its_help_lists_what_it_lists() {
    let tables = lexega_cli::command_tables(&Recognition);
    assert!(tables.iter().any(|table| table.command == ["analyze"]));
    let problems = table_problems(&tables, &Recognition);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Each spelling of a choice.
fn spellings(choice: &Choice) -> impl Iterator<Item = &'static str> + '_ {
    std::iter::once(choice.name).chain(choice.aliases.iter().copied())
}

// The value sets that stand for a reader of the engine accept what it
// accepts, each spelling as the same value.
#[test]
fn each_value_set_reads_its_spellings_as_the_engine_does() {
    for (dialect, choice) in DIALECTS.choices {
        for spelling in spellings(choice) {
            let read = lexega_core::dialect::dialect_from_name(spelling).map(|d| d.name());
            assert_eq!(read, Some(dialect().name()), "--dialect {spelling}");
        }
    }
    for (provider, choice) in CATALOG_PROVIDERS.choices {
        for spelling in spellings(choice) {
            let read = lexega_core::catalog_provider_by_name(spelling)
                .map(|found| found.sidecar_binary().to_string());
            let named = lexega_core::catalog_provider_by_name(provider)
                .map(|found| found.sidecar_binary().to_string());
            assert!(read.is_some() && read == named, "--provider {spelling}");
        }
    }
    assert_eq!(
        CATALOG_PROVIDERS.listed(),
        lexega_core::builtin_catalog_provider_names()
    );
    for (mode, choice) in STRICT_MODES.choices {
        for spelling in spellings(choice) {
            assert_eq!(
                lexega_core::parse_strict_mode(spelling),
                Ok(*mode),
                "{spelling}"
            );
        }
    }
    let Value::Optional { bare, .. } = STRICT.value else {
        panic!("--strict takes an optional value");
    };
    assert_eq!(bare, STRICT_ALONE.as_str());
    for (level, choice) in RISK_LEVELS.choices {
        for spelling in spellings(choice) {
            let read = lexega_core::analyzer::RiskLevel::from_str(spelling);
            assert_eq!(read, Some(*level), "{spelling}");
        }
    }
}
