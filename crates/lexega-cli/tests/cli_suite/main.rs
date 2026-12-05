// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The crate's integration tests as one binary. Each file under `tests/` is
//! a module here. A file added under `tests/` needs a line here;
//! `suite::every_test_file_is_a_module` fails until it has one.
//!
//! The tests of one file: `cargo test --test cli_suite <file>::`.

#[path = "../cli.rs"]
mod cli;
#[path = "../options.rs"]
mod options;

mod suite {
    use std::path::Path;

    /// Every file directly under `tests/` is a module of this binary: one
    /// without a line here would not run.
    #[test]
    fn every_test_file_is_a_module() {
        let listed = include_str!("main.rs");
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let mut missing = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("tests directory") {
            let path = entry.expect("directory entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("UTF-8 file name");
            if !listed.contains(&format!("mod {stem};")) {
                missing.push(stem.to_string());
            }
        }
        missing.sort();
        assert!(
            missing.is_empty(),
            "test files that do not run: {missing:?}"
        );
    }
}
