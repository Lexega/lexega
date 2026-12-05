// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Strict-mode CLI plumbing.
//!
//! These tests exercise both the `parse_strict_mode` CLI helper and the
//! `enforce_strict_mode` seam directly, including every branch of the
//! latter. We build synthetic `AnalysisReport`s so the enforcer sees
//! each `SkipReason` variant in controlled combinations, rather than
//! relying on the analyzer to happen to produce them.

use lexega_core::analyzer::{AnalysisLimitation, AnalysisReport, SkipReason, SkippedStatement};
use lexega_core::api::analyze_risk;
use lexega_core::{enforce_strict_mode, parse_strict_mode, AnalysisOptions, StrictMode};

// ─── helpers ────────────────────────────────────────────────────────────

fn skip(reason: SkipReason, line: usize, prefix: &str) -> SkippedStatement {
    SkippedStatement {
        reason,
        line_number: line,
        statement_prefix: prefix.to_string(),
        impact_category: None,
    }
}

fn report_with_skips(skips: Vec<SkippedStatement>) -> AnalysisReport {
    let mut r = AnalysisReport::new();
    r.skipped_details = skips;
    r
}

fn limitation(line: usize, marker: &str) -> AnalysisLimitation {
    AnalysisLimitation {
        line_number: line,
        statement_preview: "SELECT ...".to_string(),
        limitations: vec![marker.to_string()],
    }
}

fn report_with_limitations(lims: Vec<AnalysisLimitation>) -> AnalysisReport {
    let mut r = AnalysisReport::new();
    r.analysis_limitations = lims;
    r
}

// ─── parse_strict_mode ──────────────────────────────────────────────────

#[test]
fn parse_strict_mode_accepts_off_aliases() {
    for v in [
        "off", "0", "false", "no", "OFF", "  off  ", "FaLsE", "\tno\n",
    ] {
        assert!(
            matches!(parse_strict_mode(v), Ok(StrictMode::Permissive)),
            "expected Permissive for {:?}",
            v
        );
    }
}

#[test]
fn parse_strict_mode_empty_string_is_permissive() {
    // Common when a shell expands an unset env var: LEXEGA_STRICT=""
    // should not fail loudly; treat it as "off".
    assert!(matches!(parse_strict_mode(""), Ok(StrictMode::Permissive)));
    assert!(matches!(
        parse_strict_mode("   "),
        Ok(StrictMode::Permissive)
    ));
    assert!(matches!(
        parse_strict_mode("\t\n"),
        Ok(StrictMode::Permissive)
    ));
}

#[test]
fn parse_strict_mode_accepts_strict_aliases() {
    for v in ["strict", "on", "1", "true", "yes", "STRICT", "  Strict  "] {
        assert!(
            matches!(parse_strict_mode(v), Ok(StrictMode::Strict)),
            "expected Strict for {:?}",
            v
        );
    }
}

#[test]
fn parse_strict_mode_accepts_pedantic_aliases() {
    for v in ["pedantic", "full", "PEDANTIC", "  Full  "] {
        assert!(
            matches!(parse_strict_mode(v), Ok(StrictMode::Pedantic)),
            "expected Pedantic for {:?}",
            v
        );
    }
}

#[test]
fn parse_strict_mode_rejects_unknown_values() {
    // Error payload must echo the offending value (trimmed + lowercased,
    // as the CLI does) so error messages can quote it back consistently.
    for input in ["banana", "off-ish", "strictly", "2"] {
        match parse_strict_mode(input) {
            Err(s) => assert_eq!(s, input.to_lowercase()),
            Ok(m) => panic!("expected Err for {:?}, got Ok({:?})", input, m),
        }
    }
}

#[test]
fn parse_strict_mode_rejects_legacy_aliases() {
    // The old aliases must not silently keep working. Covers both
    // case-preserved and lowercased forms.
    for legacy in [
        "ir",
        "IR",
        "Ir",
        "strict-ir",
        "STRICT-IR",
        "all",
        "ALL",
        "strict-all",
        "permissive",
        "PERMISSIVE",
    ] {
        assert!(
            parse_strict_mode(legacy).is_err(),
            "legacy alias {:?} must no longer parse",
            legacy
        );
    }
}

// ─── enforce_strict_mode: happy paths ───────────────────────────────────

#[test]
fn enforce_permissive_is_a_noop_even_when_report_has_skips() {
    // Permissive mode is the hot path; it must never emit violations
    // regardless of what the analyzer recorded.
    let report = report_with_skips(vec![
        skip(SkipReason::UnparsedConstruct, 3, "WEIRD SQL"),
        skip(SkipReason::UnimplementedStatementType, 7, "CREATE EVENT"),
        skip(SkipReason::Other("custom".into()), 11, "???"),
    ]);
    assert!(enforce_strict_mode(&report, &AnalysisOptions::default()).is_empty());
}

#[test]
fn enforce_strict_on_real_clean_sql_is_empty() {
    // End-to-end sanity check: a clean SELECT run through real analysis
    // produces no strict violations.
    let report = analyze_risk("SELECT 1;").expect("analysis should succeed");
    assert!(
        enforce_strict_mode(&report, &AnalysisOptions::strict()).is_empty(),
        "clean SELECT must not trigger strict violations"
    );
}

// ─── enforce_strict_mode: each SkipReason branch ────────────────────────

#[test]
fn strict_flags_unparsed_constructs_as_opaque() {
    let report = report_with_skips(vec![skip(
        SkipReason::UnparsedConstruct,
        42,
        "SOMETHING WE CANT PARSE",
    )]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].code, "E_STRICT_OPAQUE");
    assert_eq!(v[0].line, Some(42));
    assert!(
        v[0].message.contains("SOMETHING WE CANT PARSE"),
        "violation message should quote the statement prefix: {:?}",
        v[0].message
    );
    assert!(
        v[0].message.contains("42"),
        "violation message should cite the line number: {:?}",
        v[0].message
    );
}

#[test]
fn strict_flags_unimplemented_statements_distinctly() {
    // Unimplemented statement types get their own error code so CI can
    // accept-list them separately from real regressions.
    let report = report_with_skips(vec![skip(
        SkipReason::UnimplementedStatementType,
        5,
        "CREATE EVENT TABLE foo",
    )]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].code, "E_STRICT_UNIMPLEMENTED");
    assert_eq!(v[0].line, Some(5));
    assert!(v[0].message.contains("CREATE EVENT TABLE"));
}

#[test]
fn strict_flags_other_skips_with_reason_in_message() {
    let report = report_with_skips(vec![skip(
        SkipReason::Other("analyzer panicked recovering here".into()),
        9,
        "<recovered>",
    )]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].code, "E_STRICT_SKIPPED");
    assert_eq!(v[0].line, Some(9));
    assert!(
        v[0].message.contains("analyzer panicked"),
        "Other(reason) text must surface in the message: {:?}",
        v[0].message
    );
}

#[test]
fn strict_reports_one_violation_per_skipped_statement_preserving_order() {
    // Multiple skips on the same report must each produce one
    // violation, in order, with their own line numbers and codes.
    let report = report_with_skips(vec![
        skip(SkipReason::UnparsedConstruct, 1, "A"),
        skip(SkipReason::UnimplementedStatementType, 2, "B"),
        skip(SkipReason::Other("x".into()), 3, "C"),
        skip(SkipReason::UnparsedConstruct, 4, "D"),
    ]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    let codes: Vec<_> = v.iter().map(|x| x.code).collect();
    let lines: Vec<_> = v.iter().map(|x| x.line).collect();
    assert_eq!(
        codes,
        [
            "E_STRICT_OPAQUE",
            "E_STRICT_UNIMPLEMENTED",
            "E_STRICT_SKIPPED",
            "E_STRICT_OPAQUE",
        ]
    );
    assert_eq!(lines, [Some(1), Some(2), Some(3), Some(4)]);
}

// ─── enforce_strict_mode: pedantic post-parse coverage gate ─────────────

#[test]
fn pedantic_flags_incomplete_analysis() {
    // A statement that parsed but whose analysis could not be completed is
    // recorded as an analysis limitation (not a skip). Pedantic — the
    // comprehensive coverage gate — must fail closed on it.
    let report = report_with_limitations(vec![limitation(
        7,
        "analysis_gave_up:statement:parsed:reason=not_analyzable",
    )]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::pedantic());
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].code, "E_STRICT_INCOMPLETE_ANALYSIS");
    assert_eq!(v[0].line, Some(7));
    assert!(
        v[0].message.contains("not_analyzable") && v[0].message.contains('7'),
        "message should cite the marker and line: {:?}",
        v[0].message
    );
}

#[test]
fn pedantic_flags_skips_then_incomplete_analysis() {
    // Order invariant: parse/skip violations come first, post-parse
    // coverage-loss violations after, so CI output stays deterministic.
    let mut report = report_with_skips(vec![
        skip(SkipReason::UnparsedConstruct, 1, "A"),
        skip(SkipReason::UnimplementedStatementType, 2, "B"),
    ]);
    report.analysis_limitations = vec![limitation(5, "analysis_gave_up:reason=not_analyzable")];
    let v = enforce_strict_mode(&report, &AnalysisOptions::pedantic());
    assert_eq!(v.len(), 3);
    assert_eq!(v[0].code, "E_STRICT_OPAQUE");
    assert_eq!(v[1].code, "E_STRICT_UNIMPLEMENTED");
    assert_eq!(v[2].code, "E_STRICT_INCOMPLETE_ANALYSIS");
    assert_eq!(v[2].line, Some(5));
}

#[test]
fn pedantic_on_clean_report_is_empty() {
    // No skips, no limitations — pedantic must produce no violations.
    let report = AnalysisReport::new();
    let v = enforce_strict_mode(&report, &AnalysisOptions::pedantic());
    assert!(
        v.is_empty(),
        "pedantic() on clean report must produce no violations, got: {:?}",
        v.iter().map(|x| x.code).collect::<Vec<_>>()
    );
}

#[test]
fn pedantic_still_flags_skips() {
    // Pedantic does not weaken the skip checks inherited from strict.
    let report = report_with_skips(vec![skip(SkipReason::UnparsedConstruct, 1, "X")]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::pedantic());
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].code, "E_STRICT_OPAQUE");
}

#[test]
fn strict_does_not_flag_incomplete_analysis() {
    // The post-parse coverage gate is exclusive to pedantic. `strict`
    // stays parse/skip-level so existing CI gates are not tightened
    // out from under their operators.
    let report = report_with_limitations(vec![limitation(
        3,
        "analysis_gave_up:reason=not_analyzable",
    )]);
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    assert!(
        v.is_empty(),
        "strict (Strict) must not flag post-parse analysis loss: {:?}",
        v.iter().map(|x| x.code).collect::<Vec<_>>()
    );
}

// ─── enforce_strict_mode: statements only partly parsed ─────────────────

#[test]
fn a_statement_only_partly_parsed_is_counted_and_fails_strict() {
    use lexega_core::analyzer::AnalysisConfig;
    use lexega_core::api::analyze_risk_with_policy_config;
    let analyze = |dialect: &str, sql: &str| {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name(dialect),
            ..Default::default()
        };
        assert!(config.dialect.is_some(), "{dialect}");
        analyze_risk_with_policy_config(sql, &config).expect("analysis should succeed")
    };
    let mut cases = Vec::new();
    for dialect in [
        "snowflake",
        "postgresql",
        "mysql",
        "mssql",
        "bigquery",
        "databricks",
    ] {
        cases.push((dialect, "GRANT FROM users;"));
        cases.push((dialect, "ALTER TABLE users FROBNICATE x;"));
    }
    cases.push(("postgresql", "SELECT a grant FROM t;"));
    cases.push(("mysql", "SELECT a grant FROM t;"));
    cases.push(("mysql", "SELECT a revoke FROM t;"));
    cases.push((
        "postgresql",
        "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN GRANT FROM users; END $$;",
    ));
    for (dialect, sql) in cases {
        let report = analyze(dialect, sql);
        // Counted Partial, not skipped; strict and pedantic refuse it.
        assert_eq!(report.summary.statements_partial, 1, "{dialect}: {sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{dialect}: {sql}");
        assert!(
            enforce_strict_mode(&report, &AnalysisOptions::default()).is_empty(),
            "{dialect}: {sql}"
        );
        for opts in [AnalysisOptions::strict(), AnalysisOptions::pedantic()] {
            let codes: Vec<_> = enforce_strict_mode(&report, &opts)
                .iter()
                .map(|x| x.code)
                .collect();
            assert_eq!(codes, ["E_STRICT_PARTIAL"], "{dialect}: {sql}");
        }
    }
    // Valid statements whose action is kept as written, and statements
    // parsed in full, pass.
    for (dialect, sql) in [
        ("postgresql", "GRANT SELECT ON users TO r;"),
        ("mysql", "REVOKE SELECT ON users FROM r;"),
        ("snowflake", "ALTER TABLE users ADD COLUMN c INT;"),
        ("postgresql", "ALTER TABLE orders OWNER TO r;"),
        ("postgresql", "GRANT r TO u;"),
        ("postgresql", "REVOKE r FROM u;"),
        ("postgresql", "GRANT r TO u WITH ADMIN OPTION;"),
        (
            "postgresql",
            "ALTER TABLE orders ATTACH PARTITION orders_2024 FOR VALUES FROM (1) TO (2);",
        ),
        ("mssql", "ALTER TABLE dbo.orders NOCHECK CONSTRAINT ALL;"),
        (
            "mssql",
            "ALTER TABLE dbo.orders WITH CHECK CHECK CONSTRAINT ALL;",
        ),
        ("mssql", "ALTER TABLE dbo.orders REBUILD;"),
        ("mssql", "ALTER TABLE dbo.orders SWITCH TO dbo.archive;"),
        ("mysql", "ALTER TABLE orders ENGINE = InnoDB;"),
        ("mysql", "GRANT analyst, auditor TO bob;"),
        (
            "mysql",
            "GRANT 'analyst'@'%' TO 'bob'@'localhost' WITH ADMIN OPTION;",
        ),
        ("mysql", "REVOKE analyst FROM bob;"),
        ("mysql", "REVOKE 'analyst'@'%' FROM 'bob'@'localhost';"),
        ("mysql", "REVOKE SELECT ON db.* FROM 'bob'@'%';"),
        ("mysql", "REVOKE ALL ON *.* FROM bob;"),
        ("mysql", "REVOKE GRANT OPTION ON db.* FROM bob;"),
        (
            "mysql",
            "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'bob'@'%';",
        ),
        (
            "mysql",
            "REVOKE IF EXISTS SELECT ON db.t FROM bob IGNORE UNKNOWN USER;",
        ),
        ("mysql", "GRANT PROXY ON 'root'@'%' TO 'bob'@'%';"),
        ("mysql", "REVOKE PROXY ON 'root'@'%' FROM 'bob'@'%';"),
        ("mysql", "GRANT EXECUTE ON PROCEDURE db.p TO bob;"),
        (
            "postgresql",
            "GRANT USAGE ON FOREIGN DATA WRAPPER w TO app;",
        ),
        ("postgresql", "GRANT USAGE ON TYPE ty TO app;"),
        ("postgresql", "GRANT SET ON PARAMETER work_mem TO app;"),
        ("postgresql", "GRANT SELECT ON type TO app;"),
        ("snowflake", "GRANT APPLICATION ROLE app.r TO ROLE r;"),
        ("snowflake", "REVOKE APPLICATION ROLE app.r FROM ROLE r;"),
        ("redshift", "GRANT USAGE ON LANGUAGE plpythonu TO u;"),
        ("redshift", "ALTER TABLE t APPEND FROM t2;"),
        ("redshift", "ALTER TABLE t APPEND FROM t2 IGNOREEXTRA;"),
        (
            "mysql",
            "GRANT SELECT ON db.* TO bob AS admin WITH ROLE analyst;",
        ),
        (
            "mysql",
            "GRANT SELECT ON db.* TO bob AS 'admin'@'%' WITH ROLE ALL EXCEPT r1, r2;",
        ),
        ("postgresql", "GRANT SELECT ON t TO app GRANTED BY admin;"),
        (
            "postgresql",
            "REVOKE SELECT ON t FROM app GRANTED BY admin CASCADE;",
        ),
        ("postgresql", "ALTER TABLE t CLUSTER ON idx;"),
        ("postgresql", "ALTER TABLE t OF typ;"),
        ("postgresql", "ALTER TABLE t NOT OF;"),
        (
            "redshift",
            "GRANT ASSUMEROLE ON 'arn:aws:iam::1:role/r' TO u FOR COPY, UNLOAD;",
        ),
        (
            "redshift",
            "REVOKE ASSUMEROLE ON default FROM u FOR EXTERNAL FUNCTION;",
        ),
    ] {
        let report = analyze(dialect, sql);
        assert_eq!(report.summary.statements_skipped, 0, "{dialect}: {sql}");
        assert!(
            enforce_strict_mode(&report, &AnalysisOptions::strict()).is_empty(),
            "{dialect}: {sql}"
        );
    }
}

// ─── a statement cut at a token the parser does not bind ───────────────

#[test]
fn a_statement_cut_at_an_unbound_token_is_partial_and_its_tail_fails_strict() {
    use lexega_core::analyzer::{AnalysisConfig, ConfidenceLevel};
    use lexega_core::api::analyze_risk_with_policy_config;
    // MySQL's `:=` in an expression and PostgreSQL's postfix factorial `!`
    // are operators the parser does not read.
    for (dialect, sql) in [
        ("mysql", "DELETE FROM users WHERE id = @n := 1;"),
        (
            "postgresql",
            "UPDATE users SET flag = 1 WHERE id = 5 ! AND tenant = 2;",
        ),
        (
            "postgresql",
            "SELECT 1;\nUPDATE users SET flag = 5 ! WHERE id = 1;",
        ),
        (
            "postgresql",
            "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN UPDATE users SET flag = 1 WHERE id = 5 !; END $$",
        ),
    ] {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name(dialect),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_partial, 1, "{dialect}: {sql}");
        assert_eq!(report.summary.statements_skipped, 1, "{dialect}: {sql}");
        assert_eq!(
            report.summary.analysis_confidence,
            ConfidenceLevel::Medium,
            "{dialect}: {sql}"
        );
        let codes: Vec<_> = enforce_strict_mode(&report, &AnalysisOptions::strict())
            .iter()
            .map(|x| x.code)
            .collect();
        assert_eq!(codes, ["E_STRICT_OPAQUE"], "{dialect}: {sql}");
    }
}

// A statement read whole and followed, with no `;`, by a word, a label or a
// client directive is not partial.
#[test]
fn a_statement_ended_where_no_expression_continues_is_not_partial() {
    use lexega_core::analyzer::AnalysisConfig;
    use lexega_core::api::analyze_risk_with_policy_config;
    for (dialect, sql) in [
        ("mssql", "DELETE FROM users\nTHROW 50000, 'x', 1"),
        ("mssql", "UPDATE users SET a = 1\nKILL 52"),
        ("mssql", "DELETE FROM users\n:setvar x y"),
        ("mssql", "DELETE FROM users\n:r other.sql"),
        ("mssql", "DELETE FROM users\n$(Tail)"),
        ("mssql", "DELETE FROM users\nretry:\nPRINT 'x'"),
        (
            "mssql",
            ":setvar Env prod\nDELETE FROM dbo.staging\n:r .\\other.sql",
        ),
        ("mssql", "ALTER ROLE db_owner ADD MEMBER bob\n:setvar x y"),
        ("databricks", "DELETE FROM users\nOPTIMIZE users"),
        ("databricks", "DELETE FROM users\nVACUUM users"),
        (
            "mssql",
            "CREATE PROCEDURE p AS BEGIN DELETE FROM users\nTHROW 50000, 'x', 1; END",
        ),
    ] {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name(dialect),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_partial, 0, "{dialect}: {sql}");
    }
}

// ─── T-SQL statements that end where they are read in full ─────────────

/// The rule ids a T-SQL `sql` raises, and the `--strict` codes it fails with.
fn tsql_rules_and_strict(sql: &str) -> (Vec<String>, Vec<&'static str>) {
    use lexega_core::analyzer::AnalysisConfig;
    use lexega_core::api::analyze_risk_with_policy_config;
    let config = AnalysisConfig {
        dialect: lexega_core::dialect::dialect_from_name("mssql"),
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
    let rules = report
        .findings
        .iter()
        .filter_map(|s| s.rule_id())
        .map(str::to_string)
        .collect();
    let codes = enforce_strict_mode(&report, &AnalysisOptions::strict())
        .iter()
        .map(|x| x.code)
        .collect();
    (rules, codes)
}

// `OPTION (…)` query hints end a DELETE, UPDATE or MERGE: the statement is
// read whole, an unbounded write is reported and a bounded one is not.
#[test]
fn a_dml_statement_with_query_hints_is_read_whole() {
    for (sql, rule, raised) in [
        ("DELETE FROM users OPTION (MAXDOP 1)", "DML-WRITE-UNBOUNDED", true),
        (
            "DELETE FROM users WHERE id = 1 OPTION (MAXDOP 1)",
            "DML-WRITE-UNBOUNDED",
            false,
        ),
        ("UPDATE users SET a = 1 OPTION (RECOMPILE)", "DML-WRITE-UNBOUNDED", true),
        // The inner join bounds the rows written; the outer join keeps
        // every row of `u`.
        (
            "UPDATE u SET a = 1 FROM users u JOIN orders o ON o.id = u.id OPTION (RECOMPILE)",
            "DML-WRITE-UNBOUNDED",
            false,
        ),
        (
            "UPDATE u SET a = 1 FROM users u LEFT JOIN orders o ON o.id = u.id OPTION (RECOMPILE)",
            "DML-WRITE-UNBOUNDED",
            true,
        ),
        (
            "MERGE users AS t USING orders AS s ON t.id = s.id WHEN MATCHED THEN DELETE OPTION (MAXDOP 1);",
            "DML-MERGE-DELETE",
            true,
        ),
    ] {
        let (rules, codes) = tsql_rules_and_strict(sql);
        assert_eq!(rules.iter().any(|r| r == rule), raised, "{sql}: {rules:?}");
        assert!(codes.is_empty(), "{sql}: {codes:?}");
    }
}

// CHECKPOINT, KILL and SHUTDOWN are statements of their own: one after a
// DELETE with no `;` leaves the DELETE whole, and each passes `--strict`.
#[test]
fn a_tsql_server_command_is_a_statement() {
    for (sql, unbounded) in [
        ("DELETE FROM users\nCHECKPOINT", true),
        ("CHECKPOINT 10", false),
        ("KILL 52", false),
        ("KILL 52 WITH STATUSONLY", false),
        ("SHUTDOWN", false),
        ("SHUTDOWN WITH NOWAIT", false),
        (
            "CREATE PROCEDURE p AS BEGIN DELETE FROM users\nCHECKPOINT\nEND",
            true,
        ),
    ] {
        let (rules, codes) = tsql_rules_and_strict(sql);
        assert_eq!(
            rules.iter().any(|r| r == "DML-WRITE-UNBOUNDED"),
            unbounded,
            "{sql}: {rules:?}"
        );
        assert!(codes.is_empty(), "{sql}: {codes:?}");
    }
}

// `CREATE SCHEMA name AUTHORIZATION owner` is read whole. In T-SQL the
// schema elements after it are statements of their own; in PostgreSQL they
// are left unread, so the statement is read in part. A rule can name the
// owner.
#[test]
fn a_schema_created_with_an_owner_is_read_whole() {
    use lexega_core::analyzer::{AnalysisConfig, RuleMatch};
    use lexega_core::api::analyze_risk_with_policy_config;
    use lexega_core::rules::{build_v1_rule_corpus, load_v1_rules};
    let owned = load_v1_rules(
        "rules:\n  - id: TEST-SCHEMA-OWNER\n    risk_level: high\n    message: owned\n    \
         triggers:\n      all_of:\n        - kind: create_schema\n        - ddl.schema.owner.normalized:\n            in: [DBO, app_owner]\n",
    )
    .expect("rule loads");
    let corpus: std::sync::Arc<[lexega_core::rules::Rule]> = build_v1_rule_corpus(owned, false)
        .expect("corpus builds")
        .into();
    // dialect, SQL, statements analyzed, read in part, owned by the rule's owners
    for (dialect, sql, statements, partial, owned_by) in [
        ("mssql", "CREATE SCHEMA etl AUTHORIZATION dbo;", 1, 0, true),
        ("mssql", "CREATE SCHEMA [Staging] AUTHORIZATION [dbo];\nGO\n", 1, 0, true),
        ("mssql", "CREATE SCHEMA etl AUTHORIZATION etl_owner", 1, 0, false),
        ("mssql", "CREATE SCHEMA etl;", 1, 0, false),
        (
            "mssql",
            "CREATE SCHEMA sprockets AUTHORIZATION dbo\n    CREATE TABLE nine_prongs (source INT, cost INT)\n    GRANT SELECT ON SCHEMA::sprockets TO mandar\n    DENY SELECT ON SCHEMA::sprockets TO prasanna;",
            4,
            0,
            true,
        ),
        ("postgres", "CREATE SCHEMA crm AUTHORIZATION app_owner;", 1, 0, true),
        (
            "postgres",
            "CREATE SCHEMA crm AUTHORIZATION app_owner CREATE TABLE t (a int) CREATE VIEW v AS SELECT 1;",
            1,
            1,
            true,
        ),
    ] {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name(dialect),
            custom_rules: Some(corpus.clone()),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_analyzed, statements, "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert_eq!(report.read_in_part().count(), partial, "{sql}: {:?}", report.incomplete);
        let codes: Vec<&str> = enforce_strict_mode(&report, &AnalysisOptions::strict())
            .iter()
            .map(|x| x.code)
            .collect();
        assert_eq!(codes.is_empty(), partial == 0, "{sql}: {codes:?}");
        let owned = report
            .entries()
            .any(|RuleMatch::Analysis(a)| a.matched_rule == "TEST-SCHEMA-OWNER");
        assert_eq!(owned, owned_by, "{sql}");
    }
}

// T-SQL `ALTER SCHEMA s TRANSFER [entity type ::] name` is read whole: a
// rule can name the entity type, the securable, the schema it leaves and
// the schema it enters, and `SCHEMA-PROPS-CHG` fires on it.
#[test]
fn a_tsql_schema_transfer_is_read_whole_and_its_facts_say_what_moves() {
    use lexega_core::analyzer::{AnalysisConfig, RuleMatch};
    use lexega_core::api::analyze_risk_with_policy_config;
    use lexega_core::rules::{build_v1_rule_corpus, load_v1_rules};
    let rule = |id: &str, entity: &str| {
        format!(
            "  - id: {id}\n    risk_level: high\n    message: moved\n    triggers:\n      \
             all_of:\n        - kind: alter_schema\n        - ddl.target.name.name.normalized: ARCHIVE\n        \
             - ddl.schema.actions:\n            exists:\n              kind: transfer\n        \
             - ddl.schema.transferred.entity: {entity}\n        \
             - ddl.schema.transferred.securable.schema.normalized: DBO\n        \
             - ddl.schema.transferred.securable.name.normalized:\n            in: [ORDERS, CODE, PO]\n"
        )
    };
    let rules = load_v1_rules(&format!(
        "rules:\n{}{}{}",
        rule("TEST-MOVE-OBJECT", "object"),
        rule("TEST-MOVE-TYPE", "type"),
        rule("TEST-MOVE-XML", "xml_schema_collection"),
    ))
    .expect("rules load");
    let corpus: std::sync::Arc<[lexega_core::rules::Rule]> = build_v1_rule_corpus(rules, false)
        .expect("corpus builds")
        .into();
    for (sql, expected) in [
        (
            "ALTER SCHEMA archive TRANSFER dbo.orders;",
            Some("TEST-MOVE-OBJECT"),
        ),
        (
            "ALTER SCHEMA archive TRANSFER OBJECT::dbo.orders\nGO\n",
            Some("TEST-MOVE-OBJECT"),
        ),
        (
            "ALTER SCHEMA [archive] TRANSFER [dbo].[orders]",
            Some("TEST-MOVE-OBJECT"),
        ),
        (
            "ALTER SCHEMA archive TRANSFER TYPE::dbo.code;",
            Some("TEST-MOVE-TYPE"),
        ),
        (
            "ALTER SCHEMA archive TRANSFER XML SCHEMA COLLECTION::dbo.po;",
            Some("TEST-MOVE-XML"),
        ),
        // Another schema left, another entered, a name with no schema.
        ("ALTER SCHEMA archive TRANSFER sales.orders;", None),
        ("ALTER SCHEMA staging TRANSFER dbo.orders;", None),
        ("ALTER SCHEMA archive TRANSFER orders;", None),
    ] {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name("mssql"),
            custom_rules: Some(corpus.clone()),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert_eq!(
            report.read_in_part().count(),
            0,
            "{sql}: {:?}",
            report.incomplete
        );
        let codes: Vec<&str> = enforce_strict_mode(&report, &AnalysisOptions::strict())
            .iter()
            .map(|x| x.code)
            .collect();
        assert!(codes.is_empty(), "{sql}: {codes:?}");
        let moves: Vec<&str> = report
            .entries()
            .map(|RuleMatch::Analysis(a)| a.matched_rule.as_str())
            .collect();
        assert_eq!(moves, expected.into_iter().collect::<Vec<_>>(), "{sql}");
        // The built-in rules: the schema's rule, and no rule of a table's.
        let builtin = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name("mssql"),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &builtin).expect("analysis");
        let fired: Vec<&str> = report
            .entries()
            .map(|RuleMatch::Analysis(a)| a.matched_rule.as_str())
            .collect();
        assert_eq!(fired, ["SCHEMA-PROPS-CHG"], "{sql}");
    }
}

// T-SQL `CREATE EVENT SESSION`, `ALTER EVENT SESSION` and `CREATE EVENT
// NOTIFICATION` are statements of their own kinds, read whole; a rule can
// name the session or notification. MySQL's `CREATE EVENT` stays MySQL's.
#[test]
fn a_tsql_event_session_or_notification_is_a_statement_of_its_own_kind() {
    use lexega_core::analyzer::{AnalysisConfig, RuleMatch};
    use lexega_core::api::analyze_risk_with_policy_config;
    use lexega_core::rules::{build_v1_rule_corpus, load_v1_rules};
    let rule = |kind: &str| {
        format!(
            "  - id: TEST-{}\n    risk_level: high\n    message: event\n    triggers:\n      \
             all_of:\n        - kind: {kind}\n        - ddl.target.name.name.normalized: TRACK_LOGINS\n",
            kind.to_uppercase()
        )
    };
    let rules = load_v1_rules(&format!(
        "rules:\n{}{}{}",
        rule("mssql_create_event_session"),
        rule("mssql_alter_event_session"),
        rule("mssql_create_event_notification"),
    ))
    .expect("rules load");
    let corpus: std::sync::Arc<[lexega_core::rules::Rule]> = build_v1_rule_corpus(rules, false)
        .expect("corpus builds")
        .into();
    let fired = |dialect: &str, sql: &str, custom: bool| {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name(dialect),
            custom_rules: custom.then(|| corpus.clone()),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert_eq!(
            report.read_in_part().count(),
            0,
            "{sql}: {:?}",
            report.incomplete
        );
        let codes: Vec<&str> = enforce_strict_mode(&report, &AnalysisOptions::strict())
            .iter()
            .map(|x| x.code)
            .collect();
        assert!(codes.is_empty(), "{sql}: {codes:?}");
        let rules: Vec<String> = report
            .entries()
            .map(|RuleMatch::Analysis(a)| a.matched_rule.clone())
            .collect();
        (rules, report.summary.statements_analyzed)
    };
    for (sql, expected) in [
        (
            "CREATE EVENT SESSION [track_logins] ON SERVER\n\
             ADD EVENT sqlserver.login (ACTION (sqlserver.client_hostname)),\n\
             ADD TARGET package0.event_file (SET filename = N'logins.xel')\n\
             WITH (STARTUP_STATE = ON)\nSELECT 1",
            vec!["TEST-MSSQL_CREATE_EVENT_SESSION"],
        ),
        (
            "ALTER EVENT SESSION track_logins ON SERVER STATE = STOP\nSELECT 1",
            vec!["TEST-MSSQL_ALTER_EVENT_SESSION"],
        ),
        (
            "CREATE EVENT NOTIFICATION track_logins ON SERVER FOR AUDIT_LOGIN \
             TO SERVICE 'NotifyService', 'current database'\nSELECT 1",
            vec!["TEST-MSSQL_CREATE_EVENT_NOTIFICATION"],
        ),
        ("CREATE EVENT SESSION other ON DATABASE\nSELECT 1", vec![]),
    ] {
        let (rules, analyzed) = fired("mssql", sql, true);
        assert_eq!(rules, expected, "{sql}");
        assert_eq!(analyzed, 2, "{sql}");
        // No rule of MySQL's scheduled events reads them.
        let (builtin, _) = fired("mssql", sql, false);
        assert!(
            !builtin.iter().any(|rule| rule.contains("MYSQL")),
            "{sql}: {builtin:?}"
        );
    }
    let (rules, _) = fired(
        "mysql",
        "CREATE EVENT session ON SCHEDULE EVERY 1 DAY DO DELETE FROM t WHERE a < 1;",
        false,
    );
    assert!(rules.contains(&"INFO-MYSQL-EVENT".to_string()), "{rules:?}");
}

// A T-SQL alias type, `CREATE TYPE name FROM base_type [NULL | NOT NULL]`,
// is one statement read whole.
#[test]
fn a_tsql_alias_type_is_one_statement_read_whole() {
    for sql in [
        "CREATE TYPE dbo.code FROM NVARCHAR(10) NOT NULL;",
        "CREATE TYPE dbo.code FROM NVARCHAR(10) NOT NULL\nGO\n",
        "CREATE TYPE dbo.amount FROM DECIMAL(19, 4) NULL",
        "CREATE TYPE dbo.name FROM sysname",
    ] {
        let config = lexega_core::analyzer::AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name("mssql"),
            ..Default::default()
        };
        let report =
            lexega_core::api::analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        let rules: Vec<&str> = report
            .entries()
            .map(|lexega_core::analyzer::RuleMatch::Analysis(a)| a.matched_rule.as_str())
            .collect();
        assert_eq!(rules, ["INFO-PG-TYPE-NEW"], "{sql}");
        let codes: Vec<&str> = enforce_strict_mode(&report, &AnalysisOptions::strict())
            .iter()
            .map(|x| x.code)
            .collect();
        assert!(codes.is_empty(), "{sql}: {codes:?}");
    }
}

// `CREATE SCHEMA AUTHORIZATION owner` writes no schema name: the schema is
// named after its owner, and a rule can name both.
#[test]
fn a_schema_created_with_an_owner_and_no_name_is_named_after_the_owner() {
    use lexega_core::analyzer::{AnalysisConfig, RuleMatch};
    use lexega_core::api::analyze_risk_with_policy_config;
    use lexega_core::rules::{build_v1_rule_corpus, load_v1_rules};
    let rules = load_v1_rules(
        "rules:\n  - id: TEST-SCHEMA-NAMED-AFTER-OWNER\n    risk_level: high\n    message: owned\n    \
         triggers:\n      all_of:\n        - kind: create_schema\n        \
         - ddl.target.name.name.normalized: app_owner\n        \
         - ddl.schema.owner.normalized: app_owner\n",
    )
    .expect("rule loads");
    let corpus: std::sync::Arc<[lexega_core::rules::Rule]> = build_v1_rule_corpus(rules, false)
        .expect("corpus builds")
        .into();
    for (sql, named) in [
        ("CREATE SCHEMA AUTHORIZATION app_owner;", true),
        ("CREATE SCHEMA IF NOT EXISTS AUTHORIZATION app_owner", true),
        ("CREATE SCHEMA crm AUTHORIZATION app_owner;", false),
        ("CREATE SCHEMA app_owner;", false),
    ] {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name("postgres"),
            custom_rules: Some(corpus.clone()),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert_eq!(
            report.read_in_part().count(),
            0,
            "{sql}: {:?}",
            report.incomplete
        );
        let fired = report
            .entries()
            .any(|RuleMatch::Analysis(a)| a.matched_rule == "TEST-SCHEMA-NAMED-AFTER-OWNER");
        assert_eq!(fired, named, "{sql}");
    }
}

// ─── enforce_strict_mode: T-SQL batch separators ────────────────────────

#[test]
fn strict_passes_a_go_line_with_comments() {
    use lexega_core::analyzer::AnalysisConfig;
    use lexega_core::api::analyze_risk_with_policy_config;
    for go in [
        "GO /* deploy step 2 */",
        "/* deploy step 2 */ GO",
        "GO 2 /* a */ -- b",
    ] {
        let sql = format!("SELECT 1;\n{go}\nUPDATE dbo.Orders SET Status = 0 WHERE id = 1;");
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name("mssql"),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(&sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        let codes: Vec<_> = enforce_strict_mode(&report, &AnalysisOptions::strict())
            .iter()
            .map(|x| x.code)
            .collect();
        assert!(codes.is_empty(), "{sql}: {codes:?}");
    }
}

// ─── StrictMode::as_str labels ──────────────────────────────────────────

#[test]
fn strict_mode_labels_stay_neutral() {
    // These strings end up in logs / error messages / serialized output.
    // Guard against anyone sneaking internal terminology back in.
    assert_eq!(StrictMode::Permissive.as_str(), "off");
    assert_eq!(StrictMode::Strict.as_str(), "strict");
    assert_eq!(StrictMode::Pedantic.as_str(), "pedantic");

    for m in [
        StrictMode::Permissive,
        StrictMode::Strict,
        StrictMode::Pedantic,
    ] {
        let s = m.as_str().to_lowercase();
        assert!(
            !s.contains("ir") && !s.contains("relplan") && !s.contains("phase"),
            "StrictMode label {:?} leaks internal terminology",
            m.as_str()
        );
    }
}

#[test]
fn strict_mode_labels_round_trip_through_parser() {
    // `as_str()` output must parse back into the same variant — this
    // keeps serialized configs stable across releases.
    for m in [
        StrictMode::Permissive,
        StrictMode::Strict,
        StrictMode::Pedantic,
    ] {
        let parsed = parse_strict_mode(m.as_str()).expect("as_str must be parseable");
        assert_eq!(parsed, m, "round-trip failed for {:?}", m.as_str());
    }
}

// A sqlcmd command that runs what the analysis did not read — an included
// file, a batch sent to another server, an operating-system command, the
// editor, `:exit(query)` — counts as skipped, says what it runs, lowers
// confidence and fails `--strict`, quoting no more of its line than the
// command and the file or server it names. A command that sets the
// client's state passes.
#[test]
fn a_sqlcmd_command_that_runs_what_was_not_read_fails_strict() {
    use lexega_core::analyzer::{AnalysisConfig, ConfidenceLevel, SqlcmdUnread};
    use lexega_core::api::analyze_risk_with_policy_config;
    let config = AnalysisConfig {
        dialect: lexega_core::dialect::dialect_from_name("mssql"),
        ..Default::default()
    };
    // (line, what it runs, how its quote starts, whether it holds a secret).
    for (line, runs, quoted, secret) in [
        (
            ":r .\\Tables\\DropEverything.sql",
            SqlcmdUnread::IncludedFile,
            ":r .",
            false,
        ),
        (
            ":connect srv\\inst -U sa -P Hunter2Secret",
            SqlcmdUnread::OtherServer,
            ":connect srv",
            true,
        ),
        (
            "!! del /q Hunter2Secret",
            SqlcmdUnread::OsCommand,
            "!! del /q Hunter2Secret",
            false,
        ),
        (
            ":!! dir Hunter2Secret",
            SqlcmdUnread::OsCommand,
            ":!! dir Hunter2Secret",
            false,
        ),
        (":ED", SqlcmdUnread::EditedBatch, ":ED", false),
        (
            ":EXIT(SELECT COUNT(*) FROM dbo.t WHERE k = 'Hunter2Secret')",
            SqlcmdUnread::ExitQuery,
            ":EXIT(SELECT COUNT(*)",
            false,
        ),
    ] {
        let sql = format!("{line}\nGO\nSELECT a FROM dbo.t\nGO\n");
        let report = analyze_risk_with_policy_config(&sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_skipped, 1, "{sql}");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
        assert_eq!(
            report.summary.analysis_confidence,
            ConfidenceLevel::Medium,
            "{sql}"
        );
        assert_eq!(report.skipped_details.len(), 1, "{sql}");
        let skipped = &report.skipped_details[0];
        assert_eq!(skipped.reason, SkipReason::SqlcmdCommand(runs), "{sql}");
        assert_eq!(skipped.line_number, 1, "{sql}");
        assert!(
            skipped.statement_prefix.starts_with(quoted),
            "{sql}: {}",
            skipped.statement_prefix
        );
        let violations = enforce_strict_mode(&report, &AnalysisOptions::strict());
        let codes: Vec<_> = violations.iter().map(|v| v.code).collect();
        assert_eq!(codes, ["E_STRICT_NOT_READ"], "{sql}");
        assert!(
            violations[0].message.contains(runs.describe()),
            "{sql}: {}",
            violations[0].message
        );
        // Only the password `-P` gives is masked; the rest prints as written.
        let json = serde_json::to_string(&report).expect("json");
        if line.contains("Hunter2Secret") {
            assert_eq!(json.contains("Hunter2Secret"), !secret, "{sql}: {json}");
        }
        if secret {
            let messages: String = violations.iter().map(|v| v.message.as_str()).collect();
            assert!(!messages.contains("Hunter2Secret"), "{sql}: {messages}");
        }
    }
    for line in [
        ":setvar Db Prod",
        ":on error exit",
        ":List",
        ":listvar",
        ":out C:\\log.txt",
        ":error STDOUT",
        ":perftrace STDERR",
        ":xml ON",
        ":help",
        ":reset",
        ":serverlist",
        ":quit",
        ":exit",
        ":exit()",
    ] {
        let sql = format!("{line}\nGO\nSELECT a FROM dbo.t\nGO\n");
        let report = analyze_risk_with_policy_config(&sql, &config).expect("analysis");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert_eq!(
            report.summary.analysis_confidence,
            ConfidenceLevel::High,
            "{sql}"
        );
        assert!(
            enforce_strict_mode(&report, &AnalysisOptions::strict()).is_empty(),
            "{sql}"
        );
    }
}

// ─── a statement read in part ───────────────────────────────────────────

// A statement holding text the parser kept as written is read in part, in
// every form that keeps it; the same statement read whole is not.
#[test]
fn text_kept_as_written_makes_a_statement_read_in_part() {
    use lexega_core::analyzer::AnalysisConfig;
    use lexega_core::api::analyze_risk_with_policy_config;
    let read = |sql: &str, dialect: lexega_core::dialect::DialectRef| {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            ..Default::default()
        };
        analyze_risk_with_policy_config(sql, &config).expect("analyzes")
    };
    let snowflake = lexega_core::dialect::snowflake;
    let postgres = lexega_core::dialect::postgres;
    let redshift = lexega_core::dialect::redshift;
    type Case = (
        &'static str,
        &'static str,
        fn() -> lexega_core::dialect::DialectRef,
    );
    let cases: [Case; 4] = [
        (
            "CREATE STAGE s URL = 's3://b/' FROBNICATE = TRUE;",
            "CREATE STAGE s URL = 's3://b/';",
            snowflake,
        ),
        (
            "CREATE ALERT a WAREHOUSE = w SCHEDULE = '1 minute' IF (EXISTS (SELECT FROM WHERE)) \
             THEN INSERT INTO t SELECT 1;",
            "CREATE ALERT a WAREHOUSE = w SCHEDULE = '1 minute' IF (EXISTS (SELECT 1 FROM u)) \
             THEN INSERT INTO t SELECT 1;",
            snowflake,
        ),
        (
            "CREATE RULE r AS ON INSERT TO t DO ALSO FROB THE t;",
            "CREATE RULE r AS ON INSERT TO t DO ALSO DELETE FROM a;",
            postgres,
        ),
        (
            "UNLOAD ('SELEKT * FROM t') TO 's3://b/p/' IAM_ROLE 'arn:aws:iam::1:role/r';",
            "UNLOAD ('SELECT * FROM t') TO 's3://b/p/' IAM_ROLE 'arn:aws:iam::1:role/r';",
            redshift,
        ),
    ];
    for (partial, whole, dialect) in cases {
        let report = read(partial, dialect());
        assert_eq!(
            report.read_in_part().count(),
            1,
            "{partial}: {:?}",
            report.incomplete
        );
        let report = read(whole, dialect());
        assert!(
            report.incomplete.is_empty(),
            "{whole}: {:?}",
            report.incomplete
        );
    }
}

// Each documented form of a Databricks command is read whole; text after or
// between the parts it reads is read in part.
#[test]
fn a_databricks_command_reads_its_documented_forms_whole() {
    use lexega_core::analyzer::AnalysisConfig;
    use lexega_core::api::analyze_risk_with_policy_config;
    let config = AnalysisConfig {
        dialect: Some(lexega_core::dialect::databricks()),
        ..Default::default()
    };
    let read = |sql: &str| analyze_risk_with_policy_config(sql, &config).expect("analyzes");
    for sql in [
        "SET TAG ON TABLE t k = 'v';",
        "UNSET TAG ON TABLE t k;",
        "CREATE WIDGET TEXT w DEFAULT 'x';",
        "CREATE WIDGET DROPDOWN w DEFAULT 'a' CHOICES SELECT a FROM t;",
        "REMOVE WIDGET w;",
        "CACHE SELECT * FROM t;",
        "CLEAR CACHE;",
        "INSERT OVERWRITE DIRECTORY '/tmp/d' USING parquet OPTIONS ('compression' 'snappy') \
         SELECT * FROM t;",
        "CONVERT TO DELTA parquet.`/data/events` NO STATISTICS PARTITIONED BY (d DATE, h INT);",
        "REORG TABLE t WHERE d < '2024-01-01' APPLY (PURGE);",
        "REORG TABLE t APPLY (UPGRADE UNIFORM (ICEBERG_COMPAT_VERSION = 2));",
        "SYNC SCHEMA main.s AS EXTERNAL FROM hive_metastore.s SET OWNER `admins` DRY RUN;",
        "ANALYZE TABLE t PARTITION (d = '2024-01-01') COMPUTE STATISTICS FOR COLUMNS a, b;",
        "ANALYZE TABLE t COMPUTE DELTA STATISTICS;",
        "ANALYZE TABLES IN s COMPUTE STATISTICS NOSCAN;",
        "ANALYZE TABLE t COMPUTE STORAGE METRICS;",
        "FSCK REPAIR TABLE t METADATA ONLY DRY RUN;",
        "FSCK REPAIR TABLE t VERIFY FILES MODIFIED BETWEEN '2024-01-01' AND '2024-02-01';",
        "MSCK REPAIR TABLE t PRIVILEGES;",
        "LOAD DATA LOCAL INPATH '/tmp/f' OVERWRITE INTO TABLE t PARTITION (d = '2024-01-01');",
        "ADD JAR '/tmp/a.jar';",
        "CREATE RECIPIENT IF NOT EXISTS r USING ID 'aws:us-west-2:abc' COMMENT 'c' \
         PROPERTIES ('k' = 'v');",
        "ALTER RECIPIENT r RENAME TO r2;",
        "ALTER RECIPIENT r SET OWNER TO `admins`;",
        "ALTER RECIPIENT r SET PROPERTIES ('k' = 'v');",
        "ALTER RECIPIENT r UNSET PROPERTIES ('k');",
        "ALTER PROVIDER p RENAME TO p2;",
        "ALTER PROVIDER p OWNER TO `admins`;",
        "REFRESH MATERIALIZED VIEW mv FULL;",
        "REFRESH STREAMING TABLE st ASYNC;",
        "REFRESH FOREIGN CATALOG c RESOLVE DBFS LOCATION;",
        "REFRESH TABLE t;",
        "REFRESH '/tmp/path';",
        "GENERATE symlink_format_manifest FOR TABLE t;",
        "CREATE POLICY p ON SCHEMA s COMMENT 'c' ROW FILTER f TO `analysts` EXCEPT `admins` \
         FOR TABLES WHEN has_tag('pii') MATCH COLUMNS has_tag('region') AS r USING COLUMNS (r);",
        "CREATE OR REPLACE POLICY m ON CATALOG c COLUMN MASK mask_ssn TO `account users` \
         FOR TABLES MATCH COLUMNS has_tag('ssn') AS ssn ON COLUMN ssn;",
        "CREATE POLICY g ON SCHEMA s TO `analysts` GRANT EXECUTE FOR FUNCTIONS \
         WHEN has_tag('approved');",
        "DROP POLICY p ON SCHEMA s;",
    ] {
        let report = read(sql);
        assert_eq!(
            report.summary.statements_skipped, 0,
            "{sql}: {:?}",
            report.skipped_details
        );
        assert!(
            report.incomplete.is_empty(),
            "{sql}: {:?}",
            report.incomplete
        );
    }
    for sql in [
        "ALTER RECIPIENT r FROBNICATE now;",
        "ALTER PROVIDER p SET PROPERTIES ('k' = 'v');",
        "CONVERT TO DELTA t PARTITIONED BY (d);",
        "SYNC TABLE a FROM b EXTRA STUFF;",
        "ANALYZE TABLE t COMPUTE NONSENSE;",
        "CREATE RECIPIENT r COMMENT 'c' USING ID 'aws:us-west-2:abc';",
    ] {
        let report = read(sql);
        assert_eq!(
            report.read_in_part().count(),
            1,
            "{sql}: {:?}",
            report.incomplete
        );
    }
}

// An MCP server whose specification is no YAML mapping has tools nothing
// read: it is read in part, and the reports list it; one whose tools were
// read is read whole.
#[test]
fn an_mcp_server_whose_tools_were_not_read_is_read_in_part() {
    let unread = "CREATE MCP SERVER m FROM SPECIFICATION $$ : : [ $$;";
    let report = lexega_core::api::analyze_risk(unread).expect("analyzes");
    assert_eq!(report.read_in_part().count(), 1, "{:?}", report.incomplete);
    assert_eq!(report.summary.statements_partial, 1);
    assert_eq!(report.not_read().len(), 1);
    let codes: Vec<_> = enforce_strict_mode(&report, &AnalysisOptions::strict())
        .iter()
        .map(|v| v.code)
        .collect();
    assert_eq!(codes, ["E_STRICT_PARTIAL"]);
    let read = "CREATE MCP SERVER m FROM SPECIFICATION $$\n  tools:\n    - name: \"t\"\n      \
                type: \"SYSTEM_EXECUTE_SQL\"\n      identifier: \"db.s.obj\"\n$$;";
    let report = lexega_core::api::analyze_risk(read).expect("analyzes");
    assert!(report.incomplete.is_empty(), "{:?}", report.incomplete);
    assert!(report.not_read().is_empty());
}

// A statement whose kind is read and whose body or action is kept as
// written has part of its text checked by no rule: strict mode refuses it,
// and a statement read whole is not touched.
#[test]
fn strict_flags_a_statement_read_in_part() {
    for sql in [
        "ALTER TABLE t FROBNICATE x;",
        "GRANT GIBBERISH NONSENSE FOO BAR;",
    ] {
        let report = lexega_core::api::analyze_risk(sql).expect("analyzes");
        assert_eq!(report.read_in_part().count(), 1, "{sql}");
        assert_eq!(
            report
                .read_in_part()
                .next()
                .expect("read in part")
                .line_number,
            1,
            "{sql}"
        );
        let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
        let codes: Vec<_> = v.iter().map(|x| x.code).collect();
        assert_eq!(codes, ["E_STRICT_PARTIAL"], "{sql}");
        assert_eq!(v[0].line, Some(1), "{sql}");
        assert!(enforce_strict_mode(&report, &AnalysisOptions::default()).is_empty());
    }
    for sql in [
        "ALTER TABLE t ADD COLUMN c INT;",
        "GRANT SELECT ON TABLE t TO ROLE analyst;",
        "GRANT ROLE analyst TO USER bob;",
    ] {
        let report = lexega_core::api::analyze_risk(sql).expect("analyzes");
        assert!(report.read_in_part().next().is_none(), "{sql}");
        assert!(
            enforce_strict_mode(&report, &AnalysisOptions::strict()).is_empty(),
            "{sql}"
        );
    }
    // The second statement of a script is named by its own line.
    let report =
        lexega_core::api::analyze_risk("SELECT 1;\nALTER TABLE t FROBNICATE x;").expect("analyzes");
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].line, Some(2));
}

// A statement that parsed and whose plan read nothing of it is listed as
// not analyzed: confidence drops, strict refuses it, and its counts stay
// those of a parsed statement.
#[test]
fn strict_flags_a_statement_parsed_but_not_analyzed() {
    let report =
        analyze_risk("SELECT a FROM t WHERE COUNT(*) > 1;\nSELECT a FROM t;").expect("analyzes");
    let lines: Vec<usize> = report.not_analyzed().map(|x| x.line_number).collect();
    assert_eq!(lines, [1]);
    assert_eq!(report.summary.statements_skipped, 0);
    assert_eq!(report.summary.statements_partial, 0);
    assert_eq!(
        report.summary.analysis_confidence,
        lexega_core::analyzer::ConfidenceLevel::Medium
    );
    assert!(enforce_strict_mode(&report, &AnalysisOptions::default()).is_empty());
    let v = enforce_strict_mode(&report, &AnalysisOptions::strict());
    let codes: Vec<_> = v.iter().map(|x| x.code).collect();
    assert_eq!(codes, ["E_STRICT_UNANALYZED"]);
    assert_eq!(v[0].line, Some(1));
    assert!(
        v[0].message.contains("parsed but not analyzed"),
        "{}",
        v[0].message
    );
    // A clean query, and a statement the query path declines because it
    // runs no query, are analyzed.
    for sql in [
        "SELECT a FROM t GROUP BY a ORDER BY COUNT(*) DESC;",
        "USE ROLE analyst;",
    ] {
        let report = analyze_risk(sql).expect("analyzes");
        assert!(report.not_analyzed().next().is_none(), "{sql}");
        assert!(
            enforce_strict_mode(&report, &AnalysisOptions::strict()).is_empty(),
            "{sql}"
        );
    }
}

// A statement whose query the parser kept as written was read in part; a
// view that leaves its query out by design was read whole.
#[test]
fn strict_flags_a_statement_whose_query_was_not_parsed() {
    let report = analyze_risk("CREATE VIEW v AS SELECT a FROM t WHERE ((;").expect("analyzes");
    assert_eq!(report.read_in_part().count(), 1);
    let codes: Vec<_> = enforce_strict_mode(&report, &AnalysisOptions::strict())
        .iter()
        .map(|x| x.code)
        .collect();
    assert_eq!(codes, ["E_STRICT_PARTIAL"]);
    let config = lexega_core::analyzer::AnalysisConfig {
        dialect: lexega_core::dialect::dialect_from_name("databricks"),
        ..Default::default()
    };
    let report = lexega_core::api::analyze_risk_with_policy_config(
        "CREATE TEMPORARY VIEW diamonds USING CSV OPTIONS (path '/d/diamonds.csv');",
        &config,
    )
    .expect("analyzes");
    assert!(report.read_in_part().next().is_none());
    assert!(enforce_strict_mode(&report, &AnalysisOptions::strict()).is_empty());
}
