// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use lexega_core::analyzer::RuleMatch;
use lexega_core::api::analyze_risk_with_policy_config;
use lexega_core::{
    analyzer::AnalysisConfig, format_sql_with_config, parse_sql_with_dialect,
    verify_formatting_safe, AstStmt, DatabricksDialect, FormatterConfig,
};
use std::sync::Arc;

// ─── helpers ────────────────────────────────────────────────────────────────

fn dbx_format_and_verify(sql: &str) -> String {
    let config = FormatterConfig {
        dialect: lexega_core::dialect::databricks(),
        ..Default::default()
    };
    let formatted = format_sql_with_config(sql, &config)
        .unwrap_or_else(|e| panic!("Failed to format:\n{}\nError: {:?}", sql, e));
    verify_formatting_safe(sql, &formatted).unwrap_or_else(|e| {
        panic!(
            "Safety check failed:\n{}\n→\n{}\nError: {}",
            sql, formatted, e
        )
    });
    formatted
}

fn dbx_analyze(sql: &str) -> lexega_core::analyzer::AnalysisReport {
    let config = AnalysisConfig {
        dialect: Some(Arc::new(DatabricksDialect)),
        trace_mode: true,
        ..Default::default()
    };
    analyze_risk_with_policy_config(sql, &config).expect("analysis should succeed")
}

fn has_finding(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report
        .findings
        .iter()
        .any(|s| matches!(s, RuleMatch::Analysis(g) if g.matched_rule == rule_id))
}

fn parses_as_alter_table(sql: &str) -> bool {
    let dialect = DatabricksDialect;
    let script = parse_sql_with_dialect(sql, &dialect).expect("should parse");
    for s in &script.stmts {
        assert!(
            !matches!(s, AstStmt::OpaqueContent { .. }),
            "Statement parsed as OpaqueContent (parse failure):\n{}",
            sql
        );
    }
    script
        .stmts
        .iter()
        .any(|s| matches!(s, AstStmt::AlterTable(_)))
}

// ============================================================================
// Parsing tests — SET TBLPROPERTIES
// ============================================================================

#[test]
fn test_set_tblproperties_basic_parses() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table SET TBLPROPERTIES ('delta.appendOnly' = 'true');"
    ));
}

#[test]
fn test_set_tblproperties_multiple_parses() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table SET TBLPROPERTIES ('delta.appendOnly' = 'true', 'delta.logRetentionDuration' = 'interval 30 days');"
    ));
}

#[test]
fn test_set_tblproperties_dotted_identifier_keys() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table SET TBLPROPERTIES (delta.appendOnly = true, delta.logRetentionDuration = 'interval 30 days');"
    ));
}

#[test]
fn test_set_tblproperties_qualified_table_name() {
    assert!(parses_as_alter_table(
        "ALTER TABLE catalog1.schema1.my_table SET TBLPROPERTIES ('owner_team' = 'data-eng');"
    ));
}

#[test]
fn test_set_tblproperties_integer_value() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table SET TBLPROPERTIES ('delta.dataSkippingNumIndexedCols' = 8);"
    ));
}

#[test]
fn test_set_tblproperties_boolean_value() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table SET TBLPROPERTIES ('delta.appendOnly' = true);"
    ));
}

#[test]
fn test_set_tblproperties_mixed_key_types() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table SET TBLPROPERTIES (this.is.my.key = 14, 'this.is.my.key2' = false);"
    ));
}

// ============================================================================
// Parsing tests — UNSET TBLPROPERTIES
// ============================================================================

#[test]
fn test_unset_tblproperties_basic_parses() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table UNSET TBLPROPERTIES ('delta.appendOnly');"
    ));
}

#[test]
fn test_unset_tblproperties_multiple_keys() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table UNSET TBLPROPERTIES ('delta.appendOnly', 'delta.logRetentionDuration');"
    ));
}

#[test]
fn test_unset_tblproperties_if_exists() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table UNSET TBLPROPERTIES IF EXISTS ('delta.appendOnly');"
    ));
}

#[test]
fn test_unset_tblproperties_if_exists_multiple() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table UNSET TBLPROPERTIES IF EXISTS ('delta.appendOnly', 'delta.logRetentionDuration');"
    ));
}

#[test]
fn test_unset_tblproperties_dotted_keys() {
    assert!(parses_as_alter_table(
        "ALTER TABLE my_table UNSET TBLPROPERTIES (this.is.my.key, 'this.is.my.key2');"
    ));
}

// ============================================================================
// Formatting tests — SET TBLPROPERTIES
// ============================================================================

#[test]
fn test_set_tblproperties_format_roundtrip() {
    dbx_format_and_verify("ALTER TABLE my_table SET TBLPROPERTIES ('delta.appendOnly' = 'true');");
}

#[test]
fn test_set_tblproperties_multiple_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE t SET TBLPROPERTIES ('delta.appendOnly' = 'true', 'delta.logRetentionDuration' = 'interval 30 days');"
    );
}

#[test]
fn test_set_tblproperties_dotted_keys_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE t SET TBLPROPERTIES (delta.appendOnly = true, delta.logRetentionDuration = 'interval 30 days');"
    );
}

#[test]
fn test_set_tblproperties_qualified_name_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE catalog1.schema1.my_table SET TBLPROPERTIES ('owner_team' = 'data-eng');",
    );
}

#[test]
fn test_set_tblproperties_integer_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE t SET TBLPROPERTIES ('delta.dataSkippingNumIndexedCols' = 8);",
    );
}

#[test]
fn test_set_tblproperties_retention_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE my_table SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 0 days');"
    );
}

// ============================================================================
// Formatting tests — UNSET TBLPROPERTIES
// ============================================================================

#[test]
fn test_unset_tblproperties_format_roundtrip() {
    dbx_format_and_verify("ALTER TABLE my_table UNSET TBLPROPERTIES ('delta.appendOnly');");
}

#[test]
fn test_unset_tblproperties_multiple_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE my_table UNSET TBLPROPERTIES ('delta.appendOnly', 'delta.logRetentionDuration');"
    );
}

#[test]
fn test_unset_tblproperties_if_exists_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE my_table UNSET TBLPROPERTIES IF EXISTS ('delta.appendOnly');",
    );
}

#[test]
fn test_unset_tblproperties_if_exists_multiple_format_roundtrip() {
    dbx_format_and_verify(
        "ALTER TABLE my_table UNSET TBLPROPERTIES IF EXISTS ('delta.appendOnly', 'delta.logRetentionDuration');"
    );
}

// ============================================================================
// Risk analysis tests — findings
// ============================================================================

#[test]
fn test_set_tblproperties_finding_dbx_tbl_props_chg() {
    let report =
        dbx_analyze("ALTER TABLE my_table SET TBLPROPERTIES ('delta.appendOnly' = 'true');");
    assert!(
        has_finding(&report, "DBX-TBL-PROPS-CHG"),
        "Should find DBX-TBL-PROPS-CHG (Table Properties Modified). Findings: {:?}",
        report
            .findings
            .iter()
            .map(|s| {
                let RuleMatch::Analysis(g) = s;
                &g.matched_rule
            })
            .collect::<Vec<_>>()
    );
    assert!(
        report.summary.medium_count >= 1,
        "SET TBLPROPERTIES should be Medium severity"
    );
}

#[test]
fn test_unset_tblproperties_finding_dbx_c040() {
    let report = dbx_analyze("ALTER TABLE my_table UNSET TBLPROPERTIES ('delta.appendOnly');");
    assert!(
        has_finding(&report, "DBX-TBL-PROPS-RMV"),
        "Should find DBX-TBL-PROPS-RMV (Table Properties Removed). Findings: {:?}",
        report
            .findings
            .iter()
            .map(|s| {
                let RuleMatch::Analysis(g) = s;
                &g.matched_rule
            })
            .collect::<Vec<_>>()
    );
    assert!(
        report.summary.medium_count >= 1,
        "UNSET TBLPROPERTIES should be Medium severity"
    );
}

#[test]
fn test_unset_tblproperties_if_exists_finding() {
    let report =
        dbx_analyze("ALTER TABLE my_table UNSET TBLPROPERTIES IF EXISTS ('delta.appendOnly');");
    assert!(
        has_finding(&report, "DBX-TBL-PROPS-RMV"),
        "UNSET TBLPROPERTIES IF EXISTS should also emit DBX-TBL-PROPS-RMV"
    );
}

// ============================================================================
// Multi-statement tests — evidence count
// ============================================================================

#[test]
fn test_multi_statement_tblproperties() {
    let sql = r#"
        ALTER TABLE t1 SET TBLPROPERTIES ('delta.appendOnly' = 'true');
        ALTER TABLE t2 SET TBLPROPERTIES ('delta.logRetentionDuration' = 'interval 7 days');
        ALTER TABLE t3 UNSET TBLPROPERTIES ('delta.appendOnly');
    "#;
    let report = dbx_analyze(sql);

    // Should have both SET and UNSET findings
    assert!(
        has_finding(&report, "DBX-TBL-PROPS-CHG"),
        "Should find DBX-TBL-PROPS-CHG for SET TBLPROPERTIES"
    );
    assert!(
        has_finding(&report, "DBX-TBL-PROPS-RMV"),
        "Should find DBX-TBL-PROPS-RMV for UNSET TBLPROPERTIES"
    );

    // Count total evidence for SET findings
    let set_evidence: usize = report
        .findings
        .iter()
        .filter(|s| matches!(s, RuleMatch::Analysis(g) if g.matched_rule == "DBX-TBL-PROPS-CHG"))
        .map(|s| {
            let RuleMatch::Analysis(ref p) = s;
            p.evidence_count.unwrap_or(1)
        })
        .sum();
    assert!(
        set_evidence >= 2,
        "Should have evidence for 2 SET TBLPROPERTIES, got {}",
        set_evidence
    );
}

// ============================================================================
// Safe patterns — should NOT trigger
// ============================================================================

#[test]
fn test_regular_alter_table_no_tblproperties_finding() {
    // Regular ALTER TABLE SET (Snowflake parameter) should NOT trigger DBX-TBL-PROPS-CHG
    let report = dbx_analyze("ALTER TABLE t SET DATA_RETENTION_TIME_IN_DAYS = 90;");
    assert!(
        !has_finding(&report, "DBX-TBL-PROPS-CHG"),
        "Regular SET should not trigger DBX-TBL-PROPS-CHG"
    );
    assert!(
        !has_finding(&report, "DBX-TBL-PROPS-RMV"),
        "Regular SET should not trigger DBX-TBL-PROPS-RMV"
    );
}

#[test]
fn test_alter_table_set_tag_no_tblproperties_finding() {
    // SET TAG should NOT trigger TBLPROPERTIES findings
    let report = dbx_analyze("ALTER TABLE t SET TAG owner = 'team';");
    assert!(
        !has_finding(&report, "DBX-TBL-PROPS-CHG"),
        "SET TAG should not trigger DBX-TBL-PROPS-CHG"
    );
}

// ─── the properties a statement sets or removes ─────────────────────────────

// Deleted-file retention under 7 days is reported however the length is
// written, on ALTER TABLE and on CREATE TABLE.
#[test]
fn retention_set_below_seven_days_is_reported() {
    for sql in [
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 1 hours');",
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 0 hours');",
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES (delta.deletedFileRetentionDuration = '2 days');",
        "ALTER TABLE t SET TBLPROPERTIES ('delta.appendOnly' = 'true', 'DELTA.DELETEDFILERETENTIONDURATION' = 'INTERVAL 90 MINUTES');",
        "CREATE TABLE prod.silver.orders (id INT) TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 6 days 23 hours');",
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, "DBX-TBL-RETENTION-LOW"), "{sql}");
    }
    for sql in [
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 7 days');",
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 2 weeks');",
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.enableDeletionVectors' = 'true');",
        "ALTER TABLE prod.silver.orders UNSET TBLPROPERTIES ('delta.deletedFileRetentionDuration');",
        "CREATE TABLE prod.silver.orders (id INT) TBLPROPERTIES ('delta.logRetentionDuration' = 'interval 60 days');",
        // A length in months has no fixed number of hours.
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 1 month');",
    ] {
        let report = dbx_analyze(sql);
        assert!(!has_finding(&report, "DBX-TBL-RETENTION-LOW"), "{sql}");
    }
}

#[test]
fn log_retention_set_below_thirty_days_is_reported() {
    let low = dbx_analyze(
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.logRetentionDuration' = 'interval 3 days');",
    );
    assert!(has_finding(&low, "DBX-TBL-LOGRET-LOW"));
    assert!(!has_finding(&low, "DBX-TBL-RETENTION-LOW"));
    let kept = dbx_analyze(
        "ALTER TABLE prod.silver.orders SET TBLPROPERTIES ('delta.logRetentionDuration' = 'interval 30 days');",
    );
    assert!(!has_finding(&kept, "DBX-TBL-LOGRET-LOW"));
}

// Turning append-only off, or letting a pipeline reset the table, is told
// from any other property change.
#[test]
fn append_only_off_and_reset_allowed_are_reported() {
    for sql in [
        "ALTER TABLE prod.audit.events SET TBLPROPERTIES ('delta.appendOnly' = 'false');",
        "ALTER TABLE prod.audit.events SET TBLPROPERTIES (delta.appendOnly = false);",
        "ALTER TABLE prod.audit.events UNSET TBLPROPERTIES ('delta.appendOnly');",
        "ALTER TABLE prod.audit.events UNSET TBLPROPERTIES IF EXISTS (delta.appendOnly, 'owner');",
    ] {
        assert!(
            has_finding(&dbx_analyze(sql), "DBX-TBL-APPENDONLY-OFF"),
            "{sql}"
        );
    }
    for sql in [
        "ALTER TABLE prod.audit.events SET TBLPROPERTIES ('delta.appendOnly' = 'true');",
        "ALTER TABLE prod.audit.events SET TBLPROPERTIES ('owner' = 'false');",
        "ALTER TABLE prod.audit.events UNSET TBLPROPERTIES ('owner');",
    ] {
        assert!(
            !has_finding(&dbx_analyze(sql), "DBX-TBL-APPENDONLY-OFF"),
            "{sql}"
        );
    }
    for sql in [
        "ALTER TABLE prod.bronze.raw SET TBLPROPERTIES ('pipelines.reset.allowed' = 'true');",
        "ALTER TABLE prod.bronze.raw UNSET TBLPROPERTIES ('pipelines.reset.allowed');",
    ] {
        assert!(
            has_finding(&dbx_analyze(sql), "DBX-TBL-RESET-ALLOWED"),
            "{sql}"
        );
    }
    assert!(!has_finding(
        &dbx_analyze(
            "ALTER TABLE prod.bronze.raw SET TBLPROPERTIES ('pipelines.reset.allowed' = 'false');"
        ),
        "DBX-TBL-RESET-ALLOWED"
    ));
}

// The general property rules still report every change.
#[test]
fn property_changes_are_still_reported_as_changes() {
    assert!(has_finding(
        &dbx_analyze(
            "ALTER TABLE t SET TBLPROPERTIES ('delta.deletedFileRetentionDuration' = 'interval 1 hours');"
        ),
        "DBX-TBL-PROPS-CHG"
    ));
    assert!(has_finding(
        &dbx_analyze("ALTER TABLE t UNSET TBLPROPERTIES ('delta.appendOnly');"),
        "DBX-TBL-PROPS-RMV"
    ));
}

// ─── ALTER STREAMING TABLE ──────────────────────────────────────────────────

// A streaming table's governance changes are reported as a table's are, and
// its refresh schedule is not read as a column change.
#[test]
fn alter_streaming_table_is_read_as_a_table_change() {
    for (sql, rule) in [
        (
            "ALTER STREAMING TABLE main.s.events ALTER COLUMN email DROP MASK;",
            "TBL-MASK-RMV",
        ),
        (
            "ALTER STREAMING TABLE main.s.events DROP ROW FILTER;",
            "TBL-RAP-RMV",
        ),
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, rule), "{sql}");
        assert!(report.skipped_details.is_empty(), "{sql}");
    }
    for sql in [
        "ALTER STREAMING TABLE my_st ADD TRIGGER ON UPDATE;",
        "ALTER STREAMING TABLE my_st ALTER TRIGGER ON UPDATE AT MOST EVERY INTERVAL 1 hour;",
        "ALTER STREAMING TABLE my_st ALTER SCHEDULE EVERY 1 HOUR;",
        "ALTER STREAMING TABLE my_st ALTER SCHEDULE CRON '0 0 0 * * ? *' AT TIME ZONE 'America/Los_Angeles';",
        "ALTER STREAMING TABLE my_st ADD SCHEDULE REFRESH EVERY 2 DAYS;",
        "ALTER STREAMING TABLE my_st DROP SCHEDULE;",
        "ALTER STREAMING TABLE my_st SET OWNER TO `someone@databricks.com`;",
    ] {
        let report = dbx_analyze(sql);
        assert!(report.skipped_details.is_empty(), "{sql}");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
        for rule in ["TBL-COL-ADD", "TBL-COL-DROP", "TBL-COL-ALTER"] {
            assert!(!raises(&report, rule), "{sql}: {rule}");
        }
        dbx_format_and_verify(sql);
    }
    // A column of an ordinary table named for a schedule word is a column.
    for sql in [
        "ALTER TABLE main.s.jobs ADD COLUMN schedule STRING;",
        "ALTER TABLE main.s.jobs ADD schedule STRING;",
    ] {
        assert!(raises(&dbx_analyze(sql), "TBL-COL-ADD"), "{sql}");
    }
}

/// Whether the report holds `rule_id`, as a finding or as context.
fn raises(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report.entries().any(|entry| {
        let RuleMatch::Analysis(group) = entry;
        group.matched_rule == rule_id
    })
}

// ─── tags ───────────────────────────────────────────────────────────────────

// Databricks writes a table's and a column's tags as `TAGS ( … )`: the tag
// rules report them as they report Snowflake's `SET TAG`.
#[test]
fn databricks_tags_set_and_unset_are_reported() {
    for (sql, rule) in [
        (
            "ALTER TABLE prod.s.t SET TAGS ('pii' = 'true', 'owner' = 'data');",
            "TBL-TAG-ADD",
        ),
        ("ALTER TABLE prod.s.t UNSET TAGS ('pii');", "TBL-TAG-RMV"),
        (
            "ALTER TABLE prod.s.t ALTER COLUMN email SET TAGS ('pii' = 'email');",
            "TBL-TAG-ADD",
        ),
        (
            "ALTER TABLE prod.s.t ALTER COLUMN email UNSET TAGS ('pii');",
            "TBL-TAG-RMV",
        ),
        ("ALTER STREAMING TABLE st SET TAGS ('pii');", "TBL-TAG-ADD"),
    ] {
        let report = dbx_analyze(sql);
        assert!(raises(&report, rule), "{sql}: {rule}");
        assert!(report.skipped_details.is_empty(), "{sql}");
        assert_eq!(report.summary.statements_partial, 0, "{sql}");
        dbx_format_and_verify(sql);
    }
    // A property list is not a tag list.
    let report = dbx_analyze("ALTER TABLE prod.s.t SET TBLPROPERTIES ('pii' = 'true');");
    assert!(!raises(&report, "TBL-TAG-ADD"));
}
