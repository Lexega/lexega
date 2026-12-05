// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Regression tests for Databricks Lakeflow `CREATE FLOW ... AS APPLY CHANGES INTO ...`.

use lexega_core::{
    analyzer::{AnalysisConfig, RuleMatch},
    format_sql_with_config, parse_sql_with_dialect, verify_formatting_safe_with_dialect, AstStmt,
    DatabricksDialect, FormatterConfig,
};

use lexega_core::api::analyze_risk_with_policy_config;
use std::sync::Arc;

fn dbx_config() -> FormatterConfig {
    FormatterConfig {
        dialect: lexega_core::dialect::databricks(),
        ..Default::default()
    }
}

fn dbx_analyze(sql: &str) -> lexega_core::analyzer::AnalysisReport {
    let config = AnalysisConfig {
        dialect: Some(Arc::new(DatabricksDialect)),
        trace_mode: true,
        ..Default::default()
    };
    analyze_risk_with_policy_config(sql, &config).expect("analysis should succeed")
}

fn has_context(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report
        .context
        .iter()
        .any(|s| matches!(s, RuleMatch::Analysis(g) if g.matched_rule == rule_id))
}

#[test]
fn parse_apply_changes_into_not_opaque() {
    let sql = r#"
APPLY CHANGES INTO LIVE.events_scd
FROM STREAM(bronze.events_cdf)
KEYS (id)
APPLY AS DELETE WHEN op = 'DELETE'
APPLY AS TRUNCATE WHEN op = 'TRUNCATE'
SEQUENCE BY sequence_num
COLUMNS * EXCEPT (op, sequence_num)
STORED AS SCD TYPE 1;
"#;

    let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("should parse");

    assert_eq!(script.stmts.len(), 1, "expected single statement");
    assert!(
        !matches!(script.stmts[0], AstStmt::OpaqueContent { .. }),
        "CREATE FLOW ... APPLY CHANGES INTO should not fall back to OpaqueContent"
    );
}

#[test]
fn format_apply_changes_into_roundtrip_safe() {
    let sql = r#"
APPLY CHANGES INTO LIVE.events_scd
FROM STREAM(bronze.events_cdf)
KEYS (id)
APPLY AS DELETE WHEN op = 'DELETE'
APPLY AS TRUNCATE WHEN op = 'TRUNCATE'
SEQUENCE BY sequence_num
COLUMNS * EXCEPT (op, sequence_num)
STORED AS SCD TYPE 1;
"#;

    let formatted = format_sql_with_config(sql, &dbx_config()).expect("format should succeed");
    verify_formatting_safe_with_dialect(sql, &formatted, &DatabricksDialect)
        .expect("formatting should be safe under Databricks dialect");
}

#[test]
fn risk_create_flow_apply_changes_finding() {
    let sql = r#"
CREATE FLOW flow_events_scd_apply
AS APPLY CHANGES INTO LIVE.events_scd_apply
FROM STREAM(LIVE.events_cdc)
KEYS (id)
SEQUENCE BY event_ts
STORED AS SCD TYPE 2;
"#;

    let report = dbx_analyze(sql);
    assert!(
        has_context(&report, "DBX-FLOW-NEW"),
        "CREATE FLOW should trigger DBX-FLOW-NEW"
    );
}

#[test]
fn risk_create_flow_auto_cdc_finding() {
    let sql = r#"
CREATE FLOW flow_events_scd_auto
AS AUTO CDC INTO LIVE.events_scd_auto
FROM STREAM(LIVE.events_cdc)
KEYS (id)
SEQUENCE BY event_ts
STORED AS SCD TYPE 1;
"#;

    let report = dbx_analyze(sql);
    assert!(
        has_context(&report, "DBX-FLOW-NEW"),
        "AUTO CDC CREATE FLOW should trigger DBX-FLOW-NEW"
    );
}

/// Whether the report holds `rule_id`, as a finding or as context.
fn raises(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report.entries().any(|entry| {
        let lexega_core::analyzer::RuleMatch::Analysis(group) = entry;
        group.matched_rule == rule_id
    })
}

// Every form of CREATE FLOW is read whole. An insert flow's INSERT is a
// statement of its own, so what an INSERT raises it raises there.
#[test]
fn every_flow_form_is_read_and_an_insert_flow_runs_its_insert() {
    for (sql, statements) in [
        (
            "CREATE FLOW users_flow AS INSERT INTO users BY NAME SELECT * FROM stream(raw_data.users);",
            2,
        ),
        (
            "CREATE FLOW backfill_users COMMENT 'one time' AS INSERT ONCE INTO users BY NAME \
             SELECT * FROM user_backfill_table;",
            2,
        ),
        (
            "CREATE FLOW admin_cdc_flow AS AUTO CDC INTO admins_cdc_target_table \
             FROM stream(cdc_data.admins) KEYS (userId) APPLY AS DELETE WHEN operation = \"DELETE\" \
             SEQUENCE BY sequenceNum COLUMNS * EXCEPT (operation, sequenceNum) STORED AS SCD TYPE 2;",
            1,
        ),
        (
            "CREATE FLOW users_snapshot_flow AS AUTO CDC ONCE INTO snapshot_users \
             FROM SNAPSHOT (SELECT * FROM catalog.schema.users_snapshot) KEYS (user_id) \
             STORED AS SCD TYPE 1;",
            1,
        ),
        (
            "APPLY CHANGES INTO silver.customers FROM STREAM(bronze.customers_cdc) \
             KEYS (customer_id) SEQUENCE BY ts STORED AS SCD TYPE 2;",
            1,
        ),
    ] {
        let report = dbx_analyze(sql);
        assert!(report.skipped_details.is_empty(), "{sql}");
        assert_eq!(report.summary.statements_partial, 0, "{sql}");
        assert_eq!(report.summary.statements_analyzed, statements, "{sql}");
        assert!(raises(&report, "DBX-FLOW-NEW"), "{sql}");
        let formatted = format_sql_with_config(sql, &dbx_config()).expect("formats");
        verify_formatting_safe_with_dialect(sql, &formatted, &DatabricksDialect).expect("safe");
    }
    for sql in [
        "CREATE FLOW f AS INSERT INTO payments_latest BY NAME REPLACE USING (payment_id) \
         SEQUENCE BY payment_date SELECT payment_id, payment_date FROM STREAM(s.payments);",
        "CREATE FLOW f AS INSERT INTO payments_window BY NAME \
         REPLACE WHERE payment_date >= date_add(current_date(), -7) \
         SELECT payment_id, payment_date FROM s.payments;",
    ] {
        let report = dbx_analyze(sql);
        assert!(report.skipped_details.is_empty(), "{sql}");
        assert!(raises(&report, "TBL-OVERWRITE-WHERE"), "{sql}");
    }
}

// A change flow that can empty its target says so; one that only deletes
// by key does not.
#[test]
fn a_change_flow_that_truncates_is_reported() {
    let truncating = dbx_analyze(
        "CREATE FLOW f AS AUTO CDC INTO prod.silver.admins FROM stream(cdc.admins) KEYS (id) \
         APPLY AS DELETE WHEN op = 'D' APPLY AS TRUNCATE WHEN op = 'T' SEQUENCE BY seq \
         STORED AS SCD TYPE 1;",
    );
    assert!(raises(&truncating, "DBX-FLOW-APPLY-TRUNCATE"));
    let message = truncating
        .entries()
        .find_map(|entry| {
            let lexega_core::analyzer::RuleMatch::Analysis(group) = entry;
            (group.matched_rule == "DBX-FLOW-APPLY-TRUNCATE").then(|| group.message.clone())
        })
        .expect("the finding");
    assert!(message.contains("prod.silver.admins"), "{message}");
    let deleting = dbx_analyze(
        "CREATE FLOW f AS AUTO CDC INTO prod.silver.admins FROM stream(cdc.admins) KEYS (id) \
         APPLY AS DELETE WHEN op = 'D' SEQUENCE BY seq STORED AS SCD TYPE 2;",
    );
    assert!(!raises(&deleting, "DBX-FLOW-APPLY-TRUNCATE"));
}
