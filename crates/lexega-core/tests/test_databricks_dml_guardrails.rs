// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Databricks DML guardrail coverage tests.
//!
//! Verifies dialect-aware analysis still emits core guardrail/query-pattern
//! rules for Databricks SQL workloads.

use lexega_core::analyzer::RuleMatch;
use lexega_core::api::analyze_risk_with_policy_config;
use lexega_core::{analyzer::AnalysisConfig, DatabricksDialect};
use std::sync::Arc;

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

// An INSERT OVERWRITE with no partition named replaces every row of its
// target; one that names partitions, or an INSERT INTO, does not.
#[test]
fn insert_overwrite_of_a_whole_table_is_reported() {
    for sql in [
        "INSERT OVERWRITE TABLE main.s.orders SELECT * FROM main.s.staged;",
        "INSERT OVERWRITE main.s.orders SELECT * FROM main.s.staged;",
        "WITH s AS (SELECT * FROM main.s.staged) INSERT OVERWRITE main.s.orders SELECT * FROM s;",
    ] {
        assert!(has_finding(&dbx_analyze(sql), "TBL-OVERWRITE"), "{sql}");
    }
    for sql in [
        "INSERT OVERWRITE main.s.orders PARTITION (dt = '2024-01-01') SELECT id FROM main.s.staged;",
        "INSERT INTO main.s.orders SELECT * FROM main.s.staged;",
    ] {
        assert!(!has_finding(&dbx_analyze(sql), "TBL-OVERWRITE"), "{sql}");
    }
    let snowflake = analyze_risk_with_policy_config(
        "INSERT OVERWRITE INTO analytics.orders SELECT * FROM analytics.staged;",
        &AnalysisConfig {
            dialect: Some(Arc::new(lexega_core::SnowflakeDialect)),
            ..Default::default()
        },
    )
    .expect("analysis should succeed");
    assert!(has_finding(&snowflake, "TBL-OVERWRITE"));
}

// An INSERT OVERWRITE that names partitions replaces their rows, whether a
// partition is given a value or only its column.
#[test]
fn insert_overwrite_of_partitions_is_reported() {
    for sql in [
        "INSERT OVERWRITE main.s.orders PARTITION (dt = '2024-01-01') SELECT id FROM main.s.staged;",
        "INSERT OVERWRITE TABLE main.s.orders PARTITION (dt) SELECT id, dt FROM main.s.staged;",
        "INSERT OVERWRITE main.s.orders PARTITION (region = 'us', dt) SELECT id, dt FROM main.s.staged;",
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, "TBL-OVERWRITE-PARTITION"), "{sql}");
        assert!(!has_finding(&report, "TBL-OVERWRITE"), "{sql}");
    }
    for sql in [
        "INSERT OVERWRITE main.s.orders SELECT * FROM main.s.staged;",
        "INSERT INTO main.s.orders PARTITION (dt = '2024-01-01') SELECT id FROM main.s.staged;",
        "INSERT INTO main.s.orders SELECT * FROM main.s.staged;",
    ] {
        assert!(
            !has_finding(&dbx_analyze(sql), "TBL-OVERWRITE-PARTITION"),
            "{sql}"
        );
    }
    let two = dbx_analyze(
        "INSERT OVERWRITE main.s.a PARTITION (dt) SELECT id, dt FROM main.s.staged;\n\
         INSERT OVERWRITE main.s.b PARTITION (dt) SELECT id, dt FROM main.s.staged;",
    );
    let evidence: usize = two
        .findings
        .iter()
        .map(|s| match s {
            RuleMatch::Analysis(g) if g.matched_rule == "TBL-OVERWRITE-PARTITION" => {
                g.evidence_count.unwrap_or(1)
            }
            RuleMatch::Analysis(_) => 0,
        })
        .sum();
    assert_eq!(evidence, 2, "one report per statement");
}

// An INSERT with REPLACE WHERE replaces the rows its condition matches.
#[test]
fn insert_replace_where_is_reported() {
    for sql in [
        "INSERT INTO main.s.orders REPLACE WHERE dt = '2024-01-01' SELECT * FROM main.s.staged;",
        "INSERT INTO main.s.orders (id, dt) REPLACE WHERE dt >= '2024-01-01' AND region = 'us' \
         SELECT id, dt FROM main.s.staged;",
        "INSERT INTO main.s.orders BY NAME REPLACE WHERE dt = '2024-01-01' \
         SELECT dt, id FROM main.s.staged;",
        "INSERT INTO TABLE main.s.orders REPLACE WHERE dt IN ('2024-01-01', '2024-01-02') \
         VALUES (1, '2024-01-01');",
        // A condition that holds for every row replaces the whole table,
        // which is `TBL-OVERWRITE`.
        "WITH s AS (SELECT * FROM main.s.staged) \
         INSERT INTO main.s.orders REPLACE WHERE dt = '2024-01-01' SELECT * FROM s;",
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, "TBL-OVERWRITE-WHERE"), "{sql}");
        assert!(!has_finding(&report, "TBL-OVERWRITE"), "{sql}");
        assert!(!has_finding(&report, "TBL-OVERWRITE-PARTITION"), "{sql}");
        assert!(report.skipped_details.is_empty(), "{sql}: read whole");
        let message = report
            .findings
            .iter()
            .find_map(|s| match s {
                RuleMatch::Analysis(g) if g.matched_rule == "TBL-OVERWRITE-WHERE" => {
                    Some(g.message.clone())
                }
                RuleMatch::Analysis(_) => None,
            })
            .expect("the finding");
        assert!(message.contains("main.s.orders"), "{sql}: {message}");
    }
    for sql in [
        "INSERT INTO main.s.orders SELECT * FROM main.s.staged;",
        "INSERT OVERWRITE main.s.orders SELECT * FROM main.s.staged;",
        "INSERT INTO main.s.orders SELECT replace(name, 'a', 'b') FROM main.s.staged WHERE id > 0;",
    ] {
        assert!(
            !has_finding(&dbx_analyze(sql), "TBL-OVERWRITE-WHERE"),
            "{sql}"
        );
    }
}

#[test]
fn dbx_cross_join_stays_silent_without_catalog() {
    // Under the unified Q-JOIN-CROSS-CENH rule (catalog-gated, 10M-row
    // cartesian threshold), a catalog-less analysis cannot produce a
    // `cartesian_estimate` so the rule stays silent. Catalog-attested
    // firing is covered by `tests/test_cross_join_cost_with_catalog.rs`.
    let sql = "SELECT * FROM users u CROSS JOIN orders o;";
    let report = dbx_analyze(sql);

    assert!(
        !has_finding(&report, "Q-JOIN-CROSS-CENH"),
        "Q-JOIN-CROSS-CENH must stay silent without catalog (Databricks dialect). Findings: {:?}",
        report
            .findings
            .iter()
            .map(|s| match s {
                RuleMatch::Analysis(g) => g.matched_rule.clone(),
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn dbx_unbounded_update_triggers_br001() {
    let sql = "UPDATE users SET status = 'inactive';";
    let report = dbx_analyze(sql);

    let has_unbounded = report.findings.iter().any(|s| {
        matches!(s, RuleMatch::Analysis(g) if g.matched_rule == "DML-WRITE-UNBOUNDED" || g.unbounded_write == Some(true))
    });

    assert!(
        has_unbounded,
        "Expected DML-WRITE-UNBOUNDED/unbounded_write for UPDATE without WHERE under Databricks dialect. Findings: {:?}",
        report
            .findings
            .iter()
            .map(|s| match s {
                RuleMatch::Analysis(g) => g.matched_rule.clone(),
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn dbx_bounded_update_does_not_trigger_br001() {
    let sql = "UPDATE users SET status = 'inactive' WHERE user_id = 42;";
    let report = dbx_analyze(sql);

    assert!(
        !has_finding(&report, "DML-WRITE-UNBOUNDED"),
        "DML-WRITE-UNBOUNDED should not fire for bounded UPDATE under Databricks dialect. Findings: {:?}",
        report
            .findings
            .iter()
            .map(|s| match s {
                RuleMatch::Analysis(g) => g.matched_rule.clone(),
            })
            .collect::<Vec<_>>()
    );
}

// An INSERT with REPLACE USING or REPLACE ON replaces the rows that match a
// row of its source, and is reported as REPLACE WHERE is.
#[test]
fn insert_replace_using_and_on_are_reported() {
    for sql in [
        "INSERT INTO TABLE main.s.students REPLACE USING (country) SELECT * FROM main.s.new_students;",
        "INSERT INTO main.s.students BY NAME REPLACE USING (country, region) \
         SELECT country, region, name FROM main.s.new_students;",
        "INSERT INTO TABLE main.s.students AS t REPLACE ON t.name <=> s.name \
         (SELECT * FROM main.s.people) AS s;",
        "INSERT INTO main.s.students AS t REPLACE ON t.id = s.id \
         SELECT * FROM main.s.people AS s;",
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, "TBL-OVERWRITE-WHERE"), "{sql}");
        assert!(!has_finding(&report, "TBL-OVERWRITE"), "{sql}");
        assert!(report.skipped_details.is_empty(), "{sql}: read whole");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
    }
    // The list after REPLACE USING is not the insert's column list.
    let report = dbx_analyze(
        "INSERT INTO main.s.students REPLACE USING (country) SELECT * FROM main.s.new_students;",
    );
    assert!(has_finding(&report, "TBL-OVERWRITE-WHERE"));
    let report = dbx_analyze(
        "INSERT WITH SCHEMA EVOLUTION INTO TABLE main.s.students SELECT * FROM main.s.new_students;",
    );
    assert!(report.skipped_details.is_empty());
    assert_eq!(report.summary.statements_analyzed, 1);
}

// The condition of REPLACE ON is read, with the source's row under the alias
// written after the source; REPLACE USING names columns and calls nothing.
#[test]
fn a_replace_on_condition_is_read() {
    let calls = |sql: &str| -> Vec<String> {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(report.skipped_details.is_empty(), "{sql}");
        report
            .statement_traces
            .iter()
            .filter_map(|trace| trace.facts.as_ref()?.query.as_ref())
            .flat_map(|query| &query.function_calls)
            .map(|call| call.name.normalized.to_ascii_lowercase())
            .collect()
    };
    for sql in [
        "INSERT INTO main.s.students AS t REPLACE ON lower(t.name) = lower(s.name) \
         (SELECT name FROM main.s.people) AS s;",
        "INSERT INTO main.s.students AS t REPLACE ON lower(t.name) = lower(name) \
         SELECT name FROM main.s.people;",
    ] {
        assert_eq!(calls(sql), ["lower", "lower"], "{sql}");
    }
    assert!(calls(
        "INSERT INTO main.s.students REPLACE USING (country) SELECT country FROM main.s.people;"
    )
    .is_empty());
}

// A MERGE whose star action leaves columns out keeps the clauses written
// after it.
#[test]
fn merge_star_except_keeps_the_branches_after_it() {
    for sql in [
        "MERGE INTO main.s.targets t USING main.s.source s ON t.id = s.id \
         WHEN MATCHED THEN UPDATE SET * EXCEPT (created_at) \
         WHEN NOT MATCHED BY SOURCE THEN DELETE;",
        "MERGE INTO main.s.targets t USING main.s.source s ON t.id = s.id \
         WHEN NOT MATCHED THEN INSERT * EXCEPT (created_at, loaded_by) \
         WHEN NOT MATCHED BY SOURCE THEN DELETE;",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(has_finding(&report, "DML-MERGE-DELETE-BY-SOURCE"), "{sql}");
    }
}

// Statements written with Databricks' own query forms are read whole, and
// raise what the same statement raises in its plain form.
#[test]
fn databricks_query_forms_are_read_whole() {
    for sql in [
        "DELETE FROM main.s.orders WHERE exists(tags, t -> t = 'purge');",
        "SELECT id, amt FROM main.s.orders ORDER BY ALL;",
        "SELECT region, sum(amt) AS total FROM main.s.orders GROUP BY ALL ORDER BY ALL DESC;",
        "SELECT id FROM main.s.orders WHERE region == 'us';",
        "SELECT payload:['customer']['address'] FROM main.s.events;",
        "TABLE main.s.orders;",
        "INSERT INTO main.s.students TABLE main.s.visiting_students;",
        "UNDROP TABLE WITH ID '6ca7be55-8f58-47a7-85ee-7a59082fd17a';",
        "UNDROP MATERIALIZED VIEW main.s.mv1;",
        "CREATE STREAMING TABLE main.s.bronze SCHEDULE EVERY 1 HOUR AS SELECT * FROM STREAM(main.s.raw);",
        "CREATE TABLE main.s.sink FLOW INSERT BY NAME SELECT * FROM STREAM(main.s.invoices);",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
    }
    // A named window written after the ordering is the function's window.
    let report = dbx_analyze(
        "SELECT customer_id, row_number() OVER w AS rn FROM main.s.orders \
         ORDER BY customer_id WINDOW w AS (PARTITION BY customer_id ORDER BY order_ts) LIMIT 5;",
    );
    assert_eq!(report.summary.statements_skipped, 0);
    for rule in ["Q-WIN-RANK-NOORD", "Q-WIN-NOPART"] {
        assert!(!has_finding(&report, rule), "{rule}");
    }
    // An unfiltered delete is still one beside the array function.
    assert!(has_finding(
        &dbx_analyze("DELETE FROM main.s.orders;"),
        "DML-WRITE-UNBOUNDED"
    ));
    assert!(!has_finding(
        &dbx_analyze("DELETE FROM main.s.orders WHERE exists(tags, t -> t = 'purge');"),
        "DML-WRITE-UNBOUNDED"
    ));
}

// ─── Unity Catalog grants ───────────────────────────────────────────────────

/// Whether the report holds `rule_id`, as a finding or as context.
fn raises(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report.entries().any(|entry| {
        let RuleMatch::Analysis(group) = entry;
        group.matched_rule == rule_id
    })
}

#[test]
fn unity_catalog_grants_a_platform_team_reviews_are_reported() {
    for (sql, rule) in [
        (
            "GRANT MANAGE ON TABLE prod.gold.revenue TO `data-analysts`;",
            "DBX-GRT-OBJ-MANAGE",
        ),
        (
            "GRANT MANAGE ON FUNCTION prod.gov.mask_email TO `data-analysts`;",
            "DBX-GRT-OBJ-MANAGE",
        ),
        (
            "GRANT CREATE CATALOG ON METASTORE TO `data-analysts`;",
            "DBX-GRT-CAT-CREATE",
        ),
        (
            "GRANT CREATE CONNECTION ON METASTORE TO `data-engineers`;",
            "DBX-GRT-CONN-CREATE",
        ),
        (
            "GRANT CREATE SERVICE CREDENTIAL ON METASTORE TO `data-engineers`;",
            "DBX-GRT-SVCCRED-CREATE",
        ),
        (
            "GRANT ACCESS ON SERVICE CREDENTIAL partner_api_cred TO `data-analysts`;",
            "DBX-GRT-SVCCRED-ACCESS",
        ),
        (
            "GRANT MANAGE ALLOWLIST ON METASTORE TO `data-engineers`;",
            "DBX-GRT-ALLOWLIST-MANAGE",
        ),
        (
            "GRANT SELECT ON CATALOG prod TO `data-analysts`;",
            "DBX-GRT-CAT-SELECT",
        ),
        (
            "GRANT USE CATALOG, USE SCHEMA, SELECT ON CATALOG prod TO `data-analysts`;",
            "DBX-GRT-CAT-SELECT",
        ),
        (
            "GRANT APPLY TAG ON CATALOG prod TO `data-analysts`;",
            "DBX-GRT-APPLY-TAG",
        ),
        (
            "GRANT SELECT ON TABLE prod.silver.customers TO `alice.smith@acme.example`;",
            "GRT-TO-USER",
        ),
        (
            "REVOKE SELECT ON TABLE prod.gold.revenue FROM `data-analysts`;",
            "INFO-GRT-REVOKE-PRINCIPAL",
        ),
    ] {
        let report = dbx_analyze(sql);
        assert!(raises(&report, rule), "{sql}: {rule}");
        assert!(report.skipped_details.is_empty(), "{sql}");
    }
    // What the catalog and schema rules already report is not reported twice.
    let report = dbx_analyze("GRANT MANAGE ON SCHEMA prod.gold TO `data-analysts`;");
    assert!(raises(&report, "DBX-GRT-SCHEMA-MANAGE"));
    assert!(!raises(&report, "DBX-GRT-OBJ-MANAGE"));
    for (sql, rule) in [
        (
            "GRANT SELECT ON TABLE prod.gold.revenue TO `data-analysts`;",
            "DBX-GRT-CAT-SELECT",
        ),
        (
            "GRANT SELECT ON TABLE prod.gold.revenue TO `data-analysts`;",
            "GRT-TO-USER",
        ),
        (
            "GRANT USE CONNECTION ON CONNECTION crm TO `data-analysts`;",
            "DBX-GRT-CONN-CREATE",
        ),
    ] {
        assert!(!raises(&dbx_analyze(sql), rule), "{sql}: {rule}");
    }
}

// A grantee's kind decides the user and principal rules in every dialect: a
// Redshift grantee with no keyword is a user, and a role granted to a user
// is membership, not a grant to the user.
#[test]
fn the_user_and_principal_rules_read_the_grantee_kind_in_every_dialect() {
    let analyze = |sql: &str, dialect: &str| {
        let config = AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name(dialect),
            ..Default::default()
        };
        analyze_risk_with_policy_config(sql, &config).expect("analyzes")
    };
    assert!(raises(
        &analyze("GRANT SELECT ON TABLE t TO alice;", "redshift"),
        "GRT-TO-USER"
    ));
    assert!(!raises(
        &analyze("GRANT SELECT ON TABLE t TO GROUP g;", "redshift"),
        "GRT-TO-USER"
    ));
    assert!(!raises(
        &analyze("GRANT ROLE analyst TO USER bob;", "snowflake"),
        "GRT-TO-USER"
    ));
    assert!(!raises(
        &analyze("GRANT SELECT ON TABLE t TO bob;", "postgresql"),
        "GRT-TO-USER"
    ));
    assert!(raises(
        &analyze("REVOKE SELECT ON TABLE t FROM GROUP g;", "redshift"),
        "INFO-GRT-REVOKE-PRINCIPAL"
    ));
    assert!(!raises(
        &analyze("REVOKE SELECT ON TABLE t FROM bob;", "postgresql"),
        "INFO-GRT-REVOKE-PRINCIPAL"
    ));
}

// BROWSE shows that an object exists, and no data: granting it to every
// user is the documented practice. Any other privilege to every user is
// still reported.
#[test]
fn browse_to_every_user_is_not_a_grant_to_public() {
    let report = dbx_analyze("GRANT BROWSE ON CATALOG prod TO `account users`;");
    assert!(!raises(&report, "GRT-TO-PUBLIC"));
    for sql in [
        "GRANT SELECT ON CATALOG prod TO `account users`;",
        "GRANT BROWSE, SELECT ON CATALOG prod TO `account users`;",
        "GRANT WRITE VOLUME ON VOLUME prod.landing.erp TO `account users`;",
    ] {
        assert!(has_finding(&dbx_analyze(sql), "GRT-TO-PUBLIC"), "{sql}");
    }
}

// Functions that send values out of the platform, and a catalog that
// mirrors an external system.
#[test]
fn outbound_functions_and_foreign_catalogs_are_reported() {
    for (sql, rule) in [
        (
            "SELECT http_request(conn => 'partner_api', method => 'POST', path => '/c', \
             json => to_json(named_struct('email', email))) FROM prod.silver.customers;",
            "DBX-FN-HTTP-REQUEST",
        ),
        (
            "SELECT ai_query('endpoint', concat('Summarise: ', complaint_text)) FROM prod.silver.complaints;",
            "DBX-FN-AI-MODEL",
        ),
        (
            "SELECT ai_classify(complaint_text, ARRAY('billing', 'delivery')) FROM prod.silver.complaints;",
            "DBX-FN-AI-MODEL",
        ),
        (
            "SELECT * FROM remote_query('crm_postgres', database => 'crm', query => 'SELECT * FROM customers');",
            "DBX-FN-REMOTE-QUERY",
        ),
        (
            "CREATE TABLE dev.s.t AS SELECT ai_summarize(body) AS s FROM prod.silver.tickets;",
            "DBX-FN-AI-MODEL",
        ),
        (
            "CREATE FOREIGN CATALOG crm USING CONNECTION crm_postgres OPTIONS (database 'crm');",
            "DBX-CAT-FOREIGN-NEW",
        ),
    ] {
        assert!(raises(&dbx_analyze(sql), rule), "{sql}: {rule}");
    }
    let plain = dbx_analyze("CREATE CATALOG analytics;");
    assert!(raises(&plain, "DBX-CAT-NEW"));
    assert!(!raises(&plain, "DBX-CAT-FOREIGN-NEW"));
    let foreign = dbx_analyze(
        "CREATE FOREIGN CATALOG crm USING CONNECTION crm_postgres OPTIONS (database 'crm');",
    );
    assert!(raises(&foreign, "DBX-CAT-NEW"));
    assert!(!raises(
        &dbx_analyze("SELECT upper(name) FROM prod.silver.customers;"),
        "DBX-FN-AI-MODEL"
    ));
}

// ─── pipeline expectations ──────────────────────────────────────────────────

// An expectation that drops rows is reported, one finding per expectation;
// one that warns or fails the update is not.
#[test]
fn an_expectation_that_drops_rows_is_reported() {
    let sql = "CREATE OR REFRESH STREAMING TABLE silver_orders (\n\
               \x20 order_id BIGINT NOT NULL,\n\
               \x20 amount DECIMAL(10,2),\n\
               \x20 CONSTRAINT valid_id EXPECT (order_id IS NOT NULL) ON VIOLATION FAIL UPDATE,\n\
               \x20 CONSTRAINT positive_amount EXPECT (amount > 0) ON VIOLATION DROP ROW,\n\
               \x20 CONSTRAINT has_ts EXPECT (order_ts IS NOT NULL),\n\
               \x20 CONSTRAINT known_region EXPECT (region IN ('us', 'eu')) ON VIOLATION DROP ROW\n\
               ) AS SELECT * FROM STREAM(bronze_orders);";
    let report = dbx_analyze(sql);
    assert!(report.skipped_details.is_empty());
    let messages: Vec<String> = report
        .entries()
        .filter_map(|entry| {
            let RuleMatch::Analysis(group) = entry;
            (group.matched_rule == "DBX-EXPECT-DROP-ROW").then(|| group.message.clone())
        })
        .collect();
    assert_eq!(messages.len(), 2, "{messages:?}");
    for name in ["positive_amount", "known_region"] {
        assert!(
            messages.iter().any(|message| message.contains(name)),
            "{name}: {messages:?}"
        );
    }

    for sql in [
        "CREATE OR REFRESH STREAMING TABLE t (id INT, CONSTRAINT ok EXPECT (id > 0)) \
         AS SELECT * FROM STREAM(src);",
        "CREATE OR REFRESH STREAMING TABLE t (id INT, CONSTRAINT ok EXPECT (id > 0) \
         ON VIOLATION FAIL UPDATE) AS SELECT * FROM STREAM(src);",
        "CREATE TABLE t (id INT, CONSTRAINT pk PRIMARY KEY (id));",
    ] {
        assert!(!raises(&dbx_analyze(sql), "DBX-EXPECT-DROP-ROW"), "{sql}");
    }
}

// ─── Databricks commands read whole ─────────────────────────────────────────

// Each command is read as one statement of its own kind, names its table
// where it has one, and the query it runs is checked as a statement.
#[test]
fn databricks_commands_are_read_whole() {
    for (sql, statements) in [
        ("SET TAG ON CATALOG prod `cost_center` = `hr`;", 1),
        ("UNSET TAG ON TABLE prod.s.orders cost_center;", 1),
        ("SET TAG ON COLUMN prod.s.customers.ssn pii;", 1),
        ("SET TAG ON EXTERNAL METADATA md1 k = v;", 1),
        (
            "CREATE WIDGET DROPDOWN state DEFAULT \"CA\" CHOICES SELECT * FROM (VALUES (\"CA\"), (\"IL\"));",
            2,
        ),
        ("REMOVE WIDGET state;", 1),
        ("CACHE SELECT width, length FROM boxes WHERE height = 3;", 2),
        ("CLEAR CACHE;", 1),
        (
            "INSERT OVERWRITE DIRECTORY '/Volumes/c/s/v/' USING parquet OPTIONS (col1 1) \
             SELECT * FROM prod.s.orders;",
            2,
        ),
        (
            "INSERT OVERWRITE LOCAL DIRECTORY '/tmp/out' STORED AS parquet SELECT 1;",
            2,
        ),
        ("CONVERT TO DELTA parquet.`s3://bucket/path` NO STATISTICS PARTITIONED BY (date DATE);", 1),
        ("REORG TABLE events WHERE date >= '2022-01-01' APPLY (PURGE);", 1),
        ("REORG TABLE events APPLY (UPGRADE UNIFORM(ICEBERG_COMPAT_VERSION=2));", 1),
        (
            "SYNC TABLE main.default.t AS EXTERNAL FROM hive_metastore.default.t DRY RUN;",
            1,
        ),
        ("SYNC SCHEMA main.uc FROM hive_metastore.db SET OWNER `a@b.example`;", 1),
        ("GENERATE symlink_format_manifest FOR TABLE main.s.events;", 1),
        ("MSCK REPAIR TABLE t1 SYNC METADATA;", 1),
    ] {
        let report = dbx_analyze(sql);
        assert!(report.skipped_details.is_empty(), "{sql}: {:?}", report.skipped_details);
        assert_eq!(report.summary.statements_partial, 0, "{sql}");
        assert_eq!(report.summary.statements_analyzed, statements, "{sql}");
    }
    // REMOVE WIDGET removes no file.
    assert!(!raises(
        &dbx_analyze("REMOVE WIDGET state;"),
        "STAGE-REMOVE"
    ));
    // The query a command runs is read, its tables with it.
    let report = dbx_analyze("CACHE SELECT * FROM prod.s.boxes;");
    assert_eq!(report.summary.tables_read, 1);
}

// A Bloom filter index has no name: CREATE and DROP BLOOMFILTER INDEX are
// index statements of the kinds every dialect's CREATE and DROP INDEX have,
// with no target, read whole.
#[test]
fn a_bloom_filter_index_drop_is_an_index_drop() {
    for sql in [
        "DROP BLOOMFILTER INDEX ON TABLE prod.s.orders FOR COLUMNS (order_id, email);",
        "DROP BLOOMFILTER INDEX ON prod.s.orders;",
        "drop bloomfilter index on `prod`.`s`.`orders` for columns (order_id);",
    ] {
        let report = dbx_analyze(sql);
        assert!(
            report.skipped_details.is_empty(),
            "{sql}: {:?}",
            report.skipped_details
        );
        assert_eq!(report.summary.statements_partial, 0, "{sql}");
        assert_eq!(report.summary.statements_analyzed, 1, "{sql}");
        let facts = report
            .statement_traces
            .iter()
            .find_map(|trace| trace.facts.clone())
            .expect("facts");
        assert_eq!(
            facts.kind,
            lexega_core::facts::StatementKind::PgDropIndex,
            "{sql}"
        );
        let ddl = facts.ddl.expect("ddl");
        assert_eq!(ddl.action, lexega_core::facts::DdlAction::Drop, "{sql}");
        assert_eq!(
            ddl.object_kind,
            lexega_core::facts::ObjectKind::Index,
            "{sql}"
        );
        assert!(ddl.target.is_none(), "{sql}");
        assert!(raises(&report, "PG-IDX-DROP"), "{sql}");
    }
}

#[test]
fn tags_on_objects_and_directory_writes_are_reported() {
    for (sql, rule) in [
        ("SET TAG ON TABLE prod.s.orders cost_center = hr;", "TBL-TAG-ADD"),
        ("SET TAG ON COLUMN prod.s.customers.ssn pii;", "TBL-TAG-ADD"),
        ("UNSET TAG ON CATALOG prod cost_center;", "TBL-TAG-RMV"),
        (
            "INSERT OVERWRITE DIRECTORY '/Volumes/c/s/out/' USING parquet SELECT * FROM prod.s.customers;",
            "DBX-INSERT-DIRECTORY",
        ),
    ] {
        assert!(raises(&dbx_analyze(sql), rule), "{sql}: {rule}");
    }
    assert!(!raises(
        &dbx_analyze("INSERT OVERWRITE prod.s.orders SELECT * FROM prod.s.staged;"),
        "DBX-INSERT-DIRECTORY"
    ));
}

// Reading files by path skips a table's grants, row filters and masks.
#[test]
fn reading_files_by_path_is_reported() {
    for sql in [
        "SELECT * FROM read_files('s3://bucket/raw/', format => 'json');",
        "SELECT * FROM csv.`s3://bucket/raw/x.csv`;",
        "SELECT * FROM parquet.`/Volumes/c/s/v/f.parquet`;",
        "CREATE TABLE t AS SELECT * FROM json.`abfss://c@a.dfs.core.windows.net/p`;",
    ] {
        assert!(raises(&dbx_analyze(sql), "DBX-READ-PATH"), "{sql}");
    }
    for sql in ["SELECT * FROM main.s.orders;", "SELECT * FROM csv.orders;"] {
        assert!(!raises(&dbx_analyze(sql), "DBX-READ-PATH"), "{sql}");
    }
}

// A table reference's `WITH ( … )` options are read: the credential a read
// names is in the facts, and the statement is read whole.
#[test]
fn a_read_names_the_credential_its_options_give() {
    for (sql, credential) in [
        (
            "SELECT count(1) FROM `delta`.`s3://depts/hr/employees` WITH (CREDENTIAL my_cred);",
            Some("my_cred"),
        ),
        (
            "SELECT * FROM `csv`.`spreadsheets/data.csv` WITH(CREDENTIAL some_credential);",
            Some("some_credential"),
        ),
        (
            "SELECT x.a FROM t WITH (CREDENTIAL c) AS x WHERE x.a = 1;",
            Some("c"),
        ),
        ("SELECT * FROM jdbcTable WITH (fetchSize = 0);", None),
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        let reads: Vec<Option<String>> = report
            .statement_traces
            .iter()
            .filter_map(|trace| trace.facts.as_ref()?.query.as_ref())
            .flat_map(|query| &query.reads_table)
            .map(|read| read.credential.as_ref().map(|c| c.raw.clone()))
            .collect();
        assert_eq!(reads, [credential.map(str::to_string)], "{sql}");
        let formatted = lexega_core::format_sql_with_config(
            sql,
            &lexega_core::FormatterConfig {
                dialect: Arc::new(DatabricksDialect),
                ..Default::default()
            },
        )
        .expect("formats");
        lexega_core::verify_formatting_safe_with_dialect(sql, &formatted, &DatabricksDialect)
            .expect("keeps every token");
    }
}

// `REFRESH` is one statement whichever dialect writes it: its kind is
// `refresh`, what it refreshes is the object kind, and the rule on a
// materialized view's refresh fires on Databricks' as on PostgreSQL's.
#[test]
fn a_refresh_is_one_statement_with_its_object_kind() {
    let facts = |sql: &str| {
        dbx_analyze(sql)
            .statement_traces
            .iter()
            .find_map(|trace| trace.facts.clone())
            .expect("facts")
    };
    let view = facts("REFRESH MATERIALIZED VIEW mv FULL;");
    assert_eq!(view.kind, lexega_core::facts::StatementKind::Refresh);
    let ddl = view.ddl.expect("ddl");
    assert_eq!(
        ddl.object_kind,
        lexega_core::facts::ObjectKind::MaterializedView
    );
    assert!(ddl.options.full_refresh);
    assert!(dbx_analyze("REFRESH MATERIALIZED VIEW mv;")
        .entries()
        .any(|RuleMatch::Analysis(g)| g.matched_rule == "PG-MATVIEW-REFRESH"));
    let table = facts("REFRESH TABLE t;");
    assert_eq!(table.kind, lexega_core::facts::StatementKind::Refresh);
    assert!(!dbx_analyze("REFRESH TABLE t;")
        .entries()
        .any(|RuleMatch::Analysis(g)| g.matched_rule == "PG-MATVIEW-REFRESH"));
}

// A temporary view backed by a data source is read: the data source and its
// options are in the facts.
#[test]
fn a_view_over_a_data_source_names_it_and_its_options() {
    let sql = "CREATE TEMPORARY VIEW diamonds USING CSV \
OPTIONS (path '/databricks-datasets/diamonds.csv', header 'true');";
    let report = dbx_analyze(sql);
    assert_eq!(report.summary.statements_skipped, 0);
    let view = report
        .statement_traces
        .iter()
        .find_map(|trace| trace.facts.as_ref()?.ddl.as_ref()?.view.as_ref())
        .expect("view facts");
    assert_eq!(
        view.data_source
            .as_ref()
            .map(|name| name.normalized.as_str()),
        Some("csv")
    );
    let keys: Vec<&str> = view
        .source_options
        .iter()
        .map(|option| option.key.normalized.as_str())
        .collect();
    assert_eq!(keys, ["path", "header"]);
    let formatted = lexega_core::format_sql_with_config(
        sql,
        &lexega_core::FormatterConfig {
            dialect: Arc::new(DatabricksDialect),
            ..Default::default()
        },
    )
    .expect("formats");
    lexega_core::verify_formatting_safe_with_dialect(sql, &formatted, &DatabricksDialect)
        .expect("keeps every token");
}

// A select item calling a generator, with the columns it yields named or
// not, is read.
#[test]
fn select_list_generators_are_read() {
    for sql in [
        "SELECT id, posexplode(tags) AS (pos, tag) FROM main.s.t;",
        "SELECT location, year, inline(arrays_zip(array('Jan', 'Feb'), array(q1, q2))) \
         AS (quarter, sales) FROM main.s.sales;",
        "SELECT explode(tags) AS tag FROM main.s.t;",
        "SELECT explode(tags) FROM main.s.t;",
    ] {
        assert_eq!(dbx_analyze(sql).summary.statements_skipped, 0, "{sql}");
    }
}

// A generator whose columns nothing names is presented as the call it is
// written as, not as a star; a name read through a reference to its block
// is analyzed.
#[test]
fn a_generator_whose_columns_are_not_named_is_its_call() {
    use lexega_core::facts::{expr::Expr, query::ProjectionKind};
    let report = dbx_analyze("SELECT id, explode(tags) FROM main.s.t;");
    assert_eq!(report.summary.statements_skipped, 0);
    assert!(
        report.not_analyzed().next().is_none(),
        "{:?}",
        report.incomplete
    );
    let query = report
        .statement_traces
        .iter()
        .find_map(|trace| trace.facts.as_ref()?.query.as_ref())
        .expect("query facts");
    let scope = &query.scopes[0];
    assert!(
        scope.star_projections.is_empty(),
        "{:?}",
        scope.star_projections
    );
    assert_eq!(scope.projections.len(), 2, "{:?}", scope.projections);
    let generator = &scope.projections[1];
    assert!(
        matches!(generator.kind, ProjectionKind::Expression)
            && matches!(generator.expr, Expr::FuncCall { .. }),
        "{generator:?}"
    );
    assert!(query
        .function_calls
        .iter()
        .any(|call| call.name.normalized.eq_ignore_ascii_case("explode")));
    for sql in [
        "WITH c AS (SELECT id, explode(m) FROM main.s.t) SELECT key, value FROM c;",
        "SELECT * FROM (SELECT inline(arr) FROM main.s.t) x WHERE x.a > 0;",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(
            report.not_analyzed().next().is_none(),
            "{sql}: {:?}",
            report.incomplete
        );
    }
}

// The data source a table's `USING` names is a fact; Snowflake's `USING
// TEMPLATE` names none.
#[test]
fn a_tables_data_source_is_a_fact() {
    let data_source = |report: &lexega_core::analyzer::AnalysisReport| {
        report
            .statement_traces
            .iter()
            .find_map(|trace| trace.facts.as_ref()?.ddl.as_ref()?.table.as_ref())
            .and_then(|table| table.data_source.as_ref())
            .map(|name| name.raw.clone())
    };
    for (sql, expected) in [
        ("CREATE TABLE main.s.t (id INT) USING DELTA;", "DELTA"),
        (
            "CREATE TABLE main.s.j USING org.apache.spark.sql.jdbc OPTIONS (url 'jdbc:x');",
            "org.apache.spark.sql.jdbc",
        ),
    ] {
        assert_eq!(
            data_source(&dbx_analyze(sql)).as_deref(),
            Some(expected),
            "{sql}"
        );
    }
    let report = lexega_core::api::analyze_risk_with_policy_config(
        "CREATE TABLE t (id int) USING heap;",
        &AnalysisConfig {
            dialect: lexega_core::dialect::dialect_from_name("postgresql"),
            trace_mode: true,
            ..Default::default()
        },
    )
    .expect("analyzes");
    assert_eq!(data_source(&report).as_deref(), Some("heap"));
    let report = lexega_core::api::analyze_risk_with_policy_config(
        "CREATE TABLE t USING TEMPLATE (SELECT ARRAY_AGG(OBJECT_CONSTRUCT(*)) \
         FROM TABLE(INFER_SCHEMA(LOCATION => '@s')));",
        &AnalysisConfig {
            trace_mode: true,
            ..Default::default()
        },
    )
    .expect("analyzes");
    assert_eq!(data_source(&report), None);
}

// A Hive storage clause, `STORED AS <format>`, is a table option: its `AS`
// heads no query, and a query after it is read.
#[test]
fn a_hive_storage_clause_is_an_option() {
    for (sql, reads) in [
        ("CREATE TABLE main.s.t (id INT) STORED AS ORC;", 0),
        (
            "CREATE TABLE main.s.t2 STORED AS ORC AS SELECT * FROM main.s.t;",
            1,
        ),
        (
            "CREATE TABLE main.s.t3 (c INT) ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' \
             STORED AS TEXTFILE;",
            0,
        ),
    ] {
        let report = dbx_analyze(sql);
        assert!(report.read_in_part().next().is_none(), "{sql}");
        assert_eq!(report.summary.tables_read, reads, "{sql}");
    }
}

// A bucket sample and rows written without parentheses are read.
#[test]
fn bucket_samples_and_bare_values_rows_are_read() {
    for sql in [
        "SELECT * FROM main.s.t TABLESAMPLE (BUCKET 4 OUT OF 10);",
        "SELECT x.a FROM main.s.t TABLESAMPLE (BUCKET 1 OUT OF 2) AS x WHERE x.a > 1;",
        "VALUES 1, 2, 3;",
        "SELECT * FROM VALUES 1, 2 AS v(a);",
        "INSERT INTO main.s.t VALUES 1, (2 + 3) * 4;",
    ] {
        assert_eq!(dbx_analyze(sql).summary.statements_skipped, 0, "{sql}");
    }
}

// A write from a query with LIMIT and no ORDER BY can write different rows
// each run; with an ORDER BY it cannot.
#[test]
fn a_write_from_an_unordered_limit_is_reported() {
    for sql in [
        "INSERT INTO main.s.t SELECT * FROM main.s.s LIMIT 10;",
        "CREATE TABLE main.s.t2 AS SELECT * FROM main.s.s LIMIT 10;",
    ] {
        assert!(
            raises(&dbx_analyze(sql), "DML-WRITE-LIMIT-UNORDERED"),
            "{sql}"
        );
    }
    for sql in [
        "INSERT INTO main.s.t SELECT * FROM main.s.s ORDER BY id LIMIT 10;",
        "SELECT * FROM main.s.s LIMIT 10;",
        // Which rows an EXISTS sees does not change whether any exist.
        "INSERT INTO main.s.t SELECT * FROM main.s.s s \
         WHERE EXISTS (SELECT 1 FROM main.s.u u WHERE u.id = s.id LIMIT 1);",
    ] {
        assert!(
            !raises(&dbx_analyze(sql), "DML-WRITE-LIMIT-UNORDERED"),
            "{sql}"
        );
    }
}

// A random value in a MERGE's ON changes which rows match; one assigned in
// the update does not.
#[test]
fn a_random_merge_condition_is_reported() {
    assert!(raises(
        &dbx_analyze(
            "MERGE INTO main.s.t AS t USING main.s.s AS s ON t.id = s.id AND rand() < 0.5 \
             WHEN MATCHED THEN UPDATE SET t.v = s.v;"
        ),
        "DML-MERGE-ON-RANDOM"
    ));
    assert!(!raises(
        &dbx_analyze(
            "MERGE INTO main.s.t AS t USING main.s.s AS s ON t.id = s.id \
             WHEN MATCHED THEN UPDATE SET t.v = uuid();"
        ),
        "DML-MERGE-ON-RANDOM"
    ));
}

// An external location over a whole bucket is reported; one over a prefix
// is not.
#[test]
fn an_external_location_over_a_whole_bucket_is_reported() {
    for sql in [
        "CREATE EXTERNAL LOCATION raw URL 's3://my-bucket' WITH (STORAGE CREDENTIAL cred);",
        "CREATE EXTERNAL LOCATION raw URL 'abfss://c@acct.dfs.core.windows.net/' WITH (STORAGE CREDENTIAL cred);",
        "ALTER EXTERNAL LOCATION raw SET URL 'gs://other/' FORCE;",
    ] {
        assert!(raises(&dbx_analyze(sql), "DBX-EXTLOC-BUCKET-ROOT"), "{sql}");
    }
    assert!(!raises(
        &dbx_analyze(
            "CREATE EXTERNAL LOCATION raw URL 's3://my-bucket/landing/team-a/' WITH (STORAGE CREDENTIAL cred);"
        ),
        "DBX-EXTLOC-BUCKET-ROOT"
    ));
}

// A password written in a data source's OPTIONS is a hardcoded credential;
// one read from a secret is not.
#[test]
fn a_password_in_table_options_is_reported() {
    assert!(raises(
        &dbx_analyze(
            "CREATE TABLE main.s.pg USING org.apache.spark.sql.jdbc OPTIONS \
             (url 'jdbc:postgresql://db:5432/app', user 'svc', password 'Sup3rS3cret!x');"
        ),
        "CRED-PWD-LEAK"
    ));
    assert!(!raises(
        &dbx_analyze(
            "CREATE TABLE main.s.pg USING jdbc OPTIONS (url 'jdbc:x', password secret('scope', 'key'));"
        ),
        "CRED-PWD-LEAK"
    ));
    // A password written as a number is written in the statement too.
    assert!(raises(
        &dbx_analyze("CREATE TABLE main.s.pg USING jdbc OPTIONS (url 'jdbc:x', password 12345);"),
        "CRED-PWD-LEAK"
    ));
    // A view over a data source holds its options as a table does.
    assert!(raises(
        &dbx_analyze(
            "CREATE TEMPORARY VIEW pg USING org.apache.spark.sql.jdbc OPTIONS \
             (url 'jdbc:postgresql://db:5432/app', user 'svc', password 'Sup3rS3cret!x');"
        ),
        "CRED-PWD-LEAK"
    ));
    assert!(!raises(
        &dbx_analyze(
            "CREATE TEMPORARY VIEW pg USING jdbc OPTIONS (url 'jdbc:x', password secret('scope', 'key'));"
        ),
        "CRED-PWD-LEAK"
    ));
}

// Databricks `SET key = value` sets a configuration parameter, and every
// `SET` / `RESET` form is read: turning the VACUUM retention check off is
// reported, and a variable assigned inside a compound statement is not a
// configuration parameter.
#[test]
fn databricks_set_forms_are_read_and_the_retention_check_off_is_reported() {
    for sql in [
        "SET spark.databricks.delta.retentionDurationCheck.enabled = false;",
        "SET spark.databricks.delta.retentionDurationCheck.enabled = 'false';",
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, "DBX-SET-RETENTION-CHECK-OFF"), "{sql}");
    }
    for sql in [
        "SET spark.databricks.delta.retentionDurationCheck.enabled = true;",
        "SET spark.databricks.delta.retentionDurationCheck.enabled;",
        "SET spark.sql.ansi.enabled = false;",
        "SET;",
        "SET -v;",
        "RESET;",
        "RESET spark.sql.ansi.enabled;",
        "SET TIME ZONE 'America/Los_Angeles';",
        "SET TIME ZONE INTERVAL '08:30:00' HOUR TO SECOND;",
        "SET PATH = PATH, libraries.pgsql;",
        "BEGIN DECLARE a INT DEFAULT 1; SET a = 10; END;",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(report.read_in_part().next().is_none(), "{sql}");
        assert!(
            !has_finding(&report, "DBX-SET-RETENTION-CHECK-OFF"),
            "{sql}"
        );
    }
    // Only a setting changed is reported as one: `SET <key>` shows a value.
    let context = |sql: &str| -> Vec<String> {
        dbx_analyze(sql)
            .entries()
            .map(|RuleMatch::Analysis(g)| g.matched_rule.clone())
            .collect()
    };
    assert!(!context("SET spark.sql.ansi.enabled;").contains(&"SESSION-PARAM-SET".to_string()));
    assert!(
        context("SET spark.sql.ansi.enabled = false;").contains(&"SESSION-PARAM-SET".to_string())
    );
}

// A share granted to a recipient crosses the account's boundary; a
// recipient named by no sharing identifier reads its shares with a token.
#[test]
fn share_grants_to_recipients_and_open_recipients_are_reported() {
    let report = dbx_analyze("GRANT SELECT ON SHARE customer_share TO RECIPIENT other_org;");
    assert!(has_finding(&report, "DBX-GRT-TO-RECIPIENT"));
    assert_eq!(report.summary.statements_skipped, 0);
    let report = dbx_analyze("REVOKE SELECT ON SHARE customer_share FROM RECIPIENT other_org;");
    assert!(!has_finding(&report, "DBX-GRT-TO-RECIPIENT"));
    assert_eq!(report.summary.statements_skipped, 0);
    for sql in [
        "CREATE RECIPIENT other_org;",
        "CREATE RECIPIENT IF NOT EXISTS other_org COMMENT 'other.org';",
        "CREATE RECIPIENT nasdaq PROPERTIES ('country' = 'US');",
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, "DBX-RECIPIENT-OPEN"), "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
    }
    for sql in [
        "CREATE RECIPIENT other_databricks_org USING ID 'azure:westus:f64dcb39-5046-4d4c-9588-c6ac84f9b38a';",
        "ALTER RECIPIENT cdc OWNER TO `alf@melmak.et`;",
        "ALTER RECIPIENT cdc SET PROPERTIES ( 'country' = 'US' );",
        "ALTER PROVIDER `Center for Disease Control` RENAME TO cdc;",
    ] {
        let report = dbx_analyze(sql);
        assert!(!has_finding(&report, "DBX-RECIPIENT-OPEN"), "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
    }
}

// Code loaded from a file into the session, by `ADD JAR` or by a function a
// JAR's class implements, is reported; other files and classes not loaded
// from a JAR are read and not reported.
#[test]
fn code_loaded_from_a_jar_is_reported() {
    for (sql, rule) in [
        ("ADD JAR /tmp/test.jar;", "DBX-ADD-JAR"),
        (
            "ADD JARS \"/path with space/abc.jar\" \"/path with space/def.jar\";",
            "DBX-ADD-JAR",
        ),
        (
            "CREATE FUNCTION simple_udf AS 'SimpleUdf' USING JAR '/tmp/SimpleUdf.jar';",
            "DBX-FN-USING-JAR",
        ),
        (
            "CREATE OR REPLACE TEMPORARY FUNCTION f AS 'C' USING FILE '/tmp/a.txt', JAR '/tmp/b.jar';",
            "DBX-FN-USING-JAR",
        ),
    ] {
        let report = dbx_analyze(sql);
        assert!(has_finding(&report, rule), "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
    }
    for sql in [
        "ADD FILE /tmp/test /tmp/test_2;",
        "ADD ARCHIVE '/some/other.tgz';",
        "CREATE TEMPORARY FUNCTION testUDF AS 'org.apache.hadoop.hive.ql.udf.generic.GenericUDFAbs';",
    ] {
        let report = dbx_analyze(sql);
        assert!(!has_finding(&report, "DBX-ADD-JAR"), "{sql}");
        assert!(!has_finding(&report, "DBX-FN-USING-JAR"), "{sql}");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
    }
}

// A Hive-style function is a JVM class: its language is Java, and the files
// it loads are its resources.
#[test]
fn a_class_function_is_java_and_loads_its_files() {
    use lexega_core::facts::ddl::LoadedFileKind;
    let sql = "CREATE OR REPLACE TEMPORARY FUNCTION f AS 'com.example.F' \
               USING JAR '/tmp/f.jar', FILE '/tmp/conf.txt', ARCHIVE '/tmp/x.zip';";
    let report = dbx_analyze(sql);
    let function = report
        .statement_traces
        .first()
        .and_then(|trace| trace.facts.as_ref())
        .and_then(|facts| facts.ddl.as_ref())
        .and_then(|ddl| ddl.function.as_ref())
        .expect("function facts");
    assert_eq!(function.language.as_deref(), Some("java"));
    // The report shows each file's kind; its path, a value, is masked.
    let kinds: Vec<LoadedFileKind> = function.resources.iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [
            LoadedFileKind::Jar,
            LoadedFileKind::File,
            LoadedFileKind::Archive
        ]
    );
    assert!(function.handler.is_none() && function.packages.is_empty());
    assert_eq!(report.summary.statements_partial, 0);
}

// A Databricks attribute-based access policy is read with its kind, its
// principals and its exemptions; dropping one is reported, as are a grant
// policy and a filter or mask that exempts principals.
#[test]
fn databricks_access_policies_are_read_and_reported() {
    let cases: &[(&str, &[&str])] = &[
        (
            "CREATE POLICY ssn_mask ON CATALOG employees COLUMN MASK ssn_to_last_nr TO `All Users` EXCEPT `HR admins` FOR TABLES MATCH COLUMNS has_tag('ssn') AS ssn ON COLUMN ssn USING COLUMNS (4);",
            &["DBX-POLICY-EXCEPT"],
        ),
        (
            "CREATE POLICY hide_eu_customers ON SCHEMA prod.customers COMMENT 'Hide European customers from sensitive tables' ROW FILTER non_eu_region TO analysts FOR TABLES WHEN has_tag_value('sensitivity', 'high') MATCH COLUMNS has_tag('geo_region') AS region USING COLUMNS (region);",
            &[],
        ),
        (
            "CREATE POLICY grant_anthropic_model_services ON SCHEMA system.ai COMMENT 'Grant EXECUTE on Anthropic model services' TO data_scientists EXCEPT contractors GRANT EXECUTE FOR MODEL SERVICES WHEN has_tag_value('ai.model_creator', 'anthropic');",
            &["DBX-POLICY-GRANT"],
        ),
        ("DROP POLICY ssn_mask ON CATALOG employees;", &["DBX-POLICY-DROP"]),
        ("DROP POLICY hide_eu_customers ON SCHEMA prod.customers;", &["DBX-POLICY-DROP"]),
    ];
    for (sql, rules) in cases {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(report.read_in_part().next().is_none(), "{sql}");
        for rule in ["DBX-POLICY-EXCEPT", "DBX-POLICY-GRANT", "DBX-POLICY-DROP"] {
            assert_eq!(
                has_finding(&report, rule),
                rules.contains(&rule),
                "{sql}: {rule}"
            );
        }
    }
}

// ANALYZE … COMPUTE, FSCK REPAIR, MSCK REPAIR … PRIVILEGES and LOAD DATA are
// read; a load that overwrites the table is reported, and ANALYZE is the
// maintenance statement it is.
#[test]
fn analyze_repair_and_load_data_are_read() {
    let context = |sql: &str| -> Vec<String> {
        dbx_analyze(sql)
            .entries()
            .map(|RuleMatch::Analysis(g)| g.matched_rule.clone())
            .collect()
    };
    for sql in [
        "ANALYZE TABLE students COMPUTE STATISTICS NOSCAN;",
        "ANALYZE TABLE students PARTITION (student_id = 111111) COMPUTE STATISTICS;",
        "ANALYZE TABLE students COMPUTE STATISTICS FOR COLUMNS name;",
        "ANALYZE TABLES IN school_schema COMPUTE STATISTICS NOSCAN;",
        "ANALYZE TABLES COMPUTE STATISTICS;",
        "ANALYZE TABLE main.my_schema.my_table COMPUTE STORAGE METRICS;",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(
            context(sql).contains(&"INFO-MAINT-ANALYZE".to_string()),
            "{sql}"
        );
    }
    for sql in [
        "FSCK REPAIR TABLE t METADATA ONLY DRY RUN;",
        "FSCK REPAIR TABLE t VERIFY ALL FILES DRY RUN;",
        "MSCK REPAIR SCHEMA gone_from_hive PRIVILEGES;",
        "MSCK REPAIR ANONYMOUS FUNCTION PRIVILEGES;",
        "MSCK REPAIR TABLE default.dropped PRIVILEGES;",
        "MSCK REPAIR TABLE t1 SYNC METADATA;",
        "LOAD DATA LOCAL INPATH '/user/hive/warehouse/students' INTO TABLE test_load;",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(!has_finding(&report, "DBX-LOAD-OVERWRITE"), "{sql}");
    }
    for sql in [
        "LOAD DATA LOCAL INPATH '/user/hive/warehouse/students' OVERWRITE INTO TABLE test_load;",
        "LOAD DATA INPATH '/data/p' OVERWRITE INTO TABLE t PARTITION (c2=2, c3=3);",
    ] {
        let report = dbx_analyze(sql);
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        assert!(has_finding(&report, "DBX-LOAD-OVERWRITE"), "{sql}");
    }
}

fn call_sites(
    dialect: Arc<dyn lexega_core::Dialect>,
    sql: &str,
) -> Vec<(String, Option<lexega_core::facts::query::ClauseSite>)> {
    let config = AnalysisConfig {
        dialect: Some(dialect),
        trace_mode: true,
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analysis should succeed");
    let query = report
        .statement_traces
        .iter()
        .find_map(|trace| trace.facts.as_ref()?.query.as_ref())
        .expect("query facts");
    query
        .function_calls
        .iter()
        .map(|call| (call.name.normalized.to_ascii_lowercase(), call.site))
        .collect()
}

// A call is sited in the clause it is written in, and nowhere for a select
// list or a SET.
#[test]
fn a_function_call_has_the_site_of_its_clause() {
    use lexega_core::facts::query::ClauseSite as S;
    let dbx = || -> Arc<dyn lexega_core::Dialect> { Arc::new(DatabricksDialect) };
    let site_of = |dialect: Arc<dyn lexega_core::Dialect>, sql: &str, name: &str| {
        let sites = call_sites(dialect, sql);
        sites
            .iter()
            .find(|(call, _)| call == name)
            .unwrap_or_else(|| panic!("no call {name} in {sites:?}"))
            .1
    };
    let cases: [(&str, &str, Option<S>); 11] = [
        ("SELECT a FROM t WHERE lower(a) = 'x'", "lower", Some(S::Where)),
        ("SELECT a FROM t GROUP BY a HAVING lower(max(a)) = 'x'", "lower", Some(S::Having)),
        ("SELECT a FROM t QUALIFY lower(a) = 'x'", "lower", Some(S::Qualify)),
        ("SELECT t.a FROM t JOIN u ON lower(t.a) = u.a", "lower", Some(S::JoinOn)),
        (
            "MERGE INTO t USING s ON t.id = s.id AND rand() < 0.5 WHEN MATCHED THEN UPDATE SET v = s.v",
            "rand",
            Some(S::MergeOn),
        ),
        (
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED AND lower(s.v) = 'x' THEN UPDATE SET v = s.v",
            "lower",
            Some(S::MergeWhen),
        ),
        ("UPDATE t SET v = 1 WHERE lower(a) = 'x'", "lower", Some(S::UpdateWhere)),
        ("DELETE FROM t WHERE lower(a) = 'x'", "lower", Some(S::DeleteWhere)),
        ("SELECT lower(a) FROM t WHERE a > 1", "lower", None),
        ("UPDATE t SET v = lower(a) WHERE a > 1", "lower", None),
        (
            "SELECT a FROM t WHERE a IN (SELECT u.b FROM u JOIN v ON lower(u.b) = v.b)",
            "lower",
            Some(S::JoinOn),
        ),
    ];
    for (sql, name, expected) in cases {
        assert_eq!(site_of(dbx(), sql, name), expected, "{sql}");
    }
    let snowflake: Arc<dyn lexega_core::Dialect> = Arc::new(lexega_core::SnowflakeDialect);
    assert_eq!(
        site_of(
            snowflake,
            "SELECT * FROM t ASOF JOIN u MATCH_CONDITION (lower(t.k) <= u.k)",
            "lower"
        ),
        Some(S::AsofMatch)
    );
}

// Credentials a Databricks statement writes: a connection's password and a
// COPY INTO's temporary credentials. A secret() call and a named credential
// write none.
#[test]
fn credentials_written_in_databricks_statements_are_reported() {
    let copy = |credential: &str| {
        format!("COPY INTO main.s.t FROM 's3://bucket/path/' WITH (CREDENTIAL {credential}) FILEFORMAT = JSON;")
    };
    let conn = |password: &str| {
        format!("CREATE CONNECTION pg TYPE postgresql OPTIONS (host 'db', user 'svc', password {password});")
    };
    assert!(raises(
        &dbx_analyze(&conn("'S3cret-Conn!2026'")),
        "CRED-PWD-LEAK"
    ));
    assert!(!raises(
        &dbx_analyze(&conn("secret('scope', 'key')")),
        "CRED-PWD-LEAK"
    ));
    for (credential, rule) in [
        (
            "(AWS_ACCESS_KEY = 'AKIAEXAMPLEKEY000001', AWS_SECRET_KEY = 'wJalrEXAMPLEsecretKey0123456789abcdEXAMPL')",
            "CRED-AWS-LEAK",
        ),
        (
            "(AWS_ACCESS_KEY = :key, AWS_SESSION_TOKEN = 'IQoJb3JpZ2luX2VjEXAMPLEsessionToken')",
            "CRED-AWS-LEAK",
        ),
        ("(AZURE_SAS_TOKEN = 'sv=2023-11-03&sig=EXAMPLEsig')", "CRED-APIKEY-LEAK"),
        ("(AWS_ACCESS_KEY = :key, AWS_SECRET_KEY = 'REPLACE_ME')", "CRED-DUMMY-VALUE"),
    ] {
        let report = dbx_analyze(&copy(credential));
        assert!(raises(&report, rule), "{credential}: {rule}");
        assert!(raises(&report, "CRED-INLINE-AUTH"), "{credential}");
        assert_eq!(report.summary.statements_partial, 0, "{credential}");
    }
    let named = dbx_analyze(&copy("my_storage_credential"));
    assert!(!raises(&named, "CRED-INLINE-AUTH"));
    assert!(!raises(&named, "CRED-AWS-LEAK"));
}

// Each object a share adds is reported once; removing one is not. The
// change data feed turned off is reported, turned on is not.
#[test]
fn shared_objects_and_the_change_feed_turned_off_are_reported() {
    let share_findings = |sql: &str| {
        dbx_analyze(sql)
            .entries()
            .filter(|RuleMatch::Analysis(g)| g.matched_rule == "DBX-SHARE-OBJ-ADD")
            .map(|RuleMatch::Analysis(g)| g.findings_merged.unwrap_or(1))
            .sum::<usize>()
    };
    for sql in [
        "ALTER SHARE s ADD TABLE c.s.t COMMENT 'daily' PARTITION (region = 'EU') AS shared.t WITH HISTORY;",
        "ALTER SHARE s ADD c.s.t;",
        "ALTER SHARE s ADD SCHEMA c.s;",
        "ALTER SHARE s ADD MATERIALIZED VIEW c.s.mv;",
        "ALTER SHARE s ADD VOLUME c.s.v;",
    ] {
        let report = dbx_analyze(sql);
        assert!(report.skipped_details.is_empty(), "{sql}");
        assert_eq!(report.summary.statements_partial, 0, "{sql}");
        assert_eq!(share_findings(sql), 1, "{sql}");
    }
    assert_eq!(share_findings("ALTER SHARE s REMOVE TABLE c.s.t;"), 0);
    let cdf = |value: &str| {
        dbx_analyze(&format!(
            "ALTER TABLE c.s.t SET TBLPROPERTIES ('delta.enableChangeDataFeed' = {value});"
        ))
    };
    assert!(raises(&cdf("false"), "DBX-TBL-CDF-OFF"));
    assert!(raises(&cdf("'false'"), "DBX-TBL-CDF-OFF"));
    assert!(!raises(&cdf("true"), "DBX-TBL-CDF-OFF"));
    assert!(raises(
        &dbx_analyze("ALTER TABLE c.s.t UNSET TBLPROPERTIES ('delta.enableChangeDataFeed');"),
        "DBX-TBL-CDF-OFF"
    ));
}

// An expectation whose condition holds for every row checks nothing.
#[test]
fn an_expectation_that_holds_for_every_row_is_reported() {
    let table = |condition: &str| {
        dbx_analyze(&format!(
            "CREATE OR REFRESH STREAMING TABLE s.t (CONSTRAINT c EXPECT ({condition})) AS SELECT id FROM STREAM s.src;"
        ))
    };
    for condition in ["1 = 1", "TRUE", "1 = 1 OR id > 0"] {
        assert!(
            raises(&table(condition), "DBX-EXPECT-ALWAYS-TRUE"),
            "{condition}"
        );
    }
    for condition in ["id IS NOT NULL", "id > 0"] {
        assert!(
            !raises(&table(condition), "DBX-EXPECT-ALWAYS-TRUE"),
            "{condition}"
        );
    }
}
