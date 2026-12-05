// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use lexega_core::analyzer::AnalysisConfig;
use lexega_core::analyzer::RuleMatch;
use lexega_core::api::{analyze_risk, analyze_risk_with_policy_config};
use lexega_core::dialect::{PostgresDialect, SnowflakeDialect};
use std::collections::HashSet;
use std::sync::Arc;

fn analyze_sql(sql: &str) -> lexega_core::analyzer::AnalysisReport {
    let config = AnalysisConfig {
        dialect: Some(Arc::new(SnowflakeDialect)),
        ..Default::default()
    };
    analyze_risk_with_policy_config(sql, &config).expect("analysis should succeed")
}

fn rule_ids(report: &lexega_core::analyzer::AnalysisReport) -> HashSet<String> {
    report
        .findings
        .iter()
        .map(|s| match s {
            RuleMatch::Analysis(a) => a.matched_rule.clone(),
        })
        .collect()
}

fn context_rule_ids(report: &lexega_core::analyzer::AnalysisReport) -> HashSet<String> {
    report
        .context
        .iter()
        .map(|s| match s {
            RuleMatch::Analysis(a) => a.matched_rule.clone(),
        })
        .collect()
}

fn has_rule(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report
        .findings
        .iter()
        .any(|s| matches!(s, RuleMatch::Analysis(a) if a.matched_rule == rule_id))
}

fn has_context_rule(report: &lexega_core::analyzer::AnalysisReport, rule_id: &str) -> bool {
    report
        .context
        .iter()
        .any(|s| matches!(s, RuleMatch::Analysis(a) if a.matched_rule == rule_id))
}

#[test]
fn test_ddl_schema_drop_via_drop_statement() {
    // SCHEMA-DROP fires on typed AstStmt::DropSchema (classifier maps to
    // DropSchemaStatement), which is the path every supported dialect
    // parses `DROP SCHEMA` into: DROP SCHEMA is standard SQL, not
    // Snowflake-only.
    let sql = "DROP SCHEMA my_schema;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SCHEMA-DROP"),
        "Expected SCHEMA-DROP. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_extacc_hosts_chg_external_access_allowed_hosts_changed() {
    let sql = "ALTER EXTERNAL ACCESS INTEGRATION my_ext_access SET ALLOWED_API_AUTHENTICATION_INTEGRATIONS = (api_int_1, api_int_2);";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-EXTACC-HOSTS-CHG"),
        "Expected SNW-EXTACC-HOSTS-CHG. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_c167_authentication_policy_disabled() {
    // UNSET AUTHENTICATION_METHODS emits Modified (SNW-AUTHPOL-CHG) and MethodsChanged (SNW-AUTHPOL-METHODS-CHG),
    // not Disabled (SNW-AUTHPOL-OFF). SNW-AUTHPOL-OFF would require a "disabled" condition finding.
    let sql = "ALTER AUTHENTICATION POLICY my_auth_policy UNSET AUTHENTICATION_METHODS;";
    let report = analyze_sql(sql);
    let ids = rule_ids(&report);
    assert!(
        has_rule(&report, "SNW-AUTHPOL-METHODS-CHG"),
        "Expected SNW-AUTHPOL-METHODS-CHG (MethodsChanged). Got: {:?}",
        ids
    );
    assert!(
        has_context_rule(&report, "SNW-AUTHPOL-CHG"),
        "Expected SNW-AUTHPOL-CHG (Modified). Got: {:?}",
        context_rule_ids(&report)
    );
}

#[test]
fn test_snw_sesspol_drop() {
    let sql = "DROP SESSION POLICY my_policy;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-SESSPOL-DROP"),
        "Expected SNW-SESSPOL-DROP. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_authpol_mfa_off() {
    let sql =
        "CREATE AUTHENTICATION POLICY weak_auth_policy AUTHENTICATION_METHODS = ('PASSWORD');";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-AUTHPOL-MFA-OFF"),
        "Expected SNW-AUTHPOL-MFA-OFF. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_authpol_mfa_off_only_where_password_is_allowed() {
    let critical = lexega_core::analyzer::RiskLevel::Critical;
    for sql in [
        // Password allowed (listed, `ALL`, or no list: the default is every method).
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('PASSWORD');",
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('SAML', 'PASSWORD');",
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('ALL');",
        "CREATE AUTHENTICATION POLICY p CLIENT_TYPES = ('DRIVERS');",
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('PASSWORD') MFA_ENROLLMENT = OPTIONAL;",
    ] {
        let report = analyze_sql(sql);
        assert!(
            has_rule_at(&report, "SNW-AUTHPOL-MFA-OFF", critical),
            "SNW-AUTHPOL-MFA-OFF should fire at Critical on `{sql}`. Got: {:?}",
            rule_ids(&report)
        );
    }
    for sql in [
        // No password login to protect.
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('KEYPAIR');",
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('OAUTH');",
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('KEYPAIR', 'OAUTH', 'SAML');",
        // MFA required for password logins.
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('PASSWORD') MFA_ENROLLMENT = REQUIRED;",
        "CREATE AUTHENTICATION POLICY p AUTHENTICATION_METHODS = ('PASSWORD') MFA_ENROLLMENT = REQUIRED_PASSWORD_ONLY;",
        "CREATE AUTHENTICATION POLICY p MFA_ENROLLMENT = REQUIRED;",
    ] {
        let report = analyze_sql(sql);
        assert!(
            !has_rule(&report, "SNW-AUTHPOL-MFA-OFF"),
            "SNW-AUTHPOL-MFA-OFF must not fire on `{sql}`. Got: {:?}",
            rule_ids(&report)
        );
    }
}

#[test]
fn test_snw_pwdpol_retries_unset() {
    let sql = "ALTER PASSWORD POLICY my_pw_policy UNSET PASSWORD_MAX_RETRIES;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-PWDPOL-RETRIES-UNSET"),
        "Expected SNW-PWDPOL-RETRIES-UNSET. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_db_drop() {
    let sql = "DROP DATABASE my_db;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "DB-DROP"),
        "Expected DB-DROP. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_db_failover_promote() {
    let sql = "ALTER DATABASE my_db PRIMARY;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-DB-FAILOVER-PROMOTE"),
        "Expected SNW-DB-FAILOVER-PROMOTE. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_pwdpol_lockout_unset() {
    let sql = "ALTER PASSWORD POLICY my_pw_policy UNSET PASSWORD_LOCKOUT_TIME_MINS;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-PWDPOL-LOCKOUT-UNSET"),
        "Expected SNW-PWDPOL-LOCKOUT-UNSET. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_db_drop_postgresql() {
    // Verify DB-DROP fires for all dialects (parser is permissive)
    let sql = "DROP DATABASE my_db;";
    let config = AnalysisConfig {
        dialect: Some(Arc::new(PostgresDialect)),
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analysis should succeed");
    assert!(
        has_rule(&report, "DB-DROP"),
        "Expected DB-DROP. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_tbl_truncate() {
    let sql = "TRUNCATE TABLE my_table;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "TBL-TRUNCATE"),
        "Expected TBL-TRUNCATE. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_schema_drop_specific() {
    let sql = "DROP SCHEMA my_schema;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SCHEMA-DROP"),
        "Expected SCHEMA-DROP. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_dynsql_literal_only_is_silent() {
    // A literal-only EXECUTE IMMEDIATE has no runtime-input vector, so the
    // rule stays silent on it.
    let sql = "EXECUTE IMMEDIATE 'SELECT 1';";
    let report = analyze_sql(sql);
    assert!(
        !has_rule(&report, "DYNSQL"),
        "DYNSQL should NOT fire on literal-only EXECUTE IMMEDIATE (no injection vector). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_dynsql_with_variable() {
    // EXECUTE IMMEDIATE binds through USING: an unbound variable is
    // DYNSQL-NO-PARAM's, and DYNSQL does not report it again.
    let sql = "EXECUTE IMMEDIATE :my_sql_var;";
    let report = analyze_sql(sql);
    assert!(
        !has_rule(&report, "DYNSQL"),
        "DYNSQL leaves an unbound EXECUTE IMMEDIATE to DYNSQL-NO-PARAM. Got: {:?}",
        rule_ids(&report)
    );
    assert!(
        has_rule(&report, "DYNSQL-NO-PARAM"),
        "Expected DYNSQL-NO-PARAM for variable-based dynamic SQL. Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_c_proj_enforce_off() {
    let sql = r#"
        CREATE PROJECTION POLICY unsafe_policy
            AS () RETURNS PROJECTION_CONSTRAINT -> PROJECTION_CONSTRAINT(ENFORCEMENT => 'NONE');
    "#;
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-PROJPOL-ENFORCE-OFF"),
        "Expected SNW-PROJPOL-ENFORCE-OFF. Got: {:?}",
        rule_ids(&report)
    );
}

fn has_rule_at(
    report: &lexega_core::analyzer::AnalysisReport,
    rule_id: &str,
    level: lexega_core::analyzer::RiskLevel,
) -> bool {
    report
        .findings
        .iter()
        .any(|s| matches!(s, RuleMatch::Analysis(a) if a.matched_rule == rule_id && a.risk_level == level))
}

#[test]
fn test_c_proj_enforce_off_when_projection_is_allowed_everywhere() {
    for sql in [
        "CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> PROJECTION_CONSTRAINT(ALLOW => TRUE);",
        "CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> PROJECTION_CONSTRAINT(ENFORCEMENT => 'NONE');",
        "ALTER PROJECTION POLICY p SET BODY -> PROJECTION_CONSTRAINT(ALLOW => TRUE);",
        "CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> CASE WHEN current_role() = 'ADMIN' THEN PROJECTION_CONSTRAINT(ALLOW => TRUE) ELSE PROJECTION_CONSTRAINT(ALLOW => TRUE) END;",
    ] {
        let report = analyze_sql(sql);
        assert!(
            has_rule_at(
                &report,
                "SNW-PROJPOL-ENFORCE-OFF",
                lexega_core::analyzer::RiskLevel::Critical
            ),
            "SNW-PROJPOL-ENFORCE-OFF should fire at Critical on `{sql}`. Got: {:?}",
            rule_ids(&report)
        );
    }
}

#[test]
fn test_c_proj_enforce_off_reads_the_default_path() {
    let case_default_allows = "CASE WHEN CURRENT_ROLE() = 'ANALYST' THEN PROJECTION_CONSTRAINT(ALLOW => FALSE) ELSE PROJECTION_CONSTRAINT(ALLOW => TRUE) END";
    let case_no_else =
        "CASE WHEN CURRENT_ROLE() = 'ANALYST' THEN PROJECTION_CONSTRAINT(ALLOW => FALSE) END";
    let case_exempt_role = "CASE WHEN CURRENT_ROLE() = 'ADMIN' THEN PROJECTION_CONSTRAINT(ALLOW => TRUE) ELSE PROJECTION_CONSTRAINT(ALLOW => FALSE) END";
    let sqls = |body: &str| {
        [
            format!("CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> {body};"),
            format!("ALTER PROJECTION POLICY p SET BODY -> {body};"),
        ]
    };
    for body in [case_default_allows, case_no_else] {
        for sql in sqls(body) {
            let report = analyze_sql(&sql);
            assert!(
                has_rule(&report, "SNW-PROJPOL-ENFORCE-OFF"),
                "SNW-PROJPOL-ENFORCE-OFF should fire on `{sql}`. Got: {:?}",
                rule_ids(&report)
            );
        }
    }
    for sql in sqls(case_exempt_role) {
        let report = analyze_sql(&sql);
        assert!(
            !has_rule(&report, "SNW-PROJPOL-ENFORCE-OFF"),
            "SNW-PROJPOL-ENFORCE-OFF must not fire on `{sql}`. Got: {:?}",
            rule_ids(&report)
        );
    }
}

#[test]
fn test_c_proj_enforce_off_silent_where_something_is_blocked() {
    for sql in [
        // NULLIFY returns NULL in place of the data.
        "CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> PROJECTION_CONSTRAINT(ALLOW => FALSE, ENFORCEMENT => 'NULLIFY');",
        "ALTER PROJECTION POLICY p SET BODY -> PROJECTION_CONSTRAINT(ALLOW => FALSE, ENFORCEMENT => 'NULLIFY');",
        "CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> PROJECTION_CONSTRAINT(ALLOW => FALSE, ENFORCEMENT => 'FAIL');",
        // One authorised role may project; everyone else is blocked.
        "CREATE PROJECTION POLICY p AS () RETURNS PROJECTION_CONSTRAINT -> CASE WHEN current_role() = 'ADMIN' THEN PROJECTION_CONSTRAINT(ALLOW => TRUE) ELSE PROJECTION_CONSTRAINT(ALLOW => FALSE) END;",
    ] {
        let report = analyze_sql(sql);
        assert!(
            !has_rule(&report, "SNW-PROJPOL-ENFORCE-OFF"),
            "SNW-PROJPOL-ENFORCE-OFF must not fire on `{sql}`. Got: {:?}",
            rule_ids(&report)
        );
    }
}

#[test]
fn test_c_proj_drop() {
    let sql = "DROP PROJECTION POLICY my_proj_policy;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-PROJPOL-DROP"),
        "Expected SNW-PROJPOL-DROP. Got: {:?}",
        rule_ids(&report)
    );
}

// =========================================================================
// SNW-EXTACC-NAME-CHG / SNW-EXTACC-OWNER-CHG — External Access Renamed
// / Owner Changed. Both rules now fire from their proper SQL surfaces:
//   • NAME-CHG: ALTER EXTERNAL ACCESS INTEGRATION … RENAME TO …
//   • OWNER-CHG: GRANT OWNERSHIP ON INTEGRATION … TO ROLE …
//     (Snowflake has no `ALTER … SET OWNER` syntax for integrations.)
// These tests assert each rule stays SILENT on a non-triggering ALTER
// (negative case).
// =========================================================================

#[test]
fn test_snw_extacc_name_chg_silent_on_non_rename_alter() {
    let sql = "ALTER EXTERNAL ACCESS INTEGRATION my_ext SET COMMENT = 'just a comment';";
    let report = analyze_sql(sql);
    assert!(
        !has_rule(&report, "SNW-EXTACC-NAME-CHG"),
        "SNW-EXTACC-NAME-CHG must not fire on a non-RENAME ALTER"
    );
}

#[test]
fn test_snw_extacc_owner_chg_silent_on_non_grant_alter() {
    let sql = "ALTER EXTERNAL ACCESS INTEGRATION my_ext SET ENABLED = TRUE;";
    let report = analyze_sql(sql);
    assert!(
        !has_rule(&report, "SNW-EXTACC-OWNER-CHG"),
        "SNW-EXTACC-OWNER-CHG must not fire on ALTER (only on GRANT OWNERSHIP ON INTEGRATION)"
    );
}

#[test]
fn test_snw_authpol_chg() {
    // Any ALTER AUTHENTICATION POLICY emits Modified. Use RENAME TO as a simple trigger.
    let sql = "ALTER AUTHENTICATION POLICY my_auth_policy RENAME TO new_auth_policy;";
    let report = analyze_sql(sql);
    assert!(
        has_context_rule(&report, "SNW-AUTHPOL-CHG"),
        "Expected SNW-AUTHPOL-CHG (Authentication Policy Modified). Got: {:?}",
        context_rule_ids(&report)
    );
}

#[test]
fn test_db_from_share() {
    let sql = "CREATE DATABASE shared_db FROM SHARE provider_org.share_name;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-DB-FROM-SHARE"),
        "Expected SNW-DB-FROM-SHARE (Database Created From Share). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_db_swap() {
    let sql = "ALTER DATABASE db1 SWAP WITH db2;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-DB-SWAP"),
        "Expected SNW-DB-SWAP (Database Swapped). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_schema_swap() {
    let sql = "ALTER SCHEMA schema1 SWAP WITH schema2;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-SCHEMA-SWAP"),
        "Expected SNW-SCHEMA-SWAP (Schema Swapped). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_schema_mgdacc_off() {
    let sql = "ALTER SCHEMA my_schema DISABLE MANAGED ACCESS;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-SCHEMA-MGDACC-OFF"),
        "Expected SNW-SCHEMA-MGDACC-OFF (Schema Managed Access Disabled). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_dyntbl_rap_rmv() {
    let sql = "ALTER DYNAMIC TABLE my_dt DROP ROW ACCESS POLICY my_rap;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "SNW-DYNTBL-RAP-RMV"),
        "Expected SNW-DYNTBL-RAP-RMV (Dynamic Table Row Access Policy Removed). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_snw_task_execas() {
    // Note: CREATE TASK doesn't parse with explicit SnowflakeDialect (known parser gap).
    // Use analyze_risk (no dialect) which parses tasks correctly.
    let sql = "CREATE TASK my_task EXECUTE AS CALLER AS SELECT 1;";
    let report = analyze_risk(sql).expect("analysis should succeed");
    assert!(
        has_rule(&report, "SNW-TASK-EXECAS"),
        "Expected SNW-TASK-EXECAS (Task Execute Privilege Configured). Got: {:?}",
        rule_ids(&report)
    );
}

#[test]
fn test_view_drop_rule() {
    // DROP VIEW parses as generic AstDrop → DropStatement, triggering VIEW-DROP.
    let sql = "DROP VIEW my_view;";
    let report = analyze_sql(sql);
    assert!(
        has_rule(&report, "VIEW-DROP"),
        "Expected VIEW-DROP (View Dropped rule). Got: {:?}",
        rule_ids(&report)
    );
}

/// The rules, findings and context alike, that `sql` raises read as
/// `dialect`.
fn rules_in(sql: &str, dialect: lexega_core::dialect::DialectRef) -> HashSet<String> {
    let config = AnalysisConfig {
        dialect: Some(dialect),
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analysis");
    report
        .entries()
        .map(|entry| {
            let RuleMatch::Analysis(finding) = entry;
            finding.matched_rule.clone()
        })
        .collect()
}

#[test]
fn replacing_a_database_or_a_schema_is_critical() {
    use lexega_core::dialect::snowflake;
    assert!(rules_in("CREATE OR REPLACE DATABASE prod", snowflake()).contains("DB-REPLACE"));
    assert!(!rules_in("CREATE DATABASE prod", snowflake()).contains("DB-REPLACE"));
    assert!(rules_in("CREATE OR REPLACE SCHEMA a.b", snowflake()).contains("SCHEMA-REPLACE"));
    assert!(!rules_in("CREATE SCHEMA IF NOT EXISTS a.b", snowflake()).contains("SCHEMA-REPLACE"));
}

#[test]
fn swapping_a_table_is_critical() {
    use lexega_core::dialect::snowflake;
    let swapped = rules_in(
        "ALTER TABLE analytics.orders SWAP WITH analytics.orders_empty",
        snowflake(),
    );
    assert!(swapped.contains("TBL-SWAP"), "{swapped:?}");
    assert!(
        !rules_in("ALTER TABLE analytics.orders RENAME TO o2", snowflake()).contains("TBL-SWAP")
    );
}

#[test]
fn removing_sql_server_masking_is_critical() {
    use lexega_core::dialect::mssql;
    assert!(rules_in(
        "ALTER TABLE dbo.Customers ALTER COLUMN SSN DROP MASKED",
        mssql()
    )
    .contains("TBL-MASK-RMV"));
    for unmask in [
        "GRANT UNMASK TO ReportingRole",
        "GRANT UNMASK ON dbo.Customers(SSN) TO ReportingRole",
        "GRANT UNMASK ON SCHEMA::dbo TO ReportingRole",
    ] {
        assert!(rules_in(unmask, mssql()).contains("GRT-UNMASK"), "{unmask}");
    }
    assert!(
        !rules_in("GRANT SELECT ON dbo.Customers TO ReportingRole", mssql()).contains("GRT-UNMASK")
    );
}

#[test]
fn adding_sql_server_masking_is_a_column_mask() {
    use lexega_core::dialect::{mssql, snowflake};
    for masked in [
        "ALTER TABLE dbo.Customers ALTER COLUMN SSN ADD MASKED WITH (FUNCTION = 'default()')",
        "ALTER TABLE dbo.Customers ADD Phone varchar(20) MASKED WITH (FUNCTION = 'partial(0,\"XXX-\",4)') NULL",
    ] {
        assert!(rules_in(masked, mssql()).contains("TBL-MASK-ADD"), "{masked}");
    }
    let added = rules_in(
        "ALTER TABLE dbo.Customers ADD Phone varchar(20) MASKED WITH (FUNCTION = 'default()') NULL",
        mssql(),
    );
    assert!(added.contains("TBL-COL-ADD"), "{added:?}");
    for unmasked in [
        "ALTER TABLE dbo.Customers ALTER COLUMN SSN char(11) NOT NULL",
        "ALTER TABLE dbo.Customers ADD Phone varchar(20) NULL",
    ] {
        assert!(
            !rules_in(unmasked, mssql()).contains("TBL-MASK-ADD"),
            "{unmasked}"
        );
    }
    // A table created with a masked column holds a column mask, as one
    // created with a masking policy does.
    let yaml = "rules:\n  \
        - id: MY-MASKED-AT-CREATE\n    risk_level: low\n    message: masked\n    \
        triggers:\n      all_of:\n        - kind: create_table\n        \
        - ddl.table.masking_policy_added: true\n";
    let loaded = lexega_core::rules::load_v1_rules(yaml).expect("rules load");
    let custom = |dialect: lexega_core::dialect::DialectRef, sql: &str| {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            custom_rules: Some(
                lexega_core::rules::build_v1_rule_corpus(loaded.clone(), false)
                    .expect("corpus builds")
                    .into(),
            ),
            ..Default::default()
        };
        analyze_risk_with_policy_config(sql, &config)
            .expect("analysis")
            .entries()
            .any(|entry| entry.rule_id() == Some("MY-MASKED-AT-CREATE"))
    };
    assert!(custom(
        mssql(),
        "CREATE TABLE dbo.Customers (Id int NOT NULL, Email varchar(100) MASKED WITH (FUNCTION = 'email()') NULL)"
    ));
    assert!(!custom(
        mssql(),
        "CREATE TABLE dbo.Customers (Id int NOT NULL, Email varchar(100) NULL)"
    ));
    assert!(custom(
        snowflake(),
        "CREATE TABLE t (email STRING WITH MASKING POLICY email_mask)"
    ));
}

#[test]
fn a_column_level_grant_to_public_is_seen() {
    use lexega_core::dialect::{mssql, mysql, postgres};
    assert!(rules_in(
        "GRANT SELECT (ssn, email) ON customers TO PUBLIC",
        postgres()
    )
    .contains("GRT-TO-PUBLIC"));
    assert!(
        rules_in("GRANT SELECT (SSN) ON dbo.Customers TO public", mssql())
            .contains("GRT-TO-PUBLIC")
    );
    assert!(
        rules_in("GRANT SELECT (ssn) ON db.customers TO ''@'%'", mysql()).contains("GRT-TO-PUBLIC")
    );
}

#[test]
fn a_cap_at_the_no_limit_idiom_bounds_nothing() {
    use lexega_core::dialect::{mssql, mysql};
    for unbounded in [
        "DELETE FROM users LIMIT 18446744073709551615",
        "DELETE FROM users WHERE 1",
        "DELETE FROM users WHERE 1 BETWEEN 0 AND 2",
        "UPDATE users SET a = 1 WHERE 'x' LIKE '%'",
    ] {
        assert!(
            rules_in(unbounded, mysql()).contains("DML-WRITE-UNBOUNDED"),
            "{unbounded}"
        );
    }
    assert!(!rules_in("DELETE FROM users LIMIT 1000", mysql()).contains("DML-WRITE-UNBOUNDED"));
    assert!(!rules_in("DELETE FROM users LIMIT @n", mysql()).contains("DML-WRITE-UNBOUNDED"));
    assert!(
        !rules_in("DELETE TOP (10) PERCENT FROM users", mssql()).contains("DML-WRITE-UNBOUNDED")
    );
}
