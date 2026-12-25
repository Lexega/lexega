// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Each statement is one fact record: the rules read it once, an absence
//! test reads the statement's own facts, and the trace lists it once.

use lexega_core::analyzer::{AnalysisConfig, AnalysisReport, RiskEvidence, RuleMatch};
use lexega_core::api::analyze_risk_with_policy_config;
use lexega_core::dialect::{databricks, mssql, mysql, postgres, snowflake, DialectRef};
use lexega_core::facts::{StatementFacts, StatementKind};
use lexega_core::rules::{build_v1_rule_corpus, load_v1_rules};

const CUSTOM_RULES: &str = r#"
rules:
  - id: CUSTOM-CREATE-TABLE
    risk_level: medium
    message: "A table is created."
    triggers:
      kind: create_table
  - id: CUSTOM-UNQUALIFIED-TABLE
    risk_level: medium
    message: "A table is created without a database."
    triggers:
      all_of:
        - kind: create_table
        - ddl.target.name.database:
            exists: false
"#;

fn custom_report(sql: &str) -> AnalysisReport {
    let custom = load_v1_rules(CUSTOM_RULES).expect("custom rules parse");
    let config = AnalysisConfig {
        custom_rules: Some(
            build_v1_rule_corpus(custom, false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    analyze_risk_with_policy_config(sql, &config).expect("analyzes")
}

/// The messages of the entries `rule` raises on `sql`.
fn messages(sql: &str, rule: &str) -> Vec<String> {
    custom_report(sql)
        .entries()
        .filter(|m| m.rule_id() == Some(rule))
        .map(|m| m.message().to_string())
        .collect()
}

#[test]
fn a_kind_rule_matches_a_create_table_once() {
    assert_eq!(
        messages("CREATE TABLE t (a int);", "CUSTOM-CREATE-TABLE"),
        ["A table is created."]
    );
}

#[test]
fn an_absence_test_reads_the_statements_own_facts() {
    assert_eq!(
        messages("CREATE TABLE t (a int);", "CUSTOM-UNQUALIFIED-TABLE"),
        ["A table is created without a database."]
    );
    assert!(messages("CREATE TABLE d.s.t (a int);", "CUSTOM-UNQUALIFIED-TABLE").is_empty());
}

/// Each fact record the trace lists for `sql`, in source order.
fn records(sql: &str, dialect: DialectRef) -> Vec<StatementFacts> {
    let config = AnalysisConfig {
        dialect: Some(dialect),
        trace_mode: true,
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
    let mut records: Vec<StatementFacts> = report
        .statement_traces
        .into_iter()
        .filter_map(|trace| trace.facts.map(|facts| *facts))
        .collect();
    records.sort_by_key(|f| f.source_span.map(|s| (s.start, s.end)));
    records
}

fn kinds(records: &[StatementFacts]) -> Vec<StatementKind> {
    records.iter().map(|f| f.kind).collect()
}

/// A `CLUSTER BY` key is published as written: a column with its qualifier.
#[test]
fn a_cluster_key_is_published_as_written() {
    for sql in [
        "ALTER TABLE t CLUSTER BY (t.c, to_date(d));",
        "CREATE TABLE t CLUSTER BY (t.c, to_date(d)) AS SELECT c, d FROM s;",
    ] {
        let facts = records(sql, snowflake());
        let table = facts[0]
            .ddl
            .as_ref()
            .and_then(|ddl| ddl.table.as_ref())
            .unwrap_or_else(|| panic!("{sql}: table facts: {facts:#?}"));
        let keys: Vec<&str> = table.cluster_by.iter().map(|key| key.as_str()).collect();
        assert_eq!(keys, ["t.c", "to_date(d)"], "{sql}");
    }
}

#[test]
fn a_ddl_or_grant_statement_is_one_record() {
    let grant = records("GRANT SELECT ON TABLE t TO ROLE r;", snowflake());
    assert_eq!(kinds(&grant), [StatementKind::Grant]);
    assert!(grant[0].privilege.is_some() && grant[0].query.is_none());

    let drop = records("DROP TABLE x;", snowflake());
    assert_eq!(kinds(&drop), [StatementKind::DropTable]);
    assert!(drop[0].ddl.is_some() && drop[0].query.is_none());

    let create = records("CREATE TABLE t (a int);", snowflake());
    assert_eq!(kinds(&create), [StatementKind::CreateTable]);
    assert!(create[0].ddl.is_some());

    let exec = records("EXEC p @a = 1;", mssql());
    assert_eq!(kinds(&exec), [StatementKind::MssqlExec]);
    assert!(exec[0].mssql_exec.is_some() && exec[0].query.is_none());

    // A call is one whether or not a sink its callee reaches is known.
    let call = records(
        "CREATE PROCEDURE run_sql(q VARCHAR) RETURNS VARCHAR LANGUAGE SQL AS \
         BEGIN EXECUTE IMMEDIATE :q; RETURN 'ok'; END; CALL run_sql('x' || 'y'); CALL other(1);",
        snowflake(),
    );
    let calls: Vec<&StatementFacts> = call
        .iter()
        .filter(|f| f.kind == StatementKind::Call)
        .collect();
    assert_eq!(calls.len(), 2, "{:?}", kinds(&call));
    assert!(calls.iter().all(|f| f.query.is_none()));
}

/// The names a record's `targets` holds, as written.
fn written(targets: &[lexega_core::facts::ObjectRef]) -> Vec<&str> {
    targets.iter().map(|t| t.name.written.as_str()).collect()
}

#[test]
fn a_list_statement_is_one_record_naming_each_object() {
    for sql in [
        "DROP TABLE prod.orders, prod.payroll;",
        "TRUNCATE TABLE prod.orders, prod.payroll;",
    ] {
        let record = records(sql, postgres());
        assert_eq!(record.len(), 1, "{sql}");
        let ddl = record[0].ddl.as_ref().expect("ddl facts");
        assert_eq!(
            written(&ddl.targets),
            ["prod.orders", "prod.payroll"],
            "{sql}"
        );
        assert_eq!(ddl.target.as_ref(), ddl.targets.first(), "{sql}");
    }
    let optimize = records("OPTIMIZE TABLE prod.orders, prod.payroll;", mysql());
    assert_eq!(kinds(&optimize), [StatementKind::OptimizeTable]);
    let ddl = optimize[0].ddl.as_ref().expect("ddl facts");
    assert_eq!(written(&ddl.targets), ["prod.orders", "prod.payroll"]);

    let grant = records(
        "GRANT SELECT ON TABLE prod.orders, prod.payroll TO analyst;",
        postgres(),
    );
    assert_eq!(grant.len(), 1);
    let privilege = grant[0].privilege.as_ref().expect("privilege facts");
    assert_eq!(written(&privilege.targets), ["prod.orders", "prod.payroll"]);
    assert_eq!(privilege.target.as_ref(), privilege.targets.first());

    // A lone object is the one target listed.
    let drop = records("DROP TABLE x;", snowflake());
    let ddl = drop[0].ddl.as_ref().expect("ddl facts");
    assert_eq!(written(&ddl.targets), ["x"]);
}

#[test]
fn a_create_as_query_is_one_record_with_its_query() {
    for (sql, kind) in [
        (
            "CREATE TABLE t AS SELECT a FROM u;",
            StatementKind::CreateTable,
        ),
        (
            "CREATE VIEW v AS SELECT a FROM u WHERE b = 1;",
            StatementKind::CreateView,
        ),
    ] {
        let record = records(sql, snowflake());
        assert_eq!(kinds(&record), [kind], "{sql}");
        let read: Vec<&str> = record[0]
            .query
            .iter()
            .flat_map(|q| &q.reads_table)
            .map(|r| r.table.canonical.as_str())
            .collect();
        assert!(record[0].ddl.is_some(), "{sql}");
        assert_eq!(read, ["U"], "{sql}");
    }
    let insert = records("INSERT INTO t SELECT a FROM u;", snowflake());
    assert_eq!(kinds(&insert), [StatementKind::Insert]);
}

#[test]
fn each_body_statement_and_each_script_statement_is_one_record() {
    let procedure = records(
        "CREATE PROCEDURE p AS BEGIN INSERT INTO t SELECT * FROM u; DELETE FROM t WHERE a = 1; END",
        mssql(),
    );
    assert_eq!(
        kinds(&procedure),
        [
            StatementKind::CreateProcedure,
            StatementKind::Block,
            StatementKind::Insert,
            StatementKind::Delete,
        ]
    );
    let script = records(
        "DECLARE @x int; SET @x = 1; GRANT SELECT ON t TO r;",
        mssql(),
    );
    assert_eq!(
        kinds(&script),
        [
            StatementKind::Declare,
            StatementKind::Set,
            StatementKind::Grant,
        ]
    );
}

#[test]
fn each_statement_of_a_pipe_chain_is_a_record_of_its_own() {
    let chain = records("SHOW TABLES ->> DELETE FROM prod.core.orders;", snowflake());
    let kinds = kinds(&chain);
    assert!(kinds.contains(&StatementKind::Show), "{kinds:?}");
    assert!(kinds.contains(&StatementKind::Delete), "{kinds:?}");
    let report = analyze_risk_with_policy_config(
        "SELECT 1 ->> DELETE FROM prod.core.orders;",
        &AnalysisConfig {
            dialect: Some(snowflake()),
            ..Default::default()
        },
    )
    .expect("analyzes");
    assert!(report
        .entries()
        .any(|entry| entry.rule_id() == Some("DML-WRITE-UNBOUNDED")));
}

/// Where each entry `rule` raises on `sql` points.
fn positions(sql: &str, dialect: DialectRef, rule: &str) -> Vec<(usize, usize)> {
    let config = AnalysisConfig {
        dialect: Some(dialect),
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
    let mut out = Vec::new();
    for entry in report.entries() {
        let RuleMatch::Analysis(analysis) = entry;
        if analysis.matched_rule != rule {
            continue;
        }
        for evidence in &analysis.evidence {
            if let RiskEvidence::RuleMatch {
                line_number: Some(line),
                column_number: Some(column),
                ..
            } = evidence
            {
                out.push((*line, *column));
            }
        }
    }
    out
}

#[test]
fn the_statement_a_prepare_holds_is_a_statement_of_its_own() {
    assert_eq!(
        kinds(&records("PREPARE s AS DELETE FROM zz_t;", postgres())),
        [StatementKind::PgPrepare, StatementKind::Delete]
    );
    for (sql, at) in [
        ("PREPARE s AS DELETE FROM zz_t;", vec![(1, 14)]),
        ("PREPARE s AS DELETE FROM orders; EXECUTE s;", vec![(1, 14)]),
        (
            "PREPARE s (int) AS UPDATE orders SET amount = $1;",
            vec![(1, 20)],
        ),
        (
            "PREPARE s (int) AS UPDATE orders SET amount = $1 WHERE id = $1;",
            vec![],
        ),
        ("EXECUTE s;", vec![]),
        (
            "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN \
             PREPARE s AS DELETE FROM zz_t; EXECUTE s; END $$;",
            vec![(1, 76)],
        ),
        (
            "DO $$ BEGIN PREPARE s AS DELETE FROM zz_t; END $$;",
            vec![(1, 26)],
        ),
    ] {
        assert_eq!(
            positions(sql, postgres(), "DML-WRITE-UNBOUNDED"),
            at,
            "{sql}"
        );
    }
}

// Every scripting statement has a kind of its own, never `opaque`, and a
// `DROP TEMPORARY` names what it drops.
#[test]
fn scripting_statements_and_temporary_drops_have_their_kinds() {
    use lexega_core::dialect::databricks;
    let script = "BEGIN\n\
                  DECLARE c CONDITION FOR SQLSTATE '22012';\n\
                  lbl: LOOP\n\
                  ITERATE lbl;\n\
                  LEAVE lbl;\n\
                  END LOOP lbl;\n\
                  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'x';\n\
                  RESIGNAL;\n\
                  GET DIAGNOSTICS CONDITION 1 v = MESSAGE_TEXT;\n\
                  END;\n\
                  DROP TEMPORARY VARIABLE IF EXISTS system.session.v;\n\
                  DROP VARIABLE w;\n";
    let found = kinds(&records(script, databricks()));
    for kind in [
        StatementKind::DeclareCondition,
        StatementKind::Continue,
        StatementKind::Break,
        StatementKind::Signal,
        StatementKind::Resignal,
        StatementKind::GetDiagnostics,
        StatementKind::DropVariable,
    ] {
        assert!(found.contains(&kind), "{kind:?} not in {found:?}");
    }
    assert!(!found.contains(&StatementKind::Opaque), "{found:?}");
    assert_eq!(
        found
            .iter()
            .filter(|k| **k == StatementKind::DropVariable)
            .count(),
        2,
        "{found:?}"
    );

    let found = kinds(&records(
        "BEGIN\n  LET y := 1;\n  x := y;\n  RETURN y;\nEND;\n",
        snowflake(),
    ));
    assert!(found.contains(&StatementKind::Assign), "{found:?}");
    assert!(found.contains(&StatementKind::Return), "{found:?}");
    assert!(!found.contains(&StatementKind::Opaque), "{found:?}");

    let found = records("DROP TEMPORARY TABLE IF EXISTS t1;", mysql());
    assert_eq!(kinds(&found), [StatementKind::DropTable]);
}

// A SQL function's `RETURN` expression is in the facts, so a rule can name a
// mask that returns its parameter unchanged on some path, or a row filter
// that lets every row through.
#[test]
fn a_rule_can_govern_what_a_sql_function_returns() {
    use lexega_core::dialect::databricks;
    const RULES: &str = r#"
rules:
  - id: CUSTOM-FN-RETURNS-PARAMETER
    risk_level: high
    message: "A function returns a parameter unchanged on some path."
    triggers:
      all_of:
        - kind: create_function
        - ddl.function.body.terminal_flows:
            exists:
              kind: identity
  - id: CUSTOM-FN-RETURNS-TRUE
    risk_level: high
    message: "A function returns true on every path."
    triggers:
      all_of:
        - kind: create_function
        - ddl.function.body.terminal_returns:
            all:
              kind: literal
"#;
    let config = AnalysisConfig {
        dialect: Some(databricks()),
        custom_rules: Some(
            build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let raised = |sql: &str| -> Vec<String> {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect()
    };
    assert_eq!(
        raised(
            "CREATE FUNCTION main.s.mask_ssn(ssn STRING) RETURN \
             CASE WHEN is_account_group_member('hr') THEN ssn ELSE '***' END;"
        ),
        ["CUSTOM-FN-RETURNS-PARAMETER"]
    );
    assert_eq!(
        raised("CREATE FUNCTION main.s.rf(region STRING) RETURN true;"),
        ["CUSTOM-FN-RETURNS-TRUE"]
    );
    assert!(raised("CREATE FUNCTION main.s.g(x INT) RETURNS INT RETURN x + 1;").is_empty());
}

// A Databricks grantee is a user (an e-mail), a service principal (an
// application id) or a group, never a role; a Redshift one with no keyword a
// user; a `CREATE TABLE … AS` lists the
// table it makes among the tables it writes.
#[test]
fn databricks_grantees_and_a_created_table_are_named_for_what_they_are() {
    use lexega_core::dialect::databricks;
    use lexega_core::facts::identity::PrincipalKind;
    use lexega_core::facts::query::TableAccessKind;
    let found = records(
        "GRANT SELECT ON TABLE main.s.t TO `alice@example.com`;\n\
         GRANT SELECT ON TABLE main.s.t TO `6f1b2c3d-1111-2222-3333-444455556666`;\n\
         GRANT SELECT ON TABLE main.s.t TO `data-eng`;\n",
        databricks(),
    );
    let kinds: Vec<PrincipalKind> = found
        .iter()
        .flat_map(|f| {
            f.privilege
                .as_ref()
                .map(|p| p.grantees.clone())
                .unwrap_or_default()
        })
        .map(|g| g.kind)
        .collect();
    assert_eq!(kinds.len(), 3, "{kinds:?}");
    assert_eq!(kinds[0], PrincipalKind::User);
    assert_eq!(kinds[1], PrincipalKind::ServicePrincipal);
    assert_eq!(kinds[2], PrincipalKind::Group);
    // A Redshift grantee with no keyword is a user; `GROUP g` is a group.
    let found = records(
        "GRANT SELECT ON TABLE d.t TO alice;\nGRANT SELECT ON TABLE d.t TO GROUP g;\n",
        lexega_core::dialect::redshift(),
    );
    let kinds: Vec<PrincipalKind> = found
        .iter()
        .flat_map(|f| {
            f.privilege
                .as_ref()
                .map(|p| p.grantees.clone())
                .unwrap_or_default()
        })
        .map(|g| g.kind)
        .collect();
    assert_eq!(kinds, [PrincipalKind::User, PrincipalKind::Group]);
    // Snowflake keeps its roles.
    let found = records("GRANT SELECT ON TABLE d.s.t TO analyst;", snowflake());
    let grantee = &found[0]
        .privilege
        .as_ref()
        .expect("privilege facts")
        .grantees[0];
    assert_eq!(grantee.kind, PrincipalKind::Role);

    let found = records(
        "CREATE TABLE main.s.t2 AS SELECT * FROM main.s.t1;\nCREATE VIEW main.s.v AS SELECT * FROM main.s.t1;",
        databricks(),
    );
    let written: Vec<(TableAccessKind, String)> = found
        .iter()
        .flat_map(|f| {
            f.query
                .as_ref()
                .map(|q| q.writes_table.clone())
                .unwrap_or_default()
        })
        .map(|w| (w.access_kind, w.table.canonical.clone()))
        .collect();
    assert_eq!(
        written,
        [(TableAccessKind::Created, "main.s.t2".to_string())]
    );
}

// A rule can name a column's NOT NULL dropped, the columns replaced, the
// location moved and a Databricks copy option.
// A COPY option's value is a setting whose kind is its token's: a bare word
// is a name, a quoted value a string, a list no value of its own.
#[test]
fn a_copy_option_value_has_its_token_kind() {
    use lexega_core::facts::SettingValueKind;
    let found = records(
        "COPY INTO t FROM @s FILE_FORMAT = (TYPE = CSV) ON_ERROR = CONTINUE PATTERN = '.*csv' FORCE = TRUE;",
        snowflake(),
    );
    let options = &found[0]
        .ddl
        .as_ref()
        .and_then(|ddl| ddl.stage.as_ref())
        .expect("stage facts")
        .copy_options;
    let kind = |key: &str| {
        options
            .iter()
            .find(|option| option.key.normalized == key)
            .map(|option| option.value_kind)
    };
    assert_eq!(
        kind("ON_ERROR"),
        Some(Some(SettingValueKind::Name)),
        "{options:?}"
    );
    assert_eq!(
        kind("PATTERN"),
        Some(Some(SettingValueKind::String)),
        "{options:?}"
    );
    assert_eq!(
        kind("FORCE"),
        Some(Some(SettingValueKind::Boolean)),
        "{options:?}"
    );
    assert_eq!(kind("FILE_FORMAT"), Some(None), "{options:?}");
}

#[test]
fn a_rule_can_name_altered_columns_locations_and_copy_options() {
    use lexega_core::dialect::databricks;
    const RULES: &str = r#"
rules:
  - id: CUSTOM-NOT-NULL-DROPPED
    risk_level: medium
    message: "NOT NULL dropped."
    triggers:
      ddl.table.not_null_dropped: true
  - id: CUSTOM-COLUMNS-REPLACED
    risk_level: medium
    message: "Columns replaced."
    triggers:
      ddl.table.columns_replaced: true
  - id: CUSTOM-LOCATION-SET
    risk_level: medium
    message: "Location moved."
    triggers:
      ddl.table.location_set: true
  - id: CUSTOM-COPY-FORCE
    risk_level: medium
    message: "Files loaded again."
    triggers:
      ddl.stage.copy_options:
        exists:
          key.normalized: force
"#;
    let config = AnalysisConfig {
        dialect: Some(databricks()),
        custom_rules: Some(
            build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let raised = |sql: &str| -> Vec<String> {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect()
    };
    for (sql, rule) in [
        (
            "ALTER TABLE main.s.t ALTER COLUMN email DROP NOT NULL;",
            "CUSTOM-NOT-NULL-DROPPED",
        ),
        (
            "ALTER TABLE main.s.t REPLACE COLUMNS (id INT, name STRING);",
            "CUSTOM-COLUMNS-REPLACED",
        ),
        (
            "ALTER TABLE main.s.t SET LOCATION 's3://bucket/new/';",
            "CUSTOM-LOCATION-SET",
        ),
        (
            "COPY INTO main.s.t FROM 's3://b/p/' FILEFORMAT = CSV COPY_OPTIONS ('force' = 'true');",
            "CUSTOM-COPY-FORCE",
        ),
    ] {
        assert_eq!(raised(sql), [rule], "{sql}");
    }
    assert!(raised("ALTER TABLE main.s.t ALTER COLUMN email SET NOT NULL;").is_empty());
}

// A column mask or a row filter declared with the table is in its facts, as
// one an ALTER attaches is; `OR REFRESH` is not `OR REPLACE`.
#[test]
fn a_mask_or_filter_declared_with_a_table_and_or_refresh_are_in_the_facts() {
    use lexega_core::dialect::databricks;
    let found = records(
        "CREATE TABLE main.s.t (id INT, ssn STRING MASK main.s.mask_ssn, region STRING) \
         WITH ROW FILTER main.s.rf ON (region);\n\
         CREATE OR REFRESH STREAMING TABLE main.s.st AS SELECT * FROM STREAM main.s.e;\n",
        databricks(),
    );
    let tables: Vec<_> = found
        .iter()
        .filter_map(|f| f.ddl.as_ref().and_then(|d| d.table.clone()))
        .collect();
    assert!(
        tables[0].masking_policy_added && tables[0].row_access_policy_added,
        "{tables:?}"
    );
    let creates: Vec<_> = found
        .iter()
        .filter_map(|f| f.ddl.as_ref().filter(|d| d.table.is_some()))
        .collect();
    assert!(
        creates[1].options.or_refresh && !creates[1].options.or_replace,
        "{tables:?}"
    );
}

// A rule can name the table a Redshift `APPEND FROM` empties, each option
// a role grant gives, the option a REVOKE removes alone, and the grantor.
#[test]
fn a_rule_can_name_an_appended_table_and_a_role_grants_options() {
    const RULES: &str = r#"
rules:
  - id: CUSTOM-APPEND-FROM
    risk_level: medium
    message: "Rows moved out of {ddl.table.appended_from.canonical}."
    triggers:
      ddl.table.appended_from.canonical: { in: [stage.orders] }
  - id: CUSTOM-ADMIN
    risk_level: medium
    message: "Admin option."
    triggers:
      privilege.role_options:
        exists:
          all_of:
            - option: admin
            - value: true
  - id: CUSTOM-NO-INHERIT
    risk_level: low
    message: "Not inherited."
    triggers:
      privilege.role_options:
        exists:
          all_of:
            - option: inherit
            - value: false
  - id: CUSTOM-ADMIN-REVOKED
    risk_level: low
    message: "Admin option revoked."
    triggers:
      all_of:
        - kind: revoke
        - privilege.revoked_option: { in: [admin] }
  - id: CUSTOM-GRANT-REVOKED
    risk_level: low
    message: "Grant option revoked."
    triggers:
      privilege.revoked_option: { in: [grant] }
  - id: CUSTOM-GRANTOR
    risk_level: low
    message: "Granted by another role."
    triggers:
      privilege.as_principal:
        exists: true
"#;
    let raised = |dialect: DialectRef, sql: &str| -> Vec<String> {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            custom_rules: Some(
                build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                    .expect("corpus builds")
                    .into(),
            ),
            ..Default::default()
        };
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    use lexega_core::dialect::redshift;
    assert_eq!(
        raised(
            redshift(),
            "ALTER TABLE prod.orders APPEND FROM stage.orders;"
        ),
        ["CUSTOM-APPEND-FROM"]
    );
    assert!(raised(
        redshift(),
        "ALTER TABLE prod.orders APPEND FROM stage.other;"
    )
    .is_empty());
    assert_eq!(
        raised(postgres(), "GRANT analyst TO bob WITH ADMIN OPTION;"),
        ["CUSTOM-ADMIN"]
    );
    assert_eq!(
        raised(redshift(), "GRANT ROLE analyst TO bob WITH ADMIN OPTION;"),
        ["CUSTOM-ADMIN"]
    );
    assert_eq!(
        raised(
            postgres(),
            "GRANT analyst TO bob WITH INHERIT FALSE, SET TRUE GRANTED BY admin_role;"
        ),
        ["CUSTOM-GRANTOR", "CUSTOM-NO-INHERIT"]
    );
    assert_eq!(
        raised(
            postgres(),
            "REVOKE ADMIN OPTION FOR analyst FROM bob GRANTED BY admin_role;"
        ),
        ["CUSTOM-ADMIN-REVOKED", "CUSTOM-GRANTOR"]
    );
    assert_eq!(
        raised(redshift(), "REVOKE ADMIN OPTION FOR ROLE analyst FROM bob;"),
        ["CUSTOM-ADMIN-REVOKED"]
    );
    assert_eq!(
        raised(postgres(), "REVOKE GRANT OPTION FOR SELECT ON t FROM bob;"),
        ["CUSTOM-GRANT-REVOKED"]
    );
    assert!(raised(postgres(), "REVOKE analyst FROM bob;").is_empty());
}

// A rule can name what a `CREATE TABLE` declares: its comment, location,
// clustering and partition keys, and each column with its type, mask and
// comment.
#[test]
fn a_rule_can_name_what_a_create_table_declares() {
    const RULES: &str = r#"
rules:
  - id: CUSTOM-NO-COMMENT
    risk_level: low
    message: "Table without a comment."
    triggers:
      all_of:
        - kind: create_table
        - ddl.table.comment: { exists: false }
  - id: CUSTOM-BUCKET-ROOT
    risk_level: medium
    message: "Table over a whole bucket."
    triggers:
      ddl.table.location.path_depth: 0
  - id: CUSTOM-EMAIL-UNMASKED
    risk_level: high
    message: "email column without a mask."
    triggers:
      ddl.table.columns:
        exists:
          all_of:
            - name.normalized: email
            - mask: { exists: false }
  - id: CUSTOM-PARTITIONED-BY-DT
    risk_level: info
    message: "Partitioned by dt."
    triggers:
      ddl.table.partition_by:
        contains: dt
  - id: CUSTOM-CLUSTERED
    risk_level: info
    message: "Clustered."
    triggers:
      ddl.table.cluster_by: { count: { gte: 1 } }
"#;
    let raised = |dialect: DialectRef, sql: &str| -> Vec<String> {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            custom_rules: Some(
                build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                    .expect("corpus builds")
                    .into(),
            ),
            ..Default::default()
        };
        let mut ids: Vec<String> = analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect();
        ids.sort();
        ids
    };
    use lexega_core::dialect::{bigquery, databricks};
    assert_eq!(
        raised(
            databricks(),
            "CREATE TABLE t (id INT, email STRING) PARTITIONED BY (dt) CLUSTER BY (id) LOCATION 's3://bucket/';"
        ),
        [
            "CUSTOM-BUCKET-ROOT",
            "CUSTOM-CLUSTERED",
            "CUSTOM-EMAIL-UNMASKED",
            "CUSTOM-NO-COMMENT",
            "CUSTOM-PARTITIONED-BY-DT"
        ]
    );
    assert!(raised(
        databricks(),
        "CREATE TABLE t (id INT COMMENT 'key', email STRING MASK m) LOCATION 's3://bucket/raw/t' COMMENT 'Orders';"
    )
    .is_empty());
    // BigQuery's keys written without parentheses.
    assert_eq!(
        raised(
            bigquery(),
            "CREATE TABLE d.t (ts TIMESTAMP, a STRING) PARTITION BY DATE(ts) CLUSTER BY a OPTIONS (description = 'x');"
        ),
        // A BigQuery table's description is its comment.
        ["CUSTOM-CLUSTERED"]
    );
}

// A rule can name a catalog's retention of dropped objects, a schema's
// managed location set by ALTER, a storage credential dropped with FORCE or
// IF EXISTS, a volume restored, and a catalog USE names with a string.
#[test]
fn a_rule_can_name_databricks_catalog_schema_and_credential_settings() {
    const RULES: &str = r#"
rules:
  - id: CUSTOM-RETAIN-SHORT
    risk_level: medium
    message: "Short retention."
    triggers:
      ddl.catalog.retain_dropped_days: { lt: 7 }
  - id: CUSTOM-SCHEMA-MGLOC
    risk_level: info
    message: "Managed location."
    triggers:
      all_of:
        - kind: alter_schema
        - ddl.schema.managed_location_present: true
  - id: CUSTOM-FORCE
    risk_level: medium
    message: "Dropped whatever depends on it."
    triggers:
      all_of:
        - kind: drop_storage_credential
        - ddl.options.cascade: true
  - id: CUSTOM-IF-EXISTS
    risk_level: info
    message: "If exists."
    triggers:
      all_of:
        - kind: drop_storage_credential
        - ddl.options.if_exists: true
  - id: CUSTOM-UNDROP-VOLUME
    risk_level: info
    message: "Volume restored."
    triggers:
      kind: undrop_volume
  - id: CUSTOM-USE-HIVE
    risk_level: info
    message: "hive_metastore."
    triggers:
      use_stmt.target.normalized: hive_metastore
"#;
    use lexega_core::dialect::databricks;
    let config = AnalysisConfig {
        dialect: Some(databricks()),
        custom_rules: Some(
            build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let raised = |sql: &str| -> Vec<String> {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect()
    };
    for (sql, expected) in [
        (
            "CREATE CATALOG c RETAIN DROPPED FOR 3 DAYS;",
            vec!["CUSTOM-RETAIN-SHORT"],
        ),
        (
            "ALTER CATALOG c RETAIN DROPPED TO 3 DAYS;",
            vec!["CUSTOM-RETAIN-SHORT"],
        ),
        ("CREATE CATALOG c RETAIN DROPPED FOR 30 DAYS;", vec![]),
        (
            "ALTER SCHEMA c.s SET MANAGED LOCATION 's3://b/schemas/s/';",
            vec!["CUSTOM-SCHEMA-MGLOC"],
        ),
        ("ALTER SCHEMA c.s SET MANAGED ACCESS;", vec![]),
        ("DROP STORAGE CREDENTIAL cred FORCE;", vec!["CUSTOM-FORCE"]),
        (
            "DROP STORAGE CREDENTIAL IF EXISTS cred;",
            vec!["CUSTOM-IF-EXISTS"],
        ),
        (
            "UNDROP VOLUME WITH ID '6ca7be55-8f58-47a7-85ee-7a59082fd17a';",
            vec!["CUSTOM-UNDROP-VOLUME"],
        ),
    ] {
        assert_eq!(raised(sql), expected, "{sql}");
    }
    // A catalog named with a string is the catalog of that name.
    assert_eq!(raised("USE CATALOG 'hive_metastore';"), ["CUSTOM-USE-HIVE"]);
    assert_eq!(raised("USE CATALOG hive_metastore;"), ["CUSTOM-USE-HIVE"]);
}

#[test]
fn create_or_alter_secure_routines_and_schema_retention_are_in_the_facts() {
    const RULES: &str = r#"
version: 1
rules:
  - id: CUSTOM-OR-ALTER
    risk_level: info
    message: "Changed in place."
    triggers:
      ddl.options.or_alter: true
  - id: CUSTOM-TABLE-OR-ALTER
    risk_level: info
    message: "Table changed in place."
    triggers:
      all_of:
        - kind: create_table
        - ddl.options.or_alter: true
  - id: CUSTOM-SECURE-FUNCTION
    risk_level: info
    message: "Secure function."
    triggers:
      ddl.function.secure: true
  - id: CUSTOM-SECURE-PROCEDURE
    risk_level: info
    message: "Secure procedure."
    triggers:
      ddl.procedure.secure: true
  - id: CUSTOM-TEMP-ROUTINE
    risk_level: info
    message: "Temporary routine."
    triggers:
      all_of:
        - kind:
            in: [create_function, create_procedure]
        - ddl.options.temporary: true
  - id: CUSTOM-SCHEMA-NO-TIME-TRAVEL
    risk_level: info
    message: "Schema created without Time Travel."
    triggers:
      all_of:
        - kind: create_schema
        - ddl.schema.data_retention_days:
            eq: 0
"#;
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        custom_rules: Some(
            build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let raised = |sql: &str| -> Vec<String> {
        let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        report
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect()
    };
    for sql in [
        "CREATE OR ALTER SCHEMA s2 DATA_RETENTION_TIME_IN_DAYS = 5;",
        "CREATE OR ALTER DATABASE d1 COMMENT = 'x';",
        "CREATE OR ALTER WAREHOUSE w1 WAREHOUSE_SIZE = XSMALL;",
        "CREATE OR ALTER ROLE r1 COMMENT = 'x';",
        "CREATE OR ALTER DATABASE ROLE d1.r1;",
        "CREATE OR ALTER STAGE st1 COMMENT = 'x';",
        "CREATE OR ALTER FILE FORMAT ff1 TYPE = CSV;",
        "CREATE OR ALTER MASKING POLICY mp AS (v STRING) RETURNS STRING -> v;",
        "CREATE OR ALTER ROW ACCESS POLICY rap AS (r STRING) RETURNS BOOLEAN -> TRUE;",
        "CREATE OR ALTER NETWORK POLICY np ALLOWED_IP_LIST = ('1.1.1.1');",
        "CREATE OR ALTER PASSWORD POLICY pp PASSWORD_MIN_LENGTH = 12;",
        "CREATE OR ALTER SESSION POLICY sp SESSION_IDLE_TIMEOUT_MINS = 30;",
        "CREATE OR ALTER NETWORK RULE nr MODE = EGRESS TYPE = HOST_PORT VALUE_LIST = ('a.com');",
        "CREATE OR ALTER TAG t1 COMMENT = 'x';",
        "CREATE OR ALTER SECRET s TYPE = GENERIC_STRING SECRET_STRING = 'x';",
        "CREATE OR ALTER SHARE sh COMMENT = 'x';",
        "CREATE OR ALTER EXTERNAL ACCESS INTEGRATION eai ALLOWED_NETWORK_RULES = (nr) ENABLED = TRUE;",
        "CREATE OR ALTER STREAMLIT app ROOT_LOCATION = '@st/app' MAIN_FILE = 'a.py';",
        "CREATE OR ALTER VIEW v AS SELECT 1 AS a;",
        "CREATE OR ALTER NOTEBOOK nb;",
        "CREATE OR ALTER EXTERNAL FUNCTION ef(a INT) RETURNS INT API_INTEGRATION = ai AS 'https://x';",
        "CREATE OR ALTER DATA METRIC FUNCTION dmf(arg_t TABLE(c INT)) RETURNS NUMBER AS 'SELECT 1';",
    ] {
        assert_eq!(raised(sql), ["CUSTOM-OR-ALTER"], "{sql}");
    }
    assert_eq!(
        raised("CREATE OR ALTER TABLE t (a INT);"),
        ["CUSTOM-OR-ALTER", "CUSTOM-TABLE-OR-ALTER"]
    );
    assert_eq!(
        raised("CREATE OR REPLACE TABLE t (a INT);"),
        Vec::<String>::new()
    );
    assert_eq!(
        raised("CREATE OR ALTER SECURE FUNCTION f(a NUMBER) RETURNS NUMBER AS 'a';"),
        ["CUSTOM-OR-ALTER", "CUSTOM-SECURE-FUNCTION"]
    );
    assert_eq!(
        raised("CREATE OR REPLACE TEMPORARY SECURE FUNCTION g() RETURNS INT AS '1';"),
        ["CUSTOM-SECURE-FUNCTION", "CUSTOM-TEMP-ROUTINE"]
    );
    assert_eq!(
        raised("CREATE SECURE PROCEDURE p() RETURNS INT LANGUAGE SQL AS 'BEGIN RETURN 1; END';"),
        ["CUSTOM-SECURE-PROCEDURE"]
    );
    assert_eq!(
        raised("CREATE TEMPORARY PROCEDURE p() RETURNS INT LANGUAGE SQL AS 'BEGIN RETURN 1; END';"),
        ["CUSTOM-TEMP-ROUTINE"]
    );
    assert_eq!(
        raised("CREATE FUNCTION f(a NUMBER) RETURNS NUMBER AS 'a';"),
        Vec::<String>::new()
    );
    assert_eq!(
        raised("CREATE SCHEMA s WITH MANAGED ACCESS DATA_RETENTION_TIME_IN_DAYS = 0;"),
        ["CUSTOM-SCHEMA-NO-TIME-TRAVEL"]
    );
    assert_eq!(
        raised("CREATE SCHEMA s DATA_RETENTION_TIME_IN_DAYS = 0 WITH MANAGED ACCESS;"),
        ["CUSTOM-SCHEMA-NO-TIME-TRAVEL"]
    );
    assert_eq!(
        raised("CREATE SCHEMA s DATA_RETENTION_TIME_IN_DAYS = 1;"),
        Vec::<String>::new()
    );
}

#[test]
fn each_or_clause_is_kept_as_written() {
    use lexega_core::dialect::databricks;
    const RULES: &str = r#"
version: 1
rules:
  - id: CUSTOM-OR-REPLACE
    risk_level: info
    message: "Replaced."
    triggers:
      ddl.options.or_replace: true
  - id: CUSTOM-OR-ALTER
    risk_level: info
    message: "Changed in place."
    triggers:
      ddl.options.or_alter: true
  - id: CUSTOM-VIEW-OR-REFRESH
    risk_level: info
    message: "Pipeline view defined again."
    triggers:
      all_of:
        - kind: create_materialized_view
        - ddl.options.or_refresh: true
  - id: CUSTOM-FLOW-OR-REFRESH
    risk_level: info
    message: "Flow defined again."
    triggers:
      all_of:
        - kind: create_flow
        - ddl.options.or_refresh: true
  - id: CUSTOM-DB-NO-TIME-TRAVEL
    risk_level: info
    message: "Database created without Time Travel."
    triggers:
      all_of:
        - kind: create_database
        - ddl.database.properties.data_retention_days:
            eq: 0
"#;
    let raised = |sql: &str, dialect: DialectRef| -> Vec<String> {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            custom_rules: Some(
                build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                    .expect("corpus builds")
                    .into(),
            ),
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        report
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect()
    };
    assert_eq!(
        raised(
            "CREATE OR REFRESH MATERIALIZED VIEW mv AS SELECT 1 AS a;",
            databricks()
        ),
        ["CUSTOM-VIEW-OR-REFRESH"]
    );
    assert_eq!(
        raised(
            "CREATE OR REFRESH FLOW f AS INSERT INTO t BY NAME SELECT * FROM s;",
            databricks()
        ),
        ["CUSTOM-FLOW-OR-REFRESH"]
    );
    // OR ALTER keeps the data source; OR REPLACE drops it first.
    assert_eq!(
        raised(
            "CREATE OR ALTER EXTERNAL DATA SOURCE eds WITH (LOCATION = 'hdfs://nn:8020');",
            mssql()
        ),
        ["CUSTOM-OR-ALTER"]
    );
    assert_eq!(
        raised(
            "CREATE OR REPLACE EXTERNAL DATA SOURCE eds WITH (LOCATION = 'hdfs://nn:8020');",
            mssql()
        ),
        ["CUSTOM-OR-REPLACE"]
    );
    assert_eq!(
        raised(
            "CREATE DATABASE d DATA_RETENTION_TIME_IN_DAYS = 0;",
            snowflake()
        ),
        ["CUSTOM-DB-NO-TIME-TRAVEL"]
    );
    assert_eq!(
        raised(
            "CREATE DATABASE d DATA_RETENTION_TIME_IN_DAYS = 7;",
            snowflake()
        ),
        Vec::<String>::new()
    );
    // Modifiers before the object word may come in either order.
    assert_eq!(
        raised(
            "CREATE OR REPLACE TEMPORARY SECURE FUNCTION f() RETURNS INT AS '1';",
            snowflake()
        ),
        ["CUSTOM-OR-REPLACE"]
    );
    assert_eq!(
        raised(
            "CREATE OR REPLACE SECURE MATERIALIZED VIEW v AS SELECT 1 AS a;",
            snowflake()
        ),
        ["CUSTOM-OR-REPLACE"]
    );
}

// A statement whose grammar has no `OR` form is not read with one.
#[test]
fn an_or_clause_a_statement_does_not_take_is_not_dropped() {
    use lexega_core::dialect::{bigquery, databricks};
    for (sql, dialect) in [
        (
            "CREATE OR REPLACE SNAPSHOT TABLE s.snap CLONE s.t;",
            bigquery(),
        ),
        ("CREATE OR REPLACE CATALOG c;", databricks()),
        (
            "CREATE OR REPLACE TYPE mood AS ENUM ('sad', 'ok');",
            postgres(),
        ),
    ] {
        let report = analyze_risk_with_policy_config(
            sql,
            &AnalysisConfig {
                dialect: Some(dialect),
                ..Default::default()
            },
        )
        .expect("analyzes");
        assert_eq!(report.summary.statements_skipped, 1, "{sql}");
    }
}

// An alias's column list names the source's columns by position: `s.a` is
// the first column of `t`, read as `$1` reads it, and a name the list does
// not give is the column of that name.
#[test]
fn an_alias_column_list_reads_the_columns_at_its_positions() {
    use lexega_core::dialect::databricks;
    let referenced = |sql: &str, dialect: DialectRef| -> Vec<String> {
        let records = records(sql, dialect);
        let [facts] = records.as_slice() else {
            panic!("{sql}: {} records", records.len());
        };
        let mut names: Vec<String> = facts
            .query
            .as_ref()
            .map(|query| {
                query
                    .references_column
                    .iter()
                    .map(|event| {
                        let table = event
                            .column
                            .table
                            .as_ref()
                            .map_or("?", |t| t.name.raw.as_str());
                        format!("{table}.{}", event.column.name.raw)
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    };
    for dialect in [snowflake(), postgres(), databricks()] {
        assert_eq!(
            referenced(
                "SELECT s.a, s.b, s.c FROM t AS s(a, b) WHERE s.a > 1",
                dialect.clone()
            ),
            ["t.$1", "t.$2", "t.c"]
        );
        // The same column, by its name and by its position.
        assert_eq!(
            referenced("SELECT s.a, $1 FROM t AS s(a, b)", dialect.clone()),
            ["t.$1"]
        );
        assert_eq!(
            referenced("SELECT a FROM t s(a) JOIN u ON a = u.id", dialect),
            ["t.$1", "u.id"]
        );
    }
    // A CTE's columns renamed by the alias.
    assert_eq!(
        referenced(
            "WITH c AS (SELECT x, y FROM src) SELECT d.p FROM c AS d(p, q)",
            snowflake()
        ),
        ["src.x", "src.y"]
    );
    // T-SQL reads a parenthesised list after an alias as table hints.
    let records = records("SELECT s.a FROM t s (NOLOCK)", mssql());
    assert_eq!(records.len(), 1);
}

/// The columns `sql`'s one statement references, as `table.column`, sorted,
/// each as often as it is referenced.
fn referenced_columns(sql: &str, dialect: DialectRef) -> Vec<String> {
    let records = records(sql, dialect);
    let [facts] = records.as_slice() else {
        panic!("{sql}: {} records", records.len());
    };
    let mut names: Vec<String> = facts
        .query
        .iter()
        .flat_map(|query| &query.references_column)
        .map(|event| {
            let table = event
                .column
                .table
                .as_ref()
                .map_or("?", |t| t.name.raw.as_str());
            format!("{table}.{}", event.column.name.raw)
        })
        .collect();
    names.sort();
    names
}

// A table the script makes declares its columns in their order: a position
// over it is the column declared there, by name, in every form.
#[test]
fn a_position_over_a_table_the_script_makes_is_the_column_declared_there() {
    for read in [
        "SELECT $2 FROM t;",
        "SELECT c.p FROM t AS c (n, p);",
        "SELECT d.p FROM (SELECT * FROM t) AS d (n, p);",
        "WITH c (n, p) AS (SELECT * FROM t) SELECT p FROM c;",
        "WITH c AS (SELECT * FROM t) SELECT x.$2 FROM c x;",
        "SELECT x.$2 FROM (SELECT * FROM t) x;",
    ] {
        let sql = format!("CREATE TABLE t (name TEXT, password TEXT);\n{read}");
        let records = records(&sql, snowflake());
        let [_, facts] = records.as_slice() else {
            panic!("{sql}: {} records", records.len());
        };
        let referenced: Vec<String> = facts
            .query
            .iter()
            .flat_map(|query| &query.references_column)
            .map(|event| event.column.name.raw.to_ascii_lowercase())
            .collect();
        match lexega_core::api::reads_paths() {
            true => {
                assert!(
                    referenced.contains(&"password".to_string()),
                    "{sql}: {referenced:?}"
                );
                assert!(
                    !referenced.iter().any(|name| name.starts_with('$')),
                    "{sql}: {referenced:?}"
                );
            }
            // Read in plain order, the table's columns are not known: the
            // second column stays a position.
            false => {
                assert!(
                    referenced.contains(&"$2".to_string()),
                    "{sql}: {referenced:?}"
                );
                assert!(
                    referenced.iter().all(|name| name.starts_with('$')),
                    "{sql}: {referenced:?}"
                );
            }
        }
    }
}

// A table the script alters keeps its columns in the order the statements
// give them: a column added or moved goes where its placement says, and `$2`
// reads the column there. Placed after a column the table is not known to
// have, or a column it is not known to have moved, its order is not known
// and `$2` reads no name.
#[test]
fn a_position_over_a_table_the_script_alters_follows_each_placement() {
    use lexega_core::dialect::databricks;
    for (dialect, alter, expected) in [
        (
            snowflake(),
            "ALTER TABLE t ADD COLUMN memo INT FIRST;",
            "id",
        ),
        (
            snowflake(),
            "ALTER TABLE t ADD COLUMN memo INT AFTER id;",
            "memo",
        ),
        (snowflake(), "ALTER TABLE t ADD COLUMN memo INT;", "email"),
        (
            snowflake(),
            "ALTER TABLE t ADD COLUMN memo INT AFTER missing;",
            "$2",
        ),
        (
            mysql(),
            "ALTER TABLE t ADD COLUMN memo INT FIRST, ADD COLUMN extra INT AFTER memo;",
            "extra",
        ),
        (mysql(), "ALTER TABLE t ADD memo INT AFTER email;", "email"),
        (
            databricks(),
            "ALTER TABLE t ADD COLUMNS (memo INT FIRST, extra INT AFTER id);",
            "id",
        ),
        (
            databricks(),
            "ALTER TABLE t ADD COLUMNS (memo INT, extra INT AFTER missing);",
            "$2",
        ),
        (
            mysql(),
            "ALTER TABLE t MODIFY COLUMN note VARCHAR(9) FIRST;",
            "id",
        ),
        (
            mysql(),
            "ALTER TABLE t MODIFY note VARCHAR(9) AFTER id;",
            "note",
        ),
        (
            mysql(),
            "ALTER TABLE t CHANGE COLUMN note memo VARCHAR(9) AFTER id;",
            "memo",
        ),
        (
            mysql(),
            "ALTER TABLE t CHANGE id ident INT AFTER email;",
            "ident",
        ),
        (
            mysql(),
            "ALTER TABLE t MODIFY note VARCHAR(9) AFTER missing;",
            "$2",
        ),
        (mysql(), "ALTER TABLE t MODIFY missing INT FIRST;", "$2"),
        (databricks(), "ALTER TABLE t ALTER COLUMN note FIRST;", "id"),
        (
            databricks(),
            "ALTER TABLE t ALTER COLUMN id AFTER note;",
            "note",
        ),
        (
            databricks(),
            "ALTER TABLE t CHANGE COLUMN note AFTER id;",
            "note",
        ),
        (
            databricks(),
            "ALTER TABLE t ALTER COLUMN note AFTER missing;",
            "$2",
        ),
    ] {
        let sql = format!(
            "CREATE TABLE t (id INT, email VARCHAR(9), note VARCHAR(9));\n{alter}\nSELECT $2 FROM t;"
        );
        let records = records(&sql, dialect);
        let [_, _, facts] = records.as_slice() else {
            panic!("{sql}: {} records", records.len());
        };
        let referenced: Vec<String> = facts
            .query
            .iter()
            .flat_map(|query| &query.references_column)
            .map(|event| event.column.name.raw.to_ascii_lowercase())
            .collect();
        // Read in plain order, neither the table's columns nor where the
        // `ALTER` places one are known: the position stays as written.
        let expected = match lexega_core::api::reads_paths() {
            true => expected,
            false => "$2",
        };
        assert_eq!(referenced, [expected], "{sql}");
    }
}

// A column named `$1` and the first column of a source are two columns,
// each referenced under its table: the name as written, the position as
// `$n`.
#[test]
fn a_column_named_like_a_position_is_no_position() {
    assert_eq!(
        referenced_columns("SELECT \"$1\", $1 FROM t", snowflake()),
        ["t.\"$1\"", "t.$1"]
    );
    assert_eq!(
        referenced_columns("SELECT $1, t.$1 FROM t", snowflake()),
        ["t.$1"]
    );
    assert_eq!(
        referenced_columns("SELECT s.a, s.\"$1\" FROM t AS s(a)", postgres()),
        ["t.\"$1\"", "t.$1"]
    );
}

// A position read through a reference is the column of the table under the
// body at that position, as a direct read of it is: through a CTE, a
// derived table, an alias list, a declared list and nested references.
#[test]
fn a_position_read_through_a_reference_is_the_tables_column_there() {
    for sql in [
        "WITH c AS (SELECT * FROM people) SELECT x.$1 FROM c x",
        "SELECT x.$1 FROM (SELECT * FROM people) x",
        "WITH c AS (SELECT * FROM people) SELECT x.p FROM c AS x(p)",
        "SELECT d.p FROM (SELECT * FROM people) AS d(p)",
        "WITH c(p) AS (SELECT * FROM people) SELECT p FROM c",
        "WITH a AS (SELECT * FROM people), b AS (SELECT * FROM a) SELECT x.$1 FROM b x",
        "SELECT y.$1 FROM (SELECT * FROM (SELECT * FROM people) x) y",
    ] {
        assert_eq!(referenced_columns(sql, snowflake()), ["people.$1"], "{sql}");
    }
    // Past the items before the star, less those items.
    assert_eq!(
        referenced_columns(
            "WITH c AS (SELECT id, * FROM people) SELECT x.$1, x.$3 FROM c x",
            snowflake()
        ),
        ["people.$2", "people.id"]
    );
    // A position after a star of unknown width is not known: no column of
    // the table is said to be it.
    assert_eq!(
        referenced_columns(
            "WITH c AS (SELECT *, 1 AS one FROM people) SELECT x.$1 FROM c x",
            snowflake()
        ),
        Vec::<String>::new()
    );
}

/// A catalog of `ANALYTICS.PUBLIC.ORDERS (ID, USER_ID -> USERS.ID)` and
/// `ANALYTICS.PUBLIC.USERS (ID, "$1")`, listing each table's columns in
/// their order where `in_order`.
fn positions_catalog(in_order: bool) -> lexega_core::CatalogIndex {
    let snapshot: lexega_core::catalog::CatalogSnapshot =
        serde_json::from_value(serde_json::json!({
            "schema_version": lexega_core::catalog::CATALOG_SCHEMA_VERSION,
            "databases": [{ "name": "ANALYTICS", "schemas": [{ "name": "PUBLIC", "tables": [
                {
                    "name": "ORDERS",
                    "columns_in_order": in_order,
                    "columns": ["ID", "USER_ID"],
                    "constraints": [{
                        "kind": "ForeignKey",
                        "columns": ["USER_ID"],
                        "ref_table": {
                            "database": "ANALYTICS",
                            "schema": "PUBLIC",
                            "name": "USERS"
                        },
                        "ref_columns": ["ID"]
                    }]
                },
                { "name": "USERS", "columns_in_order": in_order, "columns": ["ID", "$1"] }
            ]}]}]
        }))
        .expect("snapshot parses");
    lexega_core::CatalogIndex::from_snapshot(snapshot).expect("valid catalog")
}

/// The facts of `sql`'s one statement, analyzed with `catalog`.
fn record_with(sql: &str, catalog: &lexega_core::CatalogIndex) -> StatementFacts {
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        trace_mode: true,
        ..Default::default()
    };
    let report =
        lexega_core::api::analyze_risk_with_policy_config_and_catalog_index(sql, &config, catalog)
            .expect("analyzes");
    let mut records: Vec<StatementFacts> = report
        .statement_traces
        .into_iter()
        .filter_map(|trace| trace.facts.map(|facts| *facts))
        .collect();
    assert_eq!(records.len(), 1, "{sql}");
    records.remove(0)
}

// A column the catalog names `$1` and the table's first column are two
// columns: the name is the catalog's column, in the catalog; the position
// is any of the table's, in the catalog where the table has a column
// there; a by-name lookup of the one never finds the other.
#[test]
fn a_catalog_column_named_like_a_position_is_no_position() {
    let catalog = positions_catalog(false);
    let facts = record_with("SELECT \"$1\", $1 FROM analytics.public.users", &catalog);
    let mut referenced: Vec<(String, Option<bool>)> = facts
        .query
        .iter()
        .flat_map(|query| &query.references_column)
        .map(|event| (event.column.name.raw.clone(), event.in_catalog))
        .collect();
    referenced.sort();
    assert_eq!(
        referenced,
        [
            ("\"$1\"".to_string(), Some(true)),
            ("$1".to_string(), Some(true))
        ]
    );
    // A position past the table's columns is in no column of it; the
    // column named `$1` still is.
    let facts = record_with("SELECT \"$1\", $3 FROM analytics.public.users", &catalog);
    let mut referenced: Vec<(String, Option<bool>)> = facts
        .query
        .iter()
        .flat_map(|query| &query.references_column)
        .map(|event| (event.column.name.raw.clone(), event.in_catalog))
        .collect();
    referenced.sort();
    assert_eq!(
        referenced,
        [
            ("\"$1\"".to_string(), Some(true)),
            ("$3".to_string(), Some(false))
        ]
    );
}

// A join on a position of a table whose catalog does not say the order
// may be on the foreign key's column or not: whether it follows the key is
// not known. Where the catalog says the order, the position is the
// declared column.
#[test]
fn a_join_on_a_position_no_order_fixes_follows_no_known_foreign_key() {
    let fk = |sql: &str, in_order: bool| {
        let facts = record_with(sql, &positions_catalog(in_order));
        let query = facts.query.expect("a query");
        let joins: Vec<_> = query.scopes.iter().flat_map(|scope| &scope.joins).collect();
        let [join] = joins.as_slice() else {
            panic!("{sql}: expected one join, got {joins:#?}");
        };
        let [pair] = join.on_columns.as_slice() else {
            panic!(
                "{sql}: expected one column pair, got {:#?}",
                join.on_columns
            );
        };
        pair.fk_relationship
    };
    use lexega_core::facts::query::FkRelationshipStatus;
    const BY_POSITION: &str = "SELECT o.id FROM analytics.public.orders o \
         JOIN analytics.public.users u ON o.$2 = u.id";
    assert_eq!(fk(BY_POSITION, false), FkRelationshipStatus::Unknown);
    assert_eq!(fk(BY_POSITION, true), FkRelationshipStatus::Matches);
    let by_name = "SELECT o.id FROM analytics.public.orders o \
         JOIN analytics.public.users u ON o.user_id = u.id";
    assert_eq!(fk(by_name, false), FkRelationshipStatus::Matches);
    let other = "SELECT o.id FROM analytics.public.orders o \
         JOIN analytics.public.users u ON o.id = u.id";
    assert_eq!(fk(other, false), FkRelationshipStatus::Diverges);
}

// A Snowflake role grant's tail: the grant option, when the grant of a
// role to a user ends, and whether that end replaces an earlier one.
#[test]
fn a_role_grant_keeps_its_grant_option_and_its_end() {
    use lexega_core::dialect::redshift;
    const RULES: &str = r#"
version: 1
rules:
  - id: CUSTOM-TEMPORARY-GRANT
    risk_level: info
    message: "Temporary role grant."
    triggers:
      privilege.expiration: { exists: true }
  - id: CUSTOM-LONG-GRANT
    risk_level: info
    message: "Role granted for more than a day."
    triggers:
      privilege.expiration.hours:
        gt: 24
  - id: CUSTOM-GRANT-UNTIL
    risk_level: info
    message: "Role granted until a time."
    triggers:
      privilege.expiration.kind: until
  - id: CUSTOM-RESET
    risk_level: info
    message: "Grant end reset."
    triggers:
      privilege.reset_expiration: true
"#;
    // The custom rules' findings, and the built-in grant-option rules'.
    let raised = |sql: &str, dialect: DialectRef| -> Vec<String> {
        let custom = AnalysisConfig {
            dialect: Some(dialect.clone()),
            custom_rules: Some(
                build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                    .expect("corpus builds")
                    .into(),
            ),
            ..Default::default()
        };
        let builtin = AnalysisConfig {
            dialect: Some(dialect),
            ..Default::default()
        };
        let mut ids: Vec<String> = Vec::new();
        for config in [custom, builtin] {
            let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
            assert_eq!(report.summary.statements_skipped, 0, "{sql}");
            ids.extend(
                report
                    .entries()
                    .filter_map(|m| m.rule_id().map(str::to_string))
                    .filter(|id| id.starts_with("CUSTOM-") || id.starts_with("GRT-WITH-")),
            );
        }
        ids.sort();
        ids.dedup();
        ids
    };
    for (sql, expected) in [
        (
            "GRANT ROLE analyst TO ROLE data_steward WITH GRANT OPTION;",
            vec!["GRT-WITH-OPT"],
        ),
        (
            "GRANT ROLE oncall TO USER alice FOR INTERVAL '24 HOURS';",
            vec!["CUSTOM-TEMPORARY-GRANT"],
        ),
        (
            "GRANT ROLE analyst TO USER alice UNTIL '2027-08-01T17:00:00Z';",
            vec!["CUSTOM-GRANT-UNTIL", "CUSTOM-TEMPORARY-GRANT"],
        ),
        (
            "GRANT ROLE analyst TO USER alice FOR INTERVAL '48 HOURS' RESET EXPIRATION;",
            vec![
                "CUSTOM-LONG-GRANT",
                "CUSTOM-RESET",
                "CUSTOM-TEMPORARY-GRANT",
            ],
        ),
        (
            "GRANT DATABASE ROLE d.r TO ROLE analyst WITH GRANT OPTION;",
            vec!["GRT-WITH-OPT"],
        ),
        ("GRANT ROLE analyst TO USER alice;", vec![]),
    ] {
        assert_eq!(raised(sql, snowflake()), expected, "{sql}");
    }
    assert_eq!(
        raised(
            "GRANT ROLE sample_role1 TO sample_user1 WITH ADMIN OPTION;",
            redshift()
        ),
        ["GRT-WITH-ADMIN-OPT"]
    );
}

// A Snowflake object's CREATE names the object's kind, as a grant on it does.
#[test]
fn a_snowflake_object_statement_names_its_kind() {
    use lexega_core::facts::ObjectKind;
    for (sql, kind) in [
        ("CREATE NOTEBOOK d.s.nb", ObjectKind::Notebook),
        (
            "CREATE STREAMLIT app ROOT_LOCATION = '@st/app' MAIN_FILE = 'a.py'",
            ObjectKind::Streamlit,
        ),
        (
            "CREATE COMPUTE POOL p MIN_NODES = 1 MAX_NODES = 2 INSTANCE_FAMILY = CPU_X64_XS",
            ObjectKind::ComputePool,
        ),
        (
            "CREATE GIT REPOSITORY r API_INTEGRATION = gi ORIGIN = 'https://github.com/x/y.git'",
            ObjectKind::GitRepository,
        ),
    ] {
        let records = records(sql, snowflake());
        let [facts] = records.as_slice() else {
            panic!("{sql}: {} records", records.len());
        };
        let ddl = facts.ddl.as_ref().expect("ddl facts");
        assert_eq!(ddl.object_kind, kind, "{sql}");
    }
}

// A COPY INTO <table> with no FROM loads the table's own stage: its target
// and its options are read as a load from a named stage's are.
#[test]
fn a_load_from_the_tables_own_stage_keeps_its_target_and_options() {
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        ..Default::default()
    };
    for (sql, rule) in [
        ("COPY INTO mytable PURGE = TRUE;", "SNW-COPY-PURGE"),
        (
            "COPY INTO mytable FROM @%mytable PURGE = TRUE;",
            "SNW-COPY-PURGE",
        ),
    ] {
        let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
        assert_eq!(report.summary.statements_skipped, 0, "{sql}");
        let ids: Vec<String> = report
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .collect();
        assert!(ids.iter().any(|id| id == rule), "{sql}: {ids:?}");
    }
    let records = records(
        "COPY INTO db.s.mytable FILE_FORMAT = (TYPE = CSV);",
        snowflake(),
    );
    let [facts] = records.as_slice() else {
        panic!("{} records", records.len());
    };
    let target = facts
        .ddl
        .as_ref()
        .and_then(|ddl| ddl.target.as_ref())
        .expect("a target");
    assert_eq!(target.name.name.raw, "mytable");
}

// A catalog integration is its own statement and object kind, with the
// catalog it connects to, its table format, and its nested lists read as
// properties; DROP CATALOG INTEGRATION drops that kind, not a catalog.
#[test]
fn a_catalog_integration_is_read_with_its_nested_lists() {
    use lexega_core::facts::{IntegrationKind, IntegrationVariantFacts, ObjectKind};
    let records = records(
        "CREATE OR REPLACE CATALOG INTEGRATION glue_int CATALOG_SOURCE = GLUE \
         TABLE_FORMAT = ICEBERG CATALOG_NAMESPACE = 'ns' \
         REST_CONFIG = ( CATALOG_API_TYPE = AWS_GLUE CATALOG_NAME = '123456789012' ) \
         REST_AUTHENTICATION = ( TYPE = SIGV4 \
         SIGV4_IAM_ROLE = 'arn:aws:iam::123456789012:role/r' ) ENABLED = TRUE;\
         ALTER CATALOG INTEGRATION glue_int SET REFRESH_INTERVAL_SECONDS = 30;\
         DROP CATALOG INTEGRATION IF EXISTS glue_int;",
        snowflake(),
    );
    let [create, alter, drop] = records.as_slice() else {
        panic!("{} records", records.len());
    };
    assert_eq!(create.kind, StatementKind::CreateCatalogIntegration);
    assert_eq!(alter.kind, StatementKind::AlterCatalogIntegration);
    assert_eq!(drop.kind, StatementKind::DropCatalogIntegration);
    for facts in [create, alter, drop] {
        let integration = facts.integration.as_ref().expect("integration facts");
        assert_eq!(integration.kind, IntegrationKind::Catalog);
        assert_eq!(integration.target.kind, ObjectKind::CatalogIntegration);
        assert_eq!(integration.target.name.name.raw, "glue_int");
    }
    let IntegrationVariantFacts::Catalog(catalog) = &create
        .integration
        .as_ref()
        .expect("integration facts")
        .variant
    else {
        panic!("not a catalog integration");
    };
    assert_eq!(catalog.catalog_source.as_deref(), Some("GLUE"));
    assert_eq!(catalog.table_format.as_deref(), Some("ICEBERG"));
    assert_eq!(catalog.enabled_on_create, Some(true));
    let authentication = catalog
        .set_properties
        .iter()
        .find(|p| p.key.raw == "REST_AUTHENTICATION")
        .expect("REST_AUTHENTICATION");
    assert!(authentication.value_literal.is_none());
    let nested: Vec<&str> = authentication
        .settings
        .iter()
        .map(|p| p.key.raw.as_str())
        .collect();
    assert_eq!(nested, ["TYPE", "SIGV4_IAM_ROLE"]);
}

// A rule governs a catalog integration by a value inside one of its lists.
#[test]
fn a_rule_matches_a_value_inside_a_catalog_integrations_list() {
    let rules = load_v1_rules(
        r#"
rules:
  - id: CUSTOM-VENDED-CREDENTIALS
    risk_level: medium
    message: "A catalog integration takes credentials the catalog vends."
    triggers:
      all_of:
        - kind: create_catalog_integration
        - integration.variant.set_properties:
            exists:
              all_of:
                - key: REST_CONFIG
                - settings:
                    exists:
                      all_of:
                        - key: ACCESS_DELEGATION_MODE
                        - value_normalized: VENDED_CREDENTIALS
"#,
    )
    .expect("custom rules parse");
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        custom_rules: Some(
            build_v1_rule_corpus(rules, false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let fired = |sql: &str| {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .any(|m| m.rule_id() == Some("CUSTOM-VENDED-CREDENTIALS"))
    };
    let create = |mode: &str| {
        format!(
            "CREATE CATALOG INTEGRATION c CATALOG_SOURCE = GLUE TABLE_FORMAT = ICEBERG \
             REST_CONFIG = ( CATALOG_API_TYPE = AWS_GLUE CATALOG_NAME = '123456789012' \
             ACCESS_DELEGATION_MODE = {mode} ) \
             REST_AUTHENTICATION = ( TYPE = SIGV4 SIGV4_IAM_ROLE = 'arn:aws:iam::1:role/r' ) \
             ENABLED = TRUE;"
        )
    };
    assert!(fired(&create("VENDED_CREDENTIALS")));
    assert!(!fired(&create("EXTERNAL_VOLUME_CREDENTIALS")));
}

// A hard-coded OAuth client secret or bearer token in a catalog
// integration's or an API integration's authentication list is
// CRED-APIKEY-LEAK; a dummy value or a reference to a secret is not.
#[test]
fn a_secret_in_an_integrations_authentication_list_is_a_leaked_credential() {
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        ..Default::default()
    };
    let fired = |sql: &str| {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .any(|m| m.rule_id() == Some("CRED-APIKEY-LEAK"))
    };
    let catalog = |auth: &str| {
        format!(
            "CREATE CATALOG INTEGRATION c CATALOG_SOURCE = ICEBERG_REST TABLE_FORMAT = ICEBERG \
             REST_CONFIG = ( CATALOG_URI = 'https://api.example.com/ws' ) \
             REST_AUTHENTICATION = ( {auth} ) ENABLED = TRUE;"
        )
    };
    let api = |secret: &str| {
        format!(
            "CREATE API INTEGRATION a API_PROVIDER = external_mcp \
             API_ALLOWED_PREFIXES = ('https://internal.example.com/mcp') \
             API_USER_AUTHENTICATION = ( TYPE = OAUTH2 OAUTH_CLIENT_ID = 'cid' \
             OAUTH_CLIENT_SECRET = '{secret}' ) ENABLED = TRUE;"
        )
    };
    for sql in [
        catalog("TYPE = OAUTH OAUTH_CLIENT_ID = 'cid' OAUTH_CLIENT_SECRET = 'q8Zr2LmVx0'"),
        catalog("TYPE = BEARER BEARER_TOKEN = 'q8Zr2LmVx0'"),
        "ALTER CATALOG INTEGRATION c SET REST_AUTHENTICATION = ( OAUTH_CLIENT_SECRET = 'q8Zr2LmVx0' );"
            .to_string(),
        api("q8Zr2LmVx0"),
        "ALTER API INTEGRATION a SET API_USER_AUTHENTICATION = \
         ( TYPE = OAUTH2 OAUTH_CLIENT_SECRET = 'q8Zr2LmVx0' );"
            .to_string(),
    ] {
        assert!(fired(&sql), "{sql}");
    }
    for sql in [
        catalog("TYPE = OAUTH OAUTH_CLIENT_ID = 'cid' OAUTH_CLIENT_SECRET = 'REPLACE_ME'"),
        catalog("TYPE = BEARER BEARER_TOKEN = '{{ var(\"token\") }}'"),
        catalog("TYPE = SIGV4 SIGV4_IAM_ROLE = 'arn:aws:iam::1:role/r'"),
        api("CHANGEME"),
        api("<oauth_client_secret>"),
        catalog("TYPE = BEARER BEARER_TOKEN = '<bearer_token>'"),
    ] {
        assert!(!fired(&sql), "{sql}");
    }
}

// An MCP server Snowflake hosts and an external one are their own kinds;
// DESCRIBE, GRANT and DROP name them.
#[test]
fn mcp_servers_are_their_own_kinds() {
    use lexega_core::facts::ObjectKind;
    let records = records(
        "CREATE MCP SERVER m FROM SPECIFICATION $$\n  tools:\n    - name: \"q\"\n      type: \"SYSTEM_EXECUTE_SQL\"\n$$;\
         CREATE EXTERNAL MCP SERVER e WITH DISPLAY_NAME = 'E' URL = 'https://mcp.example.com/v1' API_INTEGRATION = i;\
         DESCRIBE EXTERNAL MCP SERVER e;\
         GRANT USAGE ON EXTERNAL MCP SERVER e TO ROLE r;\
         DROP EXTERNAL MCP SERVER e;\
         DROP MCP SERVER m;",
        snowflake(),
    );
    assert_eq!(
        kinds(&records),
        [
            StatementKind::CreateMcpServer,
            StatementKind::CreateExternalMcpServer,
            StatementKind::Describe,
            StatementKind::Grant,
            StatementKind::DropExternalMcpServer,
            StatementKind::DropMcpServer,
        ]
    );
    let object_kinds: Vec<Option<ObjectKind>> = records
        .iter()
        .map(|facts| {
            facts
                .ddl
                .as_ref()
                .and_then(|ddl| ddl.target.as_ref())
                .or(facts.privilege.as_ref().and_then(|p| p.target.as_ref()))
                .map(|target| target.kind)
        })
        .collect();
    assert_eq!(
        object_kinds,
        [
            Some(ObjectKind::McpServer),
            Some(ObjectKind::ExternalMcpServer),
            Some(ObjectKind::ExternalMcpServer),
            Some(ObjectKind::ExternalMcpServer),
            Some(ObjectKind::ExternalMcpServer),
            Some(ObjectKind::McpServer),
        ]
    );
}

// A rule governs a Databricks policy by the privileges it grants and the
// principals it names, as a grant's, and an `ADD JAR` by the file it loads.
#[test]
fn a_rule_governs_policies_by_their_grants_and_add_by_its_files() {
    let rules = load_v1_rules(
        r#"
rules:
  - id: CUSTOM-POLICY-EXECUTE
    risk_level: high
    message: "A grant policy grants EXECUTE."
    triggers:
      all_of:
        - kind: dbx_create_policy
        - ddl.abac_policy.privileges:
            contains: execute
  - id: CUSTOM-POLICY-PRINCIPAL
    risk_level: low
    message: "A policy names analysts."
    triggers:
      ddl.abac_policy.principals:
        exists:
          name.normalized: analysts
  - id: CUSTOM-ADD-JAR
    risk_level: high
    message: "A JAR is loaded into the session."
    triggers:
      ddl.resources:
        exists:
          kind: jar
"#,
    )
    .expect("custom rules parse");
    let config = AnalysisConfig {
        dialect: Some(lexega_core::dialect::databricks()),
        custom_rules: Some(
            build_v1_rule_corpus(rules, false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let fired = |sql: &str, rule: &str| {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .any(|m| m.rule_id() == Some(rule))
    };
    let grant = "CREATE POLICY g ON SCHEMA s TO `analysts` GRANT EXECUTE FOR FUNCTIONS;";
    assert!(fired(grant, "CUSTOM-POLICY-EXECUTE"));
    assert!(fired(grant, "CUSTOM-POLICY-PRINCIPAL"));
    let filter = "CREATE POLICY p ON SCHEMA s ROW FILTER f TO `others` FOR TABLES;";
    assert!(!fired(filter, "CUSTOM-POLICY-EXECUTE"));
    assert!(!fired(filter, "CUSTOM-POLICY-PRINCIPAL"));
    assert!(fired("ADD JAR '/tmp/a.jar';", "CUSTOM-ADD-JAR"));
    assert!(!fired("ADD FILE '/tmp/a.csv';", "CUSTOM-ADD-JAR"));
}

// A rule governs a Databricks recipient or provider by what its ALTER does.
#[test]
fn a_rule_governs_recipients_and_providers_by_their_actions() {
    let rules = load_v1_rules(
        r#"
rules:
  - id: CUSTOM-SHARE-OWNER
    risk_level: high
    message: "A sharing party changes owner."
    triggers:
      any_of:
        - ddl.recipient.actions:
            exists:
              kind: owner_to
        - ddl.provider.actions:
            exists:
              kind: owner_to
"#,
    )
    .expect("custom rules parse");
    let config = AnalysisConfig {
        dialect: Some(lexega_core::dialect::databricks()),
        custom_rules: Some(
            build_v1_rule_corpus(rules, false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let fired = |sql: &str| {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .any(|m| m.rule_id() == Some("CUSTOM-SHARE-OWNER"))
    };
    assert!(fired("ALTER RECIPIENT r SET OWNER TO `admins`;"));
    assert!(fired("ALTER PROVIDER p OWNER TO `admins`;"));
    assert!(!fired("ALTER RECIPIENT r RENAME TO r2;"));
    assert!(!fired("ALTER PROVIDER p RENAME TO p2;"));
}

// A rule governs an MCP server by the tools its specification lists, by a
// specification it cannot read, and an external server by its URL's host.
#[test]
fn a_rule_governs_mcp_servers_by_their_tools_and_hosts() {
    let rules = load_v1_rules(
        r#"
rules:
  - id: CUSTOM-MCP-SQL
    risk_level: high
    message: "An MCP server lets agents run SQL."
    triggers:
      all_of:
        - kind: create_mcp_server
        - any_of:
            - ddl.mcp_server.tools:
                exists:
                  tool_type: SYSTEM_EXECUTE_SQL
            - ddl.mcp_server.specification_unread: true
  - id: CUSTOM-MCP-HOST
    risk_level: medium
    message: "An external MCP server outside the approved hosts."
    triggers:
      all_of:
        - kind: create_external_mcp_server
        - ddl.external_mcp_server.url.host:
            not_in: [mcp.atlassian.com]
"#,
    )
    .expect("custom rules parse");
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        custom_rules: Some(
            build_v1_rule_corpus(rules, false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let fired = |sql: &str, rule: &str| {
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .any(|m| m.rule_id() == Some(rule))
    };
    let hosted = |tool_type: &str| {
        format!(
            "CREATE MCP SERVER m FROM SPECIFICATION $$\n  tools:\n    - name: \"t\"\n      \
             type: \"{tool_type}\"\n      identifier: \"db.s.obj\"\n$$;"
        )
    };
    assert!(fired(&hosted("SYSTEM_EXECUTE_SQL"), "CUSTOM-MCP-SQL"));
    assert!(fired(&hosted("system_execute_sql"), "CUSTOM-MCP-SQL"));
    assert!(!fired(
        &hosted("CORTEX_SEARCH_SERVICE_QUERY"),
        "CUSTOM-MCP-SQL"
    ));
    assert!(fired(
        "CREATE MCP SERVER m FROM SPECIFICATION $$ : : [ $$;",
        "CUSTOM-MCP-SQL"
    ));
    let external = |url: &str| {
        format!(
            "CREATE EXTERNAL MCP SERVER e WITH DISPLAY_NAME = 'E' URL = '{url}' \
             API_INTEGRATION = i;"
        )
    };
    assert!(fired(
        &external("https://mcp.example.com/v1/mcp"),
        "CUSTOM-MCP-HOST"
    ));
    assert!(!fired(
        &external("https://MCP.Atlassian.com:443/v1/mcp"),
        "CUSTOM-MCP-HOST"
    ));
}

// An organization administrator's ALTER ACCOUNT targets the account it
// names; a rename and a dropped URL are in `ddl.account`.
#[test]
fn an_organization_alter_account_targets_its_account() {
    use lexega_core::facts::ddl::AccountUrl;
    let records = records(
        "ALTER ACCOUNT acct_1 SET IS_ORG_ADMIN = TRUE;\
         ALTER ACCOUNT acct_1 RENAME TO acct_2 SAVE_OLD_URL = FALSE;\
         ALTER ACCOUNT acct_1 DROP OLD URL;\
         ALTER ACCOUNT SET NETWORK_POLICY = mypolicy;",
        snowflake(),
    );
    let targets: Vec<Option<String>> = records
        .iter()
        .map(|facts| {
            facts
                .ddl
                .as_ref()
                .and_then(|ddl| ddl.target.as_ref())
                .map(|target| target.name.name.raw.clone())
        })
        .collect();
    assert_eq!(
        targets,
        [
            Some("acct_1".to_string()),
            Some("acct_1".to_string()),
            Some("acct_1".to_string()),
            None
        ]
    );
    let account = |at: usize| {
        records[at]
            .ddl
            .as_ref()
            .and_then(|ddl| ddl.account.clone())
            .expect("account facts")
    };
    let renamed = account(1);
    assert_eq!(
        renamed.renamed_to.map(|name| name.name.raw),
        Some("acct_2".to_string())
    );
    assert_eq!(renamed.save_old_url, Some(false));
    assert_eq!(account(2).dropped_old_url, Some(AccountUrl::Account));
}

// A rule governs a session policy by its lifespans, its secondary roles
// and its agent scope, a storage integration by the location it makes
// active, and an account by the parameter an organization sets on it.
#[test]
fn a_rule_reads_session_lifespans_active_locations_and_org_parameters() {
    let rules = load_v1_rules(
        r#"
rules:
  - id: CUSTOM-SESSION-LONG
    risk_level: medium
    message: "A session lasts more than a day."
    triggers:
      all_of:
        - kind:
            in: [create_session_policy, alter_session_policy]
        - policy.variant.session_max_lifespan_mins:
            gt: 1440
  - id: CUSTOM-SESSION-ALL-ROLES
    risk_level: medium
    message: "Every secondary role is allowed."
    triggers:
      policy.variant.allowed_secondary_roles:
        exists:
          normalized: ALL
  - id: CUSTOM-AGENT-SCOPE-UNSET
    risk_level: high
    message: "An agent scope is removed."
    triggers:
      policy.variant.unset_fields:
        contains: agent_restricted_session_scope
  - id: CUSTOM-STORAGE-FAILOVER
    risk_level: medium
    message: "A storage integration switches location."
    triggers:
      integration.variant.set_active_location:
        exists: true
  - id: CUSTOM-ORG-ADMIN
    risk_level: high
    message: "An account becomes an organization administrator."
    triggers:
      all_of:
        - kind: alter_account
        - ddl.account.parameters_set:
            exists:
              all_of:
                - key: IS_ORG_ADMIN
                - value_normalized: "TRUE"
"#,
    )
    .expect("custom rules parse");
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        custom_rules: Some(
            build_v1_rule_corpus(rules, false)
                .expect("corpus builds")
                .into(),
        ),
        ..Default::default()
    };
    let fired = |sql: &str| -> Vec<String> {
        let mut ids: Vec<String> = analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect();
        ids.sort();
        ids.dedup();
        ids
    };
    assert_eq!(
        fired("ALTER SESSION POLICY p SET SESSION_MAX_LIFESPAN_MINS = 2880;"),
        ["CUSTOM-SESSION-LONG"]
    );
    assert!(fired("ALTER SESSION POLICY p SET SESSION_MAX_LIFESPAN_MINS = 480;").is_empty());
    assert_eq!(
        fired("CREATE SESSION POLICY p ALLOWED_SECONDARY_ROLES = ('ALL');"),
        ["CUSTOM-SESSION-ALL-ROLES"]
    );
    assert!(fired("CREATE SESSION POLICY p ALLOWED_SECONDARY_ROLES = (analyst);").is_empty());
    assert_eq!(
        fired("ALTER SESSION POLICY p UNSET AGENT_RESTRICTED_SESSION_SCOPE;"),
        ["CUSTOM-AGENT-SCOPE-UNSET"]
    );
    assert_eq!(
        fired("ALTER STORAGE INTEGRATION my_mlsi SET ACTIVE = 'my-s3-us-east-1';"),
        ["CUSTOM-STORAGE-FAILOVER"]
    );
    assert_eq!(
        fired("ALTER ACCOUNT acct_1 SET IS_ORG_ADMIN = TRUE;"),
        ["CUSTOM-ORG-ADMIN"]
    );
    assert!(fired("ALTER ACCOUNT acct_1 SET IS_ORG_ADMIN = FALSE;").is_empty());
}

// Every CLONE names its source in `ddl.options.clone_source`, an object of
// the kind it clones, and the point in time in `ddl.options.at_or_before`.
#[test]
fn a_clone_names_its_source_and_point_in_time() {
    use lexega_core::facts::{ObjectKind, TimeTravelPoint, TimeTravelPosition};
    let records = records(
        "CREATE DYNAMIC TABLE d2 CLONE d1 BEFORE (STATEMENT => '8e5d0ca9');\
         CREATE TABLE t2 CLONE t1 AT (OFFSET => -3600);\
         CREATE DATABASE db2 CLONE db1;\
         CREATE SCHEMA s2 CLONE s1 AT (TIMESTAMP => '2024-01-01');\
         CREATE TASK k2 CLONE k1;\
         CREATE STAGE st2 CLONE st1;\
         CREATE TABLE plain (a INT);",
        snowflake(),
    );
    // Each record's source and point in time.
    type Seen = (
        Option<(ObjectKind, String)>,
        Option<(Option<TimeTravelPosition>, Option<TimeTravelPoint>)>,
    );
    let seen: Vec<Seen> = records
        .iter()
        .map(|facts| {
            let options = &facts.ddl.as_ref().expect("ddl facts").options;
            (
                options
                    .clone_source
                    .as_ref()
                    .map(|source| (source.kind, source.name.name.raw.clone())),
                options
                    .at_or_before
                    .as_ref()
                    .map(|time_travel| (time_travel.position, time_travel.point)),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                Some((ObjectKind::DynamicTable, "d1".to_string())),
                Some((
                    Some(TimeTravelPosition::Before),
                    Some(TimeTravelPoint::Statement)
                ))
            ),
            (
                Some((ObjectKind::Table, "t1".to_string())),
                Some((Some(TimeTravelPosition::At), Some(TimeTravelPoint::Offset)))
            ),
            (Some((ObjectKind::Database, "db1".to_string())), None),
            (
                Some((ObjectKind::Schema, "s1".to_string())),
                Some((
                    Some(TimeTravelPosition::At),
                    Some(TimeTravelPoint::Timestamp)
                ))
            ),
            (Some((ObjectKind::Task, "k1".to_string())), None),
            (Some((ObjectKind::Stage, "st1".to_string())), None),
            (None, None),
        ]
    );
}

// A report masks an integration property's value only where the value is
// a literal it does not show or a credential: a word or a boolean is
// printed as written beside a masked secret.
#[test]
fn an_integration_prints_its_settings_beside_a_masked_secret() {
    use lexega_core::facts::{IntegrationVariantFacts, SettingFacts};
    fn flat(properties: &[SettingFacts], out: &mut Vec<(String, Option<String>)>) {
        for property in properties {
            out.push((
                property.key.raw.clone(),
                property.value_literal.as_deref().map(str::to_string),
            ));
            flat(&property.settings, out);
        }
    }
    let records = records(
        "CREATE SECURITY INTEGRATION si TYPE = SAML2 SAML2_PROVIDER = OKTA \
         SAML2_FORCE_AUTHN = TRUE SAML2_ISSUER = 'https://idp.example.com' \
         OAUTH_CLIENT_SECRET = 'q8Zr2LmVx0' ENABLED = TRUE;\
         CREATE CATALOG INTEGRATION ci CATALOG_SOURCE = ICEBERG_REST TABLE_FORMAT = ICEBERG \
         REST_CONFIG = ( CATALOG_API_TYPE = AWS_GLUE ) \
         REST_AUTHENTICATION = ( TYPE = BEARER BEARER_TOKEN = 'q8Zr2LmVx0' ) ENABLED = TRUE;\
         CREATE API INTEGRATION ai API_PROVIDER = external_mcp \
         API_ALLOWED_PREFIXES = ('https://mcp.example.com') \
         API_USER_AUTHENTICATION = ( TYPE = OAUTH2 OAUTH_CLIENT_ID = 'cid' \
         OAUTH_CLIENT_SECRET = 'q8Zr2LmVx0' ) ENABLED = TRUE;",
        snowflake(),
    );
    let printed: Vec<Vec<(String, Option<String>)>> = records
        .iter()
        .map(|facts| {
            let mut out = Vec::new();
            match &facts
                .integration
                .as_ref()
                .expect("integration facts")
                .variant
            {
                IntegrationVariantFacts::Security(s) => flat(&s.set_properties, &mut out),
                IntegrationVariantFacts::Catalog(c) => flat(&c.set_properties, &mut out),
                IntegrationVariantFacts::Api(a) => flat(&a.user_authentication, &mut out),
                other => panic!("{other:?}"),
            }
            out
        })
        .collect();
    let some = |text: &str| Some(text.to_string());
    let pair = |name: &str, value: Option<String>| (name.to_string(), value);
    let masked = some("****");
    assert_eq!(
        printed[0],
        [
            pair("SAML2_PROVIDER", some("OKTA")),
            pair("SAML2_FORCE_AUTHN", some("TRUE")),
            pair("SAML2_ISSUER", some("https://idp.example.com")),
            pair("OAUTH_CLIENT_SECRET", masked.clone()),
        ]
    );
    assert_eq!(
        printed[1],
        [
            pair("REST_CONFIG", None),
            pair("CATALOG_API_TYPE", some("AWS_GLUE")),
            pair("REST_AUTHENTICATION", None),
            pair("TYPE", some("BEARER")),
            pair("BEARER_TOKEN", masked.clone()),
        ]
    );
    assert_eq!(
        printed[2],
        [
            pair("TYPE", some("OAUTH2")),
            pair("OAUTH_CLIENT_ID", some("cid")),
            pair("OAUTH_CLIENT_SECRET", masked),
        ]
    );
}

// An account parameter, a session policy's agent scope, and a clone's
// point in time hold no secret: each prints as written. A session policy's
// roles are names: printed, quoted or not.
#[test]
fn account_session_and_clone_values_print_as_written() {
    use lexega_core::facts::PolicyVariantFacts;
    let records = records(
        "ALTER ACCOUNT acct_1 SET IS_ORG_ADMIN = TRUE;\
         ALTER ACCOUNT SET SAML_IDENTITY_PROVIDER = '{\"issuer\": \"q8Zr2\"}';\
         CREATE SESSION POLICY p ALLOWED_SECONDARY_ROLES = (analyst, 'Q8ZR2') \
         AGENT_RESTRICTED_SESSION_SCOPE = 'q8Zr2LmVx0';\
         CREATE TABLE t2 CLONE t1 AT (STATEMENT => 'q8Zr2LmVx0');",
        snowflake(),
    );
    let parameter = |at: usize| {
        records[at]
            .ddl
            .as_ref()
            .and_then(|d| d.account.as_ref())
            .expect("account facts")
            .parameters_set[0]
            .value_literal
            .as_deref()
            .map(str::to_string)
    };
    assert_eq!(parameter(0).as_deref(), Some("TRUE"));
    assert_eq!(parameter(1).as_deref(), Some("{\"issuer\": \"q8Zr2\"}"));
    let Some(PolicyVariantFacts::Session(session)) = records[2].policy.as_ref().map(|p| &p.variant)
    else {
        panic!("{:?}", records[2].policy);
    };
    let roles: Vec<&str> = session
        .allowed_secondary_roles
        .iter()
        .flatten()
        .map(|role| role.raw.as_str())
        .collect();
    let json = serde_json::to_value(session).expect("serializes");
    assert_eq!(
        json["allowed_secondary_roles"],
        serde_json::json!([
            {"raw": "analyst", "normalized": "ANALYST"},
            {"raw": "Q8ZR2", "normalized": "Q8ZR2"}
        ]),
        "{roles:?}"
    );
    assert_eq!(json["agent_restricted_session_scope"], "q8Zr2LmVx0");
    let time_travel = records[3]
        .ddl
        .as_ref()
        .and_then(|d| d.options.at_or_before.as_ref())
        .expect("time travel");
    assert_eq!(
        serde_json::to_value(time_travel).expect("serializes")["value_literal"],
        "q8Zr2LmVx0"
    );
}

// A MySQL account's host is part of its name: printed beside a masked
// password, in the facts and in the statement's text.
#[test]
fn a_mysql_accounts_host_prints_beside_a_masked_password() {
    let config = AnalysisConfig {
        dialect: Some(mysql()),
        trace_mode: true,
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(
        "CREATE USER 'ann'@'10.0.%' IDENTIFIED BY 'q8zr2pw';",
        &config,
    )
    .expect("analyzes");
    let json = serde_json::to_string(&report).expect("serializes");
    assert!(!json.contains("q8zr2"), "{json}");
    let trace = &report.statement_traces[0];
    let principal = trace
        .facts
        .as_ref()
        .and_then(|facts| facts.ddl.as_ref()?.principal.as_ref())
        .expect("principal facts");
    assert_eq!(principal.mysql_host.as_deref(), Some("10.0.%"));
    assert!(
        trace.statement_preview.contains("'ann'@'10.0.%'"),
        "{}",
        trace.statement_preview
    );
}

// A column's name written as a string is a name: printed in the facts, as
// the statement writes it, and in the statement's text.
#[test]
fn a_column_name_written_as_a_string_prints() {
    for (dialect, sql, alias) in [
        (
            mysql(),
            "SELECT total AS 'Total Revenue' FROM orders;",
            "'Total Revenue'",
        ),
        (
            mssql(),
            "SELECT COUNT(*) AS 'Order Count' FROM dbo.orders;",
            "'Order Count'",
        ),
        // T-SQL's deprecated alias written first.
        (
            mssql(),
            "SELECT 'Customer Name' = name FROM dbo.customers;",
            "'Customer Name'",
        ),
    ] {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            trace_mode: true,
            ..Default::default()
        };
        let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
        let trace = &report.statement_traces[0];
        let aliases: Vec<String> = trace
            .facts
            .as_ref()
            .and_then(|facts| facts.query.as_ref())
            .into_iter()
            .flat_map(|query| &query.scopes)
            .flat_map(|scope| &scope.projections)
            .filter_map(|projection| projection.alias.as_ref())
            .map(|alias| alias.raw.clone())
            .collect();
        assert!(aliases.iter().any(|raw| raw == alias), "{sql}: {aliases:?}");
        assert!(
            trace.statement_preview.contains(alias),
            "{sql}: {}",
            trace.statement_preview
        );
    }
}

// A routine whose code a stage holds is read with the files it imports,
// its handler and its packages. One that names no handler and writes no
// body is not read, and the statement after it is read on its own.
#[test]
fn a_routine_whose_code_a_stage_holds_is_read() {
    use lexega_core::facts::ddl::LoadedFileKind;
    let records = records(
        "CREATE OR REPLACE PROCEDURE my_proc(n INT) RETURNS STRING LANGUAGE JAVA \
         RUNTIME_VERSION = '11' PACKAGES = ('com.snowflake:snowpark:latest') \
         IMPORTS = ('@mystage/myjar.jar') HANDLER = 'MyClass.myMethod';\
         CREATE FUNCTION py_udf(x INT) RETURNS INT LANGUAGE PYTHON RUNTIME_VERSION = '3.10' \
         IMPORTS = ('@stage/mod.py') HANDLER = 'mod.run';",
        snowflake(),
    );
    assert_eq!(
        kinds(&records),
        [
            StatementKind::CreateProcedure,
            StatementKind::CreateFunction
        ]
    );
    let procedure = records[0]
        .ddl
        .as_ref()
        .and_then(|ddl| ddl.procedure.as_ref())
        .expect("procedure facts");
    assert_eq!(procedure.handler.as_deref(), Some("MyClass.myMethod"));
    assert_eq!(
        procedure
            .packages
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>(),
        ["com.snowflake:snowpark:latest"]
    );
    assert_eq!(procedure.resources.len(), 1);
    assert_eq!(procedure.resources[0].kind, LoadedFileKind::Import);
    assert_eq!(procedure.resources[0].uri.as_str(), "@mystage/myjar.jar");
    let function = records[1]
        .ddl
        .as_ref()
        .and_then(|ddl| ddl.function.as_ref())
        .expect("function facts");
    assert_eq!(function.handler.as_deref(), Some("mod.run"));
    assert_eq!(function.resources[0].kind, LoadedFileKind::Import);
    assert_eq!(function.resources[0].uri.as_str(), "@stage/mod.py");

    let report = analyze_risk_with_policy_config(
        "CREATE PROCEDURE p() RETURNS INT LANGUAGE SQL;\nDROP TABLE t;",
        &AnalysisConfig {
            dialect: Some(snowflake()),
            ..Default::default()
        },
    )
    .expect("analyzes");
    assert_eq!(report.summary.statements_skipped, 1);
    assert!(report
        .entries()
        .any(|entry| entry.rule_id() == Some("TBL-DROP")));
}

// `ALTER EXTERNAL TABLE` is a change to an external table: its file
// actions are table actions, and its policy and tag changes are read as an
// `ALTER TABLE`'s.
#[test]
fn an_external_table_change_is_read_as_one() {
    use lexega_core::facts::ddl::TableAlterAction;
    use lexega_core::facts::ObjectKind;
    let records = records(
        "ALTER EXTERNAL TABLE et1 REFRESH '2018/08/05/';\
         ALTER EXTERNAL TABLE IF EXISTS db.s.et1 ADD FILES ('a/1.json.gz', 'a/2.json.gz');\
         ALTER EXTERNAL TABLE et1 REMOVE FILES ('a/1.json.gz');\
         ALTER EXTERNAL TABLE et1 DROP ROW ACCESS POLICY rap;\
         ALTER TABLE t ADD COLUMN files INT;",
        snowflake(),
    );
    assert_eq!(kinds(&records), [StatementKind::AlterTable; 5]);
    let table = |at: usize| {
        let ddl = records[at].ddl.as_ref().expect("ddl facts");
        (ddl.object_kind, ddl.table.as_ref().expect("table facts"))
    };
    assert_eq!(table(0).0, ObjectKind::ExternalTable);
    assert_eq!(table(0).1.actions, [TableAlterAction::RefreshFiles]);
    assert_eq!(table(1).1.actions, [TableAlterAction::AddFiles]);
    assert_eq!(table(2).1.actions, [TableAlterAction::RemoveFiles]);
    assert!(table(3).1.row_access_policy_removed);
    assert_eq!(table(3).0, ObjectKind::ExternalTable);
    assert_eq!(table(4).0, ObjectKind::Table);
    assert!(table(4).1.column_added && table(4).1.actions.is_empty());
}

// A Snowflake hybrid table's `CREATE OR REPLACE INDEX` replaces the index.
#[test]
fn an_index_created_or_replaced_says_so() {
    let records = records(
        "CREATE OR REPLACE INDEX vidx ON mytable (val) INCLUDE (c);\
         CREATE INDEX idx2 ON mytable (val);",
        snowflake(),
    );
    assert_eq!(kinds(&records), [StatementKind::CreateIndex; 2]);
    let or_replace = |at: usize| {
        records[at]
            .ddl
            .as_ref()
            .is_some_and(|ddl| ddl.options.or_replace)
    };
    assert!(or_replace(0));
    assert!(!or_replace(1));
}

// Snowflake snapshots and contacts are created, changed, renamed, dropped
// and described as the objects they are; BigQuery's `SNAPSHOT TABLE` stays
// its own.
#[test]
fn snapshots_and_contacts_are_their_own_kinds() {
    use lexega_core::facts::{DdlAction, ObjectKind};
    let sql = "CREATE OR REPLACE SNAPSHOT IF NOT EXISTS db.s.snap1 FROM SERVICE db.s.svc \
               VOLUME \"data\" INSTANCE 0 COMMENT = 'nightly';\
               ALTER SNAPSHOT IF EXISTS snap1 SET COMMENT = 'x';\
               DROP SNAPSHOT IF EXISTS snap1;\
               DESCRIBE SNAPSHOT snap1;\
               CREATE CONTACT my_contact EMAIL_DISTRIBUTION_LIST = 'support@example.com';\
               ALTER CONTACT my_contact RENAME TO ops_contact;\
               DROP CONTACT ops_contact;\
               DESCRIBE CONTACT ops_contact;";
    let records = records(sql, snowflake());
    assert_eq!(
        kinds(&records),
        [
            StatementKind::CreateSnapshot,
            StatementKind::AlterSnapshot,
            StatementKind::DropSnapshot,
            StatementKind::Describe,
            StatementKind::CreateContact,
            StatementKind::AlterContact,
            StatementKind::DropContact,
            StatementKind::Describe,
        ]
    );
    let ddl = |at: usize| records[at].ddl.as_ref().expect("ddl facts");
    let target = |at: usize| {
        ddl(at)
            .target
            .as_ref()
            .map(|target| (target.kind, target.name.canonical.clone()))
    };
    assert_eq!(
        target(0),
        Some((ObjectKind::Snapshot, "DB.S.SNAP1".to_string()))
    );
    // `OR REPLACE` written beside `IF NOT EXISTS`: the OR clause decides.
    assert!(ddl(0).options.or_replace && !ddl(0).options.if_not_exists);
    assert!(ddl(2).options.if_exists);
    assert_eq!(target(3), Some((ObjectKind::Snapshot, "SNAP1".to_string())));
    assert_eq!(ddl(5).action, DdlAction::Rename);
    assert_eq!(
        target(6),
        Some((ObjectKind::Contact, "OPS_CONTACT".to_string()))
    );
    assert_eq!(
        target(7),
        Some((ObjectKind::Contact, "OPS_CONTACT".to_string()))
    );
    let formatted = lexega_core::format_sql_with_config(sql, &Default::default()).expect("formats");
    lexega_core::verify_formatting_safe(sql, &formatted).expect("keeps every token");

    let bigquery = self::records(
        "CREATE SNAPSHOT TABLE ds.snap CLONE ds.t;\nDROP SNAPSHOT TABLE ds.snap;",
        lexega_core::dialect::bigquery(),
    );
    assert_eq!(
        kinds(&bigquery),
        [
            StatementKind::BqCreateSnapshotTable,
            StatementKind::BqDropSnapshotTable
        ]
    );
}

// A grant or a `DESCRIBE` on an iceberg, hybrid or event table names the
// kind of table, beside its object kind `table`.
#[test]
fn a_grant_or_describe_names_the_kind_of_table() {
    use lexega_core::facts::ddl::CreateTableKind;
    use lexega_core::facts::ObjectKind;
    let records = records(
        "GRANT SELECT ON ICEBERG TABLE t1 TO ROLE r;\
         GRANT SELECT ON FUTURE EVENT TABLES IN DATABASE d TO ROLE r;\
         GRANT SELECT ON TABLE t TO ROLE r;\
         DESCRIBE ICEBERG TABLE t1;\
         DESCRIBE TABLE t;",
        snowflake(),
    );
    let variant = |at: usize| {
        records[at]
            .privilege
            .as_ref()
            .and_then(|privilege| privilege.table_variant)
    };
    assert_eq!(variant(0), Some(CreateTableKind::Iceberg));
    assert_eq!(variant(1), Some(CreateTableKind::Event));
    assert_eq!(variant(2), None);
    assert_eq!(
        records[0]
            .privilege
            .as_ref()
            .and_then(|privilege| privilege.target.as_ref())
            .map(|target| target.kind),
        Some(ObjectKind::Table)
    );
    let described = |at: usize| {
        records[at]
            .ddl
            .as_ref()
            .and_then(|ddl| ddl.table.as_ref())
            .and_then(|table| table.variant)
    };
    assert_eq!(described(3), Some(CreateTableKind::Iceberg));
    assert_eq!(described(4), None);
}

// The names an MCP specification lists print, as every name does; the
// specification stays masked as a value, so its free text does not.
#[test]
fn a_name_read_out_of_a_string_prints_and_the_string_stays_masked() {
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        trace_mode: true,
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(
        "CREATE MCP SERVER m FROM SPECIFICATION $$\n  tools:\n    - name: \"revenue\"\n      \
         type: \"GENERIC\"\n      description: \"q8zr2 owner jane\"\n      \
         identifier: \"analytics.s.tool\"\n      config:\n        type: \"function\"\n        \
         warehouse: \"report_wh\"\n$$;",
        &config,
    )
    .expect("analyzes");
    let json = serde_json::to_string(&report).expect("serializes");
    assert!(!json.contains("q8zr2"), "{json}");
    let tool = report
        .statement_traces
        .iter()
        .filter_map(|trace| trace.facts.as_ref()?.ddl.as_ref()?.mcp_server.as_ref())
        .flat_map(|server| &server.tools)
        .next()
        .expect("an MCP tool");
    assert_eq!(tool.name.as_deref(), Some("revenue"));
    assert_eq!(tool.tool_type.as_deref(), Some("GENERIC"));
    assert_eq!(tool.routine_kind.as_deref(), Some("FUNCTION"));
    assert_eq!(
        tool.identifier.as_ref().map(|t| t.written.as_str()),
        Some("analytics.s.tool")
    );
    assert_eq!(
        tool.warehouse.as_ref().map(|w| w.raw.as_str()),
        Some("report_wh")
    );
}

// A DROP and a GRANT read an object's kind from one table: `DROP DBT
// PROJECT p` drops the dbt project `p`, `DROP SNAPSHOT POLICY sp` a
// snapshot policy, and a GRANT on a TYPE names a type as PostgreSQL's DROP
// TYPE does.
#[test]
fn a_drop_and_a_grant_name_an_objects_kind_alike() {
    const RULES: &str = r#"
rules:
  - id: CUSTOM-DROP-DBT
    risk_level: medium
    message: "dbt project dropped."
    triggers:
      all_of:
        - ddl.target.kind: { in: [dbt_project] }
        - ddl.target.name.name.normalized: { in: [P] }
  - id: CUSTOM-DROP-SNAPSHOT-POLICY
    risk_level: medium
    message: "Snapshot policy dropped."
    triggers:
      ddl.target.kind: { in: [snapshot_policy] }
  - id: CUSTOM-GRANT-TYPE
    risk_level: medium
    message: "Grant on a type."
    triggers:
      privilege.target.kind: { in: [pg_type] }
"#;
    let raised = |dialect: DialectRef, sql: &str| -> Vec<String> {
        let config = AnalysisConfig {
            dialect: Some(dialect),
            custom_rules: Some(
                build_v1_rule_corpus(load_v1_rules(RULES).expect("rules parse"), false)
                    .expect("corpus builds")
                    .into(),
            ),
            ..Default::default()
        };
        analyze_risk_with_policy_config(sql, &config)
            .expect("analyzes")
            .entries()
            .filter_map(|m| m.rule_id().map(str::to_string))
            .filter(|id| id.starts_with("CUSTOM-"))
            .collect()
    };
    use lexega_core::dialect::{postgres, snowflake};
    assert_eq!(
        raised(snowflake(), "DROP DBT PROJECT p;"),
        ["CUSTOM-DROP-DBT"]
    );
    assert_eq!(
        raised(snowflake(), "DROP SNAPSHOT POLICY sp;"),
        ["CUSTOM-DROP-SNAPSHOT-POLICY"]
    );
    assert_eq!(
        raised(postgres(), "GRANT USAGE ON TYPE mood TO app;"),
        ["CUSTOM-GRANT-TYPE"]
    );
}

// A finding names the statement it is about, among the report's subjects.

fn report(sql: &str) -> AnalysisReport {
    let config = AnalysisConfig {
        dialect: Some(snowflake()),
        ..Default::default()
    };
    analyze_risk_with_policy_config(sql, &config).expect("analyzes")
}

/// The tables written by the statement each `rule` finding names.
fn written_by(report: &AnalysisReport, rule: &str) -> Vec<Vec<String>> {
    let mut tables: Vec<Vec<String>> = report
        .entries()
        .filter(|entry| entry.rule_id() == Some(rule))
        .flat_map(|entry| {
            let RuleMatch::Analysis(finding) = entry;
            finding.evidence.iter().map(|evidence| {
                evidence
                    .statement_subject(&report.subjects)
                    .map(|subject| subject.objects.iter().map(|o| o.name.clone()).collect())
                    .unwrap_or_default()
            })
        })
        .collect();
    tables.sort();
    tables
}

/// Each object the statements of `sql` act on, in order, read in `dialect`
/// with `parameters` bound: its name, and whether it has the parts a
/// policy matches.
fn subject_names(
    dialect: DialectRef,
    sql: &str,
    parameters: Vec<lexega_core::analyzer::BoundParameter>,
) -> (Vec<(String, bool)>, AnalysisReport) {
    let config = AnalysisConfig {
        dialect: Some(dialect),
        parameters,
        ..Default::default()
    };
    let report = analyze_risk_with_policy_config(sql, &config).expect("analyzes");
    let names = report
        .subjects
        .iter()
        .flat_map(|subject| &subject.objects)
        .map(|object| (object.name.clone(), !object.parts.is_empty()))
        .collect();
    (names, report)
}

// A table a DDL statement names alone is in the namespace the script's USE
// statements leave, as a written one is; one named by IDENTIFIER over a
// value not known is named as written, with no part a policy matches, and
// one over a bound value is the table that value names.
#[test]
fn a_ddl_target_is_named_in_the_session_namespace_or_as_computed_when_it_runs() {
    let (names, _) = subject_names(
        databricks(),
        "USE CATALOG sandbox; USE SCHEMA scratch; DROP TABLE events; DELETE FROM events; DROP TABLE IDENTIFIER(:t);",
        Vec::new(),
    );
    assert_eq!(
        names,
        [
            ("sandbox.scratch.events".to_string(), true),
            ("sandbox.scratch.events".to_string(), true),
            ("identifier(:t)".to_string(), false),
        ]
    );
    let bound = lexega_core::analyzer::BoundParameter {
        name: "t".to_string(),
        value: Some("sandbox.scratch.events".to_string()),
        type_name: None,
    };
    let (names, _) = subject_names(databricks(), "DROP TABLE IDENTIFIER(:t);", vec![bound]);
    assert_eq!(names, [("sandbox.scratch.events".to_string(), true)]);
}

// A flow writes its target: the table is among the objects the statement
// acts on, named in the session namespace as a written table is.
#[test]
fn a_flows_target_is_an_object_it_acts_on() {
    let (names, _) = subject_names(
        databricks(),
        "USE CATALOG sandbox; USE SCHEMA scratch; CREATE FLOW f AS AUTO CDC INTO customers FROM STREAM(bronze) KEYS (id) SEQUENCE BY ts; APPLY CHANGES INTO archive.customers FROM STREAM(bronze) KEYS (id) SEQUENCE BY ts;",
        Vec::new(),
    );
    assert!(
        names.contains(&("sandbox.scratch.customers".to_string(), true)),
        "{names:?}"
    );
    assert!(
        names.contains(&("sandbox.archive.customers".to_string(), true)),
        "{names:?}"
    );
}

// Databricks' USE CATALOG resets the current schema to `default`; a
// Snowflake USE DATABASE makes the new database's default schema current,
// which the statement does not name. `USE c.s` sets both.
#[test]
fn a_catalog_change_sets_the_schema_as_the_dialect_says() {
    let (names, report) = subject_names(
        databricks(),
        "USE SCHEMA scratch; USE CATALOG sandbox; DELETE FROM events;",
        Vec::new(),
    );
    assert_eq!(names, [("sandbox.default.events".to_string(), true)]);
    assert_eq!(
        report.namespace_left.schema,
        Some(lexega_core::analyzer::SchemaLeft::Named(
            "default".to_string()
        ))
    );
    let (names, _) = subject_names(
        databricks(),
        "USE SCHEMA scratch; USE sandbox.archive; DELETE FROM events;",
        Vec::new(),
    );
    assert_eq!(names, [("sandbox.archive.events".to_string(), true)]);
    let (_, report) = subject_names(
        snowflake(),
        "USE SCHEMA s; USE DATABASE d; DELETE FROM t;",
        Vec::new(),
    );
    assert_eq!(
        report.namespace_left.database,
        Some(lexega_core::analyzer::DatabaseLeft::Named("d".to_string()))
    );
    assert_eq!(
        report.namespace_left.schema,
        Some(lexega_core::analyzer::SchemaLeft::Unnamed)
    );
}

#[test]
fn findings_of_a_script_name_their_own_statement() {
    let report =
        report("SELECT 1;\nDELETE FROM db.s.first_t;\nSELECT 2;\nDELETE FROM db.s.second_t;\n");
    let named = written_by(&report, "DML-WRITE-UNBOUNDED");
    assert_eq!(named.len(), 2, "{named:?}");
    assert!(named[0].iter().any(|n| n.ends_with("FIRST_T")), "{named:?}");
    assert!(
        named[1].iter().any(|n| n.ends_with("SECOND_T")),
        "{named:?}"
    );
}

#[test]
fn a_finding_in_a_procedure_body_names_the_body_statement() {
    let report = report(
        "CREATE PROCEDURE db.s.p() RETURNS STRING LANGUAGE SQL AS\nBEGIN\n  DELETE FROM db.s.inner_t;\n  RETURN 'x';\nEND;\n",
    );
    let named = written_by(&report, "DML-WRITE-UNBOUNDED");
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].iter().any(|n| n.ends_with("INNER_T")), "{named:?}");
}
