// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Dedicated tests for DDL operations
//! Covers CREATE TABLE, CREATE VIEW, CREATE FUNCTION, CREATE STAGE, compliance policies

use lexega_syntax::ast::AstCreateTable;
use lexega_syntax::{
    dialect, format_sql_with_config, parse_sql, parse_sql_with_dialect, verify_formatting_safe,
    verify_formatting_safe_with_dialect, AstStmt, DialectRef, FormatterConfig, Span,
};
use std::fs;

// ============================================================================
// CREATE TABLE
// ============================================================================

#[test]
fn test_create_table() {
    let sql = fs::read_to_string("tests/fixtures/test_create_table.sql")
        .expect("failed to read test_create_table.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_create_table.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_create_table.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_create_table.sql formatting should be safe");
}

#[test]
fn test_create_table_simple_dup() {
    let sql = fs::read_to_string("tests/fixtures/test_create_table_simple_dup.sql")
        .expect("failed to read test_create_table_simple_dup.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_create_table_simple_dup.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_create_table_simple_dup.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_create_table_simple_dup.sql formatting should be safe");
}

#[test]
fn test_ctas_verify() {
    let sql = fs::read_to_string("tests/fixtures/test_ctas_verify.sql")
        .expect("failed to read test_ctas_verify.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_ctas_verify.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_ctas_verify.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_ctas_verify.sql formatting should be safe");
}

// ============================================================================
// CREATE VIEW
// ============================================================================

#[test]
fn test_create_view() {
    let sql = fs::read_to_string("tests/fixtures/test_create_view.sql")
        .expect("failed to read test_create_view.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_create_view.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_create_view.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_create_view.sql formatting should be safe");
}

#[test]
fn test_debug_view() {
    let sql = fs::read_to_string("tests/fixtures/test_debug_view.sql")
        .expect("failed to read test_debug_view.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_debug_view.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_debug_view.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_debug_view.sql formatting should be safe");
}

#[test]
fn test_view_simple() {
    let sql = fs::read_to_string("tests/fixtures/test_view_simple.sql")
        .expect("failed to read test_view_simple.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_view_simple.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_view_simple.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_view_simple.sql formatting should be safe");
}

// ============================================================================
// CREATE FUNCTION
// ============================================================================

#[test]
fn test_create_function_format() {
    let sql = fs::read_to_string("tests/fixtures/test_create_function_format.sql")
        .expect("failed to read test_create_function_format.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_create_function_format.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_create_function_format.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_create_function_format.sql formatting should be safe");
}

// ============================================================================
// CREATE STAGE
// ============================================================================

#[test]
fn test_create_stage() {
    let sql = fs::read_to_string("tests/fixtures/test_create_stage.sql")
        .expect("failed to read test_create_stage.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_create_stage.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_create_stage.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_create_stage.sql formatting should be safe");
}

// ============================================================================
// Compliance & Policies
// ============================================================================

#[test]
fn test_compliance() {
    let sql = fs::read_to_string("tests/fixtures/test_compliance.sql")
        .expect("failed to read test_compliance.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_compliance.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_compliance.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_compliance.sql formatting should be safe");
}

#[test]
fn test_compliance_policies() {
    let sql = fs::read_to_string("tests/fixtures/test_compliance_policies.sql")
        .expect("failed to read test_compliance_policies.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_compliance_policies.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_compliance_policies.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_compliance_policies.sql formatting should be safe");
}

#[test]
fn test_all_compliance_rules() {
    let sql = fs::read_to_string("tests/fixtures/test_all_compliance_rules.sql")
        .expect("failed to read test_all_compliance_rules.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_all_compliance_rules.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_all_compliance_rules.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_all_compliance_rules.sql formatting should be safe");
}

#[test]
fn test_view_compliance() {
    let sql = fs::read_to_string("tests/fixtures/test_view_compliance.sql")
        .expect("failed to read test_view_compliance.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_view_compliance.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_view_compliance.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_view_compliance.sql formatting should be safe");
}

#[test]
fn test_view_compliance_simple() {
    let sql = fs::read_to_string("tests/fixtures/test_view_compliance_simple.sql")
        .expect("failed to read test_view_compliance_simple.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_view_compliance_simple.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_view_compliance_simple.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_view_compliance_simple.sql formatting should be safe");
}

#[test]
fn test_view_row_policy() {
    let sql = fs::read_to_string("tests/fixtures/test_view_row_policy.sql")
        .expect("failed to read test_view_row_policy.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_view_row_policy.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_view_row_policy.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_view_row_policy.sql formatting should be safe");
}

#[test]
fn test_view_row_policy_correct() {
    let sql = fs::read_to_string("tests/fixtures/test_view_row_policy_correct.sql")
        .expect("failed to read test_view_row_policy_correct.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_view_row_policy_correct.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_view_row_policy_correct.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_view_row_policy_correct.sql formatting should be safe");
}

// ============================================================================
// USE Statement
// ============================================================================

#[test]
fn test_use() {
    let sql =
        fs::read_to_string("tests/fixtures/test_use.sql").expect("failed to read test_use.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_use.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_use.sql should format successfully");

    verify_formatting_safe(&sql, &formatted).expect("test_use.sql formatting should be safe");
}

#[test]
fn test_use_simple_baseline() {
    let sql = fs::read_to_string("tests/fixtures/test_use_simple_baseline.sql")
        .expect("failed to read test_use_simple_baseline.sql");

    let parsed = parse_sql(&sql);
    assert!(
        parsed.is_ok(),
        "test_use_simple_baseline.sql should parse successfully: {:?}",
        parsed.err()
    );

    let formatted = format_sql_with_config(&sql, &FormatterConfig::default())
        .expect("test_use_simple_baseline.sql should format successfully");

    verify_formatting_safe(&sql, &formatted)
        .expect("test_use_simple_baseline.sql formatting should be safe");
}

// A `CREATE TABLE`'s options are read in one walk of them: each clause
// once, wherever it is written, and an option word written inside
// parentheses opens no clause.

fn table_in(dialect: &DialectRef, sql: &str) -> AstCreateTable {
    let script = parse_sql_with_dialect(sql, &**dialect).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    let [AstStmt::CreateTable(table)] = <[AstStmt; 1]>::try_from(script.stmts)
        .unwrap_or_else(|stmts| panic!("{sql}: expected one statement, got {stmts:?}"))
    else {
        panic!("{sql}: not read as CREATE TABLE");
    };
    *table
}

fn text(sql: &str, span: Option<Span>) -> &str {
    let span = span.unwrap_or_else(|| panic!("{sql}: no span"));
    &sql[span.start as usize..span.end as usize]
}

fn texts<'a>(sql: &'a str, spans: &[Span]) -> Vec<&'a str> {
    spans.iter().map(|span| text(sql, Some(*span))).collect()
}

fn formats_token_safe(dialect: &DialectRef, sql: &str) {
    let config = FormatterConfig {
        dialect: dialect.clone(),
        ..Default::default()
    };
    let formatted = format_sql_with_config(sql, &config).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    verify_formatting_safe_with_dialect(sql, &formatted, &**dialect)
        .unwrap_or_else(|e| panic!("{sql}: {e}\n{formatted}"));
}

#[test]
fn the_comment_clause_holds_its_string() {
    let snowflake = dialect::snowflake();

    let sql = "CREATE TABLE t (a INT) COMMENT = 'orders' CLUSTER BY (a)";
    let comment = table_in(&snowflake, sql).comment.expect(sql);
    assert_eq!(text(sql, Some(comment.span)), "COMMENT = 'orders'");
    assert_eq!(text(sql, comment.text), "'orders'");

    let sql = "CREATE TABLE t (a INT) COMMENT 'orders'";
    let comment = table_in(&snowflake, sql).comment.expect(sql);
    assert_eq!(text(sql, Some(comment.span)), "COMMENT 'orders'");
    assert_eq!(text(sql, comment.text), "'orders'");

    // A value that is no string: the clause, and no string.
    let sql = "CREATE TABLE t (a INT) COMMENT = 42";
    let comment = table_in(&snowflake, sql).comment.expect(sql);
    assert_eq!(text(sql, Some(comment.span)), "COMMENT = 42");
    assert_eq!(comment.text, None, "{sql}");

    // Of two clauses, the last.
    let sql = "CREATE TABLE t (a INT) COMMENT = 'a' COMMENT = 'b'";
    let comment = table_in(&snowflake, sql).comment.expect(sql);
    assert_eq!(text(sql, comment.text), "'b'");
}

#[test]
fn an_option_word_inside_parentheses_opens_no_clause() {
    let snowflake = dialect::snowflake();

    let sql = "CREATE TABLE t (a INT, comment INT) COMMENT = 'x' CLUSTER BY (a, comment)";
    let table = table_in(&snowflake, sql);
    assert_eq!(text(sql, table.cluster_by_span), "CLUSTER BY (a, comment)");
    assert_eq!(
        table.cluster_by_exprs.as_ref().map(Vec::len),
        Some(2),
        "{sql}"
    );
    let comment = table.comment.expect(sql);
    assert_eq!(text(sql, Some(comment.span)), "COMMENT = 'x'");
    assert_eq!(text(sql, comment.text), "'x'");
    formats_token_safe(&snowflake, sql);

    let sql = "CREATE TABLE t (a INT, storage INT) CLUSTER BY (a, storage)";
    let table = table_in(&snowflake, sql);
    assert_eq!(text(sql, table.cluster_by_span), "CLUSTER BY (a, storage)");
    assert_eq!(table.storage_lifecycle_policy_span, None, "{sql}");
    formats_token_safe(&snowflake, sql);

    let mssql = dialect::mssql();
    let sql = "CREATE TABLE t (a INT) WITH (DATA_COMPRESSION = ROW)";
    let table = table_in(&mssql, sql);
    // The table's options, each a property.
    assert_eq!(
        texts(
            sql,
            &table.properties.iter().map(|p| p.span).collect::<Vec<_>>()
        ),
        ["DATA_COMPRESSION = ROW"]
    );
    assert_eq!(table.with_contact_span, None, "{sql}");
    assert_eq!(table.row_access_policy_span, None, "{sql}");
    formats_token_safe(&mssql, sql);
}

#[test]
fn the_clauses_no_option_word_opens_are_read_with_the_others() {
    let databricks = dialect::databricks();

    let sql = "CREATE TABLE t (a INT, b STRING) USING DELTA PARTITIONED BY (b) \
               LOCATION '/mnt/t' COMMENT 'c' TBLPROPERTIES ('delta.appendOnly' = 'true')";
    let table = table_in(&databricks, sql);
    assert_eq!(text(sql, table.data_source), "DELTA");
    assert_eq!(texts(sql, &table.partition_keys), ["b"]);
    assert_eq!(text(sql, table.location), "'/mnt/t'");
    assert_eq!(text(sql, table.comment.and_then(|c| c.text)), "'c'");
    let keys: Vec<Span> = table.tblproperties.iter().map(|p| p.key_span).collect();
    assert_eq!(texts(sql, &keys), ["'delta.appendOnly'"]);

    let sql = "CREATE TABLE t USING jdbc OPTIONS (url 'jdbc:x', dbtable 'd')";
    let table = table_in(&databricks, sql);
    assert_eq!(text(sql, table.data_source), "jdbc");
    let keys: Vec<Span> = table.source_options.iter().map(|p| p.key_span).collect();
    assert_eq!(texts(sql, &keys), ["url", "dbtable"]);
}

#[test]
fn the_options_after_a_like_source_are_read_as_those_before_it() {
    let databricks = dialect::databricks();
    let sql = "CREATE TABLE t LIKE s COMMENT 'c' TBLPROPERTIES ('k' = 'v')";
    let table = table_in(&databricks, sql);
    assert_eq!(text(sql, table.like_source_span), "LIKE s");
    assert_eq!(text(sql, table.comment.and_then(|c| c.text)), "'c'");
    let keys: Vec<Span> = table.tblproperties.iter().map(|p| p.key_span).collect();
    assert_eq!(texts(sql, &keys), ["'k'"]);
}
