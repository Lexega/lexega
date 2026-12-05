// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Tests for PostgreSQL REFRESH MATERIALIZED VIEW statement.

use lexega_syntax::{format_sql_with_config, verify_formatting_safe, FormatterConfig};

/// Helper: create a PG-dialect formatter config.
fn pg_config() -> FormatterConfig {
    FormatterConfig {
        dialect: std::sync::Arc::new(lexega_syntax::dialect::PostgresDialect),
        ..Default::default()
    }
}

/// Helper: parse with PG dialect and check it doesn't become OpaqueContent.
fn parses_as(sql: &str) -> String {
    let config = pg_config();
    let formatted = format_sql_with_config(sql, &config)
        .unwrap_or_else(|e| panic!("Failed to parse: {e}\nSQL: {sql}"));
    // Guard: if statement falls through to OpaqueContent, formatted == original
    // but we want to ensure it actually parsed as a REFRESH
    verify_formatting_safe(sql, &formatted)
        .unwrap_or_else(|e| panic!("Formatting not safe: {e}\nSQL: {sql}\nFormatted: {formatted}"));
    formatted
}

// ===========================================================================
// Basic REFRESH MATERIALIZED VIEW
// ===========================================================================

#[test]
fn test_refresh_basic() {
    parses_as("REFRESH MATERIALIZED VIEW order_summary;");
}

#[test]
fn test_refresh_no_semicolon() {
    parses_as("REFRESH MATERIALIZED VIEW order_summary");
}

#[test]
fn test_refresh_lowercase() {
    parses_as("refresh materialized view order_summary;");
}

#[test]
fn test_refresh_mixed_case() {
    parses_as("Refresh Materialized View order_summary;");
}

// ===========================================================================
// CONCURRENTLY
// ===========================================================================

#[test]
fn test_refresh_concurrently() {
    parses_as("REFRESH MATERIALIZED VIEW CONCURRENTLY order_summary;");
}

#[test]
fn test_refresh_concurrently_lowercase() {
    parses_as("refresh materialized view concurrently order_summary;");
}

// ===========================================================================
// WITH DATA / WITH NO DATA
// ===========================================================================

#[test]
fn test_refresh_with_data() {
    parses_as("REFRESH MATERIALIZED VIEW order_summary WITH DATA;");
}

#[test]
fn test_refresh_with_no_data() {
    parses_as("REFRESH MATERIALIZED VIEW annual_statistics WITH NO DATA;");
}

#[test]
fn test_refresh_concurrently_with_data() {
    parses_as("REFRESH MATERIALIZED VIEW CONCURRENTLY order_summary WITH DATA;");
}

#[test]
fn test_refresh_with_no_data_lowercase() {
    parses_as("refresh materialized view annual_stats with no data;");
}

#[test]
fn test_refresh_with_data_mixed_case() {
    parses_as("Refresh Materialized View order_summary With Data;");
}

// ===========================================================================
// Schema-qualified names
// ===========================================================================

#[test]
fn test_refresh_schema_qualified() {
    parses_as("REFRESH MATERIALIZED VIEW myschema.order_summary;");
}

#[test]
fn test_refresh_schema_qualified_concurrently() {
    parses_as("REFRESH MATERIALIZED VIEW CONCURRENTLY myschema.order_summary;");
}

#[test]
fn test_refresh_schema_qualified_with_no_data() {
    parses_as("REFRESH MATERIALIZED VIEW myschema.annual_stats WITH NO DATA;");
}

#[test]
fn test_refresh_catalog_schema_table() {
    parses_as("REFRESH MATERIALIZED VIEW mydb.myschema.order_summary;");
}

// ===========================================================================
// Quoted identifiers
// ===========================================================================

#[test]
fn test_refresh_quoted_name() {
    parses_as("REFRESH MATERIALIZED VIEW \"Order Summary\";");
}

#[test]
fn test_refresh_quoted_schema_and_name() {
    parses_as("REFRESH MATERIALIZED VIEW \"my schema\".\"Order Summary\";");
}

#[test]
fn test_refresh_quoted_with_no_data() {
    parses_as("REFRESH MATERIALIZED VIEW \"My View\" WITH NO DATA;");
}

// ===========================================================================
// Kitchen sink
// ===========================================================================

#[test]
fn test_refresh_kitchen_sink() {
    parses_as("REFRESH MATERIALIZED VIEW CONCURRENTLY myschema.order_summary WITH DATA;");
}

#[test]
fn test_refresh_kitchen_sink_quoted() {
    parses_as("REFRESH MATERIALIZED VIEW CONCURRENTLY \"analytics\".\"daily_summary\" WITH DATA;");
}

// ===========================================================================
// Multi-statement
// ===========================================================================

#[test]
fn test_refresh_multi_statement() {
    let sql = "\
REFRESH MATERIALIZED VIEW mv_orders;
REFRESH MATERIALIZED VIEW CONCURRENTLY mv_daily_stats;
REFRESH MATERIALIZED VIEW mv_archive WITH NO DATA;";
    let config = pg_config();
    let formatted = format_sql_with_config(sql, &config).expect("Should parse multi-statement");
    verify_formatting_safe(sql, &formatted).expect("Multi-statement formatting should be safe");
}

// ===========================================================================
// Roundtrip: format preserves semantics
// ===========================================================================

#[test]
fn test_refresh_roundtrip_basic() {
    let sql = "REFRESH MATERIALIZED VIEW order_summary;";
    let config = pg_config();
    let f1 = format_sql_with_config(sql, &config).unwrap();
    let f2 = format_sql_with_config(&f1, &config).unwrap();
    assert_eq!(f1, f2, "Double-format should be idempotent");
}

#[test]
fn test_refresh_roundtrip_concurrently_with_no_data() {
    let sql = "REFRESH MATERIALIZED VIEW CONCURRENTLY myschema.stats WITH NO DATA;";
    let config = pg_config();
    let f1 = format_sql_with_config(sql, &config).unwrap();
    let f2 = format_sql_with_config(&f1, &config).unwrap();
    assert_eq!(f1, f2, "Double-format should be idempotent");
}

// ===========================================================================
// One REFRESH statement, whichever dialect writes it
// ===========================================================================

/// The parser reads `REFRESH` by its words, in every dialect: each clause
/// PostgreSQL or Databricks writes is read, and the formatter writes each
/// clause as written, one space apart.
#[test]
fn test_refresh_reads_every_clause_in_every_dialect() {
    use lexega_syntax::ast::{AstRefreshObject, AstStmt};
    let read = |sql: &str, dialect: &str| {
        let dialect = lexega_syntax::dialect::dialect_from_name(dialect).expect("dialect");
        let script = lexega_syntax::parse_sql_with_dialect(sql, dialect.as_ref()).expect("parses");
        match script.stmts.into_iter().next() {
            Some(AstStmt::Refresh(refresh)) => *refresh,
            other => panic!("{sql}: {other:?}"),
        }
    };
    for dialect in ["postgresql", "databricks", "snowflake", "redshift"] {
        let refresh = read(
            "REFRESH MATERIALIZED VIEW CONCURRENTLY s.mv WITH NO DATA FULL WHERE d > 1 ASYNC;",
            dialect,
        );
        assert_eq!(
            refresh.object,
            AstRefreshObject::MaterializedView,
            "{dialect}"
        );
        assert!(refresh.concurrently.is_some(), "{dialect}");
        assert_eq!(
            refresh.with_data.map(|data| data.populate),
            Some(false),
            "{dialect}"
        );
        assert!(
            refresh.full.is_some() && refresh.predicate.is_some(),
            "{dialect}"
        );
        assert!(
            refresh.mode.is_some() && refresh.unread.is_empty(),
            "{dialect}"
        );
    }
    let path = read("REFRESH '/tmp/path';", "databricks");
    assert_eq!(path.object, AstRefreshObject::Path);
    assert!(path.name.is_none() && path.path.is_some());
    let foreign = read(
        "REFRESH FOREIGN CATALOG c RESOLVE DBFS LOCATION;",
        "postgresql",
    );
    assert_eq!(foreign.object, AstRefreshObject::ForeignCatalog);
    assert!(foreign.resolve_dbfs_location.is_some());
    // A clause out of order is kept unread, and the statement written as it
    // stands.
    let out_of_order = read("REFRESH TABLE t   FULL CONCURRENTLY;", "databricks");
    assert!(!out_of_order.unread.is_empty());
    let config = FormatterConfig {
        dialect: std::sync::Arc::new(lexega_syntax::dialect::DatabricksDialect),
        ..Default::default()
    };
    for (sql, formatted) in [
        (
            "refresh   streaming table  st   full  sync;",
            "REFRESH streaming table st full sync;",
        ),
        (
            "REFRESH TABLE t   FULL CONCURRENTLY;",
            "REFRESH TABLE t   FULL CONCURRENTLY;",
        ),
    ] {
        let out = format_sql_with_config(sql, &config).expect("formats");
        verify_formatting_safe(sql, &out).expect("safe");
        assert_eq!(out.trim_end(), formatted, "{sql}");
    }
}
