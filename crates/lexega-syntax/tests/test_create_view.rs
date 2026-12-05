// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! UNIT TESTS: CREATE VIEW parsing and formatting with inline SQL.
//!
//! NOTE: These are unit tests with inline SQL strings for quick validation.
//! For fixture-based testing, see test_fixtures_ddl.rs

use lexega_syntax::{format_sql, try_parse_stmt_from_str};

#[test]
fn test_basic_view() {
    let sql = "CREATE VIEW my_view AS SELECT * FROM my_table";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    // Format it
    let formatted = format_sql(sql);
    assert!(formatted.is_ok(), "Failed to format: {:?}", formatted.err());

    println!("Formatted:\n{}", formatted.unwrap());
}

#[test]
fn test_secure_view() {
    let sql = "CREATE OR REPLACE SECURE VIEW my_secure_view AS SELECT id, name FROM users";
    let result = try_parse_stmt_from_str(sql);
    assert!(
        result.is_ok(),
        "Failed to parse secure view: {:?}",
        result.err()
    );

    let formatted = format_sql(sql);
    assert!(formatted.is_ok());

    println!("Formatted secure view:\n{}", formatted.unwrap());
}

#[test]
fn test_recursive_view() {
    let sql = r#"
        CREATE RECURSIVE VIEW employee_hierarchy (title, employee_id, manager_id) AS (
            SELECT title, employee_id, manager_id FROM employees WHERE title = 'President'
            UNION ALL
            SELECT e.title, e.employee_id, e.manager_id 
            FROM employees e
            INNER JOIN employee_hierarchy eh ON eh.employee_id = e.manager_id
        )
    "#;

    let result = try_parse_stmt_from_str(sql);
    assert!(
        result.is_ok(),
        "Failed to parse recursive view: {:?}",
        result.err()
    );

    let formatted = format_sql(sql);
    assert!(formatted.is_ok());

    println!("Formatted recursive view:\n{}", formatted.unwrap());
}

#[test]
fn test_view_with_column_list() {
    let sql = "CREATE VIEW sales_summary (year, total_sales) AS SELECT YEAR(date), SUM(amount) FROM sales GROUP BY YEAR(date)";

    let result = try_parse_stmt_from_str(sql);
    assert!(
        result.is_ok(),
        "Failed to parse view with columns: {:?}",
        result.err()
    );

    let formatted = format_sql(sql);
    assert!(formatted.is_ok());

    println!("Formatted view with columns:\n{}", formatted.unwrap());
}

#[test]
fn test_temp_view() {
    let sql = "CREATE TEMPORARY VIEW temp_view AS SELECT * FROM data";

    let result = try_parse_stmt_from_str(sql);
    assert!(
        result.is_ok(),
        "Failed to parse temp view: {:?}",
        result.err()
    );

    let formatted = format_sql(sql);
    assert!(formatted.is_ok());

    println!("Formatted temp view:\n{}", formatted.unwrap());
}

#[test]
fn test_view_with_comment() {
    let sql = "CREATE VIEW commented_view COMMENT = 'This is a test view' AS SELECT 1 AS col1";

    let result = try_parse_stmt_from_str(sql);
    assert!(
        result.is_ok(),
        "Failed to parse view with comment: {:?}",
        result.err()
    );

    let formatted = format_sql(sql);
    assert!(formatted.is_ok());

    println!("Formatted view with comment:\n{}", formatted.unwrap());
}

// A data source view's columns may declare their types; each is read and
// written as it was.
#[test]
fn a_data_source_views_typed_columns_are_kept() {
    use lexega_syntax::ast::AstStmt;
    use lexega_syntax::{format_sql_with_config, FormatterConfig};
    let config = FormatterConfig {
        dialect: lexega_syntax::dialect_from_name("databricks").expect("dialect"),
        ..FormatterConfig::default()
    };
    let src = "CREATE TEMPORARY VIEW v (a INT NOT NULL, b DECIMAL(10, 2) COMMENT 'x', c) \
               USING parquet OPTIONS (path '/tmp/p')";
    let formatted = format_sql_with_config(src, &config).expect("should format");
    let text = |text: &str| text.split_whitespace().collect::<String>();
    assert_eq!(text(&formatted), text(src));
    lexega_syntax::verify_formatting_safe_with_dialect(src, &formatted, config.dialect.as_ref())
        .expect("should round-trip");
    let script =
        lexega_syntax::parse_sql_with_dialect(src, config.dialect.as_ref()).expect("parses");
    let Some(AstStmt::CreateView(view)) = script.stmts.first() else {
        panic!("a view: {:?}", script.stmts);
    };
    let typed: Vec<(Option<&str>, bool)> = view
        .columns
        .iter()
        .map(|column| {
            (
                column
                    .data_type
                    .map(|span| &src[span.start as usize..span.end as usize]),
                column.not_null.is_some(),
            )
        })
        .collect();
    assert_eq!(
        typed,
        [
            (Some("INT"), true),
            (Some("DECIMAL(10, 2)"), false),
            (None, false)
        ]
    );
}
