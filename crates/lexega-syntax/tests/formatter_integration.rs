// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Integration tests for the SQL formatter.
//!
//! Tests formatting with real SQL statements, verifying that source text
//! is extracted correctly from spans and formatted according to configuration.

use lexega_syntax::{
    dialect_from_name, format_sql, format_sql_with_config, verify_formatting_safe_with_dialect,
    FormatterConfig, IdentifierCase, KeywordCase,
};

#[test]
fn test_format_simple_select() {
    let sql = "select id,name from users";
    let result = format_sql(sql).expect("format failed");

    eprintln!("Formatted SQL:\n{}", result);
    eprintln!("---");

    // Default config uses UPPER keywords
    assert!(result.contains("SELECT"));
    assert!(result.contains("FROM"));
    assert!(result.contains("id"));
    assert!(result.contains("name"));
    assert!(result.contains("users"));
}

#[test]
fn test_format_select_with_where() {
    let sql = "select id, name from users where active = true";
    let result = format_sql(sql).expect("format failed");

    assert!(result.contains("SELECT"));
    assert!(result.contains("FROM"));
    assert!(result.contains("WHERE"));
    assert!(result.contains("active = true"));
}

#[test]
fn test_format_with_custom_config() {
    let sql = "SELECT ID, NAME FROM USERS";
    let config = FormatterConfig {
        keyword_case: KeywordCase::Lower,
        identifier_case: IdentifierCase::Lower,
        ..Default::default()
    };

    let result = format_sql_with_config(sql, &config).expect("format failed");

    eprintln!("Result: {}", result);

    // Should lowercase keywords
    assert!(result.contains("select"));
    assert!(result.contains("from"));
    // Identifier casing is applied to simple identifiers.
    assert!(result.contains("id"));
    assert!(result.contains("name"));
    assert!(result.contains("users"));
}

#[test]
fn test_format_with_newlines() {
    let sql = "select id, name from users where active = true";
    let config = FormatterConfig {
        clauses_on_newlines: true,
        ..Default::default()
    };

    let result = format_sql_with_config(sql, &config).expect("format failed");

    // FROM should be on new line
    assert!(result.contains("\nFROM"));
    // WHERE should be on new line
    assert!(result.contains("\nWHERE"));
}

#[test]
fn test_format_with_group_by() {
    let sql = "select dept, count(*) from employees group by dept";
    let result = format_sql(sql).expect("format failed");

    assert!(result.contains("SELECT"));
    assert!(result.contains("GROUP"));
    assert!(result.contains("BY"));
    assert!(result.contains("dept"));
}

#[test]
fn test_format_with_order_by() {
    let sql = "select name, salary from employees order by salary desc";
    let result = format_sql(sql).expect("format failed");

    eprintln!("Formatted:\n{}", result);

    assert!(result.contains("SELECT"));
    assert!(result.contains("ORDER"));
    assert!(result.contains("BY"));
    assert!(result.contains("salary"));
    assert!(result.contains("DESC"));
}

#[test]
fn test_format_with_limit() {
    let sql = "select * from users limit 10";
    let result = format_sql(sql).expect("format failed");

    assert!(result.contains("SELECT"));
    assert!(result.contains("LIMIT"));
    assert!(result.contains("10"));
}

#[test]
fn test_format_complex_select() {
    let sql = "select id, name, salary from employees where dept = 'eng' and salary > 50000 order by salary desc limit 5";
    let result = format_sql(sql).expect("format failed");

    assert!(result.contains("SELECT"));
    assert!(result.contains("FROM"));
    assert!(result.contains("WHERE"));
    assert!(result.contains("ORDER"));
    assert!(result.contains("LIMIT"));

    // Verify expressions are preserved
    assert!(result.contains("dept = 'eng'"));
    assert!(result.contains("salary > 50000"));
    assert!(result.contains("5"));
}

#[test]
fn test_format_preserves_expression_logic() {
    let sql = "select price * quantity as total from orders where status in ('pending', 'shipped')";
    let result = format_sql(sql).expect("format failed");

    eprintln!("Formatted:\n{}", result);

    // Complex expressions should be preserved from source
    assert!(result.contains("price * quantity"));
    // NOTE: Currently the IN expression span doesn't include the left operand
    // This is a known limitation
    // Check that IN is uppercased and has the list
    assert!(result.contains("IN ("));
    assert!(result.contains("'pending'"));
    assert!(result.contains("'shipped'"));
}

#[test]
fn test_format_select_star() {
    let sql = "select * from users";
    let result = format_sql(sql).expect("format failed");

    // Default config has clauses_on_newlines = true
    assert!(result.contains("SELECT *"));
    assert!(result.contains("\nFROM"));
}

#[test]
fn a_run_of_operators_formats_byte_exact_however_long() {
    // Formatted SQL formats to itself: every operand and operator kept in
    // place, three operands or sixty-four thousand.
    for ops in [&["+"][..], &["-"], &["*"], &["/"], &["||"], &["+", "-"]] {
        for n in [3, 64_000] {
            let mut run = String::from("c0");
            for i in 1..n {
                run.push_str(&format!(" {} c{i}", ops[(i - 1) % ops.len()]));
            }
            let sql = format!("SELECT {run} AS x\nFROM t\nWHERE\n    y = {run};");
            let formatted = format_sql(&sql).expect("format failed");
            assert!(formatted == sql, "{ops:?}, {n} operands: {formatted:.200}");
        }
    }
}

// A column written with its qualifier formats with it, once, and is laid
// out as any other item of its list.

/// `sql` formatted in `dialect`, checked to keep every token and to format
/// to itself again.
fn formatted(dialect: &str, sql: &str) -> String {
    let dialect = dialect_from_name(dialect).expect("a dialect");
    let config = FormatterConfig {
        dialect: dialect.clone(),
        ..FormatterConfig::default()
    };
    let out = format_sql_with_config(sql, &config).expect("formats");
    verify_formatting_safe_with_dialect(sql, &out, &*dialect)
        .unwrap_or_else(|e| panic!("{sql:?} formatted as {out:?}: {e}"));
    let again = format_sql_with_config(&out, &config).expect("formats again");
    assert_eq!(again, out, "{sql:?} formats otherwise the second time");
    out
}

#[test]
fn a_qualified_replace_item_after_the_first_is_written_once() {
    assert_eq!(
        formatted("snowflake", "SELECT * REPLACE (a AS a, s.b AS b) FROM s"),
        "SELECT * REPLACE (a AS a,s.b AS b)\nFROM s"
    );
    assert_eq!(
        formatted("bigquery", "SELECT * REPLACE (s.a AS a, s.b AS b) FROM s"),
        "SELECT * REPLACE (s.a AS a,s.b AS b)\nFROM s"
    );
}

#[test]
fn a_foreach_over_a_qualified_array_keeps_the_qualifier() {
    assert_eq!(
        formatted(
            "postgres",
            "BEGIN\n  FOREACH x IN ARRAY r.arr LOOP\n    y := y + x;\n  END LOOP;\nEND;"
        ),
        "\nBEGIN\n    FOREACH x IN ARRAY r.arr LOOP\n        y := y + x;\n    END LOOP;\nEND;"
    );
}

#[test]
fn a_qualified_go_column_breaks_as_any_item() {
    // Only a bare `go` stays off the start of a line, where it would end
    // the batch.
    assert_eq!(
        formatted("mssql", "SELECT a FROM x GROUP BY a, x.go"),
        "SELECT a\nFROM x\nGROUP BY\n    a,\n    x.go"
    );
    assert_eq!(
        formatted("mssql", "SELECT a FROM x GROUP BY a, go"),
        "SELECT a\nFROM x\nGROUP BY\n    a, go"
    );
    assert_eq!(
        formatted(
            "mssql",
            "INSERT INTO t VALUES (aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, \
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, x.go), (1, 2, 3)"
        ),
        "INSERT INTO t\nVALUES (\n    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,\n    \
         bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,\n    x.go\n),\n\
         (\n    1,\n    2,\n    3\n)"
    );
}
