// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use lexega_syntax::parse_stmt_from_str;

/// Basic VALUES with simple integers
#[test]
fn test_values_basic_integers() {
    let sql = "SELECT * FROM (VALUES (1, 2), (3, 4));";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse basic VALUES with integers"
    );
}

/// VALUES with string literals
#[test]
fn test_values_with_strings() {
    let sql = "SELECT * FROM (VALUES (1, 'one'), (2, 'two'), (3, 'three'));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with strings");
}

/// VALUES with table alias
#[test]
fn test_values_with_table_alias() {
    let sql = "SELECT * FROM (VALUES (1, 'one'), (2, 'two')) AS v1;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with table alias");
}

/// VALUES with table and column aliases
#[test]
fn test_values_with_column_aliases() {
    let sql = "SELECT c1, c2 FROM (VALUES (1, 'one'), (2, 'two')) AS v1 (c1, c2);";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse VALUES with column aliases"
    );
}

/// VALUES with positional column reference
#[test]
fn test_values_with_positional_reference() {
    let sql = "SELECT column1, $2 FROM (VALUES (1, 'one'), (2, 'two'), (3, 'three'));";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse VALUES with positional reference"
    );
}

/// VALUES with JOIN
#[test]
fn test_values_with_join() {
    let sql = "SELECT v1.$2, v2.$2 FROM (VALUES (1, 'one'), (2, 'two')) AS v1 INNER JOIN (VALUES (1, 'One'), (3, 'three')) AS v2 WHERE v2.$1 = v1.$1;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with JOIN");
}

/// Single row VALUES
#[test]
fn test_values_single_row() {
    let sql = "SELECT * FROM (VALUES (42, 'answer'));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse single row VALUES");
}

/// Single column VALUES
#[test]
fn test_values_single_column() {
    let sql = "SELECT * FROM (VALUES (1), (2), (3));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse single column VALUES");
}

/// VALUES with NULL
#[test]
fn test_values_with_null() {
    let sql = "SELECT * FROM (VALUES (1, NULL), (2, 'two'), (NULL, 'three'));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with NULL");
}

/// VALUES with boolean literals
#[test]
fn test_values_with_booleans() {
    let sql = "SELECT * FROM (VALUES (1, TRUE), (2, FALSE), (3, TRUE));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with booleans");
}

/// VALUES with decimal numbers
#[test]
fn test_values_with_decimals() {
    let sql = "SELECT * FROM (VALUES (1.5, 2.7), (3.14, 2.71));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with decimals");
}

/// VALUES with negative numbers
#[test]
fn test_values_with_negative_numbers() {
    let sql = "SELECT * FROM (VALUES (-1, -2), (3, -4), (-5, 6));";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse VALUES with negative numbers"
    );
}

/// VALUES with expressions
#[test]
fn test_values_with_expressions() {
    let sql = "SELECT * FROM (VALUES (1+1, 2*3), (5-2, 10/2));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with expressions");
}

/// VALUES in a CTE
#[test]
fn test_values_in_cte() {
    let sql =
        "WITH numbers AS (SELECT * FROM (VALUES (1), (2), (3)) AS t(n)) SELECT * FROM numbers;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES in CTE");
}

/// VALUES with WHERE clause
#[test]
fn test_values_with_where() {
    let sql = "SELECT * FROM (VALUES (1, 'a'), (2, 'b'), (3, 'c')) AS v WHERE column1 > 1;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with WHERE clause");
}

/// VALUES with ORDER BY
#[test]
fn test_values_with_order_by() {
    let sql = "SELECT * FROM (VALUES (3, 'c'), (1, 'a'), (2, 'b')) AS v ORDER BY column1;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with ORDER BY");
}

/// VALUES with LIMIT
#[test]
fn test_values_with_limit() {
    let sql = "SELECT * FROM (VALUES (1), (2), (3), (4), (5)) AS v LIMIT 3;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with LIMIT");
}

/// Multiple VALUES in UNION
#[test]
fn test_values_with_union() {
    let sql = "SELECT * FROM (VALUES (1, 'a')) UNION SELECT * FROM (VALUES (2, 'b'));";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse multiple VALUES with UNION"
    );
}

/// VALUES with CAST
#[test]
fn test_values_with_cast() {
    let sql = "SELECT * FROM (VALUES (CAST('2024-01-01' AS DATE), 100), (CAST('2024-01-02' AS DATE), 200));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with CAST");
}

/// VALUES with function calls
#[test]
fn test_values_with_functions() {
    let sql = "SELECT * FROM (VALUES (UPPER('hello'), LOWER('WORLD')), (LEFT('test', 2), RIGHT('test', 2)));";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse VALUES with function calls"
    );
}

/// VALUES with mixed types
#[test]
fn test_values_mixed_types() {
    let sql = "SELECT * FROM (VALUES (1, 'text', 3.14, TRUE, NULL));";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with mixed types");
}

/// VALUES with date literals
#[test]
fn test_values_with_date_literals() {
    let sql = "SELECT * FROM (VALUES ('2024-01-01', 100), ('2024-01-02', 200)) AS sales(sale_date, amount);";
    let result = parse_stmt_from_str(sql);
    assert!(
        result.is_some(),
        "Failed to parse VALUES with date literals"
    );
}

/// VALUES with LEFT JOIN
#[test]
fn test_values_with_left_join() {
    let sql = "SELECT * FROM (VALUES (1, 'a'), (2, 'b')) AS v1 LEFT JOIN (VALUES (1, 'x'), (3, 'y')) AS v2 ON v1.column1 = v2.column1;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with LEFT JOIN");
}

/// VALUES with aggregation
#[test]
fn test_values_with_aggregation() {
    let sql = "SELECT column1, SUM(column2) FROM (VALUES (1, 10), (1, 20), (2, 30)) AS v GROUP BY column1;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with aggregation");
}

/// Large VALUES (many rows)
#[test]
fn test_values_many_rows() {
    let sql =
        "SELECT * FROM (VALUES (1), (2), (3), (4), (5), (6), (7), (8), (9), (10)) AS numbers;";
    let result = parse_stmt_from_str(sql);
    assert!(result.is_some(), "Failed to parse VALUES with many rows");
}

/// Databricks writes a row of one expression without parentheses; a
/// parenthesized list is still a row of its items. Formatting keeps every
/// token, parentheses included.
#[test]
fn test_values_rows_without_parentheses() {
    use lexega_syntax::ast::{AstQuery, AstStmt};
    let dialect = lexega_syntax::dialect::databricks();
    let rows_of = |stmt: &AstStmt| -> Vec<usize> {
        match stmt {
            AstStmt::Query(AstQuery::Values(query)) => {
                query.values.rows.iter().map(Vec::len).collect()
            }
            AstStmt::Insert(insert) => insert.values_rows.iter().map(Vec::len).collect(),
            other => panic!("a VALUES query or an INSERT: {other:?}"),
        }
    };
    for (sql, rows) in [
        ("VALUES 1, 2, 3", vec![1, 1, 1]),
        ("VALUES 1, (2 + 3) * 4", vec![1, 1]),
        ("VALUES (1, 'a'), (2, 'b')", vec![2, 2]),
        ("VALUES (1), 2", vec![1, 1]),
        ("INSERT INTO t VALUES 1, (2 + 3) * 4", vec![1, 1]),
        ("INSERT INTO t VALUES (1, 2), 3", vec![2, 1]),
    ] {
        let script = lexega_syntax::parse_sql_with_dialect(sql, dialect.as_ref()).expect("parses");
        assert_eq!(script.stmts.len(), 1, "{sql}");
        assert_eq!(rows_of(&script.stmts[0]), rows, "{sql}");
        let config = lexega_syntax::FormatterConfig {
            dialect: dialect.clone(),
            ..Default::default()
        };
        let formatted = lexega_syntax::format_sql_with_config(sql, &config).expect("formats");
        lexega_syntax::verify_formatting_safe_with_dialect(sql, &formatted, dialect.as_ref())
            .expect("keeps every token");
    }
    // Snowflake has no such row.
    let snowflake = lexega_syntax::dialect::snowflake();
    let script = lexega_syntax::parse_sql_with_dialect("VALUES 1, 2", snowflake.as_ref());
    assert!(
        script.map_or(true, |script| !matches!(
            script.stmts.first(),
            Some(AstStmt::Query(AstQuery::Values(_)))
        )),
        "Snowflake reads no bare row"
    );
}
