// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Test that reserved keywords can be used as identifiers when double-quoted
//! Based on Snowflake documentation on identifiers

use lexega_syntax::{
    ast::*, dialect, format_sql_with_config, parse_sql_with_dialect, parse_stmt_from_str,
    verify_formatting_safe_with_dialect, DialectRef, FormatterConfig,
};

// Helper to unwrap ProjectionItem to SelectItem for tests
fn as_select_item(item: &ProjectionItem) -> &AstSelectItem {
    match &item.kind {
        ProjectionItemKind::SelectItem(s) => s,
        _ => panic!("Expected SelectItem in projection"),
    }
}

fn parse_select(sql: &str) -> AstSelect {
    let stmt = parse_stmt_from_str(sql).expect("Failed to parse");
    match stmt {
        AstStmt::Query(AstQuery::Select(select)) => select.as_ref().clone(),
        _ => panic!("Expected SELECT statement"),
    }
}

#[test]
fn test_double_quoted_keyword_as_column_alias() {
    // Column alias using a reserved keyword with double quotes
    let sql = r#"SELECT id AS "first", name AS "last" FROM users"#;
    let select = parse_select(sql);

    // Should parse successfully
    match &select.projection.kind {
        AstProjectionKind::Columns(items) => {
            assert_eq!(items.len(), 2);
            assert!(
                as_select_item(&items[0]).alias.is_some(),
                "Expected alias on first column"
            );
            assert!(
                as_select_item(&items[1]).alias.is_some(),
                "Expected alias on second column"
            );
        }
        _ => panic!("Expected column projection"),
    }
}

#[test]
fn test_unquoted_keyword_as_alias_lenient_parser() {
    // Our parser is lenient and accepts unquoted keywords as aliases
    // This is more permissive than strictly necessary but user-friendly
    let sql = "SELECT id AS first, name AS last FROM users";
    let select = parse_select(sql);

    match &select.projection.kind {
        AstProjectionKind::Columns(items) => {
            assert_eq!(items.len(), 2);
        }
        _ => panic!("Expected column projection"),
    }
}

#[test]
fn test_double_quoted_keyword_as_table_name() {
    // Table name using a reserved keyword with double quotes
    let sql = r#"SELECT * FROM "select""#;
    let select = parse_select(sql);

    assert_eq!(select.from.len(), 1);
}

#[test]
fn test_pivot_with_quoted_keyword_aliases() {
    // PIVOT with double-quoted keyword aliases
    let sql = r#"SELECT * FROM sales PIVOT(SUM(amount) FOR quarter IN ('Q1' AS "first", 'Q2' AS "second"))"#;
    let select = parse_select(sql);

    assert_eq!(select.from.len(), 1);
    assert!(select.from[0].pivot.is_some());

    let pivot = select.from[0].pivot.as_ref().unwrap();
    match &pivot.in_values {
        AstPivotInValues::ValueList(values) => {
            assert_eq!(values.len(), 2);
            assert!(values[0].alias.is_some(), "Expected alias for first value");
            assert!(values[1].alias.is_some(), "Expected alias for second value");
        }
        _ => panic!("Expected value list"),
    }
}

#[test]
fn test_pivot_with_unquoted_keyword_aliases_lenient() {
    // Our lenient parser accepts unquoted keywords as aliases
    let sql =
        "SELECT * FROM sales PIVOT(SUM(amount) FOR quarter IN ('Q1' AS first, 'Q2' AS second))";
    let select = parse_select(sql);

    assert_eq!(select.from.len(), 1);
    assert!(select.from[0].pivot.is_some());

    let pivot = select.from[0].pivot.as_ref().unwrap();
    match &pivot.in_values {
        AstPivotInValues::ValueList(values) => {
            assert_eq!(values.len(), 2);
            assert!(values[0].alias.is_some(), "Expected alias for first value");
            assert!(values[1].alias.is_some(), "Expected alias for second value");
        }
        _ => panic!("Expected value list"),
    }
}

#[test]
fn test_unpivot_with_quoted_keyword_aliases() {
    // UNPIVOT with double-quoted keyword aliases
    let sql = r#"SELECT * FROM data UNPIVOT(value FOR name IN (jan AS "first", feb AS "last"))"#;
    let select = parse_select(sql);

    assert_eq!(select.from.len(), 1);
    assert!(select.from[0].unpivot.is_some());

    let unpivot = select.from[0].unpivot.as_ref().unwrap();
    assert_eq!(unpivot.columns.len(), 2);
    assert!(unpivot.columns[0].alias.is_some());
    assert!(unpivot.columns[1].alias.is_some());
}

#[test]
fn test_non_keyword_identifiers_work_normally() {
    // Non-keyword identifiers should work without quotes
    let sql = "SELECT id AS q1, name AS q2 FROM users";
    let select = parse_select(sql);

    match &select.projection.kind {
        AstProjectionKind::Columns(items) => {
            assert_eq!(items.len(), 2);
        }
        _ => panic!("Expected column projection"),
    }
}

#[test]
fn test_real_snowflake_query_keyword_as_table_alias() {
    // Real Snowflake query using 'directed' (a keyword) as a table alias
    // This is the actual query that motivated the keyword-as-identifier work
    let sql = r#"
        SELECT 
            directed.menu_item_name
        FROM menu AS directed,
        LATERAL FLATTEN(input => directed.options) obj
    "#;
    let select = parse_select(sql);

    // The key achievement: this parses successfully without errors
    // 'directed' is a keyword (DIRECTED JOIN) but works as a table alias

    // Should parse the FROM clause
    assert!(
        !select.from.is_empty(),
        "Expected at least one table in FROM clause"
    );

    // First table should have an alias ('directed')
    assert!(
        select.from[0].alias.is_some(),
        "Expected alias on first table"
    );

    // Projection should have one column (directed.menu_item_name)
    match &select.projection.kind {
        AstProjectionKind::Columns(items) => {
            assert_eq!(items.len(), 1, "Expected one column in projection");
        }
        _ => panic!("Expected column projection"),
    }
}

// A `CREATE TABLE` column may be named by a keyword: the column's name is
// the item's first word, whatever the word, and the formatter writes it.
// A word that leads a constraint leads one where what follows continues
// it, or where the dialect reserves the word.

fn dialects() -> [(&'static str, DialectRef); 7] {
    [
        ("snowflake", dialect::snowflake()),
        ("bigquery", dialect::bigquery()),
        ("postgres", dialect::postgres()),
        ("databricks", dialect::databricks()),
        ("mysql", dialect::mysql()),
        ("mssql", dialect::mssql()),
        ("redshift", dialect::redshift()),
    ]
}

fn dialect_named(name: &str) -> DialectRef {
    dialects()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, d)| d)
        .unwrap_or_else(|| panic!("no dialect {name}"))
}

fn table_in(name: &str, dialect: &DialectRef, sql: &str) -> AstCreateTable {
    let script =
        parse_sql_with_dialect(sql, &**dialect).unwrap_or_else(|e| panic!("{name}: {sql}: {e:?}"));
    let [AstStmt::CreateTable(table)] = <[AstStmt; 1]>::try_from(script.stmts)
        .unwrap_or_else(|stmts| panic!("{name}: {sql}: expected one statement, got {stmts:?}"))
    else {
        panic!("{name}: {sql}: not read as CREATE TABLE");
    };
    *table
}

/// The names of the table's columns, as written.
fn column_names<'a>(sql: &'a str, table: &AstCreateTable) -> Vec<&'a str> {
    table
        .columns
        .iter()
        .map(|column| {
            let span = column
                .name_span
                .unwrap_or_else(|| panic!("{sql}: a column with no name"));
            &sql[span.start as usize..span.end as usize]
        })
        .collect()
}

/// `sql` formats, keeps every token, and formats to the same text again.
fn formats_stably(name: &str, dialect: &DialectRef, sql: &str) {
    let config = FormatterConfig {
        dialect: dialect.clone(),
        ..Default::default()
    };
    let formatted =
        format_sql_with_config(sql, &config).unwrap_or_else(|e| panic!("{name}: {sql}: {e:?}"));
    verify_formatting_safe_with_dialect(sql, &formatted, &**dialect)
        .unwrap_or_else(|e| panic!("{name}: {sql}: {e}\n{formatted}"));
    let again = format_sql_with_config(&formatted, &config)
        .unwrap_or_else(|e| panic!("{name}: {formatted}: {e:?}"));
    assert_eq!(again, formatted, "{name}: {sql}: formats differently twice");
}

#[test]
fn a_keyword_names_a_column_in_every_dialect() {
    let words = [
        "row",
        "value",
        "values",
        "key",
        "first",
        "after",
        "comment",
        "cluster",
        "partition",
        "exclude",
    ];
    for (name, dialect) in dialects() {
        for word in words {
            // MySQL and T-SQL reserve `KEY`: it leads an index definition.
            if matches!(name, "mysql" | "mssql") && word == "key" {
                continue;
            }
            for sql in [
                format!("CREATE TABLE t (a INT, {word} INT, b INT)"),
                format!("CREATE TABLE t ({word} VARCHAR(10) NOT NULL, b INT)"),
                format!("CREATE TABLE t (a INT, {word} INT DEFAULT 0)"),
            ] {
                let table = table_in(name, &dialect, &sql);
                let names = column_names(&sql, &table);
                assert!(
                    names.contains(&word),
                    "{name}: {sql}: columns {names:?}, constraints {}",
                    table.constraints.len()
                );
                assert!(table.constraints.is_empty(), "{name}: {sql}");
                formats_stably(name, &dialect, &sql);
            }
        }
    }
}

#[test]
fn a_constraint_word_names_a_column_where_the_dialect_does_not_reserve_it() {
    let cases = [
        (
            "snowflake",
            "CREATE TABLE t (primary INT, foreign INT, constraint INT)",
            vec!["primary", "foreign", "constraint"],
        ),
        (
            "bigquery",
            "CREATE TABLE t (primary INT, unique INT, check INT, foreign INT, constraint INT, key INT, index INT)",
            vec!["primary", "unique", "check", "foreign", "constraint", "key", "index"],
        ),
        (
            "databricks",
            "CREATE TABLE t (primary INT, unique STRING, check INT, foreign INT, constraint INT)",
            vec!["primary", "unique", "check", "foreign", "constraint"],
        ),
    ];
    for (name, sql, expected) in cases {
        let dialect = dialect_named(name);
        let table = table_in(name, &dialect, sql);
        assert_eq!(column_names(sql, &table), expected, "{name}: {sql}");
        assert!(table.constraints.is_empty(), "{name}: {sql}");
        formats_stably(name, &dialect, sql);
    }
}

#[test]
fn a_constraint_is_read_as_one_in_every_dialect() {
    let constraints = [
        "PRIMARY KEY (a)",
        "CONSTRAINT pk PRIMARY KEY (a)",
        "UNIQUE (a)",
        "CONSTRAINT u UNIQUE (a)",
        "CHECK (a > 0)",
        "CONSTRAINT c CHECK (a > 0)",
        "FOREIGN KEY (a) REFERENCES u (b)",
        "CONSTRAINT fk FOREIGN KEY (a) REFERENCES u (b)",
    ];
    for (name, dialect) in dialects() {
        for constraint in constraints {
            let sql = format!("CREATE TABLE t (a INT, b INT, {constraint})");
            let table = table_in(name, &dialect, &sql);
            assert_eq!(column_names(&sql, &table), ["a", "b"], "{name}: {sql}");
            assert_eq!(table.constraints.len(), 1, "{name}: {sql}");
            formats_stably(name, &dialect, &sql);
        }
    }
}

#[test]
fn a_template_block_before_a_column_is_written() {
    let snowflake = dialect::snowflake();
    for sql in [
        "CREATE TABLE t (a INT, {% if x %} b INT, {% endif %} c INT)",
        "CREATE TABLE t (a INT, {% if x %} row INT, {% endif %} c INT)",
    ] {
        let table = table_in("snowflake", &snowflake, sql);
        assert_eq!(column_names(sql, &table).len(), 3, "{sql}");
        formats_stably("snowflake", &snowflake, sql);
    }
}
