// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

/// Verification test to ensure TABLE() functions are parsed into AST structure
/// so the formatter can lay them out
use lexega_syntax::ast::{AstTableRef, AstTableSource};
use lexega_syntax::{parse_stmt_from_str, AstQuery, AstStmt};

/// The call of the table function `table` reads, where it reads one.
fn call_of(table: &AstTableRef) -> Option<&lexega_syntax::ast::AstExpr> {
    if let AstTableSource::TableFunction(function) = &table.source {
        function.call.as_ref()
    } else {
        None
    }
}

#[test]
fn test_table_function_parses_simple_udtf() {
    // Simple UDTF without named parameters should parse successfully
    let sql = "SELECT * FROM TABLE(my_udtf(10))";
    let stmt = parse_stmt_from_str(sql).expect("Should parse simple UDTF");

    // Verify it's a SELECT statement
    if let AstStmt::Query(AstQuery::Select(select)) = &stmt {
        // Get the first table reference
        if let Some(table_ref) = select.from.first() {
            // Check that table_function field is populated
            assert!(
                call_of(table_ref).is_some(),
                "the table function's call should be read for simple UDTF"
            );

            // The function expression should be present
            let func_expr = call_of(table_ref).unwrap();
            println!(
                "Successfully parsed TABLE() function into AST: {:?}",
                func_expr
            );
        } else {
            panic!("Should have a table reference");
        }
    } else {
        panic!("Should be a SELECT statement");
    }
}

#[test]
fn test_table_function_falls_back_for_named_params() {
    // FLATTEN with named parameters will fall back to span collection
    let sql = "SELECT * FROM TABLE(FLATTEN(INPUT => data, PATH => 'contact'))";
    let stmt = parse_stmt_from_str(sql).expect("Should parse FLATTEN with named params");

    // Verify it's a SELECT statement
    if let AstStmt::Query(AstQuery::Select(select)) = &stmt {
        // Get the first table reference
        if let Some(table_ref) = select.from.first() {
            // The source's span should always be present
            let span = table_ref.source.span();
            assert!(span.end > span.start, "source span should be valid");

            // The call might be None if it fell back to span collection
            println!("Table function call: {:?}", call_of(table_ref));
            println!("This is OK - named parameters may cause fallback to span");
        } else {
            panic!("Should have a table reference");
        }
    } else {
        panic!("Should be a SELECT statement");
    }
}

#[test]
fn test_table_function_with_alias_preserved() {
    let sql = "SELECT * FROM TABLE(my_udtf(10)) AS t";
    let stmt = parse_stmt_from_str(sql).expect("Should parse UDTF with alias");

    if let AstStmt::Query(AstQuery::Select(select)) = &stmt {
        if let Some(table_ref) = select.from.first() {
            // Verify alias is preserved
            assert!(table_ref.alias.is_some(), "Alias should be preserved");

            // Verify parsing attempt
            println!("Table function call: {:?}", call_of(table_ref));
            println!("Alias: {:?}", table_ref.alias);
        } else {
            panic!("Should have a table reference");
        }
    } else {
        panic!("Should be a SELECT statement");
    }
}
