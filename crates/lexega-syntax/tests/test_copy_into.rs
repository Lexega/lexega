// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! UNIT TESTS: COPY INTO statement parsing with AST validation.
//!
//! Unit tests with inline SQL and AST structure validation: they verify
//! specific AST node types.

use lexega_syntax::ast::{AstCopyOption, AstSettingValueKind};
use lexega_syntax::{dialect, parse_sql_with_dialect, try_parse_stmt_from_str, AstStmt};

#[test]
fn test_copy_into_table_basic() {
    let sql = "COPY INTO my_table FROM @my_stage";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoTable { .. } => {
                println!("✓ Successfully parsed COPY INTO <table>");
            }
            _ => panic!("Expected CopyIntoTable, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_table_with_file_format() {
    let sql =
        "COPY INTO orders FROM @my_stage/data/ FILE_FORMAT = (TYPE = CSV FIELD_DELIMITER = ',')";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoTable { .. } => {
                println!("✓ Successfully parsed COPY INTO <table> with FILE_FORMAT");
            }
            _ => panic!("Expected CopyIntoTable, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_location_basic() {
    let sql = "COPY INTO @my_stage FROM my_table";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoLocation { .. } => {
                println!("✓ Successfully parsed COPY INTO <location>");
            }
            _ => panic!("Expected CopyIntoLocation, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_location_from_query() {
    let sql = "COPY INTO @my_stage FROM (SELECT * FROM orders WHERE status = 'COMPLETE')";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoLocation { .. } => {
                println!("✓ Successfully parsed COPY INTO <location> FROM query");
            }
            _ => panic!("Expected CopyIntoLocation, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_s3_location() {
    let sql = "COPY INTO 's3://mybucket/data/' FROM my_table FILE_FORMAT = (TYPE = PARQUET)";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoLocation { .. } => {
                println!("✓ Successfully parsed COPY INTO S3 location");
            }
            _ => panic!("Expected CopyIntoLocation, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_table_from_s3() {
    let sql = "COPY INTO orders FROM 's3://mybucket/data/' CREDENTIALS = (AWS_KEY_ID='xxx' AWS_SECRET_KEY='yyy')";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoTable { .. } => {
                println!("✓ Successfully parsed COPY INTO <table> FROM S3");
            }
            _ => panic!("Expected CopyIntoTable, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_with_partition_by() {
    let sql = "COPY INTO @stage/path/ FROM my_table PARTITION BY (region, year)";
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoLocation { .. } => {
                println!("✓ Successfully parsed COPY INTO with PARTITION BY");
            }
            _ => panic!("Expected CopyIntoLocation, got {:?}", stmt),
        }
    }
}

#[test]
fn test_copy_into_complex_options() {
    let sql = r#"COPY INTO my_table 
        FROM @my_stage/data/
        FILES = ('file1.csv', 'file2.csv')
        PATTERN = '.*sales.*\\.csv'
        FILE_FORMAT = (TYPE = CSV SKIP_HEADER = 1 FIELD_OPTIONALLY_ENCLOSED_BY = '"')
        ON_ERROR = CONTINUE
        FORCE = TRUE"#;
    let result = try_parse_stmt_from_str(sql);
    assert!(result.is_ok(), "Failed to parse: {:?}", result.err());

    if let Ok(stmt) = result {
        match stmt {
            AstStmt::CopyIntoTable { .. } => {
                println!("✓ Successfully parsed COPY INTO with complex options");
            }
            _ => panic!("Expected CopyIntoTable, got {:?}", stmt),
        }
    }
}

// A Databricks `COPY_OPTIONS (…)` is read as a property list: each entry
// a copy option, its value kind that of its one token, `List` for a
// parenthesised value and `Other` for any other.

fn copy_options(sql: &str) -> Vec<AstCopyOption> {
    let script = parse_sql_with_dialect(sql, &*dialect::databricks())
        .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    let [AstStmt::CopyIntoTable { copy_options, .. }] = <[AstStmt; 1]>::try_from(script.stmts)
        .unwrap_or_else(|stmts| panic!("{sql}: expected one statement, got {stmts:?}"))
    else {
        panic!("{sql}: not read as COPY INTO <table>");
    };
    copy_options
}

/// Each option the list holds: its key, its value and the value's kind.
fn listed(sql: &str) -> Vec<(&str, &str, AstSettingValueKind)> {
    let list_start = sql.find("COPY_OPTIONS").expect("a COPY_OPTIONS list") as u32;
    copy_options(sql)
        .into_iter()
        .filter(|option| option.span.start > list_start)
        .map(|option| {
            let text = |span: lexega_syntax::Span| &sql[span.start as usize..span.end as usize];
            (
                text(option.name_span),
                text(option.value_span),
                option.value_kind,
            )
        })
        .collect()
}

#[test]
fn each_entry_is_a_copy_option() {
    let sql = "COPY INTO t FROM 's3://b/p/' FILEFORMAT = CSV \
               COPY_OPTIONS ('force' = 'true', 'mergeSchema' 'false')";
    assert_eq!(
        listed(sql),
        [
            ("'force'", "'true'", AstSettingValueKind::String),
            ("'mergeSchema'", "'false'", AstSettingValueKind::String),
        ]
    );
}

#[test]
fn a_value_of_more_than_one_token_is_a_list_or_other() {
    let sql = "COPY INTO t FROM 's3://b/p/' FILEFORMAT = CSV \
               COPY_OPTIONS ('a' = 1, 'b' = x, 'c' = (1, 2), 'd' = -1)";
    assert_eq!(
        listed(sql),
        [
            ("'a'", "1", AstSettingValueKind::Number),
            ("'b'", "x", AstSettingValueKind::Name),
            ("'c'", "(1, 2)", AstSettingValueKind::List),
            ("'d'", "-1", AstSettingValueKind::Other),
        ]
    );
}

#[test]
fn a_list_with_an_entry_of_no_value_holds_no_copy_option() {
    let sql = "COPY INTO t FROM 's3://b/p/' FILEFORMAT = CSV COPY_OPTIONS ('force', 'a' = 1)";
    assert_eq!(listed(sql), []);
}
