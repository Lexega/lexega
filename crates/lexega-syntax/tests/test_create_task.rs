// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Tests for CREATE TASK statement parsing
//!
//! Verifies that CREATE TASK statements are correctly parsed and formatted.

use lexega_syntax::{format_sql, verify_formatting_safe};

/// Test basic CREATE TASK parsing
#[test]
fn test_create_task_basic() {
    let sql = "CREATE TASK my_task AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with WAREHOUSE
#[test]
fn test_create_task_warehouse() {
    let sql = "CREATE TASK my_task WAREHOUSE = compute_wh AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE OR REPLACE TASK
#[test]
fn test_create_or_replace_task() {
    let sql = "CREATE OR REPLACE TASK my_task WAREHOUSE = wh AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK IF NOT EXISTS
#[test]
fn test_create_task_if_not_exists() {
    let sql = "CREATE TASK IF NOT EXISTS my_task AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with SCHEDULE
#[test]
fn test_create_task_schedule() {
    let sql = "CREATE TASK my_task SCHEDULE = '5 MINUTES' AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with CRON schedule
#[test]
fn test_create_task_cron() {
    let sql = "CREATE TASK my_task SCHEDULE = 'USING CRON 0 9 * * * UTC' AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with AFTER (predecessor task)
#[test]
fn test_create_task_after() {
    let sql = "CREATE TASK my_task AFTER parent_task AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with multiple AFTER tasks
#[test]
fn test_create_task_after_multiple() {
    let sql = "CREATE TASK my_task AFTER task1, task2, task3 AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with WHEN condition
#[test]
fn test_create_task_when() {
    let sql = "CREATE TASK my_task WHEN SYSTEM$STREAM_HAS_DATA('mystream') AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with EXECUTE AS OWNER
#[test]
fn test_create_task_execute_as_owner() {
    let sql = "CREATE TASK my_task EXECUTE AS OWNER AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with EXECUTE AS CALLER
#[test]
fn test_create_task_execute_as_caller() {
    let sql = "CREATE TASK my_task EXECUTE AS CALLER AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK CLONE
#[test]
fn test_create_task_clone() {
    let sql = "CREATE TASK my_clone CLONE source_task;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with WITH TAG
#[test]
fn test_create_task_with_tag() {
    let sql = "CREATE TASK my_task WITH TAG (cost_center = 'sales') AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with COMMENT
#[test]
fn test_create_task_comment() {
    let sql = "CREATE TASK my_task COMMENT = 'Daily ETL task' AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with many properties
#[test]
fn test_create_task_comprehensive() {
    let sql = r#"CREATE OR REPLACE TASK db.schema.my_task
  WAREHOUSE = compute_wh
  SCHEDULE = '5 MINUTES'
  ALLOW_OVERLAPPING_EXECUTION = FALSE
  USER_TASK_TIMEOUT_MS = 3600000
  SUSPEND_TASK_AFTER_NUM_FAILURES = 3
  COMMENT = 'Test task'
AS
  INSERT INTO target SELECT * FROM source;"#;
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with qualified name
#[test]
fn test_create_task_qualified_name() {
    let sql = "CREATE TASK mydb.myschema.my_task AS SELECT 1;";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// Test CREATE TASK with stored procedure call
#[test]
fn test_create_task_call() {
    let sql = "CREATE TASK my_task AS CALL my_procedure();";
    let formatted = format_sql(sql).expect("should parse");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// The one statement `sql` holds, which must be read whole.
fn one_statement(sql: &str) -> lexega_syntax::AstStmt {
    let script = lexega_syntax::parse_sql(sql).expect("should parse");
    let [stmt] = script.stmts.as_slice() else {
        panic!("{sql}: expected one statement, got {:?}", script.stmts);
    };
    stmt.clone()
}

/// A task whose body is a scripting block holds the whole block, `END` included.
#[test]
fn test_create_task_block_body_is_one_statement() {
    for sql in [
        "CREATE TASK t WAREHOUSE = w SCHEDULE = '1 minute' AS BEGIN SELECT 1; END;",
        "CREATE TASK t AS BEGIN LET s := 'DELETE FROM o WHERE id = ' || :v; EXECUTE IMMEDIATE :s; END;",
        "CREATE TASK t AS DECLARE n INT DEFAULT 1; BEGIN SELECT :n; END;",
    ] {
        let lexega_syntax::AstStmt::CreateTask(task) = one_statement(sql) else {
            panic!("{sql}: not a CREATE TASK");
        };
        assert!(
            matches!(task.body.as_ref(), Some(Ok(body)) if matches!(**body, lexega_syntax::AstStmt::Block { .. })),
            "{sql}: body {:?}",
            task.body
        );
        let formatted = format_sql(sql).expect("should format");
        verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
    }
}

/// `BEGIN TRANSACTION` as a task's body stays a transaction statement.
#[test]
fn test_create_task_transaction_body_is_no_block() {
    let sql = "CREATE TASK t AS BEGIN TRANSACTION;";
    let lexega_syntax::AstStmt::CreateTask(task) = one_statement(sql) else {
        panic!("not a CREATE TASK");
    };
    assert!(
        matches!(task.body.as_ref(), Some(Ok(body)) if !matches!(**body, lexega_syntax::AstStmt::Block { .. })),
        "body {:?}",
        task.body
    );
}

/// `ALTER TASK … MODIFY AS` takes a scripting block too.
#[test]
fn test_alter_task_modify_as_block_is_one_statement() {
    let sql = "ALTER TASK t MODIFY AS BEGIN SELECT 1; END;";
    assert!(matches!(
        one_statement(sql),
        lexega_syntax::AstStmt::AlterTask(_)
    ));
}

/// A task's `WHEN` condition is an expression; text that is not one is kept
/// unread and the statement is read in part.
#[test]
fn test_create_task_when_is_an_expression() {
    let sql = "CREATE TASK t WAREHOUSE = w WHEN SYSTEM$STREAM_HAS_DATA('s') AND x > 1 AS SELECT 1;";
    let lexega_syntax::AstStmt::CreateTask(task) = one_statement(sql) else {
        panic!("not a CREATE TASK");
    };
    let Some(Ok(condition)) = task.when.as_ref() else {
        panic!("when {:?}", task.when);
    };
    let text = |s: lexega_syntax::lexer::Span| &sql[s.start as usize..s.end as usize];
    assert_eq!(
        text(condition.span()),
        "SYSTEM$STREAM_HAS_DATA('s') AND x > 1"
    );
    assert_eq!(
        task.when_span.map(text),
        Some("WHEN SYSTEM$STREAM_HAS_DATA('s') AND x > 1")
    );
    assert!(one_statement(sql).unread().is_empty());
    let formatted = format_sql(sql).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");

    let bad = "CREATE TASK t WHEN x > > 1 AS SELECT 1;";
    let stmt = one_statement(bad);
    let lexega_syntax::AstStmt::CreateTask(task) = &stmt else {
        panic!("not a CREATE TASK");
    };
    assert!(matches!(task.when, Some(Err(_))), "when {:?}", task.when);
    assert_eq!(stmt.unread().len(), 1);
}

/// `ALTER TASK … MODIFY WHEN` holds its condition as an expression.
#[test]
fn test_alter_task_modify_when_is_an_expression() {
    let sql = "ALTER TASK t MODIFY WHEN SYSTEM$STREAM_HAS_DATA('s');";
    let lexega_syntax::AstStmt::AlterTask(task) = one_statement(sql) else {
        panic!("not an ALTER TASK");
    };
    let lexega_syntax::ast::AstAlterTaskActionKind::ModifyWhen {
        condition_span,
        condition,
        ..
    } = &task.action.kind
    else {
        panic!("action {:?}", task.action.kind);
    };
    assert_eq!(
        &sql[condition_span.start as usize..condition_span.end as usize],
        "SYSTEM$STREAM_HAS_DATA('s')"
    );
    assert!(condition.is_ok());
    let formatted = format_sql(sql).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");
}

/// A pipe holds the `COPY INTO` it loads with as a body statement; text that
/// is not one statement is kept unread.
#[test]
fn test_create_pipe_copy_is_a_statement() {
    let sql =
        "CREATE PIPE p AUTO_INGEST = TRUE AS COPY INTO t FROM @s FILE_FORMAT = (TYPE = 'JSON');";
    let stmt = one_statement(sql);
    let lexega_syntax::AstStmt::CreatePipe(pipe) = &stmt else {
        panic!("not a CREATE PIPE");
    };
    assert!(matches!(pipe.copy, Some(Ok(_))), "copy {:?}", pipe.copy);
    assert!(stmt.unread().is_empty());
    let bodies = stmt.bodies();
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0].role, lexega_syntax::ast::BodyRole::Routine);
    let formatted = format_sql(sql).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve tokens");

    let bad = "CREATE PIPE p AS COPY INTO ;";
    let stmt = one_statement(bad);
    let lexega_syntax::AstStmt::CreatePipe(pipe) = &stmt else {
        panic!("not a CREATE PIPE");
    };
    assert!(matches!(pipe.copy, Some(Err(_))), "copy {:?}", pipe.copy);
    assert_eq!(stmt.unread().len(), 1);
    assert!(stmt.bodies().is_empty());
    // A `;` inside the body's parentheses ends no statement: the body that
    // stops there is not the whole body, which is kept unread, one statement.
    let split =
        "CREATE PIPE p AS COPY INTO t FROM (SELECT $1 FROM @s;) FILE_FORMAT = (TYPE = 'JSON');";
    let script = lexega_syntax::parse_sql(split).expect("parses");
    assert_eq!(script.stmts.len(), 1, "{:?}", script.stmts);
    let lexega_syntax::AstStmt::CreatePipe(pipe) = &script.stmts[0] else {
        panic!("not a CREATE PIPE");
    };
    assert!(matches!(pipe.copy, Some(Err(_))), "copy {:?}", pipe.copy);
}
