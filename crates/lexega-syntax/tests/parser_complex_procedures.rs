// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// Complex stored procedure tests based on Snowflake documentation patterns
use lexega_syntax::ast::{
    AstFunctionCode, AstFunctionDefinition, AstProcedureCode, AstQuery, AstResourceKind, AstStmt,
};
use lexega_syntax::parse_sql;

#[test]
fn parse_procedure_with_nested_loops_and_cursors() {
    let src = r#"
CREATE OR REPLACE PROCEDURE process_batches(batch_size INTEGER)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    total_rows INTEGER DEFAULT 0;
    batch_count INTEGER DEFAULT 0;
    current_batch INTEGER DEFAULT 0;
    done BOOLEAN DEFAULT FALSE;
    c1 CURSOR FOR SELECT id, name FROM employees WHERE active = TRUE;
    row_id INTEGER;
    row_name VARCHAR;
BEGIN
    OPEN c1;
    
    WHILE (NOT done) DO
        LET current_batch := 0;
        
        WHILE (current_batch < batch_size) DO
            FETCH c1 INTO row_id, row_name;
            
            IF (SQLNOTFOUND) THEN
                LET done := TRUE;
                BREAK;
            END IF;
            
            INSERT INTO processed_employees (id, name, processed_at)
            VALUES (row_id, row_name, CURRENT_TIMESTAMP());
            
            LET current_batch := current_batch + 1;
            LET total_rows := total_rows + 1;
        END WHILE;
        
        LET batch_count := batch_count + 1;
    END WHILE;
    
    CLOSE c1;
    
    RETURN 'Processed ' || total_rows || ' rows in ' || batch_count || ' batches';
END;
"#;
    let script =
        parse_sql(src).expect("failed to parse complex procedure with nested loops and cursors");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let name_span = proc_stmt.name_span;
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let name = &src[name_span.start as usize..name_span.end as usize];
            assert_eq!(name, "process_batches");

            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("DECLARE"));
            assert!(body_text.to_uppercase().contains("CURSOR"));
            assert!(body_text.to_uppercase().contains("WHILE"));
            assert!(body_text.to_uppercase().contains("SQLNOTFOUND"));
            assert!(body_text.to_uppercase().contains("BREAK"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_exception_handling_and_cleanup() {
    let src = r#"
CREATE OR REPLACE PROCEDURE safe_data_migration(source_table VARCHAR, dest_table VARCHAR)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    rows_copied INTEGER DEFAULT 0;
    error_msg VARCHAR;
    migration_log_id INTEGER;
BEGIN
    -- Start migration logging
    INSERT INTO migration_log (start_time, status) 
    VALUES (CURRENT_TIMESTAMP(), 'RUNNING')
    RETURNING id INTO migration_log_id;
    
    -- Copy data directly
    INSERT INTO IDENTIFIER(:dest_table) 
    SELECT * FROM IDENTIFIER(:source_table);
    LET rows_copied := SQLROWCOUNT;
    
    -- Validate data
    IF (rows_copied = 0) THEN
        RAISE EXCEPTION -20001, 'No data found in source table';
    END IF;
    
    -- Update log
    UPDATE migration_log 
    SET end_time = CURRENT_TIMESTAMP(), 
        status = 'SUCCESS',
        rows_migrated = :rows_copied
    WHERE id = :migration_log_id;
    
    RETURN 'Success: migrated ' || rows_copied || ' rows';
EXCEPTION
    WHEN STATEMENT_ERROR THEN
        LET error_msg := SQLERRM;
        
        -- Update log with error
        UPDATE migration_log 
        SET end_time = CURRENT_TIMESTAMP(), 
            status = 'FAILED',
            error_message = :error_msg
        WHERE id = :migration_log_id;
        
        RAISE;
    WHEN OTHER THEN
        -- Handle unexpected errors
        LET error_msg := SQLERRM;
        UPDATE migration_log 
        SET status = 'FAILED',
            error_message = :error_msg
        WHERE id = :migration_log_id;
        RAISE;
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with exception handling");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("EXCEPTION"));
            assert!(body_text.to_uppercase().contains("RAISE"));
            assert!(body_text.to_uppercase().contains("SQLROWCOUNT"));
            assert!(body_text.to_uppercase().contains("IDENTIFIER"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_dynamic_sql() {
    let src = r#"
CREATE OR REPLACE PROCEDURE dynamic_table_analyzer(table_name VARCHAR, schema_name VARCHAR)
RETURNS VARIANT
LANGUAGE SQL
AS
DECLARE
    sql_stmt VARCHAR;
    row_count INTEGER;
    column_count INTEGER;
    result VARIANT;
    query_id VARCHAR;
BEGIN
    -- Build dynamic SQL for row count
    LET sql_stmt := 'SELECT COUNT(*) FROM ' || :schema_name || '.' || :table_name;
    
    -- Execute dynamic SQL and capture query ID
    EXECUTE IMMEDIATE :sql_stmt INTO :row_count;
    LET query_id := SQLID;
    
    -- Build dynamic SQL for column count
    LET sql_stmt := 'SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?';
    
    EXECUTE IMMEDIATE :sql_stmt 
        USING (schema_name, table_name) 
        INTO :column_count;
    
    -- Build result variant
    LET result := OBJECT_CONSTRUCT(
        'table_name', :table_name,
        'schema_name', :schema_name,
        'row_count', :row_count,
        'column_count', :column_count,
        'query_id', :query_id,
        'analyzed_at', CURRENT_TIMESTAMP()
    );
    
    RETURN result;
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with dynamic SQL");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("EXECUTE IMMEDIATE"));
            assert!(body_text.to_uppercase().contains("USING"));
            assert!(body_text.to_uppercase().contains("SQLID"));
            assert!(body_text.to_uppercase().contains("OBJECT_CONSTRUCT"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_resultset_operations() {
    let src = r#"
CREATE OR REPLACE PROCEDURE get_employee_summary(dept_id INTEGER)
RETURNS TABLE(employee_id INTEGER, full_name VARCHAR, salary NUMBER)
LANGUAGE SQL
AS
DECLARE
    emp_cursor CURSOR FOR SELECT id, first_name, last_name, salary FROM employees WHERE department_id = :dept_id;
    result_data RESULTSET;
BEGIN
    -- Open cursor and get resultset
    OPEN emp_cursor;
    
    -- Convert cursor to resultset
    LET result_data := RESULTSET_FROM_CURSOR(emp_cursor);
    
    -- Process resultset if needed
    IF (SQLROWCOUNT > 0) THEN
        RETURN TABLE(result_data);
    ELSE
        -- Return empty resultset
        LET result_data := (SELECT NULL::INTEGER AS employee_id, NULL::VARCHAR AS full_name, NULL::NUMBER AS salary WHERE 1=0);
        RETURN TABLE(result_data);
    END IF;
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with resultset");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let returns_span = proc_stmt.returns_span.expect("RETURNS is written");
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let returns = &src[returns_span.start as usize..returns_span.end as usize];
            assert!(returns.to_uppercase().contains("TABLE"));

            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("RESULTSET"));
            assert!(body_text.to_uppercase().contains("CURSOR"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_case_statement() {
    let src = r#"
CREATE OR REPLACE PROCEDURE categorize_order(order_total NUMBER)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    category VARCHAR;
    discount_pct NUMBER DEFAULT 0;
BEGIN
    CASE
        WHEN order_total < 100 THEN
            LET category := 'SMALL';
            LET discount_pct := 0;
        WHEN order_total < 500 THEN
            LET category := 'MEDIUM';
            LET discount_pct := 5;
        WHEN order_total < 1000 THEN
            LET category := 'LARGE';
            LET discount_pct := 10;
        ELSE
            LET category := 'ENTERPRISE';
            LET discount_pct := 15;
    END CASE;
    
    RETURN category || ' order with ' || discount_pct || '% discount';
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with CASE");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("CASE"));
            assert!(body_text.to_uppercase().contains("WHEN"));
            assert!(body_text.to_uppercase().contains("END CASE"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_for_loop() {
    let src = r#"
CREATE OR REPLACE PROCEDURE iterate_results()
RETURNS INTEGER
LANGUAGE SQL
AS
DECLARE
    total INTEGER DEFAULT 0;
    rec RECORD;
BEGIN
    FOR rec IN (SELECT amount FROM transactions WHERE status = 'COMPLETE') DO
        LET total := total + rec.amount;
    END FOR;
    
    RETURN total;
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with FOR loop");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("FOR"));
            assert!(body_text.to_uppercase().contains("IN"));
            assert!(body_text.to_uppercase().contains("END FOR"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_repeat_loop() {
    let src = r#"
CREATE OR REPLACE PROCEDURE countdown_example(start_value INTEGER)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    counter INTEGER;
    iterations INTEGER DEFAULT 0;
BEGIN
    LET counter := start_value;
    
    REPEAT
        LET counter := counter - 1;
        LET iterations := iterations + 1;
        INSERT INTO log_table (iteration, counter_value) VALUES (:iterations, :counter);
    UNTIL (counter <= 0)
    END REPEAT;
    
    RETURN 'Completed ' || iterations || ' iterations';
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with REPEAT loop");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("REPEAT"));
            assert!(body_text.to_uppercase().contains("UNTIL"));
            assert!(body_text.to_uppercase().contains("END REPEAT"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_function_with_complex_logic() {
    let src = r#"
CREATE OR REPLACE FUNCTION calculate_bonus(employee_id INTEGER, base_salary NUMBER)
RETURNS NUMBER
LANGUAGE SQL
AS
DECLARE
    years_of_service INTEGER;
    performance_rating NUMBER;
    bonus NUMBER DEFAULT 0;
    bonus_pct NUMBER;
BEGIN
    -- Get employee info
    SELECT DATEDIFF(year, hire_date, CURRENT_DATE()), last_performance_rating
    INTO years_of_service, performance_rating
    FROM employees
    WHERE id = :employee_id;
    
    -- Calculate bonus percentage based on years of service
    CASE
        WHEN years_of_service < 2 THEN
            LET bonus_pct := 0.03;
        WHEN years_of_service < 5 THEN
            LET bonus_pct := 0.05;
        WHEN years_of_service < 10 THEN
            LET bonus_pct := 0.08;
        ELSE
            LET bonus_pct := 0.12;
    END CASE;
    
    -- Adjust for performance
    IF (performance_rating >= 4.5) THEN
        LET bonus_pct := bonus_pct * 1.5;
    ELSIF (performance_rating >= 3.5) THEN
        LET bonus_pct := bonus_pct * 1.2;
    ELSIF (performance_rating < 2.0) THEN
        LET bonus_pct := bonus_pct * 0.5;
    END IF;
    
    LET bonus := base_salary * bonus_pct;
    
    -- Cap bonus at 20% of salary
    IF (bonus > base_salary * 0.20) THEN
        LET bonus := base_salary * 0.20;
    END IF;
    
    RETURN bonus;
END;
"#;
    let script = parse_sql(src).expect("failed to parse function with complex logic");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateFunction(func_stmt) => {
            let name_span = func_stmt.name_span;
            let body_span = func_stmt
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let name = &src[name_span.start as usize..name_span.end as usize];
            assert_eq!(name, "calculate_bonus");

            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("CASE"));
            assert!(body_text.to_uppercase().contains("IF"));
            assert!(body_text.to_uppercase().contains("ELSIF"));
        }
        _ => panic!("expected CreateFunction statement"),
    }
}

#[test]
fn parse_procedure_with_transaction_control() {
    let src = r#"
CREATE OR REPLACE PROCEDURE multi_table_update(batch_id INTEGER)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    updated_count INTEGER DEFAULT 0;
BEGIN
    BEGIN TRANSACTION;
    
    -- Update main table
    UPDATE orders SET status = 'PROCESSED' WHERE batch_id = :batch_id;
    LET updated_count := SQLROWCOUNT;
    
    -- Update audit table
    INSERT INTO order_audit (batch_id, updated_count, updated_at)
    VALUES (:batch_id, :updated_count, CURRENT_TIMESTAMP());
    
    -- Update summary
    MERGE INTO batch_summary bs
    USING (SELECT :batch_id AS id, :updated_count AS cnt) src
    ON bs.batch_id = src.id
    WHEN MATCHED THEN
        UPDATE SET orders_processed = bs.orders_processed + src.cnt
    WHEN NOT MATCHED THEN
        INSERT (batch_id, orders_processed) VALUES (src.id, src.cnt);
    
    COMMIT;
    
    RETURN 'Updated ' || updated_count || ' orders';
EXCEPTION
    WHEN OTHER THEN
        ROLLBACK;
        RAISE;
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with transaction control");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("BEGIN TRANSACTION"));
            assert!(body_text.to_uppercase().contains("COMMIT"));
            assert!(body_text.to_uppercase().contains("ROLLBACK"));
            assert!(body_text.to_uppercase().contains("MERGE"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_continue_statement() {
    let src = r#"
CREATE OR REPLACE PROCEDURE process_valid_records()
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    processed INTEGER DEFAULT 0;
    skipped INTEGER DEFAULT 0;
    rec RECORD;
BEGIN
    FOR rec IN (SELECT id, status, amount FROM orders) DO
        -- Skip invalid records
        IF (rec.status = 'CANCELLED' OR rec.amount <= 0) THEN
            LET skipped := skipped + 1;
            CONTINUE;
        END IF;
        
        -- Process valid record
        UPDATE orders SET processed = TRUE WHERE id = rec.id;
        LET processed := processed + 1;
    END FOR;
    
    RETURN 'Processed: ' || processed || ', Skipped: ' || skipped;
END;
"#;
    let script = parse_sql(src).expect("failed to parse procedure with CONTINUE");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(body_text.to_uppercase().contains("CONTINUE"));
            assert!(body_text.to_uppercase().contains("FOR"));
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

// Additional function and procedure tests

#[test]
fn parse_minimal_function() {
    // Simplest possible function
    let src = r#"
CREATE OR REPLACE FUNCTION test_func(emp_id INTEGER)
RETURNS NUMBER
LANGUAGE SQL
AS
BEGIN
    RETURN 0;
END;
"#;
    let script = parse_sql(src);
    assert!(script.is_ok(), "failed to parse minimal function");
}

#[test]
fn parse_function_with_declare() {
    let src = r#"
CREATE OR REPLACE FUNCTION test_func(emp_id INTEGER)
RETURNS NUMBER
LANGUAGE SQL
AS
DECLARE
    years INTEGER;
BEGIN
    RETURN 0;
END;
"#;
    let script = parse_sql(src);
    assert!(script.is_ok(), "failed to parse function with DECLARE");
}

#[test]
fn parse_function_with_select_into() {
    let src = r#"
CREATE OR REPLACE FUNCTION test_func(emp_id INTEGER)
RETURNS NUMBER
LANGUAGE SQL
AS
DECLARE
    years INTEGER;
BEGIN
    SELECT DATEDIFF(year, hire_date, CURRENT_DATE())
    INTO years
    FROM employees
    WHERE id = :emp_id;
    
    RETURN years;
END;
"#;
    let script = parse_sql(src);
    assert!(script.is_ok(), "failed to parse function with SELECT INTO");
}

#[test]
fn parse_function_with_case_in_body() {
    let src = r#"
CREATE OR REPLACE FUNCTION test_func(years INTEGER)
RETURNS NUMBER
LANGUAGE SQL
AS
DECLARE
    pct NUMBER;
BEGIN
    CASE
        WHEN years < 2 THEN
            LET pct := 0.03;
        WHEN years < 5 THEN
            LET pct := 0.05;
        ELSE
            LET pct := 0.12;
    END CASE;
    
    RETURN pct;
END;
"#;
    let script = parse_sql(src);
    assert!(script.is_ok(), "failed to parse function with CASE");
}

#[test]
fn parse_procedure_with_language_sql() {
    let src = r#"
CREATE OR REPLACE PROCEDURE test_proc()
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    x VARCHAR;
BEGIN
    LET x := 'test';
    RETURN x;
END;
"#;
    let script = parse_sql(src);
    assert!(
        script.is_ok(),
        "failed to parse CREATE PROCEDURE with LANGUAGE SQL"
    );
}

// The language a procedure's body is written in is read from its LANGUAGE
// clause, before or after the body, wherever it stands among the header's
// clauses: SQL and PL/pgSQL are SQL, any other name is kept as written, and a
// procedure without the clause is in SQL, every dialect's default.
#[test]
fn a_procedure_records_the_language_of_its_body() {
    use lexega_syntax::ast::AstRoutineLanguage;
    use lexega_syntax::dialect::{
        bigquery, databricks, mssql, mysql, postgres, redshift, snowflake,
    };
    use lexega_syntax::parse_sql_with_dialect;

    let other = |name: &str| AstRoutineLanguage::Other(name.to_string());
    let sql = AstRoutineLanguage::Sql;
    let cases = [
        (
            snowflake(),
            "create procedure p() returns string language sql as $$ begin return 'x'; end $$",
            sql.clone(),
        ),
        (
            snowflake(),
            "create procedure p() returns string as $$ begin return 'x'; end $$",
            sql.clone(),
        ),
        (
            snowflake(),
            "create procedure p() returns string as begin return 'x'; end",
            sql.clone(),
        ),
        (
            snowflake(),
            "create procedure p() returns string language javascript comment = 'SQL helper' as $$ return 1; $$",
            other("javascript"),
        ),
        (
            snowflake(),
            "create procedure p() returns table (sql_text varchar) language javascript as $$ return 1; $$",
            other("javascript"),
        ),
        (
            snowflake(),
            "create procedure p() returns string language python runtime_version='3.11' packages=('sqlalchemy') handler='run_sql' as $$\ndef run_sql(s):\n    return 1\n$$",
            other("python"),
        ),
        (
            snowflake(),
            "create procedure p() returns string language java runtime_version = '11' handler = 'A.run' as $$ class A {} $$",
            other("java"),
        ),
        (
            snowflake(),
            "create procedure p() returns string language scala runtime_version = '2.12' handler = 'A.run' as $$ object A {} $$",
            other("scala"),
        ),
        (
            snowflake(),
            "create procedure p() returns string execute as caller language javascript as $$ return 1; $$",
            other("javascript"),
        ),
        (
            postgres(),
            "create procedure p() language plpgsql as $$ begin perform 1; end $$",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() as $$ begin perform 1; end $$ language plpgsql",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() language sql as $$ insert into t values (1); $$",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() as $$ insert into t values (1); $$ language sql",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() language plv8 as $$ return 1; $$",
            other("plv8"),
        ),
        (
            postgres(),
            "create procedure p() as $$ return 1 $$ language plpython3u",
            other("plpython3u"),
        ),
        (
            redshift(),
            "create procedure p() as $$ begin perform 1; end $$ language plpgsql",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() as $$ begin perform 1; end $$ language 'plpgsql'",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() language \"plpgsql\" as $$ begin perform 1; end $$",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() language 'sql' as $$ insert into t values (1); $$",
            sql.clone(),
        ),
        (
            postgres(),
            "create procedure p() as $$ return 1 $$ language 'plpython3u'",
            other("'plpython3u'"),
        ),
        (
            redshift(),
            "create procedure p() as $$ begin perform 1; end $$ language 'plpgsql'",
            sql.clone(),
        ),
        (
            databricks(),
            "create procedure p() language sql as begin select 1; end",
            sql.clone(),
        ),
        (bigquery(), "create procedure p() begin select 1; end", sql.clone()),
        (
            bigquery(),
            "create procedure p() with connection c options(engine='SPARK') language python as 'print(1)'",
            other("python"),
        ),
        (
            mysql(),
            "create procedure p() language sql begin select 1; end",
            sql.clone(),
        ),
        (mysql(), "create procedure p() begin select 1; end", sql.clone()),
        (mssql(), "create procedure p as select 1", sql.clone()),
        (mssql(), "create procedure p as begin select 1 end", sql.clone()),
    ];
    for (dialect, src, expected) in cases {
        let script =
            parse_sql_with_dialect(src, &*dialect).unwrap_or_else(|e| panic!("{src}: {e}"));
        let Some(AstStmt::CreateProcedure(procedure)) = script.stmts.first() else {
            panic!("{src}: {:?}", script.stmts);
        };
        assert_eq!(procedure.language, expected, "{src}");
    }
}

#[test]
fn parse_procedure_with_migration_logic() {
    let src = r#"
CREATE OR REPLACE PROCEDURE safe_data_migration(source_table VARCHAR, dest_table VARCHAR)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
    rows_copied INTEGER DEFAULT 0;
    error_msg VARCHAR;
    migration_log_id INTEGER;
BEGIN
    -- Start migration logging
    INSERT INTO migration_log (start_time, status) 
    VALUES (CURRENT_TIMESTAMP(), 'RUNNING')
    RETURNING id INTO migration_log_id;
    
    -- Create temporary staging table
    CREATE TEMPORARY TABLE staging AS SELECT * FROM IDENTIFIER(:source_table) WHERE 1=0;
    
    -- Copy data in chunks
    INSERT INTO staging SELECT * FROM IDENTIFIER(:source_table);
    LET rows_copied := SQLROWCOUNT;
    
    -- Validate data
    IF (rows_copied = 0) THEN
        RAISE EXCEPTION -20001, 'No data found in source table';
    END IF;
    
    -- Move to destination
    INSERT INTO IDENTIFIER(:dest_table) SELECT * FROM staging;
    
    -- Update log
    UPDATE migration_log 
    SET end_time = CURRENT_TIMESTAMP(), 
        status = 'SUCCESS',
        rows_migrated = :rows_copied
    WHERE id = :migration_log_id;
    
    DROP TABLE staging;
    
    RETURN 'Success: migrated ' || rows_copied || ' rows';
EXCEPTION
    WHEN STATEMENT_ERROR THEN
        LET error_msg := SQLERRM;
        
        -- Clean up temporary table if it exists
        BEGIN TRANSACTION;
        DROP TABLE IF EXISTS staging;
        COMMIT;
        
        -- Update log with error
        UPDATE migration_log 
        SET end_time = CURRENT_TIMESTAMP(), 
            status = 'FAILED',
            error_message = :error_msg
        WHERE id = :migration_log_id;
        
        RAISE;
    WHEN OTHER THEN
        -- Handle unexpected errors
        LET error_msg := SQLERRM;
        UPDATE migration_log 
        SET status = 'FAILED',
            error_message = :error_msg
        WHERE id = :migration_log_id;
        RAISE;
END;
"#;
    let script = parse_sql(src);
    assert!(
        script.is_ok(),
        "failed to parse procedure with complex migration logic"
    );
}

// A Snowflake routine whose code a stage holds names its handler and
// writes no body: it ends at its `;`, with its imports, handler and
// packages, and the next statement is read on its own.
#[test]
fn parse_routines_whose_code_a_stage_holds() {
    let src = "CREATE OR REPLACE PROCEDURE my_proc(fromTable STRING, count INT) RETURNS STRING \
               LANGUAGE JAVA RUNTIME_VERSION = '11' PACKAGES = ('com.snowflake:snowpark:latest') \
               IMPORTS = ('@mystage/myjar.jar') HANDLER = 'MyClass.myMethod';\n\
               CREATE FUNCTION echo(x VARCHAR) RETURNS VARCHAR LANGUAGE JAVA \
               IMPORTS = ('@~/a.jar', '@~/b.jar') HANDLER = 'TestFunc.echo';\n\
               SELECT 1;";
    let script = parse_sql(src).expect("parses");
    assert_eq!(script.stmts.len(), 3, "{:#?}", script.stmts);
    let text = |span: lexega_syntax::lexer::Span| &src[span.start as usize..span.end as usize];
    let AstStmt::CreateProcedure(procedure) = &script.stmts[0] else {
        panic!("a procedure: {:?}", script.stmts[0]);
    };
    let AstProcedureCode::Staged(staged) = &procedure.code else {
        panic!("staged code: {:?}", procedure.code);
    };
    assert_eq!(text(staged.handler), "'MyClass.myMethod'");
    assert_eq!(
        staged
            .libraries
            .imports
            .iter()
            .map(|s| text(*s))
            .collect::<Vec<_>>(),
        ["'@mystage/myjar.jar'"]
    );
    assert_eq!(
        staged
            .libraries
            .packages
            .iter()
            .map(|s| text(*s))
            .collect::<Vec<_>>(),
        ["'com.snowflake:snowpark:latest'"]
    );
    assert!(text(procedure.span).ends_with("HANDLER = 'MyClass.myMethod'"));
    let AstStmt::CreateFunction(function) = &script.stmts[1] else {
        panic!("a function: {:?}", script.stmts[1]);
    };
    let Some(AstFunctionCode::Staged(staged)) = function.routine().map(|r| &r.code) else {
        panic!("staged code: {:?}", function.definition);
    };
    assert_eq!(text(staged.handler), "'TestFunc.echo'");
    assert_eq!(
        staged
            .libraries
            .imports
            .iter()
            .map(|s| text(*s))
            .collect::<Vec<_>>(),
        ["'@~/a.jar'", "'@~/b.jar'"]
    );
    assert!(matches!(
        script.stmts[2],
        AstStmt::Query(AstQuery::Select(_))
    ));
}

// A routine with an inline body keeps its handler and the packages and
// files its code loads beside the body.
#[test]
fn parse_inline_routines_with_a_handler() {
    let src = "CREATE OR REPLACE FUNCTION f(x INT) RETURNS INT LANGUAGE PYTHON \
               RUNTIME_VERSION = '3.10' HANDLER = 'run' PACKAGES = ('numpy') \
               IMPORTS = ('@s/dep.py') AS $$\ndef run(x):\n    return x\n$$;\n\
               CREATE OR REPLACE PROCEDURE p() RETURNS STRING LANGUAGE PYTHON \
               RUNTIME_VERSION = '3.10' PACKAGES = ('snowflake-snowpark-python') \
               HANDLER = 'main' AS 'def main(session): return 1';";
    let script = parse_sql(src).expect("parses");
    assert_eq!(script.stmts.len(), 2, "{:#?}", script.stmts);
    let text = |span: lexega_syntax::lexer::Span| &src[span.start as usize..span.end as usize];
    let AstStmt::CreateFunction(function) = &script.stmts[0] else {
        panic!("a function: {:?}", script.stmts[0]);
    };
    let Some(AstFunctionCode::Inline {
        body,
        handler,
        libraries,
        ..
    }) = function.routine().map(|r| &r.code)
    else {
        panic!("an inline body: {:?}", function.definition);
    };
    assert_eq!(handler.map(text), Some("'run'"));
    assert_eq!(
        libraries
            .packages
            .iter()
            .map(|s| text(*s))
            .collect::<Vec<_>>(),
        ["'numpy'"]
    );
    assert_eq!(
        libraries
            .imports
            .iter()
            .map(|s| text(*s))
            .collect::<Vec<_>>(),
        ["'@s/dep.py'"]
    );
    assert_eq!(body.span.map(text), Some("\ndef run(x):\n    return x"));
    // Python is no SQL: the body is not read as statements.
    assert!(body.stmt.is_none());
    assert!(body.opening_delimiter_token.is_some() && body.closing_delimiter_token.is_some());
    let AstStmt::CreateProcedure(procedure) = &script.stmts[1] else {
        panic!("a procedure: {:?}", script.stmts[1]);
    };
    let AstProcedureCode::Inline {
        body,
        statements,
        handler,
        libraries,
    } = &procedure.code
    else {
        panic!("an inline body: {:?}", procedure.code);
    };
    assert_eq!(handler.map(text), Some("'main'"));
    assert_eq!(
        libraries
            .packages
            .iter()
            .map(|s| text(*s))
            .collect::<Vec<_>>(),
        ["'snowflake-snowpark-python'"]
    );
    assert!(libraries.imports.is_empty());
    assert!(statements.is_empty());
    assert_eq!(body.span.map(text), Some("'def main(session): return 1'"));
}

// A Hive-style function is its class and the files it loads: it writes no
// parameters, return type, language or body.
#[test]
fn parse_class_functions() {
    let dbx = lexega_syntax::dialect::databricks();
    for (src, class, resources) in [
        (
            "CREATE FUNCTION f AS 'com.example.F'",
            "'com.example.F'",
            &[][..],
        ),
        (
            "CREATE OR REPLACE TEMPORARY FUNCTION db.f AS 'com.example.F' \
             USING JAR '/tmp/f.jar', FILE 'conf.txt', ARCHIVE 's3://b/x.zip'",
            "'com.example.F'",
            &[
                (AstResourceKind::Jar, "'/tmp/f.jar'"),
                (AstResourceKind::File, "'conf.txt'"),
                (AstResourceKind::Archive, "'s3://b/x.zip'"),
            ][..],
        ),
    ] {
        let script = lexega_syntax::parse_sql_with_dialect(src, &*dbx).expect("parses");
        let [AstStmt::CreateFunction(function)] = script.stmts.as_slice() else {
            panic!("{src}: {:?}", script.stmts);
        };
        let text = |span: lexega_syntax::lexer::Span| &src[span.start as usize..span.end as usize];
        let AstFunctionDefinition::Class(defined) = &function.definition else {
            panic!("{src}: a class: {:?}", function.definition);
        };
        assert_eq!(text(defined.class), class, "{src}");
        let read: Vec<(AstResourceKind, &str)> = defined
            .resources
            .iter()
            .map(|resource| (resource.kind, text(resource.uri)))
            .collect();
        assert_eq!(read, resources, "{src}");
        assert!(
            function.routine().is_none() && function.params().is_empty(),
            "{src}"
        );
        assert!(function.body().is_none(), "{src}");
        assert_eq!(text(function.span), src, "{src}");
    }
}

// A clause the grammar lets a routine leave out has no span where it is
// not written: a procedure's parameter list and `RETURNS`, a table
// function's `RETURNS`, a body with no text.
#[test]
fn an_absent_routine_clause_has_no_span() {
    use lexega_syntax::dialect::{bigquery, mssql, postgres, snowflake};
    let parse = |src: &str, dialect: lexega_syntax::DialectRef| {
        let script = lexega_syntax::parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        script.stmts.into_iter().next().expect("one statement")
    };
    let text = |src: &'static str, span: lexega_syntax::lexer::Span| {
        &src[span.start as usize..span.end as usize]
    };
    for (src, dialect, params, returns) in [
        ("CREATE PROCEDURE dbo.p AS SELECT 1", mssql(), None, None),
        (
            "CREATE PROCEDURE dbo.p @a INT, @b INT AS SELECT @a",
            mssql(),
            Some("@a INT, @b INT"),
            None,
        ),
        (
            "CREATE PROCEDURE p(a int) LANGUAGE plpgsql AS $$ BEGIN NULL; END $$",
            postgres(),
            Some("(a int)"),
            None,
        ),
        (
            "CREATE PROCEDURE p() RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END $$",
            snowflake(),
            Some("()"),
            Some("RETURNS INT"),
        ),
    ] {
        let AstStmt::CreateProcedure(procedure) = parse(src, dialect) else {
            panic!("{src}: a procedure");
        };
        assert_eq!(procedure.params_span.map(|s| text(src, s)), params, "{src}");
        assert_eq!(
            procedure.returns_span.map(|s| text(src, s)),
            returns,
            "{src}"
        );
    }
    for (src, returns) in [
        ("CREATE TABLE FUNCTION ds.f(x INT64) AS SELECT x", None),
        (
            "CREATE TABLE FUNCTION ds.f(x INT64) RETURNS TABLE<y INT64> AS SELECT x AS y",
            Some("RETURNS TABLE<y INT64>"),
        ),
    ] {
        let AstStmt::CreateTableFunction(function) = parse(src, bigquery()) else {
            panic!("{src}: a table function");
        };
        assert_eq!(
            function.returns_span.map(|s| text(src, s)),
            returns,
            "{src}"
        );
        assert!(function.body_span.is_some(), "{src}");
    }
    // Delimiters around nothing: the body is written and has no text.
    let src = "CREATE OR REPLACE FUNCTION f() RETURNS INT LANGUAGE JAVASCRIPT AS $$  $$";
    let AstStmt::CreateFunction(function) = parse(src, snowflake()) else {
        panic!("{src}: a function");
    };
    let body = function.body().expect("an inline body");
    assert!(body.span.is_none(), "{src}: {body:?}");
    assert!(body.opening_delimiter_token.is_some() && body.closing_delimiter_token.is_some());
}

// The words of a Hive function's `USING` that name no file are kept unread.
#[test]
fn a_class_functions_using_with_no_file_is_kept_unread() {
    let dbx = lexega_syntax::dialect::databricks();
    for (src, unread) in [
        ("CREATE FUNCTION f AS 'C' USING JAR", "USING JAR"),
        ("CREATE FUNCTION f AS 'C' USING", "USING"),
        (
            "CREATE FUNCTION f AS 'C' USING JAR '/a.jar', FILE",
            ", FILE",
        ),
    ] {
        let script = lexega_syntax::parse_sql_with_dialect(src, &*dbx).expect("parses");
        let [stmt @ AstStmt::CreateFunction(function)] = script.stmts.as_slice() else {
            panic!("{src}: {:?}", script.stmts);
        };
        let text = |span: lexega_syntax::lexer::Span| &src[span.start as usize..span.end as usize];
        let AstFunctionDefinition::Class(class) = &function.definition else {
            panic!("{src}: a class");
        };
        assert_eq!(class.unread.map(|u| text(u.span)), Some(unread), "{src}");
        let unread_spans: Vec<&str> = stmt.unread().iter().map(|&s| text(s)).collect();
        assert_eq!(unread_spans, [unread], "{src}");
        assert_eq!(text(function.span), src, "{src}");
    }
    let src = "CREATE FUNCTION f AS 'C' USING JAR '/a.jar'";
    let script = lexega_syntax::parse_sql_with_dialect(src, &*dbx).expect("parses");
    assert!(script.stmts[0].unread().is_empty(), "{src}");
}
