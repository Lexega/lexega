// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Tests for parse error reporting.
//!
//! These tests verify that the parser returns structured errors with
//! meaningful messages and accurate span information when given invalid SQL.

use lexega_syntax::{try_parse_script_from_str, try_parse_stmt_from_str};

#[test]
fn test_empty_input() {
    let result = try_parse_stmt_from_str("");
    assert!(result.is_err(), "Empty input should fail");

    let err = result.unwrap_err();
    assert_eq!(err.span.start, 0);
    assert_eq!(err.span.end, 0);
}

#[test]
fn test_incomplete_select() {
    let result = try_parse_stmt_from_str("SELECT");
    assert!(result.is_err(), "Incomplete SELECT should fail");

    let err = result.unwrap_err();
    // The message names the failed statement or the missing projection.
    let msg = err.message();
    assert!(
        msg.contains("Failed to parse") || msg.contains("projection") || msg.contains("Invalid"),
        "Error should mention parsing failure, got: {}",
        msg
    );
}

#[test]
fn test_select_missing_from_expression() {
    // Currently the parser may accept "SELECT FROM users" as valid
    // This test documents current behavior
    let result = try_parse_stmt_from_str("SELECT FROM users");
    match result {
        Ok(_) => {} // Parser is lenient
        Err(err) => {
            assert!(err.span.end >= err.span.start, "Error span should be valid");
        }
    }
}

#[test]
fn test_invalid_insert() {
    // INSERT INTO without table - now properly rejected
    let result = try_parse_stmt_from_str("INSERT INTO");
    assert!(result.is_err(), "INSERT INTO without table should fail");
}

#[test]
fn test_invalid_update() {
    // UPDATE without table - now properly rejected
    let result = try_parse_stmt_from_str("UPDATE");
    assert!(result.is_err(), "UPDATE without table should fail");
}

#[test]
fn test_update_missing_set() {
    // UPDATE without SET - now properly rejected
    let result = try_parse_stmt_from_str("UPDATE users");
    assert!(result.is_err(), "UPDATE without SET should fail");
}

#[test]
fn test_invalid_delete() {
    // DELETE without FROM - now properly rejected
    let result = try_parse_stmt_from_str("DELETE");
    assert!(result.is_err(), "DELETE without FROM should fail");
}

#[test]
fn test_invalid_merge() {
    // MERGE without INTO - now properly rejected
    let result = try_parse_stmt_from_str("MERGE");
    assert!(result.is_err(), "MERGE without INTO should fail");
}

#[test]
fn test_merge_missing_using() {
    // MERGE without USING - now properly rejected
    let result = try_parse_stmt_from_str("MERGE INTO target");
    assert!(result.is_err(), "MERGE without USING should fail");
}

#[test]
fn test_merge_missing_on() {
    // MERGE without ON - now properly rejected
    let result = try_parse_stmt_from_str("MERGE INTO target USING source");
    assert!(result.is_err(), "MERGE without ON should fail");
}

#[test]
fn test_invalid_case_expression() {
    let result = try_parse_stmt_from_str("SELECT CASE WHEN x > 5 FROM users");
    assert!(result.is_err(), "CASE without THEN should fail");
}

#[test]
fn test_unclosed_case_expression() {
    let result = try_parse_stmt_from_str("SELECT CASE WHEN x > 5 THEN 1 FROM users");
    assert!(result.is_err(), "CASE without END should fail");
}

#[test]
fn test_invalid_scripting_block() {
    let result = try_parse_stmt_from_str("BEGIN SELECT 1;");
    assert!(result.is_err(), "a block without END should fail");
    // `BEGIN` alone is a transaction, as the script reads it.
    assert!(try_parse_stmt_from_str("BEGIN").is_ok());
}

#[test]
fn test_unmatched_end() {
    let result = try_parse_stmt_from_str("END;");
    assert!(result.is_err(), "END without BEGIN should fail");
}

#[test]
fn test_invalid_if_statement() {
    let result = try_parse_stmt_from_str("IF (x > 5) THEN");
    assert!(result.is_err(), "IF without body should fail");
}

#[test]
fn test_invalid_loop() {
    let result = try_parse_stmt_from_str("LOOP");
    assert!(result.is_err(), "LOOP without END LOOP should fail");
}

#[test]
fn test_script_with_one_invalid_stmt() {
    // First statement is valid, second is not - but parser might be lenient
    let result = try_parse_script_from_str("SELECT * FROM users; INSERT INTO");
    match result {
        Ok(script) => {
            // Parser succeeded, possibly with partial parse of second statement
            assert!(!script.stmts.is_empty());
        }
        Err(_) => {
            // Or parser failed on invalid second statement
        }
    }
}

// Test that error messages are descriptive
#[test]
fn test_error_message_quality() {
    // SELEKT is not a valid keyword - should fail at parse_stmt_core level
    let result = try_parse_stmt_from_str("SELEKT * FROM users");
    assert!(result.is_err(), "Invalid keyword should fail");

    let err = result.unwrap_err();
    let message = err.message();
    // The message should indicate the parse failed
    assert!(
        !message.is_empty(),
        "Error message should not be empty: '{}'",
        message
    );
}

// Test span accuracy
#[test]
fn test_error_span_for_typo() {
    // This will fail because WHRE is not recognized
    let sql = "SELECT * FROM users WHRE id > 5";
    let result = try_parse_stmt_from_str(sql);

    match result {
        Ok(_) => {
            // Parser may have stopped at WHRE and considered it valid
        }
        Err(err) => {
            // The span should be somewhere in the input (not beyond it)
            assert!(
                err.span.start < sql.len() as u32,
                "Span start should be within input"
            );
            assert!(
                err.span.end <= sql.len() as u32,
                "Span end should be within input"
            );
        }
    }
}

// Test Display implementation
#[test]
fn test_error_display() {
    let result = try_parse_stmt_from_str("SELECT");
    assert!(result.is_err());

    let err = result.unwrap_err();
    let display_str = format!("{}", err);

    // Should contain "Parse error at" and a message
    assert!(display_str.contains("Parse error"));
    assert!(display_str.contains(".."));
}

// Test successful parse returns Ok
#[test]
fn test_valid_sql_returns_ok() {
    let result = try_parse_stmt_from_str("SELECT * FROM users");
    assert!(result.is_ok(), "Valid SQL should parse successfully");
}

#[test]
fn test_valid_script_returns_ok() {
    let result =
        try_parse_script_from_str("SELECT * FROM users; INSERT INTO logs VALUES (1, 'test');");
    assert!(result.is_ok(), "Valid script should parse successfully");
}

// Test various invalid expressions
#[test]
fn test_invalid_binary_operator() {
    let result = try_parse_stmt_from_str("SELECT 1 + FROM users");
    assert!(result.is_err(), "Invalid binary operator usage should fail");
}

#[test]
fn test_invalid_function_call() {
    let result = try_parse_stmt_from_str("SELECT MAX( FROM users");
    assert!(result.is_err(), "Unclosed function call should fail");
}

#[test]
fn test_missing_comma_in_projection() {
    // This might actually parse as separate expressions depending on implementation
    let result = try_parse_stmt_from_str("SELECT id name FROM users");
    // Accept either success (if parser is lenient) or error
    match result {
        Ok(_) => {} // Parser accepted it
        Err(e) => {
            assert!(!e.message().is_empty(), "Error should have message");
        }
    }
}

// ---------------------------------------------------------------------------
// Truncation probe
// ---------------------------------------------------------------------------

/// Parser files whose forms the name-position table supplies as samples.
const TRUNCATION_READERS: [&str; 11] = [
    "task.rs",
    "warehouse.rs",
    "bq_statements.rs",
    "dynamic_table.rs",
    "pipe.rs",
    "alter_table.rs",
    "dbx_statements.rs",
    "explain.rs",
    "create_table.rs",
    "select.rs",
    "core.rs",
];

/// `(dialect code, sql)` samples that parse in existing tests, covering the
/// parser files the name-position table does not reach.
const TRUNCATION_SAMPLES: &[(&str, &str)] = &[
    ("sf", "ALTER TASK my_task SET SCHEDULE = 'USING CRON 0 * * * * UTC' COMMENT = 'c' USER_TASK_TIMEOUT_MS = 3600000 SUSPEND_TASK_AFTER_NUM_FAILURES = 10 WAREHOUSE = my_wh;"),
    ("sf", "ALTER TASK my_task SET USER_TASK_MANAGED_INITIAL_WAREHOUSE_SIZE = 'XSMALL';"),
    ("sf", "ALTER TASK my_task SET FINALIZE = my_finalizer;"),
    ("sf", "ALTER TASK my_task ADD AFTER parent1, parent2, parent3;"),
    ("sf", "ALTER TASK my_task REMOVE AFTER parent1, parent2;"),
    ("sf", "ALTER TASK my_task MODIFY AS INSERT INTO t1 SELECT * FROM t2;"),
    ("sf", "ALTER TASK my_task MODIFY WHEN SYSTEM$STREAM_HAS_DATA('my_stream');"),
    ("sf", "ALTER TASK my_task UNSET WAREHOUSE, SCHEDULE, COMMENT;"),
    ("sf", "ALTER TASK my_task SET TAG cost_center = 'marketing', owner = 'team_a';"),
    ("sf", "CREATE OR REPLACE TASK my_task WAREHOUSE = wh AS SELECT 1;"),
    ("sf", "CREATE TASK IF NOT EXISTS my_task AFTER task1, task2 COMMENT = 'Daily ETL task' EXECUTE AS CALLER AS SELECT 1;"),
    ("sf", "CREATE TASK my_task WITH TAG (cost_center = 'sales') SCHEDULE = '5 MINUTES' WHEN SYSTEM$STREAM_HAS_DATA('mystream') AS SELECT 1;"),
    ("sf", "CREATE TASK my_clone CLONE source_task;"),
    ("sf", "CREATE TASK t AS BEGIN LET s := 'DELETE FROM o WHERE id = ' || :v; EXECUTE IMMEDIATE :s; END;"),
    ("sf", "CREATE TASK t WAREHOUSE = w SCHEDULE = '1 minute' AS BEGIN SELECT 1; END;"),
    ("sf", "ALTER WAREHOUSE w SET WAREHOUSE_SIZE = 'X-SMALL' COMMENT = 'c'; SELECT 1;"),
    ("sf", "ALTER WAREHOUSE my_wh SET WAREHOUSE_SIZE = 'LARGE' AUTO_SUSPEND = 600;"),
    ("sf", "ALTER WAREHOUSE my_wh UNSET AUTO_SUSPEND, AUTO_RESUME;"),
    ("sf", "ALTER WAREHOUSE my_wh SET TAG team = 'data', env = 'prod';"),
    ("sf", "ALTER WAREHOUSE my_wh RESUME IF SUSPENDED;"),
    ("sf", "ALTER WAREHOUSE my_wh ABORT ALL QUERIES;"),
    ("sf", "ALTER WAREHOUSE my_wh RENAME TO new_wh;"),
    ("sf", "CREATE WAREHOUSE IF NOT EXISTS my_wh;"),
    ("sf", "CREATE OR REPLACE WAREHOUSE my_wh;"),
    ("sf", "CREATE DYNAMIC TABLE dt TARGET_LAG = '1 hour' WAREHOUSE = wh WITH ROW ACCESS POLICY p ON (region, id) AS SELECT 1 AS c;"),
    ("sf", "CREATE DYNAMIC TABLE dt TARGET_LAG = '1 minute' WAREHOUSE = wh WITH AGGREGATION POLICY p AS SELECT 1 AS c;"),
    ("sf", "CREATE DYNAMIC TABLE c CLONE src AT (OFFSET => -60);"),
    ("sf", "CREATE DYNAMIC TABLE c CLONE src;"),
    ("sf", "ALTER DYNAMIC TABLE crm.dt_orders SET TAG t = 'high';"),
    ("sf", "ALTER DYNAMIC TABLE crm.dt_orders SWAP WITH dt2;"),
    ("sf", "ALTER PIPE my_pipe REFRESH PREFIX = 'path/' MODIFIED_BEFORE = '2024-01-01T00:00:00Z';"),
    ("sf", "ALTER PIPE my_pipe SET PIPE_EXECUTION_PAUSED = TRUE;"),
    ("sf", "CREATE OR REPLACE PIPE my_pipe AS COPY INTO my_table FROM @my_stage;"),
    ("sf", "CREATE PIPE p AUTO_INGEST = TRUE AS COPY INTO t FROM @s FILE_FORMAT = (TYPE = 'JSON');"),
    ("sf", "ALTER TABLE crm.t ADD ROW ACCESS POLICY rap_region ON (region);"),
    ("sf", "CREATE TABLE t (a INT CHECK (a > 0), b INT, CONSTRAINT c CHECK (b > a));"),
    ("sf", "SELECT * FROM t |> WHERE x > 1"),
    ("sf", "FROM t |> WHERE a > 1 |> CALL ds.tvf(1, 'x') AS r |> SELECT r.b"),
    ("bq", "FROM t |> AGGREGATE COUNT(*) AS n GROUP BY region AS r"),
    ("bq", "FROM t |> LEFT JOIN u USING (id) JOIN v ON u.k = v.k"),
    ("bq", "FROM t |> DROP a, b |> RENAME c AS d, e f"),
    ("bq", "FROM t |> UNION ALL BY NAME (SELECT b, a FROM u)"),
    ("bq", "FROM t |> PIVOT (SUM(s) FOR q IN ('Q1', 'Q2')) AS p |> UNPIVOT (s FOR q IN (Q1, Q2))"),
    ("bq", "FROM t |> WITH c AS (SELECT 1 AS k) |> JOIN c USING (k)"),
    ("bq", "FROM t |> SELECT DISTINCT AS VALUE a"),
    ("bq", "FROM t |> EXTEND SUM(x) OVER w AS s WINDOW w AS (PARTITION BY k)"),
    ("bq", "SELECT * FROM t WHERE x IN UNNEST([1, 2, 3]);"),
    ("bq", "SELECT * FROM t WHERE x IN UNNEST(ARRAY<INT64>[1, 2, 3]);"),
    ("bq", "SELECT DATE '2024-01-01', TIMESTAMP '2025-01-01 00:00:00 UTC', NUMERIC '1', JSON '{}' FROM t;"),
    ("bq", "ALTER TABLE mydataset.mytable SET OPTIONS (description='My table', expiration_timestamp=TIMESTAMP '2025-01-01 00:00:00 UTC');"),
    ("bq", "ALTER TABLE mydataset.mytable ALTER COLUMN price SET OPTIONS (description = 'Price per unit');"),
    ("bq", "EXPORT DATA WITH CONNECTION conn_us OPTIONS (uri = 'gs://b/*.csv', format = 'CSV') AS SELECT 1;"),
    ("bq", "EXPORT DATA OPTIONS (uri = 'gs://b/*.csv', format = 'CSV') AS SELECT 1;"),
    ("bq", "LOAD DATA INTO ds.orders FROM FILES (format = 'CSV', uris = ['gs://b/x.csv']);"),
    ("bq", "LOAD DATA OVERWRITE ds.orders (a INT64) PARTITION BY d CLUSTER BY a FROM FILES (format = 'CSV', uris = ['gs://b/x.csv']) WITH PARTITION COLUMNS (d DATE) WITH CONNECTION c;"),
    ("sf", "CREATE OR REPLACE EXTERNAL TABLE et LOCATION=@s FILE_FORMAT=(TYPE=CSV);"),
    ("sf", "CREATE EXTERNAL TABLE IF NOT EXISTS et WITH LOCATION = 's3://b/p/' FILE_FORMAT = (TYPE = PARQUET) PATTERN = '.*' COPY GRANTS;"),
    ("bq", "CREATE EXTERNAL TABLE IF NOT EXISTS ds.et WITH CONNECTION DEFAULT OPTIONS (format = 'CSV', uris = ['gs://b/x.csv']);"),
    ("bq", "CREATE EXTERNAL TABLE ds.et WITH PARTITION COLUMNS (d DATE) WITH CONNECTION c OPTIONS (format = 'CSV', uris = ['gs://b/x.csv']);"),
    ("bq", "CREATE MODEL IF NOT EXISTS ds.m REMOTE WITH CONNECTION DEFAULT OPTIONS (endpoint = 'e');"),
    ("bq", "CREATE MODEL ds.m REMOTE WITH CONNECTION c OPTIONS (endpoint = 'e');"),
    ("bq", "CREATE MODEL ds.m_churn OPTIONS (model_type = 'linear_reg') AS SELECT 1 AS label;"),
    ("bq", "CREATE SEARCH INDEX idx_s ON ds.orders (ALL COLUMNS);"),
    ("bq", "CREATE VECTOR INDEX idx_v ON ds.orders (embedding) OPTIONS (index_type = 'IVF');"),
    ("bq", "CREATE TABLE ds.o COPY s1.orders_src OPTIONS (description = 'x');"),
    ("bq", "CREATE TABLE d.t OPTIONS (description = 'x') AS SELECT 1"),
    ("bq", "ASSERT (SELECT COUNT(*) FROM d.t) > 0 AS 'nonempty';"),
    ("bq", "ASSERT 1 = 1, 'm' AS 'd';"),
    ("bq", "CREATE VIEW d.v OPTIONS (description = 'x') AS SELECT 1"),
    ("bq", "CREATE SCHEMA IF NOT EXISTS ds OPTIONS (location = 'US');"),
    ("bq", "CREATE TABLE IF NOT EXISTS ds.t (a INT64 DEFAULT 1) DEFAULT COLLATE 'und:ci';"),
    ("bq", "CREATE ROW ACCESS POLICY p ON ds.t GRANT TO ('user:a@b.com') FILTER USING (x = 1);"),
    ("bq", "GRANT `roles/bigquery.dataViewer` ON TABLE ds.t TO 'user:a@b.com';"),
    ("bq", "IF TRUE THEN SELECT 1; ELSEIF FALSE THEN SELECT 2; ELSE SELECT 3; END IF;"),
    ("dbx", "CREATE EXTERNAL LOCATION IF NOT EXISTS ext_sales_raw URL 's3://ext/sales/raw/' WITH (STORAGE CREDENTIAL sc_prod) COMMENT 'Raw sales landing zone';"),
    ("dbx", "ALTER EXTERNAL LOCATION ext_sales_raw SET URL 's3://ext/sales/raw-v2/' FORCE;"),
    ("dbx", "ALTER EXTERNAL LOCATION ext_sales_raw SET STORAGE CREDENTIAL sc_prod_rotated;"),
    ("dbx", "ALTER EXTERNAL LOCATION ext_sales_raw SET OWNER TO `data-platform-admins`;"),
    ("dbx", "ALTER EXTERNAL LOCATION ext_sales_raw RENAME TO ext_sales_raw2;"),
    ("dbx", "ALTER EXTERNAL LOCATION ext_sales_raw SET COMMENT 'x';"),
    ("dbx", "DROP EXTERNAL LOCATION IF EXISTS ext_sales_raw;"),
    ("dbx", "CREATE STORAGE CREDENTIAL IF NOT EXISTS sc_prod COMMENT 'prod credential';"),
    ("dbx", "ALTER STORAGE CREDENTIAL sc_prod SET OWNER TO `data-platform-admins`;"),
    ("dbx", "ALTER STORAGE CREDENTIAL sc_prod RENAME TO sc_prod2;"),
    ("dbx", "ALTER STORAGE CREDENTIAL sc_prod SET COMMENT 'x';"),
    ("dbx", "CREATE CONNECTION IF NOT EXISTS conn_partner_dw TYPE POSTGRESQL OPTIONS (host 'h', port '5432', user secret('secops','u')) COMMENT 'Partner data warehouse';"),
    ("dbx", "ALTER CONNECTION conn_partner_dw OPTIONS (host 'h2', port '5432');"),
    ("dbx", "ALTER CONNECTION conn_partner_dw RENAME TO c2;"),
    ("dbx", "ALTER CONNECTION conn_partner_dw OWNER TO admins;"),
    ("dbx", "ALTER CONNECTION conn_partner_dw SET COMMENT 'x';"),
    ("dbx", "DROP CONNECTION IF EXISTS conn_partner_dw;"),
    ("dbx", "EXPLAIN FORMATTED SELECT id FROM prod.sales.orders"),
    ("dbx", "EXPLAIN EXTENDED SELECT k FROM t"),
    ("dbx", "COPY INTO t FROM 's3://b/p/' FILEFORMAT = CSV COPY_OPTIONS ('force', 'a' = 1)"),
    ("pg", "EXPLAIN (ANALYZE true, COSTS false, BUFFERS true, FORMAT JSON) SELECT * FROM users;"),
    ("pg", "EXPLAIN (ANALYZE, VERBOSE) UPDATE orders SET status = 'shipped' WHERE status = 'paid';"),
    ("pg", "EXPLAIN ANALYZE INSERT INTO users (name) VALUES ('alice') ON CONFLICT (name) DO NOTHING RETURNING id, name;"),
    ("pg", "EXPLAIN ANALYSE SELECT * FROM users;"),
    ("pg", "EXPLAIN ANALYZE DELETE FROM order_items WHERE order_id IN (SELECT id FROM orders);"),
    ("mysql", "EXPLAIN FORMAT=JSON SELECT 1"),
    ("pg", "SELECT * FROM t1 JOIN t2 ON t1.id = t2.id FOR UPDATE OF t1 NOWAIT FOR SHARE OF t2 SKIP LOCKED"),
    ("pg", "SELECT * FROM t1, t2, t3 FOR UPDATE OF t1 FOR NO KEY UPDATE OF t2 FOR KEY SHARE OF t3"),
    ("pg", "SELECT * FROM t FOR UPDATE WAIT 5"),
    ("pg", "SELECT * FROM t ORDER BY id LIMIT 10 FOR SHARE NOWAIT"),
    ("pg", "SELECT * FROM t FOR NO KEY UPDATE SKIP LOCKED"),
    ("pg", "WITH cte AS (SELECT * FROM t) SELECT * FROM cte FOR UPDATE"),
    ("pg", "SELECT * FROM users OFFSET 5 ROWS FETCH FIRST 10 ROWS ONLY"),
    ("pg", "SELECT id FROM u ORDER BY id FETCH FIRST 5 ROWS WITH TIES"),
    ("pg", "SELECT * FROM test TABLESAMPLE (30 PERCENT) t"),
    ("mssql", "SELECT TOP (5) WITH TIES a FROM dbo.t ORDER BY a"),
    ("mssql", "SELECT TOP 10 PERCENT WITH TIES col1 FROM MyTable ORDER BY col1;"),
    ("mssql", "SELECT TOP (5) a, b FROM t;"),
    ("mssql", "DELETE TOP (10) PERCENT FROM dbo.MyTable WHERE Active = 0;"),
    ("mssql", "UPDATE TOP (5) dbo.Orders SET Status = 1 OUTPUT inserted.Id;"),
    ("mssql", "SELECT id, name FROM users FOR JSON PATH, ROOT('data'), INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER;"),
    ("mssql", "SELECT id, name FROM users FOR JSON PATH OPTION (MAXDOP 1);"),
    ("mssql", "SELECT id, name FROM users FOR XML PATH('row'), ROOT('data'), TYPE, ELEMENTS XSINIL;"),
    ("mssql", "SELECT id, name FROM users ORDER BY id FOR XML RAW('Employee');"),
    ("mssql", "SELECT 1 AS Tag, NULL AS Parent FOR XML EXPLICIT;"),
    ("mssql", "SELECT * FROM (SELECT id, name FROM users FOR JSON AUTO) AS j;"),
    ("mssql", "CREATE TRIGGER dbo.t ON dbo.x FOR UPDATE, DELETE AS BEGIN SELECT 1; END;"),
    ("mssql", "DISABLE TRIGGER t1, t2 ON DATABASE;"),
    ("mssql", "ENABLE TRIGGER ALL ON ALL SERVER;"),
    ("sf", "SELECT a FROM t FETCH NEXT ROW ONLY; DELETE FROM o;"),
    ("sf", "SELECT * FROM t QUALIFY ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) = 1"),
    ("sf", "SELECT a AND b OR c AND d AND e FROM t WHERE x = 1 AND y = 2 AND z = 3"),
];

fn truncation_dialect(code: &str) -> lexega_syntax::DialectRef {
    use lexega_syntax::dialect;
    match code {
        "sf" => dialect::snowflake(),
        "pg" => dialect::postgres(),
        "rs" => dialect::redshift(),
        "bq" => dialect::bigquery(),
        "dbx" => dialect::databricks(),
        "mysql" => dialect::mysql(),
        "mssql" => dialect::mssql(),
        other => panic!("no dialect `{other}`"),
    }
}

/// Every sample of the probe: the table's forms read by the listed parser
/// files, then the explicit samples.
fn truncation_inputs() -> Vec<(String, String)> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/name_positions.tsv");
    let text = std::fs::read_to_string(path).expect("the name-position table");
    let mut inputs: Vec<(String, String)> = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            let [_id, dialect, _family, _position, _shape, reader, _pin, form] = cols.as_slice()
            else {
                return None;
            };
            let file = reader.split("::").next().unwrap_or("");
            TRUNCATION_READERS
                .contains(&file)
                .then(|| (dialect.to_string(), form.replace(['«', '»'], "")))
        })
        .collect();
    inputs.extend(
        TRUNCATION_SAMPLES
            .iter()
            .map(|(dialect, sql)| (dialect.to_string(), sql.to_string())),
    );
    inputs.sort();
    inputs.dedup();
    inputs
}

#[test]
fn a_statement_cut_off_at_any_token_is_an_error_not_a_panic() {
    use std::sync::Mutex;

    static LOCATIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    let inputs = truncation_inputs();
    assert!(inputs.len() > 200, "{} samples", inputs.len());

    // Only this thread's panics are recorded and silenced; other tests'
    // go to the hook as before.
    let previous = std::sync::Arc::new(std::panic::take_hook());
    let forward = std::sync::Arc::clone(&previous);
    let probe = std::thread::current().id();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() != probe {
            return forward(info);
        }
        let at = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        if let Ok(mut seen) = LOCATIONS.lock() {
            seen.push(at);
        }
    }));

    let mut panicked = Vec::new();
    for (code, sql) in &inputs {
        let dialect = truncation_dialect(code);
        let cuts: std::collections::BTreeSet<usize> =
            lexega_syntax::lexer::tokenize_with_dialect(sql, &*dialect)
                .tokens
                .iter()
                .map(|token| token.span.end as usize)
                .filter(|end| *end <= sql.len() && sql.is_char_boundary(*end))
                .collect();
        for end in cuts {
            let prefix = &sql[..end];
            if let Ok(mut seen) = LOCATIONS.lock() {
                seen.clear();
            }
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = lexega_syntax::parse_sql_with_dialect(prefix, &*dialect);
            }));
            if outcome.is_err() {
                let at = LOCATIONS
                    .lock()
                    .map(|seen| seen.join(", "))
                    .unwrap_or_default();
                panicked.push(format!("[{code}] `{prefix}` at {at}"));
            }
        }
    }

    std::panic::set_hook(Box::new(move |info| previous(info)));
    assert!(
        panicked.is_empty(),
        "{} truncated inputs panicked:\n{}",
        panicked.len(),
        panicked.join("\n")
    );
}
