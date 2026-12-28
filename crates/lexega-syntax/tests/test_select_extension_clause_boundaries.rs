// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use lexega_syntax::{
    format_sql_with_config, parse_sql_with_dialect, verify_formatting_safe, AstQuery, AstStmt,
    BigQueryDialect, DatabricksDialect, Dialect, FormatterConfig, MsSqlDialect, PostgresDialect,
    SnowflakeDialect,
};

fn dbx_config() -> FormatterConfig {
    FormatterConfig {
        dialect: lexega_syntax::dialect::databricks(),
        ..Default::default()
    }
}

fn mssql_config() -> FormatterConfig {
    FormatterConfig {
        dialect: lexega_syntax::dialect::mssql(),
        ..Default::default()
    }
}

fn assert_no_opaque_dbx(sql: &str) {
    let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("should parse");
    for stmt in &script.stmts {
        assert!(
            !matches!(stmt, AstStmt::OpaqueContent { .. }),
            "Databricks statement parsed as OpaqueContent:\n{}",
            sql
        );
    }
}

fn assert_no_opaque_mssql(sql: &str) {
    let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
    for stmt in &script.stmts {
        assert!(
            !matches!(stmt, AstStmt::OpaqueContent { .. }),
            "MSSQL statement parsed as OpaqueContent:\n{}",
            sql
        );
    }
}

fn assert_rejected_or_opaque_snowflake(sql: &str) {
    if let Ok(script) = parse_sql_with_dialect(sql, &SnowflakeDialect) {
        assert!(
            script
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, AstStmt::OpaqueContent { .. })),
            "Snowflake SQL should be rejected or opaque, but parsed cleanly:\n{}",
            sql
        );
    }
}

fn assert_rejected_or_opaque_dbx(sql: &str) {
    if let Ok(script) = parse_sql_with_dialect(sql, &DatabricksDialect) {
        assert!(
            script
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, AstStmt::OpaqueContent { .. })),
            "Databricks SQL should be rejected or opaque, but parsed cleanly:\n{}",
            sql
        );
    }
}

#[test]
fn databricks_distribute_by_not_opaque_and_safe() {
    let sql = "SELECT * FROM t DISTRIBUTE BY c;";
    assert_no_opaque_dbx(sql);

    let formatted = format_sql_with_config(sql, &dbx_config()).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve semantics");
}

#[test]
fn databricks_sort_and_cluster_by_not_opaque_and_safe() {
    let sql = "SELECT * FROM t SORT BY c, d CLUSTER BY region;";
    assert_no_opaque_dbx(sql);

    let formatted = format_sql_with_config(sql, &dbx_config()).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve semantics");
}

#[test]
fn databricks_named_window_not_opaque_and_safe() {
    let sql = "SELECT a, sum(b) OVER w FROM t WINDOW w AS (PARTITION BY a);";
    assert_no_opaque_dbx(sql);

    let formatted = format_sql_with_config(sql, &dbx_config()).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve semantics");
}

#[test]
fn databricks_star_except_nested_field_not_opaque_and_safe() {
    let sql = "SELECT * EXCEPT(c2.b) FROM VALUES(1, named_struct('a',2,'b',3)) AS t(c1,c2);";
    assert_no_opaque_dbx(sql);

    let formatted = format_sql_with_config(sql, &dbx_config()).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve semantics");
}

#[test]
fn mssql_option_clause_not_opaque_and_safe() {
    let sql = "SELECT * FROM t OPTION (RECOMPILE);";
    assert_no_opaque_mssql(sql);

    let formatted = format_sql_with_config(sql, &mssql_config()).expect("should format");
    verify_formatting_safe(sql, &formatted).expect("should preserve semantics");
}

#[test]
fn databricks_select_alias_keywords_not_opaque_and_safe() {
    for sql in ["SELECT 1 AS anti;", "SELECT 1 AS from;"] {
        assert_no_opaque_dbx(sql);
        let formatted = format_sql_with_config(sql, &dbx_config()).expect("should format");
        verify_formatting_safe(sql, &formatted).expect("should preserve semantics");
    }
}

#[test]
fn databricks_table_alias_restricted_keyword_rejected() {
    let sql = "SELECT * FROM information_schema.catalogs AS anti LIMIT 1;";
    assert_rejected_or_opaque_dbx(sql);
}

#[test]
fn databricks_table_alias_restricted_keyword_set_rejected() {
    for keyword in [
        "ANTI",
        "INNER",
        "INTERSECT",
        "JOIN",
        "LEFT",
        "NATURAL",
        "ON",
        "RIGHT",
        "UNION",
        "USING",
    ] {
        let sql = format!(
            "SELECT * FROM information_schema.catalogs AS {} LIMIT 1;",
            keyword
        );
        assert_rejected_or_opaque_dbx(&sql);
    }
}

#[test]
fn databricks_table_alias_nonrestricted_keywords_allowed() {
    for keyword in ["QUALIFY", "WINDOW", "LIMIT", "ORDER"] {
        let sql = format!(
            "SELECT * FROM information_schema.catalogs AS {} LIMIT 1;",
            keyword
        );
        assert_no_opaque_dbx(&sql);
    }
}

#[test]
fn snowflake_select_alias_reserved_keyword_rejected() {
    assert_rejected_or_opaque_snowflake("SELECT 1 AS from;");
}

#[test]
fn window_alias_is_dialect_sensitive() {
    // Snowflake docs: QUALIFY and WINDOW are reserved.
    assert!(SnowflakeDialect.is_reserved_keyword("QUALIFY"));
    assert!(SnowflakeDialect.is_reserved_keyword("WINDOW"));

    // Databricks allows WINDOW as identifier in general.
    assert!(DatabricksDialect.keyword_can_be_unquoted_identifier("WINDOW"));
}

#[test]
fn keyword_identifier_matrix_smoke_test() {
    // WINDOW: reserved in Snowflake; Databricks allows it as identifier but has alias restrictions for specific words.
    assert!(!SnowflakeDialect.keyword_can_be_unquoted_identifier("WINDOW"));
    // PostgreSQL 17 reserves WINDOW.
    assert!(!PostgresDialect.keyword_can_be_unquoted_identifier("WINDOW"));
    assert!(DatabricksDialect.keyword_can_be_unquoted_identifier("WINDOW"));

    // RETURNING differs between Snowflake (unreserved) and PostgreSQL (reserved).
    assert!(SnowflakeDialect.keyword_can_be_unquoted_identifier("RETURNING"));
    assert!(!PostgresDialect.keyword_can_be_unquoted_identifier("RETURNING"));

    // QUALIFY is reserved in both BigQuery and Snowflake.
    assert!(!BigQueryDialect.keyword_can_be_unquoted_identifier("QUALIFY"));
    assert!(!SnowflakeDialect.keyword_can_be_unquoted_identifier("QUALIFY"));
    assert!(DatabricksDialect.keyword_can_be_unquoted_identifier("QUALIFY"));

    // Databricks alias-restricted words must be quoted as table aliases.
    assert!(!DatabricksDialect.keyword_can_be_unquoted_alias("ANTI"));
    assert!(DatabricksDialect.keyword_can_be_unquoted_alias("QUALIFY"));

    // OPTION should remain reserved in MSSQL.
    assert!(!MsSqlDialect.keyword_can_be_unquoted_identifier("OPTION"));
}

/// The one `SELECT` of `sql`, read with no part left unread.
fn dbx_select(sql: &str) -> lexega_syntax::ast::AstSelect {
    let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("should parse");
    let [AstStmt::Query(AstQuery::Select(select))] = script.stmts.as_slice() else {
        panic!("{sql}: {:?}", script.stmts);
    };
    let formatted = format_sql_with_config(sql, &dbx_config()).expect("format should succeed");
    verify_formatting_safe(sql, &formatted).expect("formatted SQL should be safe");
    (**select).clone()
}

#[test]
fn databricks_named_window_after_the_ordering_is_read() {
    let sql = "SELECT customer_id, row_number() OVER w AS rn FROM main.sales.orders QUALIFY rn = 1 \
               ORDER BY customer_id WINDOW w AS (PARTITION BY customer_id ORDER BY order_ts) LIMIT 5";
    let select = dbx_select(sql);
    assert_eq!(select.order_by.as_ref().map(|o| o.items.len()), Some(1));
    assert_eq!(
        select.window_clause.as_ref().map(|w| w.definitions.len()),
        Some(1)
    );
    assert!(select.limit.is_some());
    // After the Databricks sort clauses too, and still before the ordering.
    let select = dbx_select(
        "SELECT sum(amt) OVER w FROM t SORT BY region WINDOW w AS (PARTITION BY region)",
    );
    assert!(select.window_clause.is_some());
    let select =
        dbx_select("SELECT sum(amt) OVER w FROM t WINDOW w AS (PARTITION BY region) ORDER BY 1");
    assert!(select.window_clause.is_some() && select.order_by.is_some());
    // A column named `window` is still a sort key.
    let select = dbx_select("SELECT window FROM t ORDER BY window");
    assert!(select.window_clause.is_none());
    assert_eq!(select.order_by.as_ref().map(|o| o.items.len()), Some(1));
}

#[test]
fn databricks_order_by_all_is_read() {
    for (sql, asc, nulls_first) in [
        ("SELECT id, amt FROM orders ORDER BY ALL", None, None),
        (
            "SELECT region, sum(amt) AS total FROM orders GROUP BY ALL ORDER BY ALL DESC LIMIT 3",
            Some(false),
            None,
        ),
        (
            "SELECT id FROM orders ORDER BY ALL ASC NULLS LAST",
            Some(true),
            Some(false),
        ),
    ] {
        let select = dbx_select(sql);
        let order_by = select.order_by.as_ref().expect("ORDER BY");
        let all = order_by.all.expect("ORDER BY ALL");
        assert!(order_by.items.is_empty(), "{sql}");
        assert_eq!((all.asc, all.nulls_first), (asc, nulls_first), "{sql}");
    }
}

#[test]
fn databricks_double_equals_colon_brackets_and_table_queries_are_read() {
    for sql in [
        "SELECT 2 == 2",
        "SELECT a FROM t WHERE region == 'us' AND NOT (x == y)",
        "SELECT payload:['customer']['address'], payload:[0], payload:items[0]:price FROM events",
        "TABLE main.sales.orders",
        "INSERT INTO students TABLE visiting_students",
    ] {
        assert_no_opaque_dbx(sql);
        let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("should parse");
        assert_eq!(script.stmts.len(), 1, "{sql}: {:?}", script.stmts);
        let formatted = format_sql_with_config(sql, &dbx_config()).expect("format should succeed");
        verify_formatting_safe(sql, &formatted).expect("formatted SQL should be safe");
    }
}

// A watermark on a streamed source is read in its place, before the alias,
// and kept by the formatter; the word alone is still a name.
#[test]
fn a_watermark_is_read_before_the_alias() {
    for (sql, alias) in [
        (
            "SELECT count(*) FROM STREAM src WATERMARK ts DELAY OF INTERVAL 10 SECONDS AS stream GROUP BY 1;",
            Some("stream"),
        ),
        (
            "SELECT count(*) FROM STREAM src WATERMARK to_timestamp(ts_str) AS ts \
             DELAY OF INTERVAL 10 SECONDS AS stream GROUP BY 1;",
            Some("stream"),
        ),
        (
            "SELECT * FROM STREAM main.s.events WATERMARK ts DELAY OF INTERVAL 10 MINUTES;",
            None,
        ),
    ] {
        assert_no_opaque_dbx(sql);
        let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("parses");
        let AstStmt::Query(AstQuery::Select(select)) = &script.stmts[0] else {
            panic!("{sql}: {:?}", script.stmts[0]);
        };
        let table = &select.from[0];
        assert!(table.watermark.is_some(), "{sql}");
        assert_eq!(
            table.alias.as_ref().map(|a| &sql[a.span.start as usize..a.span.end as usize]),
            alias,
            "{sql}"
        );
        let formatted = format_sql_with_config(sql, &dbx_config()).expect("formats");
        verify_formatting_safe(sql, &formatted).expect("keeps every token");
    }
    let sql = "SELECT watermark FROM t watermark;";
    let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("parses");
    let AstStmt::Query(AstQuery::Select(select)) = &script.stmts[0] else {
        panic!("{:?}", script.stmts[0]);
    };
    assert!(select.from[0].watermark.is_none());
    assert!(select.from[0].alias.is_some());
}

// `window(ts, '10 seconds')` is a call wherever it is written; the clause is
// `WINDOW name AS (…)`.
#[test]
fn a_call_to_window_is_not_the_window_clause() {
    for sql in [
        "SELECT window(ts, '10 seconds') AS w, count(*) FROM t GROUP BY window(ts, '10 seconds');",
        "SELECT a, sum(b) OVER w FROM t WINDOW w AS (PARTITION BY a);",
    ] {
        assert_no_opaque_dbx(sql);
        let formatted = format_sql_with_config(sql, &dbx_config()).expect("formats");
        verify_formatting_safe(sql, &formatted).expect("keeps every token");
    }
    let script = parse_sql_with_dialect(
        "SELECT window(ts, '10 seconds'), count(*) FROM t GROUP BY window(ts, '10 seconds');",
        &PostgresDialect,
    )
    .expect("parses");
    assert!(!matches!(script.stmts[0], AstStmt::OpaqueContent { .. }));
}

// `DROP PRIMARY KEY [IF EXISTS] [RESTRICT | CASCADE]` is read whole.
#[test]
fn drop_primary_key_takes_restrict_or_cascade() {
    for sql in [
        "ALTER TABLE main.s.t DROP PRIMARY KEY IF EXISTS CASCADE;",
        "ALTER TABLE persons DROP PRIMARY KEY RESTRICT;",
    ] {
        let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("parses");
        assert_eq!(script.stmts.len(), 1, "{sql}: {:?}", script.stmts);
        assert_no_opaque_dbx(sql);
        let formatted = format_sql_with_config(sql, &dbx_config()).expect("formats");
        verify_formatting_safe(sql, &formatted).expect("keeps every token");
    }
}

// A pipe query (Databricks, BigQuery) is read whole, the operators taken
// into select blocks, and formatted as written. Snowflake reads no pipe
// operator, and a `FROM` list followed by a clause is still a template's
// clause fragment.
/// The name of a pipe operator's kind.
fn pipe_operator_name(kind: &lexega_syntax::ast::AstPipeOperatorKind) -> &'static str {
    use lexega_syntax::ast::AstPipeOperatorKind as K;
    match kind {
        K::Select(_) => "select",
        K::Extend(_) => "extend",
        K::Set { .. } => "set",
        K::Drop { .. } => "drop",
        K::Rename { .. } => "rename",
        K::As { .. } => "as",
        K::Where { .. } => "where",
        K::Limit(_) => "limit",
        K::Aggregate(_) => "aggregate",
        K::Distinct { .. } => "distinct",
        K::OrderBy(_) => "order by",
        K::Join(_) => "join",
        K::SetOperation(_) => "set operation",
        K::Call { .. } => "call",
        K::TableSample { .. } => "tablesample",
        K::With(_) => "with",
        K::Pivot { .. } => "pivot",
        K::Unpivot { .. } => "unpivot",
        K::MatchRecognize(_) => "match_recognize",
    }
}

// Each pipe operator is read as written, by its clause's reader, and
// formatted from its own tokens: every token kept, the formatting stable,
// the comments between operators where they are written.
#[test]
fn pipe_operators_are_read_as_written() {
    use lexega_syntax::ast::{AstPipeInput, AstPipeOperatorKind};
    let forms: [(&str, &[&str]); 16] = [
        ("FROM t |> SELECT DISTINCT a, b AS c", &["select"]),
        (
            "FROM t |> EXTEND a + 1 AS b |> SET b = b * 2",
            &["extend", "set"],
        ),
        (
            "FROM t |> DROP a, b |> RENAME c AS d, e f",
            &["drop", "rename"],
        ),
        ("FROM t |> AS u |> WHERE u.a > 0", &["as", "where"]),
        (
            "FROM t |> LIMIT 10 OFFSET 2 |> OFFSET 1",
            &["limit", "limit"],
        ),
        (
            "FROM t |> AGGREGATE SUM(x) AS s DESC NULLS LAST GROUP AND ORDER BY k AS key",
            &["aggregate"],
        ),
        (
            "FROM t |> AGGREGATE COUNT(*) c GROUP AND ORDER BY ROLLUP (a, b)",
            &["aggregate"],
        ),
        (
            "FROM t |> DISTINCT |> ORDER BY a DESC",
            &["distinct", "order by"],
        ),
        (
            "FROM t |> LEFT JOIN u USING (id) JOIN v ON u.k = v.k",
            &["join"],
        ),
        (
            "FROM t |> UNION ALL BY NAME (SELECT * FROM u), (SELECT * FROM v)",
            &["set operation"],
        ),
        ("FROM t |> CALL ds.tvf(1, 'x') AS r", &["call"]),
        (
            "FROM t |> WITH c AS (SELECT 1 AS k) |> JOIN c USING (k)",
            &["with", "join"],
        ),
        (
            "FROM t |> PIVOT (SUM(s) FOR q IN ('Q1', 'Q2')) AS p |> UNPIVOT (s FOR q IN (Q1, Q2))",
            &["pivot", "unpivot"],
        ),
        (
            "FROM t -- the input\n|> WHERE a > 0 /* kept */ |> SELECT a",
            &["where", "select"],
        ),
        (
            "WITH w AS (SELECT 1 AS a) SELECT * FROM w |> WHERE a > 0",
            &["where"],
        ),
        ("(SELECT a FROM t) |> WHERE a > 0", &["where"]),
    ];
    let dialects: [(&dyn Dialect, lexega_syntax::dialect::DialectRef); 2] = [
        (&DatabricksDialect, lexega_syntax::dialect::databricks()),
        (&BigQueryDialect, lexega_syntax::dialect::bigquery()),
    ];
    for (dialect, config_dialect) in dialects {
        let config = FormatterConfig {
            dialect: config_dialect.clone(),
            ..Default::default()
        };
        for (sql, kinds) in forms {
            let script = parse_sql_with_dialect(sql, dialect).expect("parses");
            let Some(AstStmt::Query(AstQuery::Pipe(pipe))) = script.stmts.first() else {
                panic!("{sql}: a pipe query: {:?}", script.stmts);
            };
            let read: Vec<&str> = pipe
                .operators
                .iter()
                .map(|operator| pipe_operator_name(&operator.kind))
                .collect();
            assert_eq!(read, kinds, "{sql}");
            let formatted = format_sql_with_config(sql, &config).expect("formats");
            lexega_syntax::verify_formatting_safe_with_dialect(sql, &formatted, dialect)
                .unwrap_or_else(|e| panic!("{sql} -> {formatted}: {e}"));
            let again = format_sql_with_config(&formatted, &config).expect("formats again");
            assert_eq!(again, formatted, "{sql}");
            for comment in ["-- the input", "/* kept */"] {
                assert_eq!(
                    sql.contains(comment),
                    formatted.contains(comment),
                    "{formatted}"
                );
            }
        }
    }
    // The input's `WITH` is the pipe query's; the input starts after it.
    let sql = "WITH w AS (SELECT 1 AS a) SELECT * FROM w |> WHERE a > 0";
    let script = parse_sql_with_dialect(sql, &BigQueryDialect).expect("parses");
    let Some(AstStmt::Query(AstQuery::Pipe(pipe))) = script.stmts.first() else {
        panic!("a pipe query");
    };
    assert!(pipe.with_clause.is_some(), "{sql}");
    let AstPipeInput::Query(input) = &pipe.input else {
        panic!("an input query: {:?}", pipe.input);
    };
    assert_eq!(&sql[input.span().start as usize..][..6], "SELECT", "{sql}");
    // A set operator keeps its operator's tokens: the mode and pairing as
    // written.
    let sql = "FROM t |> FULL UNION ALL BY NAME (SELECT * FROM u)";
    let script = parse_sql_with_dialect(sql, &BigQueryDialect).expect("parses");
    let Some(AstStmt::Query(AstQuery::Pipe(pipe))) = script.stmts.first() else {
        panic!("a pipe query");
    };
    let AstPipeOperatorKind::SetOperation(set) = &pipe.operators[0].kind else {
        panic!("a set operation");
    };
    assert!(
        set.pairing
            .as_ref()
            .is_some_and(|pairing| pairing.mode.is_some()),
        "{sql}"
    );
    let formatted = format_sql_with_config(
        sql,
        &FormatterConfig {
            dialect: lexega_syntax::dialect::bigquery(),
            ..Default::default()
        },
    )
    .expect("formats");
    assert!(
        formatted.contains("|> FULL UNION ALL BY NAME"),
        "{formatted}"
    );
    // Keywords take the configured case, read from their tokens.
    let sql = "from t |> where a > 0 |> aggregate sum(x) as s desc group and order by k |> limit 3";
    let formatted = format_sql_with_config(
        sql,
        &FormatterConfig {
            dialect: lexega_syntax::dialect::bigquery(),
            ..Default::default()
        },
    )
    .expect("formats");
    for written in [
        "FROM t",
        "|> WHERE",
        "|> AGGREGATE",
        "DESC",
        "GROUP AND ORDER BY",
        "|> LIMIT",
    ] {
        assert!(formatted.contains(written), "{written}: {formatted}");
    }
}

// The pipe forms one dialect writes are read into the operator they belong
// to and formatted from their tokens.
#[test]
fn pipe_forms_of_one_dialect_are_read_and_kept() {
    use lexega_syntax::ast::{AstPipeGrouping, AstPipeOperatorKind, AstPipeQuantifier};
    let bigquery: (&dyn Dialect, lexega_syntax::dialect::DialectRef) =
        (&BigQueryDialect, lexega_syntax::dialect::bigquery());
    let databricks: (&dyn Dialect, lexega_syntax::dialect::DialectRef) =
        (&DatabricksDialect, lexega_syntax::dialect::databricks());
    let forms = [
        (&bigquery, "FROM t |> SELECT AS STRUCT a, b", "select as"),
        (
            &bigquery,
            "FROM t |> SELECT DISTINCT AS VALUE a",
            "select as",
        ),
        (&bigquery, "FROM t |> SELECT ALL a", "select all"),
        (
            &bigquery,
            "FROM t |> EXTEND SUM(x) OVER w AS s WINDOW w AS (PARTITION BY k)",
            "window",
        ),
        (
            &bigquery,
            "FROM t |> SELECT a, SUM(x) OVER w AS s WINDOW w AS (PARTITION BY k)",
            "window",
        ),
        (
            &bigquery,
            "FROM t |> AGGREGATE SUM(x) AS s GROUP BY ()",
            "shared",
        ),
        (
            &databricks,
            "FROM t |> SELECT k, SUM(x) AS s GROUP BY k",
            "select keys",
        ),
        (
            &databricks,
            "FROM t |> SELECT k, SUM(x) GROUP BY ROLLUP (k)",
            "select shared",
        ),
        (&databricks, "FROM t |> SEMI JOIN u ON t.id = u.id", "join"),
        (&databricks, "FROM t |> ANTI JOIN u ON t.id = u.id", "join"),
        (
            &databricks,
            "FROM t |> LATERAL JOIN (SELECT * FROM u WHERE u.id = t.id) AS s",
            "join",
        ),
        (&databricks, "FROM t | SEMI JOIN u ON t.id = u.id", "join"),
    ];
    for ((dialect, config_dialect), sql, shape) in forms {
        let script = parse_sql_with_dialect(sql, *dialect).expect("parses");
        let Some(AstStmt::Query(AstQuery::Pipe(pipe))) = script.stmts.first() else {
            panic!("{sql}: a pipe query: {:?}", script.stmts);
        };
        let kind = &pipe.operators[0].kind;
        let read = match shape {
            "select as" => {
                matches!(kind, AstPipeOperatorKind::Select(select) if select.as_qualifier.is_some())
            }
            "select all" => matches!(
                kind,
                AstPipeOperatorKind::Select(select)
                    if matches!(select.quantifier, Some(AstPipeQuantifier::All(_)))
            ),
            "window" => {
                matches!(kind, AstPipeOperatorKind::Select(select) if select.window.is_some())
                    || matches!(kind, AstPipeOperatorKind::Extend(extend) if extend.window.is_some())
            }
            "shared" => matches!(
                kind,
                AstPipeOperatorKind::Aggregate(aggregate)
                    if matches!(aggregate.grouping, Some(AstPipeGrouping::Shared { .. }))
            ),
            "select keys" => matches!(
                kind,
                AstPipeOperatorKind::Select(select)
                    if matches!(select.group_by, Some(AstPipeGrouping::Keys { .. }))
            ),
            "select shared" => matches!(
                kind,
                AstPipeOperatorKind::Select(select)
                    if matches!(select.group_by, Some(AstPipeGrouping::Shared { .. }))
            ),
            "join" => matches!(kind, AstPipeOperatorKind::Join(joins) if joins.len() == 1),
            other => panic!("{sql}: no shape {other}"),
        };
        assert!(read, "{sql}: {kind:?}");
        let config = FormatterConfig {
            dialect: config_dialect.clone(),
            ..Default::default()
        };
        let formatted = format_sql_with_config(sql, &config).expect("formats");
        lexega_syntax::verify_formatting_safe_with_dialect(sql, &formatted, *dialect)
            .unwrap_or_else(|e| panic!("{sql} -> {formatted}: {e}"));
        let again = format_sql_with_config(&formatted, &config).expect("formats again");
        assert_eq!(again, formatted, "{sql}");
    }
}

#[test]
fn pipe_queries_are_read_and_kept() {
    let forms = [
        "FROM customer",
        "FROM customer |> LEFT OUTER JOIN orders ON c_custkey = o_custkey \
         |> AGGREGATE COUNT(o_orderkey) c_count GROUP BY c_custkey \
         |> AGGREGATE COUNT(*) AS custdist GROUP BY c_count \
         |> ORDER BY custdist DESC, c_count DESC",
        "SELECT 1 AS a, 2 AS b |> WHERE a = 1 |> EXTEND a + b AS c |> SET c = c * 2 \
         |> DROP b |> RENAME c AS d |> AS t |> SELECT t.d",
        "FROM t |> AGGREGATE SUM(x) AS total GROUP AND ORDER BY region |> LIMIT 10 OFFSET 2",
        "FROM t |> UNION ALL (SELECT * FROM u), (SELECT * FROM v) |> DISTINCT",
        "FROM t |> PIVOT (SUM(s) FOR q IN ('Q1', 'Q2')) |> UNPIVOT (s FOR q IN (Q1, Q2))",
        "WITH x AS (FROM t |> WHERE a > 1) SELECT * FROM x",
        "SELECT * FROM (FROM t |> SELECT a, b) AS s",
        "INSERT INTO dst FROM src |> WHERE id > 0 |> SELECT id, name",
        "FROM t |> WITH c AS (SELECT 2 AS k) |> WHERE k > 0",
        "WITH a AS (SELECT 1 AS x) SELECT * FROM t |> JOIN a USING (x)",
        "FROM t |> AGGREGATE COUNT(*) AS n GROUP BY region AS r",
        "FROM t |> AGGREGATE COUNT(*) AS n GROUP AND ORDER BY region DESC",
        "FROM t |> AGGREGATE SUM(x) AS s DESC NULLS LAST GROUP BY k",
        "FROM t |> AGGREGATE COUNT(*) c GROUP BY ROLLUP(a, b)",
        "FROM t |> UNION ALL BY NAME (SELECT b, a FROM u)",
        "FROM t |> WHERE a > 1 |> CALL ds.tvf(1, 'x') AS r |> SELECT r.b",
    ];
    let dialects: [(&dyn Dialect, lexega_syntax::dialect::DialectRef); 2] = [
        (&DatabricksDialect, lexega_syntax::dialect::databricks()),
        (&BigQueryDialect, lexega_syntax::dialect::bigquery()),
    ];
    for (dialect, config_dialect) in dialects {
        for sql in forms {
            let script = parse_sql_with_dialect(sql, dialect).expect("parses");
            assert_eq!(script.stmts.len(), 1, "{sql}");
            assert!(
                !matches!(script.stmts[0], AstStmt::OpaqueContent { .. }),
                "{sql}"
            );
            let config = FormatterConfig {
                dialect: config_dialect.clone(),
                ..Default::default()
            };
            let formatted = format_sql_with_config(sql, &config).expect("formats");
            lexega_syntax::verify_formatting_safe_with_dialect(sql, &formatted, dialect)
                .expect("keeps every token");
        }
    }
    let piped = |sql: &str, dialect: &dyn Dialect| {
        parse_sql_with_dialect(sql, dialect).is_ok_and(|script| {
            matches!(
                script.stmts.first(),
                Some(AstStmt::Query(AstQuery::Pipe(_)))
            )
        })
    };
    // Databricks writes `|` for `|>` before a pipe operator. After an
    // operand, `|` before a word a column may be named, or before a call,
    // stays bitwise OR; elsewhere `|` is OR.
    for (sql, pipe) in [
        ("FROM t | WHERE x > 1 | SELECT a, b", true),
        ("SELECT a | b AS c FROM t | WHERE c > 0 | LIMIT 5", true),
        (
            "FROM t | EXTEND a + 1 AS b | AGGREGATE SUM(b) AS s GROUP BY k",
            true,
        ),
        ("FROM t | LEFT JOIN u USING (id)", true),
        ("SELECT a FROM t WHERE x = 1 | 2", false),
        ("SELECT a FROM t WHERE flags | extend > 0", false),
        ("SELECT x | left(s, 2) FROM t", false),
    ] {
        assert_eq!(piped(sql, &DatabricksDialect), pipe, "{sql}");
        let script = parse_sql_with_dialect(sql, &DatabricksDialect).expect("parses");
        assert_eq!(script.stmts.len(), 1, "{sql}");
    }
    assert!(!piped("FROM t | WHERE x > 1", &BigQueryDialect));

    // The operators after a set operation's operand are operators of the
    // pipe query: the operand stays a plain query.
    let sql = "FROM t |> UNION ALL (SELECT * FROM u) |> WHERE x > 0";
    let script = parse_sql_with_dialect(sql, &BigQueryDialect).expect("parses");
    let Some(AstStmt::Query(AstQuery::Pipe(pipe))) = script.stmts.first() else {
        panic!("a pipe query: {:?}", script.stmts);
    };
    use lexega_syntax::ast::AstPipeOperatorKind;
    let [union, filter] = pipe.operators.as_slice() else {
        panic!("two operators: {:?}", pipe.operators);
    };
    let AstPipeOperatorKind::SetOperation(set) = &union.kind else {
        panic!("a set operation: {union:?}");
    };
    assert!(
        matches!(set.queries.as_slice(), [AstQuery::Select(_)]),
        "{sql}"
    );
    assert!(
        matches!(filter.kind, AstPipeOperatorKind::Where { .. }),
        "{sql}"
    );
    assert!(!piped("SELECT 1 |> WHERE 1 = 1", &SnowflakeDialect));
    // A set operation written BY NAME, in any dialect.
    for (sql, dialect) in [
        (
            "SELECT a, b FROM t UNION ALL BY NAME SELECT b, a FROM u",
            &SnowflakeDialect as &dyn Dialect,
        ),
        (
            "SELECT a FROM t UNION BY NAME SELECT a FROM u",
            &DatabricksDialect,
        ),
        (
            "SELECT a FROM t INTERSECT DISTINCT BY NAME SELECT a FROM u",
            &BigQueryDialect,
        ),
    ] {
        let script = parse_sql_with_dialect(sql, dialect).expect("parses");
        let Some(AstStmt::Query(AstQuery::Set(set))) = script.stmts.first() else {
            panic!("a set operation: {:?}", script.stmts);
        };
        assert!(
            matches!(
                set.rest[0]
                    .pairing
                    .as_deref()
                    .and_then(|pairing| pairing.names.as_ref()),
                Some(lexega_syntax::ast::AstSetNames::ByName { .. })
            ),
            "{sql}"
        );
    }
    // `CORRESPONDING`: the columns every branch has, or those listed;
    // `STRICT CORRESPONDING` is recorded as written and pairs as `BY NAME` does. A mode
    // before the operator (BigQuery) is no join.
    use lexega_syntax::ast::{AstSetModeKind, AstSetNames};
    for (sql, mode, columns) in [
        (
            "SELECT a, b FROM t UNION ALL CORRESPONDING SELECT b, c FROM u",
            None,
            None,
        ),
        (
            "SELECT a, b FROM t EXCEPT DISTINCT CORRESPONDING BY (b, a) SELECT b, a FROM u",
            None,
            Some(2),
        ),
        (
            "SELECT a FROM t UNION ALL STRICT CORRESPONDING SELECT a FROM u",
            None,
            None,
        ),
        (
            "SELECT a FROM t FULL OUTER UNION ALL BY NAME SELECT a, b FROM u",
            Some(AstSetModeKind::Full),
            Some(0),
        ),
        (
            "SELECT a, b FROM t LEFT UNION ALL BY NAME ON (b) SELECT b FROM u WHERE b > 0",
            Some(AstSetModeKind::Left),
            Some(1),
        ),
        (
            "SELECT a FROM t INNER UNION DISTINCT CORRESPONDING SELECT a FROM u",
            Some(AstSetModeKind::Inner),
            None,
        ),
    ] {
        let script = parse_sql_with_dialect(sql, &BigQueryDialect).expect("parses");
        let Some(AstStmt::Query(AstQuery::Set(set))) = script.stmts.first() else {
            panic!("a set operation: {:?}", script.stmts);
        };
        let pairing = set.rest[0].pairing.as_deref().expect("a pairing");
        assert_eq!(pairing.mode.as_ref().map(|mode| mode.kind), mode, "{sql}");
        let read = match pairing.names.as_ref() {
            Some(AstSetNames::Corresponding { .. }) => None,
            Some(
                AstSetNames::CorrespondingBy { columns, .. }
                | AstSetNames::ByNameOn { columns, .. },
            ) => Some(columns.len()),
            Some(AstSetNames::ByName { .. }) => Some(0),
            None => panic!("{sql}: no names"),
        };
        assert_eq!(read, columns, "{sql}");
        assert_eq!(
            matches!(
                pairing.names,
                Some(AstSetNames::Corresponding { strict: true, .. })
            ),
            sql.contains("STRICT"),
            "{sql}"
        );
        let formatted = lexega_syntax::format_sql_with_config(
            sql,
            &lexega_syntax::FormatterConfig {
                dialect: lexega_syntax::dialect_from_name("bigquery").expect("dialect"),
                ..lexega_syntax::FormatterConfig::default()
            },
        )
        .expect("formats");
        let text = |text: &str| text.split_whitespace().collect::<String>();
        assert_eq!(text(&formatted), text(sql));
    }
    assert!(piped("SELECT 1 |> WHERE 1 = 1", &BigQueryDialect));
    assert!(!piped("FROM t WHERE a = 1", &DatabricksDialect));
}
