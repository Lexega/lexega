// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parenthesised FROM-item groups (standard SQL `joined_table` production).
//!
//! Tests for the `(t1 a JOIN t2 b ON …)` shape common in tool-generated SQL
//! (Tableau, Power BI, dbt macros, migrated Oracle/Sybase code). The parser
//! reads the group as the source of the reference written around it, a
//! table reference with its joins read as one source; the formatter must
//! round-trip the parens.

use lexega_syntax::{
    ast::*, format_sql_with_config, parse_stmt_from_str, verify_formatting_safe_with_dialect,
    FormatterConfig,
};

fn parse_select(sql: &str) -> AstSelect {
    let stmt = parse_stmt_from_str(sql).expect("Failed to parse");
    match stmt {
        AstStmt::Query(AstQuery::Select(select)) => select.as_ref().clone(),
        _ => panic!(
            "Expected SELECT statement, got {:?}",
            std::mem::discriminant(&stmt)
        ),
    }
}

fn fmt_default() -> FormatterConfig {
    FormatterConfig::default()
}

/// The parenthesised group `table` reads.
fn paren_group(table: &AstTableRef) -> &AstJoinedSource {
    let group = table.source.joined().expect("a parenthesised group");
    assert!(
        matches!(group.delimiters, AstJoinedDelimiters::Parens(_)),
        "{:?}",
        group.delimiters
    );
    group
}

/// The first table `table` reads, through the groups it is the first
/// table of.
fn first_table(table: &AstTableRef) -> &AstTableRef {
    match table.source.joined() {
        Some(group) => first_table(&group.table),
        None => table,
    }
}

#[test]
fn paren_group_two_table_join_no_alias() {
    let sql = "SELECT a.x, b.y FROM (tbl1 a JOIN tbl2 b ON a.id = b.id) WHERE a.x > 0";
    let select = parse_select(sql);
    assert_eq!(select.from.len(), 1);
    let tbl = select.from[0]
        .as_table_ref()
        .expect("expected table-ref FROM item");
    let pg = paren_group(tbl);
    assert_eq!(
        pg.table.joins.len(),
        1,
        "exactly one inner JOIN should be inside the parens"
    );
    assert_eq!(tbl.joins.len(), 0);
}

#[test]
fn paren_group_round_trips_byte_safe() {
    let sql = "SELECT a.x, b.y FROM (tbl1 a JOIN tbl2 b ON a.id = b.id) WHERE a.x > 0";
    let formatted = format_sql_with_config(sql, &fmt_default()).expect("format");
    verify_formatting_safe_with_dialect(sql, &formatted, fmt_default().dialect.as_ref())
        .expect("paren-grouped FROM should preserve semantics");
}

#[test]
fn paren_group_three_table_chain() {
    // All three joins should be inside the paren group; no outer joins.
    let sql = "SELECT * FROM (tbl1 a JOIN tbl2 b ON a.id = b.id JOIN tbl3 c ON b.id = c.b_id)";
    let select = parse_select(sql);
    let tbl = select.from[0].as_table_ref().expect("expected table-ref");
    let pg = paren_group(tbl);
    assert_eq!(pg.table.joins.len(), 2);
    assert_eq!(tbl.joins.len(), 0);
}

#[test]
fn paren_group_cross_join() {
    let sql = "SELECT * FROM (tbl1 a CROSS JOIN tbl2 b) WHERE a.x = b.y";
    let select = parse_select(sql);
    let tbl = select.from[0].as_table_ref().expect("expected table-ref");
    let pg = paren_group(tbl);
    assert_eq!(pg.table.joins.len(), 1);
    assert!(matches!(pg.table.joins[0].kind, AstJoinKind::Cross));
}

#[test]
fn paren_group_nested_parens() {
    // Outer (t1 a LEFT JOIN (t2 b INNER JOIN t3 c ON …) ON …)
    let sql = "SELECT * FROM (tbl1 a LEFT JOIN (tbl2 b INNER JOIN tbl3 c ON b.id = c.b_id) ON a.id = b.a_id)";
    let select = parse_select(sql);
    let outer = select.from[0].as_table_ref().expect("expected table-ref");
    let outer_pg = paren_group(outer);
    assert_eq!(outer_pg.table.joins.len(), 1);
    assert_eq!(outer.joins.len(), 0);
    // The right side of the LEFT JOIN must itself be a paren-grouped table-ref.
    let inner_right = &outer_pg.table.joins[0].right;
    let inner_pg = paren_group(inner_right);
    assert_eq!(inner_pg.table.joins.len(), 1);
}

#[test]
fn paren_group_nested_round_trips() {
    let sql = "SELECT * FROM (tbl1 a LEFT JOIN (tbl2 b INNER JOIN tbl3 c ON b.id = c.b_id) ON a.id = b.a_id)";
    let formatted = format_sql_with_config(sql, &fmt_default()).expect("format");
    verify_formatting_safe_with_dialect(sql, &formatted, fmt_default().dialect.as_ref())
        .expect("nested paren-group should preserve semantics");
}

#[test]
fn paren_group_single_table_inside_parens() {
    // Degenerate: just `(tbl)` with no joins inside.
    let sql = "SELECT * FROM (tbl1 a) WHERE a.x = 1";
    let select = parse_select(sql);
    let tbl = select.from[0].as_table_ref().expect("expected table-ref");
    let pg = paren_group(tbl);
    assert_eq!(pg.table.joins.len(), 0);
    assert_eq!(tbl.joins.len(), 0);
}

#[test]
fn paren_group_with_outer_join_after_paren() {
    // Combined: paren-grouped inner joins + a post-paren JOIN.
    // (a JOIN b ON …) JOIN c ON …
    // Inner count = 1 (b JOIN), outer joins = [c JOIN] appended.
    let sql = "SELECT * FROM (tbl1 a JOIN tbl2 b ON a.id = b.id) JOIN tbl3 c ON a.cid = c.id";
    let select = parse_select(sql);
    let tbl = select.from[0].as_table_ref().expect("expected table-ref");
    let pg = paren_group(tbl);
    assert_eq!(pg.table.joins.len(), 1);
    assert_eq!(tbl.joins.len(), 1);
}

/// The table names of the one `SELECT`'s FROM items `sql` parses to under
/// `dialect`, each with whether parentheses enclose it; `None` where the
/// script is not one parsed `SELECT`.
fn from_tables(sql: &str, dialect: &str) -> Option<Vec<(Vec<String>, bool)>> {
    let dialect = lexega_syntax::dialect::dialect_from_name(dialect).expect("a dialect");
    let script = lexega_syntax::parse_sql_with_dialect(sql, dialect.as_ref()).ok()?;
    let [AstStmt::Query(AstQuery::Select(select))] = script.stmts.as_slice() else {
        return None;
    };
    select
        .from
        .iter()
        .map(|item| {
            let grouped = item.as_table_ref()?;
            let table = first_table(grouped);
            let parts = table.source.name_parts()?;
            let names = parts
                .iter()
                .map(|p| {
                    p.as_ref().map(|part| {
                        sql[part.span().start as usize..part.span().end as usize].to_string()
                    })
                })
                .collect::<Option<Vec<String>>>()?;
            Some((names, grouped.source.joined().is_some()))
        })
        .collect()
}

#[test]
fn a_parenthesised_table_is_the_table() {
    let users = || Some(vec![(vec!["users".to_string()], true)]);
    let mut wrong = Vec::new();
    for dialect in [
        "mysql",
        "postgres",
        "snowflake",
        "mssql",
        "bigquery",
        "databricks",
    ] {
        let sql = "SELECT * FROM (users) WHERE email = NULL";
        let read = from_tables(sql, dialect);
        if read != users() {
            wrong.push(format!("[{dialect}] {sql}: {read:?}"));
        }
    }
    for (dialect, sql, expected) in [
        (
            "mysql",
            "SELECT * FROM ((users)) WHERE email = NULL",
            users(),
        ),
        (
            "mysql",
            "SELECT * FROM (analytics.users) WHERE email = NULL",
            Some(vec![(
                vec!["analytics".to_string(), "users".to_string()],
                true,
            )]),
        ),
        (
            "mysql",
            "SELECT u.id FROM (users u JOIN orders o ON o.user_id = u.id) WHERE u.email = NULL",
            users(),
        ),
        (
            "mysql",
            "SELECT * FROM (users), (orders) WHERE users.id = orders.user_id",
            Some(vec![
                (vec!["users".to_string()], true),
                (vec!["orders".to_string()], true),
            ]),
        ),
        // A FROM naming no table, or a subquery that does not parse, is no table.
        ("snowflake", "SELECT 1 FROM WHERE 1 = 1", None),
        ("snowflake", "SELECT * FROM (SELECT FROM) t", None),
        ("mysql", "SELECT * FROM (SELECT FROM) t", None),
        ("mysql", "SELECT * FROM (users WHERE) t", None),
        ("postgres", "SELECT id FROM users, WHERE id = 1", None),
    ] {
        let read = from_tables(sql, dialect);
        if read != expected {
            wrong.push(format!("[{dialect}] {sql}: {read:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A FROM item as [`first_from_item`] reads it: its table name parts,
/// alias, alias columns, whether a sample clause is read, and how many
/// joins it has.
type FromItem = (Vec<String>, Option<String>, Vec<String>, bool, usize);

/// The first FROM item of the one `SELECT` `sql` parses to under `dialect`;
/// `None` where the script is not one parsed `SELECT`.
fn first_from_item(sql: &str, dialect: &str) -> Option<FromItem> {
    let dialect = lexega_syntax::dialect::dialect_from_name(dialect).expect("a dialect");
    let script = lexega_syntax::parse_sql_with_dialect(sql, dialect.as_ref()).ok()?;
    let [AstStmt::Query(AstQuery::Select(select))] = script.stmts.as_slice() else {
        return None;
    };
    // A group that is one table is that table: an alias, column list or
    // sample written after its `)` is the table's.
    let item = select.from.first()?.as_table_ref()?;
    let mut written = vec![item];
    while let Some(group) = written.last()?.source.joined() {
        written.push(&group.table);
    }
    let table = *written.last()?;
    let aliased = written.iter().find(|t| t.alias.is_some());
    let text =
        |span: lexega_syntax::lexer::Span| sql[span.start as usize..span.end as usize].to_string();
    let parts = table
        .source
        .name_parts()?
        .iter()
        .map(|p| p.as_ref().map(|part| text(part.span())))
        .collect::<Option<Vec<String>>>()?;
    Some((
        parts,
        aliased.and_then(|t| t.alias.as_ref().map(|alias| text(alias.span))),
        aliased
            .and_then(|t| t.alias_columns.as_deref())
            .into_iter()
            .flat_map(|columns| columns.iter().map(|c| text(c.span)))
            .collect(),
        written.iter().any(|t| t.sample.is_some()),
        item.joins.len(),
    ))
}

#[test]
fn a_parenthesised_table_takes_the_alias_and_sample_written_after_it() {
    let users = |alias: Option<&str>, columns: &[&str], sample: bool, joins: usize| {
        Some((
            vec!["users".to_string()],
            alias.map(str::to_string),
            columns.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            sample,
            joins,
        ))
    };
    let mut wrong = Vec::new();
    for dialect in [
        "databricks",
        "mysql",
        "postgres",
        "snowflake",
        "mssql",
        "bigquery",
    ] {
        for (sql, expected) in [
            (
                "SELECT * FROM (users) u WHERE u.email = NULL",
                users(Some("u"), &[], false, 0),
            ),
            (
                "SELECT * FROM (users) AS u WHERE u.email = NULL",
                users(Some("u"), &[], false, 0),
            ),
            (
                "SELECT * FROM ((users)) u WHERE u.email = NULL",
                users(Some("u"), &[], false, 0),
            ),
            (
                "SELECT * FROM (users) AS u (a, b) WHERE u.a = NULL",
                users(Some("u"), &["a", "b"], false, 0),
            ),
            (
                "SELECT * FROM (users) u JOIN orders o ON o.user_id = u.id",
                users(Some("u"), &[], false, 1),
            ),
            (
                "SELECT * FROM (users) TABLESAMPLE (10 PERCENT) WHERE email = NULL",
                users(None, &[], true, 0),
            ),
            (
                "SELECT * FROM (users) TABLESAMPLE (10 PERCENT) u WHERE u.email = NULL",
                users(Some("u"), &[], true, 0),
            ),
            // A FROM naming no table, or a subquery that does not parse, is no table.
            ("SELECT * FROM (SELECT FROM) t", None),
            ("SELECT * FROM (users WHERE) t", None),
        ] {
            let read = first_from_item(sql, dialect);
            if read != expected {
                wrong.push(format!("[{dialect}] {sql}: {read:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The one `SELECT` `sql` parses to under `dialect`, every token read.
fn select_read_whole(sql: &str, dialect: &str) -> AstSelect {
    let dialect = lexega_syntax::dialect::dialect_from_name(dialect).expect("a dialect");
    let script = lexega_syntax::parse_sql_with_dialect(sql, dialect.as_ref())
        .unwrap_or_else(|e| panic!("[{}] {sql}: {e}", dialect.name()));
    assert!(
        script.cut_statements.is_empty(),
        "[{}] {sql}: {:?}",
        dialect.name(),
        script.cut_statements
    );
    let [AstStmt::Query(AstQuery::Select(select))] = script.stmts.as_slice() else {
        panic!("[{}] {sql}: {:?}", dialect.name(), script.stmts);
    };
    select.as_ref().clone()
}

/// `sql`, formatted under `dialect`, reads as `sql` does.
fn round_trips(sql: &str, dialect: &str) {
    let config = FormatterConfig {
        dialect: lexega_syntax::dialect::dialect_from_name(dialect).expect("a dialect"),
        ..FormatterConfig::default()
    };
    let formatted =
        format_sql_with_config(sql, &config).unwrap_or_else(|e| panic!("[{dialect}] {sql}: {e}"));
    verify_formatting_safe_with_dialect(sql, &formatted, config.dialect.as_ref())
        .unwrap_or_else(|e| panic!("[{dialect}] {sql}: {e}\n{formatted}"));
}

/// Whether `table` carries a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE`.
fn wrapped(table: &AstTableRef) -> bool {
    table.pivot.is_some() || table.unpivot.is_some() || table.match_recognize.is_some()
}

// A PIVOT, UNPIVOT or MATCH_RECOGNIZE written after a join chain whose last
// join has a condition, or after a parenthesized group, applies to the
// group: the reference whose source is the group carries it, in every
// dialect, and a join may follow it.
#[test]
fn a_wrapper_after_a_join_chain_or_a_group_wraps_the_group() {
    let pivot = "PIVOT (SUM(v) FOR k IN ('p', 'q'))";
    let unpivot = "UNPIVOT (v FOR n IN (p, q))";
    let recognize = "MATCH_RECOGNIZE (ORDER BY x PATTERN (s) DEFINE s AS true)";
    // Each with whether the group is parenthesized, how many joins follow
    // the wrapper, and whether the group's first table is itself wrapped.
    let cases = [
        (
            format!("SELECT * FROM a JOIN b USING (x, y) {pivot} AS pv"),
            false,
            0,
            false,
        ),
        (
            format!("SELECT * FROM a JOIN b ON a.id = b.id {pivot} AS pv"),
            false,
            0,
            false,
        ),
        (
            format!("SELECT * FROM a JOIN b USING (x) {recognize}"),
            false,
            0,
            false,
        ),
        (
            format!("SELECT * FROM (a NATURAL JOIN b) {unpivot}"),
            true,
            0,
            false,
        ),
        (
            format!("SELECT * FROM (a JOIN b ON a.id = b.id) {pivot} AS pv JOIN c ON c.id = pv.id"),
            true,
            1,
            false,
        ),
        (
            format!("SELECT * FROM (a JOIN b ON a.id = b.id) AS j {unpivot} AS u"),
            true,
            0,
            false,
        ),
        (format!("SELECT * FROM (users) {pivot}"), true, 0, false),
        (
            format!("SELECT * FROM a JOIN b USING (x) {pivot} p JOIN c USING (y) {unpivot}"),
            false,
            0,
            true,
        ),
    ];
    for dialect in ["databricks", "mssql", "snowflake", "postgres", "bigquery"] {
        for (sql, delimited, joins_after, inner_wrapped) in &cases {
            let select = select_read_whole(sql, dialect);
            let table = select.from[0].as_table_ref().expect("a table");
            let group = table
                .source
                .joined()
                .unwrap_or_else(|| panic!("[{dialect}] {sql}: no group"));
            assert!(wrapped(table), "[{dialect}] {sql}");
            assert_eq!(
                matches!(group.delimiters, AstJoinedDelimiters::Parens(_)),
                *delimited,
                "[{dialect}] {sql}"
            );
            assert_eq!(wrapped(&group.table), *inner_wrapped, "[{dialect}] {sql}");
            assert_eq!(table.joins.len(), *joins_after, "[{dialect}] {sql}");
            round_trips(sql, dialect);
        }
    }
}

// A wrapper written directly after a join's right table, with no condition
// after it, wraps the whole join in Databricks and that table in Snowflake
// and the dialects that state nothing else.
#[test]
fn a_wrapper_after_a_join_right_table_binds_as_the_dialect_says() {
    for sql in [
        "SELECT * FROM a CROSS JOIN b PIVOT (SUM(v) FOR k IN ('p'))",
        "SELECT * FROM a NATURAL JOIN b UNPIVOT (v FOR n IN (p, q)) AS u",
        "SELECT * FROM a NATURAL JOIN b PIVOT (SUM(v) FOR k IN ('p')) JOIN c ON c.id = a.id",
    ] {
        let select = select_read_whole(sql, "databricks");
        let table = select.from[0].as_table_ref().expect("a table");
        let group = table
            .source
            .joined()
            .unwrap_or_else(|| panic!("{sql}: no group"));
        assert!(
            matches!(group.delimiters, AstJoinedDelimiters::Unwritten),
            "{sql}"
        );
        assert!(wrapped(table), "{sql}");
        assert!(!wrapped(&group.table.joins[0].right), "{sql}");
        round_trips(sql, "databricks");
        for dialect in ["snowflake", "mssql", "postgres"] {
            let select = select_read_whole(sql, dialect);
            let table = select.from[0].as_table_ref().expect("a table");
            assert!(table.source.joined().is_none(), "[{dialect}] {sql}");
            assert!(wrapped(&table.joins[0].right), "[{dialect}] {sql}");
            round_trips(sql, dialect);
        }
    }
}

// What is written after a group's `)` prints after it: an alias, a sample,
// the parentheses of a group in a group, a wrapper with or without a result
// alias on a join's right table.
#[test]
fn a_group_and_what_follows_it_round_trip() {
    for (sql, dialect) in [
        ("SELECT * FROM (users) u WHERE u.x = 1", "postgres"),
        ("SELECT * FROM ((users)) u", "postgres"),
        (
            "SELECT * FROM (users) TABLESAMPLE SYSTEM (10) u",
            "postgres",
        ),
        ("SELECT * FROM (users u) WHERE u.x = 1", "postgres"),
        (
            "SELECT * FROM (a JOIN b ON a.id = b.id) AS j (c1, c2)",
            "postgres",
        ),
        (
            "SELECT * FROM {oj a LEFT OUTER JOIN b ON a.id = b.id} WHERE a.x = 1",
            "mssql",
        ),
        (
            "SELECT * FROM a CROSS JOIN b PIVOT (SUM(v) FOR k IN ('p'))",
            "snowflake",
        ),
        (
            "SELECT * FROM a CROSS JOIN b UNPIVOT (v FOR k IN (p, q))",
            "snowflake",
        ),
        (
            "SELECT * FROM a CROSS JOIN b PIVOT (SUM(v) FOR k IN ('p')) AS p (c1, c2)",
            "snowflake",
        ),
    ] {
        round_trips(sql, dialect);
    }
}
