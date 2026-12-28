// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Tests for MSSQL EXEC/EXECUTE procedure call and dynamic SQL parsing.

use lexega_syntax::{
    format_sql_with_config, parse_sql_with_dialect, verify_formatting_safe_with_dialect, AstStmt,
    FormatterConfig, MsSqlDialect,
};

fn mssql_config() -> FormatterConfig {
    FormatterConfig {
        dialect: lexega_syntax::dialect::mssql(),
        ..Default::default()
    }
}

/// Helper: parse with MSSQL dialect and assert it produces an MssqlExec AST node (not OpaqueContent).
fn assert_parses_as_exec(sql: &str) {
    let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
    let stmts: Vec<_> = script.stmts.iter().collect();
    assert!(
        !stmts.is_empty(),
        "Expected at least one statement for:\n{}",
        sql
    );
    for stmt in &stmts {
        assert!(
            !matches!(stmt, AstStmt::OpaqueContent { .. }),
            "MSSQL EXEC parsed as OpaqueContent (parser fallback):\n{}",
            sql
        );
    }
    // At least one statement should be MssqlExec
    let has_exec = stmts.iter().any(|s| matches!(s, AstStmt::MssqlExec(_)));
    assert!(
        has_exec,
        "Expected MssqlExec variant but got: {:?}\nSQL: {}",
        stmts
            .iter()
            .map(|s| std::mem::discriminant(*s))
            .collect::<Vec<_>>(),
        sql
    );
}

/// Helper: parse, format, and verify round-trip safety under MSSQL dialect.
fn assert_format_roundtrip(sql: &str) {
    let config = mssql_config();
    let formatted = format_sql_with_config(sql, &config).expect("should format");
    verify_formatting_safe_with_dialect(sql, &formatted, &MsSqlDialect)
        .expect("formatting should be safe");
}

// ─── Basic EXEC (Identifier form) ───────────────────────────────────────────

#[test]
fn test_exec_simple_proc() {
    assert_parses_as_exec("EXEC sp_help;");
}

#[test]
fn test_exec_simple_proc_no_semi() {
    assert_parses_as_exec("EXEC sp_help");
}

#[test]
fn test_execute_keyword_form() {
    assert_parses_as_exec("EXECUTE sp_help;");
}

// ─── Qualified procedure names ──────────────────────────────────────────────

#[test]
fn test_exec_schema_qualified() {
    assert_parses_as_exec("EXEC dbo.sp_helpdb;");
}

#[test]
fn test_exec_fully_qualified() {
    assert_parses_as_exec("EXEC master.dbo.sp_helpdb;");
}

// ─── Positional arguments ───────────────────────────────────────────────────

#[test]
fn test_exec_positional_args() {
    assert_parses_as_exec("EXEC sp_adduser 'testuser', 'db_datareader';");
}

#[test]
fn test_exec_single_positional_arg() {
    assert_parses_as_exec("EXEC sp_helpdb 'master';");
}

// ─── Named parameters ──────────────────────────────────────────────────────

#[test]
fn test_exec_named_params() {
    assert_parses_as_exec("EXEC sp_rename @objname = 'old_tbl', @newname = 'new_tbl';");
}

#[test]
fn test_exec_mixed_positional_and_named() {
    assert_parses_as_exec("EXEC dbo.my_proc 42, @name = 'foo', @flag = 1;");
}

// ─── OUTPUT parameter ───────────────────────────────────────────────────────

#[test]
fn test_exec_output_param() {
    assert_parses_as_exec("EXEC dbo.sp_get_count @result = @cnt OUTPUT;");
}

// ─── DEFAULT keyword ────────────────────────────────────────────────────────

#[test]
fn test_exec_default_keyword() {
    assert_parses_as_exec("EXEC dbo.my_proc @p1 = DEFAULT;");
}

// ─── Return value capture ───────────────────────────────────────────────────

#[test]
fn test_exec_return_capture() {
    assert_parses_as_exec("EXEC @ret = dbo.sp_calculate 10, 20;");
}

#[test]
fn test_execute_return_capture() {
    assert_parses_as_exec("EXECUTE @rc = sp_procedure;");
}

// ─── Dynamic SQL ────────────────────────────────────────────────────────────

#[test]
fn test_exec_dynamic_sql_simple() {
    assert_parses_as_exec("EXEC ('SELECT 1');");
}

#[test]
fn test_exec_dynamic_sql_concat() {
    assert_parses_as_exec("EXEC ('SELECT * FROM ' + @table_name);");
}

#[test]
fn test_execute_dynamic_sql() {
    assert_parses_as_exec("EXECUTE ('DROP TABLE ' + @t);");
}

// ─── Formatting round-trip ──────────────────────────────────────────────────

#[test]
fn test_format_roundtrip_exec_simple() {
    assert_format_roundtrip("EXEC sp_help;");
}

#[test]
fn test_format_roundtrip_execute_keyword() {
    assert_format_roundtrip("EXECUTE sp_helpdb;");
}

#[test]
fn test_format_roundtrip_exec_qualified() {
    assert_format_roundtrip("EXEC master.dbo.sp_helpdb;");
}

#[test]
fn test_format_roundtrip_exec_named_params() {
    assert_format_roundtrip("EXEC sp_rename @objname = 'old', @newname = 'new';");
}

#[test]
fn test_format_roundtrip_exec_return_capture() {
    assert_format_roundtrip("EXEC @ret = dbo.sp_calc 10, 20;");
}

#[test]
fn test_format_roundtrip_exec_dynamic_sql() {
    assert_format_roundtrip("EXEC ('SELECT 1');");
}

#[test]
fn test_format_roundtrip_exec_output_param() {
    assert_format_roundtrip("EXEC dbo.sp_get @result = @cnt OUTPUT;");
}

// ─── Multi-statement ────────────────────────────────────────────────────────

#[test]
fn test_multi_exec_statements() {
    let sql = "EXEC sp_help;\nEXEC dbo.sp_helpdb 'master';";
    let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
    let exec_count = script
        .stmts
        .iter()
        .filter(|s| matches!(s, AstStmt::MssqlExec(_)))
        .count();
    assert_eq!(exec_count, 2, "Should parse two EXEC statements");
}

// ─── Non-MSSQL dialect should NOT parse EXEC as MssqlExec ───────────────────

#[test]
fn test_exec_not_mssql_dialect_is_not_exec_node() {
    // Under Snowflake dialect, "EXEC sp_help" should NOT produce MssqlExec
    let result = parse_sql_with_dialect("EXEC sp_help;", &lexega_syntax::SnowflakeDialect);
    if let Ok(script) = result {
        let has_mssql_exec = script
            .stmts
            .iter()
            .any(|s| matches!(s, AstStmt::MssqlExec(_)));
        assert!(
            !has_mssql_exec,
            "Snowflake dialect should NOT produce MssqlExec variant"
        );
    }
    // If it errors, that's fine too — Snowflake doesn't need to parse EXEC
}

// ─── T-SQL omitted-component (double-dot) procedure names ────────────────────

#[test]
fn test_exec_double_dot_omitted_schema() {
    assert_parses_as_exec("EXEC master..xp_cmdshell 'whoami';");
}

#[test]
fn test_exec_double_dot_bracket_quoted() {
    assert_parses_as_exec("EXEC [master]..[xp_cmdshell] 'whoami';");
}

#[test]
fn test_exec_double_dot_roundtrip() {
    assert_format_roundtrip("EXEC master..xp_cmdshell 'whoami';");
    assert_format_roundtrip("EXEC [master]..[xp_cmdshell] 'whoami';");
}

// ─── EXEC(...) AT linked_server ─────────────────────────────────────────────

#[test]
fn test_exec_dynamic_at_linked_server() {
    let sql = "EXEC ('SELECT * FROM payroll.dbo.t') AT PAYROLL_LINK;";
    assert_parses_as_exec(sql);
    let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
    let exec = script
        .stmts
        .iter()
        .find_map(|s| match s {
            AstStmt::MssqlExec(e) => Some(e),
            _ => None,
        })
        .expect("MssqlExec node");
    assert!(
        exec.at_linked_server_span.is_some(),
        "AT linked-server clause should be captured"
    );
}

#[test]
fn test_exec_dynamic_at_bracket_server() {
    assert_parses_as_exec("EXECUTE ('SELECT 1') AT [PAYROLL_LINK];");
}

#[test]
fn test_exec_dynamic_at_with_params() {
    assert_parses_as_exec("EXEC ('SELECT ?', 42) AT PAYROLL_LINK;");
}

/// The text `span` covers in `sql`.
fn at(sql: &str, span: lexega_syntax::Span) -> &str {
    &sql[span.start as usize..span.end as usize]
}

/// The one EXEC `sql` parses to, which leaves no text unread.
fn read_exec(script: &lexega_syntax::AstScript, sql: &str) -> lexega_syntax::ast::AstMssqlExec {
    let [stmt @ AstStmt::MssqlExec(exec)] = script.stmts.as_slice() else {
        panic!("{sql}: expected one EXEC, got {:?}", script.stmts);
    };
    assert!(stmt.unread().is_empty(), "{sql}: {:?}", stmt.unread());
    (**exec).clone()
}

#[test]
fn a_pass_through_exec_reads_the_values_it_binds() {
    let sql =
        "EXEC ('SELECT * FROM t WHERE id = ? AND k = ?' + @tail, 42, N'x', @id, @out OUTPUT) \
               AT PAYROLL_LINK;";
    let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
    let exec = read_exec(&script, sql);
    let args = exec.args.as_ref().expect("the list is read");
    let written: Vec<(&str, &str)> = args
        .iter()
        .map(|arg| (at(sql, arg.span), at(sql, arg.value.span())))
        .collect();
    assert_eq!(
        written,
        [
            (
                "'SELECT * FROM t WHERE id = ? AND k = ?' + @tail",
                "'SELECT * FROM t WHERE id = ? AND k = ?' + @tail"
            ),
            ("42", "42"),
            ("N'x'", "N'x'"),
            ("@id", "@id"),
            ("@out OUTPUT", "@out"),
        ]
    );
    assert!(args.iter().all(|arg| arg.name.is_none()), "{args:?}");
    assert_eq!(
        exec.at_linked_server_span.map(|s| at(sql, s)),
        Some("PAYROLL_LINK")
    );
    assert_format_roundtrip(sql);
}

#[test]
fn a_dynamic_exec_reads_its_run_as_and_data_source_clauses() {
    use lexega_syntax::ast::AstImpersonationPrincipalKind::{Login, User};

    for (sql, kind, principal, server, source) in [
        (
            "EXEC ('SELECT ?', 42) AS LOGIN = 'admin' AT srv;",
            Some(Login),
            Some("'admin'"),
            Some("srv"),
            None,
        ),
        (
            "EXECUTE ('SELECT 1') AS USER = 'app_user';",
            Some(User),
            Some("'app_user'"),
            None,
            None,
        ),
        (
            "EXEC ('SELECT ?', 42) AT DATA_SOURCE ds;",
            None,
            None,
            None,
            Some("ds"),
        ),
        (
            "EXEC (@sql, @id OUTPUT) AS USER = N'u' AT srv AT DATA_SOURCE ds;",
            Some(User),
            Some("N'u'"),
            Some("srv"),
            Some("ds"),
        ),
    ] {
        let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
        let exec = read_exec(&script, sql);
        assert!(exec.args.is_ok(), "{sql}: {:?}", exec.args);
        assert_eq!(
            exec.run_as.map(|r| r.principal_kind),
            kind,
            "{sql}: {:?}",
            exec.run_as
        );
        assert_eq!(
            exec.run_as.map(|r| at(sql, r.principal_span)),
            principal,
            "{sql}"
        );
        assert_eq!(
            exec.at_linked_server_span.map(|s| at(sql, s)),
            server,
            "{sql}"
        );
        assert_eq!(
            exec.at_data_source_span.map(|s| at(sql, s)),
            source,
            "{sql}"
        );
        assert_eq!(at(sql, exec.span), sql.trim_end_matches(';'), "{sql}");
        assert_format_roundtrip(sql);
    }
}

#[test]
fn a_dynamic_exec_whose_text_is_not_one_expression_holds_it_unread() {
    for (sql, text) in [
        ("EXEC ('SELECT 1' + );", "'SELECT 1' +"),
        ("EXEC (N'SELECT 1' 'x');", "N'SELECT 1' 'x'"),
        // A pass-through command binds values by position only, and
        // `OUTPUT` follows a variable.
        ("EXEC ('SELECT ?', @p = 1) AT srv;", "'SELECT ?', @p = 1"),
        ("EXEC ('SELECT ?', ) AT srv;", "'SELECT ?',"),
        ("EXEC ('SELECT ?', 42 43) AT srv;", "'SELECT ?', 42 43"),
        (
            "EXEC ('SELECT ?', 42 OUTPUT) AT srv;",
            "'SELECT ?', 42 OUTPUT",
        ),
    ] {
        let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
        let [stmt @ AstStmt::MssqlExec(exec)] = script.stmts.as_slice() else {
            panic!("{sql}: expected one EXEC, got {:?}", script.stmts);
        };
        let Err(unread) = &exec.args else {
            panic!("{sql}: expected its text unread, got {:?}", exec.args);
        };
        assert_eq!(at(sql, unread.span), text, "{sql}");
        assert_eq!(stmt.unread(), [unread.span], "{sql}");
        assert_format_roundtrip(sql);
    }
    // One expression is read; a procedure's arguments are read up to the
    // first that does not parse, the rest being the statement after it.
    for sql in ["EXEC ('SELECT ' + @c);", "EXEC p @x = , 1;"] {
        let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("should parse");
        let Some(AstStmt::MssqlExec(exec)) = script.stmts.first() else {
            panic!("{sql}: expected an EXEC, got {:?}", script.stmts);
        };
        assert!(exec.args.is_ok(), "{sql}: {:?}", exec.args);
        assert!(script.stmts[0].unread().is_empty(), "{sql}");
    }
}

#[test]
fn test_exec_at_linked_server_roundtrip() {
    assert_format_roundtrip("EXEC ('SELECT * FROM payroll.dbo.t') AT PAYROLL_LINK;");
    assert_format_roundtrip("EXECUTE ('SELECT 1') AT [PAYROLL_LINK];");
}

// ─── RECONFIGURE ────────────────────────────────────────────────────────────

#[test]
fn test_reconfigure_parses() {
    let script = parse_sql_with_dialect("RECONFIGURE;", &MsSqlDialect).expect("should parse");
    assert!(
        script
            .stmts
            .iter()
            .any(|s| matches!(s, AstStmt::Reconfigure { .. })),
        "RECONFIGURE should parse to AstStmt::Reconfigure, got: {:?}",
        script.stmts
    );
}

#[test]
fn test_reconfigure_with_override_parses() {
    let script =
        parse_sql_with_dialect("RECONFIGURE WITH OVERRIDE;", &MsSqlDialect).expect("should parse");
    let has = script.stmts.iter().any(|s| {
        matches!(
            s,
            AstStmt::Reconfigure {
                with_override_span: Some(_),
                ..
            }
        )
    });
    assert!(has, "RECONFIGURE WITH OVERRIDE should capture the clause");
}

#[test]
fn test_reconfigure_roundtrip() {
    assert_format_roundtrip("RECONFIGURE;");
    assert_format_roundtrip("RECONFIGURE WITH OVERRIDE;");
}

#[test]
fn test_reconfigure_not_mssql_dialect() {
    // Under Snowflake, RECONFIGURE is a bare identifier, not this statement.
    let result = parse_sql_with_dialect("RECONFIGURE;", &lexega_syntax::SnowflakeDialect);
    if let Ok(script) = result {
        assert!(
            !script
                .stmts
                .iter()
                .any(|s| matches!(s, AstStmt::Reconfigure { .. })),
            "Snowflake should not produce a Reconfigure statement"
        );
    }
}

// ─── CHECKPOINT / KILL / SHUTDOWN ───────────────────────────────────────────

// Each server command is one statement, kept as written, and `fmt` prints
// it back byte for byte; one written without `;` ends where its grammar
// does, before the next statement.
#[test]
fn a_server_command_is_one_statement_kept_as_written() {
    for command in [
        "CHECKPOINT",
        "CHECKPOINT 10",
        "KILL 52",
        "KILL 52 WITH STATUSONLY",
        "KILL 'D5499C66-E398-45CA-BF7E-DC9C194B48CF' WITH COMMIT",
        "KILL QUERY NOTIFICATION SUBSCRIPTION ALL",
        "KILL QUERY NOTIFICATION SUBSCRIPTION 73",
        "KILL STATS JOB 12",
        "SHUTDOWN",
        "SHUTDOWN WITH NOWAIT",
    ] {
        let sql = format!("{command};");
        let script = parse_sql_with_dialect(&sql, &MsSqlDialect).expect("should parse");
        let spans: Vec<_> = script
            .stmts
            .iter()
            .map(|s| match s {
                AstStmt::MssqlServerCommand { span, .. } => {
                    &sql[span.start as usize..span.end as usize]
                }
                other => panic!("{sql}: {other:?}"),
            })
            .collect();
        assert_eq!(spans, [command], "{sql}");
        let formatted = format_sql_with_config(&sql, &mssql_config()).expect("should format");
        assert_eq!(formatted.trim_end(), sql, "{sql}");

        let after = format!("DELETE FROM users\n{command}\nDELETE FROM orders");
        let script = parse_sql_with_dialect(&after, &MsSqlDialect).expect("should parse");
        assert_eq!(script.stmts.len(), 3, "{after}");
        assert!(
            matches!(script.stmts[1], AstStmt::MssqlServerCommand { .. }),
            "{after}: {:?}",
            script.stmts[1]
        );
        assert_format_roundtrip(&after);
    }
    // Elsewhere the words are names.
    let script = parse_sql_with_dialect("CHECKPOINT;", &lexega_syntax::SnowflakeDialect);
    if let Ok(script) = script {
        assert!(!script
            .stmts
            .iter()
            .any(|s| matches!(s, AstStmt::MssqlServerCommand { .. })));
    }
}

/// The kinds of the statements `sql` reads as, none of them skipped.
fn statement_kinds(sql: &str) -> Vec<String> {
    let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("parses");
    script
        .stmts
        .iter()
        .map(|stmt| {
            assert!(
                !matches!(stmt, AstStmt::OpaqueContent { .. }),
                "{sql}: {stmt:?}"
            );
            let tree = format!("{stmt:?}");
            // A query is named by its own kind.
            tree.strip_prefix("Query(")
                .unwrap_or(&tree)
                .split(['(', ' ', '{'])
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .collect()
}

#[test]
fn an_unterminated_batch_reads_each_statement_after_options_exec_and_output() {
    for (sql, kinds) in [
        (
            "CREATE TABLE dbo.t (id INT) WITH (DATA_COMPRESSION = PAGE) DELETE FROM u",
            &["CreateTable", "Delete"][..],
        ),
        (
            "CREATE TABLE dbo.t (id INT) WITH (DATA_COMPRESSION = PAGE, XML_COMPRESSION = ON) DELETE FROM u",
            &["CreateTable", "Delete"][..],
        ),
        (
            "EXEC dbo.p SAVE TRAN sp1 DELETE FROM o",
            &["MssqlExec", "Savepoint", "Delete"][..],
        ),
        (
            "INSERT INTO a (id) OUTPUT inserted.id EXEC dbo.p DELETE FROM o",
            &["Insert", "Delete"][..],
        ),
        // OUTPUT is written before the source, where it stands.
        (
            "INSERT INTO a (id) OUTPUT inserted.id SELECT id FROM o",
            &["Insert"][..],
        ),
        // A common table expression still starts a statement.
        (
            "CREATE TABLE t (id INT) WITH x AS (SELECT 1 AS a) SELECT a FROM x",
            &["CreateTable", "Select"][..],
        ),
    ] {
        assert_eq!(statement_kinds(sql), kinds, "{sql}");
        assert_format_roundtrip(sql);
    }
}

#[test]
fn a_trigger_predicate_update_col_is_an_operand_of_a_condition() {
    let sql = "CREATE TRIGGER tr ON t AFTER UPDATE AS \
               IF UPDATE(a) AND EXISTS (SELECT 1 FROM inserted) INSERT INTO b (id) SELECT id FROM inserted";
    assert_eq!(statement_kinds(sql), ["CreateMssqlTrigger"]);
    assert_format_roundtrip(sql);
    assert_eq!(
        statement_kinds(
            "CREATE TRIGGER tr ON t AFTER UPDATE AS IF UPDATE(a) OR UPDATE(b) PRINT 'x'"
        ),
        ["CreateMssqlTrigger"]
    );
}

#[test]
fn a_compound_assignment_is_read_as_the_operation_it_assigns() {
    use lexega_syntax::ast::BinaryOperator;
    for (sql, operator) in [
        (
            "UPDATE users SET flags |= 4 WHERE id = 1",
            BinaryOperator::BitwiseOr,
        ),
        ("UPDATE users SET flags &= 4", BinaryOperator::BitwiseAnd),
        ("UPDATE users SET flags += 1", BinaryOperator::Plus),
    ] {
        let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("parses");
        let Some(AstStmt::Update(update)) = script.stmts.first() else {
            panic!("{sql}: {:?}", script.stmts);
        };
        let assignment = &update.set_assignments[0];
        let lexega_syntax::AstExpr::BinaryOp {
            left,
            operator: read,
            ..
        } = assignment.value.as_ref()
        else {
            panic!("{sql}: {:?}", assignment.value);
        };
        assert_eq!(format!("{read:?}"), format!("{operator:?}"), "{sql}");
        assert!(
            matches!(left.as_ref(), lexega_syntax::AstExpr::Ident { .. }),
            "{sql}: the column read"
        );
        assert_format_roundtrip(sql);
    }
    let sql = "DECLARE @f INT = 1; SET @f |= 4; SET @f &= 6; UPDATE u SET id = @f WHERE id = 1";
    statement_kinds(sql);
    assert_format_roundtrip(sql);
}

#[test]
fn a_tsql_create_rule_is_read_with_its_condition() {
    for sql in [
        "CREATE RULE r AS @value > 0",
        "CREATE RULE dbo.list_rule AS @list IN ('1389', '0736', '0877')",
        "CREATE RULE range_rule AS @range >= 1000 AND @range < 20000",
    ] {
        let script = parse_sql_with_dialect(sql, &MsSqlDialect).expect("parses");
        let Some(AstStmt::MssqlCreateRule(rule)) = script.stmts.first() else {
            panic!("{sql}: {:?}", script.stmts);
        };
        let name = &sql[rule.name.start as usize..rule.name.end as usize];
        assert!(sql.starts_with(&format!("CREATE RULE {name} AS ")), "{sql}");
        assert_eq!(rule.condition.span().end as usize, sql.len(), "{sql}");
        assert_format_roundtrip(sql);
    }
    assert_eq!(
        statement_kinds("CREATE RULE range_rule AS @range >= 1000; DELETE FROM dbo.archive;"),
        ["MssqlCreateRule", "Delete"]
    );
    // PostgreSQL's rule, `AS ON <event>`, is its own statement.
    let pg = lexega_syntax::dialect::postgres();
    let script = parse_sql_with_dialect("CREATE RULE r AS ON INSERT TO t DO INSTEAD NOTHING", &*pg)
        .expect("parses");
    assert!(matches!(
        script.stmts.first(),
        Some(AstStmt::PgCreateRule(_))
    ));
}
