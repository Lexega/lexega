// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The shapes SQL Server names are written in, each read whole as the name it is.

use crate::name_shapes::reads_whole;
use lexega_syntax::ast::{
    AstGrantObject, AstGrantShape, AstMssqlPrincipalSource, AstObjectKind, AstRevokeShape,
    AstSecurityPredicateKind, PolicyState, SignerKind,
};
use lexega_syntax::dialect;
use lexega_syntax::{
    format_sql_with_config, parse_sql_with_dialect, verify_formatting_safe_with_dialect, AstQuery,
    AstStmt, DialectRef, FormatterConfig, Span,
};

fn one_statement(sql: &str, dialect: &DialectRef) -> AstStmt {
    let script = parse_sql_with_dialect(sql, &**dialect).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    let [stmt] = <[AstStmt; 1]>::try_from(script.stmts)
        .unwrap_or_else(|stmts| panic!("{sql}: expected one statement, got {stmts:?}"));
    stmt
}

fn at(sql: &str, span: Span) -> &str {
    &sql[span.start as usize..span.end as usize]
}

fn formats_without_loss(sql: &str, dialect: &DialectRef) {
    let config = FormatterConfig {
        dialect: dialect.clone(),
        ..FormatterConfig::default()
    };
    let formatted = format_sql_with_config(sql, &config).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    verify_formatting_safe_with_dialect(sql, &formatted, config.dialect.as_ref())
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// The ways a one-part name is written.
const ONE_PART_NAMES: [&str; 3] = ["lnk_srv", "[LNK SRV X]", "lnk_srv_{{ var('env') }}"];

/// `CREATE SCHEMA name AUTHORIZATION owner` keeps the owner and leaves no
/// text unread, the owner written in each way a one-part name is.
#[test]
fn mssql_create_schema_keeps_the_owner() {
    let mssql = dialect::mssql();
    for owner in ONE_PART_NAMES {
        for sql in [
            format!("CREATE SCHEMA etl AUTHORIZATION {owner};"),
            format!("CREATE SCHEMA [Staging] AUTHORIZATION {owner}"),
        ] {
            let AstStmt::CreateSchema(schema) = one_statement(&sql, &mssql) else {
                panic!("{sql}: not CREATE SCHEMA");
            };
            let owned_by = schema
                .authorization
                .unwrap_or_else(|| panic!("{sql}: no owner"));
            assert_eq!(at(&sql, owned_by), owner, "{sql}");
            assert!(schema.extras.is_empty(), "{sql}: {:?}", schema.extras);
            assert_eq!(schema.span.end, owned_by.end, "{sql}");
            formats_without_loss(&sql, &mssql);
        }
    }
}

/// A schema element written after `CREATE SCHEMA` with no terminator
/// between is a statement of its own, and the schema says one follows.
#[test]
fn mssql_create_schema_says_whether_schema_elements_follow() {
    let mssql = dialect::mssql();
    for (sql, statements, elements) in [
        (
            "CREATE SCHEMA etl AUTHORIZATION dbo CREATE TABLE t (a INT)",
            2,
            Some("CREATE TABLE t (a INT)"),
        ),
        (
            "CREATE SCHEMA etl\nCREATE VIEW v AS SELECT 1 AS a",
            2,
            Some("CREATE VIEW v AS SELECT 1 AS a"),
        ),
        (
            "CREATE SCHEMA etl AUTHORIZATION dbo GRANT SELECT ON SCHEMA::etl TO r",
            2,
            Some("GRANT SELECT ON SCHEMA::etl TO r"),
        ),
        (
            "CREATE SCHEMA etl AUTHORIZATION dbo DENY SELECT ON SCHEMA::etl TO r",
            2,
            Some("DENY SELECT ON SCHEMA::etl TO r"),
        ),
        (
            "CREATE SCHEMA AUTHORIZATION etl_owner CREATE TABLE t (a INT)",
            2,
            Some("CREATE TABLE t (a INT)"),
        ),
        (
            "CREATE SCHEMA etl AUTHORIZATION dbo;\nCREATE TABLE t (a INT)",
            2,
            None,
        ),
        (
            "CREATE SCHEMA etl AUTHORIZATION dbo\nGO\nCREATE TABLE t (a INT)",
            3,
            None,
        ),
        ("CREATE SCHEMA etl AUTHORIZATION dbo\nSELECT 1", 2, None),
        ("CREATE SCHEMA etl", 1, None),
    ] {
        let script =
            parse_sql_with_dialect(sql, &*mssql).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
        assert_eq!(script.stmts.len(), statements, "{sql}: {:?}", script.stmts);
        let Some(AstStmt::CreateSchema(schema)) = script.stmts.first() else {
            panic!("{sql}: {:?}", script.stmts);
        };
        let noted = schema
            .elements
            .map(|s| &sql[s.start as usize..s.end as usize]);
        assert_eq!(noted, elements, "{sql}");
        assert!(schema.extras.is_empty(), "{sql}: {:?}", schema.extras);
    }
    // In PostgreSQL every statement up to the terminator is an element.
    let pg = dialect::postgres();
    let sql = "CREATE SCHEMA crm AUTHORIZATION app_owner CREATE TABLE t (a int);";
    let script = parse_sql_with_dialect(sql, &*pg).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    let [AstStmt::CreateSchema(schema), AstStmt::CreateTable(_)] = script.stmts.as_slice() else {
        panic!("{sql}: {:?}", script.stmts);
    };
    let noted = schema
        .elements
        .map(|s| &sql[s.start as usize..s.end as usize]);
    assert_eq!(
        noted.map(|s| s.trim_end_matches(';')),
        Some("CREATE TABLE t (a int)"),
        "{sql}"
    );
    assert!(schema.extras.is_empty(), "{sql}: {:?}", schema.extras);
}

/// `ALTER DATABASE name MODIFY NAME = new_name` renames the database: the
/// new name is read whole, in each way a one-part name is written, and
/// `MODIFY FILE` stays an action of its own.
#[test]
fn mssql_alter_database_modify_name_keeps_the_new_name() {
    use lexega_syntax::ast::AstAlterDatabaseActionKind;
    let mssql = dialect::mssql();
    for new_name in ONE_PART_NAMES {
        for sql in [
            format!("ALTER DATABASE Shop MODIFY NAME = {new_name};"),
            format!("ALTER DATABASE [Shop] MODIFY NAME = {new_name}"),
        ] {
            let AstStmt::AlterDatabase(alter) = one_statement(&sql, &mssql) else {
                panic!("{sql}: not ALTER DATABASE");
            };
            let AstAlterDatabaseActionKind::ModifyName { new_name_span, .. } = alter.action.kind
            else {
                panic!("{sql}: {:?}", alter.action.kind);
            };
            assert_eq!(at(&sql, new_name_span), new_name, "{sql}");
            assert_eq!(alter.span.end, new_name_span.end, "{sql}");
            assert!(alter.extras.is_empty(), "{sql}: {:?}", alter.extras);
            formats_without_loss(&sql, &mssql);
        }
    }
    let sql = "ALTER DATABASE Shop MODIFY FILE (NAME = Shop_log, SIZE = 100MB);";
    let AstStmt::AlterDatabase(alter) = one_statement(sql, &mssql) else {
        panic!("{sql}: not ALTER DATABASE");
    };
    assert!(
        matches!(alter.action.kind, AstAlterDatabaseActionKind::Unknown(_)),
        "{sql}: {:?}",
        alter.action.kind
    );
}

/// `ALTER SCHEMA name TRANSFER [entity type ::] securable` is read whole:
/// the entity type where one is written, and the securable's name in each
/// way it is written. The statement ends with the name.
#[test]
fn mssql_alter_schema_transfer_keeps_the_entity_type_and_the_securable() {
    use lexega_syntax::ast::{AstAlterSchemaActionKind, AstSchemaTransferEntityKind as E};
    let mssql = dialect::mssql();
    for (class, kind) in [
        ("", None),
        ("OBJECT::", Some(E::Object)),
        ("Object :: ", Some(E::Object)),
        ("TYPE::", Some(E::Type)),
        ("XML SCHEMA COLLECTION::", Some(E::XmlSchemaCollection)),
    ] {
        for securable in ["dbo.orders", "[dbo].[Order Lines]", "orders", "type.object"] {
            for sql in [
                format!("ALTER SCHEMA archive TRANSFER {class}{securable};"),
                format!("ALTER SCHEMA [archive] TRANSFER {class}{securable}\nSELECT 1"),
            ] {
                let script = parse_sql_with_dialect(&sql, &*mssql)
                    .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
                let Some(AstStmt::AlterSchema(alter)) = script.stmts.first() else {
                    panic!("{sql}: {:?}", script.stmts);
                };
                let AstAlterSchemaActionKind::Transfer {
                    entity,
                    securable_span,
                    ..
                } = alter.action.kind
                else {
                    panic!("{sql}: {:?}", alter.action.kind);
                };
                assert_eq!(entity.map(|entity| entity.kind), kind, "{sql}");
                if let Some(entity) = entity {
                    assert_eq!(at(&sql, entity.span), class.trim_end(), "{sql}");
                }
                assert_eq!(at(&sql, securable_span), securable, "{sql}");
                assert_eq!(alter.span.end, securable_span.end, "{sql}");
                assert!(alter.extras.is_empty(), "{sql}: {:?}", alter.extras);
                assert_eq!(
                    script.stmts.len(),
                    if sql.ends_with("SELECT 1") { 2 } else { 1 },
                    "{sql}: {:?}",
                    script.stmts
                );
                formats_without_loss(&sql, &mssql);
            }
        }
    }
}

/// `CREATE EVENT SESSION`, `ALTER EVENT SESSION` and `CREATE EVENT
/// NOTIFICATION` are statements of their own, read whole: the name, what
/// the object is on, and the clauses, which end the statement where no
/// semicolon does.
#[test]
fn mssql_event_session_and_notification_are_read_whole() {
    use lexega_syntax::ast::{AstMssqlEventDdlKind as K, AstMssqlEventScope as On};
    let mssql = dialect::mssql();
    for (head, clauses, kind, queue) in [
        (
            "CREATE EVENT SESSION {name} ON SERVER",
            "ADD EVENT sqlserver.login (ACTION (sqlserver.client_hostname) \
             WHERE (sqlserver.is_system = 0)),\nADD EVENT sqlserver.error_reported\n\
             ADD TARGET package0.event_file (SET filename = N'logins.xel')\n\
             WITH (MAX_MEMORY = 4096 KB, STARTUP_STATE = ON)",
            K::CreateSession,
            None,
        ),
        ("CREATE EVENT SESSION {name} ON DATABASE", "", K::CreateSession, None),
        (
            "ALTER EVENT SESSION {name} ON SERVER",
            "STATE = START",
            K::AlterSession,
            None,
        ),
        (
            "ALTER EVENT SESSION {name} ON DATABASE",
            "DROP EVENT sqlserver.login, ADD TARGET package0.ring_buffer WITH (MAX_MEMORY = 1 MB)",
            K::AlterSession,
            None,
        ),
        (
            "CREATE EVENT NOTIFICATION {name} ON SERVER",
            "FOR Object_Created TO SERVICE 'NotifyService', '8140a771-3c4b-4479-8ac0-81008ab17984'",
            K::CreateNotification,
            None,
        ),
        (
            "CREATE EVENT NOTIFICATION {name} ON QUEUE dbo.[Expense Queue]",
            "WITH FAN_IN FOR QUEUE_ACTIVATION, BROKER_QUEUE_DISABLED TO SERVICE 'svc', 'current database'",
            K::CreateNotification,
            Some("dbo.[Expense Queue]"),
        ),
    ] {
        for name in ONE_PART_NAMES {
            let statement = format!("{} {clauses}", head.replace("{name}", name));
            let statement = statement.trim_end();
            for sql in [
                format!("{statement};"),
                format!("{statement}\nSELECT 1"),
                format!("{statement}\nGO\n"),
            ] {
                let script = parse_sql_with_dialect(&sql, &*mssql)
                    .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
                let Some(AstStmt::MssqlEventDdl(event)) = script.stmts.first() else {
                    panic!("{sql}: {:?}", script.stmts);
                };
                assert_eq!(event.kind, kind, "{sql}");
                assert_eq!(at(&sql, event.name_span), name, "{sql}");
                assert_eq!(at(&sql, event.span), statement, "{sql}");
                match (event.scope, queue) {
                    (On::Queue { name_span }, Some(queue)) => {
                        assert_eq!(at(&sql, name_span), queue, "{sql}")
                    }
                    (On::Server | On::Database, None) => {}
                    (scope, _) => panic!("{sql}: {scope:?}"),
                }
                assert_eq!(
                    event.trailing_span.map(|span| at(&sql, span).trim()),
                    (!clauses.is_empty()).then_some(clauses),
                    "{sql}"
                );
                assert!(
                    !script
                        .stmts
                        .iter()
                        .any(|stmt| matches!(stmt, AstStmt::OpaqueContent { .. })),
                    "{sql}: {:?}",
                    script.stmts
                );
                assert_eq!(
                    script.stmts.len(),
                    if sql.ends_with(';') { 1 } else { 2 },
                    "{sql}: {:?}",
                    script.stmts
                );
                formats_without_loss(&sql, &mssql);
            }
        }
    }
    // MySQL names an event where T-SQL writes the kind.
    let mysql = dialect::mysql();
    for sql in [
        "CREATE EVENT session ON SCHEDULE EVERY 1 DAY DO DELETE FROM t WHERE a < 1;",
        "CREATE EVENT notification ON SCHEDULE EVERY 1 DAY DO SELECT 1;",
    ] {
        assert!(
            matches!(one_statement(sql, &mysql), AstStmt::CreateEvent(_)),
            "{sql}"
        );
    }
    let sql = "ALTER EVENT session ON SCHEDULE EVERY 2 DAY;";
    assert!(
        matches!(one_statement(sql, &mysql), AstStmt::AlterEvent(_)),
        "{sql}"
    );
}

#[test]
fn mssql_bulk_insert_table_name() {
    reads_whole(
        &dialect::mssql(),
        &["BULK INSERT «d1..orders» FROM 'C:\\\\data\\\\o.csv' WITH (FIELDTERMINATOR = ',');"],
    );
}

#[test]
fn mssql_create_index_on_table() {
    reads_whole(
        &dialect::mssql(),
        &["CREATE NONCLUSTERED INDEX idx_acct ON «d1..orders» (account_id);"],
    );
}

#[test]
fn mssql_create_synonym_for_name() {
    reads_whole(
        &dialect::mssql(),
        &["CREATE SYNONYM crm.o FOR «d1..orders»;"],
    );
}

#[test]
fn mssql_create_trigger_on_table() {
    reads_whole(
        &dialect::mssql(),
        &["CREATE TRIGGER crm.trg_audit ON «d1..orders» AFTER INSERT AS BEGIN SELECT 1; END;"],
    );
}

#[test]
fn mssql_create_vector_index_on_table() {
    reads_whole(
        &dialect::mssql(),
        &["CREATE VECTOR INDEX vi ON «d1..orders» (embedding) WITH (METRIC = 'cosine');"],
    );
}

#[test]
fn mssql_exec_at_keeps_the_linked_server() {
    let ms = dialect::mssql();
    for name in ONE_PART_NAMES {
        for sql in [
            format!("EXEC ('SELECT 1') AT {name};"),
            format!("EXEC ('SELECT 1') AT {name} WITH RECOMPILE;"),
        ] {
            let AstStmt::MssqlExec(exec) = one_statement(&sql, &ms) else {
                panic!("{sql}: not EXEC");
            };
            let server = exec
                .at_linked_server_span
                .unwrap_or_else(|| panic!("{sql}: no linked server"));
            assert_eq!(at(&sql, server), name, "{sql}");
            formats_without_loss(&sql, &ms);
        }
    }
}

#[test]
fn mssql_exec_at_leaves_the_next_statement() {
    let ms = dialect::mssql();
    let sql = "EXEC ('SELECT 1') AT lnk_srv\nSELECT 2";
    let script = parse_sql_with_dialect(sql, &*ms).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
    let [AstStmt::MssqlExec(exec), AstStmt::Query(AstQuery::Select(_))] = script.stmts.as_slice()
    else {
        panic!("{sql}: {:?}", script.stmts);
    };
    assert_eq!(
        at(sql, exec.at_linked_server_span.expect("server")),
        "lnk_srv"
    );
}

#[test]
fn mssql_create_user_keeps_the_login() {
    let ms = dialect::mssql();
    for name in ["zz_l", "[ZZ L X]", "\"zz_l\"", "zz_l_{{ var('env') }}"] {
        for words in ["FOR LOGIN", "FROM LOGIN"] {
            let sql = format!("CREATE USER zz_u {words} {name} WITH DEFAULT_SCHEMA = dbo;");
            let AstStmt::CreatePrincipal(user) = one_statement(&sql, &ms) else {
                panic!("{sql}: not CREATE USER");
            };
            let Some(AstMssqlPrincipalSource::ForLogin { login: Some(login) }) =
                user.options.mssql_source
            else {
                panic!("{sql}: {:?}", user.options.mssql_source);
            };
            assert_eq!(at(&sql, login), name, "{sql}");
            formats_without_loss(&sql, &ms);
        }
    }
}

#[test]
fn mssql_alter_user_keeps_the_login() {
    let ms = dialect::mssql();
    let sql = "ALTER USER zz_u FOR LOGIN [ZZ L X];";
    let AstStmt::AlterPrincipal(user) = one_statement(sql, &ms) else {
        panic!("{sql}: not ALTER USER");
    };
    let Some(AstMssqlPrincipalSource::ForLogin { login: Some(login) }) = user.options.mssql_source
    else {
        panic!("{sql}: {:?}", user.options.mssql_source);
    };
    assert_eq!(at(sql, login), "[ZZ L X]");
}

/// The ways a multi-part object is written.
const OBJECT_NAMES: [&str; 5] = [
    "orders",
    "d1..orders",
    "[D1].[S 1].[ORDERS X]",
    "{{ target.schema }}.orders",
    "d1.stage.orders",
];

#[test]
fn mssql_security_policy_keeps_the_name_and_each_predicate() {
    let ms = dialect::mssql();
    for name in OBJECT_NAMES {
        for verb in ["CREATE", "ALTER"] {
            let sql = format!(
                "{verb} SECURITY POLICY {name} ADD FILTER PREDICATE crm.fn_tenant(tenant_id) ON crm.orders, \
                 ADD BLOCK PREDICATE [S 1].[FN B](a, (b + 1)) ON {name} AFTER INSERT WITH (STATE = ON, SCHEMABINDING = OFF);"
            );
            let AstStmt::MssqlSecurityPolicy(policy) = one_statement(&sql, &ms) else {
                panic!("{sql}: not a security policy");
            };
            assert_eq!(at(&sql, policy.name.expect("name").span), name, "{sql}");
            assert!(
                policy.has_filter_predicate && policy.has_block_predicate,
                "{sql}"
            );
            assert_eq!(policy.state, PolicyState::On, "{sql}");
            let [filter, block] = policy.predicates.as_slice() else {
                panic!("{sql}: {:?}", policy.predicates);
            };
            assert_eq!(filter.kind, AstSecurityPredicateKind::Filter, "{sql}");
            assert_eq!(
                at(&sql, filter.function.as_ref().expect("function").span),
                "crm.fn_tenant",
                "{sql}"
            );
            assert_eq!(
                at(&sql, filter.args_span.expect("args")),
                "(tenant_id)",
                "{sql}"
            );
            assert_eq!(
                at(&sql, filter.table.as_ref().expect("table").span),
                "crm.orders",
                "{sql}"
            );
            assert_eq!(block.kind, AstSecurityPredicateKind::Block, "{sql}");
            assert_eq!(
                at(&sql, block.function.as_ref().expect("function").span),
                "[S 1].[FN B]",
                "{sql}"
            );
            assert_eq!(
                at(&sql, block.args_span.expect("args")),
                "(a, (b + 1))",
                "{sql}"
            );
            assert_eq!(
                at(&sql, block.table.as_ref().expect("table").span),
                name,
                "{sql}"
            );
            formats_without_loss(&sql, &ms);
        }
    }
}

#[test]
fn mssql_security_policy_drop_predicate_keeps_the_table_and_no_function() {
    let ms = dialect::mssql();
    let sql = "ALTER SECURITY POLICY sp DROP FILTER PREDICATE ON dbo.orders, DROP BLOCK PREDICATE ON [S 1].[T] AFTER UPDATE;";
    let AstStmt::MssqlSecurityPolicy(policy) = one_statement(sql, &ms) else {
        panic!("{sql}: not a security policy");
    };
    let tables: Vec<(bool, &str)> = policy
        .predicates
        .iter()
        .map(|p| {
            (
                p.function.is_some(),
                at(sql, p.table.as_ref().expect("table").span),
            )
        })
        .collect();
    assert_eq!(
        tables,
        [(false, "dbo.orders"), (false, "[S 1].[T]")],
        "{sql}"
    );
    formats_without_loss(sql, &ms);
}

#[test]
fn mssql_security_policy_without_a_name_or_predicates_still_parses() {
    let ms = dialect::mssql();
    for sql in [
        "CREATE SECURITY POLICY;",
        "ALTER SECURITY POLICY sp WITH (STATE = OFF);",
        "ALTER SECURITY POLICY sp ADD FILTER PREDICATE;",
    ] {
        let AstStmt::MssqlSecurityPolicy(policy) = one_statement(sql, &ms) else {
            panic!("{sql}: not a security policy");
        };
        assert_eq!(
            policy.name.is_some(),
            !sql.starts_with("CREATE SECURITY POLICY;"),
            "{sql}"
        );
        assert!(
            policy
                .predicates
                .iter()
                .all(|p| p.function.is_none() && p.table.is_none()),
            "{sql}"
        );
    }
}

#[test]
fn mssql_add_signature_keeps_the_module_and_each_signer() {
    let ms = dialect::mssql();
    for module in OBJECT_NAMES {
        for (head, class) in [
            ("ADD SIGNATURE TO", None),
            ("ADD COUNTER SIGNATURE TO", None),
            ("ADD SIGNATURE TO OBJECT::", Some("OBJECT")),
            ("ADD SIGNATURE TO ASSEMBLY::", Some("ASSEMBLY")),
        ] {
            let sql = format!(
                "{head}{}{module} BY CERTIFICATE c1 WITH PASSWORD = 'x', ASYMMETRIC KEY [K 1] WITH SIGNATURE = 0x0102, CERTIFICATE d1.c2;",
                if class.is_some() { "" } else { " " }
            );
            let AstStmt::MssqlAddSignature(signature) = one_statement(&sql, &ms) else {
                panic!("{sql}: not ADD SIGNATURE");
            };
            assert_eq!(
                at(&sql, signature.module.expect("module").span),
                module,
                "{sql}"
            );
            assert_eq!(signature.module_class.map(|c| at(&sql, c)), class, "{sql}");
            let signers: Vec<(SignerKind, &str)> = signature
                .signers
                .iter()
                .map(|s| (s.kind, at(&sql, s.name.span)))
                .collect();
            assert_eq!(
                signers,
                [
                    (SignerKind::Certificate, "c1"),
                    (SignerKind::AsymmetricKey, "[K 1]"),
                    (SignerKind::Certificate, "d1.c2")
                ],
                "{sql}"
            );
            assert_eq!(signature.signer_kind, SignerKind::Certificate, "{sql}");
            let passwords: Vec<&str> = signature
                .password_literal_spans
                .iter()
                .map(|s| at(&sql, *s))
                .collect();
            assert_eq!(passwords, ["'x'"], "{sql}");
            formats_without_loss(&sql, &ms);
        }
    }
}

#[test]
fn mssql_add_signature_that_is_not_the_full_form_keeps_what_it_read() {
    let ms = dialect::mssql();
    let sql = "ADD SIGNATURE TO dbo.p BY;";
    let AstStmt::MssqlAddSignature(signature) = one_statement(sql, &ms) else {
        panic!("{sql}: not ADD SIGNATURE");
    };
    assert_eq!(at(sql, signature.module.expect("module").span), "dbo.p");
    assert!(signature.signers.is_empty());
}

#[test]
fn mssql_database_audit_specification_keeps_the_server_audit() {
    let ms = dialect::mssql();
    for audit in [
        "compliance_audit",
        "[Compliance Audit]",
        "audit_{{ var('env') }}",
    ] {
        for (head, tail) in [
            (
                "CREATE DATABASE AUDIT SPECIFICATION dml_spec",
                " ADD (SELECT ON dbo.payroll BY public) WITH (STATE = ON)",
            ),
            (
                "ALTER DATABASE AUDIT SPECIFICATION dml_spec",
                " WITH (STATE = OFF)",
            ),
            (
                "CREATE SERVER AUDIT SPECIFICATION srv_spec",
                " ADD (FAILED_LOGIN_GROUP)",
            ),
        ] {
            let sql = format!("{head} FOR SERVER AUDIT {audit}{tail};");
            let AstStmt::MssqlAuditDdl(ddl) = one_statement(&sql, &ms) else {
                panic!("{sql}: not audit DDL");
            };
            assert_eq!(
                at(&sql, ddl.server_audit.expect("audit").span),
                audit,
                "{sql}"
            );
            assert_eq!(
                at(&sql, ddl.name_span),
                if head.contains("srv_spec") {
                    "srv_spec"
                } else {
                    "dml_spec"
                },
                "{sql}"
            );
            formats_without_loss(&sql, &ms);
        }
    }
    let sql = "CREATE SERVER AUDIT a1 TO FILE (FILEPATH = 'C:\\\\a') WITH (QUEUE_DELAY = 1000);";
    let AstStmt::MssqlAuditDdl(ddl) = one_statement(sql, &ms) else {
        panic!("{sql}: not audit DDL");
    };
    assert!(ddl.server_audit.is_none(), "{sql}");
}

#[test]
fn mssql_deny_keeps_the_object_typed_as_a_grant_types_it() {
    let ms = dialect::mssql();
    for name in OBJECT_NAMES {
        for (class, kind) in [
            ("", AstObjectKind::SchemaObject),
            ("SCHEMA::", AstObjectKind::Schema),
            ("OBJECT::", AstObjectKind::SchemaObject),
        ] {
            for tail in ["", " CASCADE", " CASCADE AS dbo"] {
                let sql = format!("DENY SELECT ON {class}{name} TO app_user{tail};");
                let AstStmt::Deny(deny) = one_statement(&sql, &ms) else {
                    panic!("{sql}: not DENY");
                };
                let object = deny.object_span.expect("object");
                let Some(AstGrantObject::Single {
                    object_kind,
                    kind_span,
                    name_span,
                    ..
                }) = object.object
                else {
                    panic!("{sql}: {:?}", object.object);
                };
                assert_eq!(object_kind, kind, "{sql}");
                // The class span is the written class, absent where none is.
                assert_eq!(
                    kind_span.map(|span| format!("{}::", at(&sql, span))),
                    (!class.is_empty()).then(|| class.to_string()),
                    "{sql}"
                );
                assert_eq!(at(&sql, name_span), name, "{sql}");
                assert_eq!(
                    at(&sql, object.target_span).trim(),
                    format!("{class}{name}"),
                    "{sql}"
                );
                formats_without_loss(&sql, &ms);
            }
        }
    }
}

#[test]
fn mssql_deny_with_a_column_list_or_no_object_still_parses() {
    let ms = dialect::mssql();
    let sql = "DENY SELECT ON dbo.orders (a, b) TO app_user;";
    let AstStmt::Deny(deny) = one_statement(sql, &ms) else {
        panic!("{sql}: not DENY");
    };
    let object = deny.object_span.expect("object");
    assert_eq!(at(sql, object.target_span).trim(), "dbo.orders (a, b)");
    assert!(object.object.is_some());
    assert_eq!(deny.grantees.len(), 1);
    for sql in [
        "DENY CONTROL SERVER TO app_user;",
        "DENY SELECT ON TO app_user;",
    ] {
        let AstStmt::Deny(deny) = one_statement(sql, &ms) else {
            panic!("{sql}: not DENY");
        };
        assert_eq!(deny.grantees.len(), 1, "{sql}");
        assert!(deny.object_span.is_none_or(|o| o.object.is_none()), "{sql}");
    }
}

#[test]
fn mssql_grant_and_revoke_keep_the_as_principal() {
    let ms = dialect::mssql();
    for principal in [
        "dbo_owner",
        "[dbo owner]",
        "d1.grantor",
        "owner_{{ var('env') }}",
    ] {
        let grant = format!("GRANT SELECT ON dbo.t TO u1, u2 WITH GRANT OPTION AS {principal};");
        let AstStmt::Grant(grant_stmt) = one_statement(&grant, &ms) else {
            panic!("{grant}: not GRANT");
        };
        let AstGrantShape::Privilege(body) = &grant_stmt.shape else {
            panic!("{grant}: {:?}", grant_stmt.shape);
        };
        let as_principal = body.grantor.as_ref().expect("AS principal");
        assert_eq!(
            at(&grant, as_principal.principal_name_span),
            principal,
            "{grant}"
        );
        assert_eq!(at(&grant, as_principal.keyword_span), "AS", "{grant}");
        formats_without_loss(&grant, &ms);

        for tail in ["", " CASCADE"] {
            let revoke =
                format!("REVOKE SELECT ON OBJECT::dbo.t FROM u1, u2{tail} AS {principal};");
            let AstStmt::Revoke(revoke_stmt) = one_statement(&revoke, &ms) else {
                panic!("{revoke}: not REVOKE");
            };
            let AstRevokeShape::Privilege(body) = &revoke_stmt.shape else {
                panic!("{revoke}: {:?}", revoke_stmt.shape);
            };
            let as_principal = body.grantor.as_ref().expect("AS principal");
            assert_eq!(
                at(&revoke, as_principal.principal_name_span),
                principal,
                "{revoke}"
            );
            assert_eq!(
                revoke_stmt.cascade_mode.is_some(),
                !tail.is_empty(),
                "{revoke}"
            );
            formats_without_loss(&revoke, &ms);
        }
    }
}

#[test]
fn mssql_grant_and_revoke_without_as_keep_none() {
    let ms = dialect::mssql();
    let sql = "GRANT SELECT ON dbo.t TO u1;";
    let AstStmt::Grant(grant) = one_statement(sql, &ms) else {
        panic!("{sql}: not GRANT");
    };
    assert!(matches!(&grant.shape, AstGrantShape::Privilege(b) if b.grantor.is_none()));
    let sql = "REVOKE SELECT ON dbo.t FROM u1;";
    let AstStmt::Revoke(revoke) = one_statement(sql, &ms) else {
        panic!("{sql}: not REVOKE");
    };
    assert!(matches!(&revoke.shape, AstRevokeShape::Privilege(b) if b.grantor.is_none()));
}
