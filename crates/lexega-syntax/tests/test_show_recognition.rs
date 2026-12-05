// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! SHOW statement typed-recognition tests: parser classification
//! (`AstShowKind` / `ShowScope` / grants subkinds) + formatter
//! round-trip safety.

use lexega_syntax::ast::{
    AstObjectRef, AstShow, AstShowKind, AstStmt, ShowGrantsObject, ShowGrantsRelation,
    ShowGrantsSpec, ShowPolicyKind, ShowPrincipalKind, ShowScope,
};
use lexega_syntax::formatter::config::FormatterConfig;
use lexega_syntax::{format_sql_with_config, parse_stmt_from_str, verify_formatting_safe};

fn show(sql: &str) -> Box<AstShow> {
    match parse_stmt_from_str(sql).unwrap_or_else(|| panic!("parse returned no statement: {sql:?}"))
    {
        AstStmt::Show(s) => s,
        other => panic!("expected SHOW for {sql:?}, got {other:?}"),
    }
}

/// The text of `sql` a name covers.
fn written<'a>(sql: &'a str, name: &AstObjectRef) -> &'a str {
    &sql[name.span.start as usize..name.span.end as usize]
}

fn grants(sql: &str) -> ShowGrantsSpec {
    match show(sql).kind {
        AstShowKind::Grants(spec) => spec,
        other => panic!("expected GRANTS for {sql:?}, got {other:?}"),
    }
}

#[test]
fn object_classes_classify() {
    assert!(matches!(show("SHOW TABLES").kind, AstShowKind::Tables));
    assert!(matches!(show("SHOW OBJECTS").kind, AstShowKind::Objects));
    assert!(matches!(show("SHOW VIEWS").kind, AstShowKind::Views));
    assert!(matches!(
        show("SHOW MATERIALIZED VIEWS").kind,
        AstShowKind::MaterializedViews
    ));
    assert!(matches!(
        show("SHOW EXTERNAL TABLES").kind,
        AstShowKind::ExternalTables
    ));
    assert!(matches!(
        show("SHOW DYNAMIC TABLES").kind,
        AstShowKind::DynamicTables
    ));
    assert!(matches!(show("SHOW COLUMNS").kind, AstShowKind::Columns));
    assert!(matches!(
        show("SHOW DATABASES").kind,
        AstShowKind::Databases
    ));
    assert!(matches!(show("SHOW SCHEMAS").kind, AstShowKind::Schemas));
    assert!(matches!(
        show("SHOW WAREHOUSES").kind,
        AstShowKind::Warehouses
    ));
    assert!(matches!(show("SHOW USERS").kind, AstShowKind::Users));
    assert!(matches!(show("SHOW ROLES").kind, AstShowKind::Roles));
    assert!(matches!(show("SHOW TASKS").kind, AstShowKind::Tasks));
    assert!(matches!(show("SHOW STREAMS").kind, AstShowKind::Streams));
    assert!(matches!(
        show("SHOW FUNCTIONS").kind,
        AstShowKind::Functions
    ));
    assert!(matches!(
        show("SHOW USER FUNCTIONS").kind,
        AstShowKind::Functions
    ));
    assert!(matches!(
        show("SHOW PRIMARY KEYS").kind,
        AstShowKind::PrimaryKeys
    ));
    assert!(matches!(
        show("SHOW FILE FORMATS").kind,
        AstShowKind::FileFormats
    ));
}

#[test]
fn policy_families_classify() {
    assert!(matches!(
        show("SHOW MASKING POLICIES").kind,
        AstShowKind::Policies(ShowPolicyKind::Masking)
    ));
    assert!(matches!(
        show("SHOW ROW ACCESS POLICIES").kind,
        AstShowKind::Policies(ShowPolicyKind::RowAccess)
    ));
    assert!(matches!(
        show("SHOW NETWORK POLICIES").kind,
        AstShowKind::Policies(ShowPolicyKind::Network)
    ));
    assert!(matches!(
        show("SHOW PASSWORD POLICIES").kind,
        AstShowKind::Policies(ShowPolicyKind::Password)
    ));
}

#[test]
fn long_tail_falls_back_to_other() {
    assert!(matches!(show("SHOW REGIONS").kind, AstShowKind::Other(c) if c == "REGIONS"));
    assert!(matches!(show("SHOW LOCKS").kind, AstShowKind::Other(c) if c == "LOCKS"));
}

#[test]
fn in_scope_is_typed() {
    let s = show("SHOW TABLES IN ACCOUNT");
    assert!(matches!(s.kind, AstShowKind::Tables));
    assert!(matches!(s.scope, Some(ShowScope::Account)));

    let sql = "SHOW TABLES IN DATABASE my_db";
    let s = show(sql);
    assert!(matches!(&s.scope, Some(ShowScope::Database(Some(n))) if written(sql, n) == "my_db"));

    let sql = "SHOW TABLES IN SCHEMA my_db.my_schema";
    let s = show(sql);
    assert!(
        matches!(&s.scope, Some(ShowScope::Schema(Some(n))) if written(sql, n) == "my_db.my_schema")
    );

    let sql = "SHOW COLUMNS IN TABLE my_db.my_schema.my_table";
    let s = show(sql);
    assert!(matches!(s.kind, AstShowKind::Columns));
    assert!(
        matches!(&s.scope, Some(ShowScope::Table(n)) if written(sql, n) == "my_db.my_schema.my_table")
    );
}

#[test]
fn terse_modifier_captured() {
    let s = show("SHOW TERSE TABLES");
    assert!(matches!(s.kind, AstShowKind::Tables));
    assert!(s.terse_span.is_some());
}

#[test]
fn versions_in_model_edge() {
    // VERSIONS is an uncommon class; `IN MODEL` is object-grammar, not a
    // recognized scope kind, so it lands in `ShowScope::Other`.
    let sql = "SHOW VERSIONS IN MODEL my_model";
    let s = show(sql);
    assert!(matches!(s.kind, AstShowKind::Other(c) if c == "VERSIONS"));
    assert!(
        matches!(&s.scope, Some(ShowScope::Other { kind, name: Some(n), .. }) if kind == "MODEL" && written(sql, n) == "my_model")
    );
}

#[test]
fn grants_current_user() {
    let g = grants("SHOW GRANTS");
    assert!(!g.future);
    assert!(matches!(g.relation, ShowGrantsRelation::CurrentUser));
}

#[test]
fn grants_on_object() {
    let g = grants("SHOW GRANTS ON ACCOUNT");
    assert!(matches!(
        g.relation,
        ShowGrantsRelation::On(ShowGrantsObject::Account)
    ));

    let sql = "SHOW GRANTS ON TABLE t";
    let g = grants(sql);
    match g.relation {
        ShowGrantsRelation::On(ShowGrantsObject::Named {
            object_class, name, ..
        }) => {
            assert_eq!(object_class, "TABLE");
            assert_eq!(written(sql, &name), "t");
        }
        other => panic!("expected ON TABLE, got {other:?}"),
    }
}

#[test]
fn grants_to_and_of_principal() {
    let g = grants("SHOW GRANTS TO ROLE analyst");
    match g.relation {
        ShowGrantsRelation::To(p) => {
            assert_eq!(p.kind, ShowPrincipalKind::Role);
            assert_eq!(p.name.text, "analyst");
        }
        other => panic!("expected TO ROLE, got {other:?}"),
    }

    let g = grants("SHOW GRANTS TO USER bob");
    assert!(matches!(
        &g.relation,
        ShowGrantsRelation::To(p) if p.kind == ShowPrincipalKind::User && p.name.text == "bob"
    ));

    let g = grants("SHOW GRANTS OF ROLE analyst");
    assert!(matches!(
        &g.relation,
        ShowGrantsRelation::Of(p) if p.kind == ShowPrincipalKind::Role
    ));
}

#[test]
fn future_grants() {
    let sql = "SHOW FUTURE GRANTS IN SCHEMA s";
    let g = grants(sql);
    assert!(g.future);
    assert!(matches!(
        &g.relation,
        ShowGrantsRelation::In(ShowScope::Schema(Some(n))) if written(sql, n) == "s"
    ));

    let g = grants("SHOW FUTURE GRANTS TO ROLE analyst");
    assert!(g.future);
    assert!(matches!(
        &g.relation,
        ShowGrantsRelation::To(p) if p.kind == ShowPrincipalKind::Role
    ));
}

#[test]
fn multi_statement_no_collision() {
    let script = lexega_syntax::parse_sql("SHOW TABLES; SHOW VIEWS; SHOW GRANTS;").expect("parse");
    let kinds: Vec<AstShowKind> = script
        .stmts
        .iter()
        .filter_map(|s| match s {
            AstStmt::Show(sh) => Some(sh.kind.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(kinds.len(), 3);
    assert!(matches!(kinds[0], AstShowKind::Tables));
    assert!(matches!(kinds[1], AstShowKind::Views));
    assert!(matches!(kinds[2], AstShowKind::Grants(_)));
}

fn roundtrip(sql: &str) {
    let formatted = format_sql_with_config(sql, &FormatterConfig::default())
        .unwrap_or_else(|e| panic!("format failed for {sql:?}: {e:?}"));
    verify_formatting_safe(sql, &formatted)
        .unwrap_or_else(|e| panic!("unsafe reformat of {sql:?}: {e}"));
}

#[test]
fn formatter_roundtrip_safe() {
    for sql in [
        "SHOW TABLES;",
        "SHOW TERSE MATERIALIZED VIEWS;",
        "SHOW ROW ACCESS POLICIES;",
        "SHOW TABLES LIKE 'emp%' IN SCHEMA my_db.my_schema STARTS WITH 'E' LIMIT 5 FROM 'tok';",
        "SHOW TABLES STARTS WITH 'E' LIMIT 5;",
        "SHOW COLUMNS IN TABLE my_db.my_schema.my_table;",
        "SHOW GRANTS;",
        "SHOW GRANTS ON TABLE t;",
        "SHOW GRANTS TO ROLE analyst;",
        "SHOW FUTURE GRANTS IN SCHEMA s;",
        "SHOW VERSIONS IN MODEL my_model;",
        "SHOW TABLES; SHOW VIEWS; SHOW GRANTS;",
    ] {
        roundtrip(sql);
    }
}
