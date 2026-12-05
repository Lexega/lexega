// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use lexega_core::CatalogSnapshot;

fn write_temp_catalog_snapshot(json: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    let mut path = std::env::temp_dir();
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let filename = format!(
        "lexega_catalog_snapshot_v2_test_{}_{}_{}.json",
        std::process::id(),
        unique,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    path.push(filename);
    std::fs::write(&path, json).expect("should write temp catalog snapshot");
    path
}

#[test]
fn catalog_loads_schema_v2_with_stats_and_constraints() {
    let catalog_json = r#"{
  "schema_version": 2,
  "generated_at": "2025-01-01T00:00:00Z",
  "source": "unit-test",
  "databases": [
    {
      "name": { "name": "DB1", "case_sensitive": false },
      "schemas": [
        {
          "name": { "name": "PUBLIC", "case_sensitive": false },
          "tables": [
            {
              "name": { "name": "PARENT", "case_sensitive": false },
              "kind": "Table",
              "row_count_estimate": 10,
              "row_count_estimate_as_of": "2025-01-01T00:00:00Z",
              "bytes_estimate": 1234,
              "bytes_estimate_as_of": "2025-01-01T00:00:00Z",
              "constraints": [
                {
                  "kind": "PrimaryKey",
                  "name": "PK_PARENT",
                  "columns": [ { "name": "ID", "case_sensitive": false } ],
                  "enforced": true,
                  "rely": false
                }
              ],
              "columns_in_order": true,
              "columns": [
                { "name": { "name": "ID", "case_sensitive": false }, "data_type": "NUMBER", "nullable": false }
              ]
            },
            {
              "name": { "name": "CHILD", "case_sensitive": false },
              "kind": "Table",
              "constraints": [
                {
                  "kind": "ForeignKey",
                  "name": "FK_CHILD_PARENT",
                  "columns": [ { "name": "PARENT_ID", "case_sensitive": false } ],
                  "ref_table": {
                    "database": { "name": "DB1", "case_sensitive": false },
                    "schema": { "name": "PUBLIC", "case_sensitive": false },
                    "name": { "name": "PARENT", "case_sensitive": false }
                  },
                  "ref_columns": [ { "name": "ID", "case_sensitive": false } ]
                }
              ],
              "columns_in_order": true,
              "columns": [
                { "name": { "name": "PARENT_ID", "case_sensitive": false }, "data_type": "NUMBER", "nullable": false }
              ]
            }
          ]
        }
      ]
    }
  ]
}"#;

    let path = write_temp_catalog_snapshot(catalog_json);
    let snapshot = CatalogSnapshot::load_from_path(&path).expect("should load v2 snapshot");

    assert_eq!(snapshot.schema_version, 2);
    assert_eq!(snapshot.databases.len(), 1);
    assert_eq!(snapshot.databases[0].schemas.len(), 1);
    assert_eq!(snapshot.databases[0].schemas[0].tables.len(), 2);

    let parent = &snapshot.databases[0].schemas[0].tables[0];
    assert!(parent.row_count_estimate.is_some());
    assert!(parent.bytes_estimate.is_some());
    assert_eq!(parent.constraints.len(), 1);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_utf8_byte_order_mark_does_not_stop_a_snapshot_loading() {
    let json = "\u{FEFF}{\"schema_version\": 2, \"generated_at\": \"2026-01-01T00:00:00Z\", \"source\": \"unit-test\", \"databases\": []}";
    let path = write_temp_catalog_snapshot(json);
    let snapshot = CatalogSnapshot::load_from_path(&path).expect("a marked snapshot loads");
    assert_eq!(snapshot.schema_version, 2);
    let _ = std::fs::remove_file(&path);
}

// A run says once, in the report's catalog information, how many tables of
// the catalog it loaded list their columns without recording their order,
// and how to record it. A catalog that records every order, or lists only
// named columns, says nothing of it.
#[test]
fn a_catalog_that_does_not_record_column_order_says_so_once() {
    let catalog = |first: &str, second: &str, named: bool| {
        let json = format!(
            r#"{{"schema_version": 2, "databases": [{{"name": "DB", "schemas": [{{"name": "S", "tables": [
              {{"name": "A", "kind": "Table", {first} "columns": [{{"name": "X"}}, {{"name": "Y"}}]}},
              {{"name": "B", "kind": "Table", {second} "columns": [{{"name": "X"}}]}},
              {{"name": "C", "kind": "Table", "columns": []}}
            ]}}]}}]}}"#
        );
        let mut snapshot: CatalogSnapshot = serde_json::from_str(&json).expect("snapshot");
        if named {
            snapshot.listing = lexega_core::catalog::CatalogListing::Named;
        }
        lexega_core::CatalogIndex::from_snapshot(snapshot).expect("catalog builds")
    };
    let warning = |catalog: &lexega_core::CatalogIndex| {
        lexega_core::api::analyze_risk_with_catalog_index(
            "SELECT * FROM db.s.a; SELECT * FROM db.s.b;",
            catalog,
        )
        .expect("analyzes")
        .catalog_info
        .column_order_warning
    };
    let ordered = r#""columns_in_order": true,"#;
    let both = warning(&catalog("", "", false)).expect("two tables lack the order");
    assert!(
        both.starts_with(
            "2 tables in the catalog list their columns without recording their order."
        ),
        "{both}"
    );
    assert!(both.contains("lexega catalog pull"), "{both}");
    assert!(both.contains("\"columns_in_order\": true"), "{both}");
    let one = warning(&catalog(ordered, "", false)).expect("one table lacks the order");
    assert!(
        one.starts_with("1 table in the catalog lists its columns without recording their order."),
        "{one}"
    );
    assert_eq!(warning(&catalog(ordered, ordered, false)), None);
    assert_eq!(warning(&catalog("", "", true)), None);
}
