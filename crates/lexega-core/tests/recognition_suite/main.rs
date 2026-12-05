// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The crate's integration tests as one binary. Each file under `tests/` is
//! a module here, left where it is so the paths it names relative to itself
//! still resolve. A file added under `tests/` needs a line here;
//! `suite::every_test_file_is_a_module` fails until it has one.
//!
//! The tests of one file: `cargo test --test recognition_suite <file>::`.

#[path = "../analysis_depth.rs"]
mod analysis_depth;
#[path = "../analyze_ddl_facts_dbx_table_maintenance.rs"]
mod analyze_ddl_facts_dbx_table_maintenance;
#[path = "../analyze_info_family.rs"]
mod analyze_info_family;
#[path = "../analyze_mssql_facts.rs"]
mod analyze_mssql_facts;
#[path = "../analyze_query_facts_dbx_merge.rs"]
mod analyze_query_facts_dbx_merge;
#[path = "../analyze_view_ddl_facts.rs"]
mod analyze_view_ddl_facts;
#[path = "../derive_facts_grant_revoke.rs"]
mod derive_facts_grant_revoke;
#[path = "../derive_facts_policy_attachment.rs"]
mod derive_facts_policy_attachment;
#[path = "../every_row_predicates.rs"]
mod every_row_predicates;
#[path = "../formatter_select.rs"]
mod formatter_select;
#[path = "../formatter_select_clauses.rs"]
mod formatter_select_clauses;
#[path = "../formatter_utility_statements.rs"]
mod formatter_utility_statements;
#[path = "../one_record_per_statement.rs"]
mod one_record_per_statement;
#[path = "../parser_alter_table.rs"]
mod parser_alter_table;
#[path = "../parser_function_calls.rs"]
mod parser_function_calls;
#[path = "../parser_window_function_args.rs"]
mod parser_window_function_args;
#[path = "../parser_window_functions.rs"]
mod parser_window_functions;
#[path = "../repeated_group_key_rules.rs"]
mod repeated_group_key_rules;
#[path = "../rules_readme.rs"]
mod rules_readme;
#[path = "../temporary_table_rules.rs"]
mod temporary_table_rules;
#[path = "../test_account_provisioning_statements.rs"]
mod test_account_provisioning_statements;
#[path = "../test_alert_statements.rs"]
mod test_alert_statements;
#[path = "../test_alter_index_tsql.rs"]
mod test_alter_index_tsql;
#[path = "../test_alter_session_statements.rs"]
mod test_alter_session_statements;
#[path = "../test_authentication_policy.rs"]
mod test_authentication_policy;
#[path = "../test_bench_cases.rs"]
mod test_bench_cases;
#[path = "../test_bigquery_dialect.rs"]
mod test_bigquery_dialect;
#[path = "../test_body_statement_coverage.rs"]
mod test_body_statement_coverage;
#[path = "../test_bq_at_param.rs"]
mod test_bq_at_param;
#[path = "../test_bq_row_access_policy.rs"]
mod test_bq_row_access_policy;
#[path = "../test_bq_searchidx_drop.rs"]
mod test_bq_searchidx_drop;
#[path = "../test_bq_searchidx_new.rs"]
mod test_bq_searchidx_new;
#[path = "../test_bq_snap_tbl_drop.rs"]
mod test_bq_snap_tbl_drop;
#[path = "../test_bq_snap_tbl_new.rs"]
mod test_bq_snap_tbl_new;
#[path = "../test_bq_statements.rs"]
mod test_bq_statements;
#[path = "../test_bq_vecidx_drop.rs"]
mod test_bq_vecidx_drop;
#[path = "../test_bq_vecidx_new.rs"]
mod test_bq_vecidx_new;
#[path = "../test_bqml_model.rs"]
mod test_bqml_model;
#[path = "../test_c052_hardcoded_credentials.rs"]
mod test_c052_hardcoded_credentials;
#[path = "../test_catalog_policy_body_parsing.rs"]
mod test_catalog_policy_body_parsing;
#[path = "../test_catalog_snapshot_v2.rs"]
mod test_catalog_snapshot_v2;
#[path = "../test_catalog_snapshot_v2_fields.rs"]
mod test_catalog_snapshot_v2_fields;
#[path = "../test_catalog_tag_rules.rs"]
mod test_catalog_tag_rules;
#[path = "../test_clone_table.rs"]
mod test_clone_table;
#[path = "../test_cluster_by_databricks.rs"]
mod test_cluster_by_databricks;
#[path = "../test_compute_pool_statements.rs"]
mod test_compute_pool_statements;
#[path = "../test_connection_statements.rs"]
mod test_connection_statements;
#[path = "../test_cortex_search_service_statements.rs"]
mod test_cortex_search_service_statements;
#[path = "../test_create_index_tsql.rs"]
mod test_create_index_tsql;
#[path = "../test_create_materialized_view.rs"]
mod test_create_materialized_view;
#[path = "../test_create_table_function.rs"]
mod test_create_table_function;
#[path = "../test_credential_lists.rs"]
mod test_credential_lists;
#[path = "../test_critical_correctness_rules.rs"]
mod test_critical_correctness_rules;
#[path = "../test_cross_join_cost_with_catalog.rs"]
mod test_cross_join_cost_with_catalog;
#[path = "../test_cte_parsing_issue.rs"]
mod test_cte_parsing_issue;
#[path = "../test_custom_rule_override.rs"]
mod test_custom_rule_override;
#[path = "../test_data_metric_function_statements.rs"]
mod test_data_metric_function_statements;
#[path = "../test_databricks_apply_changes.rs"]
mod test_databricks_apply_changes;
#[path = "../test_databricks_catalog.rs"]
mod test_databricks_catalog;
#[path = "../test_databricks_create_table_using_delta.rs"]
mod test_databricks_create_table_using_delta;
#[path = "../test_databricks_dml_guardrails.rs"]
mod test_databricks_dml_guardrails;
#[path = "../test_databricks_external_location.rs"]
mod test_databricks_external_location;
#[path = "../test_databricks_merge_delta.rs"]
mod test_databricks_merge_delta;
#[path = "../test_databricks_row_filter_mask.rs"]
mod test_databricks_row_filter_mask;
#[path = "../test_databricks_storage_credential.rs"]
mod test_databricks_storage_credential;
#[path = "../test_databricks_tblproperties.rs"]
mod test_databricks_tblproperties;
#[path = "../test_databricks_version_as_of.rs"]
mod test_databricks_version_as_of;
#[path = "../test_databricks_volume.rs"]
mod test_databricks_volume;
#[path = "../test_dbx_cache_table.rs"]
mod test_dbx_cache_table;
#[path = "../test_dbx_comment_on.rs"]
mod test_dbx_comment_on;
#[path = "../test_dbx_connection.rs"]
mod test_dbx_connection;
#[path = "../test_dbx_grt_cat_modify.rs"]
mod test_dbx_grt_cat_modify;
#[path = "../test_dbx_grt_cred_create.rs"]
mod test_dbx_grt_cred_create;
#[path = "../test_dbx_grt_extloc_create.rs"]
mod test_dbx_grt_extloc_create;
#[path = "../test_dbx_grt_extloc_rdfiles.rs"]
mod test_dbx_grt_extloc_rdfiles;
#[path = "../test_dbx_grt_extloc_wrfiles.rs"]
mod test_dbx_grt_extloc_wrfiles;
#[path = "../test_dbx_grt_extuse_loc.rs"]
mod test_dbx_grt_extuse_loc;
#[path = "../test_dbx_grt_extuse_schema.rs"]
mod test_dbx_grt_extuse_schema;
#[path = "../test_dbx_grt_schema_modify.rs"]
mod test_dbx_grt_schema_modify;
#[path = "../test_dbx_grt_share_setperm.rs"]
mod test_dbx_grt_share_setperm;
#[path = "../test_dbx_repair_table.rs"]
mod test_dbx_repair_table;
#[path = "../test_dbx_schema.rs"]
mod test_dbx_schema;
#[path = "../test_describe_history_databricks.rs"]
mod test_describe_history_databricks;
#[path = "../test_dialect_integration.rs"]
mod test_dialect_integration;
#[path = "../test_drop_policy.rs"]
mod test_drop_policy;
#[path = "../test_external_volume_statements.rs"]
mod test_external_volume_statements;
#[path = "../test_file_format_statements.rs"]
mod test_file_format_statements;
#[path = "../test_git_repository_statements.rs"]
mod test_git_repository_statements;
#[path = "../test_image_repository_statements.rs"]
mod test_image_repository_statements;
#[path = "../test_json_arrow_operators.rs"]
mod test_json_arrow_operators;
#[path = "../test_listing_statements.rs"]
mod test_listing_statements;
#[path = "../test_matview_with_no_data.rs"]
mod test_matview_with_no_data;
#[path = "../test_mssql_add_signature.rs"]
mod test_mssql_add_signature;
#[path = "../test_mssql_assembly.rs"]
mod test_mssql_assembly;
#[path = "../test_mssql_backup.rs"]
mod test_mssql_backup;
#[path = "../test_mssql_cetas.rs"]
mod test_mssql_cetas;
#[path = "../test_mssql_dbcc.rs"]
mod test_mssql_dbcc;
#[path = "../test_mssql_declare_table.rs"]
mod test_mssql_declare_table;
#[path = "../test_mssql_dialect.rs"]
mod test_mssql_dialect;
#[path = "../test_mssql_drop_trigger.rs"]
mod test_mssql_drop_trigger;
#[path = "../test_mssql_key_backup.rs"]
mod test_mssql_key_backup;
#[path = "../test_mssql_key_management.rs"]
mod test_mssql_key_management;
#[path = "../test_mssql_linked_server_read.rs"]
mod test_mssql_linked_server_read;
#[path = "../test_mssql_openrowset_bulk.rs"]
mod test_mssql_openrowset_bulk;
#[path = "../test_mssql_principal_lifecycle.rs"]
mod test_mssql_principal_lifecycle;
#[path = "../test_mssql_restore.rs"]
mod test_mssql_restore;
#[path = "../test_mssql_security_policy.rs"]
mod test_mssql_security_policy;
#[path = "../test_mssql_server_configuration.rs"]
mod test_mssql_server_configuration;
#[path = "../test_mssql_service_master_key.rs"]
mod test_mssql_service_master_key;
#[path = "../test_mssql_setuser.rs"]
mod test_mssql_setuser;
#[path = "../test_mssql_sql2025.rs"]
mod test_mssql_sql2025;
#[path = "../test_mysql_event.rs"]
mod test_mysql_event;
#[path = "../test_mysql_insert_family.rs"]
mod test_mysql_insert_family;
#[path = "../test_mysql_load_data.rs"]
mod test_mysql_load_data;
#[path = "../test_mysql_partition_selection.rs"]
mod test_mysql_partition_selection;
#[path = "../test_mysql_prepared_stmts.rs"]
mod test_mysql_prepared_stmts;
#[path = "../test_mysql_recognition_gaps.rs"]
mod test_mysql_recognition_gaps;
#[path = "../test_mysql_routine_definer.rs"]
mod test_mysql_routine_definer;
#[path = "../test_mysql_select_tails.rs"]
mod test_mysql_select_tails;
#[path = "../test_mysql_server_privilege_rules.rs"]
mod test_mysql_server_privilege_rules;
#[path = "../test_mysql_table_stmt.rs"]
mod test_mysql_table_stmt;
#[path = "../test_mysql_trigger.rs"]
mod test_mysql_trigger;
#[path = "../test_mysql_view_definer.rs"]
mod test_mysql_view_definer;
#[path = "../test_network_policy_risk.rs"]
mod test_network_policy_risk;
#[path = "../test_network_rule_statements.rs"]
mod test_network_rule_statements;
#[path = "../test_notebook_statements.rs"]
mod test_notebook_statements;
#[path = "../test_optimize.rs"]
mod test_optimize;
#[path = "../test_pg_alter_tablespace.rs"]
mod test_pg_alter_tablespace;
#[path = "../test_pg_builtin_rules.rs"]
mod test_pg_builtin_rules;
#[path = "../test_pg_default_privileges.rs"]
mod test_pg_default_privileges;
#[path = "../test_pg_fact_extraction_gaps.rs"]
mod test_pg_fact_extraction_gaps;
#[path = "../test_pg_foreign_server.rs"]
mod test_pg_foreign_server;
#[path = "../test_pg_foreign_table.rs"]
mod test_pg_foreign_table;
#[path = "../test_pg_governance_findings.rs"]
mod test_pg_governance_findings;
#[path = "../test_pg_import_foreign_schema.rs"]
mod test_pg_import_foreign_schema;
#[path = "../test_pg_low_governance.rs"]
mod test_pg_low_governance;
#[path = "../test_pg_medium_governance.rs"]
mod test_pg_medium_governance;
#[path = "../test_pg_plpgsql.rs"]
mod test_pg_plpgsql;
#[path = "../test_pg_role_attributes.rs"]
mod test_pg_role_attributes;
#[path = "../test_pg_user_mapping.rs"]
mod test_pg_user_mapping;
#[path = "../test_pg_view_security_invoker.rs"]
mod test_pg_view_security_invoker;
#[path = "../test_policy_tautology_findings.rs"]
mod test_policy_tautology_findings;
#[path = "../test_procedure_function_risk.rs"]
mod test_procedure_function_risk;
#[path = "../test_redshift_dialect.rs"]
mod test_redshift_dialect;
#[path = "../test_replication_failover_group_statements.rs"]
mod test_replication_failover_group_statements;
#[path = "../test_restore_databricks.rs"]
mod test_restore_databricks;
#[path = "../test_risk_dedupe.rs"]
mod test_risk_dedupe;
#[path = "../test_risk_multi_statement.rs"]
mod test_risk_multi_statement;
#[path = "../test_risk_table_functions.rs"]
mod test_risk_table_functions;
#[path = "../test_row_cap_top_level_select.rs"]
mod test_row_cap_top_level_select;
#[path = "../test_rule_id_uniqueness.rs"]
mod test_rule_id_uniqueness;
#[path = "../test_secret_redaction.rs"]
mod test_secret_redaction;
#[path = "../test_secret_statements.rs"]
mod test_secret_statements;
#[path = "../test_semantic_view_statements.rs"]
mod test_semantic_view_statements;
#[path = "../test_sequence_statements.rs"]
mod test_sequence_statements;
#[path = "../test_service_statements.rs"]
mod test_service_statements;
#[path = "../test_set_transaction_isolation.rs"]
mod test_set_transaction_isolation;
#[path = "../test_share_rules.rs"]
mod test_share_rules;
#[path = "../test_silent_handler_rule.rs"]
mod test_silent_handler_rule;
#[path = "../test_snowflake_database_role.rs"]
mod test_snowflake_database_role;
#[path = "../test_snowflake_execute_immediate_from.rs"]
mod test_snowflake_execute_immediate_from;
#[path = "../test_snowflake_scoped_temp_table.rs"]
mod test_snowflake_scoped_temp_table;
#[path = "../test_snowflake_session_active_role.rs"]
mod test_snowflake_session_active_role;
#[path = "../test_snowflake_type.rs"]
mod test_snowflake_type;
#[path = "../test_snowsql_substitution.rs"]
mod test_snowsql_substitution;
#[path = "../test_stage_file_command_statements.rs"]
mod test_stage_file_command_statements;
#[path = "../test_stream_findings.rs"]
mod test_stream_findings;
#[path = "../test_streamlit_statements.rs"]
mod test_streamlit_statements;
#[path = "../test_strict_mode.rs"]
mod test_strict_mode;
#[path = "../test_table_access_facts.rs"]
mod test_table_access_facts;
#[path = "../test_task_overlap_policy.rs"]
mod test_task_overlap_policy;
#[path = "../test_tsql_double_dot_table.rs"]
mod test_tsql_double_dot_table;
#[path = "../test_undrop_table.rs"]
mod test_undrop_table;
#[path = "../test_unterminated_delimiter_recovery.rs"]
mod test_unterminated_delimiter_recovery;
#[path = "../test_vacuum_databricks.rs"]
mod test_vacuum_databricks;
#[path = "../upsert_proposed_row.rs"]
mod upsert_proposed_row;
#[path = "../write_bounded_by_join.rs"]
mod write_bounded_by_join;

mod suite {
    use std::path::Path;

    /// Every file directly under `tests/` is a module of this binary: one
    /// without a line here would not run.
    #[test]
    fn every_test_file_is_a_module() {
        let listed = include_str!("main.rs");
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let mut missing = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("tests directory") {
            let path = entry.expect("directory entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("UTF-8 file name");
            if !listed.contains(&format!("mod {stem};")) {
                missing.push(stem.to_string());
            }
        }
        missing.sort();
        assert!(
            missing.is_empty(),
            "test files that do not run: {missing:?}"
        );
    }
}
