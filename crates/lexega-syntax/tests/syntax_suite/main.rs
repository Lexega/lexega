// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The crate's integration tests as one binary. Each file under `tests/` is
//! a module here, left where it is so the paths it names relative to itself
//! still resolve. A file added under `tests/` needs a line here;
//! `suite::every_test_file_is_a_module` fails until it has one.
//!
//! The tests of one file: `cargo test --test syntax_suite <file>::`.

// Helpers several files share, compiled once.
#[path = "../name_shapes/mod.rs"]
mod name_shapes;
#[path = "../parser_source/mod.rs"]
mod parser_source;

#[path = "../ast_select.rs"]
mod ast_select;
#[path = "../error_message_coverage.rs"]
mod error_message_coverage;
#[path = "../formatter_comma_styles.rs"]
mod formatter_comma_styles;
#[path = "../formatter_integration.rs"]
mod formatter_integration;
#[path = "../integration_gnarly_stress.rs"]
mod integration_gnarly_stress;
#[path = "../integration_semi_structured.rs"]
mod integration_semi_structured;
#[path = "../lexer_basic.rs"]
mod lexer_basic;
#[path = "../name_positions.rs"]
mod name_positions;
#[path = "../name_reader_alter_table_policies.rs"]
mod name_reader_alter_table_policies;
#[path = "../name_reader_bigquery.rs"]
mod name_reader_bigquery;
#[path = "../name_reader_call.rs"]
mod name_reader_call;
#[path = "../name_reader_data_types.rs"]
mod name_reader_data_types;
#[path = "../name_reader_mssql.rs"]
mod name_reader_mssql;
#[path = "../name_reader_policies.rs"]
mod name_reader_policies;
#[path = "../name_reader_postgres.rs"]
mod name_reader_postgres;
#[path = "../name_reader_read_in_place.rs"]
mod name_reader_read_in_place;
#[path = "../name_reader_snowflake_objects.rs"]
mod name_reader_snowflake_objects;
#[path = "../name_readers.rs"]
mod name_readers;
#[path = "../parser_between.rs"]
mod parser_between;
#[path = "../parser_block.rs"]
mod parser_block;
#[path = "../parser_block_set_operations.rs"]
mod parser_block_set_operations;
#[path = "../parser_cast.rs"]
mod parser_cast;
#[path = "../parser_changes.rs"]
mod parser_changes;
#[path = "../parser_complex_procedures.rs"]
mod parser_complex_procedures;
#[path = "../parser_connect_by.rs"]
mod parser_connect_by;
#[path = "../parser_control_flow.rs"]
mod parser_control_flow;
#[path = "../parser_dbt_nodes.rs"]
mod parser_dbt_nodes;
#[path = "../parser_ddl_statements.rs"]
mod parser_ddl_statements;
#[path = "../parser_dml_statements.rs"]
mod parser_dml_statements;
#[path = "../parser_errors.rs"]
mod parser_errors;
#[path = "../parser_expressions.rs"]
mod parser_expressions;
#[path = "../parser_flatten.rs"]
mod parser_flatten;
#[path = "../parser_grant_revoke_typed.rs"]
mod parser_grant_revoke_typed;
#[path = "../parser_handler_bodies.rs"]
mod parser_handler_bodies;
#[path = "../parser_join_patterns.rs"]
mod parser_join_patterns;
#[path = "../parser_keyword_as_identifier.rs"]
mod parser_keyword_as_identifier;
#[path = "../parser_lateral.rs"]
mod parser_lateral;
#[path = "../parser_like_operators.rs"]
mod parser_like_operators;
#[path = "../parser_limit_offset.rs"]
mod parser_limit_offset;
#[path = "../parser_match_recognize.rs"]
mod parser_match_recognize;
#[path = "../parser_paren_from_groups.rs"]
mod parser_paren_from_groups;
#[path = "../parser_pivot_unpivot.rs"]
mod parser_pivot_unpivot;
#[path = "../parser_qualified_star.rs"]
mod parser_qualified_star;
#[path = "../parser_regex_functions.rs"]
mod parser_regex_functions;
#[path = "../parser_sample.rs"]
mod parser_sample;
#[path = "../parser_scripting.rs"]
mod parser_scripting;
#[path = "../parser_select_into_new_table.rs"]
mod parser_select_into_new_table;
#[path = "../parser_semi_structured.rs"]
mod parser_semi_structured;
#[path = "../parser_star_modifiers.rs"]
mod parser_star_modifiers;
#[path = "../parser_table_function.rs"]
mod parser_table_function;
#[path = "../parser_time_travel.rs"]
mod parser_time_travel;
#[path = "../parser_transactions.rs"]
mod parser_transactions;
#[path = "../parser_update_subqueries.rs"]
mod parser_update_subqueries;
#[path = "../parser_values.rs"]
mod parser_values;
#[path = "../parser_with_cte.rs"]
mod parser_with_cte;
#[path = "../test_all_config_options.rs"]
mod test_all_config_options;
#[path = "../test_alter_function_procedure.rs"]
mod test_alter_function_procedure;
#[path = "../test_alter_row_access_policy.rs"]
mod test_alter_row_access_policy;
#[path = "../test_alter_stage_governance.rs"]
mod test_alter_stage_governance;
#[path = "../test_asof_join_match_condition.rs"]
mod test_asof_join_match_condition;
#[path = "../test_bq_alter_table.rs"]
mod test_bq_alter_table;
#[path = "../test_bq_in_unnest.rs"]
mod test_bq_in_unnest;
#[path = "../test_bq_scripting.rs"]
mod test_bq_scripting;
#[path = "../test_bq_star_except_projection.rs"]
mod test_bq_star_except_projection;
#[path = "../test_bq_struct_array.rs"]
mod test_bq_struct_array;
#[path = "../test_call_contexts.rs"]
mod test_call_contexts;
#[path = "../test_call_isolated.rs"]
mod test_call_isolated;
#[path = "../test_categorical_findings_integration.rs"]
mod test_categorical_findings_integration;
#[path = "../test_config_loading.rs"]
mod test_config_loading;
#[path = "../test_config_variants_trivia.rs"]
mod test_config_variants_trivia;
#[path = "../test_copy_into.rs"]
mod test_copy_into;
#[path = "../test_copy_tags.rs"]
mod test_copy_tags;
#[path = "../test_create_task.rs"]
mod test_create_task;
#[path = "../test_create_temp_function.rs"]
mod test_create_temp_function;
#[path = "../test_create_view.rs"]
mod test_create_view;
#[path = "../test_cst_delimiter_wiring.rs"]
mod test_cst_delimiter_wiring;
#[path = "../test_data_loss_verification.rs"]
mod test_data_loss_verification;
#[path = "../test_databricks_lateral_view.rs"]
mod test_databricks_lateral_view;
#[path = "../test_databricks_live_table.rs"]
mod test_databricks_live_table;
#[path = "../test_databricks_scripting_labels.rs"]
mod test_databricks_scripting_labels;
#[path = "../test_databricks_signal_handler.rs"]
mod test_databricks_signal_handler;
#[path = "../test_debug_guard.rs"]
mod test_debug_guard;
#[path = "../test_defensive_pattern.rs"]
mod test_defensive_pattern;
#[path = "../test_deployment_markers.rs"]
mod test_deployment_markers;
#[path = "../test_dialect_abstraction.rs"]
mod test_dialect_abstraction;
#[path = "../test_dialect_edge_cases.rs"]
mod test_dialect_edge_cases;
#[path = "../test_dialect_lexer.rs"]
mod test_dialect_lexer;
#[path = "../test_distinct_on.rs"]
mod test_distinct_on;
#[path = "../test_dynamic_table_policy_names.rs"]
mod test_dynamic_table_policy_names;
#[path = "../test_edge_case_formatting.rs"]
mod test_edge_case_formatting;
#[path = "../test_execute_immediate_concatenation.rs"]
mod test_execute_immediate_concatenation;
#[path = "../test_explain.rs"]
mod test_explain;
#[path = "../test_fetch_first_syntax.rs"]
mod test_fetch_first_syntax;
#[path = "../test_fixtures_aggregation_policy.rs"]
mod test_fixtures_aggregation_policy;
#[path = "../test_fixtures_api_integration.rs"]
mod test_fixtures_api_integration;
#[path = "../test_fixtures_comments_trivia.rs"]
mod test_fixtures_comments_trivia;
#[path = "../test_fixtures_databricks.rs"]
mod test_fixtures_databricks;
#[path = "../test_fixtures_ddl.rs"]
mod test_fixtures_ddl;
#[path = "../test_fixtures_dml.rs"]
mod test_fixtures_dml;
#[path = "../test_fixtures_jinja.rs"]
mod test_fixtures_jinja;
#[path = "../test_fixtures_match_recognize.rs"]
mod test_fixtures_match_recognize;
#[path = "../test_fixtures_password_policy.rs"]
mod test_fixtures_password_policy;
#[path = "../test_fixtures_procedures_scripting.rs"]
mod test_fixtures_procedures_scripting;
#[path = "../test_fixtures_projection_policy.rs"]
mod test_fixtures_projection_policy;
#[path = "../test_fixtures_session_policy.rs"]
mod test_fixtures_session_policy;
#[path = "../test_fixtures_stage_semistructured.rs"]
mod test_fixtures_stage_semistructured;
#[path = "../test_fixtures_storage_integration.rs"]
mod test_fixtures_storage_integration;
#[path = "../test_formatting_improvements.rs"]
mod test_formatting_improvements;
#[path = "../test_golden_databricks_gnarly.rs"]
mod test_golden_databricks_gnarly;
#[path = "../test_golden_jinja_comprehensive.rs"]
mod test_golden_jinja_comprehensive;
#[path = "../test_golden_mssql_gnarly.rs"]
mod test_golden_mssql_gnarly;
#[path = "../test_group_by_extensions.rs"]
mod test_group_by_extensions;
#[path = "../test_hostile_comprehensive.rs"]
mod test_hostile_comprehensive;
#[path = "../test_hostile_golden.rs"]
mod test_hostile_golden;
#[path = "../test_hostile_jinja_golden.rs"]
mod test_hostile_jinja_golden;
#[path = "../test_individual_config_fields.rs"]
mod test_individual_config_fields;
#[path = "../test_insert_validation.rs"]
mod test_insert_validation;
#[path = "../test_interval_type.rs"]
mod test_interval_type;
#[path = "../test_jinja_positioning.rs"]
mod test_jinja_positioning;
#[path = "../test_jinja_set_block.rs"]
mod test_jinja_set_block;
#[path = "../test_join_normalization.rs"]
mod test_join_normalization;
#[path = "../test_lateral.rs"]
mod test_lateral;
#[path = "../test_mssql_bulk_insert.rs"]
mod test_mssql_bulk_insert;
#[path = "../test_mssql_create_or_alter.rs"]
mod test_mssql_create_or_alter;
#[path = "../test_mssql_create_trigger.rs"]
mod test_mssql_create_trigger;
#[path = "../test_mssql_delete_update_top.rs"]
mod test_mssql_delete_update_top;
#[path = "../test_mssql_exec.rs"]
mod test_mssql_exec;
#[path = "../test_mssql_exec_out.rs"]
mod test_mssql_exec_out;
#[path = "../test_mssql_for_json_xml.rs"]
mod test_mssql_for_json_xml;
#[path = "../test_mssql_goto_label.rs"]
mod test_mssql_goto_label;
#[path = "../test_mssql_governance_golden.rs"]
mod test_mssql_governance_golden;
#[path = "../test_mssql_grant_revoke_typed.rs"]
mod test_mssql_grant_revoke_typed;
#[path = "../test_mssql_if_while.rs"]
mod test_mssql_if_while;
#[path = "../test_mssql_print.rs"]
mod test_mssql_print;
#[path = "../test_mssql_set_option.rs"]
mod test_mssql_set_option;
#[path = "../test_mssql_throw_raiserror.rs"]
mod test_mssql_throw_raiserror;
#[path = "../test_mssql_try_catch.rs"]
mod test_mssql_try_catch;
#[path = "../test_mssql_waitfor.rs"]
mod test_mssql_waitfor;
#[path = "../test_mysql_body_prepared.rs"]
mod test_mysql_body_prepared;
#[path = "../test_mysql_update_delete_tails.rs"]
mod test_mysql_update_delete_tails;
#[path = "../test_network_policy_formatter.rs"]
mod test_network_policy_formatter;
#[path = "../test_no_data_loss.rs"]
mod test_no_data_loss;
#[path = "../test_node_id_coverage.rs"]
mod test_node_id_coverage;
#[path = "../test_or_replace_recognition.rs"]
mod test_or_replace_recognition;
#[path = "../test_pg_alter_index.rs"]
mod test_pg_alter_index;
#[path = "../test_pg_at_time_zone.rs"]
mod test_pg_at_time_zone;
#[path = "../test_pg_between_symmetric.rs"]
mod test_pg_between_symmetric;
#[path = "../test_pg_copy.rs"]
mod test_pg_copy;
#[path = "../test_pg_domain.rs"]
mod test_pg_domain;
#[path = "../test_pg_filter.rs"]
mod test_pg_filter;
#[path = "../test_pg_for_locking.rs"]
mod test_pg_for_locking;
#[path = "../test_pg_insert_extras.rs"]
mod test_pg_insert_extras;
#[path = "../test_pg_named_windows.rs"]
mod test_pg_named_windows;
#[path = "../test_pg_on_conflict_expr.rs"]
mod test_pg_on_conflict_expr;
#[path = "../test_pg_policy.rs"]
mod test_pg_policy;
#[path = "../test_pg_prepare.rs"]
mod test_pg_prepare;
#[path = "../test_pg_refresh_matview.rs"]
mod test_pg_refresh_matview;
#[path = "../test_pg_sequence.rs"]
mod test_pg_sequence;
#[path = "../test_pg_similar_to.rs"]
mod test_pg_similar_to;
#[path = "../test_pg_tier3.rs"]
mod test_pg_tier3;
#[path = "../test_pg_trigger.rs"]
mod test_pg_trigger;
#[path = "../test_pg_utility.rs"]
mod test_pg_utility;
#[path = "../test_pg_values_query.rs"]
mod test_pg_values_query;
#[path = "../test_pg_writable_ctes.rs"]
mod test_pg_writable_ctes;
#[path = "../test_pipe_pipe_semantics.rs"]
mod test_pipe_pipe_semantics;
#[path = "../test_pivot_unpivot.rs"]
mod test_pivot_unpivot;
#[path = "../test_pivot_unpivot_result_alias.rs"]
mod test_pivot_unpivot_result_alias;
#[path = "../test_postgres_dialect.rs"]
mod test_postgres_dialect;
#[path = "../test_returning_clause.rs"]
mod test_returning_clause;
#[path = "../test_scattered_comments_golden.rs"]
mod test_scattered_comments_golden;
#[path = "../test_scripting_body_semicolon_roundtrip.rs"]
mod test_scripting_body_semicolon_roundtrip;
#[path = "../test_select_extension_clause_boundaries.rs"]
mod test_select_extension_clause_boundaries;
#[path = "../test_show_recognition.rs"]
mod test_show_recognition;
#[path = "../test_star_comprehensive.rs"]
mod test_star_comprehensive;
#[path = "../test_statement_fragment_from.rs"]
mod test_statement_fragment_from;
#[path = "../test_stream_statements.rs"]
mod test_stream_statements;
#[path = "../test_task_statements.rs"]
mod test_task_statements;
#[path = "../test_time_travel.rs"]
mod test_time_travel;
#[path = "../test_trivia_boundaries.rs"]
mod test_trivia_boundaries;
#[path = "../test_trivia_fixtures_golden.rs"]
mod test_trivia_fixtures_golden;
#[path = "../test_type_cast_operator.rs"]
mod test_type_cast_operator;
#[path = "../test_variant.rs"]
mod test_variant;
#[path = "../test_virtual_columns.rs"]
mod test_virtual_columns;
#[path = "../test_warehouse_pipe_statements.rs"]
mod test_warehouse_pipe_statements;
#[path = "../unread_text_reaches_statements.rs"]
mod unread_text_reaches_statements;
#[path = "../verify_cluster_by_ast.rs"]
mod verify_cluster_by_ast;
#[path = "../verify_constraint_ast.rs"]
mod verify_constraint_ast;
#[path = "../verify_identifier_ast.rs"]
mod verify_identifier_ast;
#[path = "../verify_table_function_ast.rs"]
mod verify_table_function_ast;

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
