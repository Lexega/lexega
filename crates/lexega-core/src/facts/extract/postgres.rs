// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of PostgreSQL `COPY` and `ALTER DEFAULT PRIVILEGES`.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions};
use crate::facts::identity::ObjectKind;
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};

// ---------------------------------------------------------------------------
// PG COPY projection.
// ---------------------------------------------------------------------------

/// Build a public [`StatementFacts`] directly from a lowered
/// [`PgCopyPlan`](crate::ir::pg_copy_plan::PgCopyPlan). Catalog is not consulted — the typed plan already
/// carries the required structural data (the closed direction +
/// target-kind discriminators).
pub fn derive_facts_from_pg_copy_plan(
    plan: &crate::ir::PgCopyPlan,
    source: &str,
) -> StatementFacts {
    let direction = match plan.direction {
        crate::ir::PgCopyDirection::From => crate::facts::PgCopyDirection::From,
        crate::ir::PgCopyDirection::To => crate::facts::PgCopyDirection::To,
    };
    let target = match plan.target {
        crate::ir::PgCopyTargetKind::File => crate::facts::PgCopyTargetKind::File,
        crate::ir::PgCopyTargetKind::Program => crate::facts::PgCopyTargetKind::Program,
        crate::ir::PgCopyTargetKind::Stdin => crate::facts::PgCopyTargetKind::Stdin,
        crate::ir::PgCopyTargetKind::Stdout => crate::facts::PgCopyTargetKind::Stdout,
        crate::ir::PgCopyTargetKind::Placeholder => crate::facts::PgCopyTargetKind::Placeholder,
    };
    let pg_copy = crate::facts::PgCopyFacts { direction, target };
    // `COPY <table> FROM/TO …` — surface the table identity on the
    // standard DDL-target surface so downstream consumers see the
    // table involved in the bulk load / unload, pinned to a typed
    // `DdlFacts.target`. Query-subject form
    // (`COPY (<query>) TO …`) lowers via the Rel path and surfaces
    // tables in `query.reads_table` instead.
    let ddl = plan.subject_table.as_ref().map(|t| {
        let action = match plan.direction {
            crate::ir::PgCopyDirection::From => DdlAction::BulkLoad,
            crate::ir::PgCopyDirection::To => DdlAction::BulkLoad,
        };
        let table_ref = crate::facts::identity::TableRef::new(
            crate::facts::IdentName::plain_as(&t.name, crate::dialect::NameKind::Relation),
            t.schema
                .as_deref()
                .map(|s| crate::facts::IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            t.db.as_deref()
                .map(|s| crate::facts::IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            crate::facts::identity::TextOrigin::Name(t.span),
        );
        let target_ref = crate::facts::ObjectRef::new(ObjectKind::Table, table_ref);
        DdlFacts {
            targets: Vec::new(),
            action,
            object_kind: ObjectKind::Table,
            target: Some(target_ref),
            options: DdlOptions::default(),
            stage: None,
            storage_credential: None,
            dynamic_table: None,
            pipe: None,
            task: None,
            database: None,
            warehouse: None,
            stream: None,
            schema: None,
            function: None,
            procedure: None,
            table: None,
            catalog: None,
            table_maintenance: None,
            volume: None,
            external_location: None,
            connection: None,
            external_data_source: None,
            foreign_server: None,
            user_mapping: None,
            foreign_table: None,
            import_foreign_schema: None,
            flow: None,
            new_owner: None,
            mssql_set_option: None,
            mssql_principal: None,
            principal: None,
            domain: None,
            type_definition: None,
            index: None,
            trigger: None,
            trigger_state: None,
            statistics: None,
            recipient: None,
            provider: None,
            resources: Vec::new(),
            abac_policy: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            datashare: None,
            tag: None,
            file_format: None,
            session_parameter: None,
            share: None,
            secret: None,
            network_rule: None,
            resource_monitor: None,
            compute_pool: None,
            git_repository: None,
            image_repository: None,
            streamlit: None,
            service: None,
            notebook: None,
            alert: None,
            data_metric_function: None,
            replication_failover_group: None,
            account: None,
            semantic_view: None,
            cortex_search_service: None,
            mcp_server: None,
            external_mcp_server: None,
            application: None,
            application_package: None,
            listing: None,
            managed_account: None,
            show: None,
            synonym: None,
            server_configuration: None,
            mysql_load_data: None,
            event: None,
            create_trigger: None,
            drop_trigger: None,
            view: None,
            external_function: None,
            instance_of: None,
            trigger_body: None,
            also_changes: Vec::new(),
        }
    });
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::PgCopy,
        source_span: Some(plan.span),
        query: None,
        ddl: ddl.map(Box::new),
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: Some(pg_copy),

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        // The file a COPY reads from or writes to.
        locations: plan
            .file
            .and_then(|span| written_string(span, source))
            .map(|text| NamedLocation {
                text,
                access: match plan.direction {
                    crate::ir::PgCopyDirection::From => LocationAccess::Read,
                    crate::ir::PgCopyDirection::To => LocationAccess::Written,
                },
            })
            .into_iter()
            .collect(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// ALTER DEFAULT PRIVILEGES (PostgreSQL default-grant policy) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::PgDefaultPrivilegesPlan`].
///
/// Reuses the shared privilege/grantee projections (`project_privilege_set`,
/// `project_grantee`) so a `PUBLIC` grantee and an `ALL` privilege surface
/// identically to a plain GRANT. The role/schema scope and the grant/revoke
/// action are the additional recognition primitives; the danger verdict (a
/// default grant to `PUBLIC`, an unscoped global default) is a YAML rule.
pub fn derive_facts_from_pg_default_privileges_plan(
    plan: &crate::ir::PgDefaultPrivilegesPlan,
    source: &str,
) -> StatementFacts {
    use crate::ast::types::DefaultPrivilegesAction as AstAction;
    use crate::ast::types::PgDefaultPrivObjectClass as AstClass;

    let action = match plan.action {
        AstAction::Grant => crate::facts::pg_default_privileges::DefaultPrivilegesAction::Grant,
        AstAction::Revoke => crate::facts::pg_default_privileges::DefaultPrivilegesAction::Revoke,
    };
    let object_class = match plan.object_class {
        AstClass::Tables => crate::facts::pg_default_privileges::PgDefaultPrivObjectClass::Tables,
        AstClass::Sequences => {
            crate::facts::pg_default_privileges::PgDefaultPrivObjectClass::Sequences
        }
        AstClass::Functions => {
            crate::facts::pg_default_privileges::PgDefaultPrivObjectClass::Functions
        }
        AstClass::Routines => {
            crate::facts::pg_default_privileges::PgDefaultPrivObjectClass::Routines
        }
        AstClass::Types => crate::facts::pg_default_privileges::PgDefaultPrivObjectClass::Types,
        AstClass::Schemas => crate::facts::pg_default_privileges::PgDefaultPrivObjectClass::Schemas,
    };
    let (privileges, all_privileges) = project_privilege_set(&plan.privileges);
    let grantees = plan
        .grantees
        .iter()
        .map(|g| project_grantee(g, source))
        .collect();
    let for_roles = plan
        .for_roles
        .iter()
        .map(|s| span_to_ident_name(*s, source, crate::dialect::NameKind::Principal))
        .collect();
    let in_schemas: Vec<_> = plan
        .in_schemas
        .iter()
        .map(|s| span_to_ident_name(*s, source, crate::dialect::NameKind::Relation))
        .collect();
    let global_scope = in_schemas.is_empty();

    let pg_default_privileges = crate::facts::PgDefaultPrivilegesFacts {
        action,
        object_class,
        privileges,
        all_privileges,
        grantees,
        for_roles,
        in_schemas,
        global_scope,
        with_grant_option: plan.with_grant_option,
        grant_option_for: plan.grant_option_for,
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::PgDefaultPrivileges,
        source_span: Some(plan.span),
        query: None,
        ddl: None,
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: None,
        mssql_backup: None,
        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: Some(pg_default_privileges),
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}
