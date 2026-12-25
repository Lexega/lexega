// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of T-SQL statements: `BACKUP`, `RESTORE`, `DBCC`, key management,
//! security policies, assemblies, signatures, logins, users, external models,
//! `BULK INSERT` and `SET` options.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// BACKUP projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered [`MssqlBackupPlan`](crate::ir::backup_plan::MssqlBackupPlan).
///
/// `BACKUP` is a top-level utility statement (not DDL), so the payload sits
/// on `StatementFacts.mssql_backup` alongside `pg_copy`. Recognition only —
/// the destination device class and encryption flag are structural; which
/// destination is dangerous is a YAML verdict.
pub fn derive_facts_from_backup_plan(
    plan: &crate::ir::MssqlBackupPlan,
    _source: &str,
) -> StatementFacts {
    let target = match plan.target {
        crate::ir::BackupTargetKind::Database => crate::facts::BackupTarget::Database,
        crate::ir::BackupTargetKind::Log => crate::facts::BackupTarget::Log,
    };
    let destination = match plan.destination {
        crate::ir::BackupDestinationKind::Disk => crate::facts::BackupDestination::Disk,
        crate::ir::BackupDestinationKind::Url => crate::facts::BackupDestination::Url,
        crate::ir::BackupDestinationKind::Tape => crate::facts::BackupDestination::Tape,
    };
    let mssql_backup = crate::facts::MssqlBackupFacts {
        target,
        destination,
        encryption: plan.encryption,
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlBackup,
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
        mssql_backup: Some(mssql_backup),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// DBCC projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered [`crate::ir::MssqlDbccPlan`].
///
/// `DBCC` is a top-level maintenance utility (not DDL), so the payload sits on
/// `StatementFacts.mssql_dbcc` alongside `mssql_backup`. Recognition only — the
/// command verb is the single primitive; which command is dangerous is a YAML
/// verdict.
pub fn derive_facts_from_dbcc_plan(
    plan: &crate::ir::MssqlDbccPlan,
    _source: &str,
) -> StatementFacts {
    let mssql_dbcc = crate::facts::MssqlDbccFacts {
        command: plan.command.clone(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlDbcc,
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
        mssql_dbcc: Some(mssql_dbcc),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Password literals: a T-SQL key statement's (OPEN / CLOSE KEY, BACKUP /
// RESTORE KEY, ADD SIGNATURE, ALTER SERVICE MASTER KEY) and a URL's.
// ---------------------------------------------------------------------------

/// Decoded password literals as facts.
pub(super) fn password_literals(values: &[String]) -> Vec<crate::facts::PasswordLiteral> {
    values
        .iter()
        .cloned()
        .map(|value| crate::facts::PasswordLiteral { value })
        .collect()
}

// ---------------------------------------------------------------------------
// Encryption-key activation (OPEN / CLOSE KEY) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::MssqlKeyManagementPlan`].
///
/// Key activation is a session-scoped context switch (not DDL), so the payload
/// sits on `StatementFacts.mssql_key_management` alongside `mssql_dbcc`.
/// Recognition only — verb, key kind and inline-password presence are
/// structural; which combination is dangerous is a YAML verdict.
pub fn derive_facts_from_key_management_plan(
    plan: &crate::ir::MssqlKeyManagementPlan,
    _source: &str,
) -> StatementFacts {
    use crate::ast::types::{KeyMgmtAction, KeyMgmtKind};
    let action = match plan.action {
        KeyMgmtAction::Open => crate::facts::KeyManagementAction::Open,
        KeyMgmtAction::Close => crate::facts::KeyManagementAction::Close,
    };
    let key_kind = match plan.key_kind {
        KeyMgmtKind::Master => crate::facts::KeyManagementKind::Master,
        KeyMgmtKind::Symmetric => crate::facts::KeyManagementKind::Symmetric,
        KeyMgmtKind::AllSymmetric => crate::facts::KeyManagementKind::AllSymmetric,
    };
    let mssql_key_management = crate::facts::MssqlKeyManagementFacts {
        action,
        key_kind,
        password_present: !plan.password_literals.is_empty(),
        password_literals: password_literals(&plan.password_literals),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlKeyManagement,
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
        mssql_key_management: Some(mssql_key_management),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Row-Level Security (CREATE / ALTER SECURITY POLICY) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::MssqlSecurityPolicyPlan`].
///
/// A security policy is the row-level-security control; the payload sits on
/// `StatementFacts.mssql_security_policy` alongside the other dedicated MSSQL
/// families. Recognition only — verb, state and predicate presence are
/// structural; which combination is dangerous (a disabled control) is a YAML
/// verdict.
pub fn derive_facts_from_security_policy_plan(
    plan: &crate::ir::MssqlSecurityPolicyPlan,
    _source: &str,
) -> StatementFacts {
    use crate::ast::types::{PolicyState as AstState, SecurityPolicyAction as AstAction};
    let action = match plan.action {
        AstAction::Create => crate::facts::security_policy::SecurityPolicyAction::Create,
        AstAction::Alter => crate::facts::security_policy::SecurityPolicyAction::Alter,
    };
    let state = match plan.state {
        AstState::On => crate::facts::security_policy::PolicyState::On,
        AstState::Off => crate::facts::security_policy::PolicyState::Off,
        AstState::Unset => crate::facts::security_policy::PolicyState::Unset,
    };
    let mssql_security_policy = crate::facts::MssqlSecurityPolicyFacts {
        action,
        state,
        has_filter_predicate: plan.has_filter_predicate,
        has_block_predicate: plan.has_block_predicate,
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlSecurityPolicy,
        source_span: Some(plan.span),
        query: None,
        ddl: Some(Box::new(DdlFacts::bare(
            match plan.action {
                AstAction::Create => DdlAction::Create,
                AstAction::Alter => DdlAction::Alter,
            },
            ObjectKind::RowAccessPolicy,
            plan.target
                .as_ref()
                .map(|t| ObjectRef::new(ObjectKind::RowAccessPolicy, ddl_target_name(t))),
        ))),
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
        mssql_security_policy: Some(mssql_security_policy),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Key-material protection (BACKUP / RESTORE key objects) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::MssqlKeyBackupPlan`].
///
/// These statements move root key material across the filesystem boundary; the
/// payload sits on `StatementFacts.mssql_key_backup` alongside the other
/// dedicated MSSQL families. Recognition only — verb, key object and inline-
/// password presence are structural; which combination is dangerous is a YAML
/// verdict.
pub fn derive_facts_from_key_backup_plan(
    plan: &crate::ir::MssqlKeyBackupPlan,
    _source: &str,
) -> StatementFacts {
    use crate::ast::types::{BackupKeyObject as AstObj, KeyBackupAction as AstAction};
    let action = match plan.action {
        AstAction::Backup => crate::facts::key_backup::KeyBackupAction::Backup,
        AstAction::Restore => crate::facts::key_backup::KeyBackupAction::Restore,
    };
    let key_object = match plan.key_object {
        AstObj::ServiceMasterKey => crate::facts::key_backup::BackupKeyObject::ServiceMasterKey,
        AstObj::MasterKey => crate::facts::key_backup::BackupKeyObject::MasterKey,
        AstObj::Certificate => crate::facts::key_backup::BackupKeyObject::Certificate,
        AstObj::AsymmetricKey => crate::facts::key_backup::BackupKeyObject::AsymmetricKey,
    };
    let mssql_key_backup = crate::facts::MssqlKeyBackupFacts {
        action,
        key_object,
        password_present: !plan.password_literals.is_empty(),
        password_literals: password_literals(&plan.password_literals),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlKeyBackup,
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
        mssql_key_backup: Some(mssql_key_backup),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// CLR assembly (CREATE / ALTER ASSEMBLY) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::MssqlAssemblyPlan`].
///
/// A CLR assembly registers .NET code that runs inside the SQL Server process;
/// the payload sits on `StatementFacts.mssql_assembly` alongside the other
/// dedicated MSSQL families. Recognition only — verb, permission set and
/// filesystem-source flag are structural; which permission is dangerous is a
/// YAML verdict.
pub fn derive_facts_from_assembly_plan(
    plan: &crate::ir::MssqlAssemblyPlan,
    _source: &str,
) -> StatementFacts {
    use crate::ast::types::{AssemblyAction as AstAction, AssemblyPermissionSet as AstPerm};
    let action = match plan.action {
        AstAction::Create => crate::facts::assembly::AssemblyAction::Create,
        AstAction::Alter => crate::facts::assembly::AssemblyAction::Alter,
    };
    let permission_set = match plan.permission_set {
        AstPerm::Safe => crate::facts::assembly::AssemblyPermissionSet::Safe,
        AstPerm::ExternalAccess => crate::facts::assembly::AssemblyPermissionSet::ExternalAccess,
        AstPerm::Unsafe => crate::facts::assembly::AssemblyPermissionSet::Unsafe,
        AstPerm::Unset => crate::facts::assembly::AssemblyPermissionSet::Unset,
    };
    let mssql_assembly = crate::facts::MssqlAssemblyFacts {
        action,
        permission_set,
        from_file: plan.from_file,
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlAssembly,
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
        mssql_assembly: Some(mssql_assembly),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Module signing (ADD [COUNTER] SIGNATURE) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::MssqlAddSignaturePlan`].
///
/// Signing a module delegates the signer's privileges to it; the payload sits
/// on `StatementFacts.mssql_add_signature` alongside the other dedicated MSSQL
/// families. Recognition only — counter, signer kind and inline-password
/// presence are structural; which combination is dangerous is a YAML verdict.
pub fn derive_facts_from_add_signature_plan(
    plan: &crate::ir::MssqlAddSignaturePlan,
    _source: &str,
) -> StatementFacts {
    use crate::ast::types::SignerKind as AstSigner;
    let signer_kind = match plan.signer_kind {
        AstSigner::Certificate => crate::facts::add_signature::SignerKind::Certificate,
        AstSigner::AsymmetricKey => crate::facts::add_signature::SignerKind::AsymmetricKey,
    };
    let mssql_add_signature = crate::facts::MssqlAddSignatureFacts {
        counter: plan.counter,
        signer_kind,
        password_present: !plan.password_literals.is_empty(),
        password_literals: password_literals(&plan.password_literals),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlAddSignature,
        source_span: Some(plan.span),
        query: None,
        // Signing a module changes what it may do.
        ddl: Some(Box::new(DdlFacts::bare(
            DdlAction::Alter,
            ObjectKind::Generic,
            plan.target
                .as_ref()
                .map(|t| ObjectRef::new(ObjectKind::Generic, ddl_target_name(t))),
        ))),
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
        mssql_add_signature: Some(mssql_add_signature),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Service Master Key rotation (ALTER SERVICE MASTER KEY) projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered
/// [`crate::ir::MssqlServiceMasterKeyPlan`].
///
/// The Service Master Key is the encryption-hierarchy root; the payload sits on
/// `StatementFacts.mssql_service_master_key` alongside the other dedicated MSSQL
/// families. Recognition only — operation, force and inline-password presence
/// are structural; which combination is dangerous is a YAML verdict.
pub fn derive_facts_from_service_master_key_plan(
    plan: &crate::ir::MssqlServiceMasterKeyPlan,
    _source: &str,
) -> StatementFacts {
    use crate::ast::types::ServiceMasterKeyOperation as AstOp;
    let operation = match plan.operation {
        AstOp::Regenerate => {
            crate::facts::service_master_key::ServiceMasterKeyOperation::Regenerate
        }
        AstOp::AccountChange => {
            crate::facts::service_master_key::ServiceMasterKeyOperation::AccountChange
        }
    };
    let mssql_service_master_key = crate::facts::MssqlServiceMasterKeyFacts {
        operation,
        force: plan.force,
        password_present: !plan.password_literals.is_empty(),
        password_literals: password_literals(&plan.password_literals),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlServiceMasterKey,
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
        mssql_service_master_key: Some(mssql_service_master_key),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// RESTORE projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered [`MssqlRestorePlan`](crate::ir::restore_plan::MssqlRestorePlan).
///
/// `RESTORE` is a top-level utility statement (not DDL), so the payload sits
/// on `StatementFacts.mssql_restore` alongside `mssql_backup`. Recognition
/// only — the source device class and the `WITH REPLACE` flag are structural;
/// which source is dangerous is a YAML verdict.
pub fn derive_facts_from_restore_plan(
    plan: &crate::ir::MssqlRestorePlan,
    _source: &str,
) -> StatementFacts {
    let target = match plan.target {
        crate::ir::RestoreTargetKind::Database => crate::facts::RestoreTarget::Database,
        crate::ir::RestoreTargetKind::Log => crate::facts::RestoreTarget::Log,
    };
    let source = plan.source.map(|src| match src {
        crate::ir::RestoreSourceKind::Disk => crate::facts::RestoreSource::Disk,
        crate::ir::RestoreSourceKind::Url => crate::facts::RestoreSource::Url,
        crate::ir::RestoreSourceKind::Tape => crate::facts::RestoreSource::Tape,
    });
    let mssql_restore = crate::facts::MssqlRestoreFacts {
        target,
        source,
        replace: plan.replace,
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::MssqlRestore,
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
        mssql_restore: Some(mssql_restore),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// MSSQL DDL projection (T-SQL Login / User / External Model / Bulk Insert).
// ---------------------------------------------------------------------------

/// Narrow closed enum naming the MSSQL DDL statement kinds that
/// [`derive_facts_from_mssql_ddl_plan`] dispatches on. Authoring this
/// as a separate enum (rather than matching the wide
/// [`StatementKind`] taxonomy) lets the projection enumerate every
/// supported kind without a `_ =>` catch-all on a domain enum.
///
/// Callers ([`crate::Engine::analyze_ddl_facts`]) resolve the variant
/// from the originating `AstStmt` and pass it explicitly; the
/// projection then maps to the public `StatementKind` + `DdlAction`
/// exhaustively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MssqlDdlKind {
    BulkInsert,
    CreateExternalModel,
    AlterExternalModel,
    DropExternalModel,
    CreateLogin,
    CreateUser,
    /// T-SQL `ALTER LOGIN` — password / default-schema / enable / disable.
    AlterLogin,
    /// T-SQL `DROP LOGIN`.
    DropLogin,
    SetOption,
    /// T-SQL `{ ENABLE | DISABLE } TRIGGER … ON …`.
    TriggerState,
}

/// Build a public `StatementFacts` directly from a lowered
/// [`crate::ir::DdlPlan`] for one of the MSSQL DDL statements:
/// `BULK INSERT`, `CREATE/ALTER/DROP EXTERNAL MODEL`, `CREATE LOGIN`,
/// `CREATE USER`, `SET <option>`. The caller selects the
/// [`MssqlDdlKind`] from the originating `AstStmt` variant.
///
/// Standalone entry point used by [`crate::Engine::analyze_ddl_facts`].
/// The storage paths `locations`, each a string's span and what the
/// statement does with it, as facts give them; a span that is no string
/// gives none.
pub(super) fn named_locations(
    locations: &[(Span, LocationAccess)],
    source: &str,
) -> Vec<NamedLocation> {
    locations
        .iter()
        .filter_map(|&(span, access)| {
            written_string(span, source).map(|text| NamedLocation { text, access })
        })
        .collect()
}

pub fn derive_facts_from_mssql_ddl_plan(
    plan: &crate::ir::DdlPlan,
    kind: MssqlDdlKind,
    source: &str,
) -> StatementFacts {
    let stmt_kind = match kind {
        MssqlDdlKind::BulkInsert => StatementKind::MssqlBulkInsert,
        MssqlDdlKind::CreateExternalModel => StatementKind::MssqlCreateExternalModel,
        MssqlDdlKind::AlterExternalModel => StatementKind::MssqlAlterExternalModel,
        MssqlDdlKind::DropExternalModel => StatementKind::MssqlDropExternalModel,
        MssqlDdlKind::CreateLogin => StatementKind::MssqlCreateLogin,
        MssqlDdlKind::CreateUser => StatementKind::MssqlCreateUser,
        MssqlDdlKind::AlterLogin => StatementKind::MssqlAlterLogin,
        MssqlDdlKind::DropLogin => StatementKind::MssqlDropLogin,
        MssqlDdlKind::SetOption => StatementKind::MssqlSetOption,
        MssqlDdlKind::TriggerState => StatementKind::MssqlTriggerState,
    };
    let object_kind = match kind {
        MssqlDdlKind::CreateUser => ObjectKind::User,
        MssqlDdlKind::TriggerState => ObjectKind::Trigger,
        MssqlDdlKind::BulkInsert
        | MssqlDdlKind::CreateExternalModel
        | MssqlDdlKind::AlterExternalModel
        | MssqlDdlKind::DropExternalModel
        | MssqlDdlKind::CreateLogin
        | MssqlDdlKind::AlterLogin
        | MssqlDdlKind::DropLogin
        | MssqlDdlKind::SetOption => ObjectKind::Generic,
    };
    let action = match kind {
        MssqlDdlKind::CreateExternalModel
        | MssqlDdlKind::CreateLogin
        | MssqlDdlKind::CreateUser => DdlAction::Create,
        MssqlDdlKind::AlterExternalModel
        | MssqlDdlKind::AlterLogin
        | MssqlDdlKind::TriggerState => DdlAction::Alter,
        MssqlDdlKind::DropExternalModel | MssqlDdlKind::DropLogin => DdlAction::Drop,
        MssqlDdlKind::BulkInsert => DdlAction::BulkLoad,
        MssqlDdlKind::SetOption => DdlAction::Configure,
    };
    // A trigger-state statement's target is the table or view its triggers
    // are on, as for PostgreSQL's `ALTER TABLE … TRIGGER`.
    let target_kind = match kind {
        MssqlDdlKind::TriggerState => ObjectKind::Generic,
        MssqlDdlKind::BulkInsert
        | MssqlDdlKind::CreateExternalModel
        | MssqlDdlKind::AlterExternalModel
        | MssqlDdlKind::DropExternalModel
        | MssqlDdlKind::CreateLogin
        | MssqlDdlKind::CreateUser
        | MssqlDdlKind::AlterLogin
        | MssqlDdlKind::DropLogin
        | MssqlDdlKind::SetOption => object_kind,
    };
    let target = plan.target.as_ref().map(|t| {
        ObjectRef::new(
            target_kind,
            TableRef::new(
                IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
                t.schema
                    .clone()
                    .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                t.db.clone()
                    .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                crate::facts::identity::TextOrigin::Name(t.span),
            ),
        )
    });
    let mssql_set_option =
        plan.mssql_set_option
            .map(|detail| crate::facts::ddl::MssqlSetOptionFacts {
                option_kind: project_ir_set_option_kind(detail.option_kind),
                value: project_ir_set_option_value(detail.value),
                isolation_level: detail.isolation_level.map(project_ir_isolation_level),
            });
    let mssql_principal =
        plan.mssql_principal_source
            .map(|source| crate::facts::ddl::MssqlPrincipalFacts {
                source: project_ir_principal_source(source),
            });
    let principal = plan
        .principal_options
        .as_ref()
        .map(project_principal_options);
    let ddl = DdlFacts {
        targets: Vec::new(),
        action,
        object_kind,
        target,
        options: DdlOptions {
            if_exists: plan.options.if_exists,
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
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
        mssql_set_option,
        mssql_principal,
        principal,
        domain: None,
        type_definition: None,
        index: None,
        trigger: None,
        trigger_state: plan
            .pg_trigger_state
            .as_ref()
            .map(|detail| super::ddl::trigger_state_facts(detail, source)),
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
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: stmt_kind,
        source_span: Some(plan.span),
        query: None,
        ddl: Some(Box::new(ddl)),
        privilege: None,
        policy: None,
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
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        diff: None,
        locations: named_locations(&plan.locations, source),
        nested_queries: Vec::new(),
    }
}

/// IR → public projection for MSSQL `SET <option>` keyword identity.
/// Closed-enum exhaustive translation at the facts boundary.
pub(super) fn project_ir_set_option_kind(
    k: crate::ir::ddl_plan::MssqlSetOptionKindIr,
) -> crate::facts::ddl::MssqlSetOptionKind {
    use crate::facts::ddl::MssqlSetOptionKind as P;
    use crate::ir::ddl_plan::MssqlSetOptionKindIr as I;
    match k {
        I::IdentityInsert => P::IdentityInsert,
        I::NoCount => P::NoCount,
        I::XactAbort => P::XactAbort,
        I::AnsiNulls => P::AnsiNulls,
        I::QuotedIdentifier => P::QuotedIdentifier,
        I::ArithAbort => P::ArithAbort,
        I::ConcatNullYieldsNull => P::ConcatNullYieldsNull,
        I::LockTimeout => P::LockTimeout,
        I::DeadlockPriority => P::DeadlockPriority,
        I::RowCount => P::RowCount,
        I::TransactionIsolationLevel => P::TransactionIsolationLevel,
        I::Other => P::Other,
    }
}

pub(super) fn project_ir_set_option_value(
    v: crate::ir::ddl_plan::MssqlSetOptionValueIr,
) -> crate::facts::ddl::MssqlSetOptionValue {
    use crate::facts::ddl::MssqlSetOptionValue as P;
    use crate::ir::ddl_plan::MssqlSetOptionValueIr as I;
    match v {
        I::On => P::On,
        I::Off => P::Off,
        I::NumericLiteral => P::NumericLiteral,
        I::Identifier => P::Identifier,
        I::Unparsed => P::Unparsed,
    }
}

pub(super) fn project_ir_isolation_level(
    level: crate::ir::ddl_plan::MssqlIsolationLevelIr,
) -> crate::facts::ddl::MssqlIsolationLevel {
    use crate::facts::ddl::MssqlIsolationLevel as P;
    use crate::ir::ddl_plan::MssqlIsolationLevelIr as I;
    match level {
        I::ReadUncommitted => P::ReadUncommitted,
        I::ReadCommitted => P::ReadCommitted,
        I::RepeatableRead => P::RepeatableRead,
        I::Snapshot => P::Snapshot,
        I::Serializable => P::Serializable,
    }
}
