// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! T-SQL statements: backup and restore, `DBCC`, keys and
//! security policies, assemblies, signatures, `EXECUTE AS`, audits, `EXEC`,
//! control flow, `SET` options, `WAITFOR`, `RECEIVE` and `BULK INSERT`.

use super::*;
use crate::lexer::Span;

// ============================================================================
// T-SQL BACKUP DATABASE / BACKUP LOG
// ============================================================================

/// T-SQL `BACKUP { DATABASE | LOG } <name> TO { DISK | URL | TAPE } = '...'
/// [, ...] [WITH <options>]`.
///
/// Data-protection utility statement. Recognition captures what is backed
/// up (database vs transaction log), the destination device class, and
/// whether the backup is encrypted (`WITH ENCRYPTION`). The destination
/// literal itself is deliberately not surfaced — backup URLs commonly embed
/// SAS credentials.
#[derive(Debug, Clone)]
pub struct AstMssqlBackup {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the BACKUP keyword (Identifier token in our lexer).
    pub backup_keyword_span: Span,
    /// What is being backed up.
    pub target: AstMssqlBackupTarget,
    /// Span of the database / log name (possibly qualified).
    pub name_span: Span,
    /// Destination device class. Backup destinations within one statement
    /// are homogeneous by T-SQL rules, so a single kind is sound.
    pub destination: AstMssqlBackupDestination,
    /// Whether a `WITH ENCRYPTION` clause is present.
    pub encryption: bool,
}

/// What a [`AstMssqlBackup`] backs up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlBackupTarget {
    /// `BACKUP DATABASE …` — full / differential database backup.
    Database,
    /// `BACKUP LOG …` — transaction-log backup.
    Log,
}

/// Destination device class of a [`AstMssqlBackup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlBackupDestination {
    /// `TO DISK = '...'` — local or network filesystem path.
    Disk,
    /// `TO URL = '...'` — Azure blob / offsite object store.
    Url,
    /// `TO TAPE = '...'` — tape device.
    Tape,
}

// ============================================================================
// T-SQL RESTORE DATABASE / RESTORE LOG
// ============================================================================

/// T-SQL `RESTORE { DATABASE | LOG } <name> FROM { DISK | URL | TAPE } = '...'
/// [, ...] [WITH <options>]`.
///
/// Data-protection counterpart of [`AstMssqlBackup`]. Recognition captures
/// what is restored (database vs log), the source device class, and whether
/// `WITH REPLACE` is present (overwrites an existing database). The source
/// literal is deliberately not surfaced — restore URLs commonly embed SAS
/// credentials.
#[derive(Debug, Clone)]
pub struct AstMssqlRestore {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the RESTORE keyword (Identifier token in our lexer).
    pub restore_keyword_span: Span,
    /// What is being restored.
    pub target: AstMssqlRestoreTarget,
    /// Span of the database / log name (possibly qualified).
    pub name_span: Span,
    /// Source device class. `None` for the recovery-only form
    /// (`RESTORE DATABASE … WITH RECOVERY`) which names no source device.
    /// Restore sources within one statement are otherwise homogeneous by
    /// T-SQL rules, so a single kind is sound.
    pub source: Option<AstMssqlRestoreSource>,
    /// Whether a `WITH REPLACE` option is present (force-overwrite an
    /// existing database).
    pub replace: bool,
}

/// What a [`AstMssqlRestore`] restores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlRestoreTarget {
    /// `RESTORE DATABASE …` — full / differential database restore.
    Database,
    /// `RESTORE LOG …` — transaction-log restore.
    Log,
}

/// Source device class of a [`AstMssqlRestore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlRestoreSource {
    /// `FROM DISK = '...'` — local or network filesystem path.
    Disk,
    /// `FROM URL = '...'` — Azure blob / offsite object store.
    Url,
    /// `FROM TAPE = '...'` — tape device.
    Tape,
}

// ============================================================================
// T-SQL DBCC (database console command — maintenance / admin utility)
// ============================================================================

/// T-SQL `DBCC <command> [ ( args ) ] [WITH options]`.
///
/// The DBCC family spans dozens of maintenance, integrity, performance and
/// undocumented commands (`CHECKDB`, `SHRINKDATABASE`, `TRACEON`,
/// `FREEPROCCACHE`, `WRITEPAGE`, …). The only governance-bearing element is the
/// command verb itself — which command is dangerous is the consumer's verdict
/// — so recognition captures the command name and nothing else. Arguments are
/// consumed but not surfaced (heterogeneous operands, nothing a rule reads).
#[derive(Debug, Clone)]
pub struct AstMssqlDbcc {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the DBCC keyword (Identifier token in our lexer).
    pub dbcc_keyword_span: Span,
    /// Span of the command name (e.g. `CHECKDB`, `TRACEON`).
    pub command_span: Span,
}

// ============================================================================
// T-SQL encryption-key activation (OPEN / CLOSE { MASTER | SYMMETRIC } KEY)
// ============================================================================

/// T-SQL runtime encryption-key activation:
/// `OPEN MASTER KEY DECRYPTION BY PASSWORD = '…'`,
/// `OPEN SYMMETRIC KEY <name> DECRYPTION BY { CERTIFICATE | ASYMMETRIC KEY |
/// SYMMETRIC KEY | PASSWORD = '…' } …`,
/// `CLOSE { MASTER KEY | SYMMETRIC KEY <name> | ALL SYMMETRIC KEYS }`.
///
/// This is a session-scoped key-context switch (distinct from the
/// `{CREATE|ALTER|DROP}` key *object* DDL). The governance-bearing primitives
/// are the verb (open/close), the key kind, and each inline password that
/// decrypts the key — which combination is dangerous is the consumer's
/// verdict. Each password's content is recorded as a redaction span at parse
/// time.
#[derive(Debug, Clone)]
pub struct AstMssqlKeyManagement {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: KeyMgmtAction,
    pub key_kind: KeyMgmtKind,
    /// Each `PASSWORD` string literal written, quotes and any `N` included;
    /// one overlapping a placeholder is not recorded.
    pub password_literal_spans: Vec<Span>,
}

/// The key-context verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMgmtAction {
    /// `OPEN` — activate a key in the session.
    Open,
    /// `CLOSE` — deactivate a key.
    Close,
}

/// Which key the statement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMgmtKind {
    /// `MASTER KEY` — the database master key (DMK).
    Master,
    /// `SYMMETRIC KEY <name>`.
    Symmetric,
    /// `ALL SYMMETRIC KEYS` (CLOSE only).
    AllSymmetric,
}

// ============================================================================
// T-SQL Row-Level Security (CREATE / ALTER SECURITY POLICY)
// ============================================================================

/// T-SQL `CREATE`/`ALTER SECURITY POLICY name { ADD { FILTER | BLOCK }
/// PREDICATE fn(cols) ON table … }[, …] [WITH (STATE = { ON | OFF } …)]`.
///
/// A security policy is the row-level-security control: filter predicates hide
/// rows from reads, block predicates restrict writes. The governance-bearing
/// primitives are the verb, the policy `STATE` (OFF — or unset on `CREATE`,
/// which defaults to OFF — means the control enforces nothing), and whether
/// filter / block predicates are present. Which combination is dangerous is
/// the consumer's verdict. The policy name and each predicate's function and
/// table are kept as object references.
#[derive(Debug, Clone)]
pub struct AstMssqlSecurityPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: SecurityPolicyAction,
    pub state: PolicyState,
    /// A `FILTER PREDICATE` is bound (controls which rows reads can see).
    pub has_filter_predicate: bool,
    /// A `BLOCK PREDICATE` is bound (restricts which rows writes may touch).
    pub has_block_predicate: bool,
    /// The policy's name; absent where none follows `POLICY`.
    pub name: Option<AstObjectRef>,
    /// Each `{ FILTER | BLOCK } PREDICATE` the policy states, in order.
    pub predicates: Vec<AstSecurityPredicate>,
}

/// One `{ FILTER | BLOCK } PREDICATE [fn(args)] ON table [AFTER | BEFORE …]`
/// of a security policy.
#[derive(Debug, Clone)]
pub struct AstSecurityPredicate {
    pub kind: AstSecurityPredicateKind,
    /// The predicate function; absent from `DROP … PREDICATE ON table`.
    pub function: Option<AstObjectRef>,
    /// The function's `( … )` argument list.
    pub args_span: Option<Span>,
    /// The table after `ON`; absent where none follows.
    pub table: Option<AstObjectRef>,
}

/// Whether a security-policy predicate filters reads or blocks writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSecurityPredicateKind {
    Filter,
    Block,
}

/// The security-policy verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityPolicyAction {
    /// `CREATE SECURITY POLICY`.
    Create,
    /// `ALTER SECURITY POLICY`.
    Alter,
}

/// The `WITH (STATE = …)` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyState {
    /// `STATE = ON` — the policy is active.
    On,
    /// `STATE = OFF` — the policy is inactive (enforces nothing).
    Off,
    /// No `STATE` clause. On `CREATE`, SQL Server defaults this to OFF.
    Unset,
}

// ============================================================================
// T-SQL encryption key-material protection (BACKUP / RESTORE key objects)
// ============================================================================

/// T-SQL `BACKUP`/`RESTORE { SERVICE MASTER KEY | MASTER KEY | CERTIFICATE name
/// | ASYMMETRIC KEY name } { TO | FROM } FILE = '…' [{ENCRYPTION | DECRYPTION}
/// BY PASSWORD = '…']`.
///
/// Moves root key material across the filesystem boundary. The governance-
/// bearing primitives are the verb (export vs import), which key object, and
/// whether an inline password protects/unlocks it. Which combination is
/// dangerous is the consumer's verdict. The password value is recorded as a redaction
/// span at parse time; the file path is not surfaced (it can embed a
/// credential).
#[derive(Debug, Clone)]
pub struct AstMssqlKeyBackup {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: KeyBackupAction,
    pub key_object: BackupKeyObject,
    /// Each `PASSWORD` string literal written, quotes and any `N` included;
    /// one overlapping a placeholder is not recorded.
    pub password_literal_spans: Vec<Span>,
}

/// The key-material verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBackupAction {
    /// `BACKUP` — export key material to a file.
    Backup,
    /// `RESTORE` — import / re-key from a file.
    Restore,
}

/// Which key material the statement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupKeyObject {
    /// `SERVICE MASTER KEY` — the instance root key.
    ServiceMasterKey,
    /// `MASTER KEY` — the database master key.
    MasterKey,
    /// `CERTIFICATE name`.
    Certificate,
    /// `ASYMMETRIC KEY name`.
    AsymmetricKey,
}

// ============================================================================
// T-SQL CLR assembly (CREATE / ALTER ASSEMBLY)
// ============================================================================

/// T-SQL `CREATE`/`ALTER ASSEMBLY name … [WITH PERMISSION_SET = { SAFE |
/// EXTERNAL_ACCESS | UNSAFE }]`.
///
/// A CLR assembly registers .NET code that runs inside the SQL Server process.
/// The governance-bearing primitives are the verb, the permission set
/// (`UNSAFE` = full trust / arbitrary native code; `EXTERNAL_ACCESS` =
/// filesystem / network access), and whether the assembly is loaded from a
/// filesystem path. Which permission is dangerous is the consumer's verdict.
/// The `AUTHORIZATION` owner and binary / path operands are scanned past.
#[derive(Debug, Clone)]
pub struct AstMssqlAssembly {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: AssemblyAction,
    pub permission_set: AssemblyPermissionSet,
    /// The assembly is loaded from a `FROM '<path>'` filesystem source (as
    /// opposed to an inline `0x…` binary).
    pub from_file: bool,
}

/// The CLR-assembly verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblyAction {
    /// `CREATE ASSEMBLY`.
    Create,
    /// `ALTER ASSEMBLY`.
    Alter,
}

/// The `WITH PERMISSION_SET = …` trust level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblyPermissionSet {
    /// `SAFE` — computation only, no external resources.
    Safe,
    /// `EXTERNAL_ACCESS` — filesystem / network / registry / environment.
    ExternalAccess,
    /// `UNSAFE` — full trust; native calls, P/Invoke, arbitrary I/O.
    Unsafe,
    /// No `PERMISSION_SET` clause (SQL Server defaults to `SAFE`).
    Unset,
}

// ============================================================================
// T-SQL module signing (ADD [COUNTER] SIGNATURE)
// ============================================================================

/// T-SQL `ADD [COUNTER] SIGNATURE TO module BY { CERTIFICATE name | ASYMMETRIC
/// KEY name } [WITH PASSWORD = '…']`.
///
/// Signing a module delegates the signer's privileges to it: the signed module
/// executes with the permissions of a login/user derived from the certificate
/// or asymmetric key, regardless of caller. The governance-bearing primitives
/// are whether it is a counter-signature, the signer kind, and whether an
/// inline password unlocks the signer's private key. Which combination is
/// dangerous is the consumer's verdict. The module and each signer are kept as
/// object references; the precomputed-signature operand is scanned past and the
/// password value is recorded as a redaction span.
#[derive(Debug, Clone)]
pub struct AstMssqlAddSignature {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// `ADD COUNTER SIGNATURE` (signs an existing signature) vs `ADD SIGNATURE`.
    pub counter: bool,
    pub signer_kind: SignerKind,
    /// Each `PASSWORD` string literal written, quotes and any `N` included;
    /// one overlapping a placeholder is not recorded.
    pub password_literal_spans: Vec<Span>,
    /// The signed module; absent where the statement is not the full form.
    pub module: Option<AstObjectRef>,
    /// The class word before `::` of `TO class::module`.
    pub module_class: Option<Span>,
    /// Each signer after `BY`, in order.
    pub signers: Vec<AstSigner>,
}

/// One `CERTIFICATE name` or `ASYMMETRIC KEY name` after `BY`.
#[derive(Debug, Clone)]
pub struct AstSigner {
    pub kind: SignerKind,
    pub name: AstObjectRef,
}

/// What signs the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKind {
    /// `BY CERTIFICATE name`.
    Certificate,
    /// `BY ASYMMETRIC KEY name`.
    AsymmetricKey,
}

// ============================================================================
// T-SQL legacy impersonation (SETUSER)
// ============================================================================

/// T-SQL `SETUSER ['username'] [WITH { NORESET | RESET }]`.
///
/// The deprecated, database-scoped equivalent of `EXECUTE AS USER`: switches
/// the security context to another user, or — with no principal — reverts to
/// the original dbo context. Recognition captures the impersonated principal's
/// span when present; downstream it reuses the shared `ImpersonationFacts`
/// carrier (principal kind is always `User`).
#[derive(Debug, Clone)]
pub struct AstMssqlSetuser {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the `'username'` literal. `None` is the revert form
    /// (`SETUSER` with no argument).
    pub principal_span: Option<Span>,
}

// ============================================================================
// T-SQL Service Master Key rotation (ALTER SERVICE MASTER KEY)
// ============================================================================

/// T-SQL `ALTER SERVICE MASTER KEY { [FORCE] REGENERATE | WITH { OLD_ACCOUNT |
/// NEW_ACCOUNT | OLD_PASSWORD | NEW_PASSWORD } = '…' … }`.
///
/// The Service Master Key is the root of the SQL Server encryption hierarchy.
/// The governance-bearing primitives are the operation (re-key vs service-
/// account credential change), whether the regenerate is forced (which discards
/// undecryptable material irreversibly), and whether an inline password is
/// present. Which combination is dangerous is the consumer's verdict. Account-name
/// operands are scanned past; the password value is recorded as a redaction
/// span.
#[derive(Debug, Clone)]
pub struct AstMssqlAlterServiceMasterKey {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub operation: ServiceMasterKeyOperation,
    /// `FORCE REGENERATE` — re-keys even when some material can no longer be
    /// decrypted, discarding it irreversibly.
    pub force: bool,
    /// Each `{ OLD | NEW }_PASSWORD` string literal written, quotes and any
    /// `N` included; one overlapping a placeholder is not recorded.
    pub password_literal_spans: Vec<Span>,
}

/// What an `ALTER SERVICE MASTER KEY` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceMasterKeyOperation {
    /// `[FORCE] REGENERATE` — re-key the encryption root.
    Regenerate,
    /// `WITH { OLD | NEW }_ACCOUNT / _PASSWORD = '…'` — rotate the protecting
    /// service-account credentials.
    AccountChange,
}

// ============================================================================
// MSSQL EXEC / EXECUTE
// ============================================================================

/// T-SQL `EXECUTE AS { LOGIN | USER } = '<principal>' [WITH NO REVERT |
/// WITH COOKIE INTO @var]` — standalone impersonation statement (the
/// `EXECUTE AS` *clause* on procedures is typed separately on the
/// procedure substrate).
#[derive(Debug, Clone)]
pub struct AstMssqlExecuteAs {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering `EXEC[UTE] AS { LOGIN | USER }`.
    pub keyword_span: Span,
    /// Whether the impersonated principal is a server login or a
    /// database user.
    pub principal_kind: AstImpersonationPrincipalKind,
    /// Span of the principal value (string literal or variable).
    pub principal_span: Span,
    /// `WITH NO REVERT` clause present — the context switch cannot be
    /// undone for the rest of the session.
    pub no_revert: bool,
    /// Remaining WITH-clause body (`COOKIE INTO @var`, …), span-only.
    pub trailing_span: Option<Span>,
}

/// Which principal class an `EXECUTE AS` statement impersonates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstImpersonationPrincipalKind {
    /// `EXECUTE AS LOGIN = …` — server-level context switch.
    Login,
    /// `EXECUTE AS USER = …` — database-level context switch.
    User,
}

/// T-SQL audit DDL: `{ CREATE | ALTER | DROP } { SERVER AUDIT
/// [SPECIFICATION] | DATABASE AUDIT SPECIFICATION } <name> …`.
#[derive(Debug, Clone)]
pub struct AstMssqlAuditDdl {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the verb + audit-object keywords.
    pub keyword_span: Span,
    pub action: AstMssqlAuditAction,
    pub scope: AstMssqlAuditScope,
    pub name_span: Span,
    /// `STATE = { ON | OFF }` from the body (`WITH (STATE = ON)` or the
    /// bare ALTER form), when present.
    pub state: Option<AstMssqlAuditState>,
    /// Remaining body (TO FILE …, ADD (…), WHERE …), span-only.
    pub trailing_span: Option<Span>,
    /// The audit a specification's `FOR SERVER AUDIT name` names.
    pub server_audit: Option<AstObjectRef>,
}

/// Verb of an audit DDL statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlAuditAction {
    Create,
    Alter,
    Drop,
}

/// Which audit object the statement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlAuditScope {
    /// `SERVER AUDIT <name>` — the audit destination object.
    ServerAudit,
    /// `SERVER AUDIT SPECIFICATION <name>` — which server-level events
    /// are captured.
    ServerAuditSpecification,
    /// `DATABASE AUDIT SPECIFICATION <name>` — which database-level
    /// events are captured.
    DatabaseAuditSpecification,
}

/// `STATE = { ON | OFF }` on an audit DDL statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlAuditState {
    On,
    Off,
}

/// T-SQL event DDL: `{ CREATE | ALTER } EVENT SESSION <name> ON { SERVER |
/// DATABASE } …` (an Extended Events session) and `CREATE EVENT
/// NOTIFICATION <name> ON { SERVER | DATABASE | QUEUE <queue> } …`.
#[derive(Debug, Clone)]
pub struct AstMssqlEventDdl {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the verb and `EVENT SESSION` / `EVENT NOTIFICATION`.
    pub keyword_span: Span,
    pub kind: AstMssqlEventDdlKind,
    pub name_span: Span,
    pub scope: AstMssqlEventScope,
    /// The clauses after the scope (`ADD EVENT …`, `ADD TARGET …`,
    /// `WITH (…)`, `STATE = …`; `FOR … TO SERVICE …`), span-only.
    pub trailing_span: Option<Span>,
}

/// What a T-SQL event DDL statement does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlEventDdlKind {
    /// `CREATE EVENT SESSION <name>`: a new Extended Events session.
    CreateSession,
    /// `ALTER EVENT SESSION <name>`: its events, targets, options or state.
    AlterSession,
    /// `CREATE EVENT NOTIFICATION <name>`.
    CreateNotification,
}

/// What an event session or notification is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlEventScope {
    /// `ON SERVER`.
    Server,
    /// `ON DATABASE`.
    Database,
    /// `ON QUEUE <queue>` (a notification).
    Queue { name_span: Span },
}

/// T-SQL security-object DDL: `{ CREATE | ALTER | DROP } { MASTER KEY |
/// SYMMETRIC KEY | ASYMMETRIC KEY | CERTIFICATE | [DATABASE SCOPED]
/// CREDENTIAL } [<name>] …`.
#[derive(Debug, Clone)]
pub struct AstMssqlSecurityObjectDdl {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the verb + object keywords.
    pub keyword_span: Span,
    pub action: AstMssqlAuditAction,
    pub object: AstMssqlSecurityObjectKind,
    /// Object name. `None` for `MASTER KEY` and `DATABASE ENCRYPTION KEY` (the
    /// database has one).
    pub name_span: Option<Span>,
    /// `DATABASE SCOPED CREDENTIAL` (vs server-level `CREDENTIAL`).
    pub database_scoped: bool,
    /// Inner content of an `ENCRYPTION/DECRYPTION BY PASSWORD = '<lit>'`
    /// clause, when present.
    pub password_literal: Option<Span>,
    /// Inner content of a `SECRET = '<lit>'` clause, when present.
    pub secret_literal: Option<Span>,
    /// Remaining body, span-only.
    pub trailing_span: Option<Span>,
}

/// Which security object the statement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlSecurityObjectKind {
    /// `MASTER KEY` — the database master key.
    MasterKey,
    /// `DATABASE ENCRYPTION KEY` — the key of the database's transparent
    /// data encryption. Carries no name.
    DatabaseEncryptionKey,
    /// `SYMMETRIC KEY <name>`.
    SymmetricKey,
    /// `ASYMMETRIC KEY <name>`.
    AsymmetricKey,
    /// `CERTIFICATE <name>`.
    Certificate,
    /// `[DATABASE SCOPED] CREDENTIAL <name>` — identity + secret for an
    /// external resource.
    Credential,
}

impl AstMssqlSecurityObjectKind {
    /// Whether a name follows its keywords: a database has one master key and
    /// one encryption key.
    pub(crate) fn is_named(&self) -> bool {
        match self {
            Self::MasterKey | Self::DatabaseEncryptionKey => false,
            Self::SymmetricKey | Self::AsymmetricKey | Self::Certificate | Self::Credential => true,
        }
    }
}

/// MSSQL `EXEC[UTE]` statement — procedure invocation or dynamic SQL execution.
///
/// Three main forms:
///   1. Procedure call: `EXEC[UTE] [schema.]proc_name [@p1 = val1, ...]`
///   2. Return capture: `EXEC[UTE] @ret = [schema.]proc_name [args]`
///   3. Dynamic SQL:    `EXEC[UTE] (string_expression [, value | @var [OUTPUT] ...])
///      [AS { LOGIN | USER } = 'name'] [AT linked_server] [AT DATA_SOURCE name]`
#[derive(Debug, Clone)]
pub struct AstMssqlExec {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the EXEC or EXECUTE keyword/identifier; `None` for a
    /// procedure the first statement of a batch calls by its name alone.
    pub exec_keyword_span: Option<Span>,
    /// Optional return-value variable (e.g., `@ret` in `EXEC @ret = sp_name`)
    pub return_var_span: Option<Span>,
    /// What it runs: the text of the dynamic SQL form, a procedure named as
    /// written, or a procedure a variable's value names.
    pub target: AstExecTarget,
    /// Span covering all arguments (everything after the proc name, up to `;` or end).
    /// For dynamic SQL form, covers the parenthesised expression `('...')`.
    pub args_span: Option<Span>,
    /// T-SQL `EXEC('…') AT <linked_server>` clause: the span of the
    /// linked-server name. `None` when no `AT` clause is present. The
    /// dynamic SQL runs on the remote linked server rather than locally.
    pub at_linked_server_span: Option<Span>,
    /// The dynamic SQL form's `AT DATA_SOURCE <name>`: the span of the
    /// name. The text runs on that external data source.
    pub at_data_source_span: Option<Span>,
    /// The dynamic SQL form's `AS { LOGIN | USER } = 'name'`: the principal
    /// the text runs as.
    pub run_as: Option<AstMssqlExecRunAs>,
    /// Typed argument list. A procedure call's holds the arguments read
    /// up to the first that does not parse; the text from there on is
    /// read as the statement after it. The dynamic SQL form's holds the
    /// expression whose text runs, then each value or `@variable [OUTPUT]`
    /// written after it, bound in order to the text's `?` markers. It is
    /// `Err` where the text inside the parentheses is not that list: that
    /// text, unread. Consumers read it rather than re-tokenizing
    /// `args_span`.
    pub args: Result<Vec<AstCallArg>, UnreadText>,
}

/// What a T-SQL `EXEC` runs ([`AstMssqlExec::target`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstExecTarget {
    /// The text of the dynamic SQL form `EXEC ('…')`.
    Text,
    /// A procedure named as written: its qualified name (`schema.proc` or
    /// `proc`), and its final part alone (`proc` in `db.schema.proc`), which
    /// a bracket-quoted part holding a dot keeps apart.
    Procedure {
        name_span: Span,
        base_name_span: Span,
    },
    /// A procedure the value of a variable names (`EXEC @proc`, `EXEC @rc =
    /// @proc`): the variable.
    Variable { span: Span },
}

impl AstMssqlExec {
    /// The name it calls a procedure by: the procedure's as written, or the
    /// variable naming one, read as a routine of that name; `None` for the
    /// dynamic SQL form.
    pub fn called_name_span(&self) -> Option<Span> {
        match self.target {
            AstExecTarget::Text => None,
            AstExecTarget::Procedure { name_span, .. } => Some(name_span),
            AstExecTarget::Variable { span } => Some(span),
        }
    }

    /// The final part of [`Self::called_name_span`].
    pub fn called_base_name_span(&self) -> Option<Span> {
        match self.target {
            AstExecTarget::Text => None,
            AstExecTarget::Procedure { base_name_span, .. } => Some(base_name_span),
            AstExecTarget::Variable { span } => Some(span),
        }
    }
}

/// The `AS { LOGIN | USER } = 'name'` of T-SQL's dynamic `EXEC (…)`: the
/// principal its text runs as.
#[derive(Debug, Clone, Copy)]
pub struct AstMssqlExecRunAs {
    /// From `AS` through the name.
    pub span: Span,
    pub principal_kind: AstImpersonationPrincipalKind,
    /// The name, a string literal.
    pub principal_span: Span,
}

/// Typed call-site argument. Covers both positional (`@v`,
/// `'literal'`, `@a + @b`) and named-arg (`@p = @v`, `name => @v`)
/// shapes. The expression payload is whatever the parser captured, so a
/// consumer can classify call arguments and `EXECUTE IMMEDIATE` arguments
/// with the same logic.
#[derive(Debug, Clone)]
pub struct AstCallArg {
    pub node_id: crate::ast::NodeId,
    /// Span of the entire argument (name `=` value, or just value).
    pub span: Span,
    /// `Some` only for named-arg syntax (`@p = expr`, `name => expr`).
    /// The identifier span covers the name only; the `=` / `=>`
    /// operator span lives in [`Self::name_op_span`].
    pub name: Option<AstIdentifier>,
    /// Operator span between name and value (`=` or `=>`); paired
    /// with `name` being `Some`.
    pub name_op_span: Option<Span>,
    /// Argument expression.
    pub value: AstExpr,
}

impl AstCallArg {
    /// Whether a word follows the value (`OUTPUT`, `OUT`): the procedure may
    /// write the variable passed. `READONLY`, the other word one takes,
    /// passes a table.
    pub fn is_passed_back(&self) -> bool {
        self.value.span().end < self.span.end
    }
}

/// MSSQL TRY...CATCH error handling block
///
/// Syntax:
/// ```sql
/// BEGIN TRY
///     { sql_statement | statement_block }
/// END TRY
/// BEGIN CATCH
///     [ { sql_statement | statement_block } ]
/// END CATCH [ ; ]
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlTryCatch {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering `BEGIN TRY`
    pub begin_try_span: Span,
    /// Statements inside the TRY block
    pub try_body: Vec<AstStmt>,
    /// Span covering `END TRY`
    pub end_try_span: Span,
    /// Span covering `BEGIN CATCH`
    pub begin_catch_span: Span,
    /// Statements inside the CATCH block
    pub catch_body: Vec<AstStmt>,
    /// Span covering `END CATCH`
    pub end_catch_span: Span,
    /// Optional semicolon after `END CATCH`
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// MSSQL IF...ELSE statement (T-SQL style)
///
/// Unlike Snowflake's `IF...THEN...END IF`, T-SQL uses:
/// ```sql
/// IF condition
///     single_statement | BEGIN...END
/// [ELSE
///     single_statement | BEGIN...END]
/// ```
/// No THEN keyword. No END IF. Each branch is exactly one statement
/// (which may be a BEGIN...END block for multiple statements).
#[derive(Debug, Clone)]
pub struct AstMssqlIf {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the IF keyword
    pub if_span: Span,
    /// Span covering the condition expression
    pub condition_span: Span,
    /// The condition. A trigger's `UPDATE(col)` predicate is an
    /// [`AstExpr::Placeholder`] over its text.
    pub condition: Box<AstExpr>,
    /// Body of the IF branch (single statement, possibly a BEGIN...END block)
    pub then_body: Vec<AstStmt>,
    /// Span covering the ELSE keyword (if present)
    pub else_span: Option<Span>,
    /// Body of the ELSE branch (if present)
    pub else_body: Vec<AstStmt>,
}

/// MSSQL WHILE loop (T-SQL style)
///
/// Unlike Snowflake's `WHILE...DO...END WHILE`, T-SQL uses:
/// ```sql
/// WHILE condition
///     single_statement | BEGIN...END
/// ```
/// No DO keyword. No END WHILE. The body is exactly one statement
/// (usually a BEGIN...END block).
#[derive(Debug, Clone)]
pub struct AstMssqlWhile {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the label written before `WHILE` (`name:`), if any.
    pub label_span: Option<Span>,
    /// Span covering the WHILE keyword
    pub while_span: Span,
    /// Span covering the condition expression
    pub condition_span: Span,
    /// The condition.
    pub condition: Box<AstExpr>,
    /// Body of the WHILE loop (single statement, possibly a BEGIN...END block)
    pub body: Vec<AstStmt>,
}

/// MSSQL PRINT statement — outputs a message string.
///
/// ```sql
/// PRINT 'Hello World'
/// PRINT @variable
/// PRINT 'Count: ' + CAST(@n AS VARCHAR(10))
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlPrint {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// MSSQL THROW statement — raises or re-throws an exception.
///
/// ```sql
/// -- Re-throw inside CATCH block (no arguments)
/// THROW;
///
/// -- Throw with error number, message, state
/// THROW 50000, 'Record not found.', 1;
/// THROW @ErrorNumber, @ErrorMessage, @ErrorState;
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlThrow {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the arguments (number, message, state) if present.
    /// None for the parameterless re-throw form.
    pub args_span: Option<Span>,
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// MSSQL RAISERROR statement — generates an error message.
///
/// ```sql
/// RAISERROR('Error occurred', 16, 1);
/// RAISERROR('Error %s in %d', 16, 1, 'test', 42);
/// RAISERROR('Critical error', 20, 1) WITH LOG;
/// RAISERROR('Fatal error', 20, 1) WITH LOG, NOWAIT, SETERROR;
/// RAISERROR(50001, 16, 1);
/// RAISERROR(@ErrorMsg, 16, 1);
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlRaiserror {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The severity, where its argument is an integer literal.
    pub severity: Option<u8>,
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// MSSQL SET option ON/OFF statement — session-level configuration.
///
/// ```sql
/// SET NOCOUNT ON;
/// SET ANSI_NULLS OFF;
/// SET IDENTITY_INSERT dbo.MyTable ON;
/// SET XACT_ABORT ON;
/// ```
///
/// Unlike Snowflake `SET var = expr`, MSSQL SET options use ON/OFF syntax
/// without an equals sign. IDENTITY_INSERT has a table name between the
/// option name and ON/OFF.
#[derive(Debug, Clone)]
pub struct AstMssqlSetOption {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the option name (e.g., "NOCOUNT", "ANSI_NULLS", "IDENTITY_INSERT")
    pub option_span: Span,
    /// Span covering ON or OFF
    pub value_span: Span,
    /// Typed classification of the option keyword. Parser dispatches
    /// on the option identifier and assigns the typed variant; all
    /// downstream layers consult this enum directly.
    pub option_kind: AstMssqlSetOptionKind,
    /// The table of `SET IDENTITY_INSERT <table> ON|OFF`.
    pub table: Option<crate::ast::AstObjectRef>,
    /// The options a comma list names after the first, each set to the
    /// same value: `XACT_ABORT` in `SET NOCOUNT, XACT_ABORT ON`.
    pub further_kinds: Vec<AstMssqlSetOptionKind>,
    /// Typed classification of the value (ON / OFF / numeric / etc.).
    pub value: AstMssqlSetOptionValue,
    /// For `SET TRANSACTION ISOLATION LEVEL <level>`: the typed level.
    /// `None` for every other SET option.
    pub isolation_level: Option<AstMssqlIsolationLevel>,
    /// Semicolon token (captured for block formatting, not consumed)
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// T-SQL transaction isolation level in `SET TRANSACTION ISOLATION LEVEL <level>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlIsolationLevel {
    ReadUncommitted,
    ReadCommitted,
    RepeatableRead,
    Snapshot,
    Serializable,
}

/// Closed enum classifying a T-SQL `SET <option>` keyword. The parser
/// dispatches on the option identifier and assigns the typed variant;
/// downstream consumers dispatch on this enum directly. Adding new options
/// is additive
/// (semver-minor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlSetOptionKind {
    /// `SET IDENTITY_INSERT <table> ON|OFF` — drives MSSQL-IDENTITY-INSERT-ON.
    IdentityInsert,
    /// `SET NOCOUNT ON|OFF`.
    NoCount,
    /// `SET XACT_ABORT ON|OFF`.
    XactAbort,
    /// `SET ANSI_NULLS ON|OFF`.
    AnsiNulls,
    /// `SET QUOTED_IDENTIFIER ON|OFF`.
    QuotedIdentifier,
    /// `SET ARITHABORT ON|OFF`.
    ArithAbort,
    /// `SET CONCAT_NULL_YIELDS_NULL ON|OFF`.
    ConcatNullYieldsNull,
    /// `SET LOCK_TIMEOUT <ms>`.
    LockTimeout,
    /// `SET DEADLOCK_PRIORITY <value>`.
    DeadlockPriority,
    /// `SET ROWCOUNT <n>`.
    RowCount,
    /// `SET TRANSACTION ISOLATION LEVEL <level>`.
    TransactionIsolationLevel,
    /// Any other documented `SET` option not enumerated above.
    Other,
}

/// Closed enum classifying the value supplied to a `SET` option. T-SQL
/// `SET` admits `ON` / `OFF` for boolean toggles, numeric literals for
/// thresholds (LOCK_TIMEOUT, ROWCOUNT), and identifier values for
/// enums (DEADLOCK_PRIORITY HIGH | LOW, TRANSACTION ISOLATION LEVEL
/// READ COMMITTED, …). `Unparsed` covers parser fallback when the
/// value token sequence didn't match any documented form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlSetOptionValue {
    /// `ON`.
    On,
    /// `OFF`.
    Off,
    /// Numeric literal (e.g., `LOCK_TIMEOUT 30000`).
    NumericLiteral,
    /// Identifier value (e.g., `DEADLOCK_PRIORITY HIGH`).
    Identifier,
    /// No / unrecognized value.
    Unparsed,
}

/// MSSQL WAITFOR statement — delays execution for a specified interval or until a
/// specific time.
///
/// ```sql
/// WAITFOR DELAY '00:00:05';
/// WAITFOR TIME '23:00:00';
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlWaitfor {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the DELAY or TIME keyword.
    pub kind_span: Span,
    /// Span covering the time string literal.
    pub value_span: Span,
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// T-SQL `RECEIVE`, which takes messages from a Service Broker queue
/// ("RECEIVE (Transact-SQL)"):
///
/// ```text
/// [ WAITFOR ( ]
///     RECEIVE [ TOP ( n ) ]
///         <column_specifier> [ ,...n ]
///         FROM <queue>
///         [ INTO table_variable ]
///         [ WHERE {  conversation_handle = conversation_handle
///                  | conversation_group_id = conversation_group_id } ]
/// [ ) ] [ , TIMEOUT timeout ]
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlReceive {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `WAITFOR` of `WAITFOR ( RECEIVE … )`, which waits for a message.
    pub waitfor_span: Option<Span>,
    /// The span of the word `RECEIVE`.
    pub receive_span: Span,
    /// `TOP ( n )`: the most messages it takes.
    pub top: Option<AstTop>,
    /// The column specifiers, read as a select list: `*`, `expression [ [
    /// AS ] column_alias ]`, and `@variable = expression`, which assigns the
    /// variable a value of the message taken.
    pub columns: AstProjection,
    /// The queue.
    pub queue: AstObjectRef,
    /// The node the queue is written at, as the statement removes the
    /// messages it takes: apart from `queue`'s, where it is read.
    pub queue_written: crate::ast::NodeId,
    /// `INTO table_variable`: the table variable the messages go into.
    pub into: Option<AstObjectRef>,
    /// `WHERE …`: the conversation or conversation group of the messages.
    pub where_clause: Option<AstExpr>,
    /// `, TIMEOUT timeout` after `WAITFOR ( … )`: how long it waits.
    pub timeout: Option<AstExpr>,
}

/// MSSQL GOTO statement — unconditional jump to a label.
///
/// ```sql
/// GOTO error_handler;
/// GOTO retry;
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlGoto {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the target label name.
    pub label_span: Span,
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// MSSQL label declaration — target for GOTO.
///
/// ```sql
/// error_handler:
///     PRINT 'An error occurred';
/// retry:
///     SELECT 1;
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlLabel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the label name (without the colon).
    pub label_name_span: Span,
}

/// MSSQL BULK INSERT statement.
///
/// ```sql
/// BULK INSERT dbo.MyTable FROM 'C:\data\file.csv' WITH (FIELDTERMINATOR = ',', ROWTERMINATOR = '\n');
/// ```
#[derive(Debug, Clone)]
pub struct AstMssqlBulkInsert {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the target table name (possibly schema-qualified)
    pub table_span: Span,
    /// Span of the filepath string literal
    pub filepath_span: Span,
    /// Span of the WITH (options) clause, if present (includes WITH keyword and parens)
    pub options_span: Option<Span>,
    /// Semicolon token ID if present
    pub semicolon_token: Option<crate::cst::TokenId>,
}
