// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Public, customer-facing fact base.
//!
//! Every type re-exported from this module is part of the v1
//! contract; field renames after v1 are major-version breaking.
//!
//! Module map:
//! - [`identity`]      — `IdentName`, `TableRef`, `ColumnRef`, `ObjectRef`,
//!   `PrincipalRef`, `ScopeIdentity`, `ObjectKind`, `PrincipalKind`.
//! - [`literal`]       — `LiteralValue`, `IntervalValue`, `DataType` + variants.
//! - [`catalog`]       — `CatalogTag`, `TaintLabel`, `Nullability`, `ColumnLineage`.
//! - [`expr`]          — `Expr` AST and supporting variant payloads.
//! - [`query`]         — `QueryFacts`, `ScopeFacts`, `JoinEvent`, `PredicateEvent`,
//!   `ProjectionEvent`, `AggregateEvent`, `WindowEvent`, etc.
//! - [`ddl`]           — `DdlFacts`, `DdlOptions` and the per-object facts.
//! - [`privilege`]     — `PrivilegeFacts`, `Privilege`, `PrivilegeChangeKind`.
//! - [`policy`]        — `PolicyFacts`, `PolicyVariantFacts` + 8 variant structs.
//! - [`algebra`]       — `AlgebraFacts` + sub-events.
//! - [`diff`]          — `DiffFacts`, `DiffEvent`, `DiffContext`.
//! - [`script_context`]— `ScriptContext`, `EnclosingKind`.
//! - [`statement`]     — `StatementFacts`, `StatementKind`, `RiskLevel`.
//! - [`value`]         — `FactValue`, serialized facts read by path.
//! - [`extract`]       — the plan-to-facts projections and `CatalogCtx`.
//! - [`reasoning`]     — `Reasoning` and the per-plan / per-script handles the
//!   fold consults for semantic analyses.

/// Fixed mask written over credential values in the facts copies that
/// leave the engine on an output surface. Fixed-width, so neither
/// content nor length leaks.
#[doc(hidden)]
pub const MASKED_VALUE: &str = "****";

pub mod add_signature;
pub mod algebra;
pub mod assembly;
pub mod backup;
pub mod catalog;
pub mod category;
pub mod comment;
pub mod dbcc;
pub mod ddl;
pub mod diff;
pub mod expr;
pub mod extract;
pub mod handler;
pub mod identity;
pub mod integration;
pub mod key_backup;
pub mod key_management;
pub mod literal;
pub mod pg_copy;
pub mod pg_default_privileges;
pub mod policy;
pub mod policy_attachment;
pub mod privilege;
pub mod query;
pub mod reasoning;
pub mod restore;
pub mod script_context;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod secrets;
pub mod security_policy;
pub mod service_master_key;
pub mod statement;
pub mod url;
pub mod use_stmt;
pub mod value;

// ─────────────────────────────────────────────────────────────────────
// Top-level re-exports — the customer-API entry surface.
// ─────────────────────────────────────────────────────────────────────

pub use add_signature::{MssqlAddSignatureFacts, SignerKind as AddSignatureSignerKind};
pub use algebra::{
    AlgebraFacts, ContradictionEvent, CrossScopeContradictionEvent, RangeContradictionEvent,
    RedundancyEvent, TautologyEvent, TautologyKind, UpstreamConstraint, UpstreamFactsRef,
};
pub use assembly::{
    AssemblyAction as AssemblyActionFacts, AssemblyPermissionSet, MssqlAssemblyFacts,
};
pub use backup::{BackupDestination, BackupTarget, MssqlBackupFacts};
pub use catalog::{
    CatalogTag, ColumnLineage, LineageHop, LineageHopKind, NonNullableReason, Nullability,
    NullableReason, TaintLabel,
};
pub use category::{category_of_kind, control_flow_of_kind, RuleCategory};
pub use comment::{CommentOnFacts, CommentTargetKind};
pub use dbcc::MssqlDbccFacts;
pub use ddl::{
    ColumnReference, DdlAction, DdlFacts, DdlOptions, FunctionAlterAction, FunctionAlterActionKind,
    FunctionBodyFacts, FunctionBodyStatementKind, FunctionFacts, FunctionPropertiesFacts,
    FunctionPropertyKey, ProcedureAlterAction, ProcedureAlterActionKind, ProcedureBodyFacts,
    ProcedureBodyStatementKind, ProcedureExecuteAsMode, ProcedureFacts, ProcedurePropertiesFacts,
    ProcedurePropertyKey, ReferentialAction, SettingFacts, SettingValueKind, StageDdlFacts,
    StorageCredentialChangeKind, StorageCredentialFacts, StorageCredentialKindFacts,
    StorageCredentialLiteral, StorageCredentialProviderFacts,
    StorageCredentialProviderVariantFacts, TimeTravelClause, TimeTravelPoint, TimeTravelPosition,
    TimeTravelRange,
};
pub use diff::{
    ClauseKind, ConstraintFactArm, ConstraintFactSet, CteFact, DiffContext, DiffEvent, DiffFacts,
    DiffStatementSnapshot, DistinctChange, ExpressionContainment, ExpressionDelta,
    ExpressionDeltaKind, ExpressionPathStep, ExpressionVariant, FieldAccessStep, LimitDirection,
    OpaqueDiffReason, OutputColumnFact, QueryBlock, QueryBlockKind, ScriptShape, SelectScope,
    SubqueryShape, UnaryOperator, WriteBoundedness,
};
pub use expr::{
    BinaryOp, BinaryOpExpr, CaseBranch, CaseExpr, CastExpr, CastKind, CollectionExpr,
    CollectionKind, Expr, FieldAccessExpr, FuncCallExpr, InListExpr, IndexAccessExpr,
    NamedArgument, OpaqueExpr, OpaqueExprReason, OuterColumnRef, ParameterKind, ParameterRef,
    SliceAccessExpr, StarExpr, StarRename, StarReplacement, SubqueryExpr, SubqueryKind, UnaryOp,
    UnaryOpExpr, WindowExpr, WindowFunctionName,
};
pub use extract::CatalogCtx;
pub use identity::{
    IdentName, ObjectKind, ObjectRef, PrincipalKind, PrincipalRef, ScopeIdentity, TableRef,
};
pub use integration::{
    ApiIntegrationVariantFacts, CatalogIntegrationVariantFacts,
    ExternalAccessIntegrationVariantFacts, IntegrationFacts, IntegrationKind,
    IntegrationVariantFacts, StorageIntegrationVariantFacts,
};
pub use key_backup::{
    BackupKeyObject as KeyBackupObjectFacts, KeyBackupAction as KeyBackupActionFacts,
    MssqlKeyBackupFacts,
};
pub use key_management::{
    KeyManagementAction, KeyManagementKind, MssqlKeyManagementFacts, PasswordLiteral,
};
pub use literal::{DataType, DataTypeField, DataTypeKind, IntervalValue, LiteralValue};
pub use pg_copy::{PgCopyDirection, PgCopyFacts, PgCopyTargetKind};
pub use pg_default_privileges::{
    DefaultPrivilegesAction as DefaultPrivilegesActionFacts,
    PgDefaultPrivObjectClass as PgDefaultPrivObjectClassFacts, PgDefaultPrivilegesFacts,
};
pub use policy::{
    AggregationPolicyFacts, AuthMethod, AuthenticationPolicyFacts, ClientType, IpListEntry,
    MaskingPolicyFacts, MfaEnrollmentLevel, NetworkPolicyFacts, PasswordPolicyComplexityClass,
    PasswordPolicyFacts, PasswordPolicyField, PolicyArgument, PolicyBodyOpaqueReason,
    PolicyBodySemantics, PolicyCommentChange, PolicyFacts, PolicyKind, PolicyVariantFacts,
    ProjectionPolicyFacts, RowAccessPolicyFacts, SessionPolicyFacts, SessionPolicyField,
};
pub use policy_attachment::{
    PolicyAttachmentFacts, PolicyAttachmentPrincipalKind, PolicyAttachmentTargetKind,
    PolicyAttachmentVerb,
};
pub use privilege::{Privilege, PrivilegeChangeKind, PrivilegeFacts};
pub use query::{
    AfterMatchSkipKind, AggregateEvent, AggregateFunction, ChangesInformation, ChangesRead,
    ColumnConstraintAnomaly, ColumnConstraintEvent, ConnectionStringEntry, CteCycleEvent,
    CteSearchEvent, CteSearchOrder, DroppedObjectKind, FkRelationshipStatus, FunctionOrigin,
    GroupingEvent, GroupingKind, JoinColumnPair, JoinEvent, JoinHintKind, JoinKind,
    JoinPredicateEvent, JoinSideFact, JoinSource, LimitEvent, MatchRecognizeEvent, NearestBy,
    NearestEvent, NullsOrdering, OrTautologyEvent, OrderByEvent, OrderDirection, PivotAggregate,
    PivotEvent, PredicateEvent, ProjectionEvent, ProjectionKind, QueryFacts, RangeBoundFact,
    ReadOptionFact, RowsPerMatchKind, SampleMethod, SampleRead, SampleUnit, ScopeFacts, ScopeKind,
    SemanticMember, SemanticRead, SetOpEvent, SetOpKind, StaleColumnReference, StaleTableReference,
    StaleTableState, StarProjectionEvent, SubqueryPosition, SubqueryRef, TableAccessKind,
    TableEvent, TableFunctionEvent, TypeCompatibility, UnpivotEvent, WindowEvent, WindowFrame,
    WindowFrameBound, WindowFrameExclusion, WindowFrameKind,
};
pub use restore::{MssqlRestoreFacts, RestoreSource, RestoreTarget};
pub use script_context::{
    CallReading, ControlFlowKind, DbtModelContext, EarlierDdl, EnclosingKind, RoutineCallFacts,
    RoutineDefinition, ScriptContext, SessionContextFacts,
};
pub use security_policy::{
    MssqlSecurityPolicyFacts, PolicyState as SecurityPolicyState,
    SecurityPolicyAction as SecurityPolicyActionFacts,
};
pub use service_master_key::{
    MssqlServiceMasterKeyFacts, ServiceMasterKeyOperation as ServiceMasterKeyOperationFacts,
};
pub use statement::{LocationAccess, NamedLocation, RiskLevel, StatementFacts, StatementKind};
pub use url::UrlFacts;
pub use use_stmt::{UseFacts, UseStatementKind, UseTargetFacts};
pub use value::FactValue;
