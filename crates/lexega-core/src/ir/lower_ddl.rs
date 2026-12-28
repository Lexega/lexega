// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! AST → [`DdlPlan`] lowering for non-query statements.
//!
//! [`lower_ddl_stmt`] inspects every [`AstStmt`] variant and either
//! returns `None` (for query-bearing arms — those lower to
//! [`super::plan::RelPlan`] via [`super::lower::lower_query`]) or a
//! populated [`DdlPlan`] capturing the abstract verb ([`DdlAction`]),
//! the acted-upon object kind
//! ([`crate::facts::identity::ObjectKind`]), the named
//! target (when the AST exposes a name span), and the inner body
//! plans (for body-bearing variants like
//! `BEGIN .. END` / `CREATE PROCEDURE` / `IF` / `WHILE` / etc.).
//!
//! # Body recursion
//!
//! Body-bearing variants populate [`DdlPlan::body`] by recursing
//! into each inner [`AstStmt`] via [`super::lower_dispatch::lower_stmt`].
//! The lowering context (`&IrLowerInputs`) is threaded through so
//! nested bodies see the same catalog / session / strict-mode
//! configuration as the outer statement. Recursion is unbounded
//! at this layer — pathological inputs are bounded upstream by the
//! parser's depth limits and the IR lowerer's own recovery paths.
//!
//! # No catch-all arms
//!
//! No `_ =>` arms are permitted on [`AstStmt`].
//! Every variant is enumerated explicitly so adding a new AST
//! statement type forces a deliberate decision about its DDL
//! lowering.

use super::ddl_plan::CreateDisposition;
use std::rc::Rc;

use crate::ast;
use crate::ast::types::{AstQuery, AstStmt};
use crate::context::node_metadata::IdentKey;
use crate::facts::identity::ObjectKind;
use crate::ir::normalize::NameKind;
use crate::ir::normalize_identifier_as;
use crate::lexer::Span;

use super::ddl_plan::{
    ColumnPlacement, DdlAction, DdlOptions, DdlPlan, DdlSchemaMutation, DdlTarget,
    IrTriggerDefinition, IrTriggerOn, IrTypeDefinition,
};
use super::lower_inputs::{IrLowerInputs, LoweredStatement};
use super::statement_plan::StatementPlan;

/// Lower a non-query [`AstStmt`] to a [`DdlPlan`].
///
/// Returns `None` for query-bearing statements (`SELECT` / `INSERT`
/// / `UPDATE` / `DELETE` / `MERGE` / `EXPLAIN` / set-operations /
/// `VALUES`), which lower to a [`super::plan::RelPlan`] instead.
/// Returns `None` for opaque/error/jinja placeholder arms that
/// carry no DDL semantics.
///
/// `inputs` is the lowering context bundle (source / catalog /
/// session / strict-mode / func-catalog / model-catalog). It's
/// required for body-bearing variants whose inner statements lower
/// recursively via [`super::lower_dispatch::lower_stmt`]; non-body
/// variants ignore everything but `inputs.source`.
///
/// The target names its object with each part as written, quotes and
/// case kept; a name is compared through the identifiers that fold it
/// (`IdentKey`, `TableKey`), which keep a quoted part's case where the
/// dialect makes it count.
pub fn lower_ddl_stmt(stmt: &AstStmt, inputs: &IrLowerInputs) -> Option<DdlPlan> {
    lower_ddl_plan(stmt, inputs)
}

/// Whether `plan` drops, replaces, renames or swaps a schema or a
/// database, and with it the relations it holds.
#[doc(hidden)]
pub fn changes_a_namespace(plan: &DdlPlan) -> bool {
    if namespace_kind(plan.object_kind).is_none() {
        return false;
    }
    match plan.action {
        DdlAction::Drop => true,
        DdlAction::Create => plan.options.disposition.or_replace(),
        DdlAction::Alter | DdlAction::Rename => plan
            .schema_mutations
            .iter()
            .any(DdlSchemaMutation::gives_another_name),
        DdlAction::BulkLoad
        | DdlAction::Export
        | DdlAction::Truncate
        | DdlAction::Comment
        | DdlAction::Refresh
        | DdlAction::Grant
        | DdlAction::Revoke
        | DdlAction::Execute
        | DdlAction::Configure
        | DdlAction::Inspect
        | DdlAction::Maintenance
        | DdlAction::Lock
        | DdlAction::ControlFlow
        | DdlAction::Transaction
        | DdlAction::Backup
        | DdlAction::Restore => false,
    }
}

/// An object relations are held in ([`namespace_kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamespaceKind {
    Schema,
    Database,
    /// Databricks' `CREATE CATALOG`.
    Catalog,
}

/// Whether an object of `kind` holds relations by name: a schema, or a
/// database or a catalog, which holds schemas.
pub(crate) fn namespace_kind(kind: ObjectKind) -> Option<NamespaceKind> {
    match kind {
        ObjectKind::Schema => Some(NamespaceKind::Schema),
        ObjectKind::Database => Some(NamespaceKind::Database),
        ObjectKind::Catalog => Some(NamespaceKind::Catalog),
        ObjectKind::Table
        | ObjectKind::View
        | ObjectKind::MaterializedView
        | ObjectKind::DynamicTable
        | ObjectKind::ExternalTable
        | ObjectKind::Tag
        | ObjectKind::Procedure
        | ObjectKind::Function
        | ObjectKind::Routine
        | ObjectKind::Trigger
        | ObjectKind::Stage
        | ObjectKind::StoragePath
        | ObjectKind::FileFormat
        | ObjectKind::Pipe
        | ObjectKind::Flow
        | ObjectKind::Stream
        | ObjectKind::ApiIntegration
        | ObjectKind::StorageIntegration
        | ObjectKind::ExternalAccessIntegration
        | ObjectKind::NotificationIntegration
        | ObjectKind::SecurityIntegration
        | ObjectKind::CatalogIntegration
        | ObjectKind::Warehouse
        | ObjectKind::Task
        | ObjectKind::Alert
        | ObjectKind::NetworkRule
        | ObjectKind::ResourceMonitor
        | ObjectKind::Secret
        | ObjectKind::Sequence
        | ObjectKind::Role
        | ObjectKind::User
        | ObjectKind::Share
        | ObjectKind::Recipient
        | ObjectKind::Provider
        | ObjectKind::AccessPolicy
        | ObjectKind::Account
        | ObjectKind::Session
        | ObjectKind::MaskingPolicy
        | ObjectKind::RowAccessPolicy
        | ObjectKind::NetworkPolicy
        | ObjectKind::SessionPolicy
        | ObjectKind::PasswordPolicy
        | ObjectKind::AggregationPolicy
        | ObjectKind::ProjectionPolicy
        | ObjectKind::JoinPolicy
        | ObjectKind::DataMetricFunction
        | ObjectKind::ReplicationGroup
        | ObjectKind::AuthenticationPolicy
        | ObjectKind::PgExtension
        | ObjectKind::PgDomain
        | ObjectKind::PgType
        | ObjectKind::PgPublication
        | ObjectKind::PgSubscription
        | ObjectKind::PgRule
        | ObjectKind::BqModel
        | ObjectKind::Volume
        | ObjectKind::ExternalLocation
        | ObjectKind::StorageCredential
        | ObjectKind::ServiceCredential
        | ObjectKind::Metastore
        | ObjectKind::AnyFile
        | ObjectKind::AnonymousFunction
        | ObjectKind::Datashare
        | ObjectKind::Index
        | ObjectKind::Statistics
        | ObjectKind::Group
        | ObjectKind::ExternalSchema
        | ObjectKind::FailoverGroup
        | ObjectKind::Synonym
        | ObjectKind::Listing
        | ObjectKind::Notebook
        | ObjectKind::Workspace
        | ObjectKind::Agent
        | ObjectKind::CortexExtension
        | ObjectKind::CortexSearchService
        | ObjectKind::Dataset
        | ObjectKind::DbtProject
        | ObjectKind::DcmProject
        | ObjectKind::Experiment
        | ObjectKind::Gateway
        | ObjectKind::GitRepository
        | ObjectKind::ImageRepository
        | ObjectKind::MaintenancePolicy
        | ObjectKind::McpServer
        | ObjectKind::ExternalMcpServer
        | ObjectKind::Model
        | ObjectKind::ModelMonitor
        | ObjectKind::PackagesPolicy
        | ObjectKind::PrivacyPolicy
        | ObjectKind::RestrictedSessionScope
        | ObjectKind::Snapshot
        | ObjectKind::ClassInstance
        | ObjectKind::SnapshotPolicy
        | ObjectKind::SnapshotSet
        | ObjectKind::StorageLifecyclePolicy
        | ObjectKind::ApplicationService
        | ObjectKind::ArtifactRepository
        | ObjectKind::Contact
        | ObjectKind::OrganizationProfile
        | ObjectKind::Application
        | ObjectKind::ApplicationPackage
        | ObjectKind::ComputePool
        | ObjectKind::ExternalVolume
        | ObjectKind::Connection
        | ObjectKind::Service
        | ObjectKind::Streamlit
        | ObjectKind::SemanticView
        | ObjectKind::Integration
        | ObjectKind::Generic => None,
    }
}

/// The kind of object a `DESCRIBE` of `kind` describes; `Generic` where no
/// public kind names it.
fn described_object_kind(kind: &crate::ast::AstDescribeKind) -> ObjectKind {
    described_object(kind).0
}

/// The kind of table a `DESCRIBE` of `kind` names (`DESCRIBE ICEBERG
/// TABLE`), where it names one.
pub(crate) fn described_table_variant(
    kind: &crate::ast::AstDescribeKind,
) -> Option<crate::facts::ddl::CreateTableKind> {
    described_object(kind).1
}

/// What a `DESCRIBE` of `kind` describes: the object's kind, and the kind
/// of table it names.
fn described_object(
    kind: &crate::ast::AstDescribeKind,
) -> (ObjectKind, Option<crate::facts::ddl::CreateTableKind>) {
    use crate::ast::AstDescribeKind as D;
    match kind {
        D::Object(kind) => (
            ObjectKind::from(kind),
            crate::facts::extract::table_variant(kind),
        ),
        // With no kind word, `DESCRIBE t` describes a table (Databricks'
        // `DESCRIBE [TABLE]`, MySQL's `DESCRIBE tbl_name`).
        D::Detail | D::SearchOptimization | D::Other => (ObjectKind::Table, None),
        D::Result | D::Transaction | D::Query => (ObjectKind::Generic, None),
    }
}

fn lower_ddl_plan(stmt: &AstStmt, inputs: &IrLowerInputs) -> Option<DdlPlan> {
    let source = inputs.source;
    match stmt {
        // ---- Query-bearing — lower via lower_query, not here. ----
        AstStmt::Query(AstQuery::Select(_))
        | AstStmt::Perform(_)
        | AstStmt::MssqlReceive(_)
        | AstStmt::Query(AstQuery::Set(_))
        | AstStmt::Query(AstQuery::Values(_))
        | AstStmt::Query(AstQuery::Pipe(_))
        | AstStmt::Insert(_)
        // A load is the insert of what it reads.
        | AstStmt::CopyIntoTable { .. }
        | AstStmt::ReplaceInto(_)
        | AstStmt::MultiInsert(_)
        | AstStmt::Update(_)
        | AstStmt::Delete(_)
        | AstStmt::Merge(_)
        | AstStmt::Explain(_)
        | AstStmt::PsqlGexec(_) => None,

        // ---- Opaque / Error / Jinja / batch separator — no DDL. ----
        AstStmt::OpaqueContent { .. }
        | AstStmt::ClauseFragment { .. }
        | AstStmt::JinjaPlaceholder { .. }
        | AstStmt::JinjaConditionalStmt(_)
        | AstStmt::Error { .. }
        | AstStmt::GoBatchSeparator { .. }
        | AstStmt::SqlcmdCommand { .. } => None,

        // ---- CREATE — Snowflake/core ----
        // A table over a path: its files are there.
        AstStmt::CreateTable(s) => Some(DdlPlan {
            locations: s
                .location
                .map(|span| (span, crate::facts::LocationAccess::Written))
                .into_iter()
                .collect(),
            ..plan(
                DdlAction::Create,
                ObjectKind::Table,
                target_from_name(&s.name, source),
                DdlOptions {
                    disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                    temporary: s
                        .persistence
                        .is_some_and(crate::ast::AstTablePersistence::is_temporary),
                    transient: s
                        .persistence
                        .is_some_and(crate::ast::AstTablePersistence::is_transient),
                    copy_grants: s.copy_grants_span.is_some(),
                    copy_tags: s.copy_tags_span.is_some() || s.copies.contains(&crate::ast::AstCopiedMetadata::Tags),
                    copy_comments: s.copies.contains(&crate::ast::AstCopiedMetadata::Comments),
                    private: s.private_span.is_some(),
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            )
        }),
        // A view over a data source's files, at its `OPTIONS (path …)`; a
        // materialized view written at its `LOCATION '…'`.
        AstStmt::CreateView(s) => Some(DdlPlan {
            locations: s
                .source
                .as_deref()
                .and_then(|data| {
                    crate::ir::span_extract::property_value_span(&data.options, "path", source)
                })
                .into_iter()
                .chain(s.location)
                .map(|span| (span, crate::facts::LocationAccess::Written))
                .collect(),
            ..plan(
                DdlAction::Create,
                ObjectKind::View,
                target_from_name(&s.name, source),
                DdlOptions {
                    disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                    temporary: s.temp_kind_span.is_some(),
                    volatile: s.volatile_span.is_some(),
                    recursive: s.recursive_span.is_some(),
                    copy_grants: s.copy_grants_span.is_some(),
                    copy_tags: s.copies.contains(&crate::ast::AstCopiedMetadata::Tags),
                    copy_comments: s.copies.contains(&crate::ast::AstCopiedMetadata::Comments),
                    private: s.private_span.is_some(),
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            )
        }),
        AstStmt::CreateDynamicTable(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::DynamicTable,
            target_from_name(&s.name, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                transient: s.transient_span.is_some(),
                copy_grants: s.copy_grants_span.is_some(),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateTask(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Task,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateStage(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Stage,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateRowAccessPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::RowAccessPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateMaskingPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::MaskingPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateNetworkPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::NetworkPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateSessionPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::SessionPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateAuthenticationPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::AuthenticationPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateApiIntegration(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ApiIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateNotificationIntegration(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::NotificationIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreatePasswordPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::PasswordPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateAggregationPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::AggregationPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateProjectionPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ProjectionPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateJoinPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::JoinPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateStorageIntegration(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::StorageIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateExternalAccessIntegration(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ExternalAccessIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateWarehouse(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Warehouse,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreatePipe(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Pipe,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateStream(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Stream,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateDatabase(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Database,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateSchema(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Schema,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateExternalTable(s) => {
            // The options and storage clauses of an external table in any
            // dialect, harvested into `bq_options`; `None` where it writes
            // none of them.
            let mut credential_spans: Vec<Span> = Vec::new();
            if let Some(sp) = s.options_span {
                credential_spans.push(sp);
            }
            if let Some(sp) = s.connection_span {
                credential_spans.push(sp);
            }
            // The LOCATION literal (Redshift Spectrum, Databricks) and the
            // IAM_ROLE arn, for the external-storage and leak rules.
            if let Some(sp) = s.location_span {
                credential_spans.push(sp);
            }
            if let Some(sp) = s.redshift_iam_role_span {
                credential_spans.push(sp);
            }
            if let Some(sp) = s.stored_as_span {
                credential_spans.push(sp);
            }
            // T-SQL / PolyBase: harvest the WITH(...) bag so a hardcoded
            // LOCATION / REJECTED_ROW_LOCATION literal composes with the
            // credential / cloud-scheme rules.
            if let Some(sp) = s.tsql_with_options_span {
                credential_spans.push(sp);
            }
            let mut bq_options = if credential_spans.is_empty() {
                None
            } else {
                Some(extract_bq_options_from_spans(
                    &credential_spans,
                    source,
                    inputs.placeholder_spans,
                ))
            };
            // Lift the DATA_SOURCE binding (an identifier value the string-literal
            // harvest skips) as a keyed option so the PolyBase federated-access
            // rule can match `key.normalized: DATA_SOURCE`.
            if let Some(sp) = s.data_source_span {
                if let Some(name) = source_slice(source, sp) {
                    let value_literal = name
                        .trim()
                        .trim_matches(|c| c == '"' || c == '[' || c == ']' || c == '`')
                        .to_string();
                    if !value_literal.is_empty() {
                        bq_options
                            .get_or_insert_with(Default::default)
                            .options
                            .push(crate::ir::ddl_plan::IrBqOptionPair {
                                key_raw: "DATA_SOURCE".to_string(),
                                value_literal,
                                value_span: sp,
                            });
                    }
                }
            }
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::Create,
                object_kind: ObjectKind::ExternalTable,
                target: target_from(s.table_name_span, source),
                body: Vec::new(),
                options: DdlOptions {
                    disposition: CreateDisposition::of(
                        s.or_clause,
                        s.if_not_exists_span.is_some(),
                    ),
                    copy_grants: s.copy_grants_span.is_some(),
                    ..DdlOptions::default()
                },
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: None,
                bq_export_data: None,
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }

        AstStmt::CreateExternalSchema(s) => {
            // Redshift Spectrum / federated: route the IAM_ROLE arn + URI /
            // DATABASE literals through the bq_options harvest so credential /
            // external-storage rules compose without a new carrier.
            let mut credential_spans: Vec<Span> = Vec::new();
            if let Some(sp) = s.iam_role_span {
                credential_spans.push(sp);
            }
            if let Some(sp) = s.database_literal_span {
                credential_spans.push(sp);
            }
            if let Some(sp) = s.uri_span {
                credential_spans.push(sp);
            }
            let bq_options = if credential_spans.is_empty() {
                None
            } else {
                Some(extract_bq_options_from_spans(
                    &credential_spans,
                    source,
                    inputs.placeholder_spans,
                ))
            };
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::Create,
                object_kind: ObjectKind::ExternalSchema,
                target: target_from(s.name_span, source),
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: None,
                bq_export_data: None,
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }

        // ---- ALTER — Snowflake/core ----
        AstStmt::AlterRowAccessPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::RowAccessPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterMaskingPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::MaskingPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterNetworkPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::NetworkPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterSessionPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::SessionPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterAuthenticationPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::AuthenticationPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterUser(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            target_from(s.user_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterAccount(s) => {
            let surface = match s.action.kind {
                ast::AstAlterAccountActionKind::SetAuthenticationPolicy { .. }
                | ast::AstAlterAccountActionKind::UnsetAuthenticationPolicy { .. } => {
                    ObjectKind::Generic
                }
                ast::AstAlterAccountActionKind::SetPolicy { .. }
                | ast::AstAlterAccountActionKind::Set { .. }
                | ast::AstAlterAccountActionKind::Unset { .. }
                | ast::AstAlterAccountActionKind::RenameTo { .. }
                | ast::AstAlterAccountActionKind::DropOldUrl { .. } => ObjectKind::Account,
            };
            Some(simple(
                DdlAction::Alter,
                surface,
                s.account_name
                    .as_ref()
                    .and_then(|name| target_from_name(name, source)),
                s.node_id,
                s.span,
            ))
        }
        AstStmt::AlterApiIntegration(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ApiIntegration,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterNotificationIntegration(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::NotificationIntegration,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterPasswordPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::PasswordPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterAggregationPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::AggregationPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterProjectionPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ProjectionPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterJoinPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::JoinPolicy,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterStorageIntegration(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::StorageIntegration,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateShare(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Share,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterShare(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Share,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        // Redshift datashare — the dedicated DatasharePlan path in lib.rs
        // intercepts these before the generic DdlPlan path. These arms keep
        // lower_ddl_stmt exhaustive and provide a sane fallback for any other
        // consumer of lower_ddl_stmt (no typed datashare facts on this path).
        AstStmt::CreateDatashare(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Datashare,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterDatashare(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Datashare,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateSecurityIntegration(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::SecurityIntegration,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterSecurityIntegration(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::SecurityIntegration,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateMcpServer(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::McpServer,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateExternalMcpServer(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::ExternalMcpServer,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateCatalogIntegration(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::CatalogIntegration,
            target_from(s.name_span, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterCatalogIntegration(s) => Some(plan(
            DdlAction::Alter,
            ObjectKind::CatalogIntegration,
            target_from(s.name_span, source),
            DdlOptions {
                if_exists: s.if_exists_span.is_some(),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterReplicationGroup(s) => Some(DdlPlan {
            renamed_to: replication_group_renamed_to(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::ReplicationGroup,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::AlterFailoverGroup(s) => Some(DdlPlan {
            renamed_to: replication_group_renamed_to(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::FailoverGroup,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::AlterExternalAccessIntegration(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ExternalAccessIntegration,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterTable(s) => Some(DdlPlan {
            instance_of: None,
            action: DdlAction::Alter,
            object_kind: match s.table_kind {
                crate::ast::AstAlteredTable::Table | crate::ast::AstAlteredTable::Streaming | crate::ast::AstAlteredTable::Iceberg | crate::ast::AstAlteredTable::Interactive => {
                    ObjectKind::Table
                }
                crate::ast::AstAlteredTable::External => ObjectKind::ExternalTable,
            },
            target: target_from_name(&s.name, source),
            body: Vec::new(),
            options: DdlOptions::default(),
            node_id: s.node_id,
            span: s.span,
            renamed_to: None,
            schema_mutations: collect_alter_table_schema_mutations(s, source),
            mssql_set_option: None,
            mssql_principal_source: None,
            principal_options: None,
            domain: None,
            type_definition: None,
            pg_index: None,
            pg_trigger: None,
            pg_trigger_state: None,
            statistics: None,
            trigger_definition: None,
            drop_trigger: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            show: None,
            synonym: None,
            truncated: Vec::new(),
            // Where the table's files move to.
            locations: s
                .actions
                .iter()
                .flat_map(|action| table_location_set(&action.kind))
                .map(|span| (*span, crate::facts::LocationAccess::Written))
                .collect(),
        }),
        // MySQL RENAME TABLE a TO b [, c TO d]: one plan, one RenameTo
        // mutation per pair. Each mutation carries its own pair source so
        // multi-pair renames don't attribute pairs 2+ to the plan target.
        AstStmt::MysqlRenameTable(s) => Some(DdlPlan {
            instance_of: None,
            action: DdlAction::Rename,
            object_kind: ObjectKind::Table,
            target: s
                .pairs
                .first()
                .and_then(|p| target_from(p.from_name_span, source)),
            body: Vec::new(),
            options: DdlOptions::default(),
            node_id: s.node_id,
            span: s.span,
            renamed_to: None,
            schema_mutations: s
                .pairs
                .iter()
                .filter_map(|p| {
                    Some(DdlSchemaMutation::RenameTo {
                        new_target: target_from(p.to_name_span, source)?,
                        source: target_from(p.from_name_span, source),
                    })
                })
                .collect(),
            mssql_set_option: None,
            mssql_principal_source: None,
            principal_options: None,
            domain: None,
            type_definition: None,
            pg_index: None,
            pg_trigger: None,
            pg_trigger_state: None,
            statistics: None,
            trigger_definition: None,
            drop_trigger: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            show: None,
            synonym: None,
            truncated: Vec::new(),
            locations: Vec::new(),
        }),
        AstStmt::AlterView(s) => Some(DdlPlan {
            renamed_to: alter_view_renamed_to(&s.action.kind, source),
            schema_mutations: alter_view_schema_mutations(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::View,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::AlterMaterializedView(s) => Some(DdlPlan {
            renamed_to: alter_materialized_view_renamed_to(&s.action.kind, source),
            schema_mutations: alter_materialized_view_schema_mutations(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::MaterializedView,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::AlterDynamicTable(s) => Some(DdlPlan {
            renamed_to: None,
            schema_mutations: alter_dynamic_table_schema_mutations(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::DynamicTable,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::AlterFunction(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Function,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterProcedure(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Procedure,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterStage(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Stage,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterTask(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Task,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterWarehouse(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Warehouse,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterPipe(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Pipe,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterStream(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Stream,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterDatabase(s) => Some(DdlPlan {
            renamed_to: None,
            schema_mutations: alter_database_schema_mutations(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::Database,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::AlterSchema(s) => Some(DdlPlan {
            renamed_to: None,
            schema_mutations: alter_schema_schema_mutations(&s.action.kind, source),
            ..simple(
                DdlAction::Alter,
                ObjectKind::Schema,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            )
        }),

        // ---- DROP — Snowflake/core ----
        AstStmt::Drop(s) => {
            // `cascade_restrict_span` covers a single keyword; classify
            // it by reading the source slice. Mirrors the DropTrigger
            // arm below and the per-family lowerings in
            // `table_plan.rs` / `dynamic_table_plan.rs`.
            let cascade = matches!(
                s.cascade_restrict_span,
                Some(span) if drop_keyword_matches(source, span, "CASCADE")
            );
            let restrict = matches!(
                s.cascade_restrict_span,
                Some(span) if drop_keyword_matches(source, span, "RESTRICT")
            );
            let mut dropped = plan(
                DdlAction::Drop,
                ObjectKind::from(&s.object_kind),
                s.target_name
                    .as_ref()
                    .and_then(|name| target_from_name(name, source)),
                DdlOptions {
                    if_exists: s.if_exists_span.is_some(),
                    temporary: s.temporary,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            );
            if s.object_kind == crate::ast::AstObjectKind::ClassInstance {
                dropped.instance_of = s
                    .object_type_span
                    .and_then(|class| target_from(class, source));
            }
            Some(dropped)
        }
        AstStmt::DropRowAccessPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::RowAccessPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropAllRowAccessPolicies(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::RowAccessPolicy,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropMaskingPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::MaskingPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropNetworkPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::NetworkPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropSessionPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::SessionPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropAuthenticationPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::AuthenticationPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropApiIntegration(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::ApiIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropNotificationIntegration(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::NotificationIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropPasswordPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::PasswordPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropAggregationPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::AggregationPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropProjectionPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::ProjectionPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropJoinPolicy(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::JoinPolicy,
            target_from(s.policy_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropStorageIntegration(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::StorageIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropExternalAccessIntegration(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::ExternalAccessIntegration,
            target_from(s.integration_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropTask(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Task,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropWarehouse(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Warehouse,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropPipe(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Pipe,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropStream(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Stream,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropDatabase(s) => Some(plan(
            DdlAction::Drop,
            ObjectKind::Database,
            target_from(s.name_span, source),
            DdlOptions {
                if_exists: s.if_exists_span.is_some(),
                cascade: written_mode(s.cascade).cascade,
                restrict: written_mode(s.cascade).restrict,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::DropSchema(s) => Some(plan(
            DdlAction::Drop,
            ObjectKind::Schema,
            target_from(s.name_span, source),
            DdlOptions {
                if_exists: s.if_exists_span.is_some(),
                cascade: written_mode(s.cascade).cascade,
                restrict: written_mode(s.cascade).restrict,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),

        // ---- UNDROP — restore-after-drop, modeled as Create. ----
        AstStmt::UndropDatabase(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Database,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::UndropSchema(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Schema,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::UndropTable(s) => Some(simple(
            DdlAction::Create,
            match s.object {
                crate::ast::AstUndropObject::Table => ObjectKind::Table,
                crate::ast::AstUndropObject::MaterializedView => ObjectKind::MaterializedView,
                crate::ast::AstUndropObject::Volume => ObjectKind::Volume,
            },
            match s.target {
                crate::ast::AstUndropTarget::Name(name) => target_from(name, source),
                crate::ast::AstUndropTarget::Id(_) => None,
            },
            s.node_id,
            s.span,
        )),
        AstStmt::UndropType(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::PgType,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- TAG (Snowflake object tagging) ----
        AstStmt::CreateTag(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Tag,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterTag(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Tag,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateFileFormat(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::FileFormat,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterFileFormat(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::FileFormat,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::UndropTag(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Tag,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- SECRET (Snowflake credential objects) ----
        AstStmt::CreateSecret(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Secret,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterSecret(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Secret,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- NETWORK RULE (Snowflake network egress/ingress primitives) ----
        AstStmt::CreateNetworkRule(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::NetworkRule,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterNetworkRule(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::NetworkRule,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- RESOURCE MONITOR (Snowflake compute cost-governance) ----
        AstStmt::CreateResourceMonitor(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ResourceMonitor,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterResourceMonitor(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ResourceMonitor,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- COMPUTE POOL (Snowpark Container Services capacity) ----
        AstStmt::CreateComputePool(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ComputePool,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterComputePool(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ComputePool,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- GIT REPOSITORY (Snowflake external code source) ----
        AstStmt::CreateGitRepository(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::GitRepository,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterGitRepository(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::GitRepository,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- EXTERNAL FUNCTION (Snowflake — HTTPS-egress UDF) ----
        // Top-level recognition is intercepted at the statement dispatch; this
        // fallback covers the statement when reached through body lowering.
        AstStmt::CreateExternalFunction(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Function,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- IMAGE REPOSITORY (Snowflake SPCS container-image registry) ----
        AstStmt::CreateImageRepository(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ImageRepository,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterImageRepository(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ImageRepository,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- STREAMLIT (Snowflake Python-app object) ----
        AstStmt::CreateStreamlit(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Streamlit,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterStreamlit(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Streamlit,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- SERVICE (Snowflake SPCS container service) ----
        AstStmt::CreateService(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Service,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterService(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Service,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- NOTEBOOK (Snowflake code-from-stage object) ----
        AstStmt::CreateNotebook(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Notebook,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterNotebook(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Notebook,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateSnapshot(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::Snapshot,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            );
            plan.options.disposition =
                CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some());
            Some(plan)
        }
        AstStmt::CreateClassInstance(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::ClassInstance,
                target_from_name(&s.name, source),
                s.node_id,
                s.span,
            );
            plan.instance_of = target_from_name(&s.class, source);
            plan.options.disposition =
                CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some());
            Some(plan)
        }
        AstStmt::CreateContact(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::Contact,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            );
            plan.options.disposition =
                CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some());
            Some(plan)
        }
        AstStmt::AlterSnapshot(s) => {
            Some(lower_alter_named_object(s, ObjectKind::Snapshot, source))
        }
        AstStmt::AlterContact(s) => Some(lower_alter_named_object(s, ObjectKind::Contact, source)),

        // ---- SEMANTIC VIEW (Snowflake model over base tables) ----
        AstStmt::CreateSemanticView(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::SemanticView,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterSemanticView(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::SemanticView,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- CORTEX SEARCH SERVICE (Snowflake AI search index) ----
        AstStmt::CreateCortexSearchService(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::CortexSearchService,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterCortexSearchService(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::CortexSearchService,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- Native Apps: APPLICATION + APPLICATION PACKAGE ----
        AstStmt::CreateApplication(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Application,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterApplication(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Application,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateApplicationPackage(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ApplicationPackage,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterApplicationPackage(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ApplicationPackage,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- LISTING (Snowflake Marketplace exposure) ----
        AstStmt::CreateListing(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Listing,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterListing(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Listing,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- Account provisioning (MANAGED ACCOUNT / ACCOUNT) ----
        AstStmt::CreateManagedAccount(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateAccount(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Account,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- Client file commands: PUT / GET / REMOVE / LIST ----
        // The stage the command names; a user or table stage keeps its text.
        AstStmt::StageFileCommand(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            match &s.files {
                Some(crate::ast::AstStageFiles::Stage { span, stage }) => stage
                    .as_ref()
                    .and_then(|stage| target_from_name(&stage.name, source))
                    .or_else(|| optional_target_from(Some(*span), source)),
                Some(crate::ast::AstStageFiles::Path { .. }) | None => None,
            },
            s.node_id,
            s.span,
        )),

        // ---- DATA METRIC FUNCTION (Snowflake data-quality metric) ----
        AstStmt::CreateDataMetricFunction(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::DataMetricFunction,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- REPLICATION / FAILOVER GROUP (Snowflake cross-account DR) ----
        AstStmt::CreateReplicationFailoverGroup(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ReplicationGroup,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- ALERT (Snowflake scheduled SQL condition+action) ----
        AstStmt::CreateAlert(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Alert,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterAlert(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Alert,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- TRUNCATE / SHOW / DESCRIBE / USE ----
        AstStmt::Truncate(s) => Some(DdlPlan {
            truncated: s
                .tables
                .iter()
                .map(|table| {
                    Some(super::ddl_plan::TruncatedTable {
                        target: target_from_name(&table.name, source)?,
                        only: table.only_span.is_some(),
                    })
                })
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default(),
            ..simple(
                DdlAction::Truncate,
                ObjectKind::Table,
                s.target_table
                    .as_ref()
                    .and_then(|name| target_from_name(name, source)),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::Show(s) => {
            let (kind, target) = show_target(s, source);
            let mut plan = simple(DdlAction::Inspect, kind, target, s.node_id, s.span);
            plan.show = Some(lower_show(s, source));
            Some(plan)
        }
        AstStmt::Describe(s) => Some(simple(
            DdlAction::Inspect,
            described_object_kind(&s.kind),
            s.object
                .as_ref()
                .and_then(|name| target_from_name(name, source)),
            s.node_id,
            s.span,
        )),
        AstStmt::Use(s) => Some(simple(
            DdlAction::Configure,
            // Object kind tracks `kind` field; readers can refine.
            ObjectKind::Database,
            crate::ir::use_plan::use_object_name(source, s.object_span)
                .and_then(|name| target_of_parts(&relation_parts_written(&name), s.object_span)),
            s.node_id,
            s.span,
        )),

        // ---- PostgreSQL ----
        AstStmt::CreateIndex(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::Index,
                optional_target_from(s.index_name, source),
                s.node_id,
                s.span,
            );
            plan.options.disposition = CreateDisposition::of(s.or_clause, s.if_not_exists);
            Some(plan)
        }
        AstStmt::CreateSynonym(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::Synonym,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            );
            plan.synonym = Some(crate::ir::lower_create_synonym_to_plan(s, source));
            Some(plan)
        }
        AstStmt::CommentOn(s) => {
            let mut plan = simple(
                DdlAction::Comment,
                s.kind.as_ref().map_or(ObjectKind::Generic, ObjectKind::from),
                s.object_name.and_then(|name| target_from(name, source)),
                s.node_id,
                s.span,
            );
            plan.options.if_exists = s.if_exists;
            Some(plan)
        }
        AstStmt::DoBlock(s) => {
            // Decompose the anonymous block: lower its sub-parsed `BEGIN … END`
            // body so the inner statements analyze (parity with proc/func
            // bodies). A SQL body with no block is one unparsed statement; a
            // body in another language has `body_stmt = None` → leaf.
            let mut plan = simple(
                DdlAction::ControlFlow,
                ObjectKind::Generic,
                None,
                s.node_id,
                s.span,
            );
            plan.body = lower_bodies(stmt, inputs);
            Some(plan)
        }
        AstStmt::Vacuum(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            optional_target_from(s.table_name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AnalyzeStmt(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Table,
            optional_target_from(s.table_name, source),
            s.node_id,
            s.span,
        )),
        // Statistics computed again on the table they name.
        AstStmt::UpdateStatistics(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Table,
            target_from_name(&s.table, source),
            s.node_id,
            s.span,
        )),
        // A statistics object, with the table it is on.
        AstStmt::CreateStatistics(s) => {
            let mut p = plan(
                DdlAction::Create,
                ObjectKind::Statistics,
                s.name
                    .as_ref()
                    .and_then(|name| target_from_name(name, source)),
                DdlOptions {
                    disposition: CreateDisposition::of(None, s.if_not_exists),
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            );
            p.statistics = Some(statistics_of(
                p.target.clone(),
                target_from_name(&s.table, source),
                None,
            ));
            Some(p)
        }
        AstStmt::AlterStatistics(s) => {
            use crate::ast::AstAlterStatisticsAction as A;
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::Statistics,
                target_from_name(&s.name, source),
                s.node_id,
                s.span,
            );
            p.renamed_to = match s.action {
                A::RenameTo { name } => target_from(name, source),
                A::OwnerTo { .. } | A::SetSchema { .. } | A::SetStatistics { .. } => None,
            };
            let new_owner = match s.action {
                A::OwnerTo { owner } => Some(owner),
                A::RenameTo { .. } | A::SetSchema { .. } | A::SetStatistics { .. } => None,
            };
            p.statistics = Some(statistics_of(p.target.clone(), None, new_owner));
            Some(p)
        }
        // Each statistics object of the list with the table it is on where
        // the statement names it, in the order written; the plan's target
        // is the first.
        AstStmt::DropStatistics(s) => {
            let objects: Vec<crate::ir::ddl_plan::IrStatisticsObject> = s
                .statistics
                .iter()
                .map(|stat| crate::ir::ddl_plan::IrStatisticsObject {
                    statistics: target_from(stat.name, source),
                    on: stat
                        .table
                        .as_ref()
                        .and_then(|table| target_from_name(table, source)),
                })
                .collect();
            let mut p = plan(
                DdlAction::Drop,
                ObjectKind::Statistics,
                objects.first().and_then(|object| object.statistics.clone()),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade: written_mode(s.cascade).cascade,
                    restrict: written_mode(s.cascade).restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            );
            p.statistics = Some(crate::ir::ddl_plan::IrStatisticsDetail {
                objects,
                new_owner: None,
            });
            Some(p)
        }
        AstStmt::CreateType(s) => {
            let mut p = simple(
                DdlAction::Create,
                ObjectKind::PgType,
                target_from(s.type_name, source),
                s.node_id,
                s.span,
            );
            p.type_definition = (!s.properties.is_empty()).then(|| IrTypeDefinition {
                properties: s
                    .properties
                    .iter()
                    .map(|entry| {
                        crate::ir::table_plan::table_property(
                            source,
                            entry.key_span,
                            entry.value.as_ref(),
                            entry.value_span,
                            false,
                        )
                    })
                    .collect(),
            });
            Some(p)
        }
        AstStmt::AlterType(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::PgType,
            target_from(s.type_name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateExtension(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::PgExtension,
            target_from(s.extension_name, source),
            DdlOptions {
                disposition: CreateDisposition::of(None, s.if_not_exists),
                cascade: s.cascade,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateSequence(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Sequence,
            target_from(s.name, source),
            DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists),
                temporary: s.temporary,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterSequence(s) => Some(DdlPlan {
            renamed_to: s.rename_to.and_then(|span| target_from(span, source)),
            ..plan(
                DdlAction::Alter,
                ObjectKind::Sequence,
                target_from(s.name, source),
                DdlOptions {
                    if_exists: s.if_exists,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            )
        }),
        AstStmt::CreatePgTrigger(s) => Some(DdlPlan {
            trigger_definition: pg_trigger_definition(s, source),
            ..plan(
                DdlAction::Create,
                ObjectKind::Trigger,
                target_from(s.trigger_name, source),
                DdlOptions {
                    disposition: CreateDisposition::of(s.or_clause, false),
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            )
        }),
        AstStmt::PgCreateEventTrigger(s) => Some(DdlPlan {
            trigger_definition: Some(Box::new(IrTriggerDefinition {
                on: IrTriggerOn::Database,
                timing: None,
                events: crate::catalog::WriteEvents::NONE,
                named_events: vec![s.event],
                update_columns: Vec::new(),
                per_row: None,
            })),
            ..simple(
                DdlAction::Create,
                ObjectKind::Trigger,
                target_from(s.name, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::PgAlterEventTrigger(s) => {
            use crate::ast::AstPgEventTriggerAction as Action;
            use crate::ir::ddl_plan::{
                IrTriggerAlterAction, IrTriggerDetail, IrTriggerStateDetail, IrTriggersNamed,
            };
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::Trigger,
                target_from(s.name, source),
                s.node_id,
                s.span,
            );
            let altered = |action, new_owner| IrTriggerDetail {
                action,
                table: None,
                new_owner,
            };
            match s.action {
                Action::State(action) => {
                    p.pg_trigger_state = Some(IrTriggerStateDetail {
                        action: project_ast_trigger_state_action(action),
                        triggers: IrTriggersNamed::Named(vec![s.name]),
                        on: IrTriggerOn::Database,
                    });
                }
                Action::OwnerTo { owner } => {
                    p.pg_trigger = Some(altered(IrTriggerAlterAction::OwnerTo, Some(owner)));
                }
                Action::RenameTo { name } => {
                    p.renamed_to = target_from(name, source);
                    p.pg_trigger = Some(altered(IrTriggerAlterAction::RenameTo, None));
                }
            }
            Some(p)
        }
        AstStmt::AlterPgTrigger(s) => {
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::Trigger,
                target_from(s.trigger_name, source),
                s.node_id,
                s.span,
            );
            p.renamed_to = match &s.action {
                crate::ast::PgAlterTriggerAction::RenameTo { new_name, .. } => {
                    target_from(*new_name, source)
                }
                crate::ast::PgAlterTriggerAction::DependsOnExtension { .. } => None,
            };
            p.pg_trigger = Some(crate::ir::ddl_plan::IrTriggerDetail {
                action: project_ast_alter_trigger_action(&s.action),
                table: Some(s.table_name),
                new_owner: None,
            });
            Some(p)
        }
        AstStmt::DropTrigger(s) => {
            let WrittenMode { cascade, restrict } = written_mode(s.cascade_mode);
            let mut p = plan(
                DdlAction::Drop,
                ObjectKind::Trigger,
                s.trigger_names
                    .first()
                    .copied()
                    .and_then(|name| target_from(name, source)),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            );
            p.drop_trigger = Some(crate::ir::ddl_plan::IrDropTriggerDetail {
                on: match s.on {
                    None if s.event => Some(IrTriggerOn::Database),
                    Some(crate::ast::AstTriggerOn::Table(table)) => {
                        target_from(table, source).map(crate::ir::ddl_plan::IrTriggerOn::Table)
                    }
                    Some(crate::ast::AstTriggerOn::Database) => {
                        Some(crate::ir::ddl_plan::IrTriggerOn::Database)
                    }
                    Some(crate::ast::AstTriggerOn::AllServer) => {
                        Some(crate::ir::ddl_plan::IrTriggerOn::Server)
                    }
                    None => None,
                },
            });
            Some(p)
        }
        AstStmt::CreateDomain(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::PgDomain,
            target_from(s.domain_name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterDomain(s) => {
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::PgDomain,
                target_from(s.domain_name, source),
                s.node_id,
                s.span,
            );
            p.renamed_to = alter_domain_renamed_to(&s.action, source);
            p.domain = Some(crate::ir::ddl_plan::IrDomainDetail {
                actions: vec![project_ast_alter_domain_action(&s.action)],
            });
            Some(p)
        }
        AstStmt::DropDomain(s) => {
            let (cascade, restrict) = match s.cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => (true, false),
                Some(crate::ast::PgCascadeRestrict::Restrict) => (false, true),
                None => (false, false),
            };
            Some(plan(
                DdlAction::Drop,
                ObjectKind::PgDomain,
                // DropDomain carries a Vec of names — pick the first
                // for the canonical target; full list lives on the AST.
                s.domain_names
                    .first()
                    .copied()
                    .and_then(|sp| target_from(sp, source)),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            ))
        }
        AstStmt::CreatePgPolicy(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::RowAccessPolicy,
            target_from(s.policy_name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterPgPolicy(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::RowAccessPolicy,
            target_from(s.policy_name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropPgPolicy(s) => Some(plan(
            DdlAction::Drop,
            ObjectKind::RowAccessPolicy,
            target_from(s.policy_name, source),
            DdlOptions {
                if_exists: s.if_exists,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::AlterIndex(s) => {
            let index = match &s.action {
                crate::ast::AlterIndexAction::Named { name, .. } => target_from(*name, source),
                crate::ast::AlterIndexAction::OnObject { name, .. } => {
                    optional_target_from(*name, source)
                }
                crate::ast::AlterIndexAction::AllInTablespace { .. } => None,
            };
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::Index,
                index,
                s.node_id,
                s.span,
            );
            p.renamed_to = alter_index_renamed_to(&s.action, source);
            p.pg_index = Some(crate::ir::ddl_plan::IrIndexDetail {
                action: project_ast_alter_index_action(&s.action),
            });
            Some(p)
        }
        AstStmt::Reindex(s) => Some(simple(
            DdlAction::Maintenance,
            match s.target_type {
                crate::ast::ReindexTargetType::Index => ObjectKind::Index,
                crate::ast::ReindexTargetType::Table => ObjectKind::Table,
                crate::ast::ReindexTargetType::Schema => ObjectKind::Schema,
                crate::ast::ReindexTargetType::Database => ObjectKind::Database,
                crate::ast::ReindexTargetType::System => ObjectKind::Generic,
            },
            optional_target_from(s.name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::PgDropIndex(s) => {
            let (cascade, restrict) = match s.cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => (true, false),
                Some(crate::ast::PgCascadeRestrict::Restrict) => (false, true),
                None => (false, false),
            };
            Some(plan(
                DdlAction::Drop,
                ObjectKind::Index,
                s.index_names
                    .first()
                    .copied()
                    .and_then(|sp| target_from(sp, source)),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            ))
        }
        // A member added or dropped stays the object it is: the extension
        // is what the statement alters.
        AstStmt::PgAlterExtension(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::PgExtension,
            target_from(s.name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::PgDropExtension(s) => {
            let (cascade, restrict) = match s.cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => (true, false),
                Some(crate::ast::PgCascadeRestrict::Restrict) => (false, true),
                None => (false, false),
            };
            Some(plan(
                DdlAction::Drop,
                ObjectKind::PgExtension,
                s.extension_names
                    .first()
                    .copied()
                    .and_then(|sp| target_from(sp, source)),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            ))
        }
        // The statement `PREPARE … AS` holds is its body; `PREPARE …
        // FROM <expr>` holds SQL text.
        AstStmt::PgPrepare(s) => Some(DdlPlan {
            body: match s.from_expr {
                None => lower_body(std::slice::from_ref(&*s.body), inputs),
                Some(_) => Vec::new(),
            },
            ..simple(
                DdlAction::Execute,
                ObjectKind::Procedure,
                target_from(s.name, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::PgExecute(s) => Some(simple(
            DdlAction::Execute,
            ObjectKind::Procedure,
            target_from(s.name, source),
            s.node_id,
            s.span,
        )),
        // A prepared statement, which no procedure is.
        // T-SQL `CREATE RULE`: a value constraint object.
        AstStmt::MssqlCreateRule(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.name, source),
            s.node_id,
            s.span,
        )),
        AstStmt::PgDeallocate(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            match s.target {
                crate::ast::PgDeallocateTarget::Name(name) => target_from(name, source),
                crate::ast::PgDeallocateTarget::All(_) => None,
            },
            s.node_id,
            s.span,
        )),
        AstStmt::PgCopy(s) => {
            // Surface the table-subject form's identifier as the DDL
            // target so downstream consumers see the table that COPY
            // FROM loads into / COPY TO exports from. Query-subject
            // form lowers via the Rel path in `lower_dispatch`.
            let target = match &s.subject {
                crate::ast::PgCopySubject::Table(name_span) => target_from(*name_span, source),
                crate::ast::PgCopySubject::Query(..) => None,
            };
            // `COPY t TO` writes a file from the table it reads.
            let action = match s.direction {
                crate::ast::PgCopyDirection::From => DdlAction::BulkLoad,
                crate::ast::PgCopyDirection::To => DdlAction::Export,
            };
            Some(simple(
                action,
                ObjectKind::Generic,
                target,
                s.node_id,
                s.span,
            ))
        }
        AstStmt::MssqlBackup(s) => Some(simple(
            DdlAction::Backup,
            ObjectKind::Database,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlRestore(s) => Some(simple(
            DdlAction::Restore,
            ObjectKind::Database,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        // DBCC is a maintenance/admin utility, not a DDL/object lifecycle
        // change — no DdlPlan. Facts are surfaced via the dedicated dispatch.
        AstStmt::MssqlDbcc(_) => None,
        // OPEN/CLOSE KEY is a session-scoped key-context switch, not DDL —
        // facts surface via the dedicated dispatch.
        AstStmt::MssqlKeyManagement(_) => None,
        // CREATE/ALTER SECURITY POLICY surfaces via the dedicated dispatch.
        AstStmt::MssqlSecurityPolicy(_) => None,
        // BACKUP/RESTORE key material surfaces via the dedicated dispatch.
        AstStmt::MssqlKeyBackup(_) => None,
        // CLR assembly registration surfaces via the dedicated dispatch.
        AstStmt::MssqlAssembly(_) => None,
        // Module signing surfaces via the dedicated dispatch.
        AstStmt::MssqlAddSignature(_) => None,
        // SETUSER impersonation surfaces via the dedicated dispatch.
        AstStmt::MssqlSetuser(_) => None,
        // SMK rotation surfaces via the dedicated dispatch.
        AstStmt::MssqlAlterServiceMasterKey(_) => None,
        // PG default-privileges policy surfaces via the dedicated dispatch.
        AstStmt::PgAlterDefaultPrivileges(_) => None,
        AstStmt::Refresh(s) => {
            let kind = s
                .object
                .object_kind()
                .map_or(ObjectKind::Generic, |kind| ObjectKind::from(&kind));
            let target = s
                .name
                .as_ref()
                .and_then(|name| target_from_name(name, source));
            let mut plan = simple(DdlAction::Refresh, kind, target, s.node_id, s.span);
            plan.options.full_refresh = s.full.is_some();
            Some(plan)
        }
        AstStmt::PgListen(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.channel, source),
            s.node_id,
            s.span,
        )),
        AstStmt::PgNotify(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            optional_target_from(s.channel, source),
            s.node_id,
            s.span,
        )),
        AstStmt::PgUnlisten(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            optional_target_from(s.channel, source),
            s.node_id,
            s.span,
        )),
        // The first table locked; the facts list every one.
        AstStmt::PgLockTable(s) => Some(simple(
            DdlAction::Lock,
            ObjectKind::Table,
            s.tables
                .first()
                .and_then(|table| target_from_name(table, source)),
            s.node_id,
            s.span,
        )),
        AstStmt::PgCreateRule(s) => Some(with_body(
            DdlAction::Create,
            ObjectKind::PgRule,
            target_from(s.rule_name, source),
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::PgCreateAggregate(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgCreateOperator(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgAlterSystem(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgAlterTablespace(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgDropOwned(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgReassignOwned(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgDiscard(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgCluster(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Table,
            s.table
                .as_ref()
                .and_then(|table| target_from_name(table, source)),
            s.node_id,
            s.span,
        )),
        // The first object named; the facts list every one.
        AstStmt::PgPublication(s) => Some(simple(
            replication_action(s.verb),
            ObjectKind::PgPublication,
            s.names
                .first()
                .and_then(|name| target_from_name(name, source)),
            s.node_id,
            s.span,
        )),
        AstStmt::PgSubscription(s) => Some(simple(
            replication_action(s.verb),
            ObjectKind::PgSubscription,
            s.names
                .first()
                .and_then(|name| target_from_name(name, source)),
            s.node_id,
            s.span,
        )),
        AstStmt::CreatePrincipal(s) => Some(lower_create_principal(s, source)),
        AstStmt::AlterPrincipal(s) => Some(lower_alter_principal(s, source)),
        AstStmt::DropPrincipal(s) => Some(lower_drop_principal(s, source)),
        AstStmt::PgAlterRule(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::PgRule,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgDropRule(s) => {
            let (cascade, restrict) = match s.cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => (true, false),
                Some(crate::ast::PgCascadeRestrict::Restrict) => (false, true),
                None => (false, false),
            };
            Some(plan(
                DdlAction::Drop,
                ObjectKind::PgRule,
                target_from(s.rule_name, source),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            ))
        }
        AstStmt::PgAlterTableTriggerState(s) => {
            let table = target_from(s.table_name, source);
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::Trigger,
                table.clone(),
                s.node_id,
                s.span,
            );
            p.pg_trigger_state = table.map(|table| trigger_state_detail(s.action, &s.target, table));
            Some(p)
        }
        AstStmt::PgDropSequence(s) => {
            let (cascade, restrict) = match s.cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => (true, false),
                Some(crate::ast::PgCascadeRestrict::Restrict) => (false, true),
                None => (false, false),
            };
            Some(plan(
                DdlAction::Drop,
                ObjectKind::Sequence,
                s.sequence_names
                    .first()
                    .copied()
                    .and_then(|sp| target_from(sp, source)),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            ))
        }
        AstStmt::PgDropType(s) => {
            let (cascade, restrict) = match s.cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => (true, false),
                Some(crate::ast::PgCascadeRestrict::Restrict) => (false, true),
                None => (false, false),
            };
            Some(plan(
                DdlAction::Drop,
                ObjectKind::PgType,
                s.type_names
                    .first()
                    .copied()
                    .and_then(|sp| target_from(sp, source)),
                DdlOptions {
                    if_exists: s.if_exists,
                    cascade,
                    restrict,
                    ..DdlOptions::default()
                },
                s.node_id,
                s.span,
            ))
        }
        AstStmt::PgCreateTablespace(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::PgDropTablespace(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),

        // ---- BigQuery ----
        AstStmt::BqExportData(s) => {
            let body = outermost_select_body(&s.query, source);
            let bq_options = Some(extract_bq_options_from_spans(
                &[s.options_span],
                source,
                inputs.placeholder_spans,
            ));
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::Export,
                object_kind: ObjectKind::Stage,
                target: None,
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: None,
                bq_export_data: Some(crate::ir::ddl_plan::IrBqExportDataDetail { body }),
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }
        AstStmt::BqLoadData(s) => {
            let mut credential_spans: Vec<Span> = vec![s.from_files_span];
            if let Some(sp) = s.trailing_clauses_span {
                credential_spans.push(sp);
            }
            let bq_options = Some(extract_bq_options_from_spans(
                &credential_spans,
                source,
                inputs.placeholder_spans,
            ));
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::BulkLoad,
                object_kind: ObjectKind::Generic,
                target: target_from(s.target_table_span, source),
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: None,
                bq_export_data: None,
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }
        AstStmt::MysqlLoadData(s) => Some(plan(
            DdlAction::BulkLoad,
            ObjectKind::Table,
            s.target_table_span.and_then(|sp| target_from(sp, source)),
            DdlOptions {
                duplicates: s.duplicates,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        // MySQL scheduled event: lower the DO body so its inner statements
        // analyze (parity with proc / DO bodies). A body that does not parse
        // is one unparsed statement.
        AstStmt::CreateEvent(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::Generic,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            );
            plan.body = lower_bodies(stmt, inputs);
            Some(plan)
        }
        AstStmt::AlterEvent(s) => {
            let mut plan = simple(
                DdlAction::Alter,
                ObjectKind::Generic,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            );
            plan.body = lower_bodies(stmt, inputs);
            Some(plan)
        }
        // MySQL trigger: lower the inline body so its statements analyze
        // (parity with proc / event bodies). The target is the watched table.
        AstStmt::CreateMysqlTrigger(s) => {
            let mut plan = simple(
                DdlAction::Create,
                ObjectKind::Trigger,
                target_from(s.name_span, source),
                s.node_id,
                s.span,
            );
            plan.body = lower_bodies(stmt, inputs);
            Some(plan)
        }
        AstStmt::BqAssert(s) => {
            let description = s.description_span.and_then(|sp| {
                source_slice(source, sp).map(|text| crate::ir::ddl_plan::IrBqAssertDescription {
                    text: text.to_string(),
                    span: sp,
                })
            });
            // Walk every `Box<AstStmt>` subquery reachable from the
            // predicate expression, lower each via the standard
            // query-lowering pipeline, and aggregate `tables_read`.
            // `walk_scalar` in `derive_facts_from_plan` already
            // recurses into nested subqueries, so `tables_read` for
            // each lowered plan transitively includes deeper
            // subqueries' tables. Storing on `IrBqAssertDetail` lets
            // facts-side projection synthesize `query.reads_table`
            // without re-walking the AST.
            let inner_reads_table = collect_bq_assert_inner_reads(&s.expression, inputs);
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::ControlFlow,
                object_kind: ObjectKind::Generic,
                target: None,
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: Some(crate::ir::ddl_plan::IrBqAssertDetail {
                    description,
                    inner_reads_table,
                }),
                bq_create_model: None,
                bq_export_data: None,
                bq_options: None,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }
        // Published as the table a later statement reads: each part as
        // written, so a quoted part keeps its case.
        AstStmt::BqCreateSnapshotTable(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from_name(&s.name, source),
            DdlOptions {
                disposition: CreateDisposition::of(None, s.if_not_exists_span.is_some()),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::BqDropSnapshotTable(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::BqCreateSearchIndex(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.index_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::BqDropSearchIndex(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            target_from(s.index_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::BqCreateVectorIndex(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.index_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::BqDropVectorIndex(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            target_from(s.index_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::BqAlterVectorIndex(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::BqCreateModel(s) => {
            let remote_connection = s.remote_connection_span.and_then(|sp| {
                source_slice(source, sp).map(|text| crate::ir::ddl_plan::IrBqRemoteConnection {
                    connection_text: text.to_string(),
                    span: sp,
                })
            });
            let body = s
                .query
                .as_ref()
                .and_then(|q| outermost_select_body(q, source));
            let mut credential_spans: Vec<Span> = Vec::new();
            if let Some(sp) = s.options_span {
                credential_spans.push(sp);
            }
            if let Some(sp) = s.remote_connection_span {
                credential_spans.push(sp);
            }
            let bq_options = Some(extract_bq_options_from_spans(
                &credential_spans,
                source,
                inputs.placeholder_spans,
            ));
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::Create,
                object_kind: ObjectKind::BqModel,
                target: target_from(s.model_name_span, source),
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: Some(crate::ir::ddl_plan::IrBqCreateModelDetail {
                    remote_connection,
                    body,
                }),
                bq_export_data: None,
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }
        AstStmt::BqAlterModel(s) => {
            let bq_options = Some(extract_bq_options_from_spans(
                &[s.set_options_span],
                source,
                inputs.placeholder_spans,
            ));
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::Alter,
                object_kind: ObjectKind::BqModel,
                target: target_from(s.model_name_span, source),
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: None,
                bq_export_data: None,
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }
        AstStmt::BqExportModel(s) => {
            let bq_options = Some(extract_bq_options_from_spans(
                &[s.options_span],
                source,
                inputs.placeholder_spans,
            ));
            Some(DdlPlan {
                instance_of: None,
                action: DdlAction::Export,
                object_kind: ObjectKind::BqModel,
                target: target_from(s.model_name_span, source),
                body: Vec::new(),
                options: DdlOptions::default(),
                node_id: s.node_id,
                span: s.span,
                renamed_to: None,
                schema_mutations: Vec::new(),
                mssql_set_option: None,
                mssql_principal_source: None,
                principal_options: None,
                domain: None,
                type_definition: None,
                pg_index: None,
                pg_trigger: None,
                pg_trigger_state: None,
                statistics: None,
                trigger_definition: None,
                drop_trigger: None,
                bq_assert: None,
                bq_create_model: None,
                bq_export_data: None,
                bq_options,
                show: None,
                synonym: None,
                truncated: Vec::new(),
                locations: Vec::new(),
            })
        }
        AstStmt::BqDropModel(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::BqModel,
            target_from(s.model_name_span, source),
            s.node_id,
            s.span,
        )),

        // ---- Databricks ----
        AstStmt::Optimize(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DescribeHistory(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::Restore(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DbxCommand(c) => {
            use crate::ast::{AstDbxCommandKind as K, AstTagSecurable as T};
            let named = |name: &crate::ast::AstObjectRef| target_from_name(name, source);
            let mut renamed_to = None;
            let (action, kind, target) = match &c.kind {
                K::Tag {
                    securable, object, ..
                } => (
                    DdlAction::Alter,
                    // A column's tag names the relation that holds it.
                    match securable {
                        T::Column => ObjectKind::Table,
                        T::Catalog
                        | T::Schema
                        | T::Table
                        | T::View
                        | T::Function
                        | T::Volume
                        | T::Secret
                        | T::ExternalMetadata => {
                            ObjectKind::from(&crate::ast::AstObjectKind::from(*securable))
                        }
                    },
                    named(object),
                ),
                K::CreateWidget { .. } => (DdlAction::Create, ObjectKind::Generic, None),
                K::RemoveWidget { .. } => (DdlAction::Drop, ObjectKind::Generic, None),
                K::CacheSelect { .. } | K::ClearCache => {
                    (DdlAction::Configure, ObjectKind::Generic, None)
                }
                K::InsertDirectory { .. } => (DdlAction::Export, ObjectKind::Generic, None),
                K::ConvertToDelta { table, .. }
                | K::Reorg { table, .. }
                | K::Generate { table, .. } => {
                    (DdlAction::Configure, ObjectKind::Table, named(table))
                }
                K::AddResource { .. } | K::ListResources { .. } => {
                    (DdlAction::Configure, ObjectKind::Generic, None)
                }
                // The index has no name of its own.
                K::CreateBloomFilterIndex { .. } => (DdlAction::Create, ObjectKind::Index, None),
                K::DropBloomFilterIndex { .. } => (DdlAction::Drop, ObjectKind::Index, None),
                K::Analyze { table, schema, .. } => match (table, schema) {
                    (Some(table), _) => (DdlAction::Configure, ObjectKind::Table, named(table)),
                    (None, Some(schema)) => {
                        (DdlAction::Configure, ObjectKind::Schema, named(schema))
                    }
                    (None, None) => (DdlAction::Configure, ObjectKind::Table, None),
                },
                K::FsckRepair { table, .. } => {
                    (DdlAction::Configure, ObjectKind::Table, named(table))
                }
                K::RepairPrivileges { object } => (
                    DdlAction::Configure,
                    ObjectKind::Generic,
                    object.as_ref().and_then(named),
                ),
                K::LoadData { table, .. } => (DdlAction::BulkLoad, ObjectKind::Table, named(table)),
                K::CreatePolicy(policy) => (
                    DdlAction::Create,
                    ObjectKind::AccessPolicy,
                    policy.on.name.as_ref().and_then(named),
                ),
                K::DropPolicy { on, .. } => (
                    DdlAction::Drop,
                    ObjectKind::AccessPolicy,
                    on.name.as_ref().and_then(named),
                ),
                K::CreateRecipient { name, .. } => {
                    (DdlAction::Create, ObjectKind::Recipient, named(name))
                }
                K::AlterRecipient { name, action } => {
                    renamed_to = match action {
                        Some(crate::ast::AstAlterRecipientAction::RenameTo(new_name)) => {
                            named(new_name)
                        }
                        Some(
                            crate::ast::AstAlterRecipientAction::OwnerTo { .. }
                            | crate::ast::AstAlterRecipientAction::SetProperties(_)
                            | crate::ast::AstAlterRecipientAction::UnsetProperties(_),
                        )
                        | None => None,
                    };
                    (DdlAction::Alter, ObjectKind::Recipient, named(name))
                }
                K::AlterProvider { name, action } => {
                    renamed_to = match action {
                        Some(crate::ast::AstAlterProviderAction::RenameTo(new_name)) => {
                            named(new_name)
                        }
                        Some(crate::ast::AstAlterProviderAction::OwnerTo { .. }) | None => None,
                    };
                    (DdlAction::Alter, ObjectKind::Provider, named(name))
                }
                K::Sync { schema, target, .. } => (
                    DdlAction::Create,
                    if *schema {
                        ObjectKind::Schema
                    } else {
                        ObjectKind::Table
                    },
                    named(target),
                ),
            };
            let mut plan = simple(action, kind, target, c.node_id, c.span);
            plan.renamed_to = renamed_to;
            plan.options.overwrite = matches!(
                c.kind,
                K::LoadData {
                    overwrite: true,
                    ..
                }
            );
            Some(plan)
        }
        AstStmt::CacheTable(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::UncacheTable(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::RepairTable(s) => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            target_from(s.table_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateCatalog(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Catalog,
            target_from(s.catalog_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterCatalog(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Catalog,
            optional_target_from(s.catalog_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropCatalog(s) => Some(plan(
            DdlAction::Drop,
            ObjectKind::Catalog,
            target_from(s.catalog_name_span, source),
            DdlOptions {
                if_exists: s.if_exists,
                cascade: s.cascade,
                restrict: s.restrict,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::CreateVolume(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Volume,
            target_from(s.volume_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterVolume(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Volume,
            target_from(s.volume_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropVolume(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Volume,
            target_from(s.volume_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateExternalLocation(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::ExternalLocation,
            target_from(s.location_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterExternalLocation(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::ExternalLocation,
            target_from(s.location_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropExternalLocation(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::ExternalLocation,
            target_from(s.location_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateStorageCredential(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::StorageCredential,
            target_from(s.credential_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterStorageCredential(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::StorageCredential,
            target_from(s.credential_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropStorageCredential(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::StorageCredential,
            target_from(s.credential_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateConnection(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.connection_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlCreateExternalDataSource(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlAlterExternalDataSource(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateForeignServer(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterForeignServer(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlAlterServerConfiguration(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::CreateForeignTable(s) => Some(plan(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from_name(&s.name, source),
            DdlOptions {
                disposition: CreateDisposition::of(None, s.if_not_exists),
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::ImportForeignSchema(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.local_schema_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateUserMapping(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.server_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterUserMapping(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            target_from(s.server_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropUserMapping(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            target_from(s.server_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::AlterConnection(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            target_from(s.connection_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::DropConnection(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            target_from(s.connection_name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::CreateFlow(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Flow,
            s.name
                .as_ref()
                .and_then(|name| target_from_name(name, source)),
            s.node_id,
            s.span,
        )),

        // ---- MSSQL ----
        AstStmt::MssqlExec(s) => Some(simple(
            DdlAction::Execute,
            ObjectKind::Procedure,
            optional_target_from(s.called_name_span(), source),
            s.node_id,
            s.span,
        )),
        // Impersonation context switch / restore — session-scoped, no
        // governance target object; `kind: mssql_execute_as` /
        // `mssql_revert` facts carry what is recognized.
        AstStmt::MssqlExecuteAs(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlRevert { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        // Audit lifecycle — `kind: mssql_create/alter/drop_audit` facts
        // carry the typed identity; the DdlPlan rides the generic
        // Security surface for diff pairing.
        AstStmt::MssqlAuditDdl(a) => Some(simple(
            match a.action {
                crate::ast::types::AstMssqlAuditAction::Create => DdlAction::Create,
                crate::ast::types::AstMssqlAuditAction::Alter => DdlAction::Alter,
                crate::ast::types::AstMssqlAuditAction::Drop => DdlAction::Drop,
            },
            ObjectKind::SecurityIntegration,
            optional_target_from(Some(a.name_span), source),
            a.node_id,
            a.span,
        )),
        AstStmt::MssqlEventDdl(e) => Some(simple(
            match e.kind {
                crate::ast::types::AstMssqlEventDdlKind::CreateSession
                | crate::ast::types::AstMssqlEventDdlKind::CreateNotification => DdlAction::Create,
                crate::ast::types::AstMssqlEventDdlKind::AlterSession => DdlAction::Alter,
            },
            ObjectKind::Generic,
            optional_target_from(Some(e.name_span), source),
            e.node_id,
            e.span,
        )),
        AstStmt::MssqlSecurityObjectDdl(s) => Some(simple(
            match s.action {
                crate::ast::types::AstMssqlAuditAction::Create => DdlAction::Create,
                crate::ast::types::AstMssqlAuditAction::Alter => DdlAction::Alter,
                crate::ast::types::AstMssqlAuditAction::Drop => DdlAction::Drop,
            },
            ObjectKind::SecurityIntegration,
            optional_target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlTryCatch(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlIf(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),

        AstStmt::MssqlWhile(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlPrint(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        // RECONFIGURE applies pending server config; no governance target,
        // a control-flow no-op like PRINT. `kind: reconfigure` facts carry
        // what is recognized, for any rule that wants to match it.
        AstStmt::Reconfigure { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        // CHECKPOINT, KILL, SHUTDOWN: server commands with no governance
        // target; `kind: mssql_server_command` carries them.
        AstStmt::MssqlServerCommand { node_id, span } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::MssqlThrow(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlRaiserror(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        // MySQL SET is not lowered to a DDL/governance plan in this batch;
        // its dynamic-SQL value taint is wired in dynsql_taint, not here.
        AstStmt::MysqlSet(_) | AstStmt::MysqlUnlockTables(_) => None,
        // Session statements have their own plan (`SessionPlan`).
        AstStmt::AlterSession(_) | AstStmt::PgSet(_) => None,
        AstStmt::MssqlSetOption(s) => Some(DdlPlan {
            instance_of: None,
            action: DdlAction::Configure,
            object_kind: ObjectKind::Generic,
            target: None,
            body: Vec::new(),
            options: DdlOptions::default(),
            node_id: s.node_id,
            span: s.span,
            renamed_to: None,
            schema_mutations: Vec::new(),
            mssql_set_option: Some(crate::ir::ddl_plan::MssqlSetOptionDetail {
                option_kind: project_ast_set_option_kind(s.option_kind),
                value: project_ast_set_option_value(s.value),
                isolation_level: s.isolation_level.map(project_ast_isolation_level),
            }),
            mssql_principal_source: None,
            principal_options: None,
            domain: None,
            type_definition: None,
            pg_index: None,
            pg_trigger: None,
            pg_trigger_state: None,
            statistics: None,
            trigger_definition: None,
            drop_trigger: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            show: None,
            synonym: None,
            truncated: Vec::new(),
            locations: Vec::new(),
        }),
        AstStmt::MssqlWaitfor(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlGoto(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlLabel(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        AstStmt::CreateMssqlTrigger(s) => Some(DdlPlan {
            body: lower_bodies(stmt, inputs),
            ..lower_mssql_trigger_definition(s, source)
        }),
        AstStmt::MssqlTriggerState(s) => {
            use crate::ast::types::{MssqlTriggerList, MssqlTriggerScope, MssqlTriggerStateAction};
            use crate::ir::ddl_plan::{
                IrTriggerStateAction, IrTriggerStateDetail, IrTriggersNamed,
            };
            let (target, on) = match &s.scope {
                MssqlTriggerScope::Object(object) => {
                    let target = target_from_name(object, source);
                    (target.clone(), target.map(IrTriggerOn::Table))
                }
                MssqlTriggerScope::Database => (None, Some(IrTriggerOn::Database)),
                MssqlTriggerScope::AllServer => (None, Some(IrTriggerOn::Server)),
            };
            let mut p = simple(
                DdlAction::Alter,
                ObjectKind::Trigger,
                target,
                s.node_id,
                s.span,
            );
            p.pg_trigger_state = on.map(|on| IrTriggerStateDetail {
                action: match s.action {
                    MssqlTriggerStateAction::Enable => IrTriggerStateAction::Enable,
                    MssqlTriggerStateAction::Disable => IrTriggerStateAction::Disable,
                },
                triggers: match &s.triggers {
                    MssqlTriggerList::All => IrTriggersNamed::All,
                    MssqlTriggerList::Named(names) => {
                        IrTriggersNamed::Named(names.iter().map(|name| name.span).collect())
                    }
                },
                on,
            });
            Some(p)
        }
        // The file a bulk insert reads.
        AstStmt::MssqlBulkInsert(s) => Some(DdlPlan {
            locations: vec![(s.filepath_span, crate::facts::LocationAccess::Read)],
            ..simple(
                DdlAction::BulkLoad,
                ObjectKind::Generic,
                target_from(s.table_span, source),
                s.node_id,
                s.span,
            )
        }),
        AstStmt::MssqlCreateExternalModel(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlAlterExternalModel(s) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlDropExternalModel(s) => Some(simple(
            DdlAction::Drop,
            ObjectKind::Generic,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )),
        AstStmt::MssqlCreateVectorIndex(s) => Some(simple(
            DdlAction::Create,
            ObjectKind::Generic,
            target_from(s.index_name_span, source),
            s.node_id,
            s.span,
        )),
        // MSSQL CREATE LOGIN / CREATE USER were folded into the
        // dialect-neutral `AstStmt::CreatePrincipal` path; see
        // `lower_create_principal`.

        // ---- Procedure / Function definitions (inline variants) ----
        AstStmt::CreateProcedure(s) => Some(DdlPlan {
            instance_of: None,
            action: definition_action(s.verb),
            object_kind: ObjectKind::Procedure,
            target: target_from(s.name_span, source),
            body: lower_bodies(stmt, inputs),
            options: DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, false),
                ..DdlOptions::default()
            },
            node_id: s.node_id,
            span: s.span,
            renamed_to: None,
            schema_mutations: Vec::new(),
            mssql_set_option: None,
            mssql_principal_source: None,
            principal_options: None,
            domain: None,
            type_definition: None,
            pg_index: None,
            pg_trigger: None,
            pg_trigger_state: None,
            statistics: None,
            trigger_definition: None,
            drop_trigger: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            show: None,
            synonym: None,
            truncated: Vec::new(),
            locations: Vec::new(),
        }),
        AstStmt::CreateFunction(s) => Some(DdlPlan {
            instance_of: None,
            action: definition_action(s.verb),
            object_kind: ObjectKind::Function,
            target: target_from(s.name_span, source),
            body: lower_bodies(stmt, inputs),
            options: DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                temporary: s.temp_keyword_span.is_some(),
                ..DdlOptions::default()
            },
            node_id: s.node_id,
            span: s.span,
            renamed_to: None,
            schema_mutations: Vec::new(),
            mssql_set_option: None,
            mssql_principal_source: None,
            principal_options: None,
            domain: None,
            type_definition: None,
            pg_index: None,
            pg_trigger: None,
            pg_trigger_state: None,
            statistics: None,
            trigger_definition: None,
            drop_trigger: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            show: None,
            synonym: None,
            truncated: Vec::new(),
            locations: Vec::new(),
        }),
        AstStmt::CreateTableFunction(s) => Some(DdlPlan {
            instance_of: None,
            action: DdlAction::Create,
            object_kind: ObjectKind::Function,
            target: target_from(s.name_span, source),
            body: s
                .body_stmt
                .as_deref()
                .map(|inner| lower_body(std::slice::from_ref(inner), inputs))
                .unwrap_or_default(),
            options: DdlOptions {
                disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
                temporary: s.temp_keyword_span.is_some(),
                ..DdlOptions::default()
            },
            node_id: s.node_id,
            span: s.span,
            renamed_to: None,
            schema_mutations: Vec::new(),
            mssql_set_option: None,
            mssql_principal_source: None,
            principal_options: None,
            domain: None,
            type_definition: None,
            pg_index: None,
            pg_trigger: None,
            pg_trigger_state: None,
            statistics: None,
            trigger_definition: None,
            drop_trigger: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            show: None,
            synonym: None,
            truncated: Vec::new(),
            locations: Vec::new(),
        }),

        // ---- Inline scripting variants ----
        AstStmt::Block(s) => {
            // Block carries DECLARE-section decls (Snowflake Scripting)
            // and the BEGIN..END body. Both are sequences of inner
            // AstStmts; flatten into the single body slot in source
            // order — decls first, then BEGIN..END body. The
            // EXCEPTION section is not lowered.
            Some(with_body(
                DdlAction::ControlFlow,
                ObjectKind::Generic,
                None,
                lower_bodies(stmt, inputs),
                s.node_id,
                s.span,
            ))
        }
        AstStmt::Assign { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::If(s) => {
            // Flatten every branch body and the ELSE body into a
            // single source-ordered Vec. The branch conditions
            // themselves are AstExpr — predicate semantics live
            // outside DdlPlan.body and are not lowered here.
            Some(with_body(
                DdlAction::ControlFlow,
                ObjectKind::Generic,
                None,
                lower_bodies(stmt, inputs),
                s.node_id,
                s.span,
            ))
        }
        AstStmt::CaseStmt(s) => {
            // Same shape as If: flatten WHEN-branch bodies + ELSE body.
            Some(with_body(
                DdlAction::ControlFlow,
                ObjectKind::Generic,
                None,
                lower_bodies(stmt, inputs),
                s.node_id,
                s.span,
            ))
        }
        AstStmt::Declare { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::DeclareTable { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::DeclareCursor { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Let { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::LetCursor { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Return { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Raise { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Signal { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Resignal { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::GetDiagnostics { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::DeclareCondition { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::DeclareHandler(s) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            s.node_id,
            s.span,
        )),
        // The query a FOR loop iterates, then its body.
        AstStmt::For(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::ForEach(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::While(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::Repeat(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::Loop(s) => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            lower_bodies(stmt, inputs),
            s.node_id,
            s.span,
        )),
        AstStmt::Async { node_id, span, .. } | AstStmt::Await { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Cancel { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Break { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Continue { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Null { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        // The query `OPEN … FOR` runs once, where it is written: lowered in
        // the cursor's own plan, as no body holder lowers it.
        AstStmt::OpenCursor {
            node_id,
            span,
            cursor_name_span,
            query,
            ..
        } => Some(with_body(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            target_from(*cursor_name_span, source),
            query
                .as_deref()
                .map(|query| lower_body(std::slice::from_ref(query), inputs))
                .unwrap_or_default(),
            *node_id,
            *span,
        )),
        // MySQL administration: the kind carries it.
        // A table maintenance statement's target is the first table it
        // names; the facts list every one.
        AstStmt::MysqlAdmin(admin) => {
            use crate::ast::AstMysqlAdminKind as Admin;
            let (object_kind, target) = match &admin.kind {
                Admin::TableMaintenance { tables, .. } => (
                    ObjectKind::Table,
                    tables.first().and_then(|table| target_from(*table, source)),
                ),
                Admin::Flush { .. }
                | Admin::Kill { .. }
                | Admin::AlterInstance
                | Admin::Xa
                | Admin::RenameUser { .. } => (ObjectKind::Generic, None),
            };
            Some(simple(
                DdlAction::ControlFlow,
                object_kind,
                target,
                admin.node_id,
                admin.span,
            ))
        }
        // MySQL's function from a shared library.
        AstStmt::MysqlCreateLoadableFunction(f) => Some(simple(
            DdlAction::Create,
            ObjectKind::Function,
            target_from(f.name, source),
            f.node_id,
            f.span,
        )),
        // Snowflake `EXECUTE TASK`: runs the task now.
        AstStmt::ExecuteTask(t) => Some(simple(
            DdlAction::Execute,
            ObjectKind::Task,
            target_from(t.name, source),
            t.node_id,
            t.span,
        )),
        // MySQL `DO`: expressions evaluated for their effect.
        AstStmt::MysqlDo(d) => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            d.node_id,
            d.span,
        )),
        AstStmt::FetchCursor {
            node_id,
            span,
            cursor_name_span,
            ..
        } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            target_from(*cursor_name_span, source),
            *node_id,
            *span,
        )),
        AstStmt::CloseCursor {
            node_id,
            span,
            cursor_name_span,
            ..
        } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            target_from(*cursor_name_span, source),
            *node_id,
            *span,
        )),

        // ---- EXECUTE / CALL ----
        AstStmt::ExecuteImmediate { node_id, span, .. } => Some(plan(
            DdlAction::Execute,
            ObjectKind::Generic,
            None,
            DdlOptions {
                dynamic_sql: true,
                ..DdlOptions::default()
            },
            *node_id,
            *span,
        )),
        // `EXECUTE IMMEDIATE FROM <stage_file>` — top-level recognition is
        // intercepted at the statement dispatch; this fallback covers the
        // statement when it is reached through body lowering.
        AstStmt::ExecuteImmediateFrom(s) => Some(plan(
            DdlAction::Execute,
            ObjectKind::Generic,
            None,
            DdlOptions {
                dynamic_sql: true,
                ..DdlOptions::default()
            },
            s.node_id,
            s.span,
        )),
        AstStmt::Call {
            node_id,
            span,
            procedure_name_span,
            ..
        } => Some(simple(
            DdlAction::Execute,
            ObjectKind::Procedure,
            target_from(*procedure_name_span, source),
            *node_id,
            *span,
        )),

        // ---- Transaction control ----
        AstStmt::BeginTransaction { node_id, span, .. } => Some(simple(
            DdlAction::Transaction,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Commit { node_id, span, .. } => Some(simple(
            DdlAction::Transaction,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Rollback { node_id, span, .. } => Some(simple(
            DdlAction::Transaction,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Savepoint(s) => Some(simple(
            DdlAction::Transaction,
            ObjectKind::Generic,
            target_from(s.name.span, source),
            s.node_id,
            s.span,
        )),

        // ---- Session variable / Pipe chain ----
        AstStmt::SetVariable { node_id, span, .. } => Some(simple(
            DdlAction::Configure,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),
        AstStmt::PipeChain { node_id, span, .. } => Some(simple(
            DdlAction::ControlFlow,
            ObjectKind::Generic,
            None,
            *node_id,
            *span,
        )),

        // ---- COPY INTO ----
        AstStmt::CopyIntoLocation { node_id, span, .. } => Some(simple(
            DdlAction::Export,
            ObjectKind::Stage,
            None,
            *node_id,
            *span,
        )),
        AstStmt::Unload { node_id, span, .. } => Some(simple(
            DdlAction::Export,
            ObjectKind::Stage,
            None,
            *node_id,
            *span,
        )),
        AstStmt::RedshiftCopy {
            node_id,
            span,
            name_span,
            ..
        } => Some(simple(
            DdlAction::BulkLoad,
            ObjectKind::Stage,
            target_from(*name_span, source),
            *node_id,
            *span,
        )),

        // ---- GRANT / REVOKE / DENY ----
        AstStmt::Grant(g) => Some(simple(
            DdlAction::Grant,
            ObjectKind::Generic,
            None,
            g.node_id,
            g.span,
        )),
        AstStmt::Revoke(r) => Some(simple(
            DdlAction::Revoke,
            ObjectKind::Generic,
            None,
            r.node_id,
            r.span,
        )),
        AstStmt::Deny(d) => Some(simple(
            DdlAction::Revoke,
            ObjectKind::Generic,
            None,
            d.node_id,
            d.span,
        )),
        // Ownership transfer rides the Grant surface here (the
        // privilege-plan path carries the precise identity); mirrors
        // the Deny arm's approximation above.
        AstStmt::AlterAuthorization(a) => Some(simple(
            DdlAction::Alter,
            ObjectKind::Generic,
            None,
            a.node_id,
            a.span,
        )),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[inline]
/// Map the parser-typed [`crate::ast::AstShowKind`] to the normalized
/// object-class recognition string carried on the IR.
fn show_object_class_name(kind: &crate::ast::AstShowKind) -> String {
    use crate::ast::{AstShowKind as K, ShowPolicyKind as P};
    let s = match kind {
        K::Objects => "OBJECTS",
        K::Tables => "TABLES",
        K::ExternalTables => "EXTERNAL_TABLES",
        K::DynamicTables => "DYNAMIC_TABLES",
        K::IcebergTables => "ICEBERG_TABLES",
        K::EventTables => "EVENT_TABLES",
        K::Views => "VIEWS",
        K::MaterializedViews => "MATERIALIZED_VIEWS",
        K::Columns => "COLUMNS",
        K::Databases => "DATABASES",
        K::Schemas => "SCHEMAS",
        K::Sequences => "SEQUENCES",
        K::Stages => "STAGES",
        K::Pipes => "PIPES",
        K::Streams => "STREAMS",
        K::Tasks => "TASKS",
        K::Functions => "FUNCTIONS",
        K::Procedures => "PROCEDURES",
        K::Warehouses => "WAREHOUSES",
        K::Users => "USERS",
        K::Roles => "ROLES",
        K::Parameters => "PARAMETERS",
        K::FileFormats => "FILE_FORMATS",
        K::Tags => "TAGS",
        K::Integrations => "INTEGRATIONS",
        K::PrimaryKeys => "PRIMARY_KEYS",
        K::Grants(_) => "GRANTS",
        K::Policies(p) => {
            return match p {
                P::Masking => "MASKING_POLICIES",
                P::RowAccess => "ROW_ACCESS_POLICIES",
                P::Session => "SESSION_POLICIES",
                P::Password => "PASSWORD_POLICIES",
                P::Network => "NETWORK_POLICIES",
                P::Authentication => "AUTHENTICATION_POLICIES",
                P::Projection => "PROJECTION_POLICIES",
                P::Aggregation => "AGGREGATION_POLICIES",
                P::Join => "JOIN_POLICIES",
                P::Unspecified => "POLICIES",
            }
            .to_string();
        }
        K::Other(raw) => return raw.clone(),
    };
    s.to_string()
}

/// Map the AST principal kind to its normalized recognition string.
fn show_principal_kind_name(kind: &crate::ast::ShowPrincipalKind) -> String {
    use crate::ast::ShowPrincipalKind as K;
    match kind {
        K::Role => "ROLE".to_string(),
        K::User => "USER".to_string(),
        K::Share => "SHARE".to_string(),
        K::DatabaseRole => "DATABASE_ROLE".to_string(),
        K::Application => "APPLICATION".to_string(),
        K::ApplicationRole => "APPLICATION_ROLE".to_string(),
        K::Other(s) => s.clone(),
    }
}

/// The object a `SHOW` is about, and its kind: the object it names after
/// its class words, the object of `SHOW GRANTS ON`, or its scope's (the
/// table of `SHOW COLUMNS IN t`, in the schema `IN t IN s` names; the
/// schema of `SHOW TABLES IN s`). `Generic` with no target where it names
/// none.
fn show_target(s: &crate::ast::AstShow, source: &str) -> (ObjectKind, Option<DdlTarget>) {
    use crate::ast::{AstShowKind, ShowGrantsObject, ShowGrantsRelation, ShowScope};
    if let Some(subject) = &s.subject {
        return (
            ObjectKind::from(&subject.kind),
            target_from_name(&subject.name, source),
        );
    }
    let scope = match &s.kind {
        AstShowKind::Grants(spec) => match &spec.relation {
            ShowGrantsRelation::On(ShowGrantsObject::Named {
                kind: Some(kind),
                name,
                ..
            }) => return (ObjectKind::from(kind), target_from_name(name, source)),
            ShowGrantsRelation::In(scope) => Some(scope),
            ShowGrantsRelation::On(ShowGrantsObject::Named { kind: None, .. })
            | ShowGrantsRelation::On(ShowGrantsObject::Account)
            | ShowGrantsRelation::CurrentUser
            | ShowGrantsRelation::To(_)
            | ShowGrantsRelation::Of(_) => None,
        },
        AstShowKind::Objects
        | AstShowKind::Tables
        | AstShowKind::ExternalTables
        | AstShowKind::DynamicTables
        | AstShowKind::IcebergTables
        | AstShowKind::EventTables
        | AstShowKind::Views
        | AstShowKind::MaterializedViews
        | AstShowKind::Columns
        | AstShowKind::Databases
        | AstShowKind::Schemas
        | AstShowKind::Sequences
        | AstShowKind::Stages
        | AstShowKind::Pipes
        | AstShowKind::Streams
        | AstShowKind::Tasks
        | AstShowKind::Functions
        | AstShowKind::Procedures
        | AstShowKind::Warehouses
        | AstShowKind::Users
        | AstShowKind::Roles
        | AstShowKind::Parameters
        | AstShowKind::FileFormats
        | AstShowKind::Tags
        | AstShowKind::Integrations
        | AstShowKind::PrimaryKeys
        | AstShowKind::Policies(_)
        | AstShowKind::Other(_) => s.scope.as_ref(),
    };
    match scope {
        Some(ShowScope::Table(name)) => (
            ObjectKind::Table,
            table_in_schema(name, s.table_schema.as_ref(), source),
        ),
        Some(ShowScope::View(name)) => (
            ObjectKind::View,
            table_in_schema(name, s.table_schema.as_ref(), source),
        ),
        Some(ShowScope::Schema(Some(name))) => (ObjectKind::Schema, target_from_name(name, source)),
        Some(ShowScope::Database(Some(name))) => {
            (ObjectKind::Database, target_from_name(name, source))
        }
        Some(ShowScope::Other {
            object: Some(kind),
            name: Some(name),
            ..
        }) => (ObjectKind::from(kind), target_from_name(name, source)),
        Some(
            ShowScope::Account
            | ShowScope::Schema(None)
            | ShowScope::Database(None)
            | ShowScope::Other { object: None, .. }
            | ShowScope::Other { name: None, .. },
        )
        | None => (ObjectKind::Generic, None),
    }
}

/// The table `name` names, placed in the schema `schema` names where its
/// own name writes no schema (`SHOW COLUMNS IN t IN s`).
fn table_in_schema(
    name: &crate::ast::AstObjectRef,
    schema: Option<&crate::ast::AstObjectRef>,
    source: &str,
) -> Option<DdlTarget> {
    let table = target_from_name(name, source)?;
    match (
        table.schema.is_none(),
        schema.and_then(|s| target_from_name(s, source)),
    ) {
        (true, Some(schema)) => Some(DdlTarget {
            schema: Some(schema.name),
            db: schema.schema,
            ..table
        }),
        (true, None) | (false, _) => Some(table),
    }
}

/// The name `name` writes, its parts joined with `.`, a part written
/// `IDENTIFIER(…)` read as the parts its text writes.
fn show_name_text(name: &crate::ast::AstObjectRef, source: &str) -> Option<String> {
    let target = target_from_name(name, source)?;
    Some(
        [
            target.db.as_deref(),
            target.schema.as_deref(),
            Some(target.name.as_str()),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("."),
    )
}

/// Lower an AST `IN <scope>` filter to its IR recognition form.
fn lower_show_scope(
    scope: &crate::ast::ShowScope,
    source: &str,
) -> crate::ir::ddl_plan::ShowScopeIr {
    use crate::ast::ShowScope as S;
    let (kind, name) = match scope {
        S::Account => ("ACCOUNT".to_string(), None),
        S::Database(n) => ("DATABASE".to_string(), n.as_ref()),
        S::Schema(n) => ("SCHEMA".to_string(), n.as_ref()),
        S::Table(n) => ("TABLE".to_string(), Some(n)),
        S::View(n) => ("VIEW".to_string(), Some(n)),
        S::Other { kind, name, .. } => (kind.clone(), name.as_ref()),
    };
    crate::ir::ddl_plan::ShowScopeIr {
        kind,
        name: name.and_then(|n| show_name_text(n, source)),
        name_span: name.map(|n| n.span),
    }
}

/// Lower an AST `SHOW [FUTURE] GRANTS …` clause to its IR form.
fn lower_show_grants(
    spec: &crate::ast::ShowGrantsSpec,
    source: &str,
) -> crate::ir::ddl_plan::ShowGrantsIr {
    use crate::ast::{ShowGrantsObject as O, ShowGrantsRelation as R};
    let mut relation = "CURRENT_USER";
    let mut on_account = false;
    let mut target_kind: Option<String> = None;
    let mut name: Option<String> = None;
    let mut name_span: Option<Span> = None;

    match &spec.relation {
        R::CurrentUser => {}
        R::On(obj) => {
            relation = "ON";
            match obj {
                O::Account => on_account = true,
                O::Named {
                    object_class,
                    name: n,
                    ..
                } => {
                    target_kind = Some(object_class.clone());
                    name = show_name_text(n, source);
                    name_span = Some(n.span);
                }
            }
        }
        R::To(p) => {
            relation = "TO";
            target_kind = Some(show_principal_kind_name(&p.kind));
            name = Some(p.name.text.clone());
            name_span = Some(p.name.span);
        }
        R::Of(p) => {
            relation = "OF";
            target_kind = Some(show_principal_kind_name(&p.kind));
            name = Some(p.name.text.clone());
            name_span = Some(p.name.span);
        }
        R::In(sc) => {
            relation = "IN";
            let inner = lower_show_scope(sc, source);
            target_kind = Some(inner.kind);
            name = inner.name;
            name_span = inner.name_span;
        }
    }

    crate::ir::ddl_plan::ShowGrantsIr {
        future: spec.future,
        relation: relation.to_string(),
        on_account,
        target_kind,
        name,
        name_span,
    }
}

/// Lower a `SHOW` statement's parser-typed recognition into the IR
/// sibling carried on [`DdlPlan::show`]. Reads the typed AST only.
fn lower_show(s: &crate::ast::AstShow, source: &str) -> crate::ir::ddl_plan::ShowPlanIr {
    let grants = match &s.kind {
        crate::ast::AstShowKind::Grants(spec) => Some(lower_show_grants(spec, source)),
        crate::ast::AstShowKind::Objects
        | crate::ast::AstShowKind::Tables
        | crate::ast::AstShowKind::ExternalTables
        | crate::ast::AstShowKind::DynamicTables
        | crate::ast::AstShowKind::IcebergTables
        | crate::ast::AstShowKind::EventTables
        | crate::ast::AstShowKind::Views
        | crate::ast::AstShowKind::MaterializedViews
        | crate::ast::AstShowKind::Columns
        | crate::ast::AstShowKind::Databases
        | crate::ast::AstShowKind::Schemas
        | crate::ast::AstShowKind::Sequences
        | crate::ast::AstShowKind::Stages
        | crate::ast::AstShowKind::Pipes
        | crate::ast::AstShowKind::Streams
        | crate::ast::AstShowKind::Tasks
        | crate::ast::AstShowKind::Functions
        | crate::ast::AstShowKind::Procedures
        | crate::ast::AstShowKind::Warehouses
        | crate::ast::AstShowKind::Users
        | crate::ast::AstShowKind::Roles
        | crate::ast::AstShowKind::Parameters
        | crate::ast::AstShowKind::FileFormats
        | crate::ast::AstShowKind::Tags
        | crate::ast::AstShowKind::Integrations
        | crate::ast::AstShowKind::PrimaryKeys
        | crate::ast::AstShowKind::Policies(_)
        | crate::ast::AstShowKind::Other(_) => None,
    };
    let scope = s
        .scope
        .as_ref()
        .map(|scope| lower_show_scope(scope, source));
    crate::ir::ddl_plan::ShowPlanIr {
        object_class: show_object_class_name(&s.kind),
        terse: s.terse_span.is_some(),
        history: s.history_span.is_some(),
        grants,
        scope,
    }
}

/// The action of a statement defining a module: a T-SQL `ALTER`
/// restating the definition alters it; `CREATE OR ALTER` creates.
fn definition_action(verb: crate::ast::AstDefinitionVerb) -> DdlAction {
    match verb {
        crate::ast::AstDefinitionVerb::Create | crate::ast::AstDefinitionVerb::CreateOrAlter => {
            DdlAction::Create
        }
        crate::ast::AstDefinitionVerb::Alter => DdlAction::Alter,
    }
}

/// The definition of a T-SQL trigger, its body left out (the body's
/// statements are analysed as statements of their own); the lowering of
/// the statement adds the body to it.
pub(crate) fn lower_mssql_trigger_definition(
    s: &crate::ast::types::AstCreateMssqlTrigger,
    source: &str,
) -> DdlPlan {
    DdlPlan {
        trigger_definition: mssql_trigger_definition(s, source),
        ..simple(
            definition_action(s.verb),
            ObjectKind::Trigger,
            target_from(s.name_span, source),
            s.node_id,
            s.span,
        )
    }
}

/// What a T-SQL trigger is on and runs at: a table's or a view's once for
/// each statement; `None` where the name of its table is not read.
fn mssql_trigger_definition(
    s: &crate::ast::types::AstCreateMssqlTrigger,
    source: &str,
) -> Option<Box<IrTriggerDefinition>> {
    use crate::ast::types::{MssqlDdlTriggerScope, MssqlTriggerEvent};
    let on = match s.ddl_scope {
        Some(MssqlDdlTriggerScope::Database) => IrTriggerOn::Database,
        Some(MssqlDdlTriggerScope::AllServer) => IrTriggerOn::Server,
        None => IrTriggerOn::Table(target_from(s.target_span, source)?),
    };
    Some(Box::new(IrTriggerDefinition {
        on,
        timing: Some(crate::relations::triggers::mssql_trigger_timing(s)),
        events: crate::relations::triggers::mssql_trigger_events(s),
        named_events: s
            .events
            .iter()
            .filter_map(|event| match event {
                MssqlTriggerEvent::Named(name) => Some(*name),
                MssqlTriggerEvent::Insert
                | MssqlTriggerEvent::Update
                | MssqlTriggerEvent::Delete => None,
            })
            .collect(),
        update_columns: Vec::new(),
        per_row: s.ddl_scope.is_none().then_some(false),
    }))
}

/// What a PostgreSQL trigger is on and runs at; `None` where the name of its
/// table is not read.
fn pg_trigger_definition(
    s: &crate::ast::AstCreatePgTrigger,
    source: &str,
) -> Option<Box<IrTriggerDefinition>> {
    let (events, _) = crate::relations::triggers::pg_trigger_events(s, source);
    let (per_row, _) = crate::relations::triggers::pg_trigger_rows(s);
    Some(Box::new(IrTriggerDefinition {
        on: IrTriggerOn::Table(target_from(s.table_name, source)?),
        timing: Some(crate::relations::triggers::pg_trigger_timing(s)),
        events,
        named_events: Vec::new(),
        update_columns: crate::relations::triggers::pg_update_columns(s).collect(),
        per_row: Some(per_row),
    }))
}

/// The relation renamed to the name at `new_name`; names not read where that is
/// no name.
fn renamed_relation(new_name: Span, source: &str) -> DdlSchemaMutation {
    match target_from(new_name, source) {
        Some(new_target) => DdlSchemaMutation::RenameTo {
            new_target,
            source: None,
        },
        None => DdlSchemaMutation::NamesUnread,
    }
}

/// What a column's `SET TAG t = 'v', …` or `UNSET TAG t, …` does to it: a tag
/// written with a value is set, one without is unset.
fn column_tags_changed(
    column: Span,
    tags: &[crate::ast::AstTagRef],
    source: &str,
) -> Vec<DdlSchemaMutation> {
    let Some(column_name) = source_slice(source, column).map(str::to_string) else {
        return vec![DdlSchemaMutation::ColumnsUnread];
    };
    let (set, unset): (Vec<_>, Vec<_>) = tags.iter().cloned().partition(|tag| tag.value.is_some());
    let set = (!set.is_empty()).then(|| DdlSchemaMutation::SetColumnTags {
        column_name: column_name.clone(),
        tags: written_tags(&set, source),
    });
    let unset = (!unset.is_empty()).then(|| DdlSchemaMutation::UnsetColumnTags {
        column_name,
        tags: written_tags(&unset, source),
    });
    set.into_iter().chain(unset).collect()
}

/// The view's rename, the column its `RENAME [COLUMN] a TO b` renames, the tags
/// an `ALTER COLUMN` sets or unsets; names not read for a new definition (its
/// columns may be other names) and an action kept as written, columns not
/// read for a column added or dropped; no mutation for any other action of an
/// `ALTER VIEW`.
fn alter_view_schema_mutations(
    action: &crate::ast::AstAlterViewActionKind,
    source: &str,
) -> Vec<DdlSchemaMutation> {
    use crate::ast::AstAlterViewActionKind as K;
    match action {
        K::RenameColumn {
            old_name_span,
            new_name_span,
            ..
        } => renamed_column(*old_name_span, *new_name_span, source),
        K::RenameTo { new_name_span, .. } => vec![renamed_relation(*new_name_span, source)],
        K::Definition(_) | K::OpaqueRemainder { .. } => vec![DdlSchemaMutation::NamesUnread],
        K::AlterColumn {
            column: Some(column),
            tags,
            ..
        } => column_tags_changed(*column, tags, source),
        K::AlterColumn { column: None, .. } | K::AddColumn { .. } => {
            vec![DdlSchemaMutation::ColumnsUnread]
        }
        K::SetOptions { .. }
        | K::SetTblProperties { .. }
        | K::UnsetTblProperties { .. }
        | K::AlterColumnSetOptions { .. }
        | K::SetSecure { .. }
        | K::UnsetSecure { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::SetChangeTracking { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::AddRowAccessPolicy { .. }
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::SetAggregationPolicy { .. }
        | K::UnsetAggregationPolicy { .. }
        | K::SetJoinPolicy { .. }
        | K::UnsetJoinPolicy { .. }
        | K::DataMetricFunction { .. }
        | K::OwnerTo { .. } => Vec::new(),
    }
}

/// What an `ALTER SCHEMA` does to the names of the relations it holds:
/// names not read where it renames or swaps the schema, takes a securable
/// from another (T-SQL's `TRANSFER`), or where its action is kept as
/// written; no mutation for any other.
fn alter_schema_schema_mutations(
    action: &crate::ast::AstAlterSchemaActionKind,
    source: &str,
) -> Vec<DdlSchemaMutation> {
    use crate::ast::AstAlterSchemaActionKind as K;
    match action {
        K::RenameTo { new_name_span, .. } => vec![renamed_to(*new_name_span, source)],
        K::SwapWith {
            other_schema_span, ..
        } => vec![swapped_with(*other_schema_span, source)],
        K::Transfer { .. } | K::Unknown(_) => vec![DdlSchemaMutation::NamesUnread],
        K::SetProperties { .. }
        | K::UnsetProperties { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::EnableManagedAccess { .. }
        | K::DisableManagedAccess { .. }
        | K::SetManagedAccess { .. }
        | K::UnsetManagedAccess { .. }
        | K::SetDbProperties { .. }
        | K::SetManagedLocation { .. }
        | K::OwnerTo { .. }
        | K::PredictiveOptimization { .. }
        | K::DefaultCollation { .. }
        | K::SetTags { .. }
        | K::UnsetTags { .. } => Vec::new(),
    }
}

/// The rename of a schema or a database to the name at `span`; names not
/// read where it is not read.
fn renamed_to(span: Span, source: &str) -> DdlSchemaMutation {
    match target_from(span, source) {
        Some(new_target) => DdlSchemaMutation::RenameTo {
            new_target,
            source: None,
        },
        None => DdlSchemaMutation::NamesUnread,
    }
}

/// The swap of a schema or a database with the one named at `span`; names
/// not read where it is not read.
fn swapped_with(span: Span, source: &str) -> DdlSchemaMutation {
    match target_from(span, source) {
        Some(other) => DdlSchemaMutation::SwapWith { other },
        None => DdlSchemaMutation::NamesUnread,
    }
}

/// [`alter_schema_schema_mutations`] for `ALTER DATABASE`; a refresh of a
/// replica loads another database's relations under its names.
fn alter_database_schema_mutations(
    action: &crate::ast::AstAlterDatabaseActionKind,
    source: &str,
) -> Vec<DdlSchemaMutation> {
    use crate::ast::AstAlterDatabaseActionKind as K;
    match action {
        K::RenameTo { new_name_span, .. } | K::ModifyName { new_name_span, .. } => {
            vec![renamed_to(*new_name_span, source)]
        }
        K::SwapWith { other_db_span, .. } => vec![swapped_with(*other_db_span, source)],
        K::Refresh { .. } | K::Unknown(_) => vec![DdlSchemaMutation::NamesUnread],
        K::SetProperties { .. }
        | K::UnsetProperties { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::EnableReplication { .. }
        | K::DisableReplication { .. }
        | K::EnableFailover { .. }
        | K::DisableFailover { .. }
        | K::Primary { .. } => Vec::new(),
    }
}

/// [`alter_view_schema_mutations`] for `ALTER DYNAMIC TABLE`, which may also
/// swap two tables.
fn alter_dynamic_table_schema_mutations(
    action: &crate::ast::AstAlterDynamicTableActionKind,
    source: &str,
) -> Vec<DdlSchemaMutation> {
    use crate::ast::AstAlterDynamicTableActionKind as K;
    match action {
        K::RenameTo { new_name_span, .. } => vec![renamed_relation(*new_name_span, source)],
        K::SwapWith {
            other_table_span, ..
        } => vec![match target_from(*other_table_span, source) {
            Some(other) => DdlSchemaMutation::SwapWith { other },
            None => DdlSchemaMutation::NamesUnread,
        }],
        K::Unknown { .. } => vec![DdlSchemaMutation::NamesUnread],
        K::SetColumnTag {
            column_name_span,
            tags,
            ..
        }
        | K::UnsetColumnTag {
            column_name_span,
            tags,
            ..
        } => column_tags_changed(*column_name_span, tags, source),
        K::Suspend { .. }
        | K::Resume { .. }
        | K::Refresh { .. }
        | K::Set { .. }
        | K::Unset { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::ClusterBy { .. }
        | K::DropClusteringKey { .. }
        | K::SuspendRecluster { .. }
        | K::ResumeRecluster { .. }
        | K::SetColumnComment { .. }
        | K::UnsetColumnComment { .. }
        | K::AddRowAccessPolicy { .. }
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::SetAggregationPolicy { .. }
        | K::UnsetAggregationPolicy { .. }
        | K::SetColumnMaskingPolicy { .. }
        | K::UnsetColumnMaskingPolicy { .. }
        | K::SetColumnProjectionPolicy { .. }
        | K::UnsetColumnProjectionPolicy { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::AddSearchOptimization { .. }
        | K::DropSearchOptimization { .. }
        | K::SuspendSearchOptimization { .. }
        | K::ResumeSearchOptimization { .. } => Vec::new(),
    }
}

/// [`alter_view_schema_mutations`] for `ALTER MATERIALIZED VIEW`.
fn alter_materialized_view_schema_mutations(
    action: &crate::ast::AstAlterMaterializedViewActionKind,
    source: &str,
) -> Vec<DdlSchemaMutation> {
    use crate::ast::AstAlterMaterializedViewActionKind as K;
    match action {
        K::RenameColumn {
            old_name_span,
            new_name_span,
            ..
        } => renamed_column(*old_name_span, *new_name_span, source),
        K::RenameTo { new_name_span, .. } => vec![renamed_relation(*new_name_span, source)],
        K::OpaqueRemainder { .. } => vec![DdlSchemaMutation::NamesUnread],
        K::SetOptions { .. }
        | K::SetTblProperties { .. }
        | K::UnsetTblProperties { .. }
        | K::AddRowAccessPolicy { .. }
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::AlterColumn { .. }
        | K::SetSecure { .. }
        | K::UnsetSecure { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::OwnerTo { .. } => Vec::new(),
    }
}

/// The name an `ALTER VIEW … RENAME TO` gives the view.
fn alter_view_renamed_to(
    action: &crate::ast::AstAlterViewActionKind,
    source: &str,
) -> Option<DdlTarget> {
    use crate::ast::AstAlterViewActionKind as K;
    match action {
        K::RenameTo { new_name_span, .. } => target_from(*new_name_span, source),
        K::RenameColumn { .. }
        | K::Definition(_)
        | K::OpaqueRemainder { .. }
        | K::SetOptions { .. }
        | K::SetTblProperties { .. }
        | K::UnsetTblProperties { .. }
        | K::AlterColumnSetOptions { .. }
        | K::SetSecure { .. }
        | K::UnsetSecure { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::SetChangeTracking { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::AddRowAccessPolicy { .. }
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::SetAggregationPolicy { .. }
        | K::UnsetAggregationPolicy { .. }
        | K::SetJoinPolicy { .. }
        | K::UnsetJoinPolicy { .. }
        | K::AlterColumn { .. }
        | K::AddColumn { .. }
        | K::DataMetricFunction { .. }
        | K::OwnerTo { .. } => None,
    }
}

/// [`alter_view_renamed_to`] for `ALTER MATERIALIZED VIEW`.
fn alter_materialized_view_renamed_to(
    action: &crate::ast::AstAlterMaterializedViewActionKind,
    source: &str,
) -> Option<DdlTarget> {
    use crate::ast::AstAlterMaterializedViewActionKind as K;
    match action {
        K::RenameTo { new_name_span, .. } => target_from(*new_name_span, source),
        K::RenameColumn { .. }
        | K::OpaqueRemainder { .. }
        | K::SetOptions { .. }
        | K::SetTblProperties { .. }
        | K::UnsetTblProperties { .. }
        | K::AddRowAccessPolicy { .. }
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::AlterColumn { .. }
        | K::SetSecure { .. }
        | K::UnsetSecure { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::OwnerTo { .. } => None,
    }
}

/// The name an `ALTER REPLICATION GROUP` or `ALTER FAILOVER GROUP … RENAME
/// TO` gives the group.
fn replication_group_renamed_to(
    action: &crate::ast::AstReplicationFailoverGroupActionKind,
    source: &str,
) -> Option<DdlTarget> {
    use crate::ast::AstReplicationFailoverGroupActionKind as K;
    match action {
        K::RenameTo { new_name_span, .. } => target_from(*new_name_span, source),
        K::Set { .. }
        | K::Unset { .. }
        | K::AddTo { .. }
        | K::RemoveFrom { .. }
        | K::Move { .. }
        | K::Refresh { .. }
        | K::Suspend { .. }
        | K::Resume { .. }
        | K::Primary { .. }
        | K::Unknown(_) => None,
    }
}

/// The name an `ALTER DOMAIN … RENAME TO` gives the domain.
fn alter_domain_renamed_to(
    action: &crate::ast::AlterDomainAction,
    source: &str,
) -> Option<DdlTarget> {
    use crate::ast::AlterDomainAction as A;
    match action {
        A::RenameTo { new_name, .. } => target_from(*new_name, source),
        A::SetDefault { .. }
        | A::DropDefault { .. }
        | A::SetNotNull { .. }
        | A::DropNotNull { .. }
        | A::AddConstraint { .. }
        | A::DropConstraint { .. }
        | A::RenameConstraint { .. }
        | A::ValidateConstraint { .. }
        | A::OwnerTo { .. }
        | A::SetSchema { .. } => None,
    }
}

/// The name an `ALTER INDEX … RENAME TO` gives the index.
fn alter_index_renamed_to(
    action: &crate::ast::AlterIndexAction,
    source: &str,
) -> Option<DdlTarget> {
    use crate::ast::AlterIndexAction as A;
    use crate::ast::AlterIndexSubAction as S;
    match action {
        A::Named { sub_action, .. } => match sub_action {
            S::RenameTo { new_name, .. } => target_from(*new_name, source),
            S::SetTablespace { .. }
            | S::AttachPartition { .. }
            | S::DependsOnExtension { .. }
            | S::SetParams { .. }
            | S::ResetParams { .. }
            | S::AlterColumnStatistics { .. } => None,
        },
        A::AllInTablespace { .. } | A::OnObject { .. } => None,
    }
}

/// The column the name at `old` names renamed to the one at `new`; its
/// columns not read where either name is not.
fn renamed_column(old: Span, new: Span, source: &str) -> Vec<DdlSchemaMutation> {
    let name = |span: Span| {
        source
            .get(span.start as usize..span.end as usize)
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
    };
    match (name(old), name(new)) {
        (Some(from), Some(to)) => vec![DdlSchemaMutation::RenameColumn { from, to }],
        (Some(_) | None, None) | (None, Some(_)) => vec![DdlSchemaMutation::ColumnsUnread],
    }
}

/// The plan of an `ALTER` of `kind`, an object read as a property bag: a
/// rename where it renames the object, a change to it otherwise.
fn lower_alter_named_object(
    s: &crate::ast::AstAlterNamedObject,
    kind: ObjectKind,
    source: &str,
) -> DdlPlan {
    use crate::ast::AstNamedObjectAlterAction as A;
    let (action, renamed) = match s.action {
        A::RenameTo { new_name_span } => (DdlAction::Rename, target_from(new_name_span, source)),
        A::Set | A::Unset => (DdlAction::Alter, None),
    };
    let mut plan = simple(
        action,
        kind,
        target_from(s.name_span, source),
        s.node_id,
        s.span,
    );
    plan.options.if_exists = s.if_exists_span.is_some();
    plan.renamed_to = renamed.clone();
    plan.schema_mutations = renamed
        .map(|new_target| DdlSchemaMutation::RenameTo {
            new_target,
            source: None,
        })
        .into_iter()
        .collect();
    plan
}

/// The path the action `kind` moves the table's own files to (`SET
/// LOCATION '…'`), its string quotes included; none for any other action,
/// a partition's location among them.
fn table_location_set(kind: &crate::ast::AstAlterTableActionKind) -> &[Span] {
    use crate::ast::AstAlterTableActionKind as K;
    use crate::ast::AstNamedTableAction as N;
    match kind {
        K::NamedAction {
            kind: N::SetLocation,
            location_spans,
            ..
        } => location_spans,
        K::NamedAction { .. }
        | K::TriggerState { .. }
        | K::RenameTo { .. }
        | K::RenameColumn { .. }
        | K::ChangeColumn { .. }
        | K::SwapWith { .. }
        | K::AddColumn { .. }
        | K::DropColumn { .. }
        | K::AlterColumn { .. }
        | K::AlterColumnList { .. }
        | K::AddConstraint { .. }
        | K::DropConstraint { .. }
        | K::ClusterBy { .. }
        | K::DropClusteringKey { .. }
        | K::SuspendRecluster { .. }
        | K::ResumeRecluster { .. }
        | K::Set { .. }
        | K::Unset { .. }
        | K::AddRowAccessPolicy(_)
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::SetRowFilter { .. }
        | K::DropRowFilter { .. }
        | K::SetAggregationPolicy { .. }
        | K::UnsetAggregationPolicy { .. }
        | K::SetJoinPolicy { .. }
        | K::UnsetJoinPolicy { .. }
        | K::SetColumnMaskingPolicy(_)
        | K::UnsetColumnMaskingPolicy { .. }
        | K::SetColumnMask { .. }
        | K::AddColumnMasked { .. }
        | K::DropColumnMask { .. }
        | K::SetColumnProjectionPolicy(_)
        | K::UnsetColumnProjectionPolicy { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::SetColumnTag { .. }
        | K::UnsetColumnTag { .. }
        | K::AddSearchOptimization { .. }
        | K::DropSearchOptimization { .. }
        | K::SetDataMetricSchedule { .. }
        | K::UnsetDataMetricSchedule { .. }
        | K::AddDataMetricFunction { .. }
        | K::DropDataMetricFunction { .. }
        | K::AddStorageLifecyclePolicy { .. }
        | K::DropStorageLifecyclePolicy { .. }
        | K::SetOptions { .. }
        | K::SetDefaultCollate { .. }
        | K::DropPrimaryKey { .. }
        | K::AlterColumnSetOptions { .. }
        | K::AlterColumnDropNotNull { .. }
        | K::AlterColumnSetDataType { .. }
        | K::AlterColumnSetDefault { .. }
        | K::AlterColumnDropDefault { .. }
        | K::SetTblProperties { .. }
        | K::UnsetTblProperties { .. }
        | K::RowLevelSecurity { .. }
        | K::OwnerTo { .. }
        | K::SetSchema { .. }
        | K::AttachPartition { .. }
        | K::DetachPartition { .. }
        | K::SwitchTo { .. }
        | K::GovernanceSpan { .. }
        | K::Unknown { .. } => &[],
    }
}

fn simple(
    action: DdlAction,
    object_kind: ObjectKind,
    target: Option<DdlTarget>,
    node_id: crate::ast::NodeId,
    span: Span,
) -> DdlPlan {
    DdlPlan {
        action,
        object_kind,
        target,
        body: Vec::new(),
        options: DdlOptions::default(),
        node_id,
        span,
        renamed_to: None,
        instance_of: None,
        schema_mutations: Vec::new(),
        mssql_set_option: None,
        mssql_principal_source: None,
        principal_options: None,
        domain: None,
        type_definition: None,
        pg_index: None,
        pg_trigger: None,
        pg_trigger_state: None,
        statistics: None,
        trigger_definition: None,
        drop_trigger: None,
        bq_assert: None,
        bq_create_model: None,
        bq_export_data: None,
        bq_options: None,
        show: None,
        synonym: None,
        truncated: Vec::new(),
        locations: Vec::new(),
    }
}

#[inline]
fn plan(
    action: DdlAction,
    object_kind: ObjectKind,
    target: Option<DdlTarget>,
    options: DdlOptions,
    node_id: crate::ast::NodeId,
    span: Span,
) -> DdlPlan {
    DdlPlan {
        action,
        object_kind,
        target,
        body: Vec::new(),
        options,
        node_id,
        span,
        renamed_to: None,
        instance_of: None,
        schema_mutations: Vec::new(),
        mssql_set_option: None,
        mssql_principal_source: None,
        principal_options: None,
        domain: None,
        type_definition: None,
        pg_index: None,
        pg_trigger: None,
        pg_trigger_state: None,
        statistics: None,
        trigger_definition: None,
        drop_trigger: None,
        bq_assert: None,
        bq_create_model: None,
        bq_export_data: None,
        bq_options: None,
        show: None,
        synonym: None,
        truncated: Vec::new(),
        locations: Vec::new(),
    }
}

/// Build a [`DdlPlan`] with the body slot populated. Used by
/// body-bearing variants (`BEGIN ... END`, `IF`, `WHILE`,
/// `CREATE PROCEDURE`, …) so [`DdlPlan::body`] reflects the
/// AST's nested statement structure.
#[inline]
fn with_body(
    action: DdlAction,
    object_kind: ObjectKind,
    target: Option<DdlTarget>,
    body: Vec<Rc<StatementPlan>>,
    node_id: crate::ast::NodeId,
    span: Span,
) -> DdlPlan {
    DdlPlan {
        action,
        object_kind,
        target,
        body,
        options: DdlOptions::default(),
        node_id,
        span,
        renamed_to: None,
        instance_of: None,
        schema_mutations: Vec::new(),
        mssql_set_option: None,
        mssql_principal_source: None,
        principal_options: None,
        domain: None,
        type_definition: None,
        pg_index: None,
        pg_trigger: None,
        pg_trigger_state: None,
        statistics: None,
        trigger_definition: None,
        drop_trigger: None,
        bq_assert: None,
        bq_create_model: None,
        bq_export_data: None,
        bq_options: None,
        show: None,
        synonym: None,
        truncated: Vec::new(),
        locations: Vec::new(),
    }
}

/// The word a drop is written with for what depends on the object.
struct WrittenMode {
    cascade: bool,
    restrict: bool,
}

fn written_mode(mode: Option<crate::ast::AstCascadeMode>) -> WrittenMode {
    use crate::ast::AstCascadeMode as M;
    let (cascade, restrict) = match mode {
        Some(M::Cascade) => (true, false),
        Some(M::Restrict) => (false, true),
        None => (false, false),
    };
    WrittenMode { cascade, restrict }
}

/// AST → IR-internal closed-enum projection for
/// [`crate::ast::AlterDomainAction`]. Exhaustive `match`; new AST
/// variants break the build until classified here. The
/// `DropConstraint` arm carries its own per-action `cascade`
/// discriminator — the statement-level `DROP DOMAIN x CASCADE` is
/// plumbed via [`crate::ir::ddl_plan::DdlOptions::cascade`] instead.
fn project_ast_alter_domain_action(
    action: &crate::ast::AlterDomainAction,
) -> crate::ir::ddl_plan::IrDomainAlterAction {
    use crate::ast::AlterDomainAction as A;
    use crate::ir::ddl_plan::IrDomainAlterAction as I;
    match action {
        A::SetDefault { .. } => I::SetDefault,
        A::DropDefault { .. } => I::DropDefault,
        A::SetNotNull { .. } => I::SetNotNull,
        A::DropNotNull { .. } => I::DropNotNull,
        A::AddConstraint { .. } => I::AddConstraint,
        A::DropConstraint {
            cascade_restrict, ..
        } => I::DropConstraint {
            cascade: match cascade_restrict {
                Some(crate::ast::PgCascadeRestrict::Cascade) => true,
                Some(crate::ast::PgCascadeRestrict::Restrict) | None => false,
            },
        },
        A::RenameConstraint { .. } => I::RenameConstraint,
        A::ValidateConstraint { .. } => I::ValidateConstraint,
        A::OwnerTo { .. } => I::OwnerTo,
        A::RenameTo { .. } => I::RenameTo,
        A::SetSchema { .. } => I::SetSchema,
    }
}

/// AST → IR-internal closed-enum projection for
/// [`crate::ast::AlterIndexAction`] (top-level) + the inner
/// [`crate::ast::AlterIndexSubAction`]. Exhaustive `match`; new AST
/// variants break the build until classified here. Postgres `ALTER
/// INDEX` grammar permits one sub-action per statement, so this
/// returns a single value rather than a `Vec`.
fn project_ast_alter_index_action(
    action: &crate::ast::AlterIndexAction,
) -> crate::ir::ddl_plan::IrIndexAlterAction {
    use crate::ast::AlterIndexAction as A;
    use crate::ast::AlterIndexSubAction as S;
    use crate::ir::ddl_plan::IrIndexAlterAction as I;
    match action {
        A::Named { sub_action, .. } => match sub_action {
            S::RenameTo { .. } => I::RenameTo,
            S::SetTablespace { .. } => I::SetTablespace,
            S::AttachPartition { .. } => I::AttachPartition,
            S::DependsOnExtension { .. } => I::DependsOnExtension,
            S::SetParams { .. } => I::SetParams,
            S::ResetParams { .. } => I::ResetParams,
            S::AlterColumnStatistics { .. } => I::AlterColumnStatistics,
        },
        A::AllInTablespace { .. } => I::AllInTablespace,
        A::OnObject { maintenance, .. } => {
            use crate::ast::AlterIndexMaintenance as M;
            match maintenance {
                M::Rebuild => I::Rebuild,
                M::Reorganize => I::Reorganize,
                M::Disable => I::Disable,
                M::Set => I::SetOptions,
            }
        }
    }
}

/// AST → IR-internal closed-enum projection for
/// [`crate::ast::PgAlterTriggerAction`]. Exhaustive `match`; new AST
/// variants break the build until classified here. Postgres
/// `ALTER TRIGGER` grammar permits one sub-action per statement, so
/// this returns a single value rather than a `Vec`.
fn project_ast_alter_trigger_action(
    action: &crate::ast::PgAlterTriggerAction,
) -> crate::ir::ddl_plan::IrTriggerAlterAction {
    use crate::ast::PgAlterTriggerAction as A;
    use crate::ir::ddl_plan::IrTriggerAlterAction as I;
    match action {
        A::RenameTo { .. } => I::RenameTo,
        A::DependsOnExtension { .. } => I::DependsOnExtension,
    }
}

/// The state `action` sets for the triggers `target` takes, those of `table`.
pub(super) fn trigger_state_detail(
    action: crate::ast::PgAlterTableTriggerStateAction,
    target: &crate::ast::PgAlterTableTriggerStateTarget,
    table: DdlTarget,
) -> crate::ir::ddl_plan::IrTriggerStateDetail {
    use crate::ast::PgAlterTableTriggerStateTarget as Target;
    use crate::ir::ddl_plan::IrTriggersNamed;
    crate::ir::ddl_plan::IrTriggerStateDetail {
        action: project_ast_trigger_state_action(action),
        triggers: match target {
            Target::Named(names) => IrTriggersNamed::Named(names.clone()),
            Target::All => IrTriggersNamed::All,
            Target::User => IrTriggersNamed::User,
        },
        on: IrTriggerOn::Table(table),
    }
}

/// AST → IR-internal closed-enum projection for
/// [`crate::ast::PgAlterTableTriggerStateAction`]. Exhaustive `match`;
/// new AST variants break the build until classified here.
fn project_ast_trigger_state_action(
    action: crate::ast::PgAlterTableTriggerStateAction,
) -> crate::ir::ddl_plan::IrTriggerStateAction {
    use crate::ast::PgAlterTableTriggerStateAction as A;
    use crate::ir::ddl_plan::IrTriggerStateAction as I;
    match action {
        A::Disable => I::Disable,
        A::Enable => I::Enable,
        A::EnableAlways => I::EnableAlways,
        A::EnableReplica => I::EnableReplica,
    }
}

/// AST → IR-internal closed-enum projection for
/// [`crate::ast::PgSetKind`]. Exhaustive `match`; new AST variants
/// break the build until classified here.
/// AST → IR-internal closed-enum projection for
/// [`crate::ast::AstMssqlSetOptionKind`]. Exhaustive `match`; new AST
/// variants break the build until classified here.
fn project_ast_set_option_kind(
    kind: crate::ast::AstMssqlSetOptionKind,
) -> crate::ir::ddl_plan::MssqlSetOptionKindIr {
    use crate::ast::AstMssqlSetOptionKind as A;
    use crate::ir::ddl_plan::MssqlSetOptionKindIr as I;
    match kind {
        A::IdentityInsert => I::IdentityInsert,
        A::NoCount => I::NoCount,
        A::XactAbort => I::XactAbort,
        A::AnsiNulls => I::AnsiNulls,
        A::QuotedIdentifier => I::QuotedIdentifier,
        A::ArithAbort => I::ArithAbort,
        A::ConcatNullYieldsNull => I::ConcatNullYieldsNull,
        A::LockTimeout => I::LockTimeout,
        A::DeadlockPriority => I::DeadlockPriority,
        A::RowCount => I::RowCount,
        A::TransactionIsolationLevel => I::TransactionIsolationLevel,
        A::Other => I::Other,
    }
}

fn project_ast_set_option_value(
    value: crate::ast::AstMssqlSetOptionValue,
) -> crate::ir::ddl_plan::MssqlSetOptionValueIr {
    use crate::ast::AstMssqlSetOptionValue as A;
    use crate::ir::ddl_plan::MssqlSetOptionValueIr as I;
    match value {
        A::On => I::On,
        A::Off => I::Off,
        A::NumericLiteral => I::NumericLiteral,
        A::Identifier => I::Identifier,
        A::Unparsed => I::Unparsed,
    }
}

fn project_ast_isolation_level(
    level: crate::ast::AstMssqlIsolationLevel,
) -> crate::ir::ddl_plan::MssqlIsolationLevelIr {
    use crate::ast::AstMssqlIsolationLevel as A;
    use crate::ir::ddl_plan::MssqlIsolationLevelIr as I;
    match level {
        A::ReadUncommitted => I::ReadUncommitted,
        A::ReadCommitted => I::ReadCommitted,
        A::RepeatableRead => I::RepeatableRead,
        A::Snapshot => I::Snapshot,
        A::Serializable => I::Serializable,
    }
}

fn project_ast_principal_source(
    source: crate::ast::AstMssqlPrincipalSource,
) -> crate::ir::ddl_plan::MssqlPrincipalSourceIr {
    use crate::ast::AstMssqlPrincipalSource as A;
    use crate::ir::ddl_plan::MssqlPrincipalSourceIr as I;
    match source {
        A::FromExternalProvider => I::FromExternalProvider,
        A::WithPassword => I::WithPassword,
        A::FromCertificate => I::FromCertificate,
        A::FromAsymmetricKey => I::FromAsymmetricKey,
        A::FromWindows => I::FromWindows,
        A::ForLogin { .. } => I::ForLogin,
        A::WithoutLogin => I::WithoutLogin,
        A::Unparsed => I::Unparsed,
    }
}

fn project_ast_principal_kind(
    kind: crate::ast::types::PrincipalKind,
) -> crate::ir::ddl_plan::PrincipalKindIr {
    use crate::ast::types::PrincipalKind as A;
    use crate::ir::ddl_plan::PrincipalKindIr as I;
    match kind {
        A::User => I::User,
        A::Role => I::Role,
        A::Login => I::Login,
        A::Group => I::Group,
        A::ApplicationRole => I::ApplicationRole,
        A::DatabaseRole => I::DatabaseRole,
    }
}

fn surface_for_principal_kind(kind: crate::ast::types::PrincipalKind) -> ObjectKind {
    use crate::ast::types::PrincipalKind as A;
    match kind {
        A::User => ObjectKind::User,
        A::Role => ObjectKind::Role,
        A::Group => ObjectKind::Group,
        A::Login => ObjectKind::Generic,
        // Application roles and Snowflake database roles ride the Role
        // surface; the facts-level principal kind keeps the distinction.
        A::ApplicationRole => ObjectKind::Role,
        A::DatabaseRole => ObjectKind::Role,
    }
}

fn literal_content_span(span: Span, source: &str) -> String {
    let start = span.start as usize;
    let end = span.end as usize;
    if start <= end && end <= source.len() {
        source[start..end].to_string()
    } else {
        String::new()
    }
}

fn build_principal_options_ir(
    ast_kind: crate::ast::types::PrincipalKind,
    server_scope: bool,
    membership: Option<&crate::ast::types::AstPrincipalMembership>,
    options: &crate::ast::types::CreatePrincipalOptions,
    source: &str,
) -> crate::ir::ddl_plan::PrincipalOptionsIr {
    use crate::ast::types::{AstPrincipalEnabledState, AstPrincipalMembershipKind};
    use crate::ir::ddl_plan::{
        PrincipalEnabledStateIr, PrincipalMembershipActionIr, PrincipalMembershipIr,
    };
    crate::ir::ddl_plan::PrincipalOptionsIr {
        principal_kind: project_ast_principal_kind(ast_kind),
        password_literal: options
            .password_literal
            .map(|sp| literal_content_span(sp, source)),
        password_set: options.password_set,
        mysql_host: options
            .mysql_host
            .map(|sp| (literal_content_span(sp, source), sp)),
        server_scope,
        membership: membership.map(|m| PrincipalMembershipIr {
            action: match m.kind {
                AstPrincipalMembershipKind::AddMember => PrincipalMembershipActionIr::AddMember,
                AstPrincipalMembershipKind::DropMember => PrincipalMembershipActionIr::DropMember,
            },
            member: literal_content_span(m.member_span, source),
        }),
        enabled_state: options.enabled_state.map(|s| match s {
            AstPrincipalEnabledState::Enable => PrincipalEnabledStateIr::Enable,
            AstPrincipalEnabledState::Disable => PrincipalEnabledStateIr::Disable,
        }),
        role_attributes: options
            .role_attributes
            .iter()
            .map(|a| crate::ir::ddl_plan::RoleAttributeIr {
                kind: project_ast_role_attribute_kind(a.kind),
                negated: a.negated,
            })
            .collect(),
        snowflake_user: options
            .snowflake_user
            .as_ref()
            .filter(|s| s.has_property())
            .map(|s| lower_snowflake_user_options(s, source)),
        mssql_login: options
            .mssql_login
            .as_ref()
            .map(|s| lower_mssql_login_options(s, source)),
    }
}

fn lower_mssql_login_options(
    s: &crate::ast::types::AstMssqlLoginOptions,
    source: &str,
) -> crate::ir::ddl_plan::MssqlLoginOptionsIr {
    // `ON` → true, `OFF` → false; any other value projects to `None`.
    let on_off = |sp: Option<crate::lexer::Span>| {
        sp.and_then(|sp| {
            let v = literal_content_span(sp, source);
            if v.eq_ignore_ascii_case("ON") {
                Some(true)
            } else if v.eq_ignore_ascii_case("OFF") {
                Some(false)
            } else {
                None
            }
        })
    };
    crate::ir::ddl_plan::MssqlLoginOptionsIr {
        check_policy: on_off(s.check_policy),
        check_expiration: on_off(s.check_expiration),
    }
}

fn lower_snowflake_user_options(
    s: &crate::ast::types::AstSnowflakeUserOptions,
    source: &str,
) -> crate::ir::ddl_plan::SnowflakeUserOptionsIr {
    use crate::ast::types::AstSecondaryRolesMode;
    use crate::ir::ddl_plan::SecondaryRolesModeIr;
    let num = |sp: Option<crate::lexer::Span>| {
        sp.and_then(|sp| literal_content_span(sp, source).trim().parse::<u64>().ok())
    };
    let boolean = |sp: Option<crate::lexer::Span>| {
        sp.and_then(|sp| {
            let v = literal_content_span(sp, source);
            if v.eq_ignore_ascii_case("TRUE") {
                Some(true)
            } else if v.eq_ignore_ascii_case("FALSE") {
                Some(false)
            } else {
                None
            }
        })
    };
    let text = |sp: Option<crate::lexer::Span>| {
        sp.map(|sp| literal_content_span(sp, source))
            .filter(|t| !t.is_empty())
    };
    crate::ir::ddl_plan::SnowflakeUserOptionsIr {
        default_role: text(s.default_role),
        default_secondary_roles: s.default_secondary_roles.map(|m| match m {
            AstSecondaryRolesMode::All => SecondaryRolesModeIr::All,
            AstSecondaryRolesMode::None => SecondaryRolesModeIr::None,
        }),
        must_change_password: boolean(s.must_change_password),
        disabled: boolean(s.disabled),
        user_type: text(s.user_type),
        mins_to_bypass_mfa: num(s.mins_to_bypass_mfa),
        days_to_expiry: num(s.days_to_expiry),
        mins_to_unlock: num(s.mins_to_unlock),
        rsa_public_key_set: s.rsa_public_key_set,
        rsa_public_key_2_set: s.rsa_public_key_2_set,
        network_policy: text(s.network_policy.as_ref().map(|policy| policy.span)),
        network_policy_unset: s.network_policy_unset,
    }
}

fn project_ast_role_attribute_kind(
    k: crate::ast::types::AstRoleAttributeKind,
) -> crate::ir::ddl_plan::RoleAttributeKindIr {
    use crate::ast::types::AstRoleAttributeKind as A;
    use crate::ir::ddl_plan::RoleAttributeKindIr as I;
    match k {
        A::Superuser => I::Superuser,
        A::CreateDb => I::CreateDb,
        A::CreateRole => I::CreateRole,
        A::Login => I::Login,
        A::Inherit => I::Inherit,
        A::Replication => I::Replication,
        A::BypassRls => I::BypassRls,
    }
}

fn lower_create_principal(s: &crate::ast::types::AstCreatePrincipal, source: &str) -> DdlPlan {
    let object_kind = surface_for_principal_kind(s.principal_kind);
    let mssql_principal_source = s.options.mssql_source.map(project_ast_principal_source);
    let principal_options = Some(build_principal_options_ir(
        s.principal_kind,
        s.server_scope,
        None,
        &s.options,
        source,
    ));
    DdlPlan {
        action: DdlAction::Create,
        object_kind,
        target: target_from(s.name_span, source),
        body: Vec::new(),
        options: DdlOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists),
            ..DdlOptions::default()
        },
        node_id: s.node_id,
        span: s.span,
        renamed_to: None,
        instance_of: None,
        schema_mutations: Vec::new(),
        mssql_set_option: None,
        mssql_principal_source,
        principal_options,
        domain: None,
        type_definition: None,
        pg_index: None,
        pg_trigger: None,
        pg_trigger_state: None,
        statistics: None,
        trigger_definition: None,
        drop_trigger: None,
        bq_assert: None,
        bq_create_model: None,
        bq_export_data: None,
        bq_options: None,
        show: None,
        synonym: None,
        truncated: Vec::new(),
        locations: Vec::new(),
    }
}

fn lower_alter_principal(s: &crate::ast::types::AstAlterPrincipal, source: &str) -> DdlPlan {
    let object_kind = surface_for_principal_kind(s.principal_kind);
    let mssql_principal_source = s.options.mssql_source.map(project_ast_principal_source);
    let principal_options = Some(build_principal_options_ir(
        s.principal_kind,
        s.server_scope,
        s.membership.as_ref(),
        &s.options,
        source,
    ));
    DdlPlan {
        action: DdlAction::Alter,
        object_kind,
        target: target_from(s.name_span, source),
        body: Vec::new(),
        options: DdlOptions {
            if_exists: s.if_exists,
            ..DdlOptions::default()
        },
        node_id: s.node_id,
        span: s.span,
        renamed_to: s.renamed_to.and_then(|name| target_from(name, source)),
        instance_of: None,
        schema_mutations: Vec::new(),
        mssql_set_option: None,
        mssql_principal_source,
        principal_options,
        domain: None,
        type_definition: None,
        pg_index: None,
        pg_trigger: None,
        pg_trigger_state: None,
        statistics: None,
        trigger_definition: None,
        drop_trigger: None,
        bq_assert: None,
        bq_create_model: None,
        bq_export_data: None,
        bq_options: None,
        show: None,
        synonym: None,
        truncated: Vec::new(),
        locations: Vec::new(),
    }
}

fn lower_drop_principal(s: &crate::ast::types::AstDropPrincipal, source: &str) -> DdlPlan {
    let object_kind = surface_for_principal_kind(s.principal_kind);
    let target = s
        .names
        .first()
        .copied()
        .and_then(|sp| target_from(sp, source));
    DdlPlan {
        action: DdlAction::Drop,
        object_kind,
        target,
        body: Vec::new(),
        options: DdlOptions {
            if_exists: s.if_exists,
            ..DdlOptions::default()
        },
        node_id: s.node_id,
        span: s.span,
        renamed_to: None,
        instance_of: None,
        schema_mutations: Vec::new(),
        mssql_set_option: None,
        mssql_principal_source: None,
        principal_options: Some(crate::ir::ddl_plan::PrincipalOptionsIr {
            principal_kind: project_ast_principal_kind(s.principal_kind),
            password_literal: None,
            password_set: false,
            mysql_host: None,
            server_scope: s.server_scope,
            membership: None,
            enabled_state: None,
            role_attributes: Vec::new(),
            snowflake_user: None,
            mssql_login: None,
        }),
        domain: None,
        type_definition: None,
        pg_index: None,
        pg_trigger: None,
        pg_trigger_state: None,
        statistics: None,
        trigger_definition: None,
        drop_trigger: None,
        bq_assert: None,
        bq_create_model: None,
        bq_export_data: None,
        bq_options: None,
        show: None,
        synonym: None,
        truncated: Vec::new(),
        locations: Vec::new(),
    }
}

/// The bodies `stmt` holds ([`AstStmt::bodies`]) its plan holds, each
/// lowered ([`lower_body`]) in the order written: every one but a block's
/// exception handlers, a `DECLARE … HANDLER`'s action, an `INSERT …
/// EXEC`'s `EXEC` and a statement's query, which the statement's own plan
/// holds where it is lowered (`EXPLAIN`'s, `OPEN … FOR`'s).
fn lower_bodies(stmt: &AstStmt, inputs: &IrLowerInputs) -> Vec<Rc<StatementPlan>> {
    stmt.bodies()
        .into_iter()
        .filter(|body| match body.role {
            crate::ast::BodyRole::ExceptionHandler
            | crate::ast::BodyRole::HandlerAction
            | crate::ast::BodyRole::Query
            | crate::ast::BodyRole::InsertExec => false,
            crate::ast::BodyRole::Declarations
            | crate::ast::BodyRole::Block
            | crate::ast::BodyRole::Pipe
            | crate::ast::BodyRole::Branch
            | crate::ast::BodyRole::Else
            | crate::ast::BodyRole::Loop
            | crate::ast::BodyRole::LoopQuery
            | crate::ast::BodyRole::Catch
            | crate::ast::BodyRole::Routine => true,
        })
        .flat_map(|body| lower_body(body.stmts, inputs))
        .collect()
}

/// Lower each [`AstStmt`] in `stmts` via
/// [`super::lower_dispatch::lower_stmt`] and collect into a
/// `Vec<Rc<StatementPlan>>`. Opaque / parse-recovery arms (the
/// 6 [`AstStmt`] variants for which `lower_stmt` returns `Err`)
/// drop out — `DdlPlan::body` carries only structurally
/// representable inner statements.
///
/// When [`IrLowerInputs::flatten_body_into`] is `Some`, each inner
/// statement is *also* handed to the sink as a first-class statement.
/// The DDL substrate doesn't aggregate body facts onto the parent; the
/// inner statements stand on their own alongside top-level statements.
/// Recursion is natural — an inner DDL with its own body lowers through
/// this same path and emits its own inner statements first.
///
/// A body nested deeper than the stack lets the analyzer walk
/// ([`super::lower::enter_nested`]) is not lowered: it is held as one
/// opaque statement whose reason says so.
fn lower_body(stmts: &[AstStmt], inputs: &IrLowerInputs) -> Vec<Rc<StatementPlan>> {
    let (Some(first), Some(last)) = (stmts.first(), stmts.last()) else {
        return Vec::new();
    };
    let Some(_frame) = super::lower::enter_nested() else {
        let span = Span {
            start: first.span().start,
            end: last.span().end,
        };
        return vec![Rc::new(StatementPlan::Rel(Rc::new(
            super::plan::RelPlan::Opaque {
                stmt_node_id: first.node_id(),
                reason: super::strict::OpaqueReason::NestingTooDeep {
                    depth: super::lower::nested_depth(),
                },
                hints: Vec::new(),
                span,
            },
        )))];
    };
    stmts
        .iter()
        .filter_map(|s| match super::lower_dispatch::lower_stmt(s, inputs) {
            Ok(LoweredStatement::Rel {
                plan,
                bindings,
                catalog_ctx,
                facts,
                policy_facts,
            }) => {
                if let Some(sink) = inputs.flatten_body_into {
                    let derived = super::derived_facts::derive_facts_from_plan(
                        inputs.source,
                        &plan,
                        &bindings,
                        inputs.func_catalog,
                    );
                    sink.rel(
                        s.span(),
                        &plan,
                        &bindings,
                        &catalog_ctx,
                        &facts,
                        derived,
                        policy_facts.as_ref(),
                    );
                }
                Some(Rc::new(StatementPlan::Rel(Rc::new(plan))))
            }
            Ok(LoweredStatement::Ddl {
                plan,
                privilege_plan,
            }) => {
                if let Some(sink) = inputs.flatten_body_into {
                    sink.ddl(s.span(), &plan, privilege_plan.as_ref());
                }
                Some(Rc::new(StatementPlan::Ddl(Rc::new(plan))))
            }
            Err(_) => None,
        })
        .collect()
}

/// Collect `tables_read` references from every `Box<AstStmt>`
/// subquery reachable from a BigQuery `ASSERT` predicate expression.
///
/// Walks the [`crate::ast::types::AstExpr`] tree closed-enum
/// exhaustively, capturing each `subquery: Box<AstStmt>` carrier
/// (`InSubquery` / `ExistsSubquery` / `QuantifiedSubquery` /
/// `ScalarSubquery` / `SubqueryArg`). Each captured subquery is
/// lowered to a [`super::plan::RelPlan`] under the same lowering
/// context (`inputs`) so deeper subqueries nested inside a captured
/// subquery's own body surface transitively via the IR's
/// [`super::derive_facts_from_plan`] walker — which descends into
/// `ScalarExpr::ScalarSubquery` / `Exists` / `QuantifiedCmp::Subquery`
/// branches when projecting `tables_read`. Empty `Vec` when the
/// predicate carries no subqueries; the resulting BqAssert
/// `StatementFacts` then projects `query = None`.
///
/// Subqueries that fail to lower under permissive strictness are
/// silently dropped — the wrapping ASSERT remains analyzable; its
/// `inner_reads_table` projection is best-effort and matches the
/// permissive lowering contract used elsewhere.
fn collect_bq_assert_inner_reads(
    expr: &crate::ast::types::AstExpr,
    inputs: &IrLowerInputs,
) -> Vec<crate::context::node_metadata::TableRef> {
    let mut subqueries: Vec<&AstStmt> = Vec::new();
    collect_ast_expr_subqueries(expr, &mut subqueries);

    let mut reads: Vec<crate::context::node_metadata::TableRef> = Vec::new();
    for inner in subqueries {
        let lowered = super::lower::lower_query_with_catalog_and_session(
            inner,
            inputs.source,
            inputs.strict,
            inputs.func_catalog,
            inputs.session,
        );
        let plan = match lowered {
            Ok(plan) => plan,
            Err(_) => continue,
        };
        let bindings = crate::ir::column::BindingTable::default();
        let derived = super::derived_facts::derive_facts_from_plan(
            inputs.source,
            &plan,
            &bindings,
            inputs.func_catalog,
        );
        for t in derived.tables_read {
            if !reads.contains(&t) {
                reads.push(t);
            }
        }
    }
    reads
}

/// Closed-enum exhaustive walker over [`crate::ast::types::AstExpr`]
/// that pushes every `Box<AstStmt>` subquery reference onto `out`.
///
/// Captures `InSubquery` / `ExistsSubquery` / `QuantifiedSubquery` /
/// `ScalarSubquery` / `SubqueryArg` (the five carriers whose
/// `subquery` field is a [`AstStmt`]). For every other variant the
/// walker recurses into the variant's `Box<AstExpr>` / `Vec<AstExpr>`
/// / nested-arg children so subqueries embedded deep inside a
/// boolean / arithmetic / Case / function-call / array tree still
/// surface. Listed exhaustively so adding a new `AstExpr` variant
/// breaks the build and forces a deliberate recurse-or-leaf decision.
fn collect_ast_expr_subqueries<'a>(
    expr: &'a crate::ast::types::AstExpr,
    out: &mut Vec<&'a AstStmt>,
) {
    use crate::ast::types::AstExpr;
    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let Some(_frame) = super::lower::enter_nested() else {
        return;
    };
    match expr {
        AstExpr::ScalarSubquery { subquery, .. }
        | AstExpr::SubqueryArg { subquery, .. }
        | AstExpr::ExistsSubquery { subquery, .. } => {
            out.push(subquery);
        }
        AstExpr::InSubquery {
            expr: inner,
            subquery,
            ..
        } => {
            collect_ast_expr_subqueries(inner, out);
            out.push(subquery);
        }
        AstExpr::QuantifiedSubquery { left, subquery, .. } => {
            collect_ast_expr_subqueries(left, out);
            out.push(subquery);
        }
        AstExpr::QuantifiedArray { left, array, .. } => {
            collect_ast_expr_subqueries(left, out);
            collect_ast_expr_subqueries(array, out);
        }
        AstExpr::Parenthesized { expr: inner, .. }
        | AstExpr::Spread { expr: inner, .. }
        | AstExpr::IsNull { expr: inner, .. }
        | AstExpr::IsPredicate { expr: inner, .. }
        | AstExpr::Cast { expr: inner, .. }
        | AstExpr::TryCast { expr: inner, .. }
        | AstExpr::SafeCast { expr: inner, .. }
        | AstExpr::TypeCast { expr: inner, .. }
        | AstExpr::Extract { expr: inner, .. }
        | AstExpr::Collate { expr: inner, .. }
        | AstExpr::Prior { expr: inner, .. }
        | AstExpr::ConnectByRoot { expr: inner, .. } => {
            collect_ast_expr_subqueries(inner, out);
        }
        AstExpr::IdentifierName { name, .. } => {
            for part in &name.parts {
                match part {
                    crate::ast::AstWrittenPart::Identifier {
                        argument: Some(argument),
                        ..
                    } => collect_ast_expr_subqueries(argument, out),
                    crate::ast::AstWrittenPart::Identifier { argument: None, .. }
                    | crate::ast::AstWrittenPart::Name(_) => {}
                }
            }
        }
        AstExpr::BinaryOp { left, right, .. } | AstExpr::IsDistinctFrom { left, right, .. } => {
            collect_ast_expr_subqueries(left, out);
            collect_ast_expr_subqueries(right, out);
        }
        AstExpr::FullTextPredicate {
            columns,
            search,
            language,
            ..
        } => {
            match columns {
                crate::ast::AstFullTextColumns::Listed(listed) => {
                    for column in listed {
                        collect_ast_expr_subqueries(column, out);
                    }
                }
                crate::ast::AstFullTextColumns::All(_) => {}
            }
            collect_ast_expr_subqueries(search, out);
            if let Some(language) = language {
                collect_ast_expr_subqueries(language, out);
            }
        }
        AstExpr::MatchAgainst {
            match_call, search, ..
        } => {
            collect_ast_expr_subqueries(match_call, out);
            collect_ast_expr_subqueries(search, out);
        }
        AstExpr::LogicalChain { operands, .. } | AstExpr::OperatorChain { operands, .. } => {
            for operand in operands {
                collect_ast_expr_subqueries(operand, out);
            }
        }
        AstExpr::Case {
            operand,
            whens,
            else_expr,
            ..
        } => {
            if let Some(op) = operand {
                collect_ast_expr_subqueries(op, out);
            }
            for branch in whens {
                collect_ast_expr_subqueries(&branch.cond, out);
                collect_ast_expr_subqueries(&branch.result, out);
            }
            if let Some(e) = else_expr {
                collect_ast_expr_subqueries(e, out);
            }
        }
        AstExpr::InList {
            expr: inner, list, ..
        } => {
            collect_ast_expr_subqueries(inner, out);
            for item in list {
                collect_ast_expr_subqueries(item, out);
            }
        }
        AstExpr::InUnnest {
            expr: inner, array, ..
        } => {
            collect_ast_expr_subqueries(inner, out);
            collect_ast_expr_subqueries(array, out);
        }
        AstExpr::Between {
            expr: inner,
            lower,
            upper,
            ..
        } => {
            collect_ast_expr_subqueries(inner, out);
            collect_ast_expr_subqueries(lower, out);
            collect_ast_expr_subqueries(upper, out);
        }
        AstExpr::Like {
            expr: inner,
            pattern,
            ..
        }
        | AstExpr::SimilarTo {
            expr: inner,
            pattern,
            ..
        } => {
            collect_ast_expr_subqueries(inner, out);
            collect_ast_expr_subqueries(pattern, out);
        }
        AstExpr::Position {
            needle, haystack, ..
        } => {
            collect_ast_expr_subqueries(needle, out);
            collect_ast_expr_subqueries(haystack, out);
        }
        AstExpr::Trim { chars, source, .. } => {
            if let Some(c) = chars {
                collect_ast_expr_subqueries(c, out);
            }
            collect_ast_expr_subqueries(source, out);
        }
        AstExpr::Substring {
            source,
            from,
            for_len,
            ..
        } => {
            collect_ast_expr_subqueries(source, out);
            if let Some(f) = from {
                collect_ast_expr_subqueries(f, out);
            }
            if let Some(f) = for_len {
                collect_ast_expr_subqueries(f, out);
            }
        }
        AstExpr::FunctionCall { args, .. } => {
            for arg in args {
                match arg.as_ref() {
                    crate::ast::AstFunctionArg::Positional(e) => {
                        collect_ast_expr_subqueries(e, out);
                    }
                    crate::ast::AstFunctionArg::Named { value, .. } => {
                        collect_ast_expr_subqueries(value, out);
                    }
                    crate::ast::AstFunctionArg::Lambda { body, .. } => {
                        collect_ast_expr_subqueries(body, out);
                    }
                    crate::ast::AstFunctionArg::AliasedArg { value, .. } => {
                        collect_ast_expr_subqueries(value, out);
                    }
                    crate::ast::AstFunctionArg::BulkArg { value, .. }
                    | crate::ast::AstFunctionArg::Introduced {
                        value: crate::ast::AstIntroducedValue::Expr(value),
                        ..
                    } => {
                        collect_ast_expr_subqueries(value, out);
                    }
                    crate::ast::AstFunctionArg::Unparsed { .. }
                    | crate::ast::AstFunctionArg::DataType { .. }
                    | crate::ast::AstFunctionArg::NonValue { .. }
                    | crate::ast::AstFunctionArg::Stage { .. }
                    | crate::ast::AstFunctionArg::Introduced {
                        value:
                            crate::ast::AstIntroducedValue::DataType { .. }
                            | crate::ast::AstIntroducedValue::Name(_),
                        ..
                    } => {}
                    crate::ast::AstFunctionArg::Table {
                        partition_by,
                        order_by,
                        ..
                    } => {
                        for e in partition_by {
                            collect_ast_expr_subqueries(e, out);
                        }
                        for item in order_by {
                            collect_ast_expr_subqueries(&item.expr, out);
                        }
                    }
                }
            }
        }
        AstExpr::WindowFn { args, filter, .. } => {
            for arg in args {
                match arg.as_ref() {
                    crate::ast::AstFunctionArg::Positional(e) => {
                        collect_ast_expr_subqueries(e, out);
                    }
                    crate::ast::AstFunctionArg::Named { value, .. } => {
                        collect_ast_expr_subqueries(value, out);
                    }
                    crate::ast::AstFunctionArg::Lambda { body, .. } => {
                        collect_ast_expr_subqueries(body, out);
                    }
                    crate::ast::AstFunctionArg::AliasedArg { value, .. } => {
                        collect_ast_expr_subqueries(value, out);
                    }
                    crate::ast::AstFunctionArg::BulkArg { value, .. }
                    | crate::ast::AstFunctionArg::Introduced {
                        value: crate::ast::AstIntroducedValue::Expr(value),
                        ..
                    } => {
                        collect_ast_expr_subqueries(value, out);
                    }
                    crate::ast::AstFunctionArg::Unparsed { .. }
                    | crate::ast::AstFunctionArg::DataType { .. }
                    | crate::ast::AstFunctionArg::NonValue { .. }
                    | crate::ast::AstFunctionArg::Stage { .. }
                    | crate::ast::AstFunctionArg::Introduced {
                        value:
                            crate::ast::AstIntroducedValue::DataType { .. }
                            | crate::ast::AstIntroducedValue::Name(_),
                        ..
                    } => {}
                    crate::ast::AstFunctionArg::Table {
                        partition_by,
                        order_by,
                        ..
                    } => {
                        for e in partition_by {
                            collect_ast_expr_subqueries(e, out);
                        }
                        for item in order_by {
                            collect_ast_expr_subqueries(&item.expr, out);
                        }
                    }
                }
            }
            if let Some(f) = filter {
                collect_ast_expr_subqueries(&f.expr, out);
            }
        }
        AstExpr::WindowExpr { base, .. } => {
            collect_ast_expr_subqueries(base, out);
        }
        AstExpr::TvfWithSchema { func_call, .. } => {
            collect_ast_expr_subqueries(func_call, out);
        }
        AstExpr::Array { elements, .. } => {
            for elem in elements {
                collect_ast_expr_subqueries(elem, out);
            }
        }
        AstExpr::Object { entries, .. } => {
            for (key, value) in entries {
                collect_ast_expr_subqueries(key, out);
                collect_ast_expr_subqueries(value, out);
            }
        }
        AstExpr::RowConstructor { elements, .. } => {
            for elem in elements {
                collect_ast_expr_subqueries(elem, out);
            }
        }
        AstExpr::ArraySubscript { base, index, .. } => {
            collect_ast_expr_subqueries(base, out);
            collect_ast_expr_subqueries(index, out);
        }
        AstExpr::ArraySlice {
            base, lower, upper, ..
        } => {
            collect_ast_expr_subqueries(base, out);
            for bound in lower.iter().chain(upper) {
                collect_ast_expr_subqueries(bound, out);
            }
        }
        AstExpr::ObjectFieldColon { base, .. }
        | AstExpr::ObjectFieldDot { base, .. }
        | AstExpr::QualifiedStarFromExpr { base, .. } => {
            collect_ast_expr_subqueries(base, out);
        }
        AstExpr::ObjectFieldBracket { base, field, .. } => {
            collect_ast_expr_subqueries(base, out);
            collect_ast_expr_subqueries(field, out);
        }
        AstExpr::StaticMethodCall { args, .. } => {
            for arg in args {
                collect_ast_expr_subqueries(arg, out);
            }
        }
        AstExpr::MethodCall { base, args, .. } => {
            collect_ast_expr_subqueries(base, out);
            for arg in args {
                collect_ast_expr_subqueries(arg, out);
            }
        }
        AstExpr::AtTimeZone {
            expr: inner, zone, ..
        } => {
            collect_ast_expr_subqueries(inner, out);
            if let Some(z) = zone {
                collect_ast_expr_subqueries(z, out);
            }
        }
        // Leaf expressions — no `Box<AstExpr>` / `Box<AstStmt>`
        // children that participate in SQL-level subquery semantics.
        AstExpr::Ident { .. }
        | AstExpr::Literal { .. }
        | AstExpr::NextValueFor { .. }
        | AstExpr::Placeholder { .. }
        | AstExpr::JinjaPlaceholder { .. }
        | AstExpr::JinjaConditional { .. }
        | AstExpr::PositionRef { .. }
        | AstExpr::GraphMatch { .. }
        | AstExpr::ScriptingVarRef { .. }
        | AstExpr::SessionVarRef { .. }
        | AstExpr::QualifiedStar { .. }
        | AstExpr::UnqualifiedStar { .. }
        | AstExpr::DbtRef { .. }
        | AstExpr::DbtSource { .. }
        | AstExpr::DbtVar { .. }
        | AstExpr::DbtConfig { .. }
        | AstExpr::DbtThis { .. }
        | AstExpr::TypedStringLiteral { .. }
        | AstExpr::Error { .. } => {}
    }
}

/// Build a [`DdlTarget`] from a name span. Returns `None` when the
/// span is empty or out-of-bounds for `source`, or when the span
/// text contains no identifier components.
/// Extract the credential-bearing options surface from a list of
/// source spans on a BQ DDL statement. Tokenizes each span and walks
/// the resulting tokens for two structural shapes the BQ-* leak rules
/// compose against:
///
/// 1. `<IDENT-or-KEYWORD> '=' '<STRING_LITERAL>'` pairs — captured as
///    [`crate::ir::ddl_plan::IrBqOptionPair`] entries on `options`.
///    Drives slot-name leak rules (BQ-*-PWD-LEAK / BQ-*-APIKEY-LEAK).
/// 2. Every `STRING_LITERAL` token — captured as raw string-literal
///    text on `all_literal_values`. Drives content-pattern leak rules
///    (BQ-*-AWS-LEAK / BQ-*-CONNSTR-LEAK).
///
/// Both vectors are populated independently — the same literal can
/// appear in both (as the value of a key=value pair AND as a content
/// candidate). A value that overlaps one of `placeholders` is injected
/// later and is no pair's literal; the content harvest keeps it, a
/// templated location still naming its scheme. Returns the populated
/// detail unconditionally; an empty
/// `IrBqOptionsDetail` is the right semantic projection for a BQ
/// statement that carries no credential surface (rules `exists: …`
/// against the empty vecs naturally don't match).
fn extract_bq_options_from_spans(
    spans: &[Span],
    source: &str,
    placeholders: &[Span],
) -> crate::ir::ddl_plan::IrBqOptionsDetail {
    use crate::ir::span_extract::string_literal_value;
    use crate::lexer::{LiteralKind, Operator, Token, TokenKind};

    let mut detail = crate::ir::ddl_plan::IrBqOptionsDetail::default();
    // The clauses are read as the statement's dialect writes them: a
    // BigQuery `"…"` is a string.
    let dialect = crate::ir::normalize::dialect_in_force();

    let is_trivia = |k: &TokenKind| {
        matches!(
            k,
            TokenKind::LineComment | TokenKind::BlockComment | TokenKind::JinjaComment
        )
    };

    let next_non_trivia = |tokens: &[Token], mut idx: usize| -> Option<usize> {
        idx += 1;
        while idx < tokens.len() {
            if !is_trivia(&tokens[idx].kind) {
                return Some(idx);
            }
            idx += 1;
        }
        None
    };

    for sp in spans {
        let start = sp.start as usize;
        let end = (sp.end as usize).min(source.len());
        if start >= end {
            continue;
        }
        let span_text = &source[start..end];
        let tokens = crate::ir::normalize::tokenize_in_force(span_text, dialect.as_ref()).tokens;
        let token_text = |tok: &Token| -> Option<&str> {
            let s = tok.span.start as usize;
            let e = tok.span.end as usize;
            if s >= e || e > span_text.len() {
                None
            } else {
                Some(&span_text[s..e])
            }
        };
        fn strip_ident_quotes(raw: &str) -> &str {
            let raw = raw.trim();
            let quoted_by = |q: char| raw.starts_with(q) && raw.ends_with(q);
            if raw.len() >= 2 && (quoted_by('"') || quoted_by('`')) {
                &raw[1..raw.len() - 1]
            } else {
                raw
            }
        }

        for idx in 0..tokens.len() {
            let tok = &tokens[idx];
            if is_trivia(&tok.kind) {
                continue;
            }
            if matches!(tok.kind, TokenKind::Literal(LiteralKind::String)) {
                if let Some(raw) = token_text(tok) {
                    if let Some(value) = string_literal_value(raw) {
                        let written = Span {
                            start: sp.start + tok.span.start,
                            end: sp.start + tok.span.end,
                        };
                        detail
                            .all_literal_values
                            .push(crate::ir::ddl_plan::IrBqLiteral {
                                value,
                                span: written,
                                url_password_literals:
                                    crate::ir::span_extract::url_password_literals(
                                        written,
                                        source,
                                        placeholders,
                                    ),
                            });
                    }
                }
            }
            let key_text = match tok.kind {
                TokenKind::Identifier { .. } | TokenKind::Keyword(_) => token_text(tok),
                _ => None,
            };
            let Some(key_raw) = key_text.map(strip_ident_quotes) else {
                continue;
            };
            let Some(eq_idx) = next_non_trivia(&tokens, idx) else {
                continue;
            };
            if !matches!(tokens[eq_idx].kind, TokenKind::Operator(Operator::Eq)) {
                continue;
            }
            let Some(val_idx) = next_non_trivia(&tokens, eq_idx) else {
                continue;
            };
            if !matches!(
                tokens[val_idx].kind,
                TokenKind::Literal(LiteralKind::String)
            ) {
                continue;
            }
            let written = tokens[val_idx].span;
            let value_span = Span {
                start: sp.start + written.start,
                end: sp.start + written.end,
            };
            if placeholders.iter().any(|p| p.overlaps(value_span)) {
                continue;
            }
            let Some(value_raw) = token_text(&tokens[val_idx]) else {
                continue;
            };
            let Some(value_literal) = string_literal_value(value_raw) else {
                continue;
            };
            detail.options.push(crate::ir::ddl_plan::IrBqOptionPair {
                key_raw: key_raw.to_string(),
                value_literal,
                value_span,
            });
        }
    }

    detail
}

/// The `WHERE`, `HAVING` and `QUALIFY` of the one `SELECT` that `stmt`, the
/// query of an `EXPORT DATA` or a `CREATE MODEL`, is. `None` for a query with
/// no such clauses of its own: the branches of a set operation and the steps
/// of a pipe query filter each for itself. Whether every row passes a filter
/// is a fact of the query, whatever its form.
fn outermost_select_body(
    stmt: &AstStmt,
    source: &str,
) -> Option<crate::ir::ddl_plan::IrBqQueryBody> {
    let select = match stmt.as_query()? {
        AstQuery::Select(select) => select,
        AstQuery::Set(_) | AstQuery::Pipe(_) | AstQuery::Values(_) => return None,
    };
    let to_clause = |c: &Option<Box<crate::ast::ConditionClause>>| {
        c.as_ref().and_then(|cc| {
            source_slice(source, cc.expr.span()).map(|text| crate::ir::ddl_plan::IrBqFilterClause {
                text: text.to_string(),
                span: cc.expr.span(),
            })
        })
    };
    Some(crate::ir::ddl_plan::IrBqQueryBody {
        where_clause: to_clause(&select.where_clause),
        having_clause: to_clause(&select.having),
        qualify_clause: to_clause(&select.qualify),
    })
}

/// Slice the source text covered by `span`, returning `None` if the
/// span is empty or out of bounds. Used to lift typed content (the
/// raw text of an `AS '<description>'` literal, a `WITH CONNECTION
/// conn_id` identifier, …) onto IR detail carriers at lowering time.
fn source_slice(source: &str, span: Span) -> Option<&str> {
    let start = span.start as usize;
    let end = span.end as usize;
    if start >= end || end > source.len() {
        return None;
    }
    Some(&source[start..end])
}

/// Case-insensitive keyword match against a source span. Used by the
/// generic `AstStmt::Drop` lowering to discriminate `CASCADE` vs
/// `RESTRICT` from the single `cascade_restrict_span`.
fn drop_keyword_matches(source: &str, span: Span, keyword: &str) -> bool {
    match source_slice(source, span) {
        Some(text) => text.trim().eq_ignore_ascii_case(keyword),
        None => false,
    }
}

#[doc(hidden)]
pub fn target_from(span: Span, source: &str) -> Option<DdlTarget> {
    let start = span.start as usize;
    let end = span.end as usize;
    if start >= end || end > source.len() {
        return None;
    }
    target_of_parts(&relation_parts_written(&source[start..end]), span)
}

/// The parts of the relation name `text` writes, each as written, `None` for
/// one it leaves out between two dots (`db..name`)
/// ([`crate::ir::utils::relation_written_parts`]).
pub(crate) fn relation_parts_written(text: &str) -> Vec<Option<String>> {
    let named = crate::ir::utils::identifier_string_name(text);
    let parts = split_qualified_keeping_empty(named.as_deref().unwrap_or(text));
    let written = parts
        .into_iter()
        .map(|part| (!part.is_empty()).then_some(part));
    crate::ir::utils::relation_written_parts(written.collect())
}

/// The table of the column whose qualified name `source` writes at `span`
/// (`db.schema.table.column`): every part but the last.
pub(crate) fn column_table_target(span: Span, source: &str) -> Option<DdlTarget> {
    let start = span.start as usize;
    let end = span.end as usize;
    if start >= end || end > source.len() {
        return None;
    }
    let parts = relation_parts_written(&source[start..end]);
    let (_column, table) = parts.split_last()?;
    target_of_parts(table, span)
}

/// The target named by `parts`, its last three as name, schema, database;
/// `None` where it has no name.
fn target_of_parts(parts: &[Option<String>], span: Span) -> Option<DdlTarget> {
    let mut parts = parts.iter().rev().cloned();
    let name = parts.next()??;
    let (schema, db) = (parts.next().flatten(), parts.next().flatten());
    Some(DdlTarget {
        name,
        schema,
        db,
        span,
        scope: crate::ir::ddl_plan::NameScope::Catalog,
    })
}

/// The target `name` names, each part as written, as [`target_from`]
/// reads it; a name the parser did not read as dotted parts is read from
/// its text.
/// What a publication or subscription statement does to its objects.
fn replication_action(verb: crate::ast::AstReplicationVerb) -> DdlAction {
    match verb {
        crate::ast::AstReplicationVerb::Create => DdlAction::Create,
        crate::ast::AstReplicationVerb::Alter => DdlAction::Alter,
        crate::ast::AstReplicationVerb::Drop => DdlAction::Drop,
    }
}

#[doc(hidden)]
pub fn target_from_name(name: &crate::ast::AstObjectRef, source: &str) -> Option<DdlTarget> {
    let written: Option<Vec<String>> = name.parts.as_ref().and_then(|parts| {
        parts
            .iter()
            .map(|part| {
                let span = part.as_ref()?.span();
                source
                    .get(span.start as usize..span.end as usize)
                    .map(str::to_string)
            })
            .collect()
    });
    // `IDENTIFIER('…')`: the parts its string writes.
    let written = written.or_else(|| {
        let (db, schema, table) = crate::ir::utils::written_name_parts(source, name)?;
        Some([db, schema, Some(table)].into_iter().flatten().collect())
    });
    let Some(written) = written else {
        return target_from(name.span, source).map(|target| DdlTarget {
            scope: crate::ir::ddl_plan::NameScope::of(name.name_kind),
            ..target
        });
    };
    let mut written: Vec<String> =
        crate::ir::utils::relation_written_parts(written.into_iter().map(Some).collect())
            .into_iter()
            .flatten()
            .collect();
    let table = written.pop()?;
    let schema = written.pop();
    let db = written.pop();
    Some(DdlTarget {
        name: table,
        schema,
        db,
        span: name.span,
        scope: crate::ir::ddl_plan::NameScope::of(name.name_kind),
    })
}

/// A statement's one statistics object, the table it is on and the owner
/// it is given.
fn statistics_of(
    statistics: Option<DdlTarget>,
    on: Option<DdlTarget>,
    new_owner: Option<Span>,
) -> crate::ir::ddl_plan::IrStatisticsDetail {
    crate::ir::ddl_plan::IrStatisticsDetail {
        objects: vec![crate::ir::ddl_plan::IrStatisticsObject { statistics, on }],
        new_owner,
    }
}

#[inline]
fn optional_target_from(span: Option<Span>, source: &str) -> Option<DdlTarget> {
    target_from(span?, source)
}

/// Walk an `AstAlterTable.actions` list and collect what each action
/// does to the table's identity and columns: `RenameTo`, `AddColumn`,
/// `DropColumn`, `RenameColumn` (also a `CHANGE` whose names differ),
/// `PlaceColumn` (a column moved), `SwapWith`, and `ColumnsUnread` for an
/// action whose effect on the columns is not read. The actions read as
/// keeping the columns are named explicitly and carry no mutation.
fn collect_alter_table_schema_mutations(
    s: &crate::ast::AstAlterTable,
    source: &str,
) -> Vec<DdlSchemaMutation> {
    use crate::ast::AstAlterTableActionKind as K;
    use crate::ast::AstNamedTableAction as N;
    let name = |span: Span| {
        source
            .get(span.start as usize..span.end as usize)
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
    };
    // The placement written, where its column's name is read.
    let placed = |placement: &crate::ast::AstColumnPlacement| match placement {
        crate::ast::AstColumnPlacement::First { .. } => Some(ColumnPlacement::First),
        crate::ast::AstColumnPlacement::After { column_span, .. } => {
            name(*column_span).map(ColumnPlacement::After)
        }
    };
    // A column moved: `PlaceColumn`, or `ColumnsUnread` where the column
    // it follows is not read.
    let moved =
        |column_name: String, placement: &crate::ast::AstColumnPlacement| match placed(placement) {
            Some(placement) => DdlSchemaMutation::PlaceColumn {
                column_name,
                placement,
            },
            None => DdlSchemaMutation::ColumnsUnread,
        };
    // A column renamed `old` to `new`, retyped where `retyped`, and moved
    // where `placement` says.
    let redefined = |out: &mut Vec<DdlSchemaMutation>,
                     old: Span,
                     new: Span,
                     retyped: bool,
                     placement: Option<&crate::ast::AstColumnPlacement>| {
        let (Some(from), Some(to)) = (name(old), name(new)) else {
            out.push(DdlSchemaMutation::ColumnsUnread);
            return;
        };
        // A `CHANGE` that keeps the name redefines the column only.
        if IdentKey::new_as(&from, NameKind::Column) != IdentKey::new_as(&to, NameKind::Column) {
            out.push(DdlSchemaMutation::RenameColumn {
                from,
                to: to.clone(),
            });
        }
        if let Some(placement) = placement {
            out.push(moved(to.clone(), placement));
        }
        if retyped {
            out.push(DdlSchemaMutation::SetColumnType {
                column_name: to,
                data_type: None,
            });
        }
    };
    let mut out = Vec::new();
    for action in &s.actions {
        match &action.kind {
            K::RenameTo { new_name_span, .. } => {
                if let Some(new_target) = target_from(*new_name_span, source) {
                    out.push(DdlSchemaMutation::RenameTo {
                        new_target,
                        source: None,
                    });
                }
            }
            K::AddColumn {
                columns,
                if_not_exists_span,
                ..
            } => {
                if columns.is_empty() {
                    out.push(DdlSchemaMutation::ColumnsUnread);
                }
                for col_def in columns {
                    let placement = match &col_def.placement {
                        Some(written) => placed(written),
                        None => Some(ColumnPlacement::Last),
                    };
                    match (col_def.name_span.and_then(name), placement) {
                        (Some(column_name), Some(placement)) => {
                            out.push(DdlSchemaMutation::AddColumn {
                                column_name,
                                placement,
                                if_not_exists: if_not_exists_span.is_some(),
                                declared: col_def
                                    .definition
                                    .as_deref()
                                    .map(|column| declared_column(column, source))
                                    .unwrap_or_default(),
                            })
                        }
                        (Some(_) | None, None) | (None, Some(_)) => {
                            out.push(DdlSchemaMutation::ColumnsUnread)
                        }
                    }
                    // A column computed from others shows their values.
                    if col_def.virtual_expr_span.is_some() {
                        out.push(DdlSchemaMutation::NamesUnread);
                    }
                }
            }
            K::DropColumn {
                columns, if_exists, ..
            } => {
                if columns.is_empty() {
                    out.push(DdlSchemaMutation::ColumnsUnread);
                }
                for col_span in columns {
                    match name(*col_span) {
                        Some(column_name) => out.push(DdlSchemaMutation::DropColumn {
                            column_name,
                            if_exists: *if_exists,
                        }),
                        None => out.push(DdlSchemaMutation::ColumnsUnread),
                    }
                }
            }
            // A `RENAME COLUMN` keeps the column's type and place.
            K::RenameColumn {
                old_name_span,
                new_name_span,
                ..
            } => redefined(&mut out, *old_name_span, *new_name_span, false, None),
            // A `CHANGE` redefines the column, its type first, and may move it.
            K::ChangeColumn {
                old_name_span,
                new_name_span,
                placement,
                ..
            } => redefined(
                &mut out,
                *old_name_span,
                *new_name_span,
                true,
                placement.as_ref(),
            ),
            K::SwapWith {
                other_table_span, ..
            } => match target_from(*other_table_span, source) {
                Some(other) => out.push(DdlSchemaMutation::SwapWith { other }),
                None => out.push(DdlSchemaMutation::ColumnsUnread),
            },
            K::SetColumnTag {
                column_name_span,
                tags,
                ..
            } => {
                if let Some(column_name) = name(*column_name_span) {
                    let tags = written_tags(tags, source);
                    out.push(DdlSchemaMutation::SetColumnTags { column_name, tags });
                }
            }
            K::UnsetColumnTag {
                column_name_span,
                tags,
                ..
            } => {
                if let Some(column_name) = name(*column_name_span) {
                    let tags = written_tags(tags, source);
                    out.push(DdlSchemaMutation::UnsetColumnTags { column_name, tags });
                }
            }
            // Kept as written: what it does to the columns and the names
            // of their values is not read.
            K::GovernanceSpan { .. } | K::Unknown { .. } => {
                out.push(DdlSchemaMutation::ColumnsUnread);
                out.push(DdlSchemaMutation::NamesUnread);
            }
            // The table's rows move to another name, or another table's
            // rows to its name.
            K::SetSchema { .. }
            | K::AttachPartition { .. }
            | K::DetachPartition { .. }
            | K::SwitchTo { .. } => out.push(DdlSchemaMutation::NamesUnread),
            // A column may be retyped, moved, both, or neither.
            K::AlterColumn {
                column_name_span,
                altered_type,
                placement,
                ..
            } => {
                let data_type = match altered_type {
                    crate::ast::AstAlteredType::Changed { type_span } => {
                        Some(type_span.and_then(name))
                    }
                    crate::ast::AstAlteredType::Kept => None,
                };
                if data_type.is_none() && placement.is_none() {
                    continue;
                }
                let Some(column_name) = name(*column_name_span) else {
                    out.push(DdlSchemaMutation::ColumnsUnread);
                    continue;
                };
                if let Some(placement) = placement {
                    out.push(moved(column_name.clone(), placement));
                }
                if let Some(data_type) = data_type {
                    out.push(DdlSchemaMutation::SetColumnType {
                        column_name,
                        data_type,
                    });
                }
            }
            K::AlterColumnSetDataType {
                column_name_span,
                data_type_span,
                ..
            } => match name(*column_name_span) {
                Some(column_name) => out.push(DdlSchemaMutation::SetColumnType {
                    column_name,
                    data_type: name(*data_type_span),
                }),
                None => out.push(DdlSchemaMutation::ColumnsUnread),
            },
            // Each column of a list of alterations may have its type
            // changed, the new type not read, and may be moved.
            K::AlterColumnList { columns, .. } => {
                for column in columns {
                    let Some(column_name) = name(column.name_span) else {
                        out.push(DdlSchemaMutation::ColumnsUnread);
                        continue;
                    };
                    if let Some(placement) = &column.placement {
                        out.push(moved(column_name.clone(), placement));
                    }
                    out.push(DdlSchemaMutation::SetColumnType {
                        column_name,
                        data_type: None,
                    });
                }
            }
            // Read as keeping every column, its name and its type.
            K::AddConstraint { .. }
            | K::DropConstraint { .. }
            | K::ClusterBy { .. }
            | K::DropClusteringKey { .. }
            | K::SuspendRecluster { .. }
            | K::ResumeRecluster { .. }
            | K::Set { .. }
            | K::Unset { .. }
            | K::AddRowAccessPolicy(_)
            | K::DropRowAccessPolicy { .. }
            | K::DropAllRowAccessPolicies { .. }
            | K::SetRowFilter { .. }
            | K::DropRowFilter { .. }
            | K::SetAggregationPolicy { .. }
            | K::UnsetAggregationPolicy { .. }
            | K::SetJoinPolicy { .. }
            | K::UnsetJoinPolicy { .. }
            | K::SetColumnMaskingPolicy(_)
            | K::UnsetColumnMaskingPolicy { .. }
            | K::SetColumnMask { .. }
            | K::AddColumnMasked { .. }
            | K::DropColumnMask { .. }
            | K::SetColumnProjectionPolicy(_)
            | K::UnsetColumnProjectionPolicy { .. }
            | K::SetTag { .. }
            | K::UnsetTag { .. }
            | K::AddSearchOptimization { .. }
            | K::DropSearchOptimization { .. }
            | K::SetDataMetricSchedule { .. }
            | K::UnsetDataMetricSchedule { .. }
            | K::AddDataMetricFunction { .. }
            | K::DropDataMetricFunction { .. }
            | K::AddStorageLifecyclePolicy { .. }
            | K::DropStorageLifecyclePolicy { .. }
            | K::SetOptions { .. }
            | K::SetDefaultCollate { .. }
            | K::DropPrimaryKey { .. }
            | K::AlterColumnSetOptions { .. }
            | K::AlterColumnDropNotNull { .. }
            | K::AlterColumnSetDefault { .. }
            | K::AlterColumnDropDefault { .. }
            | K::SetTblProperties { .. }
            | K::UnsetTblProperties { .. }
            | K::RowLevelSecurity { .. }
            | K::TriggerState { .. }
            | K::OwnerTo { .. } => {}
            K::NamedAction { kind, .. } => match kind {
                // A parent's rows shown under the table's name, a
                // partition's moved, or another table's rows appended:
                // none of these links is stated.
                N::Inherit | N::PartitionMaintenance | N::AppendFrom => {
                    out.push(DdlSchemaMutation::NamesUnread)
                }
                N::DropConstraint
                | N::DropIndex
                | N::DropForeignKey
                | N::DropCheck
                | N::DropPartition
                | N::DropPeriod
                | N::DropSystemVersioning
                | N::AddPrivacyPolicy
                | N::DropPrivacyPolicy
                | N::IdentifierFields
                | N::DropSnapshotName
                | N::AddPrimaryKey
                | N::AddUnique
                | N::AddCheck
                | N::AddIndex
                | N::AddPartition
                | N::AddPeriod
                | N::AddDefault
                | N::CheckConstraint
                | N::NocheckConstraint
                | N::EnableTrigger
                | N::DisableTrigger
                | N::ChangeTracking
                | N::FiletableNamespace
                | N::Rebuild
                | N::RenameIndex
                | N::RenameConstraint
                | N::AlterIndex
                | N::AlterConstraint
                | N::ValidateConstraint
                | N::TableOption
                | N::NoInherit
                | N::ReplicaIdentity
                | N::Distribution
                | N::RuleState
                | N::SearchOptimization
                | N::DropUnique
                | N::ResetOptions
                | N::RowLevelSecurity
                | N::KeysState
                | N::DropFeature { .. }
                | N::SetLocation
                | N::RefreshSchedule
                | N::RefreshFiles
                | N::Refresh
                | N::SuspendRefresh
                | N::ResumeRefresh
                | N::AddFiles
                | N::RemoveFiles
                | N::PredictiveOptimization => {}
                // The new column list is kept as written: what each column
                // is now is not read.
                N::ReplaceColumns => {
                    out.push(DdlSchemaMutation::ColumnsUnread);
                    out.push(DdlSchemaMutation::NamesUnread);
                }
            },
        }
    }
    out
}

/// The columns `constraint` keeps from holding NULL, each where it names it;
/// `own` is the name of the column it is written on, which it is of where it
/// names none. A `CHECK` refuses a NULL in what it holds only with a value in.
pub fn columns_kept_not_null(
    constraint: &crate::ast::AstConstraintDetails,
    own: Option<Span>,
) -> Vec<Span> {
    use crate::ast::AstConstraintKind as K;
    let enforced = constraint.state.is_enforced();
    match &constraint.kind {
        K::PrimaryKey { columns, .. } => match columns.as_slice() {
            [] => own.into_iter().collect(),
            listed => listed.to_vec(),
        },
        K::NotNull { column } if enforced => column.or(own).into_iter().collect(),
        K::Check { condition } if enforced => condition
            .iter()
            .flat_map(|condition| condition.names_not_null())
            .map(|name| name.name.span)
            .collect(),
        K::Check { .. }
        | K::NotNull { .. }
        | K::Unique { .. }
        | K::ForeignKey { .. }
        | K::Exclude { .. }
        | K::Default { .. }
        | K::Connection { .. }
        | K::Expect { .. } => Vec::new(),
    }
}

/// The type of `column` and whether it may be NULL, as its definition says:
/// a column that neither `NOT NULL` nor a constraint of its own
/// ([`columns_kept_not_null`]) keeps from it may be, a `SERIAL` one may not. What an
/// identity, a computed column, a column the system fills or one of a type
/// not known to be the dialect's own (a domain, an alias type) may hold is
/// not said by the definition alone.
pub fn declared_column(
    column: &crate::ast::AstCreateTableColumn,
    source: &str,
) -> crate::ir::ddl_plan::DeclaredColumn {
    use crate::facts::literal::DataTypeKind;
    let data_type = match (&column.data_type, column.data_type_span) {
        (Some(read), _) => Some(crate::facts::extract::data_type_of(read, source)),
        (None, Some(span)) => crate::ir::utils::slice_span(source, span)
            .map(|text| crate::facts::extract::classify_catalog_data_type(text.trim())),
        (None, None) => None,
    };
    let named = |span: Span| {
        let name = crate::ir::utils::slice_span(source, span)?;
        Some(crate::IdentKey::new_as(
            name,
            crate::dialect::NameKind::Column,
        ))
    };
    let own = column.name_span.and_then(named);
    let kept = column
        .constraints
        .iter()
        .flat_map(|constraint| columns_kept_not_null(constraint, column.name_span))
        .any(|kept| own.is_some() && named(kept) == own);
    let serial = data_type
        .as_ref()
        .is_some_and(|read| crate::facts::extract::serial_kind_of(&read.raw).is_some());
    let not_said = column.identity_or_autoincrement_span.is_some()
        || column.virtual_expr_span.is_some()
        || column.generated_period.is_some()
        || column.unread.is_some();
    let nullable = match (column.not_null || kept || serial, &data_type) {
        (true, _) => Some(false),
        (false, Some(read)) => {
            let dialect = crate::ir::normalize::dialect_in_force();
            let own = !matches!(read.kind, DataTypeKind::Other(_))
                || crate::ir::dynamic_sql::is_numeric_type(&read.raw, dialect.as_ref());
            (!not_said && own).then_some(true)
        }
        (false, None) => None,
    };
    crate::ir::ddl_plan::DeclaredColumn {
        data_type: data_type.map(|read| read.raw),
        nullable,
    }
}

/// The tags `tags` write, each as a catalog records a tag: the parts of its
/// name folded as the dialect folds a name, and its value where it is a
/// string literal. A tag whose name is not read as one to three parts is
/// left out.
#[doc(hidden)]
pub fn written_tags(
    tags: &[crate::ast::AstTagRef],
    source: &str,
) -> Vec<crate::catalog::CatalogTag> {
    tags.iter()
        .filter_map(|tag| {
            let (database, schema, name) = crate::ir::utils::written_name_parts(source, &tag.name)?;
            let tag_value = tag.value.and_then(|value| {
                crate::ir::span_extract::string_literal_value(crate::ir::utils::slice_span(
                    source, value,
                )?)
            });
            Some(crate::catalog::CatalogTag {
                tag_database: database
                    .as_deref()
                    .map(|s| normalize_identifier_as(s, crate::dialect::NameKind::Relation)),
                tag_schema: schema
                    .as_deref()
                    .map(|s| normalize_identifier_as(s, crate::dialect::NameKind::Relation)),
                tag_name: normalize_identifier_as(&name, crate::dialect::NameKind::Relation),
                tag_value,
            })
        })
        .collect()
}

/// Split a `db.schema.name` string into its components, each as
/// written: a segment quoted with `"…"`, `` `…` `` or `[…]` is kept
/// whole, quotes included. Whitespace inside the qualified name is
/// skipped at the top level; it is preserved inside quoted segments.
/// `IDENTIFIER('…')` is split as the name its string writes.
#[doc(hidden)]
pub fn split_qualified(s: &str) -> Vec<String> {
    match crate::ir::utils::identifier_string_name(s) {
        Some(written) => split_qualified_text(&written),
        None => split_qualified_text(s),
    }
}

/// [`split_qualified`] of a name written as text, never `IDENTIFIER(…)`.
fn split_qualified_text(s: &str) -> Vec<String> {
    split_qualified_parts(s, false)
}

/// The parts of the dotted name `s`, as [`split_qualified`] reads them,
/// with an empty part kept where two dots meet (`db..name`).
pub(crate) fn split_qualified_keeping_empty(s: &str) -> Vec<String> {
    split_qualified_parts(s, true)
}

/// The parts of the dotted name `s` ([`crate::ir::utils::dotted_name_segments`]),
/// each trimmed of the whitespace around it; an empty part kept only where
/// `keep_empty` says.
fn split_qualified_parts(s: &str, keep_empty: bool) -> Vec<String> {
    crate::ir::utils::dotted_name_segments(s, 0)
        .into_iter()
        .map(|segment| {
            crate::ir::utils::slice_span(s, segment)
                .unwrap_or("")
                .trim()
        })
        .filter(|part| keep_empty || !part.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::catalog::{CatalogDialect, FunctionCatalog};
    use crate::ir::plan::RelPlan;
    use crate::ir::strict::{OpaqueReason, StrictMode};
    use crate::ir::types::SessionContext;

    /// The bodies `plan` holds at any depth that were not lowered for
    /// being nested too deep.
    fn too_deep_bodies(plan: &DdlPlan) -> usize {
        let mut found = 0;
        let mut open: Vec<&StatementPlan> = plan.body.iter().map(|s| s.as_ref()).collect();
        while let Some(next) = open.pop() {
            match next {
                StatementPlan::Ddl(inner) => open.extend(inner.body.iter().map(|s| s.as_ref())),
                StatementPlan::Rel(rel) => {
                    if let RelPlan::Opaque {
                        reason: OpaqueReason::NestingTooDeep { .. },
                        ..
                    } = rel.as_ref()
                    {
                        found += 1;
                    }
                }
            }
        }
        found
    }

    #[test]
    fn bodies_nested_past_the_stack_are_held_as_one_opaque_statement() {
        let src: String = (0..300)
            .map(|k| {
                format!("CREATE PROCEDURE p{k}() BEGIN IF 1 THEN DELETE FROM orders; END IF;\n")
            })
            .collect();
        let lowered = std::thread::Builder::new()
            .stack_size(crate::parser::core::MIN_PARSE_STACK_BYTES)
            .spawn(move || {
                let _scope = crate::ir::normalize::set_normalization_dialect("mysql");
                let dialect = crate::dialect::mysql();
                let lex = crate::lexer::tokenize_with_dialect(&src, dialect.as_ref());
                let script = crate::parser::try_parse_script_with_dialect(
                    &src,
                    &lex.tokens,
                    dialect.as_ref(),
                )
                .expect("parses");
                let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
                let session = SessionContext::default();
                let inputs = IrLowerInputs {
                    source: &src,
                    placeholder_spans: &[],
                    holes: crate::template::TemplateHoles::default(),
                    strict: StrictMode::Permissive,
                    func_catalog: &catalog,
                    session: &session,
                    meaning: dialect.syntax_meaning(),
                    catalog: None,
                    model_catalog: None,
                    reasoning: &crate::facts::reasoning::RecognitionOnly,
                    flatten_body_into: None,
                };
                script
                    .stmts
                    .iter()
                    .filter_map(|stmt| lower_ddl_stmt(stmt, &inputs))
                    .map(|plan| too_deep_bodies(&plan))
                    .sum::<usize>()
            })
            .expect("spawns")
            .join()
            .expect("lowers without overflowing the stack");
        assert!(lowered > 0, "no body was held as nested too deep");
    }
}
