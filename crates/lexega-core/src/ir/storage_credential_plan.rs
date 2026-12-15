// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for Databricks Unity Catalog `CREATE/ALTER
//! [STORAGE | SERVICE] CREDENTIAL` statements.
//!
//! Sibling-tier fact analogous to [`super::PrivilegePlan`] and
//! [`super::StagePlan`]: typed projection of the AST that downstream
//! `derive_facts_from_storage_credential_plan` folds into a public
//! `StatementFacts.ddl.storage_credential` carrier.
//!
//! The provider taxonomy is the closed-enum shape mirrored from the
//! Databricks SQL reference (AWS_IAM_ROLE / AZURE_MANAGED_IDENTITY /
//! AZURE_SERVICE_PRINCIPAL / DATABRICKS_GCP_SERVICE_ACCOUNT /
//! CLOUDFLARE_API_TOKEN), with an `Unparsed` defensive escape.
//!
//! Predicate split (per CRED-* rule INTENT):
//! - `provider.variant.kind` and per-variant typed slots
//!   (`client_secret`, `access_key_id`) drive the rules that target
//!   structurally-identified secrets (CRED-PWD-LEAK / CRED-APIKEY-LEAK).
//! - `provider.all_literal_values` carries every literal argument
//!   flattened into a single `Vec<String>` for content-pattern rules
//!   that fire regardless of which slot holds the suspicious value
//!   (CRED-AWS-LEAK matches `AKIA*` / `ASIA*`).
//! - `provider.url_password_literals` carries the password of each URL
//!   a literal argument writes with user information (CRED-CONNSTR-LEAK).

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AlterStorageCredentialAction, AstAlterStorageCredential, AstCreateStorageCredential,
    AstDropStorageCredential, AstStorageCredentialProvider, AstStorageCredentialProviderVariant,
    CredentialKind, NodeId,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct StorageCredentialPlan {
    pub action: StorageCredentialAction,
    /// The credential the statement names, as written.
    pub target: Option<super::ddl_plan::DdlTarget>,
    pub credential_kind: StorageCredentialKindIr,
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    /// `DROP … IF EXISTS`.
    pub if_exists: bool,
    /// `DROP … FORCE`: dropped whatever depends on it.
    pub force: bool,
    pub provider: Option<StorageCredentialProvider>,
    /// Typed list of `ALTER STORAGE CREDENTIAL` action variants, in
    /// source order. Empty on `Create`. Rules compose against
    /// `ddl.storage_credential.actions: { exists: { kind: <variant> } }`
    /// — names the SQL action, not the rule verdict.
    pub(crate) actions: Vec<IrStorageCredentialAlterAction>,
    /// `Some` when `CREATE STORAGE CREDENTIAL ... COMMENT '<text>'`
    /// is present. Spans the quoted string literal; projection layer
    /// unquotes via `policy_plan::comment_text_from_value_span` for
    /// content-pattern rules (CRED-CONNSTR-LEAK / CRED-PWD-LEAK) that
    /// flag URLs with embedded credentials in metadata fields.
    pub comment_value_span: Option<Span>,
    /// The password of each URL the comment holds with user information,
    /// decoded; one a placeholder overlaps is left out.
    pub comment_url_password_literals: Vec<String>,
    /// The principal `ALTER … CREDENTIAL … [SET] OWNER TO <principal>` makes
    /// the credential's owner; `None` for any other statement.
    pub(crate) new_owner: Option<super::privilege_plan::PrivilegeGrantee>,
    /// The name `RENAME TO` gives the object.
    pub renamed_to: Option<super::ddl_plan::DdlTarget>,
    pub node_id: NodeId,
    pub span: Span,
}

/// IR-internal mirror of [`crate::ast::AlterStorageCredentialAction`].
/// Public-facts mirror: `src/facts/ddl.rs::StorageCredentialAlterAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrStorageCredentialAlterAction {
    /// `ALTER … CREDENTIAL <name> RENAME TO <new_name>`.
    RenameTo,
    /// `ALTER … CREDENTIAL <name> OWNER TO <principal>`.
    OwnerTo,
    /// `ALTER … CREDENTIAL <name> <provider-clause>`. The structurally
    /// identified provider variant is exposed via
    /// [`StorageCredentialPlan::provider`].
    SetProvider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageCredentialAction {
    Create,
    Alter,
    Drop,
}

/// Mirror of [`crate::ast::CredentialKind`] in the IR namespace so the
/// public-facts module doesn't need to import from `ast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageCredentialKindIr {
    Storage,
    Service,
    Bare,
}

#[derive(Debug, Clone)]
pub struct StorageCredentialProvider {
    pub variant: StorageCredentialProviderVariant,
    /// Every string-literal argument across all variant slots,
    /// flattened in source order, each with where it is written. Drives
    /// content-pattern predicates.
    pub all_literal_values: Vec<(String, Span)>,
    /// The password of each URL a string-literal argument holds with user
    /// information, decoded; one a placeholder overlaps is left out.
    pub url_password_literals: Vec<String>,
}

/// IR-side closed enum mirroring the Databricks provider taxonomy. The
/// public-facts equivalent in `facts::ddl` carries the same variants
/// with serde derives so YAML predicates can target them by name.
#[derive(Debug, Clone)]
pub enum StorageCredentialProviderVariant {
    AwsIamRole {
        role_arn: Option<(String, Span)>,
    },
    AzureManagedIdentity {
        managed_identity_id: Option<(String, Span)>,
        access_connector_id: Option<(String, Span)>,
    },
    AzureServicePrincipal {
        directory_id: Option<(String, Span)>,
        application_id: Option<(String, Span)>,
        client_secret: Option<(String, Span)>,
    },
    DatabricksGcpServiceAccount,
    CloudflareApiToken {
        account_id: Option<(String, Span)>,
        access_key_id: Option<(String, Span)>,
        secret_access_key: Option<(String, Span)>,
    },
}

pub fn lower_create_storage_credential_to_storage_credential_plan(
    s: &AstCreateStorageCredential,
    source: &str,
    placeholders: &[Span],
) -> StorageCredentialPlan {
    StorageCredentialPlan {
        renamed_to: None,
        action: StorageCredentialAction::Create,
        target: super::lower_ddl::target_from(s.credential_name_span, source),
        credential_kind: lower_credential_kind(s.credential_kind),
        disposition: CreateDisposition::of(None, s.if_not_exists),
        if_exists: false,
        force: false,
        provider: s
            .provider
            .as_ref()
            .map(|p| lower_provider(p, source, placeholders)),
        actions: Vec::new(),
        comment_value_span: s.comment_value_span,
        comment_url_password_literals: s
            .comment_value_span
            .map(|span| super::span_extract::url_password_literals(span, source, placeholders))
            .unwrap_or_default(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_drop_storage_credential_to_storage_credential_plan(
    s: &AstDropStorageCredential,
    source: &str,
) -> StorageCredentialPlan {
    StorageCredentialPlan {
        renamed_to: None,
        action: StorageCredentialAction::Drop,
        target: super::lower_ddl::target_from(s.credential_name_span, source),
        credential_kind: lower_credential_kind(s.credential_kind),
        disposition: CreateDisposition::Create,
        if_exists: s.if_exists,
        force: s.force_span.is_some(),
        provider: None,
        actions: Vec::new(),
        comment_value_span: None,
        comment_url_password_literals: Vec::new(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_alter_storage_credential_to_storage_credential_plan(
    s: &AstAlterStorageCredential,
    source: &str,
    placeholders: &[Span],
) -> StorageCredentialPlan {
    let (provider, action) = match &s.action {
        AlterStorageCredentialAction::SetProvider { provider: p, .. } => (
            Some(lower_provider(p, source, placeholders)),
            IrStorageCredentialAlterAction::SetProvider,
        ),
        AlterStorageCredentialAction::RenameTo { .. } => {
            (None, IrStorageCredentialAlterAction::RenameTo)
        }
        AlterStorageCredentialAction::OwnerTo { .. } => {
            (None, IrStorageCredentialAlterAction::OwnerTo)
        }
    };
    StorageCredentialPlan {
        renamed_to: match &s.action {
            AlterStorageCredentialAction::RenameTo { new_name_span, .. } => {
                super::lower_ddl::target_from(*new_name_span, source)
            }
            AlterStorageCredentialAction::SetProvider { .. }
            | AlterStorageCredentialAction::OwnerTo { .. } => None,
        },
        action: StorageCredentialAction::Alter,
        target: super::lower_ddl::target_from(s.credential_name_span, source),
        credential_kind: lower_credential_kind(s.credential_kind),
        disposition: CreateDisposition::Create,
        if_exists: false,
        force: false,
        provider,
        actions: vec![action],
        comment_value_span: None,
        comment_url_password_literals: Vec::new(),
        new_owner: match &s.action {
            AlterStorageCredentialAction::OwnerTo {
                owner_name_span, ..
            } => Some(super::privilege_plan::unqualified_grantee(*owner_name_span)),
            AlterStorageCredentialAction::SetProvider { .. }
            | AlterStorageCredentialAction::RenameTo { .. } => None,
        },
        node_id: s.node_id,
        span: s.span,
    }
}

fn lower_credential_kind(k: CredentialKind) -> StorageCredentialKindIr {
    match k {
        CredentialKind::Storage => StorageCredentialKindIr::Storage,
        CredentialKind::Service => StorageCredentialKindIr::Service,
        CredentialKind::Bare => StorageCredentialKindIr::Bare,
    }
}

fn lower_provider(
    p: &AstStorageCredentialProvider,
    source: &str,
    placeholders: &[Span],
) -> StorageCredentialProvider {
    let literal_spans: Vec<Span> = match &p.variant {
        AstStorageCredentialProviderVariant::AwsIamRole {
            role_arn_span,
            role_arn_text,
            ..
        } => written_spans(&[(*role_arn_span, role_arn_text)]),
        AstStorageCredentialProviderVariant::AzureManagedIdentity {
            managed_identity_id_span,
            managed_identity_id_text,
            access_connector_id_span,
            access_connector_id_text,
            ..
        } => {
            let mut spans = written_spans(&[(*managed_identity_id_span, managed_identity_id_text)]);
            if let Some(span) = access_connector_id_span {
                spans.extend(written_spans(&[(*span, access_connector_id_text)]));
            }
            spans
        }
        AstStorageCredentialProviderVariant::AzureServicePrincipal {
            directory_id_span,
            directory_id_text,
            application_id_span,
            application_id_text,
            client_secret_span,
            client_secret_text,
            ..
        } => written_spans(&[
            (*directory_id_span, directory_id_text),
            (*application_id_span, application_id_text),
            (*client_secret_span, client_secret_text),
        ]),
        AstStorageCredentialProviderVariant::CloudflareApiToken {
            account_id_span,
            account_id_text,
            access_key_id_span,
            access_key_id_text,
            secret_access_key_span,
            secret_access_key_text,
            ..
        } => written_spans(&[
            (*account_id_span, account_id_text),
            (*access_key_id_span, access_key_id_text),
            (*secret_access_key_span, secret_access_key_text),
        ]),
        AstStorageCredentialProviderVariant::DatabricksGcpServiceAccount { .. } => Vec::new(),
    };
    let url_password_literals = literal_spans
        .into_iter()
        .flat_map(|span| super::span_extract::url_password_literals(span, source, placeholders))
        .collect();
    let variant = match &p.variant {
        AstStorageCredentialProviderVariant::AwsIamRole {
            role_arn_text,
            role_arn_span,
            ..
        } => StorageCredentialProviderVariant::AwsIamRole {
            role_arn: written(role_arn_text, *role_arn_span),
        },
        AstStorageCredentialProviderVariant::AzureManagedIdentity {
            managed_identity_id_text,
            managed_identity_id_span,
            access_connector_id_text,
            access_connector_id_span,
            ..
        } => StorageCredentialProviderVariant::AzureManagedIdentity {
            managed_identity_id: written(managed_identity_id_text, *managed_identity_id_span),
            access_connector_id: access_connector_id_span
                .and_then(|span| written(access_connector_id_text, span)),
        },
        AstStorageCredentialProviderVariant::AzureServicePrincipal {
            directory_id_text,
            directory_id_span,
            application_id_text,
            application_id_span,
            client_secret_text,
            client_secret_span,
            ..
        } => StorageCredentialProviderVariant::AzureServicePrincipal {
            directory_id: written(directory_id_text, *directory_id_span),
            application_id: written(application_id_text, *application_id_span),
            client_secret: written(client_secret_text, *client_secret_span),
        },
        AstStorageCredentialProviderVariant::DatabricksGcpServiceAccount { .. } => {
            StorageCredentialProviderVariant::DatabricksGcpServiceAccount
        }
        AstStorageCredentialProviderVariant::CloudflareApiToken {
            account_id_text,
            account_id_span,
            access_key_id_text,
            access_key_id_span,
            secret_access_key_text,
            secret_access_key_span,
            ..
        } => StorageCredentialProviderVariant::CloudflareApiToken {
            account_id: written(account_id_text, *account_id_span),
            access_key_id: written(access_key_id_text, *access_key_id_span),
            secret_access_key: written(secret_access_key_text, *secret_access_key_span),
        },
    };
    StorageCredentialProvider {
        variant,
        all_literal_values: p.all_literal_values.clone(),
        url_password_literals,
    }
}

/// An argument's text, where it was read, with where it is written.
fn written(text: &Option<String>, span: Span) -> Option<(String, Span)> {
    text.clone().map(|text| (text, span))
}

/// The spans of the arguments written as string literals: each whose text
/// was read.
fn written_spans(args: &[(Span, &Option<String>)]) -> Vec<Span> {
    args.iter()
        .filter(|(_, text)| text.is_some())
        .map(|(span, _)| *span)
        .collect()
}
