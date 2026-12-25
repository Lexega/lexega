// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for `CREATE / ALTER / DROP VOLUME` (Databricks Unity
//! Catalog managed-or-external volume lifecycle).
//!
//! Sibling-tier fact analogous to [`super::CatalogPlan`]: typed
//! projection of the AST that downstream
//! `derive_facts_from_volume_plan` folds into a public
//! `StatementFacts.ddl.volume` carrier.
//!
//! The carrier exposes the CREATE-time keyword presence flags
//! (`is_external`, `location_present`, `comment_present`) and a single
//! `IrVolumeAlterAction` per ALTER statement (volume ALTER takes
//! exactly one action). Each variant maps 1:1 to a SQL action shape;
//! DBX-VOL-* rules compose against `ddl.volume.actions: { exists:
//! { kind: <variant> } }` rather than per-verdict booleans. The DROP
//! `IF EXISTS` flag is plumbed through the existing
//! `DdlOptions.if_exists` slot — no volume-specific field required.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    types::AlterVolumeActionKind, types::AstStorageLocation, AstAlterVolume, AstCreateVolume,
    AstDropVolume, NodeId,
};
use crate::lexer::token::Span;

/// A property value span's value, upper-cased (used for the normalized
/// recognition values carried on [`IrStorageLocation`]).
fn unquote_upper(source: &str, span: Span) -> Option<String> {
    let raw = source.get(span.start as usize..span.end as usize)?;
    let out = super::span_extract::literal_value_or_name(raw).to_ascii_uppercase();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn lower_storage_location(s: &AstStorageLocation, source: &str) -> IrStorageLocation {
    IrStorageLocation {
        provider: s
            .provider_span
            .and_then(|sp| unquote_upper(source, sp).map(|provider| (provider, sp))),
        has_role_arn: s.role_arn_span.is_some(),
        has_external_id: s.external_id_span.is_some(),
        encryption_type: s
            .encryption_type_span
            .and_then(|sp| unquote_upper(source, sp).map(|kind| (kind, sp))),
        base_url: s.base_url_span,
    }
}

#[derive(Debug, Clone)]
pub struct VolumePlan {
    pub action: VolumeAction,
    pub target: Option<VolumeTarget>,
    pub options: VolumeOptions,
    /// True for `CREATE EXTERNAL VOLUME …`. Always `false` on ALTER and
    /// DROP. Names the SQL keyword's presence.
    pub is_external: bool,
    /// True when the CREATE statement carries `LOCATION '<path>'`.
    pub location_present: bool,
    /// The path string of a CREATE's `LOCATION '<path>'`, quotes included.
    pub location: Option<Span>,
    /// True when the CREATE statement carries `COMMENT '<text>'`.
    pub comment_present: bool,
    /// Snowflake `ALLOW_WRITES = { TRUE | FALSE }`. `None` when absent
    /// (and on ALTER / DROP).
    pub allow_writes: Option<bool>,
    /// Per-location cloud-storage config from the Snowflake
    /// `STORAGE_LOCATIONS` clause. Empty for Databricks volumes and on
    /// ALTER / DROP.
    pub(crate) storage_locations: Vec<IrStorageLocation>,
    /// Typed list of `ALTER VOLUME` action variants present in source
    /// order. Empty on `Create` and `Drop`. ALTER VOLUME carries
    /// exactly one action per statement; the `Vec` shape parallels
    /// [`super::CatalogPlan::actions`] for uniform projection.
    pub(crate) actions: Vec<IrVolumeAlterAction>,
    /// The name `ALTER VOLUME … RENAME TO` gives the volume.
    pub renamed_to: Option<VolumeTarget>,
    /// The principal `ALTER VOLUME … [SET] OWNER TO <principal>` makes the
    /// volume's owner; `None` for any other statement.
    pub(crate) new_owner: Option<super::privilege_plan::PrivilegeGrantee>,
    pub node_id: NodeId,
    pub span: Span,
}

/// IR-internal recognition of one Snowflake external-volume storage
/// location. Values are normalized (dequoted, upper-cased). Public-facts
/// mirror: `src/facts/ddl.rs::StorageLocationFacts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IrStorageLocation {
    /// `STORAGE_PROVIDER` value, normalized (e.g. `S3`, `GCS`, `AZURE`),
    /// and where it is written.
    pub provider: Option<(String, Span)>,
    /// `STORAGE_AWS_ROLE_ARN` present — the volume assumes a cloud IAM role.
    pub has_role_arn: bool,
    /// `STORAGE_AWS_EXTERNAL_ID` present.
    pub has_external_id: bool,
    /// `ENCRYPTION ( TYPE = … )` value, normalized (e.g. `NONE`,
    /// `AWS_SSE_S3`, `AWS_SSE_KMS`), and where it is written.
    pub encryption_type: Option<(String, Span)>,
    /// The `STORAGE_BASE_URL` string, quotes included: the storage the
    /// location stands for.
    pub base_url: Option<Span>,
}

/// IR-internal mirror of [`crate::ast::types::AlterVolumeActionKind`].
/// The public-facts equivalent in
/// `src/facts/ddl.rs::VolumeAlterAction` is projected from this enum at
/// the single boundary point in
/// `src/facts/extract/databricks.rs::project_volume_alter_action`. The two shapes
/// are 1:1 today; the IR-side type stays `pub(crate)` so future
/// engine-internal divergence does not leak into the public schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IrVolumeAlterAction {
    RenameTo,
    OwnerTo,
    SetTags,
    UnsetTags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeAction {
    Create,
    Alter,
    Drop,
}

#[derive(Debug, Clone)]
pub struct VolumeTarget {
    pub name: String,
    pub schema: Option<String>,
    pub catalog: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct VolumeOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
}

pub fn lower_create_volume_to_volume_plan(s: &AstCreateVolume, source: &str) -> VolumePlan {
    VolumePlan {
        renamed_to: None,
        action: VolumeAction::Create,
        target: Some(target_from_span(source, s.volume_name_span)),
        options: VolumeOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists),
            if_exists: false,
        },
        is_external: s.is_external,
        location_present: s.location_span.is_some(),
        location: s.location_string,
        comment_present: s.comment_span.is_some(),
        allow_writes: s.allow_writes,
        storage_locations: s
            .storage_locations
            .iter()
            .map(|loc| lower_storage_location(loc, source))
            .collect(),
        actions: Vec::new(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_alter_volume_to_volume_plan(s: &AstAlterVolume, source: &str) -> VolumePlan {
    let action = classify_alter_action(&s.action_kind);
    VolumePlan {
        renamed_to: match &s.action_kind {
            AlterVolumeActionKind::RenameTo { new_name_span } => {
                Some(target_from_span(source, *new_name_span))
            }
            AlterVolumeActionKind::OwnerTo { .. }
            | AlterVolumeActionKind::SetTags
            | AlterVolumeActionKind::UnsetTags => None,
        },
        action: VolumeAction::Alter,
        target: Some(target_from_span(source, s.volume_name_span)),
        options: VolumeOptions::default(),
        is_external: false,
        location_present: false,
        location: None,
        comment_present: false,
        allow_writes: None,
        storage_locations: Vec::new(),
        actions: vec![action],
        new_owner: match &s.action_kind {
            AlterVolumeActionKind::OwnerTo { principal } => {
                Some(super::privilege_plan::unqualified_grantee(*principal))
            }
            AlterVolumeActionKind::RenameTo { .. }
            | AlterVolumeActionKind::SetTags
            | AlterVolumeActionKind::UnsetTags => None,
        },
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_drop_volume_to_volume_plan(s: &AstDropVolume, source: &str) -> VolumePlan {
    VolumePlan {
        renamed_to: None,
        action: VolumeAction::Drop,
        target: Some(target_from_span(source, s.volume_name_span)),
        options: VolumeOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists,
        },
        is_external: false,
        location_present: false,
        location: None,
        comment_present: false,
        allow_writes: None,
        storage_locations: Vec::new(),
        actions: Vec::new(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Project one [`AlterVolumeActionKind`] onto its typed IR mirror.
/// Exhaustive — no `_ =>` arm.
fn classify_alter_action(kind: &AlterVolumeActionKind) -> IrVolumeAlterAction {
    use AlterVolumeActionKind as K;
    use IrVolumeAlterAction as A;
    match kind {
        K::RenameTo { .. } => A::RenameTo,
        K::OwnerTo { .. } => A::OwnerTo,
        K::SetTags => A::SetTags,
        K::UnsetTags => A::UnsetTags,
    }
}

fn target_from_span(source: &str, span: Span) -> VolumeTarget {
    let raw = source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
        .trim();
    let (catalog, schema, name) =
        crate::ir::utils::text_name_parts(raw).unwrap_or_else(|| (None, None, raw.to_string()));
    VolumeTarget {
        name,
        schema,
        catalog,
        span,
    }
}
