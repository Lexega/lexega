// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for Snowflake `CREATE / ALTER / DROP DYNAMIC TABLE`.
//!
//! Sibling-tier fact analogous to [`super::PrivilegePlan`],
//! [`super::StagePlan`], and [`super::StorageCredentialPlan`]: typed
//! projection of the AST that downstream
//! `derive_facts_from_dynamic_table_plan` folds into a public
//! `StatementFacts.ddl.dynamic_table` carrier.
//!
//! The carrier collects per-action typed flags by walking
//! `AstAlterDynamicTable.action` plus its `additional_actions` (which
//! does not exist on this AST — only one action per ALTER, but
//! mirrored future-proof by still iterating). Each flag corresponds
//! 1:1 with a SNW-DYNTBL-* rule condition so
//! YAML rules predicate against the flag directly.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AstAlterDynamicTable, AstAlterDynamicTableActionKind, AstCreateDynamicTable, AstDrop, NodeId,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct DynamicTablePlan {
    /// What a `CLONE` copies and when; `None` for anything else.
    pub clone_origin: Option<super::CloneOrigin>,
    pub action: DynamicTableAction,
    pub target: Option<DynamicTableTarget>,
    pub options: DynamicTableOptions,
    pub alter_flags: DynamicTableAlterFlags,
    /// `CREATE DYNAMIC TABLE … AS <query>` where the query body did
    /// not parse. Always `false` for ALTER / DROP.
    pub query_unparseable: bool,
    /// Each `CLUSTER BY` key of a CREATE, as written.
    pub cluster_by: Vec<Span>,
    pub node_id: NodeId,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicTableAction {
    /// `CREATE DYNAMIC TABLE`
    Create,
    /// `ALTER DYNAMIC TABLE`
    Alter,
    /// `DROP DYNAMIC TABLE` — projected from the generic
    /// `AstStmt::Drop` of a dynamic table.
    Drop,
}

#[derive(Debug, Clone)]
pub struct DynamicTableTarget {
    pub name: String,
    pub schema: Option<String>,
    pub db: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct DynamicTableOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
    pub transient: bool,
    pub iceberg: bool,
    pub cascade: bool,
    pub restrict: bool,
    /// Snowflake `COPY GRANTS`: the replaced dynamic table's grants are kept.
    pub copy_grants: bool,
}

/// Per-category typed flags collected from
/// [`AstAlterDynamicTableActionKind`]. Each flag is set when the
/// action list contains at least one matching variant. The flags are
/// projected 1:1 onto the public `DynamicTableFacts` typed slot.
#[derive(Debug, Clone, Default)]
pub struct DynamicTableAlterFlags {
    pub suspended: bool,
    pub resumed: bool,
    pub renamed: bool,
    pub swapped: bool,
    /// The name `RENAME TO` gives the table.
    pub renamed_to: Option<DynamicTableTarget>,
    /// The table `SWAP WITH` exchanges this one with.
    pub swapped_with: Option<DynamicTableTarget>,
    pub tag_set: bool,
    pub tag_unset: bool,
    pub row_access_policy_added: bool,
    pub row_access_policy_removed: bool,
    pub masking_policy_added: bool,
    pub masking_policy_removed: bool,
    /// Each key `CLUSTER BY` gives the table, as written.
    pub cluster_by: Vec<Span>,
}

/// Lower a typed [`AstCreateDynamicTable`] into a [`DynamicTablePlan`].
pub fn lower_create_dynamic_table_to_dynamic_table_plan(
    s: &AstCreateDynamicTable,
    source: &str,
) -> DynamicTablePlan {
    DynamicTablePlan {
        clone_origin: s.clone_source.as_ref().map(|clone| {
            super::CloneOrigin::of(clone.span, s.clone_time_travel.as_deref(), source)
        }),
        action: DynamicTableAction::Create,
        target: Some(target_from_span(source, s.name.span)),
        options: DynamicTableOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
            if_exists: false,
            transient: s.transient_span.is_some(),
            iceberg: s.iceberg_span.is_some(),
            cascade: false,
            restrict: false,
            copy_grants: s.copy_grants_span.is_some(),
        },
        alter_flags: DynamicTableAlterFlags::default(),
        query_unparseable: matches!(s.query, Some(Err(_))),
        cluster_by: s.cluster_keys.clone(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstAlterDynamicTable`] into a [`DynamicTablePlan`].
///
/// Walks the single `action.kind` and sets the matching typed flags.
/// Closed-enum exhaustive `match` with no `_ =>` arm — every
/// `AstAlterDynamicTableActionKind` variant is enumerated explicitly.
pub fn lower_alter_dynamic_table_to_dynamic_table_plan(
    s: &AstAlterDynamicTable,
    source: &str,
) -> DynamicTablePlan {
    let mut flags = DynamicTableAlterFlags::default();
    classify_alter_action(&s.action.kind, source, &mut flags);

    DynamicTablePlan {
        clone_origin: None,
        action: DynamicTableAction::Alter,
        target: Some(target_from_span(source, s.name_span)),
        options: DynamicTableOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
            transient: false,
            iceberg: false,
            cascade: false,
            restrict: false,
            copy_grants: false,
        },
        alter_flags: flags,
        query_unparseable: false,
        cluster_by: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a generic `AstStmt::Drop` of a `DYNAMIC TABLE` into a
/// [`DynamicTablePlan`].
pub fn lower_drop_dynamic_table_to_dynamic_table_plan(
    s: &AstDrop,
    source: &str,
) -> DynamicTablePlan {
    let target = s
        .target_name
        .as_ref()
        .map(|name| target_from_name(source, name));
    let cascade =
        matches!(s.cascade_restrict_span, Some(span) if matches_keyword(source, span, "CASCADE"));
    let restrict =
        matches!(s.cascade_restrict_span, Some(span) if matches_keyword(source, span, "RESTRICT"));
    DynamicTablePlan {
        clone_origin: None,
        action: DynamicTableAction::Drop,
        target,
        options: DynamicTableOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
            transient: false,
            iceberg: false,
            cascade,
            restrict,
            copy_grants: false,
        },
        alter_flags: DynamicTableAlterFlags::default(),
        query_unparseable: false,
        cluster_by: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Closed-enum classification of one `AstAlterDynamicTableActionKind`
/// into per-category flags.
fn classify_alter_action(
    kind: &AstAlterDynamicTableActionKind,
    source: &str,
    flags: &mut DynamicTableAlterFlags,
) {
    use AstAlterDynamicTableActionKind as K;
    match kind {
        K::Suspend { .. } | K::SuspendRecluster { .. } => flags.suspended = true,
        K::Resume { .. } | K::ResumeRecluster { .. } => flags.resumed = true,
        K::RenameTo { new_name_span, .. } => {
            flags.renamed = true;
            flags.renamed_to = Some(target_from_span(source, *new_name_span));
        }
        K::SwapWith {
            other_table_span, ..
        } => {
            flags.swapped = true;
            flags.swapped_with = Some(target_from_span(source, *other_table_span));
        }
        K::SetTag { .. } | K::SetColumnTag { .. } => flags.tag_set = true,
        K::UnsetTag { .. } | K::UnsetColumnTag { .. } => flags.tag_unset = true,
        K::AddRowAccessPolicy { .. } => flags.row_access_policy_added = true,
        K::DropRowAccessPolicy { .. } | K::DropAllRowAccessPolicies { .. } => {
            flags.row_access_policy_removed = true
        }
        K::SetColumnMaskingPolicy { .. } => flags.masking_policy_added = true,
        K::UnsetColumnMaskingPolicy { .. } => flags.masking_policy_removed = true,
        K::ClusterBy { keys, .. } => flags.cluster_by.clone_from(keys),

        // Actions that do not map to any SNW-DYNTBL-* rule.
        K::Refresh { .. }
        | K::Set { .. }
        | K::Unset { .. }
        | K::SetComment { .. }
        | K::UnsetComment { .. }
        | K::DropClusteringKey { .. }
        | K::SetColumnComment { .. }
        | K::UnsetColumnComment { .. }
        | K::SetAggregationPolicy { .. }
        | K::UnsetAggregationPolicy { .. }
        | K::SetColumnProjectionPolicy { .. }
        | K::UnsetColumnProjectionPolicy { .. }
        | K::AddSearchOptimization { .. }
        | K::DropSearchOptimization { .. }
        | K::SuspendSearchOptimization { .. }
        | K::ResumeSearchOptimization { .. }
        | K::Unknown { .. } => {}
    }
}

/// The target `name` names, each part as written; a name the parser did
/// not read as `[[db.]schema.]name` is read from its text.
fn target_from_name(source: &str, name: &crate::ast::AstObjectRef) -> DynamicTableTarget {
    let Some((db, schema, name_text)) = crate::ir::utils::written_name_parts(source, name) else {
        return target_from_span(source, name.span);
    };
    DynamicTableTarget {
        name: name_text,
        schema,
        db,
        span: name.span,
    }
}

fn target_from_span(source: &str, span: Span) -> DynamicTableTarget {
    let raw = source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
        .trim();
    let (db, schema, name) =
        crate::ir::utils::text_name_parts(raw).unwrap_or_else(|| (None, None, raw.to_string()));
    DynamicTableTarget {
        name,
        schema,
        db,
        span,
    }
}

fn matches_keyword(source: &str, span: Span, keyword: &str) -> bool {
    source
        .get(span.start as usize..span.end as usize)
        .map(|s| s.trim().eq_ignore_ascii_case(keyword))
        .unwrap_or(false)
}
