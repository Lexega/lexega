// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for Snowflake `CREATE / ALTER / DROP / UNDROP TAG`.
//!
//! Sibling-tier carrier analogous to [`super::PipePlan`]: typed
//! projection of the AST that `derive_facts_from_tag_plan` folds into
//! the public `StatementFacts.ddl.tag` carrier.
//!
//! ALTER actions are kept as a typed list ([`TagAlterActionIr`]) rather
//! than flat booleans so downstream facts carry the actual policy names
//! and literal values — `ALTER TAG … UNSET MASKING POLICY` names which
//! protections every tagged column loses.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AstAlterTag, AstAlterTagActionKind, AstCreateTag, AstDrop, AstTagAllowedValues,
    AstTagUnsetProperty, AstUndropTag, NodeId,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct TagPlan {
    pub action: TagAction,
    pub target: Option<TagTarget>,
    pub options: TagOptions,
    /// Typed actions. CREATE-time ALLOWED_VALUES / PROPAGATE clauses
    /// are expressed with the same variants as ALTER … SET.
    pub alter_actions: Vec<TagAlterActionIr>,
    pub node_id: NodeId,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagAction {
    Create,
    Alter,
    Drop,
    Undrop,
}

#[derive(Debug, Clone)]
pub struct TagTarget {
    pub name: String,
    pub schema: Option<String>,
    pub db: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct TagOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
}

/// One typed CREATE/ALTER TAG action. CREATE-time ALLOWED_VALUES /
/// PROPAGATE clauses are expressed with the same variants as their
/// ALTER … SET counterparts.
#[derive(Debug, Clone)]
pub enum TagAlterActionIr {
    RenameTo {
        new_name: String,
        /// Where the new name is written.
        span: Span,
    },
    SetAllowedValues {
        /// Each value, dequoted, and where it is written.
        values: Vec<(String, Span)>,
    },
    AddAllowedValues {
        /// Each value, dequoted, and where it is written.
        values: Vec<(String, Span)>,
    },
    DropAllowedValues {
        /// Each value, dequoted, and where it is written.
        values: Vec<(String, Span)>,
    },
    UnsetAllowedValues,
    SetPropagate {
        mode: String,
    },
    UnsetPropagate,
    SetOnConflict,
    UnsetOnConflict,
    SetComment,
    UnsetComment,
    SetMaskingPolicies {
        policies: Vec<TagPolicyRefIr>,
        force: bool,
    },
    UnsetMaskingPolicies {
        policies: Vec<TagPolicyRefIr>,
    },
    UnsetDcmProject,
}

/// A masking-policy reference in a SET/UNSET MASKING POLICY list.
#[derive(Debug, Clone)]
pub struct TagPolicyRefIr {
    /// Qualified policy name text as written.
    pub name: String,
    /// Span covering the policy name.
    pub span: Span,
}

/// Lower a typed [`AstCreateTag`] into a [`TagPlan`].
pub fn lower_create_tag_to_tag_plan(s: &AstCreateTag, source: &str) -> TagPlan {
    let mut actions = Vec::new();
    if let Some(values) = &s.allowed_values {
        actions.push(TagAlterActionIr::SetAllowedValues {
            values: literal_values(values, source),
        });
    }
    if let Some(prop) = &s.propagate {
        actions.push(TagAlterActionIr::SetPropagate {
            mode: span_text(source, prop.value_span).to_ascii_uppercase(),
        });
    }
    if s.on_conflict.is_some() {
        actions.push(TagAlterActionIr::SetOnConflict);
    }
    if s.comment_span.is_some() {
        actions.push(TagAlterActionIr::SetComment);
    }
    TagPlan {
        action: TagAction::Create,
        target: Some(target_from_span(source, s.name_span)),
        options: TagOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
            if_exists: false,
        },
        alter_actions: actions,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstAlterTag`] into a [`TagPlan`].
///
/// Closed-enum exhaustive `match` over [`AstAlterTagActionKind`] —
/// no `_ =>` arm.
pub fn lower_alter_tag_to_tag_plan(s: &AstAlterTag, source: &str) -> TagPlan {
    use AstAlterTagActionKind as K;
    let mut actions = Vec::new();
    match &s.action.kind {
        K::RenameTo { new_name_span, .. } => {
            actions.push(TagAlterActionIr::RenameTo {
                new_name: span_text(source, *new_name_span).trim().to_string(),
                span: *new_name_span,
            });
        }
        K::AddAllowedValues { values, .. } => {
            actions.push(TagAlterActionIr::AddAllowedValues {
                values: literal_values(values, source),
            });
        }
        K::DropAllowedValues { values, .. } => {
            actions.push(TagAlterActionIr::DropAllowedValues {
                values: literal_values(values, source),
            });
        }
        K::Set {
            allowed_values,
            propagate,
            on_conflict,
            comment_span,
            ..
        } => {
            if let Some(values) = allowed_values {
                actions.push(TagAlterActionIr::SetAllowedValues {
                    values: literal_values(values, source),
                });
            }
            if let Some(prop) = propagate {
                actions.push(TagAlterActionIr::SetPropagate {
                    mode: span_text(source, prop.value_span).to_ascii_uppercase(),
                });
            }
            if on_conflict.is_some() {
                actions.push(TagAlterActionIr::SetOnConflict);
            }
            if comment_span.is_some() {
                actions.push(TagAlterActionIr::SetComment);
            }
        }
        K::Unset { property, .. } => {
            actions.push(match property {
                AstTagUnsetProperty::AllowedValues { .. } => TagAlterActionIr::UnsetAllowedValues,
                AstTagUnsetProperty::Propagate { .. } => TagAlterActionIr::UnsetPropagate,
                AstTagUnsetProperty::OnConflict { .. } => TagAlterActionIr::UnsetOnConflict,
                AstTagUnsetProperty::Comment { .. } => TagAlterActionIr::UnsetComment,
            });
        }
        K::SetMaskingPolicies {
            policies,
            force_span,
            ..
        } => {
            actions.push(TagAlterActionIr::SetMaskingPolicies {
                policies: policies
                    .iter()
                    .map(|p| TagPolicyRefIr {
                        name: span_text(source, p.name_span).trim().to_string(),
                        span: p.name_span,
                    })
                    .collect(),
                force: force_span.is_some(),
            });
        }
        K::UnsetMaskingPolicies { policies, .. } => {
            actions.push(TagAlterActionIr::UnsetMaskingPolicies {
                policies: policies
                    .iter()
                    .map(|p| TagPolicyRefIr {
                        name: span_text(source, p.name_span).trim().to_string(),
                        span: p.name_span,
                    })
                    .collect(),
            });
        }
        K::UnsetDcmProject { .. } => {
            actions.push(TagAlterActionIr::UnsetDcmProject);
        }
    }
    TagPlan {
        action: TagAction::Alter,
        target: Some(target_from_span(source, s.name_span)),
        options: TagOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
        },
        alter_actions: actions,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a generic [`AstDrop`] whose object type is TAG into a
/// [`TagPlan`]. The caller gates on the object type (see
/// `drop_target_is_tag`).
pub fn lower_drop_tag_to_tag_plan(s: &AstDrop, source: &str) -> TagPlan {
    TagPlan {
        action: TagAction::Drop,
        target: s
            .target_name
            .as_ref()
            .map(|name| target_from_name(source, name)),
        options: TagOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
        },
        alter_actions: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstUndropTag`] into a [`TagPlan`].
pub fn lower_undrop_tag_to_tag_plan(s: &AstUndropTag, source: &str) -> TagPlan {
    TagPlan {
        action: TagAction::Undrop,
        target: Some(target_from_span(source, s.name_span)),
        options: TagOptions::default(),
        alter_actions: Vec::new(),
        node_id: s.node_id,
        span: s.span,
    }
}

/// The value of each ALLOWED_VALUES string literal.
fn literal_values(values: &AstTagAllowedValues, source: &str) -> Vec<(String, Span)> {
    values
        .value_spans
        .iter()
        .map(|span| {
            (
                super::span_extract::literal_value_or_text(span_text(source, *span)),
                *span,
            )
        })
        .collect()
}

fn span_text(source: &str, span: Span) -> &str {
    source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
}

/// The target `name` names, each part as written; a name the parser did
/// not read as `[[db.]schema.]name` is read from its text.
fn target_from_name(source: &str, name: &crate::ast::AstObjectRef) -> TagTarget {
    let Some((db, schema, name_text)) = crate::ir::utils::written_name_parts(source, name) else {
        return target_from_span(source, name.span);
    };
    TagTarget {
        name: name_text,
        schema,
        db,
        span: name.span,
    }
}

fn target_from_span(source: &str, span: Span) -> TagTarget {
    let raw = span_text(source, span).trim();
    let (db, schema, name) =
        crate::ir::utils::text_name_parts(raw).unwrap_or_else(|| (None, None, raw.to_string()));
    TagTarget {
        name,
        schema,
        db,
        span,
    }
}
