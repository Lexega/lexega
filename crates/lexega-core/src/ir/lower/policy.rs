// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Row access, masking and PostgreSQL policies: their predicates and targets.

use super::*;
use crate::ast::AstExpr;
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::normalize::NameKind;
use crate::ir::plan::RelPlan;
use crate::ir::scalar::ScalarExpr;
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;

/// The names of an expression that reads `parameters` alone.
fn of_parameters(parameters: &[(IdentKey, Span)]) -> ObjectNames<'_> {
    ObjectNames {
        parameters,
        table: None,
    }
}

impl<'src> LowerCtx<'src> {
    // ── Policy DDL ──────────────────────────────────────────────────────

    /// Lower `expr`, an expression that defines the object `node` makes and
    /// is in no query, with what it can name: `names`. Gives it, and the
    /// column each parameter is, in order.
    ///
    /// A parameter is read by its bare name, in a query nested in `expr`
    /// too, where no source there is known to hold a column of the name.
    /// What fails to lower under permissive strict-mode is a
    /// `ScalarExpr::Opaque`, as [`Self::lower_expr`] recovers.
    pub(super) fn lower_object_value(
        &mut self,
        expr: &AstExpr,
        node: crate::ast::NodeId,
        names: ObjectNames<'_>,
    ) -> Result<(ScalarExpr, Vec<ColumnId>), LowerError> {
        let saved_from_scope_len = self.from_scope.len();
        let saved_from_aliases = self.from_aliases.clone();
        let saved_from_source_order = self.from_source_order.clone();
        let enclosing = self.object_parameters.len();

        let level = self.outer_alias_frames.len();
        let mut parameters = Vec::with_capacity(names.parameters.len());
        for (name, span) in names.parameters {
            let written = ColumnName::Folded(name.clone()).written();
            let column = self.alloc_table_col(node, &written, *span);
            parameters.push(column);
            self.object_parameters.push(LambdaParameter {
                name: name.clone(),
                column,
                level,
            });
        }
        if let Some(table) = names.table {
            let table = self.pg_policy_table_ref(table);
            self.push_target_table(node, &table);
        }
        if !self.from_source_order.contains(&node) {
            self.from_source_order.push(node);
        }

        let value = self.lower_expr(expr, None);

        self.object_parameters.truncate(enclosing);
        self.from_scope.truncate(saved_from_scope_len);
        self.from_aliases = saved_from_aliases;
        self.from_source_order = saved_from_source_order;

        value.map(|value| (value, parameters))
    }

    /// Put `table`, which the expressions of the object `node` makes read, in
    /// scope under its name, with the columns the catalog lists for it.
    fn push_target_table(&mut self, node: crate::ast::NodeId, table: &TableRef) {
        let alias = IdentKey::new_as(&table.name, crate::dialect::NameKind::TableAlias);
        for (name, span) in self.pg_policy_target_columns(table) {
            let written = ColumnName::Folded(name.clone()).written();
            let column = self.alloc_table_col(node, &written, span);
            self.from_scope.push(FromScopeEntry {
                source_alias: Some(alias.clone()),
                column_name: Some(name),
                column_id: column,
                source: Some(node),
                item: Some(node),
                wrapped: false,
            });
        }
        self.from_aliases.entry(alias).or_insert(node);
    }

    /// Resolve the target table of a PG POLICY (or other
    /// table-bound policy DDL) against the catalog when available.
    /// Returns the per-column `(IdentKey, Span)` parameter list
    /// suitable for [`Self::lower_object_value`].
    ///
    /// Returns an empty list when the catalog is absent, the table is
    /// unresolved or its columns are not known
    /// ([`Self::listed_columns`]) — predicates referencing columns of
    /// such tables fall through to the lowerer's allocate-on-first-
    /// use path, producing concrete `ScalarExpr::Column` nodes
    /// anchored to the policy statement's `NodeId`.
    pub(super) fn pg_policy_target_columns(&self, target: &TableRef) -> Vec<(IdentKey, Span)> {
        let Some(listed) = self
            .catalogued_table(target)
            .and_then(|table| self.listed_columns(table))
        else {
            return Vec::new();
        };
        let target_span = target.span.unwrap_or_default();
        listed
            .iter()
            .map(|c| {
                (
                    IdentKey::new_as(&c.name.name, NameKind::Column),
                    target_span,
                )
            })
            .collect()
    }

    pub(super) fn lower_create_row_access_policy(
        &mut self,
        p: &crate::ast::AstCreateRowAccessPolicy,
    ) -> Result<RelPlan, LowerError> {
        let policy_name = self.ident_at(p.policy_name_span, crate::dialect::NameKind::Relation);
        // Snowflake form: `(params) RETURNS BOOLEAN -> body`.
        // BigQuery form: `... FILTER USING (filter_expr)`.
        // `parameters` is the typed Snowflake signature; BigQuery
        // shapes leave it empty.
        let parameters: Vec<(IdentKey, Span)> = p
            .parameters
            .iter()
            .map(|param| (self.column_at(param.name_span), param.name_span))
            .collect();
        let body_expr = p.body.as_deref().or(p.filter_expr.as_deref());
        let (body, parameter_ids) = if let Some(expr) = body_expr {
            let (lowered, ids) =
                self.lower_object_value(expr, p.node_id, of_parameters(&parameters))?;
            (Some(lowered), ids)
        } else {
            (None, Vec::new())
        };
        self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::RowAccess(
            crate::ir::policy_facts::RowAccessPolicyFact {
                span: p.span,
                policy_name,
                body,
                parameters: parameter_ids,
            },
        ));
        Err(LowerError::opaque(p.span, OpaqueReason::NonSelectTopLevel))
    }

    pub(super) fn lower_alter_row_access_policy(
        &mut self,
        p: &crate::ast::AstAlterRowAccessPolicy,
    ) -> Result<RelPlan, LowerError> {
        use crate::ast::AstAlterRowAccessPolicyActionKind;
        let policy_name = self.ident_at(p.name_span, crate::dialect::NameKind::Relation);
        // ALTER ROW ACCESS POLICY does not restate the signature,
        // so the body's column refs lower without a parameter
        // scope. Parameter binding is empty; refs fall through
        // to the allocate-on-first-use path: ALTER body inspections
        // operate on raw expression shape.
        let parameters: Vec<(IdentKey, Span)> = Vec::new();
        let body = match &p.action.kind {
            AstAlterRowAccessPolicyActionKind::SetBody { body, .. } => {
                let (lowered, _) =
                    self.lower_object_value(body, p.node_id, of_parameters(&parameters))?;
                Some(lowered)
            }
            AstAlterRowAccessPolicyActionKind::RenameTo { .. }
            | AstAlterRowAccessPolicyActionKind::SetTag { .. }
            | AstAlterRowAccessPolicyActionKind::UnsetTag { .. }
            | AstAlterRowAccessPolicyActionKind::SetComment { .. }
            | AstAlterRowAccessPolicyActionKind::UnsetComment { .. } => None,
        };
        self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::RowAccess(
            crate::ir::policy_facts::RowAccessPolicyFact {
                span: p.span,
                policy_name,
                body,
                parameters: Vec::new(),
            },
        ));
        Err(LowerError::opaque(p.span, OpaqueReason::NonSelectTopLevel))
    }

    pub(super) fn lower_create_masking_policy(
        &mut self,
        p: &crate::ast::AstCreateMaskingPolicy,
    ) -> Result<RelPlan, LowerError> {
        let policy_name = self.ident_at(p.policy_name_span, crate::dialect::NameKind::Relation);
        let parameters: Vec<(IdentKey, Span)> = p
            .parameters
            .iter()
            .map(|param| (self.column_at(param.name_span), param.name_span))
            .collect();
        let (lowered_body, parameter_ids) =
            self.lower_object_value(&p.body, p.node_id, of_parameters(&parameters))?;
        self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::Masking(
            crate::ir::policy_facts::MaskingPolicyFact {
                span: p.span,
                policy_name,
                body: Some(lowered_body),
                parameters: parameter_ids,
            },
        ));
        Err(LowerError::opaque(p.span, OpaqueReason::NonSelectTopLevel))
    }

    pub(super) fn lower_alter_masking_policy(
        &mut self,
        p: &crate::ast::AstAlterMaskingPolicy,
    ) -> Result<RelPlan, LowerError> {
        use crate::ast::AstAlterMaskingPolicyActionKind;
        let policy_name = self.ident_at(p.name_span, crate::dialect::NameKind::Relation);
        let parameters: Vec<(IdentKey, Span)> = Vec::new();
        let body = match &p.action.kind {
            AstAlterMaskingPolicyActionKind::SetBody { body, .. } => {
                let (lowered, _) =
                    self.lower_object_value(body, p.node_id, of_parameters(&parameters))?;
                Some(lowered)
            }
            AstAlterMaskingPolicyActionKind::RenameTo { .. }
            | AstAlterMaskingPolicyActionKind::SetTag { .. }
            | AstAlterMaskingPolicyActionKind::UnsetTag { .. }
            | AstAlterMaskingPolicyActionKind::SetComment { .. }
            | AstAlterMaskingPolicyActionKind::UnsetComment { .. } => None,
        };
        self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::Masking(
            crate::ir::policy_facts::MaskingPolicyFact {
                span: p.span,
                policy_name,
                body,
                parameters: Vec::new(),
            },
        ));
        Err(LowerError::opaque(p.span, OpaqueReason::NonSelectTopLevel))
    }

    /// A projection policy at `span` with the body it is created with or
    /// given.
    pub(super) fn lower_projection_policy(
        &mut self,
        name: Span,
        body: Option<&crate::ast::AstExpr>,
        node_id: crate::ast::NodeId,
        span: Span,
    ) -> Result<RelPlan, LowerError> {
        let policy_name = self.ident_at(name, crate::dialect::NameKind::Relation);
        let body = match body {
            Some(body) => Some(
                self.lower_object_value(body, node_id, of_parameters(&[]))?
                    .0,
            ),
            None => None,
        };
        self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::Projection(
            crate::ir::policy_facts::ProjectionPolicyBody {
                span,
                policy_name,
                body,
            },
        ));
        Err(LowerError::opaque(span, OpaqueReason::NonSelectTopLevel))
    }

    pub(super) fn lower_create_pg_policy(
        &mut self,
        p: &crate::ast::AstCreatePgPolicy,
    ) -> Result<RelPlan, LowerError> {
        let policy_name = self.ident_at(p.policy_name, crate::dialect::NameKind::Relation);
        let table_ref = self.pg_policy_table_ref(p.table_name);
        let using =
            self.lower_pg_policy_condition(p.using_expr.as_deref(), p.node_id, p.table_name)?;
        let with_check =
            self.lower_pg_policy_condition(p.check_expr.as_deref(), p.node_id, p.table_name)?;

        self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::PgPolicy(
            crate::ir::policy_facts::PgPolicyFact {
                span: p.span,
                policy_name,
                table_ref,
                using,
                with_check,
            },
        ));
        Err(LowerError::opaque(p.span, OpaqueReason::NonSelectTopLevel))
    }

    /// A `USING` or `WITH CHECK` of the policy `node` on the table named at
    /// `table`, which reads the table's columns.
    fn lower_pg_policy_condition(
        &mut self,
        condition: Option<&AstExpr>,
        node: crate::ast::NodeId,
        table: Span,
    ) -> Result<Option<ScalarExpr>, LowerError> {
        let names = ObjectNames {
            parameters: &[],
            table: Some(table),
        };
        condition
            .map(|condition| self.lower_object_value(condition, node, names))
            .transpose()
            .map(|lowered| lowered.map(|(condition, _)| condition))
    }

    pub(super) fn lower_alter_pg_policy(
        &mut self,
        p: &crate::ast::AstAlterPgPolicy,
    ) -> Result<RelPlan, LowerError> {
        use crate::ast::AlterPgPolicyAction;
        let policy_name = self.ident_at(p.policy_name, crate::dialect::NameKind::Relation);
        let table_ref = self.pg_policy_table_ref(p.table_name);
        match &p.action {
            AlterPgPolicyAction::Modify {
                using_expr,
                check_expr,
                ..
            } => {
                let using =
                    self.lower_pg_policy_condition(using_expr.as_deref(), p.node_id, p.table_name)?;
                let with_check =
                    self.lower_pg_policy_condition(check_expr.as_deref(), p.node_id, p.table_name)?;
                self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::PgPolicy(
                    crate::ir::policy_facts::PgPolicyFact {
                        span: p.span,
                        policy_name,
                        table_ref,
                        using,
                        with_check,
                    },
                ));
            }
            AlterPgPolicyAction::Rename { .. } => {
                self.policy_facts = Some(crate::ir::policy_facts::PolicyStatementFacts::PgPolicy(
                    crate::ir::policy_facts::PgPolicyFact {
                        span: p.span,
                        policy_name,
                        table_ref,
                        using: None,
                        with_check: None,
                    },
                ));
            }
        }
        Err(LowerError::opaque(p.span, OpaqueReason::NonSelectTopLevel))
    }

    /// Build a [`TableRef`] from a PG POLICY `ON <table>` span.
    /// Splits on `.` to recover the (db, schema, name) shape so the
    /// catalog lookup in [`Self::pg_policy_target_columns`] sees the
    /// same canonicalized form a SELECT-side `Scan` would.
    pub(super) fn pg_policy_table_ref(&self, span: Span) -> TableRef {
        let raw = slice_span(self.source, span).unwrap_or("");
        let parts = split_object_ref(raw);
        let (db, schema, name) = match parts.len() {
            0 => (None, None, raw.to_string()),
            1 => (None, None, parts[0].clone()),
            2 => (None, Some(parts[0].clone()), parts[1].clone()),
            _ => (
                Some(parts[parts.len() - 3].clone()),
                Some(parts[parts.len() - 2].clone()),
                parts[parts.len() - 1].clone(),
            ),
        };
        TableRef {
            server: None,
            db,
            schema,
            name,
            span: Some(span),
            unknown: None,
        }
    }
}
