// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Lowering a statement by its kind, and the facts lowering hands back.

use super::*;
use crate::ast::{AstQuery, AstSelect, AstStmt};
use crate::ir::lower_dispatch::{lowering_of, Lowering};
use crate::ir::plan::RelPlan;
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;

impl<'src> LowerCtx<'src> {
    /// Lower a query of any kind. A `WITH` before it names tables all of it
    /// reads.
    pub(super) fn lower_query(&mut self, query: &AstQuery) -> Result<RelPlan, LowerError> {
        // A query nested in others deeper than the stack lets the analyzer
        // walk makes the statement opaque.
        let Some(_frame) = enter_nested() else {
            return Err(LowerError::opaque(
                query.span(),
                OpaqueReason::NestingTooDeep {
                    depth: nested_depth(),
                },
            ));
        };
        let saved = std::mem::replace(&mut self.current_stmt_node, query.node_id());
        let result = self.lower_query_kind(query);
        self.current_stmt_node = saved;
        result
    }

    #[inline(always)]
    fn lower_query_kind(&mut self, query: &AstQuery) -> Result<RelPlan, LowerError> {
        match query {
            AstQuery::Select(select) => self.lower_select(select),
            AstQuery::Set(set) => self.lower_set_select(set),
            AstQuery::Values(values) => self.lower_values_query(values),
            // A pipe query is the select blocks its operators fold into.
            AstQuery::Pipe(pipe) => self.lower_pipe_query(pipe),
        }
    }

    pub(super) fn lower_stmt(&mut self, stmt: &AstStmt) -> Result<RelPlan, LowerError> {
        // A statement nested in others deeper than the stack lets the analyzer
        // walk is opaque.
        let Some(_frame) = enter_nested() else {
            return Err(LowerError::opaque(
                stmt.span(),
                OpaqueReason::NestingTooDeep {
                    depth: nested_depth(),
                },
            ));
        };
        // Save + restore so nested `lower_stmt` calls (e.g. from
        // within a scalar subquery lowering path) don't clobber
        // the outer statement's root when they return.
        let saved = std::mem::replace(&mut self.current_stmt_node, stmt.node_id());
        // A target `stmt` names is readable until `stmt` ends.
        let enclosing_targets = self.dml_targets.len();
        let result = match lowering_of(stmt) {
            Lowering::Query(query) => self.lower_query_kind(query),
            Lowering::Perform(perform) => self.lower_query(&perform.query),
            Lowering::Receive(receive) => self.lower_receive(receive),
            Lowering::Insert(insert) => self.lower_insert(insert),
            Lowering::ReplaceInto(replace) => self.lower_replace_into(replace),
            Lowering::MultiInsert(insert) => self.lower_multi_insert(insert),
            Lowering::Update(update) => self.lower_update(update),
            Lowering::Delete(delete) => self.lower_delete(delete),
            Lowering::Merge(merge) => self.lower_merge(merge),
            Lowering::Explain(explain) => self.lower_explain(explain),
            Lowering::View(view) => self.lower_create_view(view),
            Lowering::AlterView(view, definition, query) => {
                self.lower_alter_view(view, definition, query)
            }
            Lowering::Table(table) => self.lower_create_table(table),
            Lowering::DynamicTable(table) => self.lower_create_dynamic_table(table),
            // Policy DDL: build a synthetic binding scope, lower embedded
            // predicates against it, populate `self.policy_facts`, and
            // return `Opaque` for the relational shape (policy DDL has no
            // row stream).
            Lowering::CreateRowAccessPolicy(p) => self.lower_create_row_access_policy(p),
            Lowering::AlterRowAccessPolicy(p) => self.lower_alter_row_access_policy(p),
            Lowering::CreateMaskingPolicy(p) => self.lower_create_masking_policy(p),
            Lowering::AlterMaskingPolicy(p) => self.lower_alter_masking_policy(p),
            Lowering::CreateProjectionPolicy(p) => self.lower_projection_policy(
                p.policy_name_span,
                p.body_expr.as_deref(),
                p.node_id,
                p.span,
            ),
            Lowering::AlterProjectionPolicy(p) => {
                use crate::ast::AstAlterProjectionPolicyActionKind as K;
                let body = match &p.action.kind {
                    K::SetBody { body_expr, .. } => body_expr.as_deref(),
                    K::RenameTo { .. }
                    | K::SetTag { .. }
                    | K::UnsetTag { .. }
                    | K::SetComment { .. }
                    | K::UnsetComment { .. } => None,
                };
                self.lower_projection_policy(p.name_span, body, p.node_id, p.span)
            }
            Lowering::CreatePgPolicy(p) => self.lower_create_pg_policy(p),
            Lowering::AlterPgPolicy(p) => self.lower_alter_pg_policy(p),
            Lowering::Load(load) => self.lower_load(load),
            Lowering::Held(query) => self.lower_stmt(query),
            Lowering::Return(value) => {
                self.lower_expression_row(&[(value, "return")], stmt.node_id(), stmt.span())
            }
            Lowering::Set { names, values } => {
                let source = self.source;
                let named: Vec<(&crate::ast::AstExpr, &str)> = values
                    .iter()
                    .enumerate()
                    .map(|(i, value)| {
                        let name = names
                            .get(i)
                            .and_then(|n| slice_span(source, n.span))
                            .unwrap_or("");
                        (value, name)
                    })
                    .collect();
                self.lower_expression_row(&named, stmt.node_id(), stmt.span())
            }
            Lowering::Values => {
                let values = crate::ir::dynamic_sql::values_that_read(stmt);
                if values.is_empty() {
                    return Err(LowerError::opaque(
                        stmt.span(),
                        OpaqueReason::NonSelectTopLevel,
                    ));
                }
                let row: Vec<(&crate::ast::AstExpr, &str)> =
                    values.into_iter().map(|value| (value, "")).collect();
                self.lower_expression_row(&row, stmt.node_id(), stmt.span())
            }
            Lowering::Apart(_) => Err(LowerError::opaque(
                stmt.span(),
                OpaqueReason::NonSelectTopLevel,
            )),
        };
        self.current_stmt_node = saved;
        self.dml_targets.truncate(enclosing_targets);
        result
    }

    /// Drain the accumulated [`crate::ir::statement_facts::StatementFacts`]
    /// out of `LowerCtx`. Called once at the end of lowering by the
    /// public `lower_query_full*` entry points; the resulting struct
    /// is kept alongside the plan by the caller.
    pub(crate) fn take_statement_facts(&mut self) -> crate::ir::statement_facts::StatementFacts {
        std::mem::take(&mut self.statement_facts)
    }

    /// Drain the accumulated
    /// [`crate::ir::policy_facts::PolicyStatementFacts`] out of
    /// `LowerCtx`. Returns `None` for query-bearing
    /// statements; `Some(...)` only when one of the policy DDL
    /// `lower_stmt` arms ran and lowered the embedded predicates.
    pub(crate) fn take_policy_facts(
        &mut self,
    ) -> Option<crate::ir::policy_facts::PolicyStatementFacts> {
        self.policy_facts.take()
    }

    /// Lower a MySQL `INTO OUTFILE / DUMPFILE` target into
    /// [`crate::ir::statement_facts::FileExportFact`]. The file-path
    /// literal value is sliced from source as written (including
    /// quotes), mirroring the OPENROWSET argument convention.
    pub(super) fn extract_file_export_fact(&mut self, sel: &AstSelect) {
        use crate::ir::statement_facts::{FileExportFact, FileExportKind};
        let Some(crate::ast::AstSelectIntoTarget::OutFile(of)) = sel.into_target.as_deref() else {
            return;
        };
        let kind = match of.kind {
            crate::ast::AstIntoFileKind::Outfile => FileExportKind::Outfile,
            crate::ast::AstIntoFileKind::Dumpfile => FileExportKind::Dumpfile,
        };
        let file_path = slice_span(self.source, of.file_span)
            .unwrap_or_default()
            .to_string();
        self.statement_facts.file_export = Some(FileExportFact {
            kind,
            file_path,
            file_span: of.file_span,
            span: of.span,
        });
    }

    /// Lower clause-level Jinja statement fragments into
    /// [`crate::ir::statement_facts::JinjaFragmentRef`] entries.
    /// Stores only the fragment's
    /// `NodeId` and span — the full fragment AST stays on the
    /// AST side; consumers that need branch-level detail look
    /// it up by id.
    pub(super) fn extract_statement_fragments_fact(&mut self, sel: &AstSelect) {
        use crate::ir::statement_facts::JinjaFragmentRef;
        for fragment in sel.statement_fragments.iter() {
            self.statement_facts.jinja_fragments.push(JinjaFragmentRef {
                node_id: fragment.node_id,
                span: fragment.span,
            });
        }
    }

    pub(super) fn reject_unsupported_select_features(
        &mut self,
        _sel: &AstSelect,
    ) -> Result<(), LowerError> {
        // WITH clauses are peeled off in `lower_select` before reaching
        // here; body lowering therefore never sees a
        // `with_clause`.
        // ForUpdate, ForJsonXml, IntoVars, SelectAsQualifier,
        // PreLimitExtension, PostLockingExtension, StatementFragments are lowered into
        // `StatementFacts`. ConnectBy is lowered in `lower_select_body` after `final_plan`
        // is assembled. No remaining clauses require rejection here.
        Ok(())
    }
}
