// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Lowering a statement by its kind, and the facts lowering hands back.

use super::*;
use crate::ast::{AstSelect, AstStmt};
use crate::ir::plan::RelPlan;
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;

impl<'src> LowerCtx<'src> {
    pub(super) fn lower_stmt(&mut self, stmt: &AstStmt) -> Result<RelPlan, LowerError> {
        // A query nested in others deeper than the stack lets the analyzer
        // walk makes the statement opaque.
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
        let result = match stmt {
            AstStmt::Select(sel) => self.lower_select(sel),
            AstStmt::Perform(p) => self.lower_stmt(&p.query),
            AstStmt::MssqlReceive(receive) => self.lower_receive(receive),
            AstStmt::SetSelect(set) => self.lower_set_select(set),
            AstStmt::Insert(ins) => self.lower_insert(ins),
            AstStmt::ReplaceInto(rep) => self.lower_replace_into(rep),
            AstStmt::Update(upd) => self.lower_update(upd),
            AstStmt::Delete(del) => self.lower_delete(del),
            AstStmt::Merge(mrg) => self.lower_merge(mrg),
            AstStmt::MultiInsert(mi) => self.lower_multi_insert(mi),
            AstStmt::Explain(ex) => self.lower_explain(ex),
            // Standalone `VALUES (...), (...), ...` query (PostgreSQL /
            // ANSI SQL). Has no FROM clause; produces a row stream
            // directly from inline literal tuples. Lowers to
            // `RelPlan::Values`, optionally wrapped in `Sort` / `Limit`.
            AstStmt::ValuesQuery(v) => self.lower_values_query(v),
            // A pipe query is the select blocks its operators fold into.
            AstStmt::PipeQuery(pipe) => self.lower_pipe_query(pipe),
            AstStmt::CreateView(cv) => self.lower_create_view(cv),
            AstStmt::CreateTable(ct) => self.lower_create_table(ct),
            AstStmt::CreateDynamicTable(cdt) => self.lower_create_dynamic_table(cdt),
            // Policy DDL arms: build a synthetic binding
            // scope, lower embedded predicates against it, populate
            // `self.policy_facts`, and return `Opaque` for the
            // relational shape (policy DDL has no row stream).
            AstStmt::CreateRowAccessPolicy(p) => self.lower_create_row_access_policy(p),
            AstStmt::AlterRowAccessPolicy(p) => self.lower_alter_row_access_policy(p),
            AstStmt::CreateMaskingPolicy(p) => self.lower_create_masking_policy(p),
            AstStmt::AlterMaskingPolicy(p) => self.lower_alter_masking_policy(p),
            AstStmt::CreatePgPolicy(p) => self.lower_create_pg_policy(p),
            AstStmt::AlterPgPolicy(p) => self.lower_alter_pg_policy(p),
            // A query psql's `\gexec` sends is read as the query.
            AstStmt::PsqlGexec(gexec) => self.lower_stmt(&gexec.query),
            // The query an unload, an export, a cache or a directory write
            // reads (a table's is `SELECT * FROM` it).
            AstStmt::CopyIntoLocation {
                source: Ok(source), ..
            }
            | AstStmt::Unload {
                source: Ok(source), ..
            } => match source {
                crate::ast::AstUnloadSource::Subquery(query)
                | crate::ast::AstUnloadSource::Table { query, .. } => self.lower_stmt(query),
            },
            AstStmt::BqExportData(export) => self.lower_stmt(&export.query),
            // The query a Cortex search service indexes.
            AstStmt::CreateCortexSearchService(service) => match &service.query {
                Some(Ok(query)) => self.lower_stmt(query),
                Some(Err(_)) | None => Err(LowerError::opaque(
                    stmt.span(),
                    OpaqueReason::NonSelectTopLevel,
                )),
            },
            AstStmt::CopyIntoTable {
                node_id,
                span,
                table_name,
                load,
                ..
            } => self.lower_load(LoadParts {
                table_name,
                columns: &load.columns,
                columns_span: load.columns_span,
                column_match: load.column_match,
                source: &load.source,
                validate_span: load.validate_span,
                schema_evolution_span: load.schema_evolution_span,
                node_id: *node_id,
                span: *span,
            }),
            AstStmt::CacheTable(cache) => match &cache.query {
                Some(query) => self.lower_stmt(query),
                None => Err(LowerError::opaque(
                    stmt.span(),
                    OpaqueReason::NonSelectTopLevel,
                )),
            },
            // A Databricks `CACHE SELECT` reads its query, and a directory
            // write the rows it writes.
            AstStmt::DbxCommand(command) => {
                use crate::ast::AstDbxCommandKind as K;
                match &command.kind {
                    K::CacheSelect { query } => self.lower_stmt(query),
                    K::InsertDirectory {
                        source: Some(query),
                        ..
                    } => self.lower_stmt(query),
                    K::InsertDirectory { source: None, .. }
                    | K::Tag { .. }
                    | K::CreateWidget { .. }
                    | K::RemoveWidget { .. }
                    | K::ClearCache
                    | K::ConvertToDelta { .. }
                    | K::Reorg { .. }
                    | K::Sync { .. }
                    | K::Generate { .. }
                    | K::CreateBloomFilterIndex { .. }
                    | K::DropBloomFilterIndex { .. }
                    | K::CreateRecipient { .. }
                    | K::AlterRecipient { .. }
                    | K::AlterProvider { .. }
                    | K::Analyze { .. }
                    | K::FsckRepair { .. }
                    | K::RepairPrivileges { .. }
                    | K::LoadData { .. }
                    | K::CreatePolicy { .. }
                    | K::DropPolicy { .. }
                    | K::ListResources { .. }
                    | K::AddResource { .. } => Err(LowerError::opaque(
                        stmt.span(),
                        OpaqueReason::NonSelectTopLevel,
                    )),
                }
            }
            // PostgreSQL `COPY (<query>) TO ...` — the subquery
            // form recurses into the inner query so its `tables_read`
            // surfaces through the IR fold. The `COPY <table> FROM
            // ...` table form has no relational body and stays in
            // the Ddl arm of `crate::ir::lower_stmt` (it routes
            // through `lower_ddl_stmt` for the BulkLoad shape).
            AstStmt::PgCopy(c) => match &c.subject {
                crate::ast::PgCopySubject::Query(_, inner) => self.lower_stmt(inner),
                crate::ast::PgCopySubject::Table(_) => Err(LowerError::opaque(
                    stmt.span(),
                    OpaqueReason::NonSelectTopLevel,
                )),
            },
            // Snowflake Scripting `DECLARE c CURSOR FOR <query>` and
            // `LET c CURSOR FOR <query>` wrap a parsed inner query:
            // recurse into it so the wrapper's IR fold surfaces the
            // cursor query's tables / predicates / taint through.
            AstStmt::DeclareCursor { query, .. } => self.lower_stmt(query),
            // The value a `RETURN` gives, and those a `SET` assigns: one
            // row of them.
            AstStmt::Return {
                expr: Some(expr),
                node_id,
                span,
                ..
            } => self.lower_expression_row(&[(expr.as_ref(), "return")], *node_id, *span),
            AstStmt::SetVariable {
                variable_names,
                values,
                node_id,
                span,
                ..
            } => {
                let source = self.source;
                let named: Vec<(&crate::ast::AstExpr, &str)> = values
                    .iter()
                    .enumerate()
                    .map(|(i, value)| {
                        let name = variable_names
                            .get(i)
                            .and_then(|n| slice_span(source, n.span))
                            .unwrap_or("");
                        (value, name)
                    })
                    .collect();
                self.lower_expression_row(&named, *node_id, *span)
            }
            AstStmt::LetCursor {
                parsed_query: Some(query),
                ..
            } => self.lower_stmt(query),
            // What a condition tests, a loop counts between or a call passes,
            // where it reads or calls something: one row of them.
            AstStmt::If(_)
            | AstStmt::CaseStmt(_)
            | AstStmt::While(_)
            | AstStmt::Repeat(_)
            | AstStmt::For(_)
            | AstStmt::MssqlIf(_)
            | AstStmt::MssqlWhile(_)
            | AstStmt::Call { .. } => {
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
            // `ALTER VIEW … AS query` restates the view; any other ALTER
            // VIEW stays in the Ddl arm.
            AstStmt::AlterView(av) => match av.parsed_definition() {
                Some((definition, query)) => self.lower_alter_view(av, definition, query),
                None => Err(LowerError::opaque(
                    stmt.span(),
                    OpaqueReason::NonSelectTopLevel,
                )),
            },
            _ => Err(LowerError::opaque(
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
