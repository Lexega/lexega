// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `EXPLAIN`, `VALUES`, `CREATE VIEW`, `CREATE TABLE`, dynamic tables, archived
//! rows and loads.

use super::*;
use crate::ast::{
    AstCreateDynamicTable, AstCreateTable, AstCreateTableVariant, AstCreateView, AstExplain,
    AstStmt,
};
use crate::context::node_metadata::IdentKey;
use crate::ir::column::ColumnId;
use crate::ir::ddl_plan::CreateDisposition;
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::plan::{
    CreateAsKind, CreateSideOption, CreateSideOptionKind, CreateTableFormKind, DeclaredColumn,
    ExplainOptions, FilterKind, InsertSource, LimitKind, RelPlan, SortKey,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::slice_span;
use crate::ir::strict::DmlShapeCategory;
use crate::lexer::Span;

/// Lower an `AstCreateView.columns` list to the IR's declared-column
/// shape. Returns `None` when no column list was written, so
/// round-trip / diff tooling can distinguish `VIEW v AS SELECT …` from
/// `VIEW v () AS SELECT …` without consulting spans.
pub(super) fn lower_create_view_columns(
    source: &str,
    cv: &AstCreateView,
) -> Option<Vec<DeclaredColumn>> {
    if cv.columns_span.is_none() && cv.column_list_id.is_none() {
        return None;
    }
    if cv.columns.is_empty() {
        return Some(Vec::new());
    }
    Some(
        cv.columns
            .iter()
            .filter_map(|c| declared_column(source, c.name_span))
            .collect(),
    )
}

/// The name a column list writes at `span`.
pub(super) fn declared_column(source: &str, span: Span) -> Option<DeclaredColumn> {
    slice_span(source, span).map(|text| DeclaredColumn {
        name: IdentKey::new_as(text, crate::dialect::NameKind::Column),
        span,
    })
}

/// Lower an `AstCreateTable.columns` list to a declared-column list for
/// a CTAS statement. CTAS column lists are column *names* for the new
/// table (type / constraint information is inferred from the query
/// output), so only the name span matters here.
pub(super) fn lower_create_table_columns(
    source: &str,
    ct: &AstCreateTable,
) -> Option<Vec<DeclaredColumn>> {
    ct.columns_span?;
    if ct.columns.is_empty() {
        return Some(Vec::new());
    }
    Some(
        ct.columns
            .iter()
            .filter_map(|c| c.name_span.and_then(|span| declared_column(source, span)))
            .collect(),
    )
}

impl<'src> LowerCtx<'src> {
    /// Lower `EXPLAIN [ANALYZE] [(opts)] <stmt>`.
    pub(super) fn lower_explain(&mut self, ex: &AstExplain) -> Result<RelPlan, LowerError> {
        // The statement explained, as far as a plan holds it: one that is
        // no query or write (PostgreSQL's `EXECUTE`) is a terminal node.
        let body = self
            .lower_stmt(&ex.inner_stmt)
            .unwrap_or_else(|err| err.into_terminal(ex.inner_stmt.node_id()));
        let options = ExplainOptions {
            analyze: ex.runs_statement(),
        };
        Ok(RelPlan::Explain {
            body: Box::new(body),
            options,
            node_id: ex.node_id,
            span: ex.span,
            hints: Vec::new(),
        })
    }

    /// Lower a standalone `VALUES (...), (...), ...` statement
    /// ([`AstQuery::Values`]) to [`RelPlan::Values`], optionally
    /// wrapped in `Sort` (when ORDER BY is present) and `Limit` (when
    /// LIMIT / OFFSET / FETCH is present). Mirrors the row-lowering +
    /// post-projection wrapping pattern used by `lower_select`.
    pub(super) fn lower_values_query(
        &mut self,
        v: &crate::ast::AstValuesQuery,
    ) -> Result<RelPlan, LowerError> {
        let plan = match v.with_clause.as_deref() {
            Some(with) => self.under_with(with, v.span, |this| this.lower_values_query_body(v))?,
            None => self.lower_values_query_body(v)?,
        };
        self.wrap_outer_tail(plan, v.outer_tail.as_deref(), v.node_id)
    }

    /// A VALUES query's rows, under its own `ORDER BY` / `LIMIT`.
    pub(super) fn lower_values_query_body(
        &mut self,
        v: &crate::ast::AstValuesQuery,
    ) -> Result<RelPlan, LowerError> {
        // Aggregates and window functions are not legal in a top-level
        // VALUES expression list — guard with the no-agg / no-window
        // frame, matching the INSERT … VALUES path.
        let mut rows: Vec<Vec<ScalarExpr>> = Vec::with_capacity(v.values.rows.len());
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let lowered = (|| -> Result<(), LowerError> {
            for row in &v.values.rows {
                let mut lowered_row: Vec<ScalarExpr> = Vec::with_capacity(row.len());
                for expr in row {
                    lowered_row.push(self.lower_expr(expr, None)?);
                }
                rows.push(lowered_row);
            }
            Ok(())
        })();
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        lowered?;

        let arity = rows.first().map(|r| r.len()).unwrap_or(0);
        let mut columns: Vec<ColumnId> = Vec::with_capacity(arity);
        for position in 0..arity {
            let name = self.values_column_name(position);
            columns.push(self.alloc_tuple_col(v.node_id, v.values.span, name));
        }

        let mut plan = RelPlan::Values {
            rows,
            columns,
            alias: None,
            node_id: v.node_id,
            span: v.span,
            hints: Vec::new(),
        };

        // ORDER BY → Sort. Aggregate / window functions are rejected
        // (mirrors lower_select). The key expressions reference the
        // VALUES output anonymously — there's no alias map to thread
        // (no projection aliases on a bare VALUES).
        if let Some(order_by) = v.order_by.as_deref() {
            self.push_no_agg_frame();
            self.push_no_window_frame();
            let mut keys: Vec<SortKey> = Vec::with_capacity(order_by.items.len());
            let mut key_err: Option<LowerError> = None;
            for item in &order_by.items {
                match self.lower_expr(&item.expr, None) {
                    Ok(expr) => keys.push(self.sort_key(item, expr)),
                    Err(e) => {
                        key_err = Some(e);
                        break;
                    }
                }
            }
            self.pop_no_window_frame();
            self.pop_no_agg_frame();
            if let Some(e) = key_err {
                return Err(e);
            }
            plan = RelPlan::Sort {
                input: Box::new(plan),
                keys,
                node_id: v.node_id,
                span: order_by.span,
                hints: Vec::new(),
            };
        }

        // LIMIT / OFFSET / FETCH → Limit wrapping the Sort (or the
        // Values directly when no ORDER BY). LIMIT/OFFSET expressions
        // are scalar-only (no aggregates / window calls).
        let has_limit_like =
            v.limit.is_some() || v.offset.is_some() || v.fetch_clause_span.is_some();
        if has_limit_like {
            let limit_expr = match v.limit.as_deref() {
                Some(e) => Some(self.lower_row_count(e)?),
                None => None,
            };
            let offset_expr = match v.offset.as_deref() {
                Some(e) => Some(self.lower_row_count(e)?),
                None => None,
            };
            let limit_span = v
                .limit_keyword_span
                .or(v.offset_keyword_span)
                .or(v.fetch_clause_span)
                .unwrap_or(v.span);
            plan = RelPlan::Limit {
                input: Box::new(plan),
                limit: limit_expr,
                offset: offset_expr,
                kind: LimitKind::Rows,
                with_ties: v.fetch_with_ties_span.is_some(),
                node_id: v.node_id,
                span: limit_span,
                hints: Vec::new(),
            };
        }

        Ok(plan)
    }

    // ── Create-as-query ────────────────────────────────────────────────

    /// Lower `CREATE [OR REPLACE] [TEMP|LOCAL|GLOBAL] [MATERIALIZED]
    /// VIEW …` (`AstStmt::CreateView`) to [`RelPlan::CreateAsQuery`].
    ///
    /// BigQuery `CREATE MATERIALIZED VIEW … AS REPLICA OF source_view`
    /// has no relational body (the view contents are mirrored from
    /// another materialized view), so it lowers to a typed
    /// `CreateAsQuery` with `body: None` and a `ReplicaOf`
    /// side-option entry.
    pub(super) fn lower_create_view(&mut self, cv: &AstCreateView) -> Result<RelPlan, LowerError> {
        let target = self.lower_made_name(&cv.name, cv.temp_kind_span.is_some(), cv.span)?;
        // The query; a replica's rows are those of the view it replicates.
        let body = match (&cv.query, cv.replica_of.as_deref()) {
            (Some(query), _) => {
                let body = self.in_view(&target, |ctx| ctx.lower_create_as_body(query, cv.span));
                Some(Box::new(body?))
            }
            (None, Some(source)) => Some(Box::new(self.lower_table_ref_with_joins(
                source,
                source.node_id,
                false,
                ChainSide::FromItem,
            )?)),
            (None, None) => None,
        };

        let kind = CreateAsKind::View {
            materialized: cv.materialized_span.is_some(),
            recursive: cv.recursive_span.is_some(),
            secure: cv.secure_span.is_some(),
            temp: cv.temp_kind_span.is_some(),
        };

        let columns = lower_create_view_columns(self.source, cv);

        let mut side_options: Vec<CreateSideOption> = Vec::new();
        push_opt(
            &mut side_options,
            cv.row_access_policy_span,
            CreateSideOptionKind::RowAccessPolicy,
        );
        push_opt(
            &mut side_options,
            cv.aggregation_policy_span,
            CreateSideOptionKind::AggregationPolicy,
        );
        push_opt(
            &mut side_options,
            cv.join_policy_span,
            CreateSideOptionKind::JoinPolicy,
        );
        push_opt(&mut side_options, cv.tag_span, CreateSideOptionKind::Tag);
        push_opt(
            &mut side_options,
            cv.with_contact_span,
            CreateSideOptionKind::Contact,
        );
        push_opt(
            &mut side_options,
            cv.change_tracking_span,
            CreateSideOptionKind::ChangeTracking,
        );
        push_opt(
            &mut side_options,
            cv.comment_span,
            CreateSideOptionKind::Comment,
        );
        push_opt(
            &mut side_options,
            cv.partition_by_span,
            CreateSideOptionKind::PartitionBy,
        );
        push_opt(
            &mut side_options,
            cv.cluster_by_span,
            CreateSideOptionKind::ClusterBy,
        );
        push_opt(
            &mut side_options,
            cv.bq_options_span,
            CreateSideOptionKind::BigQueryOptions,
        );
        push_opt(
            &mut side_options,
            cv.replica_of_span,
            CreateSideOptionKind::ReplicaOf,
        );

        Ok(RelPlan::CreateAsQuery {
            target,
            kind,
            columns,
            body,
            disposition: CreateDisposition::of(cv.or_clause, cv.if_not_exists_span.is_some()),
            copy_grants: cv.copy_grants_span.is_some(),
            side_options,
            node_id: cv.node_id,
            span: cv.span,
            hints: Vec::new(),
        })
    }

    /// `lower` run where the names are the query's of `view`, a view or a
    /// dynamic table.
    fn in_view<T>(&mut self, view: &TableRef, lower: impl FnOnce(&mut Self) -> T) -> T {
        let around = self
            .session
            .in_view(view, self.meaning.view_query_namespace)
            .map(|own| std::mem::replace(&mut self.session, std::borrow::Cow::Owned(own)));
        let lowered = lower(self);
        if let Some(around) = around {
            self.session = around;
        }
        lowered
    }

    /// Lower `ALTER VIEW … AS query` (`definition`, whose query is `query`)
    /// to [`RelPlan::CreateAsQuery`]: the view, its column list and its new
    /// body, [`CreateDisposition::Alter`].
    pub(super) fn lower_alter_view(
        &mut self,
        av: &crate::ast::AstAlterView,
        definition: &crate::ast::AstViewDefinition,
        query: &AstStmt,
    ) -> Result<RelPlan, LowerError> {
        let target = self.lower_table_ref_from_span_or_none(Some(av.name_span), av.span)?;
        let body = self.in_view(&target, |ctx| ctx.lower_stmt(query))?;
        let body = Some(Box::new(body));
        let columns = definition.columns_span.map(|_| {
            definition
                .columns
                .iter()
                .filter_map(|c| declared_column(self.source, c.name_span))
                .collect()
        });
        Ok(RelPlan::CreateAsQuery {
            target,
            kind: CreateAsKind::View {
                materialized: false,
                recursive: false,
                secure: false,
                temp: false,
            },
            columns,
            body,
            disposition: CreateDisposition::Alter,
            copy_grants: false,
            side_options: Vec::new(),
            node_id: av.node_id,
            span: av.span,
            hints: Vec::new(),
        })
    }

    /// Lower `CREATE TABLE` to the appropriate typed `RelPlan`.
    ///
    /// - `Ctas`, and `FromArchive` whose source is read → [`RelPlan::CreateAsQuery`]
    ///   (query-bearing).
    /// - All other variants (`Plain`, `Like`, `Clone`, `UsingTemplate`,
    ///   `FromArchive`, `FromSnapshotSet`) → [`RelPlan::CreateTableForm`]
    ///   (non-query-bearing typed terminal).
    pub(super) fn lower_create_table(
        &mut self,
        ct: &AstCreateTable,
    ) -> Result<RelPlan, LowerError> {
        let temp = ct
            .persistence
            .is_some_and(crate::ast::AstTablePersistence::is_temporary);
        let archive = match ct.variant {
            AstCreateTableVariant::FromArchive => ct.from_archive.as_ref(),
            AstCreateTableVariant::Plain
            | AstCreateTableVariant::Copy
            | AstCreateTableVariant::Like
            | AstCreateTableVariant::Clone
            | AstCreateTableVariant::Ctas
            | AstCreateTableVariant::UsingTemplate
            | AstCreateTableVariant::FromSnapshotSet => None,
        };
        if ct.variant != AstCreateTableVariant::Ctas && archive.is_none() {
            // A change flow clause fills the table from what it reads.
            let change_source = ct.flow.as_ref().and_then(|flow| match &flow.kind {
                crate::ast::AstTableFlowKind::AutoCdc { changes, .. } => Some(&changes.source),
                crate::ast::AstTableFlowKind::Insert { .. } => None,
            });
            let form_kind = match ct.variant {
                AstCreateTableVariant::Plain | AstCreateTableVariant::Copy
                    if change_source.is_some() =>
                {
                    CreateTableFormKind::ChangeFlow
                }
                AstCreateTableVariant::Plain | AstCreateTableVariant::Copy => {
                    CreateTableFormKind::Plain
                }
                AstCreateTableVariant::Like => CreateTableFormKind::Like,
                AstCreateTableVariant::Clone => CreateTableFormKind::Clone,
                AstCreateTableVariant::UsingTemplate => CreateTableFormKind::UsingTemplate,
                AstCreateTableVariant::FromArchive => CreateTableFormKind::FromArchive,
                AstCreateTableVariant::FromSnapshotSet => CreateTableFormKind::FromSnapshotSet,
                // Ctas is excluded by the outer guard above.
                AstCreateTableVariant::Ctas => unreachable!("Ctas handled above"),
            };
            let target = self.lower_made_name(&ct.name, temp, ct.span)?;
            let columns = lower_create_table_columns(self.source, ct)
                .map(|declared| declared.into_iter().map(|column| column.name).collect());
            // `Like` and `Clone` carry a source table reference; a change
            // flow, the relation it reads.
            let source = match ct.variant {
                AstCreateTableVariant::Like => ct.like_source.as_ref(),
                AstCreateTableVariant::Clone => ct.clone_source.as_ref(),
                AstCreateTableVariant::Plain | AstCreateTableVariant::Copy => change_source
                    .and_then(|source| match source {
                        crate::ast::AstFlowSource::Relation(name) => name.as_ref(),
                        crate::ast::AstFlowSource::StreamCall(_)
                        | crate::ast::AstFlowSource::Snapshot { .. } => None,
                    }),
                AstCreateTableVariant::Ctas
                | AstCreateTableVariant::UsingTemplate
                | AstCreateTableVariant::FromArchive
                | AstCreateTableVariant::FromSnapshotSet => None,
            }
            .and_then(|source| self.lower_target_name(Some(source), ct.span).ok());
            let template = match (ct.variant, &ct.template_query) {
                (AstCreateTableVariant::UsingTemplate, Some(query @ Ok(_))) => {
                    Some(Box::new(self.lower_create_as_body(query, ct.span)?))
                }
                (AstCreateTableVariant::UsingTemplate, Some(Err(_)) | None)
                | (
                    AstCreateTableVariant::Plain
                    | AstCreateTableVariant::Copy
                    | AstCreateTableVariant::Like
                    | AstCreateTableVariant::Clone
                    | AstCreateTableVariant::Ctas
                    | AstCreateTableVariant::FromArchive
                    | AstCreateTableVariant::FromSnapshotSet,
                    _,
                ) => None,
            };
            return Ok(RelPlan::CreateTableForm {
                target,
                kind: form_kind,
                columns,
                source,
                template,
                disposition: CreateDisposition::of(ct.or_clause, ct.if_not_exists_span.is_some()),
                hints: Vec::new(),
                stmt_node_id: ct.node_id,
                span: ct.span,
            });
        }
        let target = self.lower_made_name(&ct.name, temp, ct.span)?;
        let body = match (ct.ctas_query.as_ref(), archive) {
            (Some(query), _) => self.lower_create_as_body(query, ct.span)?,
            (None, Some(archive)) => self.lower_archive_rows(archive)?,
            (None, None) => {
                return Err(LowerError::invalid(
                    ct.span,
                    InvalidInputKind::Dml(DmlShapeCategory::CreateTableCtasWithoutQuery),
                ))
            }
        };

        let kind = CreateAsKind::Table {
            select_into: false,
            transient: ct
                .persistence
                .is_some_and(crate::ast::AstTablePersistence::is_transient),
            temp,
        };

        let columns = lower_create_table_columns(self.source, ct);

        let mut side_options: Vec<CreateSideOption> = Vec::new();
        push_opt(
            &mut side_options,
            ct.table_options_span,
            CreateSideOptionKind::TableOptions,
        );
        push_opt(
            &mut side_options,
            ct.cluster_by_span,
            CreateSideOptionKind::ClusterBy,
        );
        push_opt(
            &mut side_options,
            ct.partition_by_span,
            CreateSideOptionKind::PartitionBy,
        );
        push_opt(
            &mut side_options,
            ct.copy_tags_span,
            CreateSideOptionKind::CopyTags,
        );
        push_opt(
            &mut side_options,
            ct.change_tracking_span,
            CreateSideOptionKind::ChangeTracking,
        );
        push_opt(
            &mut side_options,
            ct.data_retention_time_in_days_span,
            CreateSideOptionKind::DataRetentionTimeInDays,
        );
        push_opt(
            &mut side_options,
            ct.max_data_extension_time_in_days_span,
            CreateSideOptionKind::MaxDataExtensionTimeInDays,
        );
        push_opt(
            &mut side_options,
            ct.default_ddl_collation_span,
            CreateSideOptionKind::DefaultDdlCollation,
        );
        push_opt(
            &mut side_options,
            ct.row_access_policy_span,
            CreateSideOptionKind::RowAccessPolicy,
        );
        push_opt(
            &mut side_options,
            ct.aggregation_policy_span,
            CreateSideOptionKind::AggregationPolicy,
        );
        push_opt(
            &mut side_options,
            ct.join_policy_span,
            CreateSideOptionKind::JoinPolicy,
        );
        push_opt(
            &mut side_options,
            ct.storage_lifecycle_policy_span,
            CreateSideOptionKind::StorageLifecyclePolicy,
        );
        push_opt(&mut side_options, ct.tag_span, CreateSideOptionKind::Tag);
        push_opt(
            &mut side_options,
            ct.enable_schema_evolution_span,
            CreateSideOptionKind::EnableSchemaEvolution,
        );
        push_opt(
            &mut side_options,
            ct.comment.map(|comment| comment.span),
            CreateSideOptionKind::Comment,
        );
        push_opt(
            &mut side_options,
            ct.with_row_access_policy_span,
            CreateSideOptionKind::WithRowAccessPolicy,
        );
        push_opt(
            &mut side_options,
            ct.with_contact_span,
            CreateSideOptionKind::Contact,
        );
        push_opt(
            &mut side_options,
            ct.using_template_span,
            CreateSideOptionKind::UsingTemplate,
        );
        push_opt(
            &mut side_options,
            ct.from_archive_span,
            CreateSideOptionKind::FromArchive,
        );
        push_opt(
            &mut side_options,
            ct.from_snapshot_set_span,
            CreateSideOptionKind::FromSnapshotSet,
        );
        if let Some(tt) = ct.time_travel.as_ref() {
            let tt_span = match tt.as_ref() {
                crate::ast::AstTimeTravelClause::SnowflakeAtBefore(x) => x.span,
                crate::ast::AstTimeTravelClause::ForSystemTime(x) => x.span,
                crate::ast::AstTimeTravelClause::DatabricksAsOf(x) => x.span,
                crate::ast::AstTimeTravelClause::AsOfTimestamp(x) => x.span,
            };
            side_options.push(CreateSideOption {
                kind: CreateSideOptionKind::TimeTravel,
                span: tt_span,
            });
        }

        Ok(RelPlan::CreateAsQuery {
            target,
            kind,
            columns,
            body: Some(Box::new(body)),
            disposition: CreateDisposition::of(ct.or_clause, ct.if_not_exists_span.is_some()),
            copy_grants: ct.copy_grants_span.is_some(),
            side_options,
            node_id: ct.node_id,
            span: ct.span,
            hints: Vec::new(),
        })
    }

    /// Lower `CREATE [OR REPLACE] [TRANSIENT] DYNAMIC [ICEBERG] TABLE …`
    /// (`AstStmt::CreateDynamicTable`) to [`RelPlan::CreateAsQuery`].
    pub(super) fn lower_create_dynamic_table(
        &mut self,
        cdt: &AstCreateDynamicTable,
    ) -> Result<RelPlan, LowerError> {
        let target = self.lower_target_name(Some(&cdt.name), cdt.span)?;
        let Some(query) = &cdt.query else {
            // `CLONE <source>`: a dynamic table made as a copy of another.
            let source = cdt
                .clone_source
                .as_ref()
                .and_then(|source| self.lower_target_name(Some(source), cdt.span).ok());
            return Ok(RelPlan::CreateTableForm {
                target,
                kind: CreateTableFormKind::Clone,
                columns: None,
                source,
                template: None,
                disposition: CreateDisposition::of(cdt.or_clause, cdt.if_not_exists_span.is_some()),
                hints: Vec::new(),
                stmt_node_id: cdt.node_id,
                span: cdt.span,
            });
        };
        let body = self.in_view(&target, |ctx| ctx.lower_create_as_body(query, cdt.span))?;

        let kind = CreateAsKind::DynamicTable {
            iceberg: cdt.iceberg_span.is_some(),
            transient: cdt.transient_span.is_some(),
        };

        let columns = None; // AST surfaces column defs as a single span only.

        let mut side_options: Vec<CreateSideOption> = Vec::new();
        push_opt(
            &mut side_options,
            cdt.target_lag_span,
            CreateSideOptionKind::TargetLag,
        );
        push_opt(
            &mut side_options,
            cdt.warehouse_span,
            CreateSideOptionKind::Warehouse,
        );
        push_opt(
            &mut side_options,
            cdt.init_warehouse_span,
            CreateSideOptionKind::InitializationWarehouse,
        );
        push_opt(
            &mut side_options,
            cdt.refresh_mode_span,
            CreateSideOptionKind::RefreshMode,
        );
        push_opt(
            &mut side_options,
            cdt.initialize_span,
            CreateSideOptionKind::Initialize,
        );
        push_opt(
            &mut side_options,
            cdt.cluster_by_span,
            CreateSideOptionKind::ClusterBy,
        );
        push_opt(
            &mut side_options,
            cdt.data_retention_span,
            CreateSideOptionKind::DataRetentionTimeInDays,
        );
        push_opt(
            &mut side_options,
            cdt.max_data_extension_span,
            CreateSideOptionKind::MaxDataExtensionTimeInDays,
        );
        push_opt(
            &mut side_options,
            cdt.comment_span,
            CreateSideOptionKind::Comment,
        );
        push_opt(
            &mut side_options,
            cdt.row_access_policy_span,
            CreateSideOptionKind::RowAccessPolicy,
        );
        push_opt(
            &mut side_options,
            cdt.aggregation_policy_span,
            CreateSideOptionKind::AggregationPolicy,
        );
        push_opt(&mut side_options, cdt.tag_span, CreateSideOptionKind::Tag);
        push_opt(
            &mut side_options,
            cdt.require_user_span,
            CreateSideOptionKind::RequireUser,
        );
        push_opt(
            &mut side_options,
            cdt.immutable_where_span,
            CreateSideOptionKind::ImmutableWhere,
        );
        push_opt(
            &mut side_options,
            cdt.backfill_from_span,
            CreateSideOptionKind::BackfillFrom,
        );

        Ok(RelPlan::CreateAsQuery {
            target,
            kind,
            columns,
            body: Some(Box::new(body)),
            disposition: CreateDisposition::of(cdt.or_clause, cdt.if_not_exists_span.is_some()),
            copy_grants: cdt.copy_grants_span.is_some(),
            side_options,
            node_id: cdt.node_id,
            span: cdt.span,
            hints: Vec::new(),
        })
    }

    /// Common body lowering for `CREATE VIEW` / `CTAS` / `CREATE
    /// DYNAMIC TABLE`. The query is `Err(unread text)` on the AST
    /// when the parser could not structure
    /// the body; route that to `LowerError::ParseUpstream` under
    /// permissive strictness so the outer `CreateAsQuery` still
    /// wraps a `RelPlan::ParseRecovery` rather than silently dropping
    /// the DDL. Strict modes surface the same as a typed [`LowerError`].
    pub(super) fn lower_create_as_body(
        &mut self,
        query: &Result<Box<AstStmt>, crate::ast::UnreadText>,
        outer_span: Span,
    ) -> Result<RelPlan, LowerError> {
        match query {
            Ok(stmt) => self.lower_stmt(stmt),
            Err(text) => self.unread_body(text, outer_span),
        }
    }

    /// The rows Snowflake's `FROM ARCHIVE OF source [AS a] WHERE condition`
    /// fills a table with: the source's, under its alias, that meet the
    /// condition.
    pub(super) fn lower_archive_rows(
        &mut self,
        archive: &crate::ast::AstArchiveSource,
    ) -> Result<RelPlan, LowerError> {
        let source = self.lower_table_ref_with_joins(
            &archive.source,
            archive.source.node_id,
            false,
            ChainSide::FromItem,
        )?;
        self.collect_scope_entries(&source, None);
        let predicate = self.lower_expr_no_aggs(&archive.condition, None)?;
        Ok(RelPlan::Filter {
            input: Box::new(source),
            computed: Vec::new(),
            predicate,
            kind: FilterKind::Where,
            node_id: archive.node_id,
            span: archive.span,
            hints: Vec::new(),
        })
    }

    /// The body of a statement spanning `outer_span` whose text `text` did
    /// not parse: a [`RelPlan::ParseRecovery`], so the statement around it
    /// is kept; under strictness that forbids unread text, the error.
    pub(super) fn unread_body(
        &self,
        text: &crate::ast::UnreadText,
        outer_span: Span,
    ) -> Result<RelPlan, LowerError> {
        let span = if text.span.end > text.span.start {
            text.span
        } else {
            outer_span
        };
        if self.strict.forbids_opaque() {
            Err(LowerError::parse_upstream(span))
        } else {
            Ok(RelPlan::ParseRecovery {
                stmt_node_id: crate::ast::NodeId::new(0),
                span,
                hints: Vec::new(),
            })
        }
    }

    /// Lower `COPY INTO <table>`: the insert of the rows its source reads
    /// into its target. A load that only validates its files writes
    /// nothing: it is its source alone.
    pub(super) fn lower_load(&mut self, load: LoadParts<'_>) -> Result<RelPlan, LowerError> {
        let source = match load.source {
            Ok(
                crate::ast::AstLoadSource::Query(query)
                | crate::ast::AstLoadSource::Files(query)
                | crate::ast::AstLoadSource::TableStage(query),
            ) => Ok(&**query),
            Err(text) => Err(text),
        };
        let lower_source = |ctx: &mut Self| match source {
            Ok(query) => ctx.lower_stmt_in_fresh_scope(query),
            Err(text) => ctx.unread_body(text, load.span),
        };
        if load.validate_span.is_some() {
            return lower_source(self);
        }
        let listed = self.declared_insert_columns(load.columns, load.columns_span, None);
        let by_name = match load.column_match {
            crate::ast::AstLoadColumnMatch::Name(_) => true,
            crate::ast::AstLoadColumnMatch::Position(_) => false,
            crate::ast::AstLoadColumnMatch::Unstated => {
                load.columns_span.is_none()
                    && crate::ir::normalize::dialect_in_force().load_matches_columns_by_name()
            }
        };
        let target_node = load.table_name.node_id;
        let InsertTarget {
            target,
            target_columns,
            declared: _,
            placement,
            source,
        } = self.lower_insert_target(
            InsertWrite {
                target: Some(load.table_name),
                target_node,
                listed,
                columns_span: load.columns_span,
                by_name,
                alias: None,
                node_id: load.node_id,
                span: load.span,
            },
            |ctx| lower_source(ctx).map(|plan| InsertSource::Query(Box::new(plan))),
        )?;
        // A load that may add its files' columns writes none checked
        // against the target's catalog columns.
        let with_schema_evolution = load.schema_evolution_span.is_some();
        if with_schema_evolution {
            self.target_written.remove(&target_node);
        }
        Ok(RelPlan::Insert {
            target,
            target_call: None,
            target_node,
            target_columns,
            unplaced_columns: Vec::new(),
            defaulted_columns: Vec::new(),
            target_read_columns: Vec::new(),
            source,
            on_conflict: None,
            overwrite: None,
            partitions: Vec::new(),
            partition_values: Vec::new(),
            replace_into: false,
            placement,
            overriding: None,
            with_schema_evolution,
            top: None,
            returning: None,
            returned_merges: Vec::new(),
            output: None,
            target_hints: Default::default(),
            node_id: load.node_id,
            span: load.span,
            hints: Vec::new(),
        })
    }
}
