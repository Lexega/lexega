// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `SELECT`: its body, `FROM` list, `WHERE`, the aliases its aggregates and
//! windows read, `CONNECT BY`, and the select block it is folded from.

use super::*;
use crate::ast::{
    AstConnectBy, AstExpr, AstGroupBy, AstJoin, AstSelect, AstSetQuantifier, FromItem,
    FromItemKind, ProjectionItem,
};
use crate::context::node_metadata::IdentKey;
use crate::dialect::SelectListGenerators;
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::ddl_plan::CreateDisposition;
use crate::ir::plan::{
    AggregateCall, ComputedItem, CreateAsKind, FilterKind, GroupKey, GroupingSpec, JoinKind,
    JoinMerges, LimitKind, ProjectItem, RelPlan, SortKey, StarQualifier, WindowCall,
};
use crate::ir::scalar::{Lit, ScalarExpr};
use crate::ir::slice_span;
use crate::lexer::Span;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A select block as the block lowerer reads it: the clauses of a written
/// `SELECT`, or of a block a pipe query's operators fold into.
pub(super) struct SelectBlock<'a> {
    /// The SELECT as written, where the block is one: its `AS STRUCT`, its
    /// locking, `FOR JSON | XML`, `INTO` and `OPTION` clauses.
    pub(super) written: Option<&'a AstSelect>,
    /// BigQuery `AS STRUCT | AS VALUE`, where written.
    pub(super) select_as_qualifier: Option<Span>,
    pub(super) node_id: crate::ast::NodeId,
    pub(super) span: Span,
    /// The word that writes its select list (`RelPlan::Project`'s
    /// `select_span`).
    pub(super) select_span: Span,
    pub(super) projection: BlockProjection<'a>,
    pub(super) distinct: BlockDistinct<'a>,
    pub(super) top: Option<&'a crate::ast::AstTop>,
    pub(super) where_clause: Option<BlockCondition<'a>>,
    /// Whether the `WHERE` reads the block's select aliases: a pipe
    /// `WHERE` comes before the block's select list.
    pub(super) where_reads_aliases: bool,
    pub(super) group_by: Option<BlockGrouping<'a>>,
    pub(super) having: Option<BlockCondition<'a>>,
    pub(super) qualify: Option<BlockCondition<'a>>,
    pub(super) window_clause: Option<&'a crate::ast::AstWindowClause>,
    pub(super) connect_by: Option<&'a AstConnectBy>,
    pub(super) order_by: Option<BlockOrder<'a>>,
    pub(super) limit: Option<&'a AstExpr>,
    pub(super) offset: Option<&'a AstExpr>,
    pub(super) limit_keyword_span: Option<Span>,
    pub(super) offset_keyword_span: Option<Span>,
    pub(super) fetch_clause_span: Option<Span>,
    pub(super) fetch_with_ties_span: Option<Span>,
}

/// A condition a select block filters by, and the clause it is written in.
#[derive(Clone, Copy)]
pub(super) struct BlockCondition<'a> {
    pub(super) expr: &'a AstExpr,
    pub(super) span: Span,
}

impl<'a> BlockCondition<'a> {
    fn of(clause: &'a crate::ast::ConditionClause) -> Self {
        BlockCondition {
            expr: &clause.expr,
            span: clause.span,
        }
    }
}

/// A block's select list.
#[derive(Clone, Copy)]
pub(super) enum BlockProjection<'a> {
    /// A written `SELECT`'s.
    Written(&'a crate::ast::AstProjection),
    /// Items as written: a pipe `SELECT`'s.
    Items(&'a [ProjectionItem]),
    /// The star a pipe operator implies: `SET`'s, `DROP`'s, `RENAME`'s,
    /// `DISTINCT`'s, or that of a block no operator gives a select list.
    Star(ImpliedStar<'a>),
    /// A pipe `EXTEND`: its star, then its items.
    Extend {
        star: ImpliedStar<'a>,
        items: &'a [ProjectionItem],
    },
    /// A pipe `AGGREGATE`: its keys, then its aggregates.
    Aggregate {
        keys: AggregateKeys<'a>,
        items: &'a [crate::ast::AstPipeAggregateItem],
    },
}

/// The keys a pipe `AGGREGATE` returns before its aggregates.
#[derive(Clone, Copy)]
pub(super) enum AggregateKeys<'a> {
    /// Written as items: each a select item the grouping takes by position.
    Items(&'a [crate::ast::AstPipeAggregateItem]),
    /// Those of a `ROLLUP`, `CUBE`, `GROUPING SETS` or `ALL`: an item
    /// reading each key the grouping makes.
    Grouping,
}

/// The star a pipe operator implies, on its own node, over `span`.
#[derive(Clone, Copy)]
pub(super) struct ImpliedStar<'a> {
    pub(super) node_id: crate::ast::NodeId,
    pub(super) span: Span,
    pub(super) modifier: StarModifier<'a>,
}

/// What a pipe operator's star leaves out, replaces or renames.
#[derive(Clone, Copy)]
pub(super) enum StarModifier<'a> {
    None,
    /// `DROP`'s columns.
    Exclude(&'a [crate::ast::AstIdentifier]),
    /// `SET`'s assignments.
    Replace(&'a [crate::ast::AstSetAssignment]),
    /// `RENAME`'s items.
    Rename(&'a [crate::ast::AstPipeRenameItem]),
}

/// One item of a select list as the block lowerer reads it.
#[derive(Clone, Copy)]
pub(super) enum BlockItem<'a> {
    Written(&'a ProjectionItem),
    Star(ImpliedStar<'a>),
    /// A key of a pipe `AGGREGATE`, written as an item.
    Key(&'a crate::ast::AstPipeAggregateItem),
    /// An aggregate of a pipe `AGGREGATE`.
    Aggregate(&'a crate::ast::AstPipeAggregateItem),
}

/// A select item's parts as the block lowerer reads them: a written select
/// item's, or a pipe `AGGREGATE` item's.
#[derive(Clone, Copy)]
pub(super) struct ItemView<'a> {
    pub(super) node_id: crate::ast::NodeId,
    pub(super) expr: &'a AstExpr,
    pub(super) alias: Option<&'a crate::ast::AstSelectAlias>,
    pub(super) span: Span,
}

impl<'a> ItemView<'a> {
    pub(super) fn of(item: &'a crate::ast::AstSelectItem) -> Self {
        ItemView {
            node_id: item.node_id,
            expr: &item.expr,
            alias: item.alias.as_ref(),
            span: item.span,
        }
    }

    /// A pipe `AGGREGATE` item, over its expression and its alias: its sort
    /// is no part of the select item.
    pub(super) fn of_aggregate(item: &'a crate::ast::AstPipeAggregateItem) -> Self {
        let expr = item.expr.span();
        ItemView {
            node_id: item.node_id,
            expr: &item.expr,
            alias: item.alias.as_ref(),
            span: Span {
                start: expr.start,
                end: item
                    .alias
                    .as_ref()
                    .map_or(expr.end, |alias| alias.span().end),
            },
        }
    }
}

/// Whether a block returns each row once.
#[derive(Clone, Copy)]
pub(super) enum BlockDistinct<'a> {
    All,
    Rows,
    /// PostgreSQL `DISTINCT ON (…)`.
    On(&'a [AstExpr]),
}

/// A block's grouping.
#[derive(Clone, Copy)]
pub(super) enum BlockGrouping<'a> {
    /// A written `GROUP BY`.
    Written(&'a AstGroupBy),
    /// A pipe `AGGREGATE`'s keys, written over `span`: its first select
    /// items, each a key.
    LeadingItems {
        keys: &'a [crate::ast::AstPipeAggregateItem],
        span: Span,
    },
    /// A pipe `SELECT`'s keys, written over `span`: each a key as a
    /// written `GROUP BY` item is; no item of the select list.
    Exprs {
        keys: &'a [crate::ast::AstPipeAggregateItem],
        span: Span,
    },
}

impl BlockGrouping<'_> {
    fn span(self) -> Span {
        match self {
            BlockGrouping::Written(group_by) => group_by.span,
            BlockGrouping::LeadingItems { span, .. } | BlockGrouping::Exprs { span, .. } => span,
        }
    }
}

/// A block's sort.
pub(super) enum BlockOrder<'a> {
    /// A written `ORDER BY`.
    Written(&'a crate::ast::AstOrderBy),
    /// The sorts a pipe `AGGREGATE` asks for, written over `span`: each
    /// reads a select item's output.
    Items { sorts: Vec<ItemSort>, span: Span },
}

/// A sort a pipe `AGGREGATE` asks for: of one of its items, or of every
/// key its grouping makes (`GROUP AND ORDER BY ROLLUP (…)`).
pub(super) struct ItemSort {
    pub(super) item: SortedItem,
    pub(super) asc: Option<bool>,
    pub(super) nulls_first: Option<bool>,
    /// What the sort stands for, and what the read of the item stands for.
    pub(super) span: Span,
    pub(super) read_span: Span,
}

#[derive(Clone, Copy)]
pub(super) enum SortedItem {
    /// The operator's item at this index, its keys counted first.
    Item(usize),
    /// Each key the grouping makes.
    GroupingKeys,
}

impl<'a> SelectBlock<'a> {
    /// The block `sel` writes.
    fn of(sel: &'a AstSelect) -> Self {
        SelectBlock {
            written: Some(sel),
            select_as_qualifier: sel.select_as_qualifier,
            node_id: sel.node_id,
            span: sel.span,
            select_span: sel.select_span,
            projection: BlockProjection::Written(&sel.projection),
            distinct: match sel.set_quantifier.as_deref() {
                Some(AstSetQuantifier::Distinct) => BlockDistinct::Rows,
                Some(AstSetQuantifier::DistinctOn { exprs, .. }) => BlockDistinct::On(exprs),
                Some(AstSetQuantifier::All) | None => BlockDistinct::All,
            },
            top: sel.top.as_deref(),
            where_clause: sel.where_clause.as_deref().map(BlockCondition::of),
            where_reads_aliases: true,
            group_by: sel.group_by.as_deref().map(BlockGrouping::Written),
            having: sel.having.as_deref().map(BlockCondition::of),
            qualify: sel.qualify.as_deref().map(BlockCondition::of),
            window_clause: sel.window_clause.as_deref(),
            connect_by: sel.connect_by.as_deref(),
            order_by: sel.order_by.as_deref().map(BlockOrder::Written),
            limit: sel.limit.as_deref(),
            offset: sel.offset.as_deref(),
            limit_keyword_span: sel.limit_keyword_span,
            offset_keyword_span: sel.offset_keyword_span,
            fetch_clause_span: sel.fetch_clause_span,
            fetch_with_ties_span: sel.fetch_with_ties_span,
        }
    }
}

/// The span of the column a pipe `SET` assignment assigns.
pub(super) fn assigned_column_span(assignment: &crate::ast::AstSetAssignment) -> Span {
    // The parser reads a column before each `=`.
    if let AstExpr::Ident { column_ref, .. } = assignment.column.as_ref() {
        return column_ref.name.span;
    }
    assignment.column.span()
}

/// The sort keys of a pipe `AGGREGATE`'s `sorts`: each reads the output of
/// the item it sorts, among `item_outputs`, the outputs of the operator's
/// items, or of each item `key_outputs` holds for the grouping's keys.
pub(super) fn item_sort_keys(
    sorts: &[ItemSort],
    item_outputs: &[Option<ColumnId>],
    key_outputs: &[(ColumnId, Span)],
) -> Vec<SortKey> {
    let mut keys = Vec::new();
    for sort in sorts {
        let key = |column: ColumnId, span: Span, read_span: Span| SortKey {
            expr: ScalarExpr::Column {
                column,
                span: read_span,
            },
            ascending: sort.asc.unwrap_or(true),
            nulls_first: sort.nulls_first,
            span,
            collation: None,
        };
        match sort.item {
            SortedItem::Item(index) => {
                if let Some(Some(column)) = item_outputs.get(index) {
                    keys.push(key(*column, sort.span, sort.read_span));
                }
            }
            SortedItem::GroupingKeys => keys.extend(
                key_outputs
                    .iter()
                    .map(|&(column, span)| key(column, span, span)),
            ),
        }
    }
    keys
}

impl<'src> LowerCtx<'src> {
    // ── SELECT ──────────────────────────────────────────────────────────

    pub(super) fn lower_select(&mut self, sel: &AstSelect) -> Result<RelPlan, LowerError> {
        // If a WITH clause is attached, peel it off and wrap
        // the lowered body in a `RelPlan::WithScope`. The CTE-scope
        // stack is the mechanism FROM-clause resolution consults to
        // produce `CteRef` rather than `Scan` for references to CTE
        // names.
        let inner = if let Some(with_clause) = sel.with_clause.as_deref() {
            self.lower_select_with_ctes(sel, with_clause)?
        } else {
            self.lower_select_body(sel)?
        };
        let plan = self.wrap_select_into(sel, inner)?;
        self.wrap_outer_tail(plan, sel.outer_tail.as_deref(), sel.node_id)
    }

    /// `inner`, the lowered `sel`, as [`Self::lower_select`] gives it: in
    /// a frame of its own, outside the one a nested query recurses
    /// through.
    #[inline(never)]
    pub(super) fn wrap_select_into(
        &mut self,
        sel: &AstSelect,
        inner: RelPlan,
    ) -> Result<RelPlan, LowerError> {
        // MSSQL / PostgreSQL `SELECT … INTO new_tbl` (CTAS shortcut).
        // Wrap the lowered SELECT in `CreateAsQuery` so existing CTAS-tracking
        // rules (write-target detection, lineage, governance on
        // `CreateAsKind::Table`) fire unchanged. ScriptingVars takes no
        // wrapping — it surfaces as `StatementFacts.into_vars`.
        if let Some(crate::ast::AstSelectIntoTarget::NewTable(nt)) = sel.into_target.as_deref() {
            let making = self.session.making.clone();
            let around = making.map(|making| {
                std::mem::replace(
                    &mut self.session,
                    std::borrow::Cow::Owned((*making).clone()),
                )
            });
            let temp = matches!(
                nt.temp_kind,
                crate::ast::AstSelectIntoTempKind::LocalTemp
                    | crate::ast::AstSelectIntoTempKind::GlobalTemp
                    | crate::ast::AstSelectIntoTempKind::Temp
            );
            let target = self.lower_made_name(&nt.name, temp, sel.span);
            if let Some(around) = around {
                self.session = around;
            }
            let target = target?;
            return Ok(RelPlan::CreateAsQuery {
                target,
                kind: CreateAsKind::Table {
                    transient: false,
                    temp,
                    select_into: true,
                },
                columns: None,
                body: Some(Box::new(inner)),
                disposition: CreateDisposition::Create,
                copy_grants: false,
                side_options: Vec::new(),
                hints: Vec::new(),
                node_id: sel.node_id,
                span: sel.span,
            });
        }
        Ok(inner)
    }

    /// Lower a `SELECT` whose `with_clause` has already been stripped
    /// (or was absent). Factored out of [`Self::lower_select`] so the
    /// WITH-scope wrapper can invoke body lowering after registering
    /// CTE bindings without re-entering the CTE peel-off.
    ///
    /// A query nested in the FROM recurses through this function and
    /// [`Self::lower_select_from`] only: the clauses before and after the
    /// FROM are lowered in frames of their own.
    pub(super) fn lower_select_body(&mut self, sel: &AstSelect) -> Result<RelPlan, LowerError> {
        // The plan holds no privacy clause: the noise it adds and the groups
        // it drops are not read.
        if sel.privacy.is_some() {
            self.partly_held.insert(sel.span);
        }
        self.enter_select_body(sel)?;
        let from_plan = self.lower_select_from(sel)?;
        self.finish_written_select(sel, from_plan)
    }

    /// [`Self::finish_select_body`] of `sel`, a written `SELECT`: in a
    /// frame outside the one a nested query recurses through.
    #[inline(never)]
    pub(super) fn finish_written_select(
        &mut self,
        sel: &AstSelect,
        from_plan: RelPlan,
    ) -> Result<RelPlan, LowerError> {
        self.finish_select_body(&SelectBlock::of(sel), from_plan)
    }

    /// What [`Self::lower_select_body`] does before the FROM: the
    /// rejections, the sibling-tier facts and the block's resolution
    /// state cleared.
    #[inline(never)]
    pub(super) fn enter_select_body(&mut self, sel: &AstSelect) -> Result<(), LowerError> {
        // Reject unsupported SELECT features. Each rejection
        // carries a dedicated OpaqueReason.
        self.reject_unsupported_select_features(sel)?;

        // Lower the file export and the clause-level template fragments,
        // which bind the statement and no relation, before any rejection
        // that consumes them, so they survive an OpaqueContent fallback.
        self.extract_file_export_fact(sel);
        self.extract_statement_fragments_fact(sel);

        // Clear `from_scope` at SELECT-body entry so a sibling CTE
        // body's scope (or a residual outer scope left over when this
        // call is not reached via `lower_stmt_as_subquery`) does not
        // bleed into this SELECT's column resolution. The scope is
        // repopulated below after FROM is fully lowered.
        self.from_scope.clear();
        // Clear FROM-alias state for the same reason: each SELECT's
        // FROM aliases are scoped to that SELECT. They are populated
        // incrementally as each FROM item lowers (see
        // `register_from_source` callers).
        self.from_aliases.clear();
        self.from_source_order.clear();
        Ok(())
    }

    /// One row of `values`, each named: what a `RETURN` gives or a `SET`
    /// assigns, read as a query's row is, its source the statement
    /// (`node_id`, `span`), as a FROM-less select's is its select list.
    pub(super) fn lower_expression_row(
        &mut self,
        values: &[(&crate::ast::AstExpr, &str)],
        node_id: crate::ast::NodeId,
        span: Span,
    ) -> Result<RelPlan, LowerError> {
        self.register_from_source(std::iter::empty::<IdentKey>(), node_id);
        self.row_sources.insert(node_id);
        let mut row: Vec<ScalarExpr> = Vec::with_capacity(values.len());
        let mut columns: Vec<ColumnId> = Vec::with_capacity(values.len());
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let lowered = (|| -> Result<(), LowerError> {
            for (value, name) in values {
                row.push(self.lower_expr(value, None)?);
                columns.push(self.alloc_tuple_col(
                    node_id,
                    span,
                    ColumnName::Written((*name).to_string()),
                ));
            }
            Ok(())
        })();
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        lowered?;
        Ok(RelPlan::Values {
            rows: vec![row],
            columns,
            alias: None,
            node_id,
            span,
            hints: Vec::new(),
        })
    }

    /// The FROM of [`Self::lower_select_body`].
    #[inline(never)]
    pub(super) fn lower_select_from(&mut self, sel: &AstSelect) -> Result<RelPlan, LowerError> {
        // FROM: lower each item and left-fold comma-separated items as
        // `Cross` joins. If the SELECT has no FROM at all (e.g.
        // `SELECT 1 + 1`, `SELECT :var`, `SELECT coalesce(x, 0) AS v`),
        // synthesize a zero-column, one-row `RelPlan::Values` as the
        // source. Every downstream stage (Filter / Aggregate / Window /
        // Sort / Limit / Project) composes unchanged because each only
        // consumes the relational contract of its input — the specific
        // source shape is irrelevant.
        let from_plan = if sel.from.is_empty() {
            // A SELECT without FROM uses a synthetic one-row Values
            // source. Register it as the leftmost FROM source so
            // unresolved column refs in permissive mode attach to
            // this node (and get projected as unqualified Values
            // sources), rather than leaking a dangling Table-origin
            // id with no matching Scan. The source has no AST node; it
            // takes the id of the select list that reads it.
            let values_node = sel.projection.node_id;
            self.register_from_source(std::iter::empty::<IdentKey>(), values_node);
            self.row_sources.insert(values_node);
            RelPlan::Values {
                rows: vec![Vec::new()],
                columns: Vec::new(),
                alias: None,
                node_id: values_node,
                span: sel.span,
                hints: Vec::new(),
            }
        } else {
            self.lower_from_list(&sel.from[0], &sel.from[1..])?
        };
        Ok(from_plan)
    }

    /// A FROM list, `first` and the `rest`: each item lowered, the items
    /// joined as a comma joins them. Databricks writes `LATERAL VIEW`s after
    /// the whole list, and the parser keeps them on the last item's chain:
    /// they join the rows of every item.
    pub(super) fn lower_from_list(
        &mut self,
        first: &FromItem,
        rest: &[FromItem],
    ) -> Result<RelPlan, LowerError> {
        {
            let list_start = ScopeMark {
                entries: self.from_scope.len(),
                sources: self.from_source_order.len(),
            };
            let views: &[Box<AstJoin>] = match rest.last().map(|item| &item.kind) {
                Some(FromItemKind::TableRef(last)) => {
                    let trailing = last
                        .joins
                        .iter()
                        .rev()
                        .take_while(|join| join.lateral_view_span.is_some())
                        .count();
                    &last.joins[last.joins.len() - trailing..]
                }
                Some(FromItemKind::JinjaBlock(_) | FromItemKind::JinjaTableName(_)) | None => &[],
            };
            let mut plan = self.lower_from_item(first, None)?;
            for (at, item) in rest.iter().enumerate() {
                let before_views = (at + 1 == rest.len()).then_some(views.len());
                let right = self.lower_from_item(item, before_views)?;
                let span = merge_spans(plan.span(), right.span());
                let clause_span = right.span();
                // `, LATERAL ( … )` / `, LATERAL f( … )` reads the items
                // before it: no cartesian product.
                let lateral = matches!(
                    &right,
                    RelPlan::DerivedTable { lateral: true, .. }
                        | RelPlan::TableFunction { lateral: true, .. }
                );
                plan = RelPlan::Join {
                    left: Box::new(plan),
                    right: Box::new(right),
                    kind: JoinKind::Cross,
                    on: None,
                    match_condition: None,
                    using: Vec::new(),
                    merges: JoinMerges::none(),
                    natural: false,
                    directed: false,
                    lateral,
                    origin: crate::ir::JoinOrigin::Comma,
                    node_id: item.node_id,
                    span,
                    clause_span,
                    hints: Vec::new(),
                    written: None,
                };
            }
            for view in views {
                plan = self.lower_join(plan, list_start, view, false, true)?;
            }
            Ok(plan)
        }
    }

    /// What [`Self::lower_select_body`] does after the FROM, over
    /// `from_plan`, the FROM lowered.
    #[inline(never)]
    pub(super) fn finish_select_body(
        &mut self,
        block: &SelectBlock<'_>,
        from_plan: RelPlan,
    ) -> Result<RelPlan, LowerError> {
        // Populate `from_scope` from the fully-lowered FROM plan so
        // subsequent column-reference lowering (projection, WHERE,
        // HAVING, QUALIFY, GROUP BY) can resolve unqualified names to
        // the ColumnIds their source nodes already own, instead of
        // leaking a fresh Table-origin orphan. See field doc on
        // `LowerCtx::from_scope`.
        self.populate_from_scope(&from_plan);
        // The values the block's `CONNECT BY` makes are read from here on.
        self.hierarchy = block.connect_by.map(|cb| Hierarchy {
            node: cb.node_id,
            columns: Vec::new(),
        });

        // Lower projection / grouping / having / qualify / where after
        // FROM is fully assembled. The bindings table is shared across
        // all scans (the "allocate on first use" approximation).
        //
        // Order of operations:
        //   1. Open an aggregate-collection frame.
        //   2. Open a window-collection frame.
        //   2. Lower projection; aggregate calls inside are promoted.
        //   3. Lower GROUP BY *using the lowered projection* so ordinal
        //      (`GROUP BY 1`), alias (`GROUP BY colname` where colname
        //      is a SELECT alias), and `GROUP BY ALL` can resolve
        //      against projection items.
        //   4. Lower HAVING; its aggregate calls merge into the same
        //      frame so `SELECT a, COUNT(*) … HAVING COUNT(*) > 1`
        //      produces distinct occurrences but any canonicalization
        //      has a single place to run.
        //   5. Lower QUALIFY with no-agg + collecting-window frames:
        //      QUALIFY predicates can reference window outputs but may
        //      not contain plain aggregates.
        //   6. Pop frames; pull collected aggregates/windows out.
        //   7. Lower WHERE with no-agg + no-window frames: aggregates
        //      and windows in WHERE are SQL shape errors.
        //   8. Materialize Aggregate (if needed), then Window (if any),
        //      then QUALIFY filter (if present), then final Project.
        debug_assert!(self.aggregate_sinks.is_empty());
        debug_assert!(self.window_sinks.is_empty());
        // Push named WINDOW clause definitions so `lower_window_fn` /
        // `lower_window_expr` can resolve `OVER w` references within
        // this SELECT body's projection, HAVING, and QUALIFY. Popped
        // unconditionally after the collection frames close.
        let has_window_clause = block.window_clause.is_some();
        if let Some(wc) = block.window_clause {
            let mut scope: HashMap<IdentKey, crate::ast::AstWindowSpec> =
                HashMap::with_capacity(wc.definitions.len());
            for def in &wc.definitions {
                let key = IdentKey::new_as(
                    slice_span(self.source, def.name_span).unwrap_or(""),
                    crate::dialect::NameKind::Column,
                );
                scope.insert(key, def.window_spec.clone());
            }
            self.named_window_defs.push(scope);
        }
        self.push_agg_frame();
        self.push_window_frame();
        let (mut projection_items, ordinals, generators, item_starts) =
            self.lower_projection(block, &from_plan)?;
        let unexpanded = projection_items.iter().any(|item| match item {
            ProjectItem::Star(star) => !star.complete,
            ProjectItem::Expr(_) => false,
        });
        if unexpanded {
            self.unexpanded_star_blocks.insert(block.node_id);
        }
        // Build the SELECT-list alias scope from the just-lowered
        // projection items. Threaded as `Some(&alias_map)` to every
        // subsequent clause's `lower_expr` call so unqualified
        // names that don't resolve via FROM-scope can fall back to
        // SELECT-list aliases (Snowflake / BigQuery / MySQL / CH
        // extension). Real source
        // columns shadow aliases — that ordering lives inside
        // `lower_column_ref`'s resolution chain.
        let mut alias_map = AliasMap::from_projection(&projection_items);
        alias_map.add_implicit_names(&projection_items, self.allocator.bindings());
        // A select item a `GROUP BY` key names by position, alias or
        // `ALL` gives its expression to that key and reads the key's
        // output.
        let mut select_items = RepeatedKeys::new(&mut projection_items, &alias_map, ordinals);
        let mut grouping = match block.group_by {
            Some(BlockGrouping::Written(gb)) => self.lower_grouping_spec(gb, &mut select_items)?,
            Some(BlockGrouping::LeadingItems { keys, .. }) => {
                self.group_by_leading_items(keys, &item_starts, &mut select_items)?
            }
            Some(BlockGrouping::Exprs { keys, .. }) => {
                select_items.shares_keys = true;
                let mut grouped = Vec::with_capacity(keys.len());
                for key in keys {
                    let item = self.lower_group_item(&key.expr, &mut select_items)?;
                    grouped.extend(item.into_key());
                }
                GroupingSpec::Standard(grouped)
            }
            None => GroupingSpec::None,
        };
        // From here every expression is lowered above the grouping: one
        // that is a key's expression written out again reads the key.
        self.push_no_window_frame();
        let mut having_predicate = match block.having {
            Some(c) => Some(self.lower_expr(c.expr, Some(&alias_map))?),
            None => None,
        };
        self.pop_no_window_frame();
        self.push_no_agg_frame();
        let mut qualify_predicate = match block.qualify {
            Some(c) => Some(self.lower_expr(c.expr, Some(&alias_map))?),
            None => None,
        };
        self.pop_no_agg_frame();
        for predicate in having_predicate.iter_mut().chain(&mut qualify_predicate) {
            select_items.key_exprs.read_in(predicate, &self.partly_held);
        }
        // The keys of `ORDER BY`, lowered with the select list's frames
        // open: an aggregate or window call in one is computed with the
        // block's own, and the key reads its output.
        let sort_keys = match &block.order_by {
            None | Some(BlockOrder::Items { .. }) => None,
            Some(BlockOrder::Written(order_by)) => {
                let mut sort_aliases = alias_map.clone();
                let mut keys: Vec<SortKey> = Vec::with_capacity(order_by.items.len());
                for item in &order_by.items {
                    let expr = match self.sort_key_position(&item.expr, &select_items) {
                        Some(read) => read,
                        None => {
                            let aliases = sort_aliases.for_sort_key(&item.expr);
                            self.lower_expr(&item.expr, Some(aliases))?
                        }
                    };
                    keys.push(self.sort_key(item, expr));
                }
                Some(keys)
            }
        };
        let mut windows = self.pop_window_frame();
        let mut aggregates = self.pop_agg_frame();

        self.push_no_agg_frame();
        self.push_no_window_frame();
        let enclosing_marks = std::mem::take(&mut self.outer_join_marks);
        let where_predicate = match block.where_clause {
            Some(where_clause) => Some(self.lower_expr(
                where_clause.expr,
                block.where_reads_aliases.then_some(&alias_map),
            )?),
            None => None,
        };
        let where_marks = std::mem::replace(&mut self.outer_join_marks, enclosing_marks);
        let (where_predicate, from_plan) =
            place_outer_joins(where_predicate, from_plan, &where_marks, &self.columns);
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        debug_assert!(self.aggregate_sinks.is_empty());
        debug_assert!(self.window_sinks.is_empty());

        // Pop the named-window scope pushed above (if any). The
        // `?` operators inside the projection lowering stages above
        // propagate errors before reaching here, so we clean up
        // only on the success path. Named-window scope leaks on the
        // error path are harmless — `LowerCtx` is dropped at the
        // call site immediately after a `LowerError` is returned.
        if has_window_clause {
            self.named_window_defs.pop();
        }

        // Lateral-alias predicate splitting.
        // Each HAVING / QUALIFY predicate is split by its
        // top-level AND chain into atoms that reference at least
        // one SELECT-list alias output ColumnId ("lifted") vs atoms
        // that reference only source / aggregate / window columns
        // ("in-place"). In-place atoms wrap at their natural plan
        // position; lifted atoms become a stack of
        // `Filter` nodes above `Project`, preserving the schema
        // invariant that every Filter's predicate column refs are
        // in its input's `output_schema()` or among the items the
        // filter computes itself. `place_where` decides
        // which WHERE atoms are lifted and which have their aliases
        // written out.
        let alias_outputs = &alias_map.output_ids;
        let (having_in_place, having_lifted) = match having_predicate {
            Some(p) => split_predicate_by_alias_refs(p, alias_outputs),
            None => (None, None),
        };
        let (qualify_in_place, qualify_lifted) = match qualify_predicate {
            Some(p) => split_predicate_by_alias_refs(p, alias_outputs),
            None => (None, None),
        };
        // Whether the block has any aggregate shape: GROUP BY, HAVING, or
        // aggregate function calls in the projection.
        let has_aggregate_shape = !aggregates.is_empty()
            || !matches!(grouping, GroupingSpec::None)
            || having_in_place.is_some()
            || having_lifted.is_some();
        let (where_in_place, where_lifted, where_defined) = match where_predicate {
            Some(predicate) => {
                let span = block.where_clause.map(|c| c.span).unwrap_or(block.span);
                self.place_where(
                    predicate,
                    &mut select_items,
                    &windows,
                    &aggregates,
                    has_aggregate_shape,
                    span,
                )?
            }
            None => (None, None, WhereDefinitions::default()),
        };
        // A key over an item the `WHERE` defines reads the filter's column.
        let keys: &mut [GroupKey] = match &mut grouping {
            GroupingSpec::None => &mut [],
            GroupingSpec::Standard(keys)
            | GroupingSpec::Cube(keys)
            | GroupingSpec::Rollup(keys)
            | GroupingSpec::All { keys, .. } => keys,
            GroupingSpec::GroupingSets(sets) => &mut sets.keys,
        };
        for key in keys {
            let defined = where_defined
                .keys
                .iter()
                .find(|(output, _)| *output == key.output);
            if let Some(&(_, column)) = defined {
                key.expr = ScalarExpr::Column {
                    column,
                    span: key.expr.span(),
                };
            }
        }

        // An item, window or aggregate of this block that reads a select
        // item a group key took the expression of reads the key instead.
        let key_reads = select_items.renames();
        let aliased = !alias_map.output_ids.is_empty();
        // An aggregate's operands are computed over the input's rows: a
        // read of an item the `WHERE` defines is a read of the filter's
        // column, one of any other keyed item a read of its key column,
        // and any other alias is read as [`operand_reads`] has it.
        let mut aggregate_key_reads = key_reads.clone();
        aggregate_key_reads.extend(
            where_defined
                .columns
                .iter()
                .map(|(item, column)| (*item, *column)),
        );
        for agg in &mut aggregates {
            apply_renames_to_aggregate_call(agg, &aggregate_key_reads);
        }
        let (computed_before_aggregates, computed_reads) = if aliased {
            self.read_aliases_in_aggregates(
                &mut aggregates,
                &windows,
                &mut select_items,
                &aggregate_key_reads,
                &where_defined.columns,
            )
        } else {
            (Vec::new(), RenameMap::new())
        };
        let mut key_exprs = std::mem::take(&mut select_items.key_exprs);
        let item_positions = std::mem::take(&mut select_items.positions);
        for item in &mut projection_items {
            match item {
                ProjectItem::Expr(e) => {
                    apply_renames_to_scalar(&mut e.expr, &key_reads);
                    key_exprs.read_in(&mut e.expr, &self.partly_held);
                }
                ProjectItem::Star(s) => {
                    if let StarQualifier::FromExpr(base) = &mut s.qualifier {
                        apply_renames_to_scalar(base, &key_reads);
                        key_exprs.read_in(base, &self.partly_held);
                    }
                }
            }
        }
        // A window call is computed below the select list: an alias it
        // reads is read as a column, so the call reads the block's input,
        // its keys, its aggregates, what the block computes before its
        // calls and the calls before it.
        for w in &mut windows {
            apply_renames_to_window_call(w, &key_reads);
            // What the aggregate computed for an item is read as that.
            apply_renames_to_window_call(w, &computed_reads);
        }
        let computed_before_windows = if aliased {
            self.read_aliases_in_window_calls(
                &mut windows,
                &mut projection_items,
                &item_positions,
                &alias_map.output_ids,
                &computed_reads,
                &where_defined.items,
            )
        } else {
            Vec::new()
        };
        for w in &mut windows {
            key_exprs.read_in_window_call(w, &self.partly_held);
        }
        // An item the `WHERE` defines and no key took reads the filter's
        // column.
        for item in &mut projection_items {
            let ProjectItem::Expr(item) = item else {
                continue;
            };
            if let Some(&column) = where_defined.items.get(&item.output) {
                item.expr = ScalarExpr::Column {
                    column,
                    span: item.expr.span(),
                };
            }
        }

        // Lower the set-quantifier. DISTINCT ON (e1, e2) is a
        // PostgreSQL extension that retains the first row per
        // distinct combination of (e1, e2). Both `distinct` and
        // `distinct_on` are populated: analyses that only care
        // about deduplication check `distinct`; analyses that
        // need the ON expressions check `distinct_on`.
        // Expressions are lowered in no-agg + no-window frames
        // because they are positional filter keys, not aggregate
        // or window contexts. From here the map is passed to sort
        // keys, each as `for_sort_key` has it read.
        let (distinct, distinct_on) = match block.distinct {
            BlockDistinct::Rows => (true, Vec::new()),
            BlockDistinct::On(exprs) => {
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let lowered = exprs
                    .iter()
                    .map(|e| self.lower_expr(e, Some(alias_map.for_sort_key(e))))
                    .collect::<Result<Vec<_>, _>>();
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                let mut lowered = lowered?;
                for e in &mut lowered {
                    apply_renames_to_scalar(e, &key_reads);
                    key_exprs.read_in(e, &self.partly_held);
                }
                (true, lowered)
            }
            BlockDistinct::All => (false, Vec::new()),
        };

        // A sort key that writes a grouping key's expression out again
        // reads the key.
        let mut sort_keys = sort_keys;
        for key in sort_keys.iter_mut().flatten() {
            key_exprs.read_in(&mut key.expr, &self.partly_held);
        }
        // Every expression above the grouping is lowered: the keys take
        // the reads made of them.
        key_exprs.stamp(&mut grouping);
        // The outputs of a pipe `AGGREGATE`'s items, and the items it
        // returns first for the keys of its grouping.
        let item_outputs: Vec<Option<ColumnId>> = item_starts
            .iter()
            .map(|&start| match projection_items.get(start) {
                Some(ProjectItem::Expr(item)) => Some(item.output),
                Some(ProjectItem::Star(_)) | None => None,
            })
            .collect();
        let key_items = match block.projection {
            BlockProjection::Aggregate {
                keys: AggregateKeys::Grouping,
                ..
            } => self.items_of_keys(&grouping),
            BlockProjection::Written(_)
            | BlockProjection::Items(_)
            | BlockProjection::Star(_)
            | BlockProjection::Extend { .. }
            | BlockProjection::Aggregate {
                keys: AggregateKeys::Items(_),
                ..
            } => Vec::new(),
        };

        // CONNECT BY traverses the rows of the FROM, before WHERE filters
        // them.
        let from_plan = match block.connect_by {
            None => from_plan,
            Some(cb) => self.lower_connect_by(from_plan, cb)?,
        };

        let after_where = match where_in_place {
            None => from_plan,
            Some(pred) => {
                let filter_span = block.where_clause.map(|c| c.span).unwrap_or(block.span);
                RelPlan::Filter {
                    input: Box::new(from_plan),
                    computed: where_defined.computed,
                    predicate: pred,
                    kind: FilterKind::Where,
                    node_id: block.node_id,
                    span: filter_span,
                    hints: Vec::new(),
                }
            }
        };

        // If the query has any aggregate shape, wrap the current
        // plan in an `Aggregate` node. The aggregate's output column
        // list is `[group_keys…, aggregates…]`, with
        // duplicate `ColumnId`s collapsed (CUBE / GROUPING SETS can
        // repeat the same key across sets). `having_in_place` is the
        // portion of HAVING that references no SELECT-list aliases;
        // alias-bearing HAVING atoms are lifted above `Project`.
        let after_aggregate = if has_aggregate_shape {
            let output_columns = build_aggregate_output_columns(&grouping, &aggregates);
            // Prefer the clause that structurally owns this Aggregate
            // node for diagnostics: GROUP BY ›› HAVING ›› first
            // aggregate's call span ›› the whole select as a last
            // resort. The first three are precise; the last only
            // triggers on the pathological "aggregate-shaped but no
            // GROUP BY, no HAVING, no collected aggregates" case,
            // which `has_aggregate_shape` rules out.
            let agg_span = block
                .group_by
                .map(BlockGrouping::span)
                .or_else(|| block.having.map(|h| h.span))
                .or_else(|| aggregates.first().map(|a| a.span))
                .unwrap_or(block.span);
            RelPlan::Aggregate {
                input: Box::new(after_where),
                grouping,
                written_grouping: match block.group_by {
                    Some(BlockGrouping::Written(gb)) => self.written_grouping(gb).map(Box::new),
                    Some(BlockGrouping::LeadingItems { .. } | BlockGrouping::Exprs { .. })
                    | None => None,
                },
                aggregates,
                having: having_in_place,
                output_columns,
                computed: computed_before_aggregates,
                node_id: block.node_id,
                span: agg_span,
                hints: Vec::new(),
            }
        } else {
            after_where
        };

        let after_window = if windows.is_empty() {
            after_aggregate
        } else {
            let output_columns = build_window_output_columns(&windows);
            let window_span = merge_spans(
                windows.first().map(|w| w.span).unwrap_or(block.span),
                windows.last().map(|w| w.span).unwrap_or(block.span),
            );
            RelPlan::Window {
                input: Box::new(after_aggregate),
                windows,
                window_outputs: output_columns,
                computed: computed_before_windows,
                node_id: block.node_id,
                span: window_span,
                hints: Vec::new(),
            }
        };

        let after_qualify = match qualify_in_place {
            None => after_window,
            Some(pred) => {
                let qualify_span = block.qualify.map(|c| c.span).unwrap_or(block.span);
                RelPlan::Filter {
                    input: Box::new(after_window),
                    computed: Vec::new(),
                    predicate: pred,
                    kind: FilterKind::Qualify,
                    node_id: block.node_id,
                    span: qualify_span,
                    hints: Vec::new(),
                }
            }
        };

        // Each generator the select list calls, joined laterally to what
        // the items read; where the dialect runs them in lockstep, those
        // of one level run in lockstep, and each level runs once per row
        // of the one below it.
        let lockstep = matches!(
            crate::ir::normalize::dialect_in_force().select_list_generators(),
            SelectListGenerators::RowsFrom
        );
        let sources: Vec<(RelPlan, Span)> = match lockstep {
            true => {
                let mut levels: BTreeMap<usize, Vec<SelectGenerator>> = BTreeMap::new();
                for generator in generators {
                    levels.entry(generator.level).or_default().push(generator);
                }
                levels
                    .into_values()
                    .filter_map(|level| self.lockstep_generators(level, None))
                    .map(|(source, span, _)| (source, span))
                    .collect()
            }
            false => generators
                .into_iter()
                .map(|generator| {
                    let span = generator.span;
                    (generator_function(generator, None), span)
                })
                .collect(),
        };
        let synthetic_nodes = &mut self.synthetic_nodes;
        let after_generators =
            sources
                .into_iter()
                .fold(after_qualify, |input, (source, clause_span)| {
                    let span = merge_spans(input.span(), clause_span);
                    RelPlan::Join {
                        left: Box::new(input),
                        right: Box::new(source),
                        kind: JoinKind::Cross,
                        on: None,
                        match_condition: None,
                        using: Vec::new(),
                        merges: JoinMerges::none(),
                        natural: false,
                        directed: false,
                        lateral: true,
                        origin: crate::ir::JoinOrigin::SelectListGenerator,
                        node_id: synthetic_nodes.next(),
                        span,
                        clause_span,
                        hints: Vec::new(),
                        written: None,
                    }
                });

        let key_outputs: Vec<(ColumnId, Span)> = key_items
            .iter()
            .filter_map(|item| match item {
                ProjectItem::Expr(item) => Some((item.output, item.span)),
                ProjectItem::Star(_) => None,
            })
            .collect();
        projection_items.splice(0..0, key_items);
        let select_as = self.select_as_of(block.select_as_qualifier);
        let tail = match block.written {
            Some(sel) => self.block_tail(sel)?,
            None => None,
        };
        let written = |span: Span| slice_span(self.source, span).unwrap_or("").to_string();
        let hints = block
            .written
            .into_iter()
            .flat_map(|sel| &sel.optimizer_hints)
            .map(|hint| crate::ir::plan::Hint {
                text: written(hint.span),
                name: written(hint.name),
                arguments: hint.arguments.iter().map(|at| written(*at)).collect(),
                span: hint.span,
            })
            .collect();
        let project_plan = RelPlan::Project {
            input: Box::new(after_generators),
            items: projection_items,
            distinct,
            distinct_on,
            node_id: block.node_id,
            select_span: block.select_span,
            span: block.span,
            hints,
            select_as,
            tail,
        };

        // Stack lifted Filters (alias-bearing WHERE / HAVING /
        // QUALIFY atoms) above `Project`, in source-clause order:
        // Where deepest, then Having, then Qualify on top. The
        // ordering is semantically irrelevant (all are
        // AND-equivalent at the same scope) but we keep it stable
        // for diagnostic predictability. Each Filter's predicate
        // column refs are projection-output ColumnIds, satisfying
        // the schema invariant against the Project node below.
        let mut after_lifted = project_plan;
        for (kind, lifted, clause_span) in [
            (
                FilterKind::Where,
                where_lifted,
                block.where_clause.map(|c| c.span),
            ),
            (
                FilterKind::Having,
                having_lifted,
                block.having.map(|c| c.span),
            ),
            (
                FilterKind::Qualify,
                qualify_lifted,
                block.qualify.map(|c| c.span),
            ),
        ] {
            if let Some(predicate) = lifted {
                let span = clause_span.unwrap_or(block.span);
                after_lifted = RelPlan::Filter {
                    input: Box::new(after_lifted),
                    computed: Vec::new(),
                    predicate,
                    kind,
                    node_id: block.node_id,
                    span,
                    hints: Vec::new(),
                };
            }
        }
        let project_plan = after_lifted;

        // ORDER BY → Sort wrapping the outermost Project.
        let after_sort = match (sort_keys, &block.order_by) {
            (None, Some(BlockOrder::Items { sorts, span })) => {
                let keys = item_sort_keys(sorts, &item_outputs, &key_outputs);
                RelPlan::Sort {
                    input: Box::new(project_plan),
                    keys,
                    node_id: block.node_id,
                    span: *span,
                    hints: Vec::new(),
                }
            }
            (Some(keys), Some(BlockOrder::Written(order_by))) => {
                // `ORDER BY ALL`: each column the block returns, in order.
                let keys = match order_by.all {
                    Some(all) => sort_keys_of_all(all, project_plan.output_schema()),
                    None => keys,
                };
                RelPlan::Sort {
                    input: Box::new(project_plan),
                    keys,
                    node_id: block.node_id,
                    span: order_by.span,
                    hints: Vec::new(),
                }
            }
            (None, None | Some(BlockOrder::Written(_)))
            | (Some(_), None | Some(BlockOrder::Items { .. })) => project_plan,
        };

        // LIMIT / OFFSET / FETCH / T-SQL TOP → typed Limit
        // wrapping the sort (or the project directly). `TOP (n)
        // PERCENT` uses `LimitKind::Percent`; when TOP composes with
        // LIMIT / OFFSET / FETCH, both caps are preserved as nested
        // `Limit` nodes.
        //
        // For FETCH syntax the parser folds the row count into
        // `block.limit` and records `block.fetch_clause_span` as a marker;
        // the distinction between `LIMIT n` and `FETCH FIRST n ROWS ONLY`
        // is purely syntactic. `WITH TIES`, on FETCH or on T-SQL's TOP,
        // sets `with_ties`.
        let has_top = block.top.is_some();
        let has_limit_like =
            block.limit.is_some() || block.offset.is_some() || block.fetch_clause_span.is_some();
        let final_plan = if !has_top && !has_limit_like {
            after_sort
        } else {
            let mut capped = after_sort;
            if let Some(top) = block.top {
                let limit_expr = self.lower_row_count(&top.expr)?;
                capped = RelPlan::Limit {
                    input: Box::new(capped),
                    limit: Some(limit_expr),
                    offset: None,
                    kind: if top.percent_span.is_some() {
                        LimitKind::Percent
                    } else {
                        LimitKind::Rows
                    },
                    with_ties: top.with_ties_span.is_some(),
                    node_id: block.node_id,
                    span: top.span,
                    hints: Vec::new(),
                };
            }
            if has_limit_like {
                let limit_expr = match block.limit {
                    Some(e) => Some(self.lower_row_count(e)?),
                    None => None,
                };
                let offset_expr = match block.offset {
                    Some(e) => Some(self.lower_row_count(e)?),
                    None => None,
                };
                let span = compute_limit_offset_fetch_span(block);
                capped = RelPlan::Limit {
                    input: Box::new(capped),
                    limit: limit_expr,
                    offset: offset_expr,
                    kind: LimitKind::Rows,
                    with_ties: block.fetch_with_ties_span.is_some(),
                    node_id: block.node_id,
                    span,
                    hints: Vec::new(),
                };
            }
            capped
        };

        Ok(final_plan)
    }

    /// Split a block's `WHERE` into the conjuncts that filter its input
    /// and those that filter its projection's output. Where neither an
    /// `Aggregate` nor a `Window` stands between the two, a conjunct that
    /// reads a SELECT alias filters the output. Where one does, the
    /// conjunct filters the input, so it is evaluated before the block
    /// groups or computes its windows, and reads each alias as
    /// [`RepeatedKeys::where_reads`] has it: a bare alias of a column as
    /// that column, one that may differ per call as its expression written out, any
    /// other as a column the filter computes. A plan nested in the
    /// conjunct reads no select alias of the block. A conjunct on an
    /// alias that cannot be read there, one of
    /// [`RepeatedKeys::kept_above_the_input`], still filters the output.
    /// `windows` and `aggregates` are the block's calls, and `grouped`
    /// whether it has an `Aggregate`. `Err` when the written-out
    /// predicate is too deep, or the statement's added nodes too many, to
    /// analyze.
    pub(super) fn place_where(
        &mut self,
        predicate: ScalarExpr,
        select_items: &mut RepeatedKeys<'_>,
        windows: &[WindowCall],
        aggregates: &[AggregateCall],
        grouped: bool,
        span: Span,
    ) -> Result<(Option<ScalarExpr>, Option<ScalarExpr>, WhereDefinitions), LowerError> {
        let aliases = &select_items.aliases.output_ids;
        let read_below =
            (grouped || !windows.is_empty()) && expr_references_alias(&predicate, aliases);
        if !read_below {
            let (below, above) = split_predicate_by_alias_refs(predicate, aliases);
            return Ok((below, above, WhereDefinitions::default()));
        }
        let kept = select_items.kept_above_the_input(windows, aggregates);
        let (below, above) = split_predicate_by_alias_refs(predicate, &kept);
        let Some(mut below) = below else {
            return Ok((None, above, WhereDefinitions::default()));
        };
        let reads = select_items.where_reads(&kept, self.catalog);
        // Volatile aliases are written out; the others stay reads, of
        // what they stand for once renamed.
        let stay: HashSet<ColumnId> = reads
            .iter()
            .filter(|(_, read)| !matches!(read, WhereRead::WrittenOut))
            .map(|(output, _)| *output)
            .collect();
        let aliased = AliasedItems::OnInput {
            repeated: &*select_items,
            kept: Some(&stay),
        };
        let added = AliasExpander::run(aliased, &mut below, self.alias_expansion_nodes)
            .map_err(|reason| LowerError::opaque(span, reason))?;
        self.alias_expansion_nodes += added;
        // The items defined: those the conjuncts read, and those a defined
        // item reads, in select-list order.
        let mut read = HashSet::new();
        reads_of(&below, &stay, &mut read);
        let mut pending: Vec<usize> = read
            .iter()
            .filter_map(|output| match reads.get(output) {
                Some(WhereRead::Defined(position)) => Some(*position),
                Some(WhereRead::Column(_) | WhereRead::WrittenOut) | None => None,
            })
            .collect();
        let mut defined = BTreeSet::new();
        while let Some(position) = pending.pop() {
            if !defined.insert(position) {
                continue;
            }
            let Some(expr) = select_items.item_expr(position) else {
                continue;
            };
            let mut inner = HashSet::new();
            reads_of(expr, &stay, &mut inner);
            pending.extend(inner.iter().filter_map(|output| match reads.get(output) {
                Some(WhereRead::Defined(position)) => Some(*position),
                Some(WhereRead::Column(_) | WhereRead::WrittenOut) | None => None,
            }));
        }
        let mut columns: HashMap<usize, ColumnId> = HashMap::new();
        for &position in &defined {
            if let Some(ProjectItem::Expr(item)) = select_items.items.get(position) {
                let column = self.alloc_item_column(item);
                columns.insert(position, column);
            }
        }
        let renames: RenameMap = reads
            .iter()
            .filter_map(|(output, read)| match read {
                WhereRead::Column(column) => Some((*output, *column)),
                WhereRead::Defined(position) => Some((*output, *columns.get(position)?)),
                WhereRead::WrittenOut => None,
            })
            .collect();
        apply_renames_to_scalar(&mut below, &renames);
        let mut definitions = WhereDefinitions {
            columns: renames
                .iter()
                .filter(|(output, _)| matches!(reads.get(output), Some(WhereRead::Defined(_))))
                .map(|(output, column)| (*output, *column))
                .collect(),
            ..WhereDefinitions::default()
        };
        for &position in &defined {
            let (Some(&output), Some(expr)) =
                (columns.get(&position), select_items.item_expr(position))
            else {
                continue;
            };
            let mut written = expr.clone();
            let mut expr = expr.clone();
            apply_renames_to_scalar(&mut expr, &renames);
            // A key that took the item, or whose expression the item's
            // is, reads the column; any other item reads it itself.
            let key = match select_items.held.get(&position) {
                Some(held) => Some(held.output),
                None => {
                    if let Some(ProjectItem::Expr(item)) = select_items.items.get(position) {
                        definitions.items.insert(item.output, output);
                    }
                    select_items
                        .key_exprs
                        .key_of(&mut written, &self.partly_held)
                }
            };
            if let Some(key) = key {
                definitions.keys.push((key, output));
            }
            definitions.computed.push(ComputedItem { output, expr });
        }
        Ok((Some(below), above, definitions))
    }

    /// Make the operands of `aggregates` read, for each select alias they
    /// name, the column [`operand_reads`] gives, and return the items the
    /// block's `Aggregate` computes before its calls, with the output of each such select item and the column
    /// that stands for it. `key_reads` gives the column an item a key
    /// took the expression of, or that shares or repeats a key, is read
    /// as; `windows` are the block's window calls, and `defined` the
    /// columns the block's `WHERE` computes for its items, by item
    /// output.
    pub(super) fn read_aliases_in_aggregates(
        &mut self,
        aggregates: &mut [AggregateCall],
        windows: &[WindowCall],
        select_items: &mut RepeatedKeys<'_>,
        key_reads: &RenameMap,
        defined: &RenameMap,
    ) -> (Vec<ComputedItem>, RenameMap) {
        let reads_an_item = aggregates.iter_mut().any(|call| {
            aggregate_operands_mut(call).any(|operand| select_items.reads_an_item(operand))
        });
        if !reads_an_item {
            return (Vec::new(), RenameMap::new());
        }
        let reads = operand_reads(
            select_items.items,
            defined,
            call_outputs(windows, aggregates),
            CallOutputs::Unreadable,
        );
        let needed = reads.rename_operands(aggregates.iter_mut().flat_map(aggregate_operands_mut));
        let by_reference = match needed.is_empty() {
            true => HashSet::new(),
            false => select_items.unkeyed_outputs(),
        };
        let (mut computed, moved) =
            self.compute_before_calls(select_items.items, &by_reference, defined, needed);
        // An item a key took the expression of is read as its key.
        let mut reads = moved.clone();
        reads.extend(key_reads.iter().map(|(item, key)| (*item, *key)));
        for call in aggregates {
            apply_renames_to_aggregate_call(call, &reads);
        }
        for item in &mut computed {
            apply_renames_to_scalar(&mut item.expr, &reads);
        }
        (computed, moved)
    }

    /// Make the operands of `windows` read, for each select alias they
    /// name, the column [`operand_reads`] gives over `items`, the block's
    /// finished select list, and return the items the block's `Window`
    /// computes before its calls.
    /// `positions` gives the index of each expression item's output and
    /// `aliases` holds those outputs. `computed_below` gives each item
    /// the block's `Aggregate` computed, by output, with the column that
    /// stands for it, and `defined` the columns the block's `WHERE`
    /// computes for the items no key took, by item output.
    pub(super) fn read_aliases_in_window_calls(
        &mut self,
        windows: &mut [WindowCall],
        items: &mut [ProjectItem],
        positions: &HashMap<ColumnId, usize>,
        aliases: &HashSet<ColumnId>,
        computed_below: &RenameMap,
        defined: &RenameMap,
    ) -> Vec<ComputedItem> {
        let reads_an_item = windows.iter_mut().any(|call| {
            window_operands_mut(call).any(|operand| expr_references_alias(operand, aliases))
        });
        if !reads_an_item {
            return Vec::new();
        }
        let reads = operand_reads(
            items,
            defined,
            call_outputs(windows, &[]),
            CallOutputs::Readable,
        );
        let needed = reads.rename_operands(windows.iter_mut().flat_map(window_operands_mut));
        let by_reference: HashSet<ColumnId> = match needed.is_empty() {
            true => HashSet::new(),
            false => positions
                .keys()
                .filter(|output| !computed_below.contains_key(*output))
                .copied()
                .collect(),
        };
        let (mut computed, mut reads) =
            self.compute_before_calls(items, &by_reference, defined, needed);
        for call in windows {
            apply_renames_to_window_call(call, &reads);
        }
        reads.extend(computed_below.iter().map(|(item, below)| (*item, *below)));
        for item in &mut computed {
            apply_renames_to_scalar(&mut item.expr, &reads);
        }
        computed
    }

    /// Moves the expression of each select item of `needed` out of
    /// `items` into an item its block's node computes before its calls:
    /// the select item becomes a bare read of a fresh column, which takes
    /// the expression as it is. No alias is written out in it: an item of
    /// `by_reference` that a computed item reads is computed too. An item
    /// `defined` maps to a column the block's `WHERE` computes is read as
    /// that column and not computed again.
    /// Returns the computed items in select-list order, and each moved
    /// item's output with the column that stands for it. A read of a
    /// moved item's output inside the returned expressions is still to be
    /// made a read of that column.
    pub(super) fn compute_before_calls(
        &mut self,
        items: &mut [ProjectItem],
        by_reference: &HashSet<ColumnId>,
        defined: &RenameMap,
        mut needed: HashSet<ColumnId>,
    ) -> (Vec<ComputedItem>, RenameMap) {
        let mut computed = Vec::new();
        let mut moved = RenameMap::new();
        if needed.is_empty() {
            return (computed, moved);
        }
        // Aliases name earlier items only: last to first, each item is
        // met after every item that reads it.
        for item in items.iter_mut().rev() {
            let ProjectItem::Expr(item) = item else {
                continue;
            };
            if !needed.contains(&item.output) {
                continue;
            }
            if let Some(&column) = defined.get(&item.output) {
                moved.insert(item.output, column);
                continue;
            }
            let output = self.alloc_item_column(item);
            let read_of_it = ScalarExpr::Column {
                column: output,
                span: item.expr.span(),
            };
            moved.insert(item.output, output);
            let expr = std::mem::replace(&mut item.expr, read_of_it);
            reads_of(&expr, by_reference, &mut needed);
            computed.push(ComputedItem { output, expr });
        }
        computed.reverse();
        (computed, moved)
    }

    /// Lower an [`AstConnectBy`] clause, wrapping `input`, the block's
    /// FROM, with [`RelPlan::ConnectBy`].
    ///
    /// The `output_columns` of the `ConnectBy` node are the input's, then
    /// the columns the block has read of the values the traversal makes
    /// ([`Self::hierarchy_column`]).
    ///
    /// Multiple conditions in `AstConnectBy.conditions` (joined by AND in
    /// the source text) become one flat [`ScalarExpr::LogicalChain`], the
    /// same representation [`AstExpr::LogicalChain`] lowers to.
    pub(super) fn lower_connect_by(
        &mut self,
        input: RelPlan,
        cb: &AstConnectBy,
    ) -> Result<RelPlan, LowerError> {
        self.push_no_agg_frame();
        self.push_no_window_frame();

        let start_with = match cb.start_with_condition.as_ref() {
            Some(expr) => Some(self.lower_expr(expr, None)?),
            None => None,
        };

        // AND-fold the condition list. The parser always produces at least one
        // condition; the empty case is a parser-invariant violation and we
        // recover with a null literal (same pattern as LogicalChain).
        let connect = {
            let mut lowered = cb
                .conditions
                .iter()
                .map(|e| self.lower_expr(e, None))
                .collect::<Result<Vec<_>, _>>()?;
            match lowered.len() {
                0 => ScalarExpr::Lit {
                    value: Lit::Null,
                    span: cb.connect_by_span,
                },
                1 => lowered.remove(0),
                _ => ScalarExpr::LogicalChain {
                    op: crate::ir::scalar::LogicalOp::And,
                    operands: lowered,
                    span: cb.span,
                },
            }
        };

        self.pop_no_window_frame();
        self.pop_no_agg_frame();

        // The block's select list and clauses are lowered: what they read
        // of the traversal's values is final.
        let pseudo_columns: Vec<ColumnId> = self
            .hierarchy
            .take()
            .map(|hierarchy| {
                hierarchy
                    .columns
                    .into_iter()
                    .map(|(_, column)| column)
                    .collect()
            })
            .unwrap_or_default();
        let mut output_columns = input.output_schema();
        output_columns.extend(pseudo_columns.iter().copied());
        Ok(RelPlan::ConnectBy {
            input: Box::new(input),
            start_with,
            connect,
            nocycle: cb.nocycle.is_some(),
            output_columns,
            pseudo_columns,
            node_id: cb.node_id,
            span: cb.span,
            hints: Vec::new(),
        })
    }
}
