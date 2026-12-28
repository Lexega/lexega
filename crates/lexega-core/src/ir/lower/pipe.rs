// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Pipe syntax (`|>`): its sources, calls, set operations and blocks, and the
//! fold that turns a chain into a plan.

use super::*;
use crate::ast::{AstExpr, AstQuery, FromItem, FromItemKind};
use crate::context::node_metadata::IdentKey;
use crate::ir::column::ColumnId;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AggregateCall, CteBinding, GroupingSpec, RelPlan, SetOpKind, SortKey, WindowCall,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;
use std::collections::{BTreeSet, HashMap, HashSet};

/// A pipe query's operators folded into select blocks.
pub(super) struct PipeChain<'a> {
    /// The block or set operation the last operator went into.
    root: PipeNode<'a>,
    /// The `WITH`s written after the last block closed: no operator reads
    /// them.
    trailing_withs: Vec<&'a crate::ast::AstWithClause>,
    /// The first `WITH` the query writes, whose node the query's
    /// `WithScope` is.
    first_with: Option<&'a crate::ast::AstWithClause>,
}

/// A select block a pipe query's operators fold into, or a set operation
/// over the chain before its operator.
pub(super) enum PipeNode<'a> {
    Block(Box<PipeBlock<'a>>),
    SetOperation(Box<PipeSetOperation<'a>>),
}

impl PipeNode<'_> {
    fn span(&self) -> Span {
        match self {
            PipeNode::Block(block) => block.span,
            PipeNode::SetOperation(set) => set.span,
        }
    }
}

/// A pipe set operator: the chain before it, its first branch, then the
/// queries written after it.
pub(super) struct PipeSetOperation<'a> {
    left: PipeNode<'a>,
    set: &'a crate::ast::AstPipeSetOperation,
    /// The operator's node.
    node_id: crate::ast::NodeId,
    span: Span,
}

/// A select block a pipe query's operators fold into.
pub(super) struct PipeBlock<'a> {
    source: PipeSource<'a>,
    /// Where the source ends: after its own text, or after the joins
    /// written onto it.
    source_end: u32,
    /// The `WITH`s written while the block is open, its own clauses after
    /// its source reading them.
    withs: Vec<&'a crate::ast::AstWithClause>,
    joins: Vec<&'a crate::ast::AstJoin>,
    where_clause: Option<BlockCondition<'a>>,
    projection: Option<PipeProjection<'a>>,
    distinct: bool,
    order_by: Option<&'a crate::ast::AstOrderBy>,
    limit: Option<&'a crate::ast::AstPipeLimit>,
    /// Whether a block over this one reads it under its tables' names: its
    /// select list is no `SELECT` or `AGGREGATE`.
    keeps_names: bool,
    /// The word that wrote the select list, else the first word of the
    /// operator that opened the block: the span of the star the block
    /// implies where no operator gives it a select list.
    select_span: Span,
    span: Span,
}

/// What a pipe block reads.
pub(super) enum PipeSource<'a> {
    /// The query's `FROM` list.
    From(&'a [FromItem]),
    /// The query's input query, as a derived table.
    Query(&'a AstQuery),
    /// The chain before the block, as a derived table.
    Derived(Box<PipeDerived<'a>>),
    /// A `CALL`'s table function, given the chain before it.
    Call(Box<PipeCall<'a>>),
}

/// The chain before a pipe block, read as a derived table.
pub(super) struct PipeDerived<'a> {
    below: PipeNode<'a>,
    alias: Option<&'a crate::ast::AstIdentifier>,
    /// Whether it carries the names of the tables the block below reads.
    carries: bool,
    clause: Option<PipeClause<'a>>,
    span: Span,
}

/// A pipe `CALL`: the table function `call`, given the chain before it as
/// its first argument, on the operator's node.
pub(super) struct PipeCall<'a> {
    below: PipeNode<'a>,
    call: &'a AstExpr,
    alias: Option<&'a crate::ast::AstIdentifierWithAs>,
    node_id: crate::ast::NodeId,
}

/// A clause a pipe operator puts on the chain before it, read as a table.
pub(super) enum PipeClause<'a> {
    Sample(&'a crate::ast::AstSampleClause),
    Pivot(
        &'a crate::ast::AstPivotClause,
        Option<&'a crate::ast::AstIdentifierWithAs>,
    ),
    Unpivot(
        &'a crate::ast::AstUnpivotClause,
        Option<&'a crate::ast::AstIdentifierWithAs>,
    ),
    MatchRecognize(&'a crate::ast::AstMatchRecognize),
}

/// The select list a pipe operator gives its block.
pub(super) enum PipeProjection<'a> {
    Select(&'a crate::ast::AstPipeSelect),
    Extend(&'a crate::ast::AstPipeExtend),
    /// `SET`, `DROP`, `RENAME` and `DISTINCT`: the star.
    Star(StarModifier<'a>),
    /// `AGGREGATE`, written over the span.
    Aggregate(&'a crate::ast::AstPipeAggregate, Span),
}

/// Where an operator goes in a select block, in SQL's clause order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PipeStage {
    Join,
    Where,
    Projection,
    Order,
    Limit,
}

impl<'a> PipeBlock<'a> {
    fn new(source: PipeSource<'a>, source_end: u32, select_span: Span, span: Span) -> Self {
        PipeBlock {
            source,
            source_end,
            withs: Vec::new(),
            joins: Vec::new(),
            where_clause: None,
            projection: None,
            distinct: false,
            order_by: None,
            limit: None,
            keeps_names: true,
            select_span,
            span,
        }
    }

    /// Whether an operator at `stage` goes in this block: SQL's clause
    /// order places it after what the block holds. A join goes on a block
    /// of one FROM item.
    fn takes(&self, stage: PipeStage) -> bool {
        let sorted = match &self.projection {
            Some(PipeProjection::Aggregate(aggregate, _)) => !aggregate_sorts(aggregate).is_empty(),
            Some(
                PipeProjection::Select(_) | PipeProjection::Extend(_) | PipeProjection::Star(_),
            )
            | None => false,
        };
        let reached = if self.limit.is_some() {
            Some(PipeStage::Limit)
        } else if self.order_by.is_some() || sorted {
            Some(PipeStage::Order)
        } else if self.projection.is_some() {
            Some(PipeStage::Projection)
        } else if self.where_clause.is_some() {
            Some(PipeStage::Where)
        } else {
            None
        };
        let one_item = match self.source {
            PipeSource::From([item]) => match item.kind {
                FromItemKind::TableRef(_) => true,
                // What a template writes there may be several.
                FromItemKind::JinjaBlock(_) | FromItemKind::JinjaTableName(_) => false,
            },
            PipeSource::From([] | [_, _, ..]) => false,
            PipeSource::Query(_) | PipeSource::Derived(_) | PipeSource::Call(_) => true,
        };
        match stage {
            PipeStage::Join => reached.is_none() && one_item,
            PipeStage::Where | PipeStage::Projection | PipeStage::Order | PipeStage::Limit => {
                reached.is_none_or(|reached| reached < stage)
            }
        }
    }
}

/// The open end of a pipe chain while it is folded: the block operators go
/// into, or the query the operators so far make where no block is open
/// (after `AS` or a set operator).
pub(super) enum PipeTip<'a> {
    Open(PipeBlock<'a>),
    Closed(PipeNode<'a>),
}

/// What a pipe chain carries from one operator to the next while it is
/// folded.
pub(super) struct PipeFold<'a> {
    /// The alias the next block reads the chain under (`AS`).
    alias: Option<&'a crate::ast::AstIdentifier>,
    /// Whether the next block's derived table carries the names of the
    /// tables the block closed last reads.
    carries: bool,
    /// The `WITH`s written where no block is open, for the next one.
    pending: Vec<&'a crate::ast::AstWithClause>,
    first_with: Option<&'a crate::ast::AstWithClause>,
    /// Whether a `SET`'s assignments run in order.
    in_order: bool,
    source: &'a str,
}

/// Fold the operators of `pipe`, written in `source`, into select blocks:
/// each into the open block where SQL's clause order places it after what
/// the block holds, else into a new block over the chain so far. Where
/// `in_order`, a `SET` assignment that reads a column an earlier one in
/// the `SET` sets goes into a block over the earlier ones.
pub(super) fn fold_pipe<'a>(
    pipe: &'a crate::ast::AstPipeQuery,
    in_order: bool,
    source: &'a str,
) -> PipeChain<'a> {
    use crate::ast::AstPipeInput;
    let input = match &pipe.input {
        AstPipeInput::From {
            from_span,
            items,
            span,
        } => PipeBlock::new(PipeSource::From(items), span.end, *from_span, *span),
        AstPipeInput::Query(query) => {
            // The star of the block over the input query stands for the
            // first operator's word.
            let span = query.span();
            let keyword = pipe
                .operators
                .first()
                .map_or(span, |operator| operator.keyword_span);
            PipeBlock::new(PipeSource::Query(query), span.end, keyword, span)
        }
    };
    let mut fold = PipeFold {
        alias: None,
        carries: false,
        pending: Vec::new(),
        first_with: pipe.with_clause.as_deref(),
        in_order,
        source,
    };
    let mut tip = PipeTip::Open(input);
    for operator in &pipe.operators {
        tip = fold.take(tip, operator);
    }
    let root = fold.close(tip);
    PipeChain {
        root,
        trailing_withs: fold.pending,
        first_with: fold.first_with,
    }
}

impl<'a> PipeFold<'a> {
    /// `assignments`, a `SET`'s, in runs that each read the input of their
    /// own block: where assignments run in order, a run ends before an
    /// assignment that reads, by its bare name, a column one in the run
    /// sets, in a query it holds too. A run that ends early only adds a
    /// block: an assignment that reads no such column has one value
    /// either way.
    fn set_runs(
        &self,
        assignments: &'a [crate::ast::AstSetAssignment],
    ) -> Vec<&'a [crate::ast::AstSetAssignment]> {
        if !self.in_order {
            return vec![assignments];
        }
        let name = |span: Span| {
            IdentKey::new_as(
                slice_span(self.source, span).unwrap_or(""),
                NameKind::Column,
            )
        };
        let mut runs = Vec::new();
        let mut start = 0;
        let mut set: HashSet<IdentKey> = HashSet::new();
        for (at, assignment) in assignments.iter().enumerate() {
            let mut reads_set = false;
            crate::ir::dynamic_sql::expr_column_reads(&assignment.value, &mut |column| {
                reads_set |= column.qualifier.is_none() && set.contains(&name(column.name.span));
            });
            if reads_set {
                runs.push(&assignments[start..at]);
                start = at;
                set.clear();
            }
            set.insert(name(assigned_column_span(assignment)));
        }
        runs.push(&assignments[start..]);
        runs
    }

    /// Take `operator` into the chain whose open end is `tip`.
    fn take(&mut self, tip: PipeTip<'a>, operator: &'a crate::ast::AstPipeOperator) -> PipeTip<'a> {
        use crate::ast::{AstPipeOperatorKind, AstPipeQuantifier};
        let span = operator.span;
        let keyword = operator.keyword_span;
        let projected = |fold: &mut Self, tip, projection: PipeProjection<'a>, keeps: bool| {
            let mut block = fold.block_for(tip, PipeStage::Projection, keyword, span);
            block.projection = Some(projection);
            block.select_span = keyword;
            block.keeps_names = keeps;
            block
        };
        let tip = match &operator.kind {
            AstPipeOperatorKind::Select(select) => {
                let projection = PipeProjection::Select(select);
                let mut block = projected(self, tip, projection, false);
                block.distinct = match select.quantifier {
                    Some(AstPipeQuantifier::Distinct(_)) => true,
                    Some(AstPipeQuantifier::All(_)) | None => false,
                };
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::Extend(extend) => {
                let projection = PipeProjection::Extend(extend);
                PipeTip::Open(projected(self, tip, projection, true))
            }
            AstPipeOperatorKind::Set { assignments, .. } => {
                let mut tip = tip;
                for run in self.set_runs(assignments) {
                    let projection = PipeProjection::Star(StarModifier::Replace(run));
                    let mut block = projected(self, tip, projection, true);
                    block.span.end = span.end;
                    tip = PipeTip::Open(block);
                }
                tip
            }
            AstPipeOperatorKind::Drop { columns, .. } => {
                let projection = PipeProjection::Star(StarModifier::Exclude(columns));
                PipeTip::Open(projected(self, tip, projection, true))
            }
            AstPipeOperatorKind::Rename { items, .. } => {
                let projection = PipeProjection::Star(StarModifier::Rename(items));
                PipeTip::Open(projected(self, tip, projection, true))
            }
            AstPipeOperatorKind::Distinct { .. } => {
                let projection = PipeProjection::Star(StarModifier::None);
                let mut block = projected(self, tip, projection, true);
                block.distinct = true;
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::Aggregate(aggregate) => {
                let projection = PipeProjection::Aggregate(aggregate, span);
                PipeTip::Open(projected(self, tip, projection, false))
            }
            AstPipeOperatorKind::Where { predicate, .. } => {
                let mut block = self.block_for(tip, PipeStage::Where, keyword, span);
                block.where_clause = Some(BlockCondition {
                    expr: predicate,
                    span,
                });
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::Limit(limit) => {
                let mut block = self.block_for(tip, PipeStage::Limit, keyword, span);
                block.limit = Some(limit);
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::OrderBy(order_by) => {
                let mut block = self.block_for(tip, PipeStage::Order, keyword, span);
                block.order_by = Some(order_by);
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::Join(joins) => {
                let mut block = self.block_for(tip, PipeStage::Join, keyword, span);
                block.joins.extend(joins.iter().map(|join| join.as_ref()));
                block.source_end = span.end;
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::As { alias, .. } => {
                let closed = self.close(tip);
                self.alias = Some(alias);
                self.carries = false;
                PipeTip::Closed(closed)
            }
            AstPipeOperatorKind::SetOperation(set) => {
                let left = self.close(tip);
                // A set operation's result has no table name.
                self.alias = None;
                self.carries = false;
                let end = set
                    .queries
                    .last()
                    .map_or(span.end, |query| query.span().end);
                let set_span = Span {
                    start: left.span().start,
                    end,
                };
                PipeTip::Closed(PipeNode::SetOperation(Box::new(PipeSetOperation {
                    left,
                    set,
                    node_id: operator.node_id,
                    span: set_span,
                })))
            }
            AstPipeOperatorKind::Call {
                call_span,
                call,
                alias,
            } => {
                let below = self.close(tip);
                // The call's rows are a table named by its own alias.
                self.alias = None;
                self.carries = false;
                let source = PipeSource::Call(Box::new(PipeCall {
                    below,
                    call,
                    alias: alias.as_ref(),
                    node_id: operator.node_id,
                }));
                let mut block = PipeBlock::new(source, call.span().end, *call_span, span);
                block.withs = std::mem::take(&mut self.pending);
                PipeTip::Open(block)
            }
            AstPipeOperatorKind::TableSample(sample) => {
                self.clause(tip, PipeClause::Sample(sample), keyword, span)
            }
            AstPipeOperatorKind::Pivot { pivot, alias } => {
                let clause = PipeClause::Pivot(pivot, alias.as_ref());
                self.clause(tip, clause, keyword, span)
            }
            AstPipeOperatorKind::Unpivot { unpivot, alias } => {
                let clause = PipeClause::Unpivot(unpivot, alias.as_ref());
                self.clause(tip, clause, keyword, span)
            }
            AstPipeOperatorKind::MatchRecognize(recognize) => {
                let clause = PipeClause::MatchRecognize(recognize);
                self.clause(tip, clause, keyword, span)
            }
            AstPipeOperatorKind::With(with) => {
                self.first_with.get_or_insert(with);
                match tip {
                    PipeTip::Open(mut block) => {
                        block.withs.push(with);
                        PipeTip::Open(block)
                    }
                    PipeTip::Closed(closed) => {
                        self.pending.push(with);
                        PipeTip::Closed(closed)
                    }
                }
            }
        };
        match tip {
            PipeTip::Open(mut block) => {
                block.span.end = span.end;
                PipeTip::Open(block)
            }
            PipeTip::Closed(closed) => PipeTip::Closed(closed),
        }
    }

    /// The block an operator at `stage`, written over `span` from the word
    /// over `keyword`, goes into: the open one where SQL's clause order
    /// places it after what the block holds, else a new one over the chain
    /// so far, whose select list, until an operator gives it one, is the
    /// star the operator's word stands for.
    fn block_for(
        &mut self,
        tip: PipeTip<'a>,
        stage: PipeStage,
        keyword: Span,
        span: Span,
    ) -> PipeBlock<'a> {
        let tip = match tip {
            PipeTip::Open(block) => match block.takes(stage) {
                true => return block,
                false => PipeTip::Open(block),
            },
            PipeTip::Closed(closed) => PipeTip::Closed(closed),
        };
        let below = self.close(tip);
        let alias = self.alias.take();
        let carries = std::mem::take(&mut self.carries);
        self.open_over(below, alias, carries, None, keyword, span)
    }

    /// A new block over the chain whose open end is `tip`, read under
    /// `clause`, its select list written from `keyword`, over `span`. A
    /// sample keeps the chain's rows under the names they had; a pivot, an
    /// unpivot or a pattern match makes a table of its own, named by its own
    /// alias.
    fn clause(
        &mut self,
        tip: PipeTip<'a>,
        clause: PipeClause<'a>,
        keyword: Span,
        span: Span,
    ) -> PipeTip<'a> {
        let below = self.close(tip);
        let alias = self.alias.take();
        let carries = std::mem::take(&mut self.carries);
        let (alias, carries) = match clause {
            PipeClause::Sample(_) => (alias, carries),
            PipeClause::Pivot(..) | PipeClause::Unpivot(..) | PipeClause::MatchRecognize(_) => {
                (None, false)
            }
        };
        PipeTip::Open(self.open_over(below, alias, carries, Some(clause), keyword, span))
    }

    /// A new block over `below`, read as a derived table under `alias`,
    /// carrying the names of its tables where `carries`, under `clause`.
    fn open_over(
        &mut self,
        below: PipeNode<'a>,
        alias: Option<&'a crate::ast::AstIdentifier>,
        carries: bool,
        clause: Option<PipeClause<'a>>,
        select_span: Span,
        span: Span,
    ) -> PipeBlock<'a> {
        let below_span = below.span();
        let source = PipeSource::Derived(Box::new(PipeDerived {
            below,
            alias,
            carries,
            clause,
            span: below_span,
        }));
        let mut block = PipeBlock::new(source, below_span.end, select_span, span);
        block.withs = std::mem::take(&mut self.pending);
        block
    }

    /// Close the chain's open end: the query the operators so far make. A
    /// block over a closed block reads it under the names of its tables
    /// where it keeps them and is read under no alias.
    fn close(&mut self, tip: PipeTip<'a>) -> PipeNode<'a> {
        match tip {
            PipeTip::Open(block) => {
                self.carries = self.alias.is_none() && block.keeps_names;
                PipeNode::Block(Box::new(block))
            }
            PipeTip::Closed(node) => node,
        }
    }
}

/// The sorts a pipe `AGGREGATE` asks for: each grouping key under `GROUP
/// AND ORDER BY`, then each item a direction is written after.
pub(super) fn aggregate_sorts(aggregate: &crate::ast::AstPipeAggregate) -> Vec<ItemSort> {
    use crate::ast::AstPipeGrouping;
    let mut sorts = Vec::new();
    let (keys, keys_sorted) = match &aggregate.grouping {
        Some(AstPipeGrouping::Keys {
            keys,
            and_order_span,
            ..
        }) => (keys.as_slice(), and_order_span.is_some()),
        Some(AstPipeGrouping::Shared {
            group_by,
            and_order_span,
        }) => {
            if and_order_span.is_some() {
                sorts.push(ItemSort {
                    item: SortedItem::GroupingKeys,
                    asc: None,
                    nulls_first: None,
                    span: group_by.span,
                    read_span: group_by.span,
                });
            }
            (&[][..], false)
        }
        None => (&[][..], false),
    };
    for (index, item) in keys.iter().chain(&aggregate.items).enumerate() {
        let sorted = item.sort.is_some() || (keys_sorted && index < keys.len());
        if !sorted {
            continue;
        }
        // The sort reads the item under its alias where one is written.
        let read_span = item
            .alias
            .as_ref()
            .and_then(crate::ast::AstSelectAlias::name)
            .map_or(item.expr.span(), |name| name.span);
        sorts.push(ItemSort {
            item: SortedItem::Item(index),
            asc: item.sort.and_then(|sort| sort.asc),
            nulls_first: item.sort.and_then(|sort| sort.nulls_first),
            span: Span {
                start: read_span.start,
                end: item.sort.map_or(read_span.end, |sort| sort.span.end),
            },
            read_span,
        });
    }
    sorts
}

/// The word a pipe `LIMIT` or `OFFSET` is written from.
pub(super) fn pipe_limit_keyword(limit: &crate::ast::AstPipeLimit) -> Span {
    match limit {
        crate::ast::AstPipeLimit::Limit { limit_span, .. } => *limit_span,
        crate::ast::AstPipeLimit::Offset(offset) => offset.offset_span,
    }
}

/// Enclosing span for the `LIMIT` / `OFFSET` / `FETCH` clause family.
///
/// Covers whichever keyword / expression spans are present on the
/// SELECT: the `LIMIT` keyword + expression, the `OFFSET` keyword +
/// expression, and the `FETCH FIRST …` clause span. Used as the span
/// of the synthesized [`RelPlan::Limit`] node so diagnostics point at
/// the row-count clauses rather than the entire statement.
pub(super) fn compute_limit_offset_fetch_span(block: &SelectBlock<'_>) -> Span {
    let mut acc: Option<Span> = None;
    let add = |s: Span, acc: &mut Option<Span>| {
        *acc = Some(match acc {
            Some(prev) => merge_spans(*prev, s),
            None => s,
        });
    };
    if let Some(s) = block.limit_keyword_span {
        add(s, &mut acc);
    }
    if let Some(e) = block.limit {
        add(e.span(), &mut acc);
    }
    if let Some(s) = block.offset_keyword_span {
        add(s, &mut acc);
    }
    if let Some(e) = block.offset {
        add(e.span(), &mut acc);
    }
    if let Some(s) = block.fetch_clause_span {
        add(s, &mut acc);
    }
    acc.unwrap_or(block.span)
}

/// The keys of an `ORDER BY ALL` over a block that returns `columns`: one
/// per column, in order, each with the clause's direction.
pub(super) fn sort_keys_of_all(
    all: crate::ast::AstOrderByAll,
    columns: impl IntoIterator<Item = ColumnId>,
) -> Vec<SortKey> {
    columns
        .into_iter()
        .map(|column| SortKey {
            expr: ScalarExpr::Column {
                column,
                span: all.span,
            },
            ascending: all.asc.unwrap_or(true),
            nulls_first: all.nulls_first,
            span: all.span,
            collation: None,
        })
        .collect()
}

/// Assemble the `output_columns` list for a `RelPlan::Aggregate`:
/// grouping keys first, aggregates second, with duplicate `ColumnId`s
/// (CUBE / ROLLUP / GROUPING SETS can repeat the same key across sets)
/// collapsed while preserving first-seen order.
pub(super) fn build_aggregate_output_columns(
    grouping: &GroupingSpec,
    aggregates: &[AggregateCall],
) -> Vec<ColumnId> {
    let mut out: Vec<ColumnId> = Vec::new();
    let mut seen: BTreeSet<ColumnId> = BTreeSet::new();
    let mut push = |id: ColumnId, acc: &mut Vec<ColumnId>| {
        if seen.insert(id) {
            acc.push(id);
        }
    };
    match grouping {
        GroupingSpec::None => {}
        GroupingSpec::Standard(keys)
        | GroupingSpec::Cube(keys)
        | GroupingSpec::Rollup(keys)
        | GroupingSpec::All { keys, .. } => {
            for k in keys {
                push(k.output, &mut out);
            }
        }
        GroupingSpec::GroupingSets(sets) => {
            for (output, _) in sets.columns() {
                push(output, &mut out);
            }
        }
    }
    for agg in aggregates {
        push(agg.output, &mut out);
    }
    out
}

/// Assemble the `window_outputs` list for a [`RelPlan::Window`] from
/// collected calls, preserving first-seen order and deduplicating ids
/// defensively. The full output schema of the resulting Window node
/// is `input.output_schema() ∪ window_outputs`; this helper builds
/// only the second half.
pub(super) fn build_window_output_columns(windows: &[WindowCall]) -> Vec<ColumnId> {
    let mut out: Vec<ColumnId> = Vec::with_capacity(windows.len());
    let mut seen: BTreeSet<ColumnId> = BTreeSet::new();
    for call in windows {
        if seen.insert(call.output) {
            out.push(call.output);
        }
    }
    out
}

impl<'src> LowerCtx<'src> {
    // ── Pipe queries ────────────────────────────────────────────────────

    /// Lower `pipe`: its operators folded into select blocks, each lowered
    /// as a `SELECT` is, under one `WithScope` that holds every CTE the
    /// query writes, in written order, each registered where it is written.
    pub(super) fn lower_pipe_query(
        &mut self,
        pipe: &crate::ast::AstPipeQuery,
    ) -> Result<RelPlan, LowerError> {
        let in_order = crate::ir::normalize::dialect_in_force().pipe_set_sees_earlier_assignments();
        let chain = fold_pipe(pipe, in_order, self.source);
        let Some(first) = chain.first_with else {
            return self.lower_pipe_node(&chain.root, &mut Vec::new());
        };
        self.cte_scopes.push(HashMap::new());
        let result = (|| {
            let mut ctes = Vec::new();
            if let Some(with) = pipe.with_clause.as_deref() {
                self.register_ctes(with, &mut ctes)?;
            }
            let body = self.lower_pipe_node(&chain.root, &mut ctes)?;
            for with in &chain.trailing_withs {
                self.register_ctes(with, &mut ctes)?;
            }
            Ok(RelPlan::WithScope {
                ctes,
                body: Box::new(body),
                recursive: first.recursive_span.is_some(),
                xml_namespaces: self.xml_namespaces_of(first),
                node_id: first.node_id,
                span: chain.root.span(),
                hints: Vec::new(),
            })
        })();
        self.cte_scopes.pop();
        result
    }

    /// Lower `node`, a pipe query's block or set operation, as `lower_stmt`
    /// lowers the statement it stands for. `ctes` takes each CTE a `WITH`
    /// in it registers.
    pub(super) fn lower_pipe_node(
        &mut self,
        node: &PipeNode<'_>,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<RelPlan, LowerError> {
        let Some(_frame) = enter_nested() else {
            return Err(LowerError::opaque(
                node.span(),
                OpaqueReason::NestingTooDeep {
                    depth: nested_depth(),
                },
            ));
        };
        let node_id = match node {
            PipeNode::Block(_) => self.synthetic_nodes.next(),
            PipeNode::SetOperation(set) => set.node_id,
        };
        let saved = std::mem::replace(&mut self.current_stmt_node, node_id);
        let enclosing_targets = self.dml_targets.len();
        let result = match node {
            PipeNode::Block(block) => self.lower_pipe_block(block, node_id, ctes),
            PipeNode::SetOperation(set) => self.lower_pipe_set_operation(set, ctes),
        };
        self.current_stmt_node = saved;
        self.dml_targets.truncate(enclosing_targets);
        result
    }

    /// A pipe query's select block, `block`, at `node_id`: its source and
    /// joins, then its clauses, as a `SELECT`'s.
    pub(super) fn lower_pipe_block(
        &mut self,
        block: &PipeBlock<'_>,
        node_id: crate::ast::NodeId,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<RelPlan, LowerError> {
        // The block's names are its own.
        self.from_scope.clear();
        self.from_aliases.clear();
        self.from_source_order.clear();
        let from_plan = self.lower_pipe_source(block, ctes)?;
        self.finish_pipe_block(block, node_id, from_plan)
    }

    /// The FROM of a pipe block: its source, with the CTEs of the `WITH`s
    /// written while the block is open registered after it, and the joins
    /// written onto it.
    pub(super) fn lower_pipe_source(
        &mut self,
        block: &PipeBlock<'_>,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<RelPlan, LowerError> {
        let chain_start = ScopeMark {
            entries: self.from_scope.len(),
            sources: self.from_source_order.len(),
        };
        let source_span = |start: u32| Span {
            start,
            end: block.source_end,
        };
        let (mut plan, base_lateral) = match &block.source {
            PipeSource::From(items) => {
                let Some((first, rest)) = items.split_first() else {
                    return Err(LowerError::parse_upstream(block.span));
                };
                let lateral = items
                    .last()
                    .and_then(FromItem::as_table_ref)
                    .is_some_and(|table| table.lateral_keyword_span.is_some());
                (self.lower_from_list(first, rest)?, lateral)
            }
            PipeSource::Query(query) => {
                let inner = self
                    .in_nested_frame(true, None, |this| this.lower_query_with_own_names(query))?;
                let span = source_span(query.span().start);
                let plan = self.pipe_derived_source(inner, None, Vec::new(), None, span)?;
                (plan, false)
            }
            PipeSource::Derived(derived) => {
                let carries = derived.carries;
                let (inner, names) = self.in_nested_frame(true, None, |this| {
                    this.with_own_names(|this| {
                        let inner = this.lower_pipe_node(&derived.below, ctes)?;
                        let names = match carries {
                            true => this.names_answered(),
                            false => Vec::new(),
                        };
                        Ok::<_, LowerError>((inner, names))
                    })
                })?;
                let span = source_span(derived.span.start);
                let plan = self.pipe_derived_source(
                    inner,
                    derived.alias,
                    names,
                    derived.clause.as_ref(),
                    span,
                )?;
                (plan, false)
            }
            PipeSource::Call(call) => (self.lower_pipe_call(call, ctes)?, false),
        };
        for with in &block.withs {
            self.register_ctes(with, ctes)?;
        }
        for join in &block.joins {
            plan = self.lower_join(plan, chain_start, join, base_lateral, true)?;
        }
        Ok(plan)
    }

    /// The table names the current block's scope answers, each with the
    /// source it names: a source under its alias, else under the name it
    /// is registered under, and a derived table that carries names under
    /// each of them.
    pub(super) fn names_answered(&self) -> Vec<(IdentKey, crate::ast::NodeId)> {
        let mut names = Vec::new();
        for &source in &self.from_source_order {
            if let Some(carried) = self.carried_of.get(&source) {
                names.extend(carried.iter().filter_map(|name| {
                    let carried = self.carried_names.get(name)?;
                    Some((carried.qualifier.clone(), source))
                }));
                continue;
            }
            if let Some(alias) = self.source_aliases.get(&source) {
                names.push((alias.clone(), source));
                continue;
            }
            let mut registered: Vec<&IdentKey> = self
                .from_aliases
                .iter()
                .filter(|(_, node)| **node == source)
                .map(|(name, _)| name)
                .collect();
            registered.sort();
            names.extend(registered.into_iter().map(|name| (name.clone(), source)));
        }
        names
    }

    /// The derived table a pipe block reads the chain below it as: `inner`
    /// under `alias` (else the alias of the pivot or unpivot on it),
    /// carrying `names`, under `clause`, spanning `span`; and what a join
    /// chain records of its base.
    #[inline(never)]
    pub(super) fn pipe_derived_source(
        &mut self,
        inner: RelPlan,
        alias: Option<&crate::ast::AstIdentifier>,
        names: Vec<(IdentKey, crate::ast::NodeId)>,
        clause: Option<&PipeClause<'_>>,
        span: Span,
    ) -> Result<RelPlan, LowerError> {
        let from_item_node = self.synthetic_nodes.next();
        let column_node = self.synthetic_nodes.next();
        let wrapper_alias = match clause {
            Some(PipeClause::Pivot(_, alias) | PipeClause::Unpivot(_, alias)) => {
                alias.map(|alias| &alias.ident)
            }
            Some(PipeClause::Sample(_) | PipeClause::MatchRecognize(_)) | None => None,
        };
        let alias = alias
            .or(wrapper_alias)
            .map(|alias| self.relation_alias(alias.span));
        let derived = self.derived_table_source(
            inner,
            alias,
            Vec::new(),
            from_item_node,
            column_node,
            span,
            DerivedOrigin::Piped,
        );
        let mut carried = Vec::with_capacity(names.len());
        for (qualifier, source) in names {
            carried.push(NameToCarry {
                node: self.synthetic_nodes.next(),
                qualifier,
                source,
            });
        }
        self.register_carried_names(from_item_node, carried);
        let plan = match clause {
            None => derived,
            Some(PipeClause::MatchRecognize(recognize)) => {
                self.wrap_match_recognize(derived, recognize, from_item_node, span)?
            }
            Some(PipeClause::Sample(sample)) => {
                self.wrap_table_sample(derived, sample, from_item_node, span)?
            }
            Some(PipeClause::Pivot(pivot, _)) => self.wrap_pivot(derived, pivot, from_item_node)?,
            Some(PipeClause::Unpivot(unpivot, _)) => {
                self.wrap_unpivot(derived, unpivot, from_item_node)?
            }
        };
        self.begin_join_chain(
            &plan,
            from_item_node,
            wrapper_alias.map(|alias| (alias, None)),
        );
        Ok(plan)
    }

    /// A pipe `CALL`'s table function, given the chain below it as its
    /// first argument: a scalar subquery, as a query argument is.
    #[inline(never)]
    pub(super) fn lower_pipe_call(
        &mut self,
        call: &PipeCall<'_>,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<RelPlan, LowerError> {
        let input = self
            .in_nested_frame(false, None, |this| {
                this.with_own_names(|this| this.lower_pipe_node(&call.below, ctes))
            })
            .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
        // The rows before `|> CALL` are the function's input.
        let first = ScalarExpr::ScalarSubquery {
            subquery: Box::new(input),
            correlates_with: vec![],
            span: call.below.span(),
            function_input: true,
        };
        let lowered = self.lower_function_call(call.call, None, Some(first))?;
        let tail = crate::ast::AstTableFunctionTail::default();
        let written = TableFunctionWritten {
            alias: call.alias.map(|alias| &alias.ident),
            alias_columns: None,
            tail: &tail,
            schema_in_call: false,
            time_travel: None,
            changes: None,
            sample: None,
            table_hints: None,
            partitioned: None,
            lateral: false,
            span: call.call.span(),
        };
        let (tvf, _) = self.table_function_source(lowered, written, call.node_id)?;
        self.begin_join_chain(&tvf, call.node_id, None);
        Ok(tvf)
    }

    /// A pipe set operator over the chain before it and the queries written
    /// after it, those that pair alike flattened into one set operation.
    pub(super) fn lower_pipe_set_operation(
        &mut self,
        set: &PipeSetOperation<'_>,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<RelPlan, LowerError> {
        let op = make_set_op_kind(&set.set.op, set.set.modifier);
        let pairing = self.set_pairing(set.set.pairing.as_deref());
        let mut inputs: Vec<Box<RelPlan>> = Vec::new();
        self.collect_pipe_branches(&set.left, op, &pairing, &mut inputs, ctes)?;
        for query in &set.set.queries {
            self.collect_set_branches(query, op, &pairing, &mut inputs)?;
        }
        let (plan, _) = self.set_op_over(inputs, op, &pairing, set.node_id, set.span);
        Ok(plan)
    }

    /// The branches of a set operation `node`, the chain before a pipe set
    /// operator, gives: a set operator before it that pairs alike gives its
    /// own; any other node is one branch, lowered with names of its own.
    #[allow(clippy::vec_box)] // fills `RelPlan::SetOp::inputs`, a `Vec<Box<RelPlan>>`
    pub(super) fn collect_pipe_branches(
        &mut self,
        node: &PipeNode<'_>,
        op: SetOpKind,
        pairing: &SetPairing,
        inputs: &mut Vec<Box<RelPlan>>,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<(), LowerError> {
        if let PipeNode::SetOperation(inner) = node {
            let alike = make_set_op_kind(&inner.set.op, inner.set.modifier) == op
                && self.set_pairing(inner.set.pairing.as_deref()) == *pairing;
            if alike {
                self.collect_pipe_branches(&inner.left, op, pairing, inputs, ctes)?;
                for query in &inner.set.queries {
                    self.collect_set_branches(query, op, pairing, inputs)?;
                }
                return Ok(());
            }
        }
        let plan = self.with_own_names(|this| this.lower_pipe_node(node, ctes))?;
        inputs.push(Box::new(plan));
        Ok(())
    }

    /// The clauses of a pipe block, `block`, at `node_id`, over
    /// `from_plan`, its FROM lowered, as [`Self::finish_select_body`]
    /// lowers a `SELECT`'s.
    #[inline(never)]
    pub(super) fn finish_pipe_block(
        &mut self,
        block: &PipeBlock<'_>,
        node_id: crate::ast::NodeId,
        from_plan: RelPlan,
    ) -> Result<RelPlan, LowerError> {
        use crate::ast::{AstPipeGrouping, AstPipeLimit};
        let mut order_by = block.order_by.map(BlockOrder::Written);
        let mut group_by = None;
        let mut window_clause = None;
        let mut select_as_qualifier = None;
        let projection = match &block.projection {
            None => BlockProjection::Star(ImpliedStar {
                node_id: self.synthetic_nodes.next(),
                span: block.select_span,
                modifier: StarModifier::None,
            }),
            Some(PipeProjection::Select(select)) => {
                window_clause = select.window.as_ref();
                select_as_qualifier = select.as_qualifier;
                group_by = match &select.group_by {
                    None => None,
                    Some(AstPipeGrouping::Keys { keys, span, .. }) => {
                        Some(BlockGrouping::Exprs { keys, span: *span })
                    }
                    Some(AstPipeGrouping::Shared {
                        group_by: written, ..
                    }) => Some(BlockGrouping::Written(written)),
                };
                BlockProjection::Items(&select.items)
            }
            Some(PipeProjection::Extend(extend)) => {
                window_clause = extend.window.as_ref();
                BlockProjection::Extend {
                    star: ImpliedStar {
                        node_id: self.synthetic_nodes.next(),
                        span: block.select_span,
                        modifier: StarModifier::None,
                    },
                    items: &extend.items,
                }
            }
            Some(PipeProjection::Star(modifier)) => BlockProjection::Star(ImpliedStar {
                node_id: self.synthetic_nodes.next(),
                span: block.select_span,
                modifier: *modifier,
            }),
            Some(PipeProjection::Aggregate(aggregate, span)) => {
                let keys = match &aggregate.grouping {
                    None => AggregateKeys::Items(&[]),
                    Some(AstPipeGrouping::Keys { keys, span, .. }) => {
                        group_by = Some(BlockGrouping::LeadingItems { keys, span: *span });
                        AggregateKeys::Items(keys)
                    }
                    Some(AstPipeGrouping::Shared {
                        group_by: written, ..
                    }) => {
                        group_by = Some(BlockGrouping::Written(written));
                        AggregateKeys::Grouping
                    }
                };
                let sorts = aggregate_sorts(aggregate);
                if !sorts.is_empty() {
                    order_by = Some(BlockOrder::Items { sorts, span: *span });
                }
                BlockProjection::Aggregate {
                    keys,
                    items: &aggregate.items,
                }
            }
        };
        let (limit, offset) = match block.limit {
            Some(AstPipeLimit::Limit { count, offset, .. }) => (
                Some(count.as_ref()),
                offset.as_ref().map(|offset| offset.skip.as_ref()),
            ),
            Some(AstPipeLimit::Offset(offset)) => (None, Some(offset.skip.as_ref())),
            None => (None, None),
        };
        let select = SelectBlock {
            written: None,
            select_as_qualifier,
            node_id,
            span: block.span,
            select_span: block.select_span,
            projection,
            distinct: match block.distinct {
                true => BlockDistinct::Rows,
                false => BlockDistinct::All,
            },
            top: None,
            where_clause: block.where_clause,
            where_reads_aliases: false,
            group_by,
            having: None,
            qualify: None,
            window_clause,
            connect_by: None,
            order_by,
            limit,
            offset,
            limit_keyword_span: block.limit.map(pipe_limit_keyword),
            offset_keyword_span: None,
            fetch_clause_span: None,
            fetch_with_ties_span: None,
        };
        self.finish_select_body(&select, from_plan)
    }
}
