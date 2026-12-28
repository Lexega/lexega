// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Joins: their conditions, `NATURAL` and `USING` columns, and outer joins'
//! placement.

use super::*;
use crate::ast::{AstJoin, AstJoinConstraint, AstJoinKind};
use crate::context::node_metadata::IdentKey;
use crate::dialect::UsingColumnOrder;
use crate::error::ExpectInvariant;
use crate::ir::column::ColumnId;
use crate::ir::column_registry::ColumnRegistry;
use crate::ir::plan::{JoinKind, JoinMerges, RelPlan, UsingColumn};
use crate::ir::scalar::ScalarExpr;
use crate::lexer::Span;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// `predicate`, a WHERE, and `from`, its FROM, with each conjunct that
/// reads a column written with `(+)` (`marks`) moved into the comma join of
/// that column's table: a LEFT join ON those conjuncts, the table joined
/// after the tables they read. A comma-joined FROM is a cross product, so
/// its items commute. A conjunct whose `(+)` columns are of more than one
/// table, or whose table cannot follow the tables it reads, stays in the
/// WHERE.
pub(super) fn place_outer_joins(
    predicate: Option<ScalarExpr>,
    from: RelPlan,
    marks: &[(ColumnId, Span)],
    registry: &ColumnRegistry,
) -> (Option<ScalarExpr>, RelPlan) {
    let predicate = match predicate {
        Some(predicate) if !marks.is_empty() => predicate,
        unmarked => return (unmarked, from),
    };
    // The comma list's items, first to last, each with the join that
    // brings it in.
    struct Item {
        plan: RelPlan,
        join: Option<(crate::ast::NodeId, Span, Vec<crate::ir::plan::Hint>)>,
    }
    let mut items: Vec<Item> = Vec::new();
    let mut node = from;
    let first = loop {
        match node {
            RelPlan::Join {
                left,
                right,
                kind: JoinKind::Cross,
                on: None,
                origin: crate::ir::JoinOrigin::Comma,
                node_id,
                clause_span,
                hints,
                ..
            } => {
                items.push(Item {
                    plan: *right,
                    join: Some((node_id, clause_span, hints)),
                });
                node = *left;
            }
            other => break other,
        }
    };
    items.push(Item {
        plan: first,
        join: None,
    });
    items.reverse();
    // Each item's columns: its output, and every column of a source in it.
    let columns: Vec<HashMap<ColumnId, ()>> = items
        .iter()
        .map(|item| {
            let mut owned: HashMap<ColumnId, ()> = item
                .plan
                .output_schema()
                .into_iter()
                .map(|c| (c, ()))
                .collect();
            for source in crate::ir::correlation::source_nodes(&item.plan) {
                owned.extend(registry.columns_of(source).map(|(_, id)| (id, ())));
            }
            owned
        })
        .collect();
    let item_of = |column: ColumnId| columns.iter().position(|cols| cols.contains_key(&column));

    let mut atoms = Vec::new();
    collect_atoms(predicate, &HashSet::new(), &mut atoms, &mut Vec::new());
    // Per inner item: its conditions, and the items they read besides it.
    let mut inner: BTreeMap<usize, (Vec<ScalarExpr>, BTreeSet<usize>)> = BTreeMap::new();
    let mut kept = Vec::new();
    for atom in atoms {
        let at = atom.span();
        let marked: BTreeSet<Option<usize>> = marks
            .iter()
            .filter(|(_, marker)| at.start <= marker.start && marker.end <= at.end)
            .map(|(column, _)| item_of(*column))
            .collect();
        let target = match marked.into_iter().collect::<Vec<_>>().as_slice() {
            [Some(target)] => *target,
            [] | [_] | [_, _, ..] => {
                kept.push(atom);
                continue;
            }
        };
        let reads: BTreeSet<usize> = (0..items.len())
            .filter(|&i| i != target && expr_refs_any_column(&atom, &columns[i]))
            .collect();
        let entry = inner.entry(target).or_default();
        entry.0.push(atom);
        entry.1.extend(reads);
    }
    // Written order, each inner item put off until the items its
    // conditions read are joined.
    let mut order: Vec<usize> = Vec::new();
    let mut waiting: Vec<usize> = Vec::new();
    for i in 0..items.len() {
        match inner.get(&i) {
            Some((_, reads)) if !reads.iter().all(|r| order.contains(r)) => waiting.push(i),
            Some(_) | None => order.push(i),
        }
        while let Some(ready) = waiting.iter().position(|w| {
            inner
                .get(w)
                .is_some_and(|(_, reads)| reads.iter().all(|r| order.contains(r)))
        }) {
            order.push(waiting.remove(ready));
        }
    }
    // An item no order lets follow what it reads keeps its conditions in
    // the WHERE.
    for w in waiting {
        if let Some((conditions, _)) = inner.remove(&w) {
            kept.extend(conditions);
        }
        order.push(w);
    }
    if let Some((conditions, _)) = order.first().and_then(|first| inner.remove(first)) {
        kept.extend(conditions);
    }
    let mut slots: Vec<Option<Item>> = items.into_iter().map(Some).collect();
    let mut joined = order
        .into_iter()
        .filter_map(|i| slots[i].take().map(|item| (i, item)));
    let (_, head) = joined
        .next()
        .expect_invariant("a FROM list holds its first item");
    let mut plan = head.plan;
    for (i, item) in joined {
        let (node_id, clause_span, hints) = item
            .join
            .unwrap_or_else(|| (item.plan.node_id(), item.plan.span(), Vec::new()));
        let (kind, on) = match inner.remove(&i) {
            Some((conditions, _)) => (JoinKind::LeftOuter, and_chain(conditions)),
            None => (JoinKind::Cross, None),
        };
        let span = merge_spans(plan.span(), item.plan.span());
        plan = RelPlan::Join {
            left: Box::new(plan),
            right: Box::new(item.plan),
            kind,
            on,
            match_condition: None,
            using: Vec::new(),
            merges: JoinMerges::none(),
            natural: false,
            directed: false,
            lateral: false,
            origin: crate::ir::JoinOrigin::Comma,
            node_id,
            span,
            clause_span,
            hints,
            written: None,
        };
    }
    (and_chain(kept), plan)
}

impl<'src> LowerCtx<'src> {
    /// Lower one element of a join chain: `join` onto `left`, whose scope
    /// entries and sources begin at `left_start`.
    ///
    /// `base_lateral` reflects a `LATERAL` keyword on the *left-most*
    /// table reference of this FROM item. The per-join `lateral_keyword_span`
    /// always wins when present. `then_earlier` says the join's condition
    /// reads the sources written before `left_start` after the join's own.
    pub(super) fn lower_join(
        &mut self,
        left: RelPlan,
        left_start: ScopeMark,
        join: &AstJoin,
        base_lateral: bool,
        then_earlier: bool,
    ) -> Result<RelPlan, LowerError> {
        let (mut kind, natural) = match join.kind {
            AstJoinKind::Inner => (JoinKind::Inner, false),
            AstJoinKind::LeftOuter => (JoinKind::LeftOuter, false),
            AstJoinKind::RightOuter => (JoinKind::RightOuter, false),
            AstJoinKind::FullOuter => (JoinKind::FullOuter, false),
            AstJoinKind::Cross => (JoinKind::Cross, false),
            AstJoinKind::NaturalInner => (JoinKind::Inner, true),
            AstJoinKind::NaturalLeftOuter => (JoinKind::LeftOuter, true),
            AstJoinKind::NaturalRightOuter => (JoinKind::RightOuter, true),
            AstJoinKind::NaturalFullOuter => (JoinKind::FullOuter, true),
            AstJoinKind::Asof => (JoinKind::Asof, false),
            AstJoinKind::LeftSemi => (JoinKind::LeftSemi, false),
            AstJoinKind::LeftAnti => (JoinKind::LeftAnti, false),
        };

        // `CROSS APPLY`, and a `CROSS JOIN` written with a condition
        // (MySQL's `CROSS JOIN … ON`), keep the rows the condition matches.
        let conditioned = match &join.constraint {
            AstJoinConstraint::On(_) | AstJoinConstraint::Using(_) => true,
            AstJoinConstraint::None => false,
        };
        if (join.apply_keyword_span.is_some() || conditioned) && matches!(kind, JoinKind::Cross) {
            kind = JoinKind::Inner;
        }

        let lateral = base_lateral
            || join.lateral_keyword_span.is_some()
            || join.apply_keyword_span.is_some();
        if join.lateral_keyword_span.is_some() {
            self.lateral_join_rights.insert(join.node_id);
        }
        // The plan holds no nearest-neighbour join: which right rows each
        // left row keeps is not read.
        if join.nearest.is_some() {
            self.partly_held.insert(join.span);
        }
        if join.apply_keyword_span.is_some() {
            self.apply_join_rights.insert(join.node_id);
        }
        let right_start = ScopeMark {
            entries: self.from_scope.len(),
            sources: self.from_source_order.len(),
        };
        let right_plan = self.lower_table_ref_with_joins(
            &join.right,
            // The right-hand side of a join is a fresh AstTableRef with
            // no surrounding FromItem; reuse the join's node_id so the
            // Scan carries a stable identity.
            join.node_id,
            lateral,
            ChainSide::JoinRight,
        )?;

        // `lower_table_ref_with_joins` has already appended the right
        // side's scope entries (its base source's entries during its
        // own call; inner joins handled by the recursive structure).
        // Combined with the caller having appended the left side's
        // scope, `from_scope` now exposes every column either side of
        // this join can legally reference, so the ON-clause column
        // refs lowered below resolve to the source-owned ColumnId via
        // [`Self::resolve_from_scope`] — preserving the bridge chain
        // that cross-scope contradiction detection follows.

        let left_side = JoinSide {
            plan: &left,
            entries: left_start.entries..right_start.entries,
            sources: left_start.sources..right_start.sources,
        };
        let right_side = JoinSide {
            plan: &right_plan,
            entries: right_start.entries..self.from_scope.len(),
            sources: right_start.sources..self.from_source_order.len(),
        };
        let first = self.from_source_order.get(left_start.sources).copied();
        let extent = (left_start.sources, self.from_source_order.len());
        // The columns the join merges. A join merges a name only where
        // each side has one column of it: a `USING` name a side has
        // several of stays in `using`, as written, and is not merged.
        let mut merging: Vec<UsingColumn> = Vec::new();
        let mut merges_known = true;
        let (on, mut using) = match &join.constraint {
            AstJoinConstraint::None => (None, Vec::new()),
            AstJoinConstraint::On(expr) => (
                Some(self.lower_join_condition(expr, left_start, then_earlier)?),
                Vec::new(),
            ),
            AstJoinConstraint::Using(using) => {
                // Each name is the column of each side, resolved in that
                // side's scope. Where the join merges them, an
                // unqualified reference to the name reads the merged
                // column from here on.
                let mut cols = Vec::with_capacity(using.columns.len());
                for ident in &using.columns {
                    let key = self.column_at(ident.span);
                    let left_column = self.resolve_join_side_column(&left_side, &key, ident.span);
                    let right_column = self.resolve_join_side_column(&right_side, &key, ident.span);
                    let column = UsingColumn {
                        merged: self.alloc_merged_col(
                            join.node_id,
                            kind,
                            ident.span,
                            &key,
                            left_column.column,
                            right_column.column,
                        ),
                        left: left_column.column,
                        right: right_column.column,
                    };
                    match left_column.several || right_column.several {
                        true => merges_known = false,
                        false => {
                            self.record_merge(key, column, extent);
                            merging.push(column);
                        }
                    }
                    cols.push(column);
                }
                // `USING (…) AS j`: `j` names the merged columns.
                if let Some(alias) = &using.alias {
                    let alias =
                        self.ident_at(alias.name.span, crate::dialect::NameKind::TableAlias);
                    for column in &cols {
                        self.push_scope_column(column.merged, Some(alias.clone()), None);
                    }
                }
                (None, cols)
            }
        };
        let match_condition = match join.match_condition.as_deref() {
            Some(mc) => Some(self.lower_join_condition(&mc.condition, left_start, then_earlier)?),
            None => None,
        };
        // A `NATURAL` join merges the columns both sides name, where
        // the plan knows every column of both, in the left side's order.
        // Whether the plan knows the order a bare star lists them in.
        let ordered;
        if natural && using.is_empty() {
            let NaturalMerge {
                columns: common,
                every,
                ordered: in_order,
            } = self.natural_common_columns(&left_side, &right_side, join.span);
            merges_known = every;
            ordered = in_order;
            for (key, left_column, right_column) in common {
                let column = UsingColumn {
                    merged: self.alloc_merged_col(
                        join.node_id,
                        kind,
                        join.span,
                        &key,
                        left_column,
                        right_column,
                    ),
                    left: left_column,
                    right: right_column,
                };
                self.record_merge(key, column, extent);
                merging.push(column);
                using.push(column);
            }
        } else {
            ordered = self.order_using_columns(&left_side, &mut merging);
        }
        // What a bare star over the join lists: the merged columns first.
        if let Some(first) = first {
            if !merges_known {
                self.unknown_merges.insert(first);
            }
            if !merging.is_empty() {
                self.merged_away.extend(
                    merging
                        .iter()
                        .flat_map(|column| [column.left, column.right]),
                );
                let joins = self.using_merges.entry(first).or_default();
                joins.retain(|merging| merging.node != join.node_id);
                joins.push(MergingJoin {
                    node: join.node_id,
                    columns: merging.iter().map(|column| column.merged).collect(),
                    ordered,
                });
            }
        }

        let merged = || merging.iter().map(|column| column.merged).collect();
        let merges = match (merges_known, ordered) {
            (true, true) => JoinMerges::Ordered(merged()),
            (true, false) => JoinMerges::Unordered(merged()),
            (false, _) => JoinMerges::Unknown,
        };
        let span = merge_spans(left.span(), join.span);
        let written = self.join_written(join)?;
        Ok(RelPlan::Join {
            left: Box::new(left),
            right: Box::new(right_plan),
            kind,
            on,
            match_condition,
            using,
            merges,
            natural,
            directed: join.directed_keyword_span.is_some(),
            written,
            lateral,
            origin: crate::ir::JoinOrigin::Keyword,
            node_id: join.node_id,
            span,
            clause_span: join.span,
            hints: Vec::new(),
        })
    }

    /// Records that the join whose sides range over `extent` of
    /// `from_source_order` merges `column` under `name`: an unqualified
    /// `name` is answered through the merged column from here on
    /// ([`Self::cached_name`]).
    pub(super) fn record_merge(
        &mut self,
        name: IdentKey,
        column: UsingColumn,
        extent: (usize, usize),
    ) {
        self.merge_extents.insert(column.merged, extent);
        self.remembered.remove(&name);
        self.bindings.insert(name, BoundName::Merged(column.merged));
    }

    /// The columns a `NATURAL` join of `left` and `right` merges: each
    /// name both sides are known to hold ([`Self::side_columns`]), in
    /// the left side's order, with the column of each side; whether they
    /// are every column the join merges; and whether the plan knows
    /// their order, where a bare star over the left side places each.
    /// They are not every column where the plan does not know every
    /// column of both sides: the names a source it cannot list shares
    /// with the other side are not given. Nor where a side has several
    /// columns of a name both hold ([`Self::side_name`]): that name is
    /// not merged, the others are. Nor where it does not know which
    /// columns a join on the left side merges.
    pub(super) fn natural_common_columns(
        &mut self,
        left: &JoinSide<'_>,
        right: &JoinSide<'_>,
        span: Span,
    ) -> NaturalMerge {
        let SideColumns {
            columns: left_columns,
            known: left_known,
        } = self.side_columns(left.sources.clone(), left.entries.clone());
        let SideColumns {
            columns: right_columns,
            known: right_known,
        } = self.side_columns(right.sources.clone(), right.entries.clone());
        // Each name both sides hold, with the column of each side and
        // whether a star over the left side places the left one.
        let mut common: Vec<(IdentKey, StarColumn, StarColumn, bool)> = Vec::new();
        let mut right_columns: Vec<Option<StarCandidate>> =
            right_columns.into_iter().map(Some).collect();
        for column in left_columns {
            let Some(name) = column.name else {
                continue;
            };
            if common.iter().any(|(held, _, _, _)| *held == name) {
                continue;
            }
            let other = right_columns
                .iter_mut()
                .find(|other| {
                    other
                        .as_ref()
                        .is_some_and(|other| other.name.as_ref() == Some(&name))
                })
                .and_then(Option::take);
            if let Some(other) = other {
                common.push((name, column.column, other.column, column.placed));
            }
        }
        // A name both sides list is written nowhere, so not quoted.
        let several = |side: &JoinSide<'_>, name: &IdentKey| match self.side_name(side, name, false)
        {
            SideName::Several => true,
            SideName::Column(_) | SideName::Of(_) | SideName::Unlisted | SideName::Absent => false,
        };
        let listed = common.len();
        common.retain(|(name, _, _, _)| !several(left, name) && !several(right, name));
        let sides_known = match (left_known, right_known) {
            (
                SideKnown::Every(Merges::Ordered | Merges::Unordered),
                SideKnown::Every(Merges::Ordered | Merges::Unordered | Merges::Unknown),
            ) => true,
            (SideKnown::Every(Merges::Ordered | Merges::Unordered), SideKnown::Merged)
            | (SideKnown::Every(Merges::Unknown) | SideKnown::Merged, _) => false,
        };
        let every = common.len() == listed && sides_known;
        // The merged columns take the left side's order.
        let ordered = common.iter().all(|(_, _, _, placed)| *placed);
        // The join reads a declared column it merges: it is registered
        // on its scan.
        let read = |column: StarColumn, ctx: &mut Self| match column {
            StarColumn::Listed(column) => column,
            StarColumn::Declared { table, name } => ctx.alloc_table_col(table, &name, span),
        };
        let columns = common
            .into_iter()
            .map(|(name, left, right, _)| {
                let left = read(left, self);
                (name, left, read(right, self))
            })
            .collect();
        NaturalMerge {
            columns,
            every,
            ordered,
        }
    }

    /// Puts `columns`, the columns a `USING` join merges, as written, in
    /// the order a bare star lists them: the order the dialect states, or
    /// as written where it states none. Returns whether the plan knows
    /// that order: for one column; for the written order where the
    /// dialect states it; for the left side's where the dialect states
    /// it, or states none and the written order is the left side's, where
    /// a bare star over the join's left side `left` places the left
    /// column of each.
    pub(super) fn order_using_columns(
        &self,
        left: &JoinSide<'_>,
        columns: &mut [UsingColumn],
    ) -> bool {
        if columns.len() < 2 {
            return true;
        }
        let lefts: Vec<ColumnId> = columns.iter().map(|column| column.left).collect();
        match self.meaning.using_column_order {
            UsingColumnOrder::ListedOrder => true,
            UsingColumnOrder::LeftTableOrder => match self.side_places(left, &lefts) {
                Some(places) => {
                    let mut placed: Vec<(usize, UsingColumn)> =
                        places.into_iter().zip(columns.iter().copied()).collect();
                    placed.sort_by_key(|(place, _)| *place);
                    for (slot, (_, column)) in columns.iter_mut().zip(placed) {
                        *slot = column;
                    }
                    true
                }
                None => false,
            },
            UsingColumnOrder::NotStated => self
                .side_places(left, &lefts)
                .is_some_and(|places| places.windows(2).all(|pair| pair[0] < pair[1])),
        }
    }

    /// Where each of `columns`, columns of the join side `side`, stands
    /// among the columns a bare star over the side lists, where the star
    /// places every one of them.
    pub(super) fn side_places(
        &self,
        side: &JoinSide<'_>,
        columns: &[ColumnId],
    ) -> Option<Vec<usize>> {
        let sources = &self.from_source_order[side.sources.clone()];
        let (listed, _) = self.side_star_columns(sources, side.entries.clone());
        let listed: Vec<StarCandidate> = listed.into_iter().filter(|c| !c.hidden).collect();
        columns
            .iter()
            .map(|column| {
                listed
                    .iter()
                    .enumerate()
                    .find(|(_, candidate)| self.star_candidate_column(candidate) == Some(*column))
                    .and_then(|(at, candidate)| candidate.placed.then_some(at))
            })
            .collect()
    }

    /// The columns a bare star over `sources`, sources of
    /// `from_source_order` with the scope entries `entries`, lists: the
    /// merged columns of each join among them first, the columns they
    /// stand for kept and hidden, each marked where the plan knows its
    /// position; and what the plan knows of those merges.
    pub(super) fn side_star_columns(
        &self,
        sources: &[crate::ast::NodeId],
        entries: std::ops::Range<usize>,
    ) -> (Vec<StarCandidate>, Merges) {
        let mut columns = self.source_columns(sources, self.from_scope[entries].iter());
        let merges = self.arrange_merged(sources, &mut columns);
        self.place_star_columns(sources, true, &mut columns);
        (columns, merges)
    }

    /// The columns the plan knows one side of a join to hold, `sources`
    /// of `from_source_order` with the scope entries `entries`, each
    /// marked where a bare star over the side places it. Every column,
    /// as a star over the side lists them: the merged columns of a join
    /// on the side once and first, without the columns they stand for;
    /// and what the plan knows of those merges. Where the plan does not
    /// know every column of the side (a source lists none or not all of
    /// its columns, or an operator over the sources defines one), the
    /// columns the side's joins merge: the side holds each once,
    /// whatever else its sources have. A side that is one table also
    /// holds once each column the catalog names for it, as a table has
    /// one column of a name.
    pub(super) fn side_columns(
        &self,
        sources: std::ops::Range<usize>,
        entries: std::ops::Range<usize>,
    ) -> SideColumns {
        let sources = &self.from_source_order[sources];
        let (mut columns, merges) = self.side_star_columns(sources, entries);
        // A source lists every column where each column read through it
        // is one it lists, and it lists one.
        let lists_every_column = |source: &crate::ast::NodeId| {
            let mut own = columns
                .iter()
                .filter(|column| column.place.source() == Some(*source))
                .peekable();
            own.peek().is_some() && own.all(|column| column.source == Some(*source))
        };
        let every_column_listed = sources.iter().all(lists_every_column)
            && columns.iter().all(|column| match column.place {
                StarPlace::Of(_) | StarPlace::Merged { .. } => column.name.is_some(),
                StarPlace::Unrecorded => false,
            });
        if !every_column_listed {
            let one_table = sources.len() == 1;
            columns.retain(|column| {
                !column.hidden
                    && match (column.place, &column.column) {
                        (StarPlace::Merged { .. }, _) => true,
                        (StarPlace::Of(_) | StarPlace::Unrecorded, StarColumn::Declared { .. }) => {
                            one_table
                        }
                        (StarPlace::Of(_) | StarPlace::Unrecorded, StarColumn::Listed(_)) => false,
                    }
            });
            return SideColumns {
                columns,
                known: SideKnown::Merged,
            };
        }
        columns.retain(|column| !column.hidden);
        SideColumns {
            columns,
            known: SideKnown::Every(merges),
        }
    }
}
