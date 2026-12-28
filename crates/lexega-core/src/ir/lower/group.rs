// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GROUP BY`: keys, grouping sets, `ROLLUP`, `CUBE`, ordinals and aliases.

use super::*;
use crate::ast::{
    AstColumnRef, AstExpr, AstGroupBy, AstGroupByQuantifierKind, AstGroupByVariant,
    AstGroupElement, AstGroupElementKind, AstGroupItem, AstLiteral, AstWritten,
};
use crate::context::node_metadata::IdentKey;
use crate::error::ExpectInvariant;
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::dynamic_sql::unparenthesized;
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::plan::{GroupKey, GroupingSpec, ProjectExpr, ProjectItem};
use crate::ir::scalar::ScalarExpr;
use crate::ir::slice_span;
use crate::ir::strict::{GroupByOrdinalCategory, OpaqueReason};
use crate::lexer::Span;
use std::collections::{BTreeSet, HashMap};

/// The grouping sets `element` of a GROUP BY list denotes; `None` on
/// overflow.
pub(super) fn group_element_sets(element: &crate::ast::AstGroupElementKind) -> Option<u64> {
    use crate::ast::AstGroupElementKind as E;
    match element {
        E::Expr(_) | E::EmptySet => Some(1),
        E::Rollup { items, .. } => u64::try_from(items.len()).ok()?.checked_add(1),
        E::Cube { items, .. } => 2u64.checked_pow(u32::try_from(items.len()).ok()?),
        E::GroupingSets { sets, .. } => u64::try_from(sets.len()).ok(),
    }
}

impl<'src> LowerCtx<'src> {
    // ── GROUP BY ────────────────────────────────────────────────────────

    /// The grouping of a pipe `AGGREGATE` whose keys, `keys`, are its first
    /// select items, each lowered at the index `starts` holds for it: each
    /// taken by position, as a `GROUP BY` ordinal takes a select item.
    pub(super) fn group_by_leading_items(
        &mut self,
        keys: &[crate::ast::AstPipeAggregateItem],
        starts: &[usize],
        repeated: &mut RepeatedKeys<'_>,
    ) -> Result<GroupingSpec, LowerError> {
        repeated.shares_keys = true;
        let mut grouped = Vec::with_capacity(keys.len());
        for (key, &position) in keys.iter().zip(starts) {
            let named = self.repeat_select_item(repeated, position, key.expr.span())?;
            grouped.extend(named.and_then(GroupItem::into_key));
        }
        Ok(GroupingSpec::Standard(grouped))
    }

    /// An item per key of `grouping`, in order, reading the key's output:
    /// what a pipe `AGGREGATE` returns first for a grouping whose keys it
    /// writes as no items.
    pub(super) fn items_of_keys(&mut self, grouping: &GroupingSpec) -> Vec<ProjectItem> {
        let keys: &[GroupKey] = match grouping {
            GroupingSpec::None => &[],
            GroupingSpec::Standard(keys)
            | GroupingSpec::Cube(keys)
            | GroupingSpec::Rollup(keys)
            | GroupingSpec::All { keys, .. } => keys,
            GroupingSpec::GroupingSets(sets) => &sets.keys,
        };
        let mut items = Vec::with_capacity(keys.len());
        for key in keys {
            let display = self
                .allocator
                .bindings()
                .get(key.output)
                .map(|binding| binding.display_name.clone())
                .unwrap_or_default();
            let node = self.synthetic_nodes.next();
            let output = self.alloc_computed_col(node, key.span, display);
            items.push(ProjectItem::Expr(ProjectExpr {
                output,
                expr: ScalarExpr::Column {
                    column: key.output,
                    span: key.span,
                },
                alias: None,
                alias_span: None,
                span: key.span,
                generated: Vec::new(),
            }));
        }
        items
    }

    /// Lower `GROUP BY`. A select item a key names by position, alias or
    /// `ALL` gives its expression to that key and reads the key's output.
    pub(super) fn lower_grouping_spec(
        &mut self,
        gb: &AstGroupBy,
        repeated: &mut RepeatedKeys<'_>,
    ) -> Result<GroupingSpec, LowerError> {
        match &gb.variant {
            AstGroupByVariant::Standard(items) => {
                // MySQL `WITH ROLLUP` / legacy T-SQL `WITH CUBE` are the
                // suffix spellings of `GROUP BY ROLLUP(...)` / `CUBE(...)`.
                match gb.with_modifier {
                    Some(crate::ast::AstGroupByWithModifier::Rollup) => {
                        self.lower_rollup_or_cube(items, repeated, Lattice::Rollup)
                    }
                    Some(crate::ast::AstGroupByWithModifier::Cube) => {
                        self.lower_rollup_or_cube(items, repeated, Lattice::Cube)
                    }
                    None => {
                        repeated.shares_keys = true;
                        let named = self.lower_group_items(items, repeated)?;
                        let keys = named.into_iter().filter_map(GroupItem::into_key);
                        Ok(GroupingSpec::Standard(keys.collect()))
                    }
                }
            }
            AstGroupByVariant::All => {
                // `GROUP BY ALL` = "group by every non-aggregate
                // projection item." The aggregate collection frame is
                // still open here, so a projection item is non-aggregate
                // iff its lowered `ScalarExpr` references no
                // already-collected aggregate's output `ColumnId`, and no
                // output of an earlier item that does: a SELECT alias of
                // an aggregate is an aggregate. Aliases name earlier
                // items only, so one pass in item order decides each item
                // before any key is made.
                let mut aggregate_reads: HashMap<ColumnId, ()> = self
                    .innermost_agg_sink()
                    .expect_invariant("lower_grouping called inside aggregate frame")
                    .iter()
                    .map(|call| (call.output, ()))
                    .collect();
                // A window call over an aggregate (`LAG(COUNT(*)) OVER …`)
                // is aggregate-producing too; windows nest no windows.
                let over_aggregates: Vec<ColumnId> = self
                    .innermost_window_sink()
                    .expect_invariant("lower_grouping called inside window frame")
                    .iter()
                    .filter(|call| window_reads_any_column(call, &aggregate_reads))
                    .map(|call| call.output)
                    .collect();
                aggregate_reads.extend(over_aggregates.into_iter().map(|output| (output, ())));
                let mut keyed = Vec::with_capacity(repeated.items.len());
                // A star's columns are keys. The ones it lists are items
                // of their own; the ones it leaves out are keys the list
                // cannot hold.
                let (_, rest) = crate::ir::schema::positioned_items(repeated.items);
                let complete = !rest.is_open();
                for (position, item) in repeated.items.iter().enumerate() {
                    let e = match item {
                        ProjectItem::Expr(e) => e,
                        ProjectItem::Star(_) => continue,
                    };
                    if expr_refs_any_column(&e.expr, &aggregate_reads) {
                        aggregate_reads.insert(e.output, ());
                    } else {
                        keyed.push((position, e.span));
                    }
                }
                repeated.shares_keys = true;
                let mut keys = Vec::new();
                for (position, span) in keyed {
                    let named = self.repeat_select_item(repeated, position, span)?;
                    keys.extend(named.and_then(GroupItem::into_key));
                }
                Ok(GroupingSpec::All { keys, complete })
            }
            AstGroupByVariant::Elements(elements) => {
                // `GROUP BY DISTINCT`: each grouping set once.
                let distinct = match gb.quantifier.map(|quantifier| quantifier.kind) {
                    Some(AstGroupByQuantifierKind::Distinct) => true,
                    Some(AstGroupByQuantifierKind::All) | None => false,
                };
                self.lower_group_elements(elements, repeated, distinct)
            }
            AstGroupByVariant::JinjaPlaceholder(span) => Err(LowerError::opaque(
                *span,
                OpaqueReason::UnresolvedJinja { macro_name: None },
            )),
        }
    }

    pub(super) fn lower_group_items(
        &mut self,
        items: &[AstGroupItem],
        repeated: &mut RepeatedKeys<'_>,
    ) -> Result<Vec<GroupItem>, LowerError> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.extend(self.lower_group_element(&item.expr, repeated)?);
        }
        Ok(out)
    }

    /// What one element of a key list names: a key, or each element of a list
    /// `(a, b)` whose parentheses the grammar drops.
    fn lower_group_element(
        &mut self,
        element: &AstExpr,
        repeated: &mut RepeatedKeys<'_>,
    ) -> Result<Vec<GroupItem>, LowerError> {
        let listed = match crate::ir::normalize::dialect_in_force().drops_key_parentheses() {
            true => unparenthesized(element).list_elements(),
            false => None,
        };
        let Some(listed) = listed else {
            return Ok(vec![self.lower_group_item(element, repeated)?]);
        };
        let mut out = Vec::with_capacity(listed.len());
        for element in listed {
            out.extend(self.lower_group_element(element, repeated)?);
        }
        Ok(out)
    }

    /// The key columns the items of one list name, each added to
    /// `columns` unless the clause already has it.
    pub(super) fn lower_key_slots(
        &mut self,
        items: &[AstGroupItem],
        repeated: &mut RepeatedKeys<'_>,
        columns: &mut KeyColumns,
    ) -> Result<Vec<KeySlot>, LowerError> {
        Ok(self.lower_key_elements(items, repeated, columns)?.concat())
    }

    /// As [`Self::lower_key_slots`], by element of the list.
    fn lower_key_elements(
        &mut self,
        items: &[AstGroupItem],
        repeated: &mut RepeatedKeys<'_>,
        columns: &mut KeyColumns,
    ) -> Result<Vec<Vec<KeySlot>>, LowerError> {
        let mut elements = Vec::with_capacity(items.len());
        for item in items {
            let named = self.lower_group_element(&item.expr, repeated)?;
            elements.push(
                named
                    .into_iter()
                    .filter_map(|key| columns.add(key))
                    .collect(),
            );
        }
        Ok(elements)
    }

    /// A lone `ROLLUP` or `CUBE` over `items`. A list that names one
    /// select item twice, an alias of an item beside the item, or an element
    /// of several keys, is written out as its sets: each key is held once.
    pub(super) fn lower_rollup_or_cube(
        &mut self,
        items: &[AstGroupItem],
        repeated: &mut RepeatedKeys<'_>,
        lattice: Lattice,
    ) -> Result<GroupingSpec, LowerError> {
        let mut named = Vec::with_capacity(items.len());
        for item in items {
            named.push(self.lower_group_element(&item.expr, repeated)?);
        }
        let one_key = |element: &Vec<GroupItem>| match element.as_slice() {
            [only] => only.is_key(),
            [] | [_, _, ..] => false,
        };
        if named.iter().all(one_key) {
            let keys = named.into_iter().flatten();
            let keys = keys.filter_map(GroupItem::into_key).collect();
            return Ok(match lattice {
                Lattice::Rollup => GroupingSpec::Rollup(keys),
                Lattice::Cube => GroupingSpec::Cube(keys),
            });
        }
        let mut columns = KeyColumns::default();
        let slots = named
            .into_iter()
            .map(|element| {
                element
                    .into_iter()
                    .filter_map(|key| columns.add(key))
                    .collect()
            })
            .collect();
        let element = match lattice {
            Lattice::Rollup => ElementSets::Rollup(slots),
            Lattice::Cube => ElementSets::Cube(slots),
        };
        Ok(GroupingSpec::GroupingSets(columns.into_sets(&[element])))
    }

    /// What a `GROUP BY` item names: a select item by position or alias,
    /// else the key its expression is.
    pub(super) fn lower_group_item(
        &mut self,
        key: &AstExpr,
        repeated: &mut RepeatedKeys<'_>,
    ) -> Result<GroupItem, LowerError> {
        // Ordinal GROUP BY (`GROUP BY 1`) resolves
        // against the projection.
        let written = written_key(key);
        if let Some((position, span)) =
            self.resolve_group_by_ordinal(&written, &repeated.ordinals)?
        {
            if let Some(named) = self.repeat_select_item(repeated, position, span)? {
                self.statement_facts.positions.push(span);
                return Ok(named);
            }
        }
        // Alias GROUP BY (`GROUP BY alias`) resolves
        // against projection aliases when the identifier does not
        // match a table column. This differs per dialect in
        // ambiguous cases; we follow the "projection-alias first,
        // then input-column" rule (PostgreSQL / MySQL / Snowflake).
        let aliases = match written {
            WrittenKey::Name(name) => {
                if let Some(position) = self.resolve_group_by_alias(name, repeated) {
                    let named = self.repeat_select_item(repeated, position, key.span())?;
                    if let Some(named) = named {
                        return Ok(named);
                    }
                }
                // A bare name that is no alias here is the column that
                // shadows the alias, as it is in `WHERE`: the aliases are
                // passed for that.
                Some(repeated.aliases)
            }
            WrittenKey::Position(_) | WrittenKey::Other => None,
        };
        let mut expr = self.lower_expr_no_aggs(key, aliases)?;
        // Re-use the underlying column id when the key is a bare
        // column reference; otherwise materialize a fresh output
        // id for the computed key.
        let output = if let ScalarExpr::Column { column, .. } = &expr {
            *column
        } else {
            // Where each key is grouped on its own, an expression an
            // earlier key holds is that key's column named again: a
            // second column would be NULL where the first is grouped.
            if !repeated.shares_keys {
                if let Some(output) = repeated.key_exprs.key_of(&mut expr, &self.partly_held) {
                    return Ok(GroupItem::Again(output));
                }
            }
            let display_name = slice_span(self.source, key.span())
                .unwrap_or("")
                .to_string();
            let output = self.alloc_synthetic(key.span(), ColumnName::Written(display_name));
            self.allocator.name_text_at(output, key.span());
            output
        };
        repeated.key_exprs.add(&mut expr, output, &self.partly_held);
        Ok(GroupItem::Key(GroupKey {
            expr,
            output,
            span: key.span(),
            written_again: Vec::new(),
        }))
    }

    /// Lower a grouping-element list (`AstGroupByVariant::Elements`).
    pub(super) fn lower_group_elements(
        &mut self,
        elements: &[AstGroupElement],
        repeated: &mut RepeatedKeys<'_>,
        distinct: bool,
    ) -> Result<GroupingSpec, LowerError> {
        // A lone `ROLLUP` or `CUBE` keeps its dedicated spec.
        if let [only] = elements {
            match &only.kind {
                AstGroupElementKind::Cube { items, .. } => {
                    return self.lower_rollup_or_cube(items, repeated, Lattice::Cube);
                }
                AstGroupElementKind::Rollup { items, .. } => {
                    return self.lower_rollup_or_cube(items, repeated, Lattice::Rollup);
                }
                AstGroupElementKind::GroupingSets { .. }
                | AstGroupElementKind::Expr(_)
                | AstGroupElementKind::EmptySet => {}
            }
        }

        // A comma-separated grouping-element list denotes the cross
        // product of each element's grouping sets (SQL:2008). Each item
        // is lowered once, in the order written; the sets name the key
        // columns by index.
        let mut columns = KeyColumns::default();
        let mut written = Vec::with_capacity(elements.len());
        for element in elements {
            written.push(match &element.kind {
                AstGroupElementKind::Expr(item) => {
                    let set =
                        self.lower_key_slots(std::slice::from_ref(item), repeated, &mut columns)?;
                    ElementSets::Sets(vec![set])
                }
                AstGroupElementKind::Rollup { items, .. } => {
                    ElementSets::Rollup(self.lower_key_elements(items, repeated, &mut columns)?)
                }
                AstGroupElementKind::Cube { items, .. } => {
                    ElementSets::Cube(self.lower_key_elements(items, repeated, &mut columns)?)
                }
                AstGroupElementKind::GroupingSets { sets, .. } => {
                    let mut lowered = Vec::with_capacity(sets.len());
                    for set in sets {
                        lowered.push(self.lower_key_slots(&set.items, repeated, &mut columns)?);
                    }
                    ElementSets::Sets(lowered)
                }
                // The one set of no key.
                AstGroupElementKind::EmptySet => ElementSets::Sets(vec![Vec::new()]),
            });
        }
        let mut sets = columns.into_sets(&written);
        if distinct {
            let mut seen = BTreeSet::new();
            sets.sets.retain(|set| {
                let (mut keys, mut repeats) = (set.keys.clone(), set.repeats.clone());
                keys.sort_unstable();
                repeats.sort_unstable();
                seen.insert((keys, repeats))
            });
        }
        Ok(GroupingSpec::GroupingSets(sets))
    }

    /// Resolve `GROUP BY <integer literal>` against the projection
    /// ([`Self::group_by_ordinal`]). Returns the position of the
    /// expression item named and the key's span; `Ok(None)` when the
    /// expression is not an ordinal or names no item `ordinals` counts
    /// to; `Err` when it is non-integer.
    pub(super) fn resolve_group_by_ordinal(
        &self,
        key: &WrittenKey<'_>,
        ordinals: &Ordinals,
    ) -> Result<Option<(usize, Span)>, LowerError> {
        // A position past the end of the list, or at or past a star
        // whose columns are not all items, names no item. The statement
        // keeps its plan: the caller lowers the position as a scalar,
        // which gives the key an opaque expression.
        Ok(self
            .group_by_ordinal(key)?
            .and_then(|(idx, span)| ordinals.item_at(idx).map(|item| (item, span))))
    }

    /// The read a block's `ORDER BY` key written as an integer alone makes:
    /// the select item at that position, counted as a `GROUP BY` position
    /// is. A column item with no alias reads its column, as a key naming
    /// it does; any other item, its output. `None` for any other key, and
    /// for a position the list cannot be counted to.
    pub(super) fn sort_key_position(
        &self,
        key: &AstExpr,
        items: &RepeatedKeys<'_>,
    ) -> Option<ScalarExpr> {
        let span = match written_key(key) {
            WrittenKey::Position(span) => span,
            WrittenKey::Name(_) | WrittenKey::Other => return None,
        };
        let raw = slice_span(self.source, span)?;
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let position: usize = raw.parse().ok()?;
        let item = items.items.get(items.ordinals.item_at(position)?)?;
        let ProjectItem::Expr(item) = item else {
            return None;
        };
        let column = if let (ScalarExpr::Column { column, .. }, None) = (&item.expr, &item.alias) {
            *column
        } else {
            item.output
        };
        Some(ScalarExpr::Column { column, span })
    }

    /// The position, counted from 1, a grouping key written as an integer
    /// alone names, and the key's span; a `$n`, bare or qualified, is a column
    /// of a FROM item by position and no ordinal. `Ok(None)` for any other
    /// key; `Err` when the integer is not one from 1.
    pub(super) fn group_by_ordinal(
        &self,
        key: &WrittenKey<'_>,
    ) -> Result<Option<(usize, Span)>, LowerError> {
        let full_span = match key {
            WrittenKey::Position(span) => *span,
            WrittenKey::Name(_) | WrittenKey::Other => return Ok(None),
        };
        let raw = slice_span(self.source, full_span).unwrap_or("");
        // Floating-point "ordinals" (`GROUP BY 1.5`) are nonsense;
        // surface as a typed error rather than Ok(None).
        if raw.contains('.') || raw.contains('e') || raw.contains('E') {
            return Err(LowerError::invalid(
                full_span,
                InvalidInputKind::GroupByOrdinal(GroupByOrdinalCategory::NonInteger),
            ));
        }
        let idx: usize = match raw.parse() {
            Ok(n) if n >= 1 => n,
            _ => {
                return Err(LowerError::invalid(
                    full_span,
                    InvalidInputKind::GroupByOrdinal(GroupByOrdinalCategory::NonInteger),
                ));
            }
        };
        Ok(Some((idx, full_span)))
    }

    /// Resolve `GROUP BY <alias>` against the block's aliases. A
    /// name is an "alias" only when it is not already bound as an
    /// input column (to avoid masking table columns). Returns the
    /// position of the item the alias names, or `None` when the
    /// identifier does not match any alias — the caller then
    /// falls through to plain column-reference lowering.
    pub(super) fn resolve_group_by_alias(
        &self,
        column_ref: &AstColumnRef,
        select_items: &RepeatedKeys<'_>,
    ) -> Option<usize> {
        // Qualified names (`t.a`) cannot refer to a projection alias —
        // aliases are unqualified identifiers.
        if column_ref.qualifier.is_some() {
            return None;
        }
        let key = self.column_at(column_ref.name.span);
        // Projection-alias-first rule: if the identifier matches an
        // input-column binding already, that binding wins (plain
        // lowering handles it). This matches Snowflake/PG: columns
        // shadow aliases at GROUP BY unless the column doesn't exist.
        if self.bindings.contains_key(&key)
            || self
                .registered_column(&key, &self.from_source_order)
                .is_some()
        {
            return None;
        }
        let output = select_items.aliases.by_name.get(&key)?;
        select_items.positions.get(output).copied()
    }

    /// The column one of `sources`, the sources of a block, has
    /// registered under an unqualified `name`, which shadows a select
    /// alias of the name: the column of the source the name resolves to
    /// or, where the name resolves to no one source, of the only one of
    /// them that has registered one.
    pub(super) fn registered_column(
        &self,
        name: &IdentKey,
        sources: &[crate::ast::NodeId],
    ) -> Option<ColumnId> {
        match self.unqualified_source(name, sources) {
            UnqualifiedColumnResolution::Unique(source)
            | UnqualifiedColumnResolution::Only(source) => self.columns.get_named(source, name),
            UnqualifiedColumnResolution::None => {
                let mut registered = sources
                    .iter()
                    .filter_map(|source| self.columns.get_named(*source, name));
                match (registered.next(), registered.next()) {
                    (Some(column), None) => Some(column),
                    (None, _) | (Some(_), Some(_)) => None,
                }
            }
            UnqualifiedColumnResolution::Ambiguous | UnqualifiedColumnResolution::Absent => None,
        }
    }

    /// What naming the select item at `position` adds, for a `GROUP BY`
    /// key written at `span`. The first time an item is named, its
    /// expression moves into the key, with the SELECT aliases it reads
    /// expanded, under a fresh output id, and the item reads that output
    /// (see [`Self::hold_select_item`] for an expression an earlier key
    /// holds); an item that is a bare alias of it reads the same output. Where
    /// keys are shared, a later naming of the item or of such an alias
    /// adds nothing. Where each key is grouped on its own, the item named
    /// first has the key's output as its key column, a later naming of it
    /// names that column again, and another item of the chain named
    /// later gets a key column of its own over the one expression. `None`
    /// for a star item. `Err` when the expanded expression is too deep,
    /// or the statement's added nodes too many, to analyze.
    pub(super) fn repeat_select_item(
        &mut self,
        repeated: &mut RepeatedKeys<'_>,
        position: usize,
        span: Span,
    ) -> Result<Option<GroupItem>, LowerError> {
        let chain = repeated.alias_chain(position);
        let Some((&keyed, aliases)) = chain.split_last() else {
            return Ok(Some(GroupItem::Shared));
        };
        if let (false, Some(output)) = (repeated.shares_keys, repeated.key_column(position, keyed))
        {
            return Ok(Some(GroupItem::Again(output)));
        }
        let Some(of) = repeated.held.get(&keyed).map(|held| held.output) else {
            let Some(named) = self.hold_select_item(repeated, keyed, span)? else {
                return Ok(None);
            };
            for &alias in aliases {
                repeated.share(alias, keyed);
            }
            repeated.owners.insert(keyed, position);
            return Ok(Some(named));
        };
        if repeated.shares_keys {
            for &alias in aliases {
                repeated.share(alias, keyed);
            }
            return Ok(Some(GroupItem::Shared));
        }
        let Some(ProjectItem::Expr(item)) = repeated.items.get(position) else {
            return Ok(None);
        };
        let output = self.alloc_item_column(item);
        repeated.repeat(position, keyed, output);
        Ok(Some(GroupItem::Repeat { of, output, span }))
    }

    /// A fresh output for a column the select item `item` reads, under
    /// the item's name: a key column, or what the block's `Aggregate` or
    /// `Window` computes for the item before its calls.
    pub(super) fn alloc_item_column(&mut self, item: &ProjectExpr) -> ColumnId {
        let display_name = self
            .allocator
            .bindings()
            .get(item.output)
            .map(|b| b.display_name.clone())
            .unwrap_or_default();
        let output = self.alloc_synthetic(item.expr.span(), display_name);
        self.allocator.name_text_as(output, item.output);
        if let Some(alias) = item.alias.clone() {
            self.allocator.stamp_alias_if_computed(output, alias);
        }
        output
    }

    /// Move the expression of the select item at `position` into a key
    /// written at `span`, with the SELECT aliases it reads expanded; the
    /// item reads the key's output. A key whose expression is a bare
    /// column is that column, as a key written as one is; any other is a
    /// new one under a fresh output id, or, where each key is grouped on
    /// its own and an earlier key holds the same expression, that key's
    /// column named again. `None` for a star item.
    pub(super) fn hold_select_item(
        &mut self,
        repeated: &mut RepeatedKeys<'_>,
        position: usize,
        span: Span,
    ) -> Result<Option<GroupItem>, LowerError> {
        let Some(ProjectItem::Expr(item)) = repeated.items.get(position) else {
            return Ok(None);
        };
        // An item that reads an alias is written out on a copy: the walk
        // reads the list the item is in.
        let mut written_out = if repeated.reads_an_item(&item.expr) {
            let mut expr = item.expr.clone();
            let added = repeated
                .expand_aliases(&mut expr, self.alias_expansion_nodes)
                .map_err(|reason| LowerError::opaque(span, reason))?;
            self.alias_expansion_nodes += added;
            Some(expr)
        } else {
            None
        };
        let RepeatedKeys {
            items,
            key_exprs,
            shares_keys,
            ..
        } = &mut *repeated;
        let Some(ProjectItem::Expr(item)) = items.get_mut(position) else {
            return Ok(None);
        };
        let held = written_out.as_ref().unwrap_or(&item.expr);
        let bare = if let ScalarExpr::Column { column, .. } = held {
            Some(*column)
        } else {
            None
        };
        let earlier = match (bare, *shares_keys) {
            (Some(_), _) | (None, true) => None,
            (None, false) => {
                let expr = written_out.as_mut().unwrap_or(&mut item.expr);
                key_exprs.key_of(expr, &self.partly_held)
            }
        };
        let output = match (earlier, bare) {
            (Some(output), _) | (None, Some(output)) => output,
            (None, None) => {
                let output = self.alloc_item_column(item);
                let expr = written_out.as_mut().unwrap_or(&mut item.expr);
                key_exprs.add(expr, output, &self.partly_held);
                output
            }
        };
        // The item reads the key, which takes the item's expression.
        let read = ScalarExpr::Column {
            column: output,
            span: item.expr.span(),
        };
        let own = std::mem::replace(&mut item.expr, read);
        let expr = written_out.unwrap_or(own);
        let key = GroupKey {
            expr,
            output,
            span,
            written_again: Vec::new(),
        };
        Ok(Some(match earlier {
            Some(_) => {
                repeated.held.insert(position, key);
                GroupItem::Again(output)
            }
            None => {
                repeated.held.insert(position, key.clone());
                GroupItem::Key(key)
            }
        }))
    }
}

/// What `key`, a key of `GROUP BY` or `ORDER BY`, is written as. A name in
/// parentheses is one alone; a number is where the grammar drops them.
pub(super) fn written_key(key: &AstExpr) -> WrittenKey<'_> {
    let inner = unparenthesized(key);
    if let Some(position) = inner.select_position() {
        return WrittenKey::Position(position);
    }
    let alone = std::ptr::eq(inner, key)
        || crate::ir::normalize::dialect_in_force().drops_key_parentheses();
    match inner.written() {
        Some(AstWritten::Name(name)) => WrittenKey::Name(name),
        Some(AstWritten::Literal(AstLiteral::Number { span })) if alone => {
            WrittenKey::Position(*span)
        }
        Some(AstWritten::Literal(_) | AstWritten::Variable) | None => WrittenKey::Other,
    }
}
