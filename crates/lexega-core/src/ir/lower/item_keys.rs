// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! How a select list's items are keyed and named: aliases, ordinals, grouping
//! keys and sets, the columns an operand reads, star replacements, alias
//! expansion and expression keys.

use super::*;
use crate::ast::{AstColumnRef, AstExpr};
use crate::context::node_metadata::IdentKey;
use crate::facts::expr::CastKind;
use crate::ir::catalog::FunctionCatalog;
use crate::ir::column::{BindingTable, ColumnId};
use crate::ir::plan::{
    AggregateCall, ComputedItem, GroupKey, GroupingSet, GroupingSets, GroupingSpec, ProjectExpr,
    ProjectItem, RelPlan, RepeatedGroupKey, ResolvedFunc, StarReplace, WindowCall,
};
use crate::ir::scalar::{
    BinOpKind, ComparisonOp, FieldStep, LikeKind, Lit, LogicalOp, NonValueArg, QuantifiedRhs,
    Quantifier, ScalarExpr, ScopeId, SqlType, UnaryOpKind,
};
use crate::ir::strict::OpaqueReason;
use crate::ir::visitor::{
    walk_scalar_expr_standalone, walk_scalar_expr_standalone_mut, ScalarExprMutator,
    ScalarExprVisitor,
};
use crate::lexer::Span;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

// ────────────────────────────────────────────────────────────────────────
// Lowering context
// ────────────────────────────────────────────────────────────────────────

/// A trailing `ORDER BY` / `LIMIT` / `OFFSET` / `FETCH` of a whole query,
/// as written ([`LowerCtx::wrap_query_tail`]).
pub(super) struct QueryTail<'a> {
    pub(super) order_by: Option<&'a crate::ast::AstOrderBy>,
    pub(super) limit: Option<&'a AstExpr>,
    pub(super) offset: Option<&'a AstExpr>,
    pub(super) fetch_clause_span: Option<Span>,
    /// `FETCH … WITH TIES`: the limit is no bound on the rows.
    pub(super) with_ties: bool,
}

/// SELECT-list alias scope for the currently-lowering SELECT block.
///
/// Built from `lower_projection`'s output items immediately after
/// projection lowering completes; threaded as `Option<&AliasMap>`
/// through `lower_expr` / `lower_column_ref` / the window-expression
/// family so that name resolution in WHERE / HAVING / QUALIFY /
/// ORDER BY can match SELECT-list aliases (Snowflake / BigQuery /
/// MySQL / ClickHouse extension).
///
/// Scope is bounded by the call stack of the SELECT body that owns
/// the map: each `lower_select_body` invocation builds its own
/// `AliasMap` locally, hands it to its clause lowerings, and lets
/// it drop on exit. Nested SELECTs in subqueries get their own
/// fresh map via their own invocation; correlated outer-column
/// references continue to flow through `outer_alias_frames` and
/// never see SELECT-list aliases.
#[derive(Default, Clone)]
pub(crate) struct AliasMap {
    /// Alias name → projection-output ColumnId. Lookup surface for
    /// `lower_column_ref`'s resolution path. Shared with the correlation
    /// frame of a block nested in a clause the map is passed to.
    pub(crate) by_name: Rc<HashMap<IdentKey, ColumnId>>,
    /// All projection-output ColumnIds that have an alias name.
    /// Used by the predicate classifier to decide whether a lowered
    /// WHERE / HAVING / QUALIFY atom references a SELECT-list alias
    /// and must therefore be lifted above `Project`.
    pub(crate) output_ids: HashSet<ColumnId>,
    /// Replaced column name → output of the item that holds a star's
    /// `REPLACE` expression under that name: no alias, but the output a
    /// sort key of the name reads.
    pub(super) replaced: HashMap<IdentKey, ColumnId>,
    /// The name each select item that is a column alone, with no alias,
    /// outputs → the column it reads; `None` where items that read
    /// different columns output the name. A sort key that is the name
    /// alone reads that column.
    pub(super) implicit: HashMap<IdentKey, Option<ColumnId>>,
    /// Which of an alias and a column of its name a bare name reads.
    pub(super) precedence: AliasPrecedence,
}

/// Which of a select alias and another column of its name a bare name
/// reads in the clause an [`AliasMap`] is passed to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum AliasPrecedence {
    /// `WHERE`, `GROUP BY`, `HAVING`, `QUALIFY` and a later select item:
    /// a column of the block's sources, then the alias.
    #[default]
    ColumnFirst,
    /// A sort key that is the name alone, in `ORDER BY` or `DISTINCT ON`,
    /// and any name in a set operation's `ORDER BY`: the output of that
    /// name.
    OutputFirst,
}

impl AliasMap {
    /// Build an alias map from `lower_projection`'s output items.
    /// First-name-wins: duplicate alias names take the earliest
    /// projection item, matching `resolve_group_by_alias`'s
    /// first-match semantics. `Star` items contribute no alias.
    pub(crate) fn from_projection(items: &[ProjectItem]) -> Self {
        let mut aliases = Self::default();
        aliases.add(items);
        aliases
    }

    /// This map as the sort key `key` of the block reads it: a key that
    /// is a name alone, in any number of parentheses, reads the block's
    /// output of that name before any column of the sources; a name
    /// inside any other key is read as in the block's other clauses.
    pub(super) fn for_sort_key(&mut self, key: &AstExpr) -> &Self {
        self.precedence = match super::group::written_key(key) {
            WrittenKey::Name(_) => AliasPrecedence::OutputFirst,
            WrittenKey::Position(_) | WrittenKey::Other => AliasPrecedence::ColumnFirst,
        };
        self
    }

    /// What `name` names in the clause this map is passed to, with the
    /// clause's precedence: a select alias, or, for a sort key that is
    /// the name alone, also the output that holds a `REPLACE` expression
    /// under it, else the column the one unaliased column item that
    /// outputs the name reads.
    pub(super) fn named(&self, name: &IdentKey) -> Option<(AliasPrecedence, ColumnId)> {
        let output = match self.precedence {
            AliasPrecedence::ColumnFirst => self.by_name.get(name),
            AliasPrecedence::OutputFirst => self
                .by_name
                .get(name)
                .or_else(|| self.replaced.get(name))
                .or_else(|| self.implicit.get(name).and_then(Option::as_ref)),
        };
        output.map(|output| (self.precedence, *output))
    }

    /// Record, for each item of `items` that is a column alone with no
    /// alias, the name its output has in `bindings` and the column it
    /// reads.
    pub(super) fn add_implicit_names(&mut self, items: &[ProjectItem], bindings: &BindingTable) {
        for item in items {
            let ProjectItem::Expr(ProjectExpr {
                output,
                expr: ScalarExpr::Column { column, .. },
                alias: None,
                ..
            }) = item
            else {
                continue;
            };
            let Some(binding) = bindings.get(*output) else {
                continue;
            };
            if binding.display_name.is_empty() {
                continue;
            }
            let name = binding.display_name.key();
            self.implicit
                .entry(name)
                .and_modify(|read| {
                    if *read != Some(*column) {
                        *read = None;
                    }
                })
                .or_insert(Some(*column));
        }
    }

    /// Add the aliases of `items`, a star with the items it expanded
    /// into or any run of whole select items. A star's `REPLACE` entry
    /// names a column the star's source has, which the name goes on
    /// reading: the item that holds the entry's expression under that
    /// name is no alias.
    pub(super) fn add(&mut self, items: &[ProjectItem]) {
        // Output of the item holding a `REPLACE` entry → the column the
        // entry replaces.
        let mut holders: HashMap<ColumnId, &IdentKey> = HashMap::new();
        for item in items {
            let ProjectItem::Star(star) = item else {
                continue;
            };
            for entry in &star.replace {
                if let ScalarExpr::Column { column, .. } = &entry.expr {
                    holders.insert(*column, &entry.column);
                }
            }
        }
        for item in items {
            let pe = match item {
                ProjectItem::Expr(pe) => pe,
                ProjectItem::Star(_) => continue,
            };
            let alias = pe.alias.as_ref();
            if let Some(&column) = holders.get(&pe.output) {
                if alias.is_none() || alias == Some(column) {
                    self.replaced.entry(column.clone()).or_insert(pe.output);
                    continue;
                }
            }
            let Some(alias) = alias else {
                continue;
            };
            Rc::make_mut(&mut self.by_name)
                .entry(alias.clone())
                .or_insert(pe.output);
            self.output_ids.insert(pe.output);
        }
    }
}

/// The lowered item at each position of a select list, counted from the
/// first, as far as the list places its items.
pub(super) struct Ordinals {
    /// By position, less one: the index of the item.
    items: Vec<usize>,
}

impl Ordinals {
    /// The positions of `items`, a block's whole select list.
    pub(super) fn of(items: &[ProjectItem]) -> Self {
        let (items, _) = crate::ir::schema::positioned_items(items);
        Self { items }
    }

    /// The index of the item at `position`, counted from 1; `None`
    /// where the list cannot be counted that far.
    pub(super) fn item_at(&self, position: usize) -> Option<usize> {
        self.items.get(position.checked_sub(1)?).copied()
    }
}

/// A block's select items while its `GROUP BY` is lowered and its `WHERE`
/// placed, with the keys that took the expressions of the items they name.
pub(super) struct RepeatedKeys<'p> {
    pub(super) items: &'p mut [ProjectItem],
    /// The aliases of `items`.
    pub(super) aliases: &'p AliasMap,
    /// Output id of each expression item → its position in `items`.
    pub(super) positions: HashMap<ColumnId, usize>,
    /// Which item of `items` each position of the select list names.
    pub(super) ordinals: Ordinals,
    /// Position of an item a key took the expression of → that key.
    pub(super) held: HashMap<usize, GroupKey>,
    /// Whether every key is grouped in every row, so an item that is a
    /// bare alias of a keyed item can share its key: a plain `GROUP BY`
    /// or `GROUP BY ALL`, not `ROLLUP`, `CUBE` or grouping sets, where
    /// each key column is padded on its own.
    pub(super) shares_keys: bool,
    /// Position of a bare alias of a keyed item → that item's position.
    shared: HashMap<usize, usize>,
    /// Where each key is grouped on its own: position of an item a key
    /// took the expression of → position of the item named first, whose
    /// key column the key's output is.
    pub(super) owners: HashMap<usize, usize>,
    /// Where each key is grouped on its own: position of an item named
    /// after its key was made for another item → that item's position,
    /// and the output of the key column this item has of its own.
    repeats: HashMap<usize, (usize, ColumnId)>,
    /// The expressions of the keys made so far.
    pub(super) key_exprs: KeyExprs,
}

/// What a key of `GROUP BY` or `ORDER BY` is written as.
pub(super) enum WrittenKey<'k> {
    /// A number alone, at the span: the position of a select item.
    Position(Span),
    /// A name alone, a select alias or a column.
    Name(&'k AstColumnRef),
    Other,
}

/// What a `GROUP BY` item names.
pub(super) enum GroupItem {
    /// A key the clause has not had.
    Key(GroupKey),
    /// Nothing: a select item that shares a key the list already has.
    Shared,
    /// The key column with this output, named again.
    Again(ColumnId),
    /// A key column of its own over the expression of the key with
    /// output `of`.
    Repeat {
        of: ColumnId,
        output: ColumnId,
        span: Span,
    },
}

impl GroupItem {
    /// Whether the item is a key the clause has not had.
    pub(super) fn is_key(&self) -> bool {
        match self {
            GroupItem::Key(_) => true,
            GroupItem::Shared | GroupItem::Again(_) | GroupItem::Repeat { .. } => false,
        }
    }

    pub(super) fn into_key(self) -> Option<GroupKey> {
        match self {
            GroupItem::Key(key) => Some(key),
            GroupItem::Shared | GroupItem::Again(_) | GroupItem::Repeat { .. } => None,
        }
    }
}

/// Where a key column of a grouping by sets is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum KeySlot {
    /// Index in [`GroupingSets::keys`].
    Key(usize),
    /// Index in [`GroupingSets::repeats`].
    Repeat(usize),
}

/// The key columns of a grouping by sets, as the items of its clause are
/// lowered.
#[derive(Default)]
pub(super) struct KeyColumns {
    keys: Vec<GroupKey>,
    repeats: Vec<RepeatedGroupKey>,
    /// Output of each key column → where it is held.
    slots: HashMap<ColumnId, KeySlot>,
}

impl KeyColumns {
    /// The key column `item` names, added if the clause has not had it.
    pub(super) fn add(&mut self, item: GroupItem) -> Option<KeySlot> {
        match item {
            GroupItem::Key(key) => {
                if let Some(slot) = self.slots.get(&key.output) {
                    return Some(*slot);
                }
                let slot = KeySlot::Key(self.keys.len());
                self.slots.insert(key.output, slot);
                self.keys.push(key);
                Some(slot)
            }
            GroupItem::Again(output) => self.slots.get(&output).copied(),
            GroupItem::Repeat { of, output, span } => {
                let key = match self.slots.get(&of)? {
                    KeySlot::Key(key) => *key,
                    KeySlot::Repeat(_) => return None,
                };
                let slot = KeySlot::Repeat(self.repeats.len());
                self.repeats.push(RepeatedGroupKey { key, output, span });
                self.slots.insert(output, slot);
                Some(slot)
            }
            GroupItem::Shared => None,
        }
    }

    /// The grouping over these key columns whose sets are the cross
    /// product of the sets of `elements`.
    pub(super) fn into_sets(self, elements: &[ElementSets]) -> GroupingSets {
        let mut marks = SetMarks {
            keys: vec![0; self.keys.len()],
            repeats: vec![0; self.repeats.len()],
            set: 0,
        };
        let sets = match cross_product(elements) {
            Some(sets) => sets.iter().map(|set| marks.grouping_set(set)).collect(),
            None => {
                let (mut all, mut common) = (Vec::new(), Vec::new());
                for element in elements {
                    element.all_and_common(&mut all, &mut common);
                }
                vec![marks.grouping_set(&all), marks.grouping_set(&common)]
            }
        };
        GroupingSets {
            keys: self.keys,
            repeats: self.repeats,
            sets,
        }
    }
}

/// The sets one grouping element denotes, over its key columns.
pub(super) enum ElementSets {
    /// The prefixes of the list, the whole list first and the empty set
    /// last. An element of the list is a key, or several written `(a, b)`.
    Rollup(Vec<Vec<KeySlot>>),
    /// The subsets of the list, of elements as a `ROLLUP`'s.
    Cube(Vec<Vec<KeySlot>>),
    /// The sets as written; a plain key is one set of itself.
    Sets(Vec<Vec<KeySlot>>),
}

/// Sets a list of several grouping elements is written out to.
pub(super) const GROUP_SET_PRODUCT_CAP: usize = 4096;

/// Keys of a `CUBE` that is written out: 2^12 sets.
pub(super) const MAX_CUBE_KEYS: usize = 12;

/// Which sets a key list alone denotes.
#[derive(Clone, Copy)]
pub(super) enum Lattice {
    Rollup,
    Cube,
}

impl ElementSets {
    /// How many sets the element denotes; `None` for a `ROLLUP` or a
    /// `CUBE` too wide to write out.
    fn count(&self) -> Option<usize> {
        match self {
            ElementSets::Rollup(slots) => {
                (slots.len() < GROUP_SET_PRODUCT_CAP).then(|| slots.len() + 1)
            }
            ElementSets::Cube(slots) => {
                (slots.len() <= MAX_CUBE_KEYS).then(|| 1usize << slots.len())
            }
            ElementSets::Sets(sets) => Some(sets.len()),
        }
    }

    /// The element's sets, where [`Self::count`] gives their number.
    fn sets(&self) -> Vec<Vec<KeySlot>> {
        match self {
            ElementSets::Rollup(slots) => (0..=slots.len())
                .rev()
                .map(|n| slots[..n].concat())
                .collect(),
            ElementSets::Cube(slots) => (0..(1usize << slots.len()))
                .map(|mask| {
                    slots
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1usize << i) != 0)
                        .flat_map(|(_, slot)| slot.iter().copied())
                        .collect()
                })
                .collect(),
            ElementSets::Sets(sets) => sets.clone(),
        }
    }

    /// Append every key column of the element to `all`, and those each of
    /// its sets has to `common`.
    fn all_and_common(&self, all: &mut Vec<KeySlot>, common: &mut Vec<KeySlot>) {
        match self {
            ElementSets::Rollup(slots) | ElementSets::Cube(slots) => {
                all.extend(slots.iter().flatten());
            }
            ElementSets::Sets(sets) => {
                all.extend(sets.iter().flatten());
                // By column: the last set that has it, and how many do.
                let mut held: HashMap<KeySlot, (usize, usize)> = HashMap::new();
                for (at, set) in sets.iter().enumerate() {
                    for slot in set {
                        let (last, count) = held.entry(*slot).or_insert((at, 0));
                        if *count == 0 || *last != at {
                            *last = at;
                            *count += 1;
                        }
                    }
                }
                let in_every_set = |slot: &&KeySlot| {
                    held.get(*slot)
                        .is_some_and(|(_, count)| *count == sets.len())
                };
                common.extend(sets.first().into_iter().flatten().filter(in_every_set));
            }
        }
    }
}

/// The cross product of the sets of `elements`, each set the key columns
/// of one set of every element. `None` where a list of several elements
/// denotes more than [`GROUP_SET_PRODUCT_CAP`] sets, or a `ROLLUP` or
/// `CUBE` is too wide to write out.
pub(super) fn cross_product(elements: &[ElementSets]) -> Option<Vec<Vec<KeySlot>>> {
    let mut product: Vec<Vec<KeySlot>> = vec![Vec::new()];
    for (at, element) in elements.iter().enumerate() {
        let count = element.count()?;
        if elements.len() > 1 && product.len().saturating_mul(count) > GROUP_SET_PRODUCT_CAP {
            return None;
        }
        // The first element's sets are the product so far.
        if at == 0 {
            product = element.sets();
            continue;
        }
        let sets = element.sets();
        let mut next = Vec::with_capacity(product.len() * sets.len());
        for base in &product {
            for set in &sets {
                let mut combined = base.clone();
                combined.extend(set);
                next.push(combined);
            }
        }
        product = next;
    }
    Some(product)
}

/// Which key columns the grouping set being built already has: by key
/// and by repeat, the number of the last set that took the column.
pub(super) struct SetMarks {
    keys: Vec<usize>,
    repeats: Vec<usize>,
    /// The number of the set being built, from 1.
    set: usize,
}

impl SetMarks {
    /// The grouping set of the key columns `slots`, each once.
    fn grouping_set(&mut self, slots: &[KeySlot]) -> GroupingSet {
        self.set += 1;
        let current = self.set;
        let mut set = GroupingSet::default();
        for slot in slots {
            let (marks, indices, index) = match slot {
                KeySlot::Key(index) => (&mut self.keys, &mut set.keys, *index),
                KeySlot::Repeat(index) => (&mut self.repeats, &mut set.repeats, *index),
            };
            if let Some(mark) = marks.get_mut(index).filter(|mark| **mark != current) {
                *mark = current;
                indices.push(index);
            }
        }
        set
    }
}

impl<'p> RepeatedKeys<'p> {
    pub(super) fn new(
        items: &'p mut [ProjectItem],
        aliases: &'p AliasMap,
        ordinals: Ordinals,
    ) -> Self {
        let positions = items
            .iter()
            .enumerate()
            .filter_map(|(position, item)| match item {
                ProjectItem::Expr(e) => Some((e.output, position)),
                ProjectItem::Star(_) => None,
            })
            .collect();
        Self {
            items,
            aliases,
            positions,
            ordinals,
            held: HashMap::new(),
            shares_keys: false,
            shared: HashMap::new(),
            owners: HashMap::new(),
            repeats: HashMap::new(),
            key_exprs: KeyExprs::default(),
        }
    }

    /// The position of the item whose key the item at `position` reads:
    /// its own, unless it shares or repeats another item's.
    fn keyed(&self, position: usize) -> usize {
        match (self.shared.get(&position), self.repeats.get(&position)) {
            (Some(keyed), _) | (None, Some((keyed, _))) => *keyed,
            (None, None) => position,
        }
    }

    /// The expression a key reads for the item at `position`: its key's,
    /// when a key took it or it shares or repeats one.
    pub(super) fn item_expr(&self, position: usize) -> Option<&ScalarExpr> {
        if let Some(held) = self.held.get(&self.keyed(position)) {
            return Some(&held.expr);
        }
        match self.items.get(position)? {
            ProjectItem::Expr(e) => Some(&e.expr),
            ProjectItem::Star(_) => None,
        }
    }

    /// Whether `expr` reads a select item's output outside its nested
    /// plans: whether [`Self::expand_aliases`] would change it.
    pub(super) fn reads_an_item(&self, expr: &ScalarExpr) -> bool {
        struct ReadsAnItem<'r> {
            positions: &'r HashMap<ColumnId, usize>,
            found: bool,
        }

        impl<'a> ScalarExprVisitor<'a> for ReadsAnItem<'_> {
            fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
                if let ScalarExpr::Column { column, .. } = expr {
                    self.found |= self.positions.contains_key(column);
                }
                if !self.found {
                    walk_scalar_expr_standalone(self, expr);
                }
            }
        }

        let mut reads = ReadsAnItem {
            positions: &self.positions,
            found: false,
        };
        reads.visit_scalar_expr(expr);
        reads.found
    }

    /// Replace each read of a select item's output in `expr` with that
    /// item's expression, so `expr` reads the block's input only, and
    /// return the nodes this added. `spent` is what expansion already
    /// added in the statement. `Err` with the reason when the result
    /// would be deeper than [`MAX_LOWER_EXPR_DEPTH`] or the statement's
    /// added nodes would pass [`MAX_ALIAS_EXPANSION_NODES`].
    pub(super) fn expand_aliases(
        &self,
        expr: &mut ScalarExpr,
        spent: usize,
    ) -> Result<usize, OpaqueReason> {
        let aliased = AliasedItems::OnInput {
            repeated: self,
            kept: None,
        };
        AliasExpander::run(aliased, expr, spent)
    }

    /// The outputs a `WHERE` conjunct cannot read on the block's input:
    /// the block's window and aggregate outputs, and the output of each
    /// item whose expression, with the SELECT aliases it reads written
    /// out, reads one of them or holds a window function or a nested
    /// plan. Aliases name earlier items only, so one pass in item order
    /// decides each item.
    pub(super) fn kept_above_the_input(
        &self,
        windows: &[WindowCall],
        aggregates: &[AggregateCall],
    ) -> HashSet<ColumnId> {
        let mut scan = ItemScan::new(call_outputs(windows, aggregates));
        for (position, item) in self.items.iter().enumerate() {
            let (ProjectItem::Expr(item), Some(expr)) = (item, self.item_expr(position)) else {
                continue;
            };
            scan.read(expr);
            if scan.reads_above || scan.holds_once {
                scan.above.insert(item.output);
            }
        }
        scan.above
    }

    /// What each select alias stands for in a `WHERE` conjunct on the
    /// block's input, by item output; an output of `above` is read above
    /// the projection and is left out. An item named through a chain of
    /// bare alias reads, or sharing or repeating a key, stands for the
    /// item at the chain's end. Aliases name earlier items only, so one
    /// pass in item order decides each item.
    pub(super) fn where_reads(
        &self,
        above: &HashSet<ColumnId>,
        catalog: &FunctionCatalog,
    ) -> HashMap<ColumnId, WhereRead> {
        let mut reads: HashMap<ColumnId, WhereRead> = HashMap::new();
        let mut varying = BTreeSet::new();
        for (position, item) in self.items.iter().enumerate() {
            let ProjectItem::Expr(item) = item else {
                continue;
            };
            if above.contains(&item.output) {
                continue;
            }
            let end = self
                .alias_chain(position)
                .last()
                .copied()
                .unwrap_or(position);
            let ended = match self.items.get(end) {
                Some(ProjectItem::Expr(ended)) if end != position => reads.get(&ended.output),
                Some(ProjectItem::Expr(_) | ProjectItem::Star(_)) | None => None,
            };
            let read = match (ended, self.item_expr(end)) {
                (Some(read), _) => *read,
                (None, None) => continue,
                (None, Some(ScalarExpr::Column { column, .. })) => WhereRead::Column(*column),
                (None, Some(expr)) => {
                    if crate::ir::volatile_expr::expr_varies_per_row(expr, &varying, catalog) {
                        WhereRead::WrittenOut
                    } else {
                        WhereRead::Defined(end)
                    }
                }
            };
            match read {
                WhereRead::WrittenOut => {
                    varying.insert(item.output);
                }
                WhereRead::Column(_) | WhereRead::Defined(_) => {}
            }
            reads.insert(item.output, read);
        }
        reads
    }

    /// The outputs of the expression items no key took the expression
    /// of and that neither share nor repeat a key: what an item computed
    /// before the block's aggregates reads by reference.
    pub(super) fn unkeyed_outputs(&self) -> HashSet<ColumnId> {
        self.positions
            .iter()
            .filter(|(_, position)| {
                self.keyed(**position) == **position && !self.held.contains_key(*position)
            })
            .map(|(output, _)| *output)
            .collect()
    }

    /// The items from `position` along its chain of bare alias reads, in
    /// order: the chain stops at an item a key took, at the item an
    /// alias already shares or repeats, or at an item that is not a bare
    /// alias read.
    /// The last is the item whose key the chain shares. Aliases name
    /// earlier items only, so the chain ends.
    pub(super) fn alias_chain(&self, position: usize) -> Vec<usize> {
        let mut chain = vec![position];
        let mut at = position;
        loop {
            if let Some(&keyed) = self.shared.get(&at) {
                chain.push(keyed);
                break;
            }
            if self.held.contains_key(&at) {
                break;
            }
            if let Some(&(keyed, _)) = self.repeats.get(&at) {
                chain.push(keyed);
                break;
            }
            let Some(ProjectItem::Expr(e)) = self.items.get(at) else {
                break;
            };
            let ScalarExpr::Column { column, .. } = &e.expr else {
                break;
            };
            let Some(&next) = self.positions.get(column) else {
                break;
            };
            chain.push(next);
            at = next;
        }
        chain
    }

    /// Make the item at `position`, a bare alias of the keyed item at
    /// `keyed`, read that item's key under its own output id.
    pub(super) fn share(&mut self, position: usize, keyed: usize) {
        let Some(output) = self.held.get(&keyed).map(|held| held.output) else {
            return;
        };
        if let Some(ProjectItem::Expr(item)) = self.items.get_mut(position) {
            let span = item.expr.span();
            item.expr = ScalarExpr::Column {
                column: output,
                span,
            };
            self.shared.insert(position, keyed);
        }
    }

    /// Make the item at `position` read `output`, a key column of its own
    /// over the key of the item at `keyed`.
    pub(super) fn repeat(&mut self, position: usize, keyed: usize, output: ColumnId) {
        if let Some(ProjectItem::Expr(item)) = self.items.get_mut(position) {
            let span = item.expr.span();
            item.expr = ScalarExpr::Column {
                column: output,
                span,
            };
            self.shared.remove(&position);
            self.repeats.insert(position, (keyed, output));
        }
    }

    /// The key column the item at `position` already has where each key
    /// is grouped on its own; `keyed` is the item whose expression its
    /// key took.
    pub(super) fn key_column(&self, position: usize, keyed: usize) -> Option<ColumnId> {
        if let Some((_, output)) = self.repeats.get(&position) {
            return Some(*output);
        }
        let owned = self.owners.get(&keyed) == Some(&position);
        self.held
            .get(&keyed)
            .filter(|_| owned)
            .map(|held| held.output)
    }

    /// Each item a key took the expression of, or that shares or repeats
    /// a key: its output → the output of the key column it reads.
    pub(super) fn renames(&self) -> RenameMap {
        let positions = self
            .held
            .keys()
            .chain(self.shared.keys())
            .chain(self.repeats.keys());
        positions
            .filter_map(|&position| {
                let output = match self.repeats.get(&position) {
                    Some((_, output)) => *output,
                    None => self.held.get(&self.keyed(position))?.output,
                };
                match self.items.get(position)? {
                    ProjectItem::Expr(e) => Some((e.output, output)),
                    ProjectItem::Star(_) => None,
                }
            })
            .collect()
    }
}

/// The outputs of a block's window and aggregate calls.
pub(super) fn call_outputs(
    windows: &[WindowCall],
    aggregates: &[AggregateCall],
) -> HashSet<ColumnId> {
    windows
        .iter()
        .map(|call| call.output)
        .chain(aggregates.iter().map(|call| call.output))
        .collect()
}

/// Whether an operand of a node's calls can read the output of a call of
/// that node.
#[derive(Clone, Copy)]
pub(super) enum CallOutputs {
    /// A window call reads the calls of its node before it.
    Readable,
    /// An aggregate's operand reads no aggregate.
    Unreadable,
}

/// What the operands of a node's calls read for the select items they
/// name.
pub(super) struct OperandReads {
    /// Item output → the column an operand reads for it.
    renames: RenameMap,
    /// The outputs of the items the node computes before its calls where
    /// an operand reads them.
    computed: HashSet<ColumnId>,
}

impl OperandReads {
    /// Make each of `operands` read the column it reads for each item it
    /// names, and return the outputs of the items to compute that they
    /// read.
    pub(super) fn rename_operands<'e>(
        &self,
        operands: impl Iterator<Item = &'e mut ScalarExpr>,
    ) -> HashSet<ColumnId> {
        let mut needed = HashSet::new();
        for operand in operands {
            apply_renames_to_scalar(operand, &self.renames);
            reads_of(operand, &self.computed, &mut needed);
        }
        needed
    }
}

/// What the operands of a node's calls read for each expression item of
/// `items`, a block's select list. In order: the column `defined` gives,
/// which the block's `WHERE` computes for the item; else the column the
/// item is a bare read of, directly or through an alias (a column of the
/// input, a key or a call's output); else the column the node computes
/// for the item before its calls. An item that reads an output of
/// `above`, the outputs of the node's calls and of the calls above it, or
/// holds a window function, directly or through an alias, cannot be
/// computed before the calls: a read of it stays a read of the item, as
/// does a bare read of an output of the node's calls where `outputs` says
/// an operand cannot read it. Aliases name earlier items only, so one
/// pass in item order decides each item.
pub(super) fn operand_reads(
    items: &[ProjectItem],
    defined: &RenameMap,
    above: HashSet<ColumnId>,
    outputs: CallOutputs,
) -> OperandReads {
    /// What an operand reads for one item.
    #[derive(Clone, Copy)]
    enum Read {
        Column(ColumnId),
        Computed,
        Item,
    }

    let mut scan = ItemScan::new(above);
    let mut decided: HashMap<ColumnId, Read> = HashMap::new();
    let mut reads = OperandReads {
        renames: RenameMap::new(),
        computed: HashSet::new(),
    };
    for item in items {
        let ProjectItem::Expr(item) = item else {
            continue;
        };
        let read = match (defined.get(&item.output), &item.expr) {
            (Some(&column), _) => Read::Column(column),
            (None, ScalarExpr::Column { column, .. }) => match decided.get(column) {
                Some(Read::Column(read)) => Read::Column(*read),
                // The alias names the item whose column the node computes.
                Some(Read::Computed) => Read::Column(*column),
                Some(Read::Item) => Read::Item,
                None => match outputs {
                    CallOutputs::Unreadable if scan.above.contains(column) => Read::Item,
                    CallOutputs::Readable | CallOutputs::Unreadable => Read::Column(*column),
                },
            },
            (None, expr) => {
                scan.read(expr);
                if scan.reads_above {
                    Read::Item
                } else {
                    Read::Computed
                }
            }
        };
        match read {
            Read::Column(column) => {
                reads.renames.insert(item.output, column);
            }
            Read::Computed => {
                reads.computed.insert(item.output);
            }
            Read::Item => {
                scan.above.insert(item.output);
            }
        }
        decided.insert(item.output, read);
    }
    reads
}

/// Finds what of an expression keeps it from being read below the block's
/// select list.
pub(super) struct ItemScan {
    above: HashSet<ColumnId>,
    /// It reads a column of `above` or holds a window function.
    reads_above: bool,
    /// It holds a nested plan: copying it would put the plan in the
    /// statement twice.
    holds_once: bool,
}

impl ItemScan {
    fn new(above: HashSet<ColumnId>) -> Self {
        Self {
            above,
            reads_above: false,
            holds_once: false,
        }
    }

    /// Scans `expr`, setting both findings for it alone.
    fn read(&mut self, expr: &ScalarExpr) {
        self.reads_above = false;
        self.holds_once = false;
        self.visit_scalar_expr(expr);
    }
}

impl<'a> ScalarExprVisitor<'a> for ItemScan {
    fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
        if self.reads_above && self.holds_once {
            return;
        }
        if let ScalarExpr::Column { column, .. } = expr {
            self.reads_above |= self.above.contains(column);
            return;
        }
        if let ScalarExpr::WindowFn { .. } = expr {
            self.reads_above = true;
            return;
        }
        walk_scalar_expr_standalone(self, expr);
    }

    fn visit_scalar_subquery(&mut self, _plan: &'a RelPlan, _correlates_with: &'a [ColumnId]) {
        self.holds_once = true;
    }
}

/// A star's `REPLACE` entries while the star expands into items. The first
/// item an entry replaces takes the entry's expression; the entry, and a
/// later item of the same name, read that item's output.
pub(super) struct StarReplacements {
    /// Column name → entry position. A name given twice keeps the last.
    by_column: HashMap<IdentKey, usize>,
    /// By entry: the output of the item holding its expression.
    holders: Vec<Option<ColumnId>>,
}

impl StarReplacements {
    pub(super) fn new(replace: &[StarReplace]) -> Self {
        Self {
            by_column: replace
                .iter()
                .enumerate()
                .map(|(entry, r)| (r.column.clone(), entry))
                .collect(),
            holders: vec![None; replace.len()],
        }
    }

    /// The columns replaced.
    pub(super) fn columns(&self) -> impl Iterator<Item = &IdentKey> {
        self.by_column.keys()
    }

    /// The entry that replaces `column`, if any.
    pub(super) fn entry(&self, column: &IdentKey) -> Option<usize> {
        self.by_column.get(column).copied()
    }

    /// The expression of the item that defines `output` from `entry` of
    /// `replace`, the slice this was built from.
    pub(super) fn take(
        &mut self,
        replace: &mut [StarReplace],
        entry: usize,
        output: ColumnId,
        span: Span,
    ) -> ScalarExpr {
        if let Some(holder) = self.holders[entry] {
            return ScalarExpr::Column {
                column: holder,
                span,
            };
        }
        self.holders[entry] = Some(output);
        let replaced = &mut replace[entry];
        std::mem::replace(
            &mut replaced.expr,
            ScalarExpr::Column {
                column: output,
                span: replaced.span,
            },
        )
    }
}

/// What a select alias stands for in a `WHERE` conjunct the block's
/// filter evaluates on its input.
#[derive(Debug, Clone, Copy)]
pub(super) enum WhereRead {
    /// A column of the input: the alias is a bare read of it.
    Column(ColumnId),
    /// A column the filter computes from the expression of the item at
    /// this position.
    Defined(usize),
    /// The item's expression, written out at each reference: it calls a
    /// function whose calls in one statement may differ, directly or
    /// through an alias, and is evaluated again wherever it is read.
    WrittenOut,
}

impl WhereRead {
    /// The position of the item whose expression the filter computes the
    /// column from.
    pub(super) fn defined(self) -> Option<usize> {
        match self {
            WhereRead::Defined(position) => Some(position),
            WhereRead::Column(_) | WhereRead::WrittenOut => None,
        }
    }

    /// Whether the conjunct reads a column in the alias's place.
    pub(super) fn is_a_column(self) -> bool {
        match self {
            WhereRead::Column(_) | WhereRead::Defined(_) => true,
            WhereRead::WrittenOut => false,
        }
    }
}

/// The columns a block's `WHERE` filter computes for the select aliases
/// its conjuncts read on the block's input.
#[derive(Default)]
pub(super) struct WhereDefinitions {
    /// The filter's computed items, in select-list order.
    pub(super) computed: Vec<ComputedItem>,
    /// The output of each key a defined item gave its expression, or
    /// whose expression is a defined item's, with the column it reads.
    pub(super) keys: Vec<(ColumnId, ColumnId)>,
    /// The output of each defined item no key took the expression of,
    /// with the column it reads, which a window call of the block reads
    /// for it too.
    pub(super) items: RenameMap,
    /// The output of each item the `WHERE` reads as a defined column,
    /// keyed or not, with that column: what an aggregate's operand reads
    /// for it.
    pub(super) columns: RenameMap,
}

/// The expression a select item's output stands for where an alias is
/// written out.
pub(super) enum AliasedItems<'r, 'p> {
    /// On the block's input: an item a key took the expression of, or
    /// that shares or repeats a key, stands for its key's expression.
    /// A read of an output in `kept` stays a read of it.
    OnInput {
        repeated: &'r RepeatedKeys<'p>,
        kept: Option<&'r HashSet<ColumnId>>,
    },
}

impl AliasedItems<'_, '_> {
    /// What a read of `column` is written out as; `None` where it is no
    /// select item's output or stays a read of it.
    fn expr_of(&self, column: ColumnId) -> Option<&ScalarExpr> {
        match self {
            AliasedItems::OnInput { repeated, kept } => {
                if kept.is_some_and(|kept| kept.contains(&column)) {
                    return None;
                }
                repeated
                    .positions
                    .get(&column)
                    .and_then(|&position| repeated.item_expr(position))
            }
        }
    }
}

/// The columns of `of` that `expr` reads outside its nested plans, added
/// to `read`.
pub(super) fn reads_of(expr: &ScalarExpr, of: &HashSet<ColumnId>, read: &mut HashSet<ColumnId>) {
    struct Reads<'s> {
        of: &'s HashSet<ColumnId>,
        read: &'s mut HashSet<ColumnId>,
    }

    impl<'a> ScalarExprVisitor<'a> for Reads<'_> {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::Column { column, .. } = expr {
                if self.of.contains(column) {
                    self.read.insert(*column);
                }
            }
            walk_scalar_expr_standalone(self, expr);
        }
    }

    if !of.is_empty() {
        Reads { of, read }.visit_scalar_expr(expr);
    }
}

/// Writes out the SELECT aliases an expression reads; see
/// [`RepeatedKeys::expand_aliases`]. A nested plan is its own scope and is
/// left as it is.
pub(super) struct AliasExpander<'r, 'p> {
    aliased: AliasedItems<'r, 'p>,
    depth: usize,
    /// Nodes expansion added in the statement before this walk.
    spent: usize,
    /// Nodes this walk added: every node inside a written-out alias.
    added: usize,
    /// Written-out aliases the walk is inside.
    written_out: usize,
    /// The bound the walk stopped at.
    stopped: Option<OpaqueReason>,
}

impl AliasExpander<'_, '_> {
    /// Write out the aliases `expr` reads and return the nodes this
    /// added; `spent` is what expansion already added in the statement.
    /// `Err` with the bound the result would pass.
    pub(super) fn run(
        aliased: AliasedItems<'_, '_>,
        expr: &mut ScalarExpr,
        spent: usize,
    ) -> Result<usize, OpaqueReason> {
        let mut expander = AliasExpander {
            aliased,
            depth: 0,
            spent,
            added: 0,
            written_out: 0,
            stopped: None,
        };
        expander.visit_scalar_expr_mut(expr);
        match expander.stopped {
            Some(reason) => Err(reason),
            None => Ok(expander.added),
        }
    }
}

impl ScalarExprMutator for AliasExpander<'_, '_> {
    fn visit_scalar_expr_mut(&mut self, expr: &mut ScalarExpr) {
        if self.stopped.is_some() {
            return;
        }
        if self.depth >= MAX_LOWER_EXPR_DEPTH {
            self.stopped = Some(OpaqueReason::ExpressionTooDeep { depth: self.depth });
            return;
        }
        // An alias may name an item that is itself a bare alias read;
        // aliases name earlier items only, so this ends.
        let mut wrote_out = false;
        while let ScalarExpr::Column { column, .. } = expr {
            let Some(aliased) = self.aliased.expr_of(*column) else {
                break;
            };
            *expr = aliased.clone();
            wrote_out = true;
        }
        if wrote_out {
            self.written_out += 1;
        }
        if self.written_out > 0 {
            self.added += 1;
            let nodes = self.spent + self.added;
            if nodes > MAX_ALIAS_EXPANSION_NODES {
                self.stopped = Some(OpaqueReason::ExpressionTooLarge { nodes });
            }
        }
        if self.stopped.is_none() {
            self.depth += 1;
            walk_scalar_expr_standalone_mut(self, expr);
            self.depth -= 1;
        }
        if wrote_out {
            self.written_out -= 1;
        }
    }
}

/// What an expression node is, apart from its operands and where it was
/// written.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum ExprHead {
    Column(ColumnId),
    OuterRef(ScopeId, ColumnId),
    PatternVarRef(crate::ir::plan::SymbolId, ColumnId),
    Lit(Lit),
    BinOp(BinOpKind),
    LogicalChain(LogicalOp),
    OperatorChain(Vec<BinOpKind>),
    UnaryOp(UnaryOpKind),
    /// Operands: the positional arguments, then one per name.
    FuncCall {
        func: CalledFunc,
        named: Vec<IdentKey>,
        distinct: bool,
        non_values: Vec<NonValueArg>,
    },
    /// Operands: the elements.
    Row,
    /// Operands: the operand of a simple `CASE`, each branch's condition
    /// and result, the `ELSE`.
    Case {
        simple: bool,
        has_else: bool,
    },
    Cast {
        target_type: SqlType,
        kind: CastKind,
    },
    /// Operands: the tested expression, then the list.
    InList {
        negated: bool,
    },
    Between {
        negated: bool,
    },
    /// Operands: the expression, the pattern, the escape.
    Like {
        kind: LikeKind,
        negated: bool,
        escaped: bool,
    },
    /// A quantified comparison with a list. Operands: the left side, then
    /// the list.
    QuantifiedList {
        op: ComparisonOp,
        all: bool,
        negated: bool,
    },
    /// A quantified comparison with an array. Operands: the left side, then
    /// the array.
    QuantifiedArray {
        op: ComparisonOp,
        all: bool,
        negated: bool,
    },
    /// Operands: the base, then each index expression and slice bound of
    /// the path.
    FieldAccess {
        path: Vec<PathStep>,
        cast: Option<SqlType>,
    },
}

/// The function a call names, apart from where the name was written.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum CalledFunc {
    Resolved(crate::ir::catalog::FunctionId),
    Unresolved {
        name: IdentKey,
        namespace: Option<IdentKey>,
    },
}

impl CalledFunc {
    fn of(func: &ResolvedFunc) -> Self {
        match func {
            ResolvedFunc::Resolved { id, .. } => CalledFunc::Resolved(*id),
            ResolvedFunc::Unresolved {
                raw_name,
                namespace,
                ..
            } => CalledFunc::Unresolved {
                name: IdentKey::new_as(raw_name, crate::dialect::NameKind::Routine),
                namespace: namespace
                    .as_deref()
                    .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            },
        }
    }
}

/// One step of a field path, an index expression apart.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum PathStep {
    Field(String),
    Index(i64),
    Expr,
    /// A slice, and which of its bounds are written: each is an operand.
    Slice {
        lower: bool,
        upper: bool,
    },
}

/// One expression node: what it is, and the class of each operand.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct ExprNode {
    head: ExprHead,
    operands: Vec<ExprClass>,
}

impl ExprNode {
    fn leaf(head: ExprHead) -> Self {
        Self {
            head,
            operands: Vec::new(),
        }
    }
}

/// The number of an expression among the sub-expressions of a block's
/// group keys. Two expressions have one number where they are the same
/// apart from spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ExprClass(usize);

/// What a walk of [`KeyExprs`] does at each node.
#[derive(Clone, Copy)]
pub(super) enum KeyStep {
    /// Number the node.
    Add,
    /// Look the node's number up.
    Find,
    /// As `Find`, and make a node that is a key's expression a read of
    /// the key's output.
    Read,
}

/// One walk of [`KeyExprs`]: what it does at each node, and the spans of
/// the lowered expressions that leave out part of what was written. Such
/// an expression has no class, and so neither has one that holds it.
#[derive(Clone, Copy)]
pub(super) struct KeyWalk<'s> {
    step: KeyStep,
    partly_held: &'s HashSet<Span>,
}

/// The expressions of a block's group keys, numbered by structure, so
/// that one walk of an expression finds each key written out in it: a
/// node is looked up by what it is and the numbers of its operands. A key
/// that is a bare column or a bare literal is not held: the one is its
/// own output, the other a constant wherever it is written.
///
/// Never numbered, so never the same as a key: an expression that holds a
/// nested plan, a window call, a lambda, an opaque expression, a bind
/// parameter or scripting variable, and an expression that leaves out
/// part of what was written. [`Self::class`] is where two expressions are
/// decided to be the same.
#[derive(Default)]
pub(super) struct KeyExprs {
    classes: HashMap<ExprNode, ExprClass>,
    /// Class of a key's expression → the key's output. Where two keys
    /// have one class, the first.
    keys: HashMap<ExprClass, ColumnId>,
    /// Each read made, in order: the key's output, and the expression the
    /// read replaced.
    reads: Vec<(ColumnId, ScalarExpr)>,
}

impl KeyExprs {
    /// Holds `expr` as the expression of the key with `output`.
    pub(super) fn add(
        &mut self,
        expr: &mut ScalarExpr,
        output: ColumnId,
        partly_held: &HashSet<Span>,
    ) {
        if matches!(expr, ScalarExpr::Column { .. } | ScalarExpr::Lit { .. }) {
            return;
        }
        let walk = KeyWalk {
            step: KeyStep::Add,
            partly_held,
        };
        if let Some(class) = self.class(expr, walk) {
            self.keys.entry(class).or_insert(output);
        }
    }

    /// The output of the key whose expression `expr` is.
    pub(super) fn key_of(
        &mut self,
        expr: &mut ScalarExpr,
        partly_held: &HashSet<Span>,
    ) -> Option<ColumnId> {
        if self.keys.is_empty() {
            return None;
        }
        let walk = KeyWalk {
            step: KeyStep::Find,
            partly_held,
        };
        let class = self.class(expr, walk)?;
        self.keys.get(&class).copied()
    }

    /// Makes each sub-expression of `expr` that is a key's expression a
    /// read of that key's output, the largest first. A nested plan is its
    /// own block and is left as it is.
    pub(super) fn read_in(&mut self, expr: &mut ScalarExpr, partly_held: &HashSet<Span>) {
        if !self.keys.is_empty() {
            let walk = KeyWalk {
                step: KeyStep::Read,
                partly_held,
            };
            self.class(expr, walk);
        }
    }

    /// As [`Self::read_in`], in each operand of `call`.
    pub(super) fn read_in_window_call(
        &mut self,
        call: &mut WindowCall,
        partly_held: &HashSet<Span>,
    ) {
        if !self.keys.is_empty() {
            let walk = KeyWalk {
                step: KeyStep::Read,
                partly_held,
            };
            self.window_call(call, walk);
        }
    }

    /// Gives each key of `grouping` what the reads made of it replaced.
    pub(super) fn stamp(self, grouping: &mut GroupingSpec) {
        if self.reads.is_empty() {
            return;
        }
        let mut by_key: HashMap<ColumnId, Vec<ScalarExpr>> = HashMap::new();
        for (output, written) in self.reads {
            by_key.entry(output).or_default().push(written);
        }
        let keys = match grouping {
            GroupingSpec::None => return,
            GroupingSpec::Standard(keys)
            | GroupingSpec::Cube(keys)
            | GroupingSpec::Rollup(keys)
            | GroupingSpec::All { keys, .. } => keys,
            GroupingSpec::GroupingSets(sets) => &mut sets.keys,
        };
        for key in keys {
            if let Some(written) = by_key.remove(&key.output) {
                key.written_again = written;
            }
        }
    }

    fn window_call(&mut self, call: &mut WindowCall, walk: KeyWalk<'_>) {
        for operand in window_operands_mut(call) {
            self.class(operand, walk);
        }
    }

    /// The class of each of `operands`, in order; `None` where one has
    /// none. Every operand is walked.
    fn operands<'e>(
        &mut self,
        operands: impl IntoIterator<Item = &'e mut ScalarExpr>,
        walk: KeyWalk<'_>,
    ) -> Option<Vec<ExprClass>> {
        let mut classes = Some(Vec::new());
        for operand in operands {
            match (self.class(operand, walk), classes.as_mut()) {
                (Some(class), Some(classes)) => classes.push(class),
                (None, _) => classes = None,
                (Some(_), None) => {}
            }
        }
        classes
    }

    /// The class of `expr` as it was before the walk. Two expressions
    /// are the same expression where they have one class. `None` where
    /// `expr` has none: no key holds such an expression, or it is never
    /// numbered. Nothing is changed unless the walk's step is `Read`.
    fn class(&mut self, expr: &mut ScalarExpr, walk: KeyWalk<'_>) -> Option<ExprClass> {
        let node = match expr {
            ScalarExpr::Column { column, .. } => ExprNode::leaf(ExprHead::Column(*column)),
            ScalarExpr::OuterRef { scope, column, .. } => {
                ExprNode::leaf(ExprHead::OuterRef(*scope, *column))
            }
            ScalarExpr::PatternVarRef { symbol, column, .. } => {
                ExprNode::leaf(ExprHead::PatternVarRef(*symbol, *column))
            }
            ScalarExpr::Lit { value, .. } => match value {
                // Two parameters, or a variable read twice, are two values.
                Lit::Variant(_) | Lit::Variable { .. } | Lit::Default => return None,
                Lit::Null
                | Lit::Bool(_)
                | Lit::Integer(_)
                | Lit::Float(_)
                | Lit::Str(_)
                | Lit::Interval { .. }
                | Lit::Bytes { .. }
                | Lit::Typed { .. } => ExprNode::leaf(ExprHead::Lit(value.clone())),
            },
            ScalarExpr::BinOp {
                op, left, right, ..
            } => ExprNode {
                operands: self.operands([left.as_mut(), right.as_mut()], walk)?,
                head: ExprHead::BinOp(*op),
            },
            ScalarExpr::LogicalChain { op, operands, .. } => ExprNode {
                operands: self.operands(operands, walk)?,
                head: ExprHead::LogicalChain(*op),
            },
            ScalarExpr::OperatorChain {
                operands,
                operators,
                ..
            } => ExprNode {
                operands: self.operands(operands, walk)?,
                head: ExprHead::OperatorChain(operators.clone()),
            },
            ScalarExpr::UnaryOp { op, arg, .. } => ExprNode {
                operands: self.operands([arg.as_mut()], walk)?,
                head: ExprHead::UnaryOp(*op),
            },
            ScalarExpr::Row { elements, .. } => ExprNode {
                operands: self.operands(elements.iter_mut(), walk)?,
                head: ExprHead::Row,
            },
            ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                distinct,
                non_values,
                span: _,
            } => {
                let values = named_args.iter_mut().map(|(_, value)| value);
                ExprNode {
                    operands: self.operands(args.iter_mut().chain(values), walk)?,
                    head: ExprHead::FuncCall {
                        func: CalledFunc::of(func),
                        named: named_args.iter().map(|(name, _)| name.clone()).collect(),
                        distinct: *distinct,
                        non_values: non_values.clone(),
                    },
                }
            }
            ScalarExpr::Case {
                operand,
                branches,
                else_,
                ..
            } => {
                let head = ExprHead::Case {
                    simple: operand.is_some(),
                    has_else: else_.is_some(),
                };
                let branches = branches.iter_mut().flat_map(|(when, then)| [when, then]);
                let operands = operand
                    .as_deref_mut()
                    .into_iter()
                    .chain(branches)
                    .chain(else_.as_deref_mut());
                ExprNode {
                    operands: self.operands(operands, walk)?,
                    head,
                }
            }
            ScalarExpr::Cast {
                expr: operand,
                target_type,
                kind,
                ..
            } => ExprNode {
                operands: self.operands([operand.as_mut()], walk)?,
                head: ExprHead::Cast {
                    target_type: target_type.clone(),
                    kind: *kind,
                },
            },
            ScalarExpr::InList {
                expr: tested,
                list,
                negated,
                ..
            } => ExprNode {
                operands: self.operands(std::iter::once(tested.as_mut()).chain(list), walk)?,
                head: ExprHead::InList { negated: *negated },
            },
            ScalarExpr::Between {
                expr: tested,
                low,
                high,
                negated,
                ..
            } => ExprNode {
                operands: self.operands([tested.as_mut(), low.as_mut(), high.as_mut()], walk)?,
                head: ExprHead::Between { negated: *negated },
            },
            ScalarExpr::Like {
                kind,
                negated,
                expr: matched,
                pattern,
                escape,
                ..
            } => {
                let head = ExprHead::Like {
                    kind: *kind,
                    negated: *negated,
                    escaped: escape.is_some(),
                };
                let operands = [matched.as_mut(), pattern.as_mut()]
                    .into_iter()
                    .chain(escape.as_deref_mut());
                ExprNode {
                    operands: self.operands(operands, walk)?,
                    head,
                }
            }
            ScalarExpr::QuantifiedCmp {
                op,
                quantifier,
                negated,
                left,
                right,
                ..
            } => match right {
                QuantifiedRhs::List(list) => ExprNode {
                    operands: self.operands(std::iter::once(left.as_mut()).chain(list), walk)?,
                    head: ExprHead::QuantifiedList {
                        op: *op,
                        all: match quantifier {
                            Quantifier::Any => false,
                            Quantifier::All => true,
                        },
                        negated: *negated,
                    },
                },
                QuantifiedRhs::Array(array) => ExprNode {
                    operands: self.operands([left.as_mut(), array.as_mut()], walk)?,
                    head: ExprHead::QuantifiedArray {
                        op: *op,
                        all: match quantifier {
                            Quantifier::Any => false,
                            Quantifier::All => true,
                        },
                        negated: *negated,
                    },
                },
                QuantifiedRhs::Subquery(_, _) => {
                    self.class(left, walk);
                    return None;
                }
            },
            ScalarExpr::RowCmp { left, .. } => {
                for element in left {
                    self.class(element, walk);
                }
                return None;
            }
            ScalarExpr::FieldAccess {
                base, path, cast, ..
            } => {
                let indexes = path.iter_mut().flat_map(|step| {
                    let (first, second) = match step {
                        FieldStep::IndexExpr(index) => (Some(index.as_mut()), None),
                        FieldStep::Slice { lower, upper } => {
                            (lower.as_deref_mut(), upper.as_deref_mut())
                        }
                        FieldStep::Field(_) | FieldStep::Index(_) => (None, None),
                    };
                    first.into_iter().chain(second)
                });
                let operands =
                    self.operands(std::iter::once(base.as_mut()).chain(indexes), walk)?;
                let path = path
                    .iter()
                    .map(|step| match step {
                        FieldStep::Field(name) => PathStep::Field(name.clone()),
                        FieldStep::Index(index) => PathStep::Index(*index),
                        FieldStep::IndexExpr(_) => PathStep::Expr,
                        FieldStep::Slice { lower, upper } => PathStep::Slice {
                            lower: lower.is_some(),
                            upper: upper.is_some(),
                        },
                    })
                    .collect();
                ExprNode {
                    operands,
                    head: ExprHead::FieldAccess {
                        path,
                        cast: cast.clone(),
                    },
                }
            }
            // Its parameters are ids of its own.
            ScalarExpr::Lambda { body, .. } => {
                self.class(body, walk);
                return None;
            }
            ScalarExpr::WindowFn { call, .. } => {
                self.window_call(call, walk);
                return None;
            }
            ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::Opaque { .. } => return None,
        };
        // Its operands are walked; it has no class of its own.
        if walk.partly_held.contains(&expr.span()) {
            return None;
        }
        let class = match walk.step {
            KeyStep::Add => {
                let next = ExprClass(self.classes.len());
                *self.classes.entry(node).or_insert(next)
            }
            KeyStep::Find | KeyStep::Read => *self.classes.get(&node)?,
        };
        match walk.step {
            KeyStep::Read => {
                if let Some(&output) = self.keys.get(&class) {
                    // What was written stays with the key, with the reads
                    // made inside it.
                    let read = ScalarExpr::Column {
                        column: output,
                        span: expr.span(),
                    };
                    self.reads.push((output, std::mem::replace(expr, read)));
                }
            }
            KeyStep::Add | KeyStep::Find => {}
        }
        Some(class)
    }
}
