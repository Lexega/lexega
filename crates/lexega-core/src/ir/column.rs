// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Stable column identity for the Relational IR.
//!
//! A `ColumnId` is allocated once when a column first appears (from a base table
//! scan, a projection, a set-op unification, or a correlated outer reference) and
//! threads unchanged through every downstream `RelPlan` node. Dataflow analyses
//! key off `ColumnId`, not `(table, name)` strings.
//!
//! # BindingTable
//!
//! Every `ColumnId` allocated during lowering has a companion
//! [`ColumnBinding`] entry in a [`BindingTable`] side-table. The
//! allocator owns the table: there is no way to allocate
//! a `ColumnId` without simultaneously emitting its binding, which is
//! the compile-time guarantee that every id reachable in a lowered
//! plan is name-resolvable for downstream analyses (name-keyed
//! lineage, dialect transpilation, canonicalization rewrites).

use crate::ast::NodeId;
use crate::context::node_metadata::IdentKey;
use crate::error::ExpectInvariant;
use crate::ir::plan::JoinKind;
use crate::lexer::Span;
use std::collections::BTreeMap;
use std::fmt;

/// Stable identifier for a single column value flowing through the IR.
///
/// Allocated by a [`ColumnIdAllocator`] during lowering. Two `ColumnId`s
/// compare equal iff they reference the same logical column binding.
///
/// The inner `u32` has no semantic meaning beyond uniqueness within one
/// analysis session; do **not** serialize it or compare across sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ColumnId(u32);

impl ColumnId {
    #[inline]
    pub fn new(raw: u32) -> Self {
        ColumnId(raw)
    }

    #[inline]
    pub fn as_u32(self) -> u32 {
        self.0
    }

    /// The place of a variable's column among the statement's variables;
    /// `None` for any other column. Variables' ids come after every other
    /// id, so what a script left in a variable changes no other.
    #[inline]
    pub fn variable_index(self) -> Option<u32> {
        self.0.checked_sub(VARIABLES_FROM)
    }
}

/// The id of a statement's first variable.
const VARIABLES_FROM: u32 = 1 << 31;

impl fmt::Display for ColumnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "c{}", self.0)
    }
}

/// Monotonic allocator for [`ColumnId`]s that simultaneously
/// populates a [`BindingTable`] side-table.
///
/// One allocator per lowered statement.
///
/// The only way to mint a [`ColumnId`] is via [`Self::fresh`], which
/// takes the origin + display name up front and records the binding
/// atomically. This is the mechanism that guarantees every id
/// reachable in a lowered plan has a populated binding; there is no
/// parameterless `fresh()` to tempt a silent gap.
#[derive(Debug, Default, Clone)]
pub struct ColumnIdAllocator {
    next: u32,
    /// How many variables' columns are allocated.
    variables: u32,
    bindings: BindingTable,
}

impl ColumnIdAllocator {
    pub fn new() -> Self {
        Self {
            next: 0,
            variables: 0,
            bindings: BindingTable::new(),
        }
    }

    /// Allocate a fresh [`ColumnId`] and atomically record its
    /// [`ColumnBinding`] in the internal [`BindingTable`].
    ///
    /// `display_name` is the name the column is looked up and compared by
    /// ([`ColumnBinding::display_name`]); for SetOp-unified ids, the first
    /// branch's. Empty strings are tolerated for anonymous intermediate
    /// columns but should be avoided when a meaningful name is in scope.
    pub fn fresh(&mut self, origin: ColumnOrigin, display_name: impl Into<ColumnName>) -> ColumnId {
        let id = ColumnId(self.next);
        self.next = self
            .next
            .checked_add(1)
            .filter(|next| *next < VARIABLES_FROM)
            .expect_invariant("ColumnId overflow");
        self.bind(id, origin, display_name.into())
    }

    /// As [`Self::fresh`], for the value of a variable
    /// ([`ColumnOrigin::Variable`]): an id after every other's.
    pub(crate) fn fresh_variable(
        &mut self,
        variable: crate::ir::variable::FlowVariable,
        field: Option<ColumnKey>,
        span: Span,
        display_name: ColumnName,
    ) -> ColumnId {
        let id = ColumnId(
            VARIABLES_FROM
                .checked_add(self.variables)
                .expect_invariant("ColumnId overflow"),
        );
        self.variables += 1;
        let origin = ColumnOrigin::Variable {
            variable,
            field,
            span,
        };
        self.bind(id, origin, display_name)
    }

    fn bind(&mut self, id: ColumnId, origin: ColumnOrigin, display_name: ColumnName) -> ColumnId {
        let binding = ColumnBinding {
            id,
            display_name,
            origin,
            ty: None,
            explicit_alias: None,
            name_written_at: None,
            name_text_at: None,
        };
        self.bindings.insert(binding);
        id
    }

    /// Stamp a user-typed projection alias onto an existing binding.
    ///
    /// Called by `lower_projection_item` when a `ProjectExpr` wraps a
    /// direct `Column` reference with an `AS <alias>`. The stamping is
    /// gated to [`ColumnOrigin::Computed`] bindings — aggregate / window /
    /// expression outputs — so multi-alias patterns on table columns
    /// (`SELECT t.c AS a, t.c AS b`) cannot collapse to a single alias on
    /// the underlying table-origin binding. Downstream analyses
    /// (diff, lineage) can then recover the user's alias from the
    /// `BindingTable` directly instead of re-walking projections.
    pub fn stamp_alias_if_computed(&mut self, id: ColumnId, alias: IdentKey) {
        self.bindings.stamp_alias_if_computed(id, alias);
    }

    /// Record that the statement writes `id`'s name, which a list or a
    /// clause gives it, as the identifier at `span`.
    pub(crate) fn name_written_at(&mut self, id: ColumnId, span: Span) {
        if let Some(binding) = self.bindings.entries.get_mut(&id) {
            binding.name_written_at = Some(span);
        }
    }

    /// Record that `id`, a computed column with no name of its own, is
    /// named by the text the statement writes at `span`.
    pub(crate) fn name_text_at(&mut self, id: ColumnId, span: Span) {
        if let Some(binding) = self.bindings.entries.get_mut(&id) {
            binding.name_text_at = Some(span);
        }
    }

    /// Record that `id` is named as `named` is: by the same text, where a
    /// text names `named`.
    pub(crate) fn name_text_as(&mut self, id: ColumnId, named: ColumnId) {
        if let Some(span) = self.bindings.name_text(named) {
            self.name_text_at(id, span);
        }
    }

    /// How many ids [`Self::fresh`] allocated.
    pub fn count(&self) -> u32 {
        self.next
    }

    /// Borrowed view of the accumulated binding side-table.
    pub fn bindings(&self) -> &BindingTable {
        &self.bindings
    }

    /// Consume the allocator and return the populated
    /// [`BindingTable`]. Called at the end of lowering by the
    /// bindings-returning entry points.
    pub fn into_bindings(self) -> BindingTable {
        self.bindings
    }

    /// Test-only shortcut: allocate a [`ColumnId`] with a
    /// placeholder [`ColumnOrigin::Computed`] origin and empty
    /// display name. Non-test code MUST go through
    /// [`Self::fresh`] so every site explicitly names the column's
    /// origin; this helper exists solely to keep IR unit tests that
    /// only care about plan/scalar structure concise.
    #[cfg(test)]
    pub(crate) fn fresh_test(&mut self) -> ColumnId {
        self.fresh(
            ColumnOrigin::Computed {
                producing_node: crate::ast::NodeId::new(0),
                expr_span: crate::lexer::Span { start: 0, end: 0 },
            },
            ColumnName::default(),
        )
    }
}

/// Side-table mapping every allocated [`ColumnId`] to its
/// [`ColumnBinding`].
///
/// Populated atomically by [`ColumnIdAllocator::fresh`]. Every
/// `ColumnId` that appears in a lowered [`crate::ir::RelPlan`] has a
/// corresponding entry; callers can treat [`Self::get`] as total for
/// ids produced by the same allocator session.
///
/// Iteration is in allocation order, so anything projected from a walk
/// over the table is deterministic.
#[derive(Debug, Default, Clone)]
pub struct BindingTable {
    entries: BTreeMap<ColumnId, ColumnBinding>,
}

impl BindingTable {
    /// The one column of the two a join's merged `column` holds the value
    /// of, as its binding states: the preserved side's of a join that keeps
    /// one side. `None` where it holds both, an inner or a full join's, and
    /// for a column no join merges.
    pub fn kept_side(&self, column: ColumnId) -> Option<ColumnId> {
        match &self.get(column)?.origin {
            ColumnOrigin::Merged { value, .. } => match value {
                MergedValue::Side { kept, .. } => Some(*kept),
                MergedValue::Both { .. } | MergedValue::Either { .. } => None,
            },
            ColumnOrigin::Table { .. }
            | ColumnOrigin::Computed { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Unattributed { .. }
            | ColumnOrigin::Variable { .. } => None,
        }
    }

    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Where the statement writes `id`'s name as an identifier, for a
    /// computed column a list or a clause names; `None` for any other.
    pub(crate) fn written_name(&self, id: ColumnId) -> Option<Span> {
        self.entries
            .get(&id)
            .and_then(|binding| binding.name_written_at)
    }

    /// Where the statement writes the text `id`, a computed column with no
    /// name of its own, is named by ([`ColumnBinding::name_text_at`]).
    pub(crate) fn name_text(&self, id: ColumnId) -> Option<Span> {
        self.entries
            .get(&id)
            .and_then(|binding| binding.name_text_at)
    }

    pub fn insert(&mut self, binding: ColumnBinding) {
        self.entries.insert(binding.id, binding);
    }

    pub fn get(&self, id: ColumnId) -> Option<&ColumnBinding> {
        self.entries.get(&id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ColumnId, &ColumnBinding)> {
        self.entries.iter()
    }

    /// True iff every `ColumnId` produced by `allocator` has a
    /// binding in this table. Used by the lowering tests as a
    /// compile-time-complemented invariant check.
    pub fn covers(&self, allocator: &ColumnIdAllocator) -> bool {
        (0..allocator.count()).all(|i| self.entries.contains_key(&ColumnId(i)))
    }

    /// Stamp a user-typed projection alias onto an existing binding.
    ///
    /// Gated to [`ColumnOrigin::Computed`] bindings; see
    /// [`ColumnIdAllocator::stamp_alias_if_computed`] for the rationale.
    /// Silently no-ops when the id is absent (defensive — every id reachable
    /// in a lowered plan has a binding) or when an alias is already stamped
    /// (first-write-wins; aggregate / window outputs have a single natural
    /// wrapping projection so this only triggers in degenerate cases).
    pub fn stamp_alias_if_computed(&mut self, id: ColumnId, alias: IdentKey) {
        let Some(binding) = self.entries.get_mut(&id) else {
            return;
        };
        if !binding.origin.is_made() {
            return;
        }
        if binding.explicit_alias.is_some() {
            return;
        }
        binding.explicit_alias = Some(alias);
    }
}

/// The name a column is looked up and compared by, which says whether it is
/// folded: a folded name folds again to another where the statement quotes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnName {
    /// The folded name of a column a source lists, an alias, or a name a list
    /// or a clause declares; a position as `$<n>`.
    Folded(IdentKey),
    /// Text as the statement writes it: a name, its quotes kept, or, for a
    /// column with no name of its own, what makes it.
    Written(String),
}

impl Default for ColumnName {
    /// No name.
    fn default() -> Self {
        ColumnName::Written(String::new())
    }
}

impl ColumnName {
    /// The name as it is compared.
    pub fn key(&self) -> IdentKey {
        match self {
            ColumnName::Folded(key) => key.clone(),
            ColumnName::Written(text) => {
                IdentKey::new_as(text, crate::ir::normalize::NameKind::Column)
            }
        }
    }

    /// The name written so that it reads back as [`Self::key`]: a folded one
    /// that folds to another quoted.
    pub fn written(&self) -> String {
        match self {
            ColumnName::Folded(key) => {
                crate::ir::lower::written_as(key, crate::ir::normalize::NameKind::Column)
                    .unwrap_or_else(|| key.as_str().to_string())
            }
            ColumnName::Written(text) => text.clone(),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            ColumnName::Folded(key) => key.as_str(),
            ColumnName::Written(text) => text,
        }
    }
}

impl std::ops::Deref for ColumnName {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl From<IdentKey> for ColumnName {
    fn from(key: IdentKey) -> Self {
        ColumnName::Folded(key)
    }
}

/// The full binding record for a [`ColumnId`].
///
/// Stored in a side-table keyed by `ColumnId`, not inlined into `RelPlan`
/// nodes, so plan equality stays structural.
#[derive(Debug, Clone)]
pub struct ColumnBinding {
    pub id: ColumnId,
    /// The name the column is looked up and compared by: for a column a
    /// source lists, an alias, and a name a CTE's or a derived table's
    /// column list declares, its folded form (a position as `$<n>`); for a
    /// column with no name of its own, the text of what makes it, a select
    /// item with no alias by its own text. How the statement spells a name
    /// is [`crate::facts::extract::WrittenColumnNames`]'s.
    pub display_name: ColumnName,
    pub origin: ColumnOrigin,
    /// Optional resolved SQL type. `None` when the catalog cannot resolve it.
    pub ty: Option<crate::ir::scalar::SqlType>,
    /// User-typed alias from the wrapping `ProjectExpr` when this binding
    /// is referenced directly (`Column(id)`) and the projection carries
    /// `AS <alias>`. Stamped only for [`ColumnOrigin::Computed`] bindings
    /// — see [`BindingTable::stamp_alias_if_computed`]. Lets downstream
    /// analyses (e.g. diff aggregate pairing) recover the user's name
    /// without re-walking enclosing projections.
    pub explicit_alias: Option<IdentKey>,
    /// Where the statement writes, as an identifier, the name a list or a
    /// clause gives this computed column (`AS v (a, b)`, `'x' AS a`);
    /// `None` for any other.
    pub name_written_at: Option<Span>,
    /// Where the statement writes the text this computed column, which has
    /// no name of its own, is named by: the expression of a select or
    /// returned item with no alias that reads no column by name (the call,
    /// for an ODBC escape), of a computed group key, of an aggregate or a
    /// window call; a group key holding such an item's expression is named
    /// by the item's text. `None` for any other.
    pub name_text_at: Option<Span>,
}

/// What a merged column holds on each row of its join, in terms of the
/// column of each side it merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergedValue {
    /// Both columns' value: on every row they are equal, so it is not
    /// NULL where either is known not to be. That the join's match
    /// rejects NULL is not stated: over two columns that may be NULL it
    /// may be NULL to a reader, as either column of the same join
    /// written with `ON` may.
    Both { left: ColumnId, right: ColumnId },
    /// `kept`'s value. The join keeps every row of that side unpadded;
    /// `other` is equal to it on the rows its side matched.
    Side { kept: ColumnId, other: ColumnId },
    /// The first of the two that is not NULL.
    Either { left: ColumnId, right: ColumnId },
}

impl MergedValue {
    /// The two columns merged.
    pub fn columns(&self) -> [ColumnId; 2] {
        match *self {
            MergedValue::Both { left, right } | MergedValue::Either { left, right } => {
                [left, right]
            }
            MergedValue::Side { kept, other } => [kept, other],
        }
    }

    /// What a join of `kind` makes of the `left` and `right` columns it
    /// merges.
    pub fn of(kind: JoinKind, left: ColumnId, right: ColumnId) -> Self {
        match kind {
            JoinKind::Inner | JoinKind::Cross => MergedValue::Both { left, right },
            JoinKind::LeftOuter | JoinKind::Asof | JoinKind::LeftSemi | JoinKind::LeftAnti => {
                MergedValue::Side {
                    kept: left,
                    other: right,
                }
            }
            JoinKind::RightOuter | JoinKind::RightSemi | JoinKind::RightAnti => MergedValue::Side {
                kept: right,
                other: left,
            },
            JoinKind::FullOuter => MergedValue::Either { left, right },
        }
    }

    /// The two columns. On every row the merged column holds the value
    /// of one of them.
    pub fn sides(self) -> [ColumnId; 2] {
        match self {
            MergedValue::Both { left, right } | MergedValue::Either { left, right } => {
                [left, right]
            }
            MergedValue::Side { kept, other } => [kept, other],
        }
    }
}

/// How the columns a source has and the plan does not list are shown.
const OTHERS_TEXT: &str = "*";

/// How a statement reads a column of a source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WrittenColumn {
    /// By a name: the identifier as first written, quotes kept.
    Name(String),
    /// By position, from 0 (`$1` is 0), where nothing the plan or the
    /// catalog fixes says which column is there.
    Position(u32),
    /// By a `*` where a value goes: every column of the source the plan
    /// does not list, read together.
    Others,
}

impl WrittenColumn {
    /// What the column is registered and compared under: a name folded
    /// as a column name, the position, or the columns not listed.
    pub fn key(&self) -> ColumnKey {
        match self {
            WrittenColumn::Name(name) => ColumnKey::Name(IdentKey::new_as(
                name,
                crate::ir::normalize::NameKind::Column,
            )),
            WrittenColumn::Position(index) => ColumnKey::Position(*index),
            WrittenColumn::Others => ColumnKey::Others,
        }
    }

    /// The name as written, `$<index + 1>`, or `*`.
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        match self {
            WrittenColumn::Name(name) => std::borrow::Cow::Borrowed(name),
            WrittenColumn::Position(index) => std::borrow::Cow::Owned(position_text(*index)),
            WrittenColumn::Others => std::borrow::Cow::Borrowed(OTHERS_TEXT),
        }
    }

    /// The name as written; `None` for a position and for `*`.
    pub fn name(&self) -> Option<&str> {
        match self {
            WrittenColumn::Name(name) => Some(name),
            WrittenColumn::Position(_) | WrittenColumn::Others => None,
        }
    }
}

/// What a column of a source is registered and compared under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ColumnKey {
    Name(IdentKey),
    /// From 0.
    Position(u32),
    /// Every column of the source the plan does not list
    /// ([`WrittenColumn::Others`]).
    Others,
}

impl ColumnKey {
    /// The folded name; `None` for a position and for `*`.
    pub fn name(&self) -> Option<&IdentKey> {
        match self {
            ColumnKey::Name(name) => Some(name),
            ColumnKey::Position(_) | ColumnKey::Others => None,
        }
    }

    /// The folded name, `$<index + 1>`, or `*`.
    pub fn display_name(&self) -> ColumnName {
        ColumnName::Folded(match self {
            ColumnKey::Name(name) => name.clone(),
            ColumnKey::Position(index) => IdentKey::from_normalized(position_text(*index)),
            ColumnKey::Others => IdentKey::from_normalized(OTHERS_TEXT.to_string()),
        })
    }
}

/// `$<index + 1>`: how a statement writes the position `index`, from 0.
fn position_text(index: u32) -> String {
    format!("${}", u64::from(index) + 1)
}

/// Where a column's value originates.
///
/// Correlated outer references get their own variant so subquery
/// analyses do not need to re-scan the parent plan.
#[derive(Debug, Clone)]
pub enum ColumnOrigin {
    /// Direct reference to a base-table column.
    ///
    /// `table_node` is the `NodeId` of the AST table reference (useful for
    /// mapping back to source spans); `column` is how the statement reads
    /// it: by its raw identifier text, normalized at lookup time, or by
    /// position.
    Table {
        table_node: NodeId,
        column: WrittenColumn,
        span: Span,
    },
    /// Computed by an expression in some ancestor plan node.
    Computed {
        producing_node: NodeId,
        expr_span: Span,
    },
    /// The column a `USING` / `NATURAL` join exposes for a name it merges.
    ///
    /// `producing_node` is the join; `expr_span` is the name in `USING`,
    /// or the join's span when it is `NATURAL`.
    Merged {
        producing_node: NodeId,
        expr_span: Span,
        value: MergedValue,
    },
    /// Produced by a set-op (UNION / INTERSECT / EXCEPT) that unified inputs.
    ///
    /// Each entry is a column from one input, in input order.
    SetOp { inputs: Vec<ColumnId> },
    /// Reference to a column from an outer query scope (correlation).
    OuterRef {
        scope: crate::ir::scalar::ScopeId,
        outer_column: ColumnId,
    },
    /// Recursive CTE self-reference. `binding_index` is the column position
    /// within the recursive CTE's output schema.
    RecursiveRef { binding_index: u32 },
    /// A column whose source lowering cannot choose: an unqualified name
    /// several sources of its block could have, or none; a qualifier
    /// that names no source in scope. No source lists it.
    ///
    /// `qualifier` is the raw text of the first reference's qualifier,
    /// `column` how it reads the column, and `span` the identifier's.
    Unattributed {
        qualifier: Option<String>,
        column: WrittenColumn,
        span: Span,
    },
    /// The value a variable holds where the statement starts, as the
    /// script's statements before it left it; of a variable that holds a
    /// row, the value of its `field`. No source lists it, and no node of the
    /// plan makes it.
    ///
    /// `span` is the first reference's.
    Variable {
        variable: crate::ir::variable::FlowVariable,
        field: Option<ColumnKey>,
        span: Span,
    },
}

impl ColumnOrigin {
    /// How the statement reads the column, one of a table's.
    pub fn table_column(&self) -> Option<&WrittenColumn> {
        match self {
            ColumnOrigin::Table { column, .. } => Some(column),
            ColumnOrigin::Computed { .. }
            | ColumnOrigin::Merged { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Unattributed { .. }
            | ColumnOrigin::Variable { .. } => None,
        }
    }

    /// Whether the query makes the column, by an expression or by merging
    /// two, so that it has no name but one the query gives it.
    pub fn is_made(&self) -> bool {
        match self {
            ColumnOrigin::Computed { .. } | ColumnOrigin::Merged { .. } => true,
            ColumnOrigin::Table { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Unattributed { .. }
            | ColumnOrigin::Variable { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_position_is_written_from_one() {
        let _folding = crate::ir::normalize::default_folding();
        assert_eq!(WrittenColumn::Position(0).text(), "$1");
        assert_eq!(ColumnKey::Position(0).display_name().as_str(), "$1");
        assert_eq!(
            ColumnKey::Position(u32::MAX).display_name().as_str(),
            "$4294967296"
        );
        assert_eq!(WrittenColumn::Position(0).key(), ColumnKey::Position(0));
        assert_eq!(WrittenColumn::Position(0).name(), None);
    }

    #[test]
    fn a_name_is_kept_as_written_and_keyed_folded() {
        let _folding = crate::ir::normalize::default_folding();
        let written = WrittenColumn::Name("Email".to_string());
        assert_eq!(written.text(), "Email");
        assert_eq!(written.name(), Some("Email"));
        let key = written.key();
        assert_eq!(
            key.name(),
            Some(&IdentKey::new_as(
                "EMAIL",
                crate::ir::normalize::NameKind::Column
            ))
        );
        assert_eq!(key.display_name().as_str(), "EMAIL");
    }
}
