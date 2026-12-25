// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The one id of each column of each source of a statement.

use std::collections::BTreeMap;

use super::column::{ColumnId, ColumnKey};
use crate::ast::NodeId;
use crate::context::node_metadata::IdentKey;

/// The one id of each (source, column key) of the statement being lowered.
#[derive(Debug, Default)]
pub(crate) struct ColumnRegistry {
    sources: BTreeMap<NodeId, SourceColumns>,
    /// Every (source, id), in allocation order.
    order: Vec<(NodeId, ColumnId)>,
}

/// The registered columns of one source.
#[derive(Debug, Default)]
struct SourceColumns {
    by_name: BTreeMap<IdentKey, ColumnId>,
    by_position: BTreeMap<u32, ColumnId>,
    others: Option<ColumnId>,
    /// The source's keys and ids, in allocation order.
    in_order: Vec<(ColumnKey, ColumnId)>,
}

impl ColumnRegistry {
    pub(crate) fn get(&self, source: NodeId, key: &ColumnKey) -> Option<ColumnId> {
        let columns = self.sources.get(&source)?;
        match key {
            ColumnKey::Name(name) => columns.by_name.get(name),
            ColumnKey::Position(index) => columns.by_position.get(index),
            ColumnKey::Others => columns.others.as_ref(),
        }
        .copied()
    }

    /// The column registered on `source` under the name `name`; never a
    /// position.
    pub(crate) fn get_named(&self, source: NodeId, name: &IdentKey) -> Option<ColumnId> {
        self.sources.get(&source)?.by_name.get(name).copied()
    }

    /// Returns the existing id, or records `fresh`.
    pub(crate) fn get_or_insert(
        &mut self,
        source: NodeId,
        key: ColumnKey,
        fresh: impl FnOnce() -> ColumnId,
    ) -> ColumnId {
        if let Some(id) = self.get(source, &key) {
            return id;
        }
        let id = fresh();
        let columns = self.sources.entry(source).or_default();
        match &key {
            ColumnKey::Name(name) => columns.by_name.insert(name.clone(), id),
            ColumnKey::Position(index) => columns.by_position.insert(*index, id),
            ColumnKey::Others => columns.others.replace(id),
        };
        columns.in_order.push((key, id));
        self.order.push((source, id));
        id
    }

    /// Records `id` as a column of `source` that no name reaches.
    pub(crate) fn insert_unnamed(&mut self, source: NodeId, id: ColumnId) -> ColumnId {
        self.order.push((source, id));
        id
    }

    /// Every (source, id), in allocation order, for the listing pass.
    pub(crate) fn listed(&self) -> impl Iterator<Item = (NodeId, ColumnId)> + '_ {
        self.order.iter().copied()
    }

    /// The keys and ids registered on `source`, in allocation order.
    pub(crate) fn columns_of(
        &self,
        source: NodeId,
    ) -> impl Iterator<Item = (&ColumnKey, ColumnId)> + '_ {
        self.sources
            .get(&source)
            .into_iter()
            .flat_map(|columns| columns.in_order.iter().map(|(key, id)| (key, *id)))
    }

    /// The names and ids registered on `source`, in allocation order; its
    /// positions are left out.
    pub(crate) fn named_columns_of(
        &self,
        source: NodeId,
    ) -> impl Iterator<Item = (&IdentKey, ColumnId)> + '_ {
        self.columns_of(source)
            .filter_map(|(key, id)| key.name().map(|name| (name, id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> ColumnKey {
        ColumnKey::Name(IdentKey::new_as(name, crate::dialect::NameKind::Column))
    }

    #[test]
    fn the_second_request_returns_the_first_id() {
        let _folding = crate::ir::normalize::default_folding();
        let mut registry = ColumnRegistry::default();
        let source = NodeId::new(7);
        let other = NodeId::new(8);
        let email = named("email");
        let first = registry.get_or_insert(source, email.clone(), || ColumnId::new(1));
        let second = registry.get_or_insert(source, named("EMAIL"), || ColumnId::new(2));
        assert_eq!(first, second);
        assert_eq!(registry.get(source, &email), Some(first));
        assert_eq!(registry.get(other, &email), None);
        let on_other = registry.get_or_insert(other, email, || ColumnId::new(3));
        assert_ne!(first, on_other);
        assert_eq!(
            registry.listed().collect::<Vec<_>>(),
            vec![(source, first), (other, on_other)]
        );
    }

    #[test]
    fn a_sources_columns_come_in_allocation_order() {
        let _folding = crate::ir::normalize::default_folding();
        let mut registry = ColumnRegistry::default();
        let source = NodeId::new(7);
        let other = NodeId::new(8);
        let zeta = registry.get_or_insert(source, named("zeta"), || ColumnId::new(1));
        let on_other = registry.get_or_insert(other, named("alpha"), || ColumnId::new(2));
        let first = registry.get_or_insert(source, ColumnKey::Position(0), || ColumnId::new(5));
        let alpha = registry.get_or_insert(source, named("alpha"), || ColumnId::new(3));
        registry.get_or_insert(source, named("ZETA"), || ColumnId::new(4));
        assert_eq!(
            registry.columns_of(source).collect::<Vec<_>>(),
            vec![
                (&named("zeta"), zeta),
                (&ColumnKey::Position(0), first),
                (&named("alpha"), alpha)
            ]
        );
        assert_eq!(
            registry.named_columns_of(source).collect::<Vec<_>>(),
            vec![
                (
                    &IdentKey::new_as("zeta", crate::dialect::NameKind::Column),
                    zeta
                ),
                (
                    &IdentKey::new_as("alpha", crate::dialect::NameKind::Column),
                    alpha
                )
            ]
        );
        assert_eq!(
            registry.named_columns_of(other).collect::<Vec<_>>(),
            vec![(
                &IdentKey::new_as("alpha", crate::dialect::NameKind::Column),
                on_other
            )]
        );
        assert_eq!(registry.named_columns_of(NodeId::new(9)).count(), 0);
    }

    // `$1` folds to itself: only the key's kind keeps the column named
    // `$1` apart from the first column.
    #[test]
    fn a_name_and_a_position_written_alike_are_two_columns() {
        let _folding = crate::ir::normalize::default_folding();
        let mut registry = ColumnRegistry::default();
        let source = NodeId::new(7);
        let quoted = crate::ir::column::WrittenColumn::Name("\"$1\"".to_string()).key();
        assert_eq!(quoted, named("$1"));
        let by_name = registry.get_or_insert(source, quoted.clone(), || ColumnId::new(1));
        let by_position =
            registry.get_or_insert(source, ColumnKey::Position(0), || ColumnId::new(2));
        assert_ne!(by_name, by_position);
        assert_eq!(registry.get(source, &quoted), Some(by_name));
        assert_eq!(
            registry.get(source, &ColumnKey::Position(0)),
            Some(by_position)
        );
        assert_eq!(
            registry.get_named(
                source,
                &IdentKey::new_as("$1", crate::dialect::NameKind::Column)
            ),
            Some(by_name)
        );
        assert_eq!(
            registry.named_columns_of(source).collect::<Vec<_>>(),
            vec![(
                &IdentKey::new_as("$1", crate::dialect::NameKind::Column),
                by_name
            )]
        );
    }
}
