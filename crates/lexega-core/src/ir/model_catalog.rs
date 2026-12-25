// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Model catalog for dbt cross-model schema injection.
//!
//! In dbt, a `{{ ref('stg_orders') }}` reference compiles to a
//! fully-qualified physical table name (e.g.
//! `analytics.staging.stg_orders`). These resolve
//! to upstream **physical base tables** (e.g. `raw.orders`) via
//! `CteColumnSchema.base_tables` before `tables_read` is populated.
//!
//! `ModelCatalog` carries that upstream resolution context in a form
//! the IR lowerer can consume: when `lower_base_table_ref` encounters
//! a table name that resolves in this catalog, it emits
//! [`crate::ir::plan::RelPlan::ModelRef`] with the upstream
//! `base_tables` embedded in
//! [`crate::ir::plan::ResolvedModel::base_tables`] rather than emitting
//! a plain `Scan` against the intermediate model name.
//!
//! This catalog carries the upstream facts — taint labels, lineage,
//! nullability, constraints — that hold at `RelPlan::ModelRef`
//! boundaries.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::context::node_metadata::{
    ColumnRef, IdentKey, ModelOutputSchema, TableKey, TableRef, TaintLabel,
};
use crate::ir::constraint_types::IrConstraintSet;
use crate::ir::normalize::{keys_read_alike, scoped_folding, NormalizationConfig};

/// Upstream facts for a single dbt model.
///
/// Keyed in [`ModelCatalog`] by the normalized resolved relation name
/// (e.g. `ANALYTICS.STAGING.STG_ORDERS`). When the lowerer encounters
/// a table ref whose canonical form matches this key it emits
/// `RelPlan::ModelRef` with `base_tables` from this entry.
#[derive(Clone, Debug)]
pub struct ModelEntry {
    /// The physical base tables that this model ultimately reads from.
    ///
    /// Corresponds to `CteColumnSchema::base_tables`. May contain
    /// multiple tables when the upstream model itself reads from
    /// multiple base tables (e.g. a model that joins two warehouse
    /// tables).
    ///
    /// Empty when the upstream model's `base_tables` was not resolved
    /// (e.g. the upstream itself reads from another unresolved model).
    pub base_tables: Vec<TableRef>,

    /// Pre-computed taint labels for the upstream model's output
    /// columns, keyed by upstream column name (normalized through
    /// [`IdentKey`]).
    ///
    /// See `lower_base_table_ref`'s `ModelRef`-emit path for how
    /// these are projected onto position-aligned per-output slots
    /// on [`crate::ir::plan::ResolvedModel`].
    pub taint_labels: HashMap<IdentKey, Vec<TaintLabel>>,

    /// Upstream column names whose output is known nullable
    /// (typically from a LEFT JOIN inside the upstream model's
    /// body). Mirrors [`ModelOutputSchema::nullable_columns`]
    /// (sibling field — IR-projected wire-format slot outside
    /// the nested `CteColumnSchema`).
    /// A [`crate::ir::plan::RelPlan::ModelRef`] output `ColumnId` is
    /// nullable when its upstream name appears here.
    pub nullable_columns: HashSet<IdentKey>,

    /// Upstream constraint set — column-level facts the upstream
    /// model's WHERE clauses or projections established (equality
    /// to a constant, range bounds, IS NOT NULL, etc.). Mirrors
    /// [`crate::context::node_metadata::CteColumnSchema::constraint_set`].
    /// Lets cross-model contradiction detection (Q-PROP-CONTRA)
    /// resolve upstream filters through `ref()` boundaries at a
    /// [`crate::ir::plan::RelPlan::ModelRef`].
    pub constraint_set: IrConstraintSet,

    /// Upstream column lineage — per output column name, the
    /// list of upstream source columns it derived from. Mirrors
    /// [`crate::context::node_metadata::CteColumnSchema::column_lineage`].
    /// Lets a downstream column be traced across the model boundary
    /// back to its physical source.
    pub column_lineage: Option<HashMap<IdentKey, Vec<ColumnRef>>>,

    /// Whether the upstream model's body contained any filtering
    /// (WHERE / QUALIFY / HAVING / filter on an ancestor).
    /// Mirrors [`crate::context::node_metadata::CteColumnSchema::has_filter`].
    /// Carried to `RelPlan::ModelRef`, so a query that reads from a
    /// pre-filtered model sees `has_filter = true` even when its own
    /// body has no filter clause.
    pub has_filter: bool,
}

impl ModelEntry {
    /// Build an entry from a projected [`ModelOutputSchema`] — the shared
    /// mapping every schema-driven inserter uses. `taint_labels` /
    /// `nullable_columns` come from the output's siblings; the rest from
    /// its nested `schema`.
    pub fn from_output_schema(output: &ModelOutputSchema) -> Self {
        ModelEntry {
            base_tables: output.schema.base_tables.clone(),
            taint_labels: output.taint_labels.clone(),
            nullable_columns: output.nullable_columns.clone(),
            constraint_set: output.schema.constraint_set.clone(),
            column_lineage: output.schema.column_lineage.clone(),
            has_filter: output.schema.has_filter,
        }
    }
}

/// Cross-model schema catalog for dbt model injection.
///
/// Built once per analysis run from `external_model_schemas` and
/// threaded through the lowering context via
/// `crate::ir::lower::LowerCtx`.  Empty (no model injection) when
/// `external_model_schemas` is `None`, which is the case for all
/// non-dbt analysis paths.
///
/// A catalog [`Self::as_of`] a point of its insertions reads the entries
/// inserted before it, sharing their store with the catalog it was taken
/// from.
///
/// A catalog may await models ([`Self::await_model`]): a reader of one that
/// finds no entry for it resolves to [`ModelResolution::Awaited`], and the
/// catalog notes the read ([`Self::take_awaited_reads`]). It then notes too
/// each read that finds no model ([`Self::take_unanswered_reads`]), and the
/// model each other read finds ([`Self::take_answered_reads`]).
#[derive(Clone, Debug, Default)]
pub struct ModelCatalog {
    relations: std::sync::Arc<Relations>,
    /// The insertions this catalog reads: those before this one; all where
    /// `None`.
    horizon: Option<u64>,
    /// What its readers found, where it awaits a model; a catalog taken as
    /// of a point notes nothing.
    reads: Option<std::sync::Arc<std::sync::Mutex<NotedReads>>>,
}

/// The reads a [`ModelCatalog`] notes.
#[derive(Debug, Default)]
struct NotedReads {
    /// The awaited relations readers resolved to.
    awaited: BTreeSet<TableKey>,
    /// The relations, as read, readers resolved to no model.
    unanswered: BTreeSet<TableKey>,
    /// The relations of the models readers found, as each was inserted.
    answered: BTreeSet<TableKey>,
}

/// What a reader of a relation finds of it in a [`ModelCatalog`].
#[derive(Clone, Copy, Debug)]
pub enum ModelResolution<'c> {
    /// A model inserted: the relation as written where it was inserted,
    /// with its entry.
    Model(&'c TableRef, &'c ModelEntry),
    /// A model the catalog awaits, whose entry is not there yet: the key of
    /// its relation.
    Awaited(&'c TableKey),
    /// No model the catalog holds or awaits.
    NoModel,
}

impl<'c> ModelResolution<'c> {
    /// The model inserted, with its entry, where the reader found one.
    pub fn model(self) -> Option<(&'c TableRef, &'c ModelEntry)> {
        match self {
            ModelResolution::Model(table, entry) => Some((table, entry)),
            ModelResolution::Awaited(_) | ModelResolution::NoModel => None,
        }
    }
}

/// The store of a [`ModelCatalog`]. A copy shares the relations' entries: an
/// insertion into one copies its own relation's.
#[derive(Clone, Debug, Default)]
struct Relations {
    /// Each relation, by its parts each folded, → each entry inserted for
    /// it, in insertion order.
    entries: im::OrdMap<TableKey, std::sync::Arc<Vec<std::sync::Arc<Inserted>>>>,
    /// The keys of the relations of each name, in the order of their first
    /// insertion.
    by_name: im::HashMap<IdentKey, std::sync::Arc<Vec<TableKey>>>,
    /// The folding the keys were made under, from the first key made inside
    /// a dialect scope.
    keyed_under: Option<NormalizationConfig>,
    /// How many entries were inserted.
    inserted: u64,
    /// The relations of the models awaited, by name.
    awaited: HashMap<IdentKey, BTreeSet<TableKey>>,
}

/// One entry inserted for a relation.
#[derive(Clone, Debug)]
struct Inserted {
    /// Its place among the catalog's insertions.
    at: u64,
    /// The relation as written.
    table: TableRef,
    entry: Entry,
}

/// What an insertion holds: an entry, or how to make it.
#[derive(Clone)]
enum Entry {
    Given(ModelEntry),
    /// Made the first time it is read, from the catalog as it stood when it
    /// was inserted; one that makes nothing is not there.
    Deferred(std::sync::Arc<Deferred>),
}

/// An entry made the first time it is read.
struct Deferred {
    made: std::sync::OnceLock<Option<ModelEntry>>,
    make: Box<MakeEntry>,
}

/// How a deferred entry is made, from the catalog as it stood when it was
/// inserted.
type MakeEntry = dyn Fn(&ModelCatalog) -> Option<ModelEntry> + Send + Sync;

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Entry::Given(entry) => f.debug_tuple("Given").field(entry).finish(),
            Entry::Deferred(deferred) => f
                .debug_tuple("Deferred")
                .field(&deferred.made.get())
                .finish(),
        }
    }
}

impl ModelCatalog {
    /// The key of `table`, made under the folding the catalog's keys were
    /// made under; a debug build refuses another.
    fn key(&mut self, table: &TableRef) -> TableKey {
        self.check_folding();
        let relations = self.relations_mut();
        if relations.keyed_under.is_none() {
            relations.keyed_under = scoped_folding();
        }
        TableKey::of(table)
    }

    fn check_folding(&self) {
        debug_assert!(
            keys_read_alike(&self.relations.keyed_under, |folding| *folding),
            "a model catalog was used under a folding its keys were not made under"
        );
    }

    /// The store, this catalog's own to change: copied where another
    /// catalog shares it, without the insertions this one does not read.
    fn relations_mut(&mut self) -> &mut Relations {
        let relations = std::sync::Arc::make_mut(&mut self.relations);
        if let Some(horizon) = self.horizon.take() {
            let entries = relations.entries.iter().filter_map(|(key, inserted)| {
                let before = inserted.iter().filter(|inserted| inserted.at < horizon);
                let before: Vec<_> = before.cloned().collect();
                (!before.is_empty()).then(|| (key.clone(), std::sync::Arc::new(before)))
            });
            let entries: im::OrdMap<_, _> = entries.collect();
            let by_name = relations.by_name.iter().filter_map(|(name, keys)| {
                let there = keys.iter().filter(|key| entries.contains_key(*key));
                let there: Vec<_> = there.cloned().collect();
                (!there.is_empty()).then(|| (name.clone(), std::sync::Arc::new(there)))
            });
            relations.by_name = by_name.collect();
            relations.entries = entries;
            relations.inserted = horizon;
        }
        relations
    }

    /// The relation `key` this catalog reads, as written, with its entry:
    /// the last one inserted before its horizon that is there.
    fn read(&self, key: &TableKey) -> Option<(&TableRef, &ModelEntry)> {
        self.relations
            .entries
            .get(key)?
            .iter()
            .rev()
            .filter(|inserted| self.reads(inserted.at))
            .find_map(|inserted| Some((&inserted.table, self.entry_of(inserted)?)))
    }

    /// The entry `inserted` holds, a deferred one made now if it was not
    /// made before; `None` where it makes nothing.
    fn entry_of<'c>(&'c self, inserted: &'c Inserted) -> Option<&'c ModelEntry> {
        match &inserted.entry {
            Entry::Given(entry) => Some(entry),
            Entry::Deferred(deferred) => deferred
                .made
                .get_or_init(|| {
                    (deferred.make)(&Self {
                        relations: std::sync::Arc::clone(&self.relations),
                        horizon: Some(inserted.at),
                        reads: None,
                    })
                })
                .as_ref(),
        }
    }

    /// Whether this catalog reads the insertion at `at`.
    fn reads(&self, at: u64) -> bool {
        self.horizon.is_none_or(|horizon| at < horizon)
    }

    /// How many entries were inserted into this catalog: the point
    /// [`Self::as_of`] takes for the catalog as it stands now. A deferred
    /// entry counts whether or not it makes an entry.
    pub fn insertions(&self) -> u64 {
        self.horizon.unwrap_or(self.relations.inserted)
    }

    /// This catalog as it stood when `insertions` entries had been inserted
    /// ([`Self::insertions`]): the entries inserted after are not read, and
    /// a relation one of them replaced reads its entry from before. It
    /// shares this catalog's store; inserting into it inserts into a copy.
    pub fn as_of(&self, insertions: u64) -> Self {
        Self {
            relations: std::sync::Arc::clone(&self.relations),
            horizon: Some(insertions.min(self.insertions())),
            reads: None,
        }
    }

    /// Drop the entries inserted after the first `insertions`
    /// ([`Self::insertions`]): a relation one of them replaced reads its
    /// entry from before again.
    pub fn retract(&mut self, insertions: u64) {
        self.horizon = Some(insertions.min(self.insertions()));
    }

    /// Build a `ModelCatalog` from the analyzer's `external_model_schemas`.
    ///
    /// Each key in `outputs` is a resolved relation name
    /// (e.g. `"analytics.staging.stg_orders"` or
    /// `"ANALYTICS.STAGING.STG_ORDERS"`), read as its dotted parts
    /// ([`Self::insert`]).
    ///
    /// `nullable_columns` and `taint_labels` are read from
    /// [`ModelOutputSchema`] siblings (they sit outside
    /// the nested [`crate::context::node_metadata::CteColumnSchema`]).
    /// `base_tables`, `constraint_set`, `column_lineage`, and
    /// `has_filter` live on the nested `schema`.
    pub fn from_external_schemas(
        outputs: &std::collections::HashMap<String, ModelOutputSchema>,
    ) -> Self {
        let mut catalog = Self::default();
        for (key, output) in outputs {
            catalog.insert(key, output);
        }
        catalog
    }

    /// Make what a reader of the relation `key` names reads of it, as
    /// [`Self::insert`] reads `key`: its last entry this catalog reads that
    /// is there, each deferred entry it passes over made. A batch caller
    /// makes, before a model is analysed, the entries the model reads.
    pub fn make(&self, key: &str) {
        self.check_folding();
        let _ = self.read(&TableKey::of(&relation_named(key)));
    }

    /// What a reader of `table` finds: the relation whose parts are all
    /// `table`'s, or, where `table` names fewer parts, the one relation,
    /// inserted or awaited, whose parts include them all (none where two
    /// do). An inserted relation is the model, as written where it was
    /// inserted, with its entry, and the read is noted by its key; an
    /// awaited one whose entry is not there is awaited, and the read is
    /// noted. A read that finds no model is noted too, by `table`'s key.
    pub fn resolve(&self, table: &TableRef) -> ModelResolution<'_> {
        self.check_folding();
        let reader = TableKey::of(table);
        if let Some((table, entry)) = self.read(&reader) {
            return self.answered_read(table, entry);
        }
        let awaited = self.relations.awaited.get(reader.name());
        if let Some(key) = awaited.and_then(|keys| keys.get(&reader)) {
            return self.awaited_read(key);
        }
        let inserted = self
            .relations
            .by_name
            .get(reader.name())
            .into_iter()
            .flat_map(|keys| keys.iter())
            .filter(|key| key.names(&reader))
            .filter_map(|key| self.read(key).map(|(t, e)| ModelResolution::Model(t, e)));
        let waiting = awaited
            .into_iter()
            .flatten()
            .filter(|key| key.names(&reader) && self.read(key).is_none())
            .map(ModelResolution::Awaited);
        let mut named = inserted.chain(waiting);
        match (named.next(), named.next()) {
            (Some(ModelResolution::Awaited(key)), None) => self.awaited_read(key),
            (Some(ModelResolution::Model(table, entry)), None) => self.answered_read(table, entry),
            (Some(only @ ModelResolution::NoModel), None) => only,
            (Some(_), Some(_)) | (None, None) | (None, Some(_)) => {
                self.note(|reads| reads.unanswered.insert(reader));
                ModelResolution::NoModel
            }
        }
    }

    /// A read of the awaited relation `key`, noted.
    fn awaited_read<'c>(&'c self, key: &'c TableKey) -> ModelResolution<'c> {
        self.note(|reads| reads.awaited.insert(key.clone()));
        ModelResolution::Awaited(key)
    }

    /// A read that found the model of `table`, with its entry, noted.
    fn answered_read<'c>(
        &'c self,
        table: &'c TableRef,
        entry: &'c ModelEntry,
    ) -> ModelResolution<'c> {
        self.note(|reads| reads.answered.insert(TableKey::of(table)));
        ModelResolution::Model(table, entry)
    }

    /// Note a read with `noting`, where the catalog notes reads.
    fn note(&self, noting: impl FnOnce(&mut NotedReads) -> bool) {
        if let Some(reads) = &self.reads {
            noting(
                &mut reads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }
    }

    /// The reads noted since the last call that `taken` takes.
    fn take_noted(
        &self,
        taken: impl FnOnce(&mut NotedReads) -> &mut BTreeSet<TableKey>,
    ) -> BTreeSet<TableKey> {
        self.reads
            .as_ref()
            .map(|reads| {
                std::mem::take(taken(
                    &mut reads
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ))
            })
            .unwrap_or_default()
    }

    /// Await the model whose relation `key` names, read as [`Self::insert`]
    /// reads it: until [`Self::settle`], a reader of it that finds no entry
    /// there resolves to [`ModelResolution::Awaited`]. Returns the key of
    /// the relation.
    pub fn await_model(&mut self, key: &str) -> TableKey {
        let key = self.key(&relation_named(key));
        self.relations_mut()
            .awaited
            .entry(key.name().clone())
            .or_default()
            .insert(key.clone());
        self.reads.get_or_insert_with(Default::default);
        key
    }

    /// Stop awaiting the model of the relation `key`: it was analyzed,
    /// whether or not an entry is there for it.
    pub fn settle(&mut self, key: &TableKey) {
        let awaited = &mut self.relations_mut().awaited;
        if let Some(keys) = awaited.get_mut(key.name()) {
            keys.remove(key);
            if keys.is_empty() {
                awaited.remove(key.name());
            }
        }
    }

    /// Whether the catalog awaits the model of the relation `key`.
    pub fn is_awaited(&self, key: &TableKey) -> bool {
        self.relations
            .awaited
            .get(key.name())
            .is_some_and(|keys| keys.contains(key))
    }

    /// The awaited relations readers of this catalog resolved to since the
    /// last call, each once.
    pub fn take_awaited_reads(&self) -> BTreeSet<TableKey> {
        self.take_noted(|reads| &mut reads.awaited)
    }

    /// The relations readers of this catalog resolved to no model since the
    /// last call, each once, by the key of the relation as read. Noted where
    /// the catalog awaits a model, as awaited reads are.
    pub fn take_unanswered_reads(&self) -> BTreeSet<TableKey> {
        self.take_noted(|reads| &mut reads.unanswered)
    }

    /// The relations of the models readers found since the last call, each
    /// as it was inserted, where the catalog awaits a model (it notes reads
    /// then).
    pub fn take_answered_reads(&self) -> BTreeSet<TableKey> {
        self.take_noted(|reads| &mut reads.answered)
    }

    /// The key of the relation `key` names, read as [`Self::insert`] reads
    /// it.
    pub fn key_of(&self, key: &str) -> TableKey {
        self.check_folding();
        TableKey::of(&relation_named(key))
    }

    /// Returns `true` when the catalog tells a reader nothing: nothing was
    /// inserted into what it reads, and it awaits no model. A deferred entry
    /// counts unmade, so a catalog that is not empty may still resolve no
    /// relation.
    pub fn is_empty(&self) -> bool {
        self.insertions() == 0 && self.relations.awaited.is_empty()
    }

    /// Iterate every relation, as written, with its entry, in the order of
    /// their folded parts. Used by cross-unit consumers (e.g. the impact
    /// graph) that walk the whole registry. Every deferred entry this
    /// catalog reads is made as the walk reaches it.
    pub fn entries(&self) -> impl Iterator<Item = (&TableRef, &ModelEntry)> + '_ {
        self.relations
            .entries
            .keys()
            .filter_map(|key| self.read(key))
    }

    /// The key of every relation [`Self::entries`] yields, each deferred
    /// entry this catalog reads made to know whether it is there.
    pub fn debug_keys(&self) -> Vec<String> {
        self.relations
            .entries
            .keys()
            .filter(|key| self.read(key).is_some())
            .map(TableKey::to_string)
            .collect()
    }

    /// Insert (or overwrite) one resolved model's schema under the relation
    /// `key` names, its dotted parts read as written. Lets a batch caller
    /// accumulate schemas across files in a single catalog instead of
    /// rebuilding it per file.
    pub fn insert(&mut self, key: &str, output: &ModelOutputSchema) {
        self.insert_at(
            &relation_named(key),
            Entry::Given(ModelEntry::from_output_schema(output)),
        );
    }

    /// Insert (or overwrite) `entry` under the relation `key` names, read
    /// as [`Self::insert`] reads it.
    pub fn insert_named_entry(&mut self, key: &str, entry: ModelEntry) {
        self.insert_at(&relation_named(key), Entry::Given(entry));
    }

    /// Insert, under the relation `key` names as [`Self::insert`] reads it,
    /// an entry made by `make` the first time a reader of the catalog reads
    /// it, from the catalog as it stands now; where `make` makes nothing,
    /// the insertion is not there. A batch caller defers what no model after
    /// it may read.
    pub fn defer(
        &mut self,
        key: &str,
        make: impl Fn(&ModelCatalog) -> Option<ModelEntry> + Send + Sync + 'static,
    ) {
        self.insert_at(
            &relation_named(key),
            Entry::Deferred(std::sync::Arc::new(Deferred {
                made: std::sync::OnceLock::new(),
                make: Box::new(make),
            })),
        );
    }

    /// Insert (or overwrite) a pre-built [`ModelEntry`] for the relation
    /// `table` names, each of its parts as written.
    ///
    /// The dbt-free counterpart to [`Self::insert`]: callers that
    /// synthesize an upstream schema directly (e.g. a producer registry
    /// built from a repo's own `CREATE TABLE` / CTAS statements) supply a
    /// `ModelEntry` without routing through the dbt-specific
    /// [`ModelOutputSchema`].
    pub fn insert_entry(&mut self, table: &TableRef, entry: ModelEntry) {
        self.insert_at(table, Entry::Given(entry));
    }

    /// Insert `entry` for the relation `table` names, each of its parts as
    /// written.
    fn insert_at(&mut self, table: &TableRef, entry: Entry) {
        let key = self.key(table);
        let relations = self.relations_mut();
        if !relations.entries.contains_key(&key) {
            let named = relations.by_name.entry(key.name().clone()).or_default();
            std::sync::Arc::make_mut(named).push(key.clone());
        }
        let at = relations.inserted;
        relations.inserted += 1;
        let inserted = Inserted {
            at,
            table: table.clone(),
            entry,
        };
        // A replaced entry stays: a catalog `as_of` an earlier point reads it.
        let entries = relations.entries.entry(key).or_default();
        std::sync::Arc::make_mut(entries).push(std::sync::Arc::new(inserted));
    }
}

/// The relation `key` names, its dotted parts read as written.
fn relation_named(key: &str) -> TableRef {
    let mut parts = crate::ir::lower_ddl::split_qualified(key);
    let name = parts.pop().unwrap_or_default();
    let mut table = TableRef::new(name);
    table.schema = parts.pop();
    table.db = parts.pop();
    table.server = (!parts.is_empty()).then(|| parts.join("."));
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::normalize::set_normalization_dialect;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn entry() -> ModelEntry {
        ModelEntry {
            base_tables: Vec::new(),
            taint_labels: HashMap::new(),
            nullable_columns: HashSet::new(),
            constraint_set: IrConstraintSet::new(),
            column_lineage: None,
            has_filter: false,
        }
    }

    /// The table `[[db.]schema.]name` names, each part as written.
    fn table(parts: &[&str]) -> TableRef {
        let (name, qualifiers) = parts.split_last().expect("a name");
        let mut table = TableRef::new(name.to_string());
        let mut qualifiers = qualifiers.iter().rev();
        table.schema = qualifiers.next().map(|part| part.to_string());
        table.db = qualifiers.next().map(|part| part.to_string());
        table
    }

    /// A catalog of one entry per relation of `relations`, each entry's
    /// filter flag telling it apart by its index's parity.
    fn catalog_of(relations: &[&[&str]]) -> ModelCatalog {
        let mut catalog = ModelCatalog::default();
        for (at, parts) in relations.iter().enumerate() {
            let mut marked = entry();
            marked.has_filter = at % 2 == 1;
            catalog.insert_entry(&table(parts), marked);
        }
        catalog
    }

    #[test]
    fn a_model_catalog_is_read_under_the_folding_its_keys_were_made_under() {
        let mut catalog = ModelCatalog::default();
        let postgres = set_normalization_dialect("postgresql");
        catalog.insert_entry(&table(&["prod", "a", "t"]), entry());
        assert!(catalog
            .resolve(&table(&["PROD", "A", "T"]))
            .model()
            .is_some());
        drop(postgres);

        let _snowflake = set_normalization_dialect("snowflake");
        let read = catch_unwind(AssertUnwindSafe(|| {
            catalog
                .resolve(&table(&["prod", "a", "t"]))
                .model()
                .is_some()
        }));
        let written = catch_unwind(AssertUnwindSafe(|| {
            catalog
                .clone()
                .insert_entry(&table(&["prod", "a", "u"]), entry())
        }));
        assert_eq!(
            (read.is_err(), written.is_err()),
            (cfg!(debug_assertions), cfg!(debug_assertions))
        );
    }

    #[test]
    fn a_reader_of_fewer_parts_resolves_to_the_one_relation_its_parts_name() {
        let _snowflake = set_normalization_dialect("snowflake");
        let filtered = |catalog: &ModelCatalog, parts: &[&str]| {
            catalog
                .resolve(&table(parts))
                .model()
                .map(|(_, entry)| entry.has_filter)
        };
        let one = catalog_of(&[&["prod", "a", "x"], &["prod", "a", "t"]]);
        assert_eq!(filtered(&one, &["t"]), Some(true));
        assert_eq!(filtered(&one, &["A", "T"]), Some(true));
        assert_eq!(filtered(&one, &["b", "t"]), None);
        assert_eq!(filtered(&one, &["other", "a", "t"]), None);

        // Two relations the parts name: none.
        let two = catalog_of(&[&["prod", "a", "t"], &["prod", "b", "t"]]);
        assert_eq!(filtered(&two, &["t"]), None);
        assert_eq!(filtered(&two, &["b", "t"]), Some(true));
        // A relation of exactly the reader's parts is the one it names.
        let exact = catalog_of(&[&["t"], &["prod", "a", "t"]]);
        assert_eq!(filtered(&exact, &["t"]), Some(false));
    }

    #[test]
    fn a_catalog_as_of_a_point_reads_the_entries_inserted_before_it() {
        let _snowflake = set_normalization_dialect("snowflake");
        let filtered = |catalog: &ModelCatalog, parts: &[&str]| {
            catalog
                .resolve(&table(parts))
                .model()
                .map(|(_, entry)| entry.has_filter)
        };
        // `t` (no filter), `u` (filter), then `t` replaced (filter).
        let mut catalog = catalog_of(&[&["prod", "a", "t"], &["prod", "a", "u"]]);
        let mut replaced = entry();
        replaced.has_filter = true;
        catalog.insert_entry(&table(&["prod", "a", "t"]), replaced);
        assert_eq!(catalog.insertions(), 3);

        let before = catalog.as_of(1);
        assert!(std::sync::Arc::ptr_eq(
            &before.relations,
            &catalog.relations
        ));
        assert_eq!(filtered(&before, &["t"]), Some(false));
        assert_eq!(filtered(&before, &["u"]), None);
        assert_eq!(before.debug_keys().len(), 1);
        assert_eq!(filtered(&catalog.as_of(2), &["t"]), Some(false));
        assert_eq!(filtered(&catalog.as_of(3), &["t"]), Some(true));
        assert_eq!(filtered(&catalog, &["t"]), Some(true));
        assert!(catalog.as_of(0).is_empty());
        assert_eq!(catalog.as_of(9).insertions(), 3);

        // Inserting into a view inserts into a copy of the catalog as it
        // stood, without the entries inserted after.
        let mut copy = catalog.as_of(1);
        copy.insert_entry(&table(&["prod", "a", "v"]), entry());
        assert!(!std::sync::Arc::ptr_eq(&copy.relations, &catalog.relations));
        assert_eq!(copy.insertions(), 2);
        assert_eq!(filtered(&copy, &["t"]), Some(false));
        assert_eq!(filtered(&copy, &["u"]), None);
        assert_eq!(filtered(&copy, &["v"]), Some(false));
        assert_eq!(filtered(&catalog, &["v"]), None);
    }

    // A deferred entry is made the first time it is read, once, from the
    // catalog as it stood when it was inserted; one never read is never
    // made.
    #[test]
    fn a_deferred_entry_is_made_once_when_first_read_from_the_catalog_before_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let _snowflake = set_normalization_dialect("snowflake");
        let made = Arc::new(AtomicUsize::new(0));
        let mut catalog = catalog_of(&[&["prod", "a", "t"]]);
        let counter = Arc::clone(&made);
        catalog.defer("prod.a.u", move |before: &ModelCatalog| {
            counter.fetch_add(1, Ordering::SeqCst);
            // Reads what was inserted before it, and nothing after.
            let mut made = entry();
            made.has_filter = before.resolve(&table(&["t"])).model().is_some()
                && before.resolve(&table(&["v"])).model().is_none();
            Some(made)
        });
        let unread = Arc::new(AtomicUsize::new(0));
        let never = Arc::clone(&unread);
        catalog.defer("prod.a.w", move |_: &ModelCatalog| {
            never.fetch_add(1, Ordering::SeqCst);
            Some(entry())
        });
        catalog.insert_entry(&table(&["prod", "a", "v"]), entry());
        assert_eq!(made.load(Ordering::SeqCst), 0);
        for _ in 0..2 {
            let read = catalog
                .resolve(&table(&["u"]))
                .model()
                .map(|(_, e)| e.has_filter);
            assert_eq!(read, Some(true));
        }
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert_eq!(unread.load(Ordering::SeqCst), 0);
        assert_eq!(catalog.insertions(), 4);
    }

    // Making a relation's entries makes what a reader of it reads, once: a
    // reader after reads them made.
    #[test]
    fn making_a_relations_entries_makes_what_a_reader_reads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let _snowflake = set_normalization_dialect("snowflake");
        let made = Arc::new(AtomicUsize::new(0));
        let mut catalog = ModelCatalog::default();
        for filter in [false, true] {
            let counter = Arc::clone(&made);
            catalog.defer("prod.a.t", move |_: &ModelCatalog| {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut made = entry();
                made.has_filter = filter;
                Some(made)
            });
        }
        catalog.make("prod.a.u");
        assert_eq!(made.load(Ordering::SeqCst), 0);
        catalog.make("PROD.A.T");
        assert_eq!(made.load(Ordering::SeqCst), 1);
        let read = catalog
            .resolve(&table(&["t"]))
            .model()
            .map(|(_, e)| e.has_filter);
        assert_eq!(read, Some(true));
        assert_eq!(made.load(Ordering::SeqCst), 1);
    }

    // A deferred entry that makes nothing is not there: the relation reads
    // the entry inserted for it before, and a reader of fewer parts reads
    // the one other relation its parts name.
    #[test]
    fn a_deferred_entry_that_makes_nothing_is_not_there() {
        let _snowflake = set_normalization_dialect("snowflake");
        let filtered = |catalog: &ModelCatalog, parts: &[&str]| {
            catalog
                .resolve(&table(parts))
                .model()
                .map(|(_, entry)| entry.has_filter)
        };
        // `prod.a.t` (no filter), `prod.b.t` (filter).
        let mut catalog = catalog_of(&[&["prod", "a", "t"], &["prod", "b", "t"]]);
        assert_eq!(filtered(&catalog, &["t"]), None);
        catalog.defer("prod.b.t", |_: &ModelCatalog| None);
        assert_eq!(filtered(&catalog, &["b", "t"]), Some(true));
        catalog.defer("prod.c.t", |_: &ModelCatalog| None);
        assert_eq!(filtered(&catalog, &["c", "t"]), None);
        assert_eq!(filtered(&catalog, &["t"]), None);

        let mut one = catalog_of(&[&["prod", "a", "x"]]);
        one.defer("prod.b.x", |_: &ModelCatalog| None);
        assert_eq!(filtered(&one, &["x"]), Some(false));
        assert_eq!(one.debug_keys().len(), 1);
        assert_eq!(one.entries().count(), 1);
    }

    // Counting a catalog's insertions makes no deferred entry, so one that
    // makes nothing counts; walking every relation makes each.
    #[test]
    fn a_deferred_entry_counts_unmade_and_a_walk_of_every_relation_makes_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let _snowflake = set_normalization_dialect("snowflake");
        let made = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&made);
        let mut catalog = ModelCatalog::default();
        catalog.defer("prod.a.t", move |_: &ModelCatalog| {
            counter.fetch_add(1, Ordering::SeqCst);
            None
        });
        assert_eq!((catalog.is_empty(), catalog.insertions()), (false, 1));
        assert_eq!(made.load(Ordering::SeqCst), 0);
        assert_eq!(catalog.entries().count(), 0);
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert!(catalog.debug_keys().is_empty());
        assert!(catalog.resolve(&table(&["t"])).model().is_none());
        assert_eq!(made.load(Ordering::SeqCst), 1);
    }

    // A reader of an awaited model with no entry resolves to it awaited, and
    // the read is noted once; settled, the relation is no model; one with an
    // entry is the model.
    #[test]
    fn a_reader_of_an_awaited_model_resolves_to_it_awaited_and_is_noted() {
        let _snowflake = set_normalization_dialect("snowflake");
        let awaited = |catalog: &ModelCatalog, parts: &[&str]| match catalog.resolve(&table(parts))
        {
            ModelResolution::Awaited(key) => Some(key.to_string()),
            ModelResolution::Model(..) | ModelResolution::NoModel => None,
        };
        let mut catalog = catalog_of(&[&["prod", "a", "t"]]);
        assert!(catalog.take_awaited_reads().is_empty());
        let u = catalog.await_model("prod.a.u");
        let t = catalog.await_model("prod.a.t");
        assert!(!catalog.is_empty() && catalog.is_awaited(&u));
        assert_eq!(awaited(&catalog, &["prod", "a", "u"]), Some(u.to_string()));
        assert_eq!(awaited(&catalog, &["U"]), Some(u.to_string()));
        assert_eq!(awaited(&catalog, &["b", "u"]), None);
        // An awaited relation with an entry is the model.
        assert_eq!(awaited(&catalog, &["t"]), None);
        assert!(catalog.resolve(&table(&["t"])).model().is_some());
        assert_eq!(catalog.take_awaited_reads(), BTreeSet::from([u.clone()]));
        assert!(catalog.take_awaited_reads().is_empty());

        // A catalog as of a point awaits the same models and notes nothing.
        let view = catalog.as_of(1);
        assert_eq!(awaited(&view, &["u"]), Some(u.to_string()));
        assert!(catalog.take_awaited_reads().is_empty());

        catalog.settle(&u);
        catalog.settle(&t);
        assert!(!catalog.is_awaited(&u));
        assert!(matches!(
            catalog.resolve(&table(&["u"])),
            ModelResolution::NoModel
        ));
        assert!(catalog.take_awaited_reads().is_empty());
        assert!(ModelCatalog::default().is_empty());
        let mut only_awaited = ModelCatalog::default();
        only_awaited.await_model("prod.a.u");
        assert!(!only_awaited.is_empty() && only_awaited.insertions() == 0);
    }

    // A read that finds no model is noted by the key of the relation as read,
    // once, where the catalog awaits a model: a relation it holds no model
    // of, or one a reader of fewer parts names twice. A catalog as of a
    // point notes nothing.
    #[test]
    fn a_read_that_finds_no_model_is_noted_where_the_catalog_awaits_one() {
        let _snowflake = set_normalization_dialect("snowflake");
        let mut catalog = catalog_of(&[&["prod", "a", "t"]]);
        assert!(catalog
            .resolve(&table(&["prod", "a", "x"]))
            .model()
            .is_none());
        assert!(catalog.take_unanswered_reads().is_empty());
        catalog.await_model("prod.a.u");
        catalog.await_model("prod.b.t");
        for parts in [
            &["prod", "a", "x"][..],
            &["x"],
            &["x"],
            &["t"],
            &["prod", "a", "t"],
            &["u"],
        ] {
            let _ = catalog.resolve(&table(parts));
        }
        assert_eq!(
            catalog.take_unanswered_reads(),
            BTreeSet::from([
                catalog.key_of("prod.a.x"),
                catalog.key_of("x"),
                catalog.key_of("t"),
            ])
        );
        assert!(catalog.take_unanswered_reads().is_empty());
        assert_eq!(catalog.take_awaited_reads().len(), 1);
        let view = catalog.as_of(1);
        assert!(matches!(
            view.resolve(&table(&["y"])),
            ModelResolution::NoModel
        ));
        assert!(catalog.take_unanswered_reads().is_empty());
    }

    // A reader of fewer parts names one relation among those inserted and
    // those awaited: one of each it names is none.
    #[test]
    fn a_reader_of_fewer_parts_counts_the_awaited_relations_it_names() {
        let _snowflake = set_normalization_dialect("snowflake");
        let mut catalog = catalog_of(&[&["prod", "a", "t"]]);
        catalog.await_model("prod.b.t");
        assert!(matches!(
            catalog.resolve(&table(&["t"])),
            ModelResolution::NoModel
        ));
        assert!(catalog.resolve(&table(&["a", "t"])).model().is_some());
        assert!(matches!(
            catalog.resolve(&table(&["b", "t"])),
            ModelResolution::Awaited(_)
        ));
        assert_eq!(catalog.take_awaited_reads().len(), 1);
    }

    // Retracting the entries inserted after a point drops them: a replaced
    // relation reads its entry from before, and an insertion after follows
    // the point.
    #[test]
    fn retracting_drops_the_entries_inserted_after_a_point() {
        let _snowflake = set_normalization_dialect("snowflake");
        let filtered = |catalog: &ModelCatalog, parts: &[&str]| {
            catalog
                .resolve(&table(parts))
                .model()
                .map(|(_, entry)| entry.has_filter)
        };
        let mut catalog = catalog_of(&[&["prod", "a", "t"]]);
        catalog.await_model("prod.a.u");
        let point = catalog.insertions();
        let mut replaced = entry();
        replaced.has_filter = true;
        catalog.insert_entry(&table(&["prod", "a", "t"]), replaced);
        catalog.insert_entry(&table(&["prod", "a", "u"]), entry());
        assert_eq!(filtered(&catalog, &["t"]), Some(true));
        catalog.retract(point);
        assert_eq!(catalog.insertions(), point);
        assert_eq!(filtered(&catalog, &["t"]), Some(false));
        assert!(matches!(
            catalog.resolve(&table(&["u"])),
            ModelResolution::Awaited(_)
        ));
        catalog.insert_entry(&table(&["prod", "a", "v"]), entry());
        assert_eq!(catalog.insertions(), point + 1);
        assert_eq!(catalog.debug_keys().len(), 2);
        assert_eq!(catalog.take_awaited_reads().len(), 1);
    }

    #[test]
    fn quoted_parts_that_differ_in_case_are_two_relations() {
        for dialect in ["snowflake", "postgresql", "mysql", "bigquery"] {
            let _folding = set_normalization_dialect(dialect);
            let quote = |name: &str| match dialect {
                "mysql" | "bigquery" => format!("`{name}`"),
                _ => format!("\"{name}\""),
            };
            let (mixed, upper) = (quote("MyT"), quote("MYT"));
            let catalog = catalog_of(&[&["prod", "a", &mixed], &["prod", "a", &upper]]);
            assert_eq!(catalog.debug_keys().len(), 2, "{dialect}");
            for (name, filter) in [(&mixed, false), (&upper, true)] {
                assert_eq!(
                    catalog
                        .resolve(&table(&["prod", "a", name]))
                        .model()
                        .map(|(_, entry)| entry.has_filter),
                    Some(filter),
                    "{dialect} {name}"
                );
            }
        }
        // T-SQL compares a quoted part in any case: the two are one.
        let _folding = set_normalization_dialect("mssql");
        let catalog = catalog_of(&[&["prod", "a", "\"MyT\""], &["prod", "a", "\"MYT\""]]);
        assert_eq!(catalog.debug_keys().len(), 1);
    }
}
