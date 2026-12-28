// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A write's target and the tables a statement names: the target row, clause
//! scopes, catalogued tables and the columns they list.

use super::*;
use crate::catalog::{CatalogColumn, CatalogTable};
use crate::context::node_metadata::{IdentKey, TableKey, TableRef};
use crate::ir::column::ColumnId;
use crate::ir::normalize::NameKind;
use crate::ir::plan::RelPlan;
use crate::ir::scalar::ScalarExpr;
use crate::ir::visitor::RelPlanMutator;
use std::collections::{BTreeMap, HashMap};

impl<'src> LowerCtx<'src> {
    /// Make the DML target nameable from here to the end of the
    /// statement: a qualifier names it by `alias` or by the table's
    /// name. An unqualified name reads it in the clauses lowered under
    /// [`Self::with_target_row`]. Called once the clauses that read no
    /// row of the target are lowered: an `INSERT`'s source and a
    /// `MERGE`'s `USING` source. A bare name those clauses left
    /// unattributed leaves the name cache, so a later reference
    /// resolves afresh. `sources` says how the statement's FROM sources
    /// stand to the target.
    pub(super) fn name_dml_target(
        &mut self,
        target: &TableRef,
        one_name: bool,
        alias: Option<IdentKey>,
        target_node: crate::ast::NodeId,
        sources: TargetSources,
    ) {
        self.remembered.retain(|_, kept| match kept.answer {
            RememberedAnswer::Unattributed(_) => false,
            RememberedAnswer::Clear(_) | RememberedAnswer::Ambiguous => true,
        });
        self.bindings.retain(|_, bound| match bound {
            BoundName::Unplaced(_) => false,
            BoundName::Parameter(_) | BoundName::Merged(_) => true,
        });
        self.dml_targets.push(DmlTarget {
            node: target_node,
            table: target.clone(),
            alias,
            name: IdentKey::new_as(&target.name, crate::dialect::NameKind::TableAlias),
            one_name,
            level: self.outer_alias_frames.len(),
            sources,
        });
    }

    /// Reads, with `read`, the column list of a write into `target`, whose
    /// entries may be qualified by its name or `alias`.
    pub(super) fn in_column_list_of<T>(
        &mut self,
        target: &TableRef,
        alias: Option<IdentKey>,
        target_node: crate::ast::NodeId,
        read: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.dml_targets.push(DmlTarget {
            node: target_node,
            table: target.clone(),
            alias,
            name: IdentKey::new_as(&target.name, crate::dialect::NameKind::TableAlias),
            one_name: false,
            level: self.outer_alias_frames.len(),
            sources: TargetSources::BesideTarget,
        });
        let read = read(self);
        self.dml_targets.pop();
        read
    }

    /// The source `qualifier` names and the number of subquery
    /// boundaries out it is, 0 in the current block: a source of the
    /// block, else the DML target named in it, else the same of each
    /// enclosing block, innermost first. None where the innermost thing
    /// of the name is a proposed row, which is no source.
    pub(super) fn qualified_source(
        &self,
        qualifier: &IdentKey,
    ) -> Option<(u32, crate::ast::NodeId)> {
        let (depth, named) = self.named_in_blocks(qualifier).next()?;
        let node = match named {
            QualifiedName::Source(node) | QualifiedName::Target(node) => node,
            QualifiedName::Proposed => return None,
        };
        Some((u32::try_from(depth).ok()?, node))
    }

    /// The number of subquery boundaries out the proposed row
    /// `qualifier` names is, where the innermost thing of the name is
    /// one.
    pub(super) fn qualified_proposed_row(&self, qualifier: &IdentKey) -> Option<u32> {
        match self.named_in_blocks(qualifier).next()? {
            (depth, QualifiedName::Proposed) => u32::try_from(depth).ok(),
            (_, QualifiedName::Source(_) | QualifiedName::Target(_)) => None,
        }
    }

    /// What `qualifier` names in the current block and in each enclosing
    /// one that answers to it, innermost first, with the number of
    /// subquery boundaries out the block is; then, innermost first, the
    /// source of each block that answers to nothing of the name but
    /// reads its table under an alias that hides it.
    pub(super) fn named_in_blocks<'a>(
        &'a self,
        qualifier: &'a IdentKey,
    ) -> impl Iterator<Item = (usize, QualifiedName)> + 'a {
        let level = self.outer_alias_frames.len();
        // One block per level, so `depth` never exceeds `level`.
        let mut blocks = std::iter::once(&self.from_aliases)
            .chain(self.outer_alias_frames.iter().rev())
            .enumerate();
        // Each block is asked once; the sources it hides wait until every
        // block is asked.
        let mut hidden = Vec::new();
        let mut hidden_left: Option<std::vec::IntoIter<(usize, QualifiedName)>> = None;
        std::iter::from_fn(move || {
            for (depth, aliases) in blocks.by_ref() {
                match self.named_in_block(aliases, level - depth, qualifier) {
                    Some(named) => return Some((depth, named)),
                    None => {
                        if let Some(source) = aliases.get(qualifier) {
                            hidden.push((depth, QualifiedName::Source(*source)));
                        }
                    }
                }
            }
            hidden_left
                .get_or_insert_with(|| std::mem::take(&mut hidden).into_iter())
                .next()
        })
    }

    /// What `qualifier` names in the block under `level` correlation
    /// frames whose sources are registered in `aliases`: the row the
    /// block's `INSERT` proposes, while its conflict action is lowered,
    /// else a source, else the DML target named in the block. The
    /// target also answers where the qualifier is only the table name
    /// of a source read under an alias, which hides that name.
    pub(super) fn named_in_block(
        &self,
        aliases: &HashMap<IdentKey, crate::ast::NodeId>,
        level: usize,
        qualifier: &IdentKey,
    ) -> Option<QualifiedName> {
        let proposed = self.proposed.as_ref().is_some_and(|row| {
            row.readable && row.level == level && row.name.as_ref() == Some(qualifier)
        });
        if proposed {
            return Some(QualifiedName::Proposed);
        }
        if let Some(source) = self.answering_to(aliases, qualifier) {
            return Some(QualifiedName::Source(source));
        }
        self.dml_targets
            .iter()
            .rev()
            .find(|target| {
                target.level == level
                    && (target.alias.as_ref() == Some(qualifier) || &target.name == qualifier)
            })
            .map(|target| QualifiedName::Target(target.node))
    }

    /// The source registered in `aliases` that answers to `name`: the
    /// one read under it as its alias, or as its table's name under no
    /// alias. An alias hides the name of the table it is read under.
    pub(super) fn answering_to(
        &self,
        aliases: &HashMap<IdentKey, crate::ast::NodeId>,
        name: &IdentKey,
    ) -> Option<crate::ast::NodeId> {
        let source = *aliases.get(name)?;
        let hidden = self
            .source_aliases
            .get(&source)
            .is_some_and(|alias| alias != name);
        (!hidden).then_some(source)
    }

    /// The node of the DML target named in the current block.
    pub(super) fn block_dml_target(&self) -> Option<crate::ast::NodeId> {
        self.block_dml_target_ref().map(|target| target.node)
    }

    /// The DML target named in the current block.
    pub(super) fn block_dml_target_ref(&self) -> Option<&DmlTarget> {
        let level = self.outer_alias_frames.len();
        self.dml_targets
            .iter()
            .rev()
            .find(|target| target.level == level)
    }

    /// The scope of the clause being lowered, as [`Self::holder`] reads
    /// it: the FROM sources of the current block the clause reads first
    /// with the scope entries they list, and the block's DML target
    /// where it is a source there. `merged` is what the block's joins
    /// make of the name read there, `aliased` whether a select alias of
    /// it is readable, `quoted` whether it is written quoted, and `target`
    /// how the block's target stands there.
    pub(super) fn clause_read<'a>(
        &'a self,
        merged: Option<CachedName>,
        aliased: bool,
        quoted: bool,
        target: TargetIn<'a>,
    ) -> ScopeRead<'a> {
        let first = match self.clause.sources {
            ClauseSources::Block => 0,
            ClauseSources::Join { first, .. } => first.entries,
            ClauseSources::NoSource => self.from_scope.len(),
        };
        ScopeRead {
            sources: self.sources_in_scope(),
            entries: self.from_scope.part(first..self.from_scope.len()),
            merged,
            aliased,
            quoted,
            target: target.beside(),
        }
    }

    /// What holds a bare `name` among the sources in scope in the clause
    /// being lowered ([`Self::holder`] over [`Self::clause_read`]), with
    /// the nodes the block's DML target is read through there.
    pub(super) fn held_in_clause(
        &self,
        name: &IdentKey,
        merged: Option<CachedName>,
        aliased: bool,
        quoted: bool,
    ) -> (Holder, ClauseTarget) {
        let (scope, target) = self.clause_scope(merged, aliased, quoted);
        (self.holder(name, &scope), target.nodes())
    }

    /// The scope of the clause being lowered ([`Self::clause_read`]), with
    /// how the block's DML target stands there.
    pub(super) fn clause_scope(
        &self,
        merged: Option<CachedName>,
        aliased: bool,
        quoted: bool,
    ) -> (ScopeRead<'_>, TargetIn<'_>) {
        let level = self.outer_alias_frames.len();
        let sources = self.sources_in_scope();
        let target = self.target_among(level, self.clause.target, &self.from_aliases, sources);
        (self.clause_read(merged, aliased, quoted, target), target)
    }

    /// How the DML target named in the block under `level` correlation
    /// frames stands among `sources` in a clause it stands in as `row`
    /// says ([`Self::target_in`]).
    pub(super) fn target_among(
        &self,
        level: usize,
        row: TargetRow,
        aliases: &HashMap<IdentKey, crate::ast::NodeId>,
        sources: &[crate::ast::NodeId],
    ) -> TargetIn<'_> {
        let block_target = self
            .dml_targets
            .iter()
            .rev()
            .find(|target| target.level == level);
        match block_target {
            Some(target) => self.target_in(target, row, aliases, sources),
            None => TargetIn::Absent,
        }
    }

    /// How `target` stands among `sources` in a clause it stands in as
    /// `row` says. It is a source of its own beside them unless the
    /// statement names it by a FROM source of the block: the source
    /// registered in `aliases` that answers to the name the target is
    /// written under, or one of `sources`, where it is the target's row
    /// ([`Self::is_target_row`]).
    pub(super) fn target_in<'a>(
        &'a self,
        target: &'a DmlTarget,
        row: TargetRow,
        aliases: &HashMap<IdentKey, crate::ast::NodeId>,
        sources: &[crate::ast::NodeId],
    ) -> TargetIn<'a> {
        match row {
            TargetRow::Absent => return TargetIn::Absent,
            TargetRow::AfterSources | TargetRow::Returned | TargetRow::ReturnedStar => {}
        }
        // The target's table is resolved here, once for the scope: every
        // FROM source is compared with it and the name is asked of it.
        let beside = TargetSource {
            target,
            row,
            table: self.catalogued_table(&target.table),
        };
        match target.sources {
            TargetSources::BesideTarget => return TargetIn::Beside(beside),
            TargetSources::MayNameTarget => {}
        }
        let written = target.alias.as_ref().unwrap_or(&target.name);
        let answering = self.answering_to(aliases, written);
        let named = answering
            .into_iter()
            .chain(sources.iter().copied())
            .find(|source| self.is_target_row(*source, &beside, answering == Some(*source)));
        match named {
            Some(source) => TargetIn::Source(source),
            None => TargetIn::Beside(beside),
        }
    }

    /// Whether the FROM source `source` is the row of `target`, the
    /// target of a statement that may name its target by a source;
    /// `answers` says the source answers to the name the target is
    /// written under. A source read under that name as its alias is,
    /// where the target is written as one name, which an alias is. A
    /// table is where it is the target's table
    /// ([`Self::reads_target_table`]). Any other source is where it
    /// answers to the target written as one name.
    pub(super) fn is_target_row(
        &self,
        source: crate::ast::NodeId,
        target: &TargetSource<'_>,
        answers: bool,
    ) -> bool {
        let written = &target.target.table;
        let as_alias = answers && (target.target.alias.is_some() || target.target.one_name);
        if as_alias && self.source_aliases.contains_key(&source) {
            return true;
        }
        let Some(read) = self.scan_table_refs.get(&source) else {
            return as_alias;
        };
        self.reads_target_table(read, written, target.table, answers)
    }

    /// Whether a source reading the table `read` names reads the table of
    /// a write's target written as `written`, which the catalog resolves
    /// to `written_table`; `answers` says the source answers to the name
    /// the target is written under. It does where the catalog resolves
    /// both to one table; where it resolves neither, where the two are
    /// written alike, or the source answers and the two write no part of
    /// the name otherwise: a part they write otherwise names two tables.
    pub(super) fn reads_target_table(
        &self,
        read: &TableRef,
        written: &TableRef,
        written_table: Option<&CatalogTable>,
        answers: bool,
    ) -> bool {
        match self.table_pair(read, written, written_table) {
            TablePair::Same => true,
            TablePair::Different => false,
            TablePair::Unresolved => {
                read == written
                    || (answers && TableKey::of(read).agrees_with(&TableKey::of(written)))
            }
        }
    }

    /// The table the catalog knows `table_ref` as: the session's
    /// defaults fill the parts the reference omits, and the catalog
    /// infers the rest where one table answers. Where it has none, or
    /// none is attached, the relation an earlier statement of the script
    /// made under the name. None where neither has such a table.
    pub(super) fn catalogued_table(&self, table_ref: &TableRef) -> Option<&'src CatalogTable> {
        self.relations
            .catalogued_table(self.catalog_index, table_ref, &self.session)
    }

    /// The table the scan or write target `node` of `table_ref` reads:
    /// [`Self::catalogued_table`] for a name of the catalog; for a session's
    /// own name, the relation the script made under it; for the rows of a
    /// trigger's table, that table; none for any other name the catalog is
    /// never asked for ([`Uncatalogued`]).
    pub(super) fn source_table(
        &self,
        node: crate::ast::NodeId,
        table_ref: &TableRef,
    ) -> Option<&'src CatalogTable> {
        match self.uncatalogued_sources.get(&node) {
            None => self.catalogued_table(table_ref),
            Some(Uncatalogued::SessionOwn) => {
                self.relations
                    .catalogued_table(None, table_ref, &self.session)
            }
            Some(Uncatalogued::TriggerRows) => {
                let rows = self.relations.trigger_rows(&table_ref.name)?;
                let mut tables = rows.tables();
                match (tables.next(), tables.next()) {
                    (Some(table), None) => self.catalogued_table(table),
                    (None, _) | (Some(_), Some(_)) => None,
                }
            }
            Some(Uncatalogued::Unread) => None,
        }
    }

    /// The table the scan or write target `node` of `table_ref` reads, where
    /// only the rows earlier statements wrote into it are known.
    pub(super) fn written_table(
        &self,
        node: crate::ast::NodeId,
        table_ref: &TableRef,
    ) -> Option<&'src CatalogTable> {
        match self.uncatalogued_sources.get(&node) {
            None => self
                .relations
                .written_table(self.catalog_index, table_ref, &self.session),
            Some(Uncatalogued::SessionOwn) => {
                self.relations.written_table(None, table_ref, &self.session)
            }
            Some(Uncatalogued::Unread | Uncatalogued::TriggerRows) => None,
        }
    }

    /// The labels of a model's columns: `computed`, what its analysis gave
    /// each, and each tag the catalog declares on the column of the
    /// relation `relation` the model builds, or on the relation itself.
    pub(super) fn with_catalog_tags(
        &self,
        relation: &TableRef,
        computed: &HashMap<IdentKey, Vec<crate::context::node_metadata::TaintLabel>>,
    ) -> HashMap<IdentKey, Vec<crate::context::node_metadata::TaintLabel>> {
        let mut labels = computed.clone();
        let Some(catalog_table) = self.catalogued_table(relation) else {
            return labels;
        };
        let source_table = relation.canonical();
        for column in &catalog_table.columns {
            for tag in column.tags.iter().chain(&catalog_table.tags) {
                let label = crate::context::node_metadata::TaintLabel {
                    tag_name: tag.qualified_name(),
                    tag_value: tag.tag_value.clone(),
                    source_table: source_table.clone(),
                    source_column: column.name.name.clone(),
                };
                let own = labels
                    .entry(IdentKey::new_as(&column.name.name, NameKind::Column))
                    .or_default();
                if !own.contains(&label) {
                    own.push(label);
                }
            }
        }
        labels
    }

    /// The columns listed for `table` where they are every column it has:
    /// with a catalog, where it lists every column of its tables
    /// ([`CatalogIndex::listed_columns`]); without one, of a relation an
    /// earlier statement made with every column known. Never where an
    /// earlier statement of the script changed them in a way not read.
    pub(super) fn listed_columns(
        &self,
        table: &'src CatalogTable,
    ) -> Option<&'src [CatalogColumn]> {
        let listed = match self.catalog_index {
            Some(index) => index.listed_columns(table)?,
            None => table.columns.as_slice(),
        };
        self.relations.lists_every_column(table).then_some(listed)
    }

    /// Whether the catalog says which columns the catalogued `table` has:
    /// it lists every column of each table, and lists some for this one
    /// (an entry that lists none says only that the table exists).
    pub(super) fn columns_known(&self, table: &'src CatalogTable) -> bool {
        self.listed_columns(table)
            .is_some_and(|columns| !columns.is_empty())
    }

    /// Whether the catalogued `table` declares a column `name`: a column
    /// the catalog names is the table's. `None` for any other name where
    /// its columns are not known ([`Self::columns_known`]).
    pub(super) fn declares(&self, table: &'src CatalogTable, name: &IdentKey) -> Option<bool> {
        let named = table
            .columns
            .iter()
            .any(|column| IdentKey::new_as(&column.name.name, NameKind::Column) == *name);
        (named || self.columns_known(table)).then_some(named)
    }

    /// How the tables `first` and `second` name compare, as the catalog
    /// resolves each; `second_table` is what it resolves `second` to.
    /// Two references the catalog resolves to one table are that table
    /// only where they name one server.
    pub(super) fn table_pair(
        &self,
        first: &TableRef,
        second: &TableRef,
        second_table: Option<&CatalogTable>,
    ) -> TablePair {
        let one_server = first.same_server(second);
        match (self.catalogued_table(first), second_table) {
            (Some(first), Some(second)) if one_server && std::ptr::eq(first, second) => {
                TablePair::Same
            }
            (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => TablePair::Different,
            (None, None) => TablePair::Unresolved,
        }
    }

    /// What holds an unqualified `name` in `scope`, sources of one block
    /// in scope together. A block's own clause, a read in a `RETURNING`
    /// list, directly or through a star, the sources before a join, one
    /// side of a join and the scope of an enclosing block are all
    /// answered here.
    ///
    /// The FROM sources hold, the first of: the merged column of a join
    /// among them; the column one of them lists under the name, or
    /// several where another source is known to have the name too
    /// ([`Self::listed_elsewhere`]); a readable select alias of the name;
    /// several, where a join merges the name and a source outside it is
    /// known to have it; the catalog's verdict over the tables. The
    /// target, where it is a source in the scope, is one more holder: a
    /// name the catalog declares on it and the FROM sources hold is held
    /// by several. A name neither is known to hold goes to a source that
    /// could have it: the target of a `RETURNING` list, unless a star of
    /// it reads the name and a FROM source could have it too; else the
    /// only FROM source that could have it, every other being known not
    /// to, unless several are read and the name names a row in scope;
    /// else, where no FROM source could have it, the target; and to none
    /// where several FROM sources could, or the only one could hold it
    /// only as a value column of its pivot
    /// ([`Self::may_be_a_pivoted_value`]).
    pub(super) fn holder(&self, name: &IdentKey, scope: &ScopeRead<'_>) -> Holder {
        let (listed, merged_twice) = match scope.merged {
            Some(CachedName::Merged(column)) => (Some(column), false),
            Some(CachedName::Ambiguous) => (None, true),
            Some(CachedName::Parameter(_) | CachedName::Unattributed(_)) | None => {
                let listed = scope_lookup(scope.entries, None, name);
                if listed.is_some() && self.listed_elsewhere(name, scope) {
                    return Holder::Several;
                }
                (listed, false)
            }
        };
        // A table known to lack the name could still hold it as a value
        // column of the pivot it stands under.
        let pivoted =
            |source: &crate::ast::NodeId| self.may_be_a_pivoted_value(*source, name, scope.quoted);
        // What the FROM sources are known to hold, and which of them could
        // hold a name none is known to. No column of a pivoted table is
        // the name, so such a source is never chosen. Among several
        // sources, one is chosen by elimination only for a name that
        // names no row in scope, which the name may be instead.
        let eliminates = |node: &crate::ast::NodeId| {
            !scope.sources.iter().any(pivoted)
                && (scope.sources == [*node] || self.named_in_blocks(name).next().is_none())
        };
        let (known, could) = match listed {
            Some(column) => (Some(Holder::Listed(column)), CouldHold::Nothing),
            None if scope.aliased => return Holder::Alias,
            None if merged_twice => return Holder::Several,
            None => match self.classify_unqualified_column_resolution(name, scope.sources) {
                UnqualifiedColumnResolution::Ambiguous => return Holder::Several,
                UnqualifiedColumnResolution::Unique(node) => {
                    (Some(Holder::Of(node)), CouldHold::Nothing)
                }
                UnqualifiedColumnResolution::Only(node) if eliminates(&node) => {
                    (None, CouldHold::Only(node))
                }
                UnqualifiedColumnResolution::Only(_) | UnqualifiedColumnResolution::None => {
                    (None, CouldHold::Unchosen)
                }
                UnqualifiedColumnResolution::Absent => match scope.sources.iter().any(pivoted) {
                    true => (None, CouldHold::Unchosen),
                    false => (None, CouldHold::Nothing),
                },
            },
        };
        let unchosen = || match could {
            CouldHold::Only(node) => Holder::Of(node),
            CouldHold::Nothing | CouldHold::Unchosen => Holder::Unknown,
        };
        let some_could = match could {
            CouldHold::Only(_) | CouldHold::Unchosen => true,
            CouldHold::Nothing => false,
        };
        let Some(TargetSource { target, row, table }) = scope.target else {
            return match (known, some_could) {
                (Some(holder), true | false) => holder,
                (None, true) => unchosen(),
                (None, false) => Holder::Absent,
            };
        };
        match (known, table.and_then(|table| self.declares(table, name))) {
            (Some(_), Some(true)) => Holder::Several,
            (Some(holder), Some(false) | None) => holder,
            (None, Some(true)) => Holder::Of(target.node),
            // The catalog does not say what the target declares.
            (None, None) => match (some_could, row) {
                (true, TargetRow::AfterSources | TargetRow::Absent) => unchosen(),
                (true, TargetRow::ReturnedStar) => Holder::Unknown,
                (true, TargetRow::Returned)
                | (
                    false,
                    TargetRow::AfterSources
                    | TargetRow::Absent
                    | TargetRow::Returned
                    | TargetRow::ReturnedStar,
                ) => Holder::Of(target.node),
            },
            (None, Some(false)) => match some_could {
                true => unchosen(),
                false => Holder::Absent,
            },
        }
    }

    /// Whether a source of `scope` other than the one whose column an
    /// unqualified `name` first reads among the scope's entries is known
    /// to have the name: another source lists it, or what
    /// [`Self::classify_unqualified_column_resolution`] reads (the
    /// catalog, a model's export, a table function's columns, an alias's
    /// column list) gives it to another. A column no FROM item is
    /// recorded as listing (an `UNNEST`'s value) is a source of its own.
    /// A wrapper's column, or such a column, is answered by the entries
    /// alone: the sources under the wrapper are not asked.
    pub(super) fn listed_elsewhere(&self, name: &IdentKey, scope: &ScopeRead<'_>) -> bool {
        let mut named = scope.entries.named(name);
        let Some(first) = named.next() else {
            return false;
        };
        let lister = |entry: &FromScopeEntry| entry.item.ok_or(entry.column_id);
        if named.any(|entry| lister(entry) != lister(first)) {
            return true;
        }
        let Some(item) = first.item.filter(|_| !first.wrapped) else {
            return false;
        };
        match self.classify_unqualified_column_resolution(name, scope.sources) {
            UnqualifiedColumnResolution::Ambiguous => true,
            UnqualifiedColumnResolution::Unique(node) => node != item,
            UnqualifiedColumnResolution::Only(_)
            | UnqualifiedColumnResolution::None
            | UnqualifiedColumnResolution::Absent => false,
        }
    }

    /// Whether the catalog declares a column `name` on the table
    /// `table_ref` names ([`Self::declares`]). `None` where it does not
    /// know the table or its columns.
    pub(super) fn catalog_declares(&self, table_ref: &TableRef, name: &IdentKey) -> Option<bool> {
        self.declares(self.catalogued_table(table_ref)?, name)
    }

    /// Seed `catalog_ctx` with the catalog's metadata for `columns`,
    /// the columns the statement reads of the DML target `target`, as
    /// a `Scan`'s listed columns are seeded, and with every column name
    /// the catalog declares for the target's table, where it lists every
    /// column ([`Self::listed_columns`]), and with the tags of the columns
    /// written by name of it ([`Self::record_written_column_tags`]). Where
    /// the catalog does not resolve the target (an unqualified name with no
    /// session defaults, a table absent from the snapshot) only its absence
    /// is recorded
    /// ([`Self::record_target_presence`]). A target the catalog is never
    /// asked for, `target_node` among [`Self::uncatalogued_sources`], has no
    /// presence in it and reads what [`Self::source_table`] gives.
    pub(super) fn populate_target_table_columns(
        &mut self,
        target: &TableRef,
        target_node: crate::ast::NodeId,
        columns: &[ColumnId],
    ) {
        self.record_written_column_tags(target_node, target);
        let Some(catalog_table) = self.source_table(target_node, target) else {
            self.record_target_presence(target, target_node);
            return;
        };
        if let Some(listed) = self.listed_columns(catalog_table) {
            let declared = listed
                .iter()
                .map(|column| IdentKey::new_as(&column.name.name, NameKind::Column))
                .collect();
            self.catalog_ctx
                .insert_target_declared_columns(target.clone(), declared);
        }
        // A column an assignment writes by a name of the target's own has
        // the presence a read of the target's column of that name has.
        let written = self.target_written.remove(&target_node).unwrap_or_default();
        if self.columns_known(catalog_table) {
            for (column, name) in written {
                let declared = self.declares(catalog_table, &name) == Some(true);
                self.record_column_presence(column, &name, declared);
            }
        }
        self.seed_catalog_ctx_from_scan(target_node, target, columns);
    }

    /// Record whether the catalog has the DML target `target`, the
    /// target `target_node`, as a scan's table is recorded. No-op when no
    /// catalog is attached, it cannot say, or the target is not the
    /// catalog's to answer for.
    pub(super) fn record_target_presence(
        &mut self,
        target: &TableRef,
        target_node: crate::ast::NodeId,
    ) {
        if self.uncatalogued_sources.contains_key(&target_node) {
            return;
        }
        let Some(index) = self.catalog_index else {
            return;
        };
        if let Some(in_catalog) = index.table_presence(target, self.catalogued_table(target)) {
            self.catalog_ctx
                .insert_table_in_catalog(target.clone(), in_catalog);
            self.record_table_searched(target, in_catalog);
        }
    }

    /// Record, for `table`, where the catalog did not find it, the names it
    /// was looked for under.
    pub(super) fn record_table_searched(&mut self, table: &TableRef, in_catalog: bool) {
        if !in_catalog {
            let searched = crate::catalog::searched_names(table, &self.session);
            self.catalog_ctx
                .insert_table_searched(table.clone(), searched);
        }
    }

    /// List and seed the sources of the finished `plan`: every id the
    /// registry holds is appended to the source carrying its node id
    /// (a `Scan`'s, `Values`', `ModelRef`'s or `DerivedTable`'s
    /// `columns`, a `CteRef`'s `demanded`, a `TableFunction`'s
    /// `output_columns`, a DML node's `target_read_columns` for its
    /// target), in registration order, nested plans and CTE bodies
    /// included; each `Scan` and each DML target is then seeded from the
    /// catalog and each `ModelRef` from its model with its completed
    /// list. A column
    /// demanded through a reference is first paired with the body
    /// column it is, which may register columns on the body's sources
    /// in turn. An unattributed column is registered on no source and
    /// listed by none.
    pub(super) fn list_registered_columns(&mut self, plan: &mut RelPlan) {
        self.resolve_demands(plan);
        let mut by_source: BTreeMap<crate::ast::NodeId, Vec<ColumnId>> = BTreeMap::new();
        for (source, id) in self.columns.listed() {
            by_source.entry(source).or_default().push(id);
        }
        let mut pass = ListColumns {
            ctx: self,
            by_source,
        };
        pass.visit_rel_plan_mut(plan);
    }

    /// List and seed the sources of every plan a policy statement holds
    /// in a body expression, as [`Self::list_registered_columns`] does
    /// those of a statement's plan. Lowering returns no plan for a
    /// policy statement, so these plans are reached through its facts.
    pub(super) fn list_policy_body_columns(&mut self) {
        use crate::ir::policy_facts::PolicyStatementFacts;
        struct Held<'c, 'src> {
            ctx: &'c mut LowerCtx<'src>,
        }
        impl crate::ir::visitor::ScalarExprMutator for Held<'_, '_> {
            fn visit_scalar_subquery_mut(
                &mut self,
                plan: &mut RelPlan,
                _correlates_with: &mut Vec<ColumnId>,
            ) {
                self.ctx.list_registered_columns(plan);
            }
        }
        let Some(mut facts) = self.policy_facts.take() else {
            return;
        };
        let bodies: Vec<&mut ScalarExpr> = match &mut facts {
            PolicyStatementFacts::RowAccess(fact) => fact.body.iter_mut().collect(),
            PolicyStatementFacts::Masking(fact) => fact.body.iter_mut().collect(),
            PolicyStatementFacts::Projection(fact) => fact.body.iter_mut().collect(),
            PolicyStatementFacts::PgPolicy(fact) => fact
                .using
                .iter_mut()
                .chain(fact.with_check.iter_mut())
                .collect(),
            PolicyStatementFacts::Password(_)
            | PolicyStatementFacts::Session(_)
            | PolicyStatementFacts::Authentication(_)
            | PolicyStatementFacts::Network(_)
            | PolicyStatementFacts::Aggregation(_)
            | PolicyStatementFacts::ApiIntegration(_) => Vec::new(),
        };
        let mut held = Held { ctx: self };
        for body in bodies {
            crate::ir::visitor::ScalarExprMutator::visit_scalar_expr_mut(&mut held, body);
        }
        self.policy_facts = Some(facts);
    }
}
