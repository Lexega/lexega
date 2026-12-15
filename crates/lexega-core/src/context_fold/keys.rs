// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The keys the fold interns: variables, principals, network rules, tables,
//! bodies and text sets, each by its place among those met.

use crate::context_fold::bodies::BodyKey;
use crate::context_fold::held_texts::HeldId;
use crate::context_fold::path_state::PathTexts;
use crate::context_fold::variables::FlowVariable;
use crate::{facts, ir, IdentKey};

/// A table's name, each part as the dialect compares it, the parts a
/// statement leaves out filled from its session
/// ([`ScriptContextFold::table_key`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TableKey {
    pub(super) db: Option<IdentKey>,
    pub(super) schema: Option<IdentKey>,
    pub(super) name: IdentKey,
}

/// A variable of the script, by its place among those it names
/// ([`StaticKeys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct VarId(pub(super) u32);

/// A principal's name, by its place among those the script names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PrincipalId(pub(super) u32);

/// A network rule's name as the session fills it, by its place among those
/// the paths meet ([`PathKeys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RuleId(pub(super) u32);

/// A table's name as the session fills it ([`PathKeys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TableId(pub(super) u32);

/// A body that runs with no call, by its identity ([`PathKeys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct BodyId(pub(super) u32);

/// A set of the texts a variable may hold, by its place among the sets
/// the paths meet ([`TextSets`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TextsId(pub(super) u32);

/// Keys of one kind, each once, by the place it was first met.
#[derive(Debug, Clone)]
pub(crate) struct Interned<K: Ord> {
    pub(super) list: Vec<K>,
    ids: std::collections::BTreeMap<K, u32>,
}

impl<K: Ord> Default for Interned<K> {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            ids: std::collections::BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone> Interned<K> {
    /// The id of `key`, met now or before; `None` past `u32::MAX` keys.
    pub(super) fn intern(&mut self, key: K) -> Option<u32> {
        if let Some(id) = self.ids.get(&key) {
            return Some(*id);
        }
        let id = u32::try_from(self.list.len()).ok()?;
        self.ids.insert(key.clone(), id);
        self.list.push(key);
        Some(id)
    }

    pub(super) fn id(&self, key: &K) -> Option<u32> {
        self.ids.get(key).copied()
    }

    pub(super) fn key(&self, id: u32) -> Option<&K> {
        self.list.get(usize::try_from(id).ok()?)
    }
}

/// The sets of texts the paths' variables may hold, each once
/// ([`PathTexts`]); shared by the joins, which make new sets.
#[derive(Debug, Default)]
pub(super) struct TextSets(pub(super) std::cell::RefCell<Interned<Vec<HeldId>>>);

impl TextSets {
    /// The texts `ids` name, or none known past the sets this can hold.
    pub(super) fn of(&self, ids: std::collections::BTreeSet<HeldId>) -> PathTexts {
        let interned = self.0.borrow_mut().intern(ids.into_iter().collect());
        interned.map_or(PathTexts::Unknown, |id| PathTexts::Held(TextsId(id)))
    }

    /// The texts of the set `id`.
    pub(super) fn texts(&self, id: TextsId) -> Vec<HeldId> {
        self.0.borrow().key(id.0).cloned().unwrap_or_default()
    }

    /// What a variable either path sets may hold: unknown where one path
    /// does not set it.
    pub(super) fn join(&self, a: Option<&PathTexts>, b: Option<&PathTexts>) -> PathTexts {
        match (a, b) {
            (Some(PathTexts::Held(a)), Some(PathTexts::Held(b))) => {
                let both = self.texts(*a).into_iter().chain(self.texts(*b)).collect();
                self.of(both)
            }
            (
                Some(PathTexts::Held(_) | PathTexts::Unknown) | None,
                Some(PathTexts::Unknown) | None,
            )
            | (Some(PathTexts::Unknown) | None, Some(PathTexts::Held(_))) => PathTexts::Unknown,
        }
    }
}

/// The variables and principal names the script's statements name, each
/// once: what the fold knows before its paths are read.
#[derive(Debug, Clone, Default)]
pub(crate) struct StaticKeys {
    pub(super) variables: Interned<FlowVariable>,
    pub(super) principals: Interned<(ir::privilege_plan::PrincipalNamespace, IdentKey)>,
}

/// The keys the paths meet as the session fills them: network rules,
/// tables, and the bodies that run with no call.
#[derive(Debug, Clone, Default)]
pub(super) struct PathKeys {
    pub(super) rules: Interned<RuleKey>,
    pub(super) tables: Interned<TableKey>,
    pub(super) bodies: Interned<BodyKey>,
}

/// A network rule's name, each part normalized ([`facts::reasoning::TableIdentity`]).
pub(super) type RuleKey = (Option<IdentKey>, Option<IdentKey>, IdentKey);

pub(super) fn rule_key(name: &facts::reasoning::TableIdentity) -> RuleKey {
    (
        name.database.clone(),
        name.schema.clone(),
        name.name.clone(),
    )
}

pub(super) fn rule_identity(key: &RuleKey) -> facts::reasoning::TableIdentity {
    facts::reasoning::TableIdentity {
        database: key.0.clone(),
        schema: key.1.clone(),
        name: key.2.clone(),
    }
}
