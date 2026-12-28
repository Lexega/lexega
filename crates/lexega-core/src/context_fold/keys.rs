// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The keys the fold interns: variables, principals, network rules, tables,
//! bodies and text sets, each by its place among those met.

use crate::context_fold::variables::FlowVariable;
use crate::ir::variable::VariableScope;
use crate::{facts, ir, IdentKey};

/// A variable of the script, by its place among those it names
/// ([`StaticKeys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarId(pub u32);

/// A principal's name, by its place among those the script names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(pub u32);

/// Keys of one kind, each once, by the place it was first met.
#[derive(Debug, Clone)]
pub struct Interned<K: Ord> {
    pub list: Vec<K>,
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
    pub fn intern(&mut self, key: K) -> Option<u32> {
        if let Some(id) = self.ids.get(&key) {
            return Some(*id);
        }
        let id = u32::try_from(self.list.len()).ok()?;
        self.ids.insert(key.clone(), id);
        self.list.push(key);
        Some(id)
    }

    pub fn id(&self, key: &K) -> Option<u32> {
        self.ids.get(key).copied()
    }

    pub fn key(&self, id: u32) -> Option<&K> {
        self.list.get(usize::try_from(id).ok()?)
    }
}

impl Interned<FlowVariable> {
    /// The variables of `scope`, each by its id.
    pub(crate) fn in_scope(
        &self,
        scope: VariableScope,
    ) -> impl Iterator<Item = (VarId, &IdentKey)> {
        self.ids
            .range((scope, IdentKey::new(""))..)
            .take_while(move |((of, _), _)| *of == scope)
            .map(|((_, key), id)| (VarId(*id), key))
    }
}

/// The variables and principal names the script's statements name, each
/// once: what the fold knows before its paths are read.
#[derive(Debug, Clone, Default)]
pub struct StaticKeys {
    pub variables: Interned<FlowVariable>,
    pub principals: Interned<(ir::privilege_plan::PrincipalNamespace, IdentKey)>,
}

impl StaticKeys {
    /// Know the principals the statements of `texts`, SQL text the script
    /// runs, name: what they do to one holds for the statements after.
    pub fn know_principals_of(&mut self, texts: &[crate::context_fold::steps::TextSteps]) {
        for principal in texts.iter().flat_map(|text| &text.keys.principals.list) {
            self.principals.intern(principal.clone());
        }
    }
}

/// A network rule's name, each part normalized ([`facts::reasoning::TableIdentity`]).
pub type RuleKey = (Option<IdentKey>, Option<IdentKey>, IdentKey);

pub fn rule_key(name: &facts::reasoning::TableIdentity) -> RuleKey {
    (
        name.database.clone(),
        name.schema.clone(),
        name.name.clone(),
    )
}
