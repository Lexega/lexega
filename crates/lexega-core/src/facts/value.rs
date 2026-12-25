// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Serialized facts, read by path: a path through a subquery's
//! `inner_facts` goes on in the nested query it names.

use serde_json::Value;

/// The field of a subquery that names its query's facts by their place
/// ([`super::expr::SubqueryExpr::inner_facts`]).
const NAMES_A_QUERY: &str = "inner_facts";
/// The field that lists the facts so named, of a statement
/// ([`super::StatementFacts::nested_queries`]) or of one side of a diff
/// ([`super::diff::DiffStatementSnapshot::nested_queries`]).
const NESTED_QUERIES: &str = "nested_queries";

/// A value in serialized facts, with the nested queries a subquery in it
/// names: those the nearest record around it lists.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FactValue<'v> {
    value: &'v Value,
    nested: &'v [Value],
}

impl<'v> FactValue<'v> {
    /// A statement's serialized facts.
    pub fn of(facts: &'v Value) -> Self {
        Self::within(facts, &[])
    }

    fn within(value: &'v Value, nested: &'v [Value]) -> Self {
        let own = value.get(NESTED_QUERIES).and_then(Value::as_array);
        Self {
            value,
            nested: own.map_or(nested, Vec::as_slice),
        }
    }

    /// The value itself, each subquery in it with its query's place.
    pub fn value(self) -> &'v Value {
        self.value
    }

    /// The field `name` of an object; of a subquery's `inner_facts`, the
    /// facts of its query.
    pub fn field(self, name: &str) -> Option<Self> {
        let value = self.value.as_object()?.get(name)?;
        let value = match value.as_u64() {
            Some(place) if name == NAMES_A_QUERY => {
                self.nested.get(usize::try_from(place).ok()?)?
            }
            Some(_) | None => value,
        };
        Some(Self::within(value, self.nested))
    }

    /// The value at `path`, the names of fields and the places of items
    /// joined by `.` (`query.scopes.0.tables`).
    pub fn at(self, path: &str) -> Option<Self> {
        path.split('.')
            .try_fold(self, |at, step| match (at.value.is_array(), step.parse()) {
                (true, Ok(index)) => at.item(index),
                (true, Err(_)) | (false, _) => at.field(step),
            })
    }

    /// The items of an array; `None` for any other value.
    pub fn items(self) -> Option<impl ExactSizeIterator<Item = Self>> {
        let items = self.value.as_array()?.iter();
        Some(items.map(move |item| Self::within(item, self.nested)))
    }

    /// The item at `index` of an array.
    pub fn item(self, index: usize) -> Option<Self> {
        let item = self.value.as_array()?.get(index)?;
        Some(Self::within(item, self.nested))
    }
}
