// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The texts the script's variables are known to hold at the statement being
//! lowered, read where a name is written `IDENTIFIER($v)` or `IDENTIFIER(:v)`,
//! and the values the caller binds to the text's parameter markers (`:p`).

use crate::context::node_metadata::IdentKey;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// A variable as a statement reads it: whether it is a session variable
/// (`$v`) or one of the statement's own scope (`:v`), and its key.
#[doc(hidden)]
pub type ReadVariable = (bool, IdentKey);

/// A value the caller binds to a parameter marker (`:p`) of the text, read
/// as the type it is bound as.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum BoundValue {
    Null,
    /// A string.
    Text(String),
    Boolean(bool),
    /// An integer, as written.
    Integer(String),
    /// A number with a fraction or an exponent, as written.
    Number(String),
    /// A value of another type (a date, a timestamp, …), with the type's
    /// name as the caller writes it.
    Typed {
        type_name: String,
        value: String,
    },
}

/// What one statement reads of the script's variables and of the values the
/// caller binds.
#[doc(hidden)]
pub trait ValuesHeld: std::fmt::Debug {
    /// The one text `variable` is known to hold.
    fn text(&self, variable: &ReadVariable) -> Option<String>;
    /// The value bound to `marker`, where no variable of the statement's
    /// scope shadows it.
    fn bound(&self, marker: &IdentKey) -> Option<BoundValue>;
}

/// [`ValuesHeld`] known before the statement is lowered.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct KnownValues {
    pub texts: BTreeMap<ReadVariable, String>,
    pub bound: BTreeMap<IdentKey, BoundValue>,
}

impl ValuesHeld for KnownValues {
    fn text(&self, variable: &ReadVariable) -> Option<String> {
        self.texts.get(variable).cloned()
    }

    fn bound(&self, marker: &IdentKey) -> Option<BoundValue> {
        self.bound.get(marker).cloned()
    }
}

thread_local! {
    // The values of the statements the thread is lowering, outermost first.
    static IN_FORCE: RefCell<Vec<Box<dyn ValuesHeld>>> = const { RefCell::new(Vec::new()) };
}

/// The values known at one statement, in force while it lives.
/// A statement lowered
/// inside another reads its own.
#[must_use = "the values are in force only while the guard lives"]
#[derive(Debug)]
pub struct StatementValues {
    /// How many scopes the thread holds with this one.
    depth: usize,
}

impl StatementValues {
    #[doc(hidden)]
    pub fn enter(values: impl ValuesHeld + 'static) -> Self {
        let depth = IN_FORCE.with(|open| {
            let mut open = open.borrow_mut();
            open.push(Box::new(values));
            open.len()
        });
        Self { depth }
    }
}

impl Drop for StatementValues {
    fn drop(&mut self) {
        // At thread exit the list is already gone, with every scope in it.
        let _ = IN_FORCE.try_with(|open| {
            if let Ok(mut open) = open.try_borrow_mut() {
                open.truncate(self.depth.saturating_sub(1));
            }
        });
    }
}

/// The text the variable `key` is known to hold at the statement being
/// lowered, `session` for `$v`; `None` outside every statement scope, and
/// for a variable whose text the script does not say.
pub(crate) fn value_in_force(session: bool, key: &IdentKey) -> Option<String> {
    IN_FORCE
        .try_with(|open| {
            open.try_borrow()
                .ok()
                .and_then(|open| open.last()?.text(&(session, key.clone())))
        })
        .ok()
        .flatten()
}

/// The value the caller binds to the parameter marker `:key` at the
/// statement being lowered; `None` outside every statement scope, for a
/// marker bound to nothing, and where a variable of the statement's scope
/// takes the name.
pub(crate) fn bound_in_force(key: &IdentKey) -> Option<BoundValue> {
    IN_FORCE
        .try_with(|open| {
            open.try_borrow()
                .ok()
                .and_then(|open| open.last()?.bound(key))
        })
        .ok()
        .flatten()
}

/// The text a literal of the value the caller binds to the parameter
/// marker written `written` (`:p`) writes, at the statement being lowered:
/// `TRUE`, `42`, `'text'`, `NULL`, `DATE '2026-01-01'`. `None` for text
/// that is no marker, and for a marker bound to nothing.
pub(crate) fn bound_literal_text(written: &str) -> Option<String> {
    let written = written.trim();
    written.strip_prefix(':').filter(|name| !name.is_empty())?;
    let value = bound_in_force(&crate::ir::dynamic_sql::variable_key(written))?;
    Some(match value {
        BoundValue::Null => "NULL".to_string(),
        BoundValue::Text(text) => format!("'{}'", text.replace('\'', "''")),
        BoundValue::Boolean(true) => "TRUE".to_string(),
        BoundValue::Boolean(false) => "FALSE".to_string(),
        BoundValue::Integer(written) | BoundValue::Number(written) => written,
        BoundValue::Typed { type_name, value } => {
            format!("{type_name} '{}'", value.replace('\'', "''"))
        }
    })
}
