// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A script's variables, by where each lives and its name.

use crate::context::node_metadata::IdentKey;

/// Where a variable lives, by where that starts in the script's text: the
/// statements in it read the variable, and a name declared again in a nested
/// block is another variable there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VariableScope {
    /// The session: every statement of the script (Snowflake's `$v`, MySQL's
    /// `@v`).
    Session,
    /// A batch of the script (T-SQL's `GO` ends one), by its start.
    Batch(u32),
    /// The body of a routine (a procedure, function, trigger, event, task or
    /// `DO` block), by the start of the statement that holds it.
    Routine(u32),
    /// The rest of the block that declares it, by the declaration's start.
    Block(u32),
}

impl VariableScope {
    /// Whether every statement of the session reads the variable, those of a
    /// body or a text another one runs included.
    pub fn is_the_sessions(self) -> bool {
        match self {
            Self::Session => true,
            Self::Batch(_) | Self::Routine(_) | Self::Block(_) => false,
        }
    }
}

/// The key the parameter marker written `written` at `at` of a text is read
/// under, among the variables of the text: `$2` and `:2` by their number,
/// each `?` by where it is written, as each is another value. A sign written
/// before it is no part of it. `None` for text that is no marker.
pub fn marker_key(written: &str, at: u32) -> Option<IdentKey> {
    let marker = written.trim_start_matches(['+', '-']).trim_start();
    if marker == "?" {
        let marked = at + u32::try_from(written.len() - marker.len()).ok()?;
        return Some(IdentKey::from_normalized(format!("?{marked}")));
    }
    let number: usize = marker.strip_prefix(['$', ':'])?.parse().ok()?;
    Some(IdentKey::from_normalized(format!("${number}")))
}

/// A variable as the script's statements read it: its scope and its key.
pub type FlowVariable = (VariableScope, IdentKey);
