// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The columns and keys of a relation a statement makes, and the table it is
//! made from (`LIKE`, `CLONE`, a stream's table).

use crate::ir;

/// The table reference a DDL target names: its parts as written, where
/// they are written; a temporary table's, its dialect's namespace for them
/// ([`ir::ddl_plan::NameScope::fixed_place`]).
pub fn ddl_target_table(
    target: &ir::ddl_plan::DdlTarget,
) -> crate::context::node_metadata::TableRef {
    let (db, schema) = match target.scope.fixed_place() {
        Some((db, schema)) => (Some(db.to_string()), Some(schema.to_string())),
        None => (target.db.clone(), target.schema.clone()),
    };
    crate::context::node_metadata::TableRef {
        server: None,
        db,
        schema,
        name: target.name.clone(),
        span: Some(target.span),
        unknown: None,
    }
}
