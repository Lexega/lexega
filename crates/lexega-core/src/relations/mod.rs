// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What one statement does to relations: the columns it reads and writes,
//! the tables it writes, the hooks it fires, and the namespace it changes.

pub use crate::read_relations::{LoweredQuery, ReadRelations};

#[doc(hidden)]
pub mod columns;
#[doc(hidden)]
pub mod effects;
#[doc(hidden)]
pub mod triggers;
#[doc(hidden)]
pub mod writes;

use crate::{catalog, dialect, ir, IdentKey};

/// What `plan`, a statement that drops, replaces, renames or swaps a
/// schema or database ([`ir::lower_ddl::changes_a_namespace`]), does
/// to the relations it holds, each part it omits as `session` fills
/// it: `None` where its name is not read, or the drop is refused
/// (neither keyword where the dialect refuses: `Dialect::
/// drop_schema_drops_contents`; `RESTRICT` as `Dialect::drop_restricts`
/// says, `referenced` telling whether a foreign key the run holds
/// references a table in the namespace).
pub fn namespace_change(
    plan: &ir::ddl_plan::DdlPlan,
    session: &ir::SessionContext,
    dialect: &dyn dialect::Dialect,
    referenced: &dyn Fn(&catalog::NamespaceName) -> bool,
) -> Option<catalog::NamespaceChange> {
    // A database's or a catalog's name is its own; a schema's, and a
    // database's where the dialect's database is the schema (MySQL,
    // Databricks), is in the database its name or the session gives.
    use ir::lower_ddl::NamespaceKind;
    let kind = ir::lower_ddl::namespace_kind(plan.object_kind)?;
    let database = match (kind, dialect.syntax_meaning().database_level) {
        (NamespaceKind::Schema, _) | (NamespaceKind::Database, dialect::DatabaseLevel::Schema) => {
            false
        }
        (
            NamespaceKind::Database,
            dialect::DatabaseLevel::AboveSchema | dialect::DatabaseLevel::NotStated,
        )
        | (NamespaceKind::Catalog, _) => true,
    };
    let name = |target: &ir::ddl_plan::DdlTarget| match database {
        true => catalog::NamespaceName {
            database: Some(IdentKey::new_as(
                &target.name,
                crate::dialect::NameKind::Relation,
            )),
            schema: None,
        },
        false => catalog::NamespaceName {
            database: target
                .schema
                .as_deref()
                .or(session.db.as_deref())
                .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            schema: Some(IdentKey::new_as(
                &target.name,
                crate::dialect::NameKind::Relation,
            )),
        },
    };
    let target = name(plan.target.as_ref()?);
    match plan.action {
        // Written with neither `CASCADE` nor `RESTRICT`, as the dialect
        // drops a schema's, or a database's, contents.
        ir::ddl_plan::DdlAction::Drop => {
            let by_default = match database {
                true => dialect.drop_database_drops_contents(),
                false => dialect.drop_schema_drops_contents(),
            };
            let takes = match (plan.options.cascade, plan.options.restrict) {
                (true, true | false) => true,
                (false, false) => by_default,
                // A non-empty namespace is refused; an empty one holds
                // nothing to take.
                (false, true) => match dialect.drop_restricts() {
                    dialect::DropRestricts::NonEmpty => false,
                    dialect::DropRestricts::Referenced => !referenced(&target),
                },
            };
            takes.then_some(catalog::NamespaceChange::Dropped(target))
        }
        ir::ddl_plan::DdlAction::Create => Some(catalog::NamespaceChange::Dropped(target)),
        ir::ddl_plan::DdlAction::Alter | ir::ddl_plan::DdlAction::Rename => plan
            .schema_mutations
            .iter()
            .find_map(|mutation| match mutation {
                ir::ddl_plan::DdlSchemaMutation::RenameTo { new_target, .. } => {
                    Some(catalog::NamespaceChange::Moved {
                        from: target.clone(),
                        to: name(new_target),
                    })
                }
                ir::ddl_plan::DdlSchemaMutation::SwapWith { other } => Some(
                    catalog::NamespaceChange::Swapped(target.clone(), name(other)),
                ),
                ir::ddl_plan::DdlSchemaMutation::AddColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::DropColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::RenameColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::PlaceColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::UnsetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnType { .. }
                | ir::ddl_plan::DdlSchemaMutation::ColumnsUnread
                | ir::ddl_plan::DdlSchemaMutation::NamesUnread => None,
            }),
        ir::ddl_plan::DdlAction::BulkLoad
        | ir::ddl_plan::DdlAction::Export
        | ir::ddl_plan::DdlAction::Truncate
        | ir::ddl_plan::DdlAction::Comment
        | ir::ddl_plan::DdlAction::Refresh
        | ir::ddl_plan::DdlAction::Grant
        | ir::ddl_plan::DdlAction::Revoke
        | ir::ddl_plan::DdlAction::Execute
        | ir::ddl_plan::DdlAction::Configure
        | ir::ddl_plan::DdlAction::Inspect
        | ir::ddl_plan::DdlAction::Maintenance
        | ir::ddl_plan::DdlAction::Lock
        | ir::ddl_plan::DdlAction::ControlFlow
        | ir::ddl_plan::DdlAction::Transaction
        | ir::ddl_plan::DdlAction::Backup
        | ir::ddl_plan::DdlAction::Restore => None,
    }
}
