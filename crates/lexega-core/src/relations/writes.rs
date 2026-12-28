// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The writes a statement makes into a relation: an `INSERT`'s kind, the
//! events and columns of a `MERGE`'s branches, an update on conflict, and
//! each statement's writes as a trigger on the table sees them
//! ([`statement_writes`]).

use crate::relations::columns::ddl_target_table;
use crate::relations::effects::{plan_writes, statement_effect, PlanWrite, StatementEffect};
use crate::{ast, catalog, dialect, facts, ir, IdentKey};

/// A write a statement makes into a table, as a trigger on the table sees
/// it ([`statement_writes`]).
#[derive(Debug, Clone, PartialEq)]
pub struct TableWrite {
    /// The table, its parts as written: none filled from a session.
    pub(crate) target: crate::context::node_metadata::TableRef,
    /// The events the write raises.
    pub events: catalog::WriteEvents,
    /// The columns its update assigns.
    pub updated: catalog::UpdatedColumns,
    /// It writes the table alone, none of its children (`ONLY`).
    pub only: bool,
}

impl TableWrite {
    /// The write `write`, a write of a statement's plan, makes, `name`
    /// naming each column it assigns.
    fn of(write: &PlanWrite<'_>, name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>) -> Self {
        let (target, events, updated, only) = match write {
            PlanWrite::Insert {
                target,
                on_conflict,
                kind,
                ..
            } => (
                *target,
                kind.events(),
                conflict_updated(*on_conflict, name),
                false,
            ),
            PlanWrite::Update {
                target,
                assignments,
                only,
            } => (
                *target,
                catalog::WriteKind::Update.events(),
                assigned_columns(assignments, name),
                *only,
            ),
            PlanWrite::Merge {
                target,
                branches,
                only,
            } => (
                *target,
                merge_events(branches),
                merge_updated(branches, name),
                *only,
            ),
            PlanWrite::Rows { target, .. } => (
                *target,
                catalog::WriteKind::Insert.events(),
                catalog::UpdatedColumns::NONE,
                false,
            ),
            PlanWrite::Removes { target } => (
                *target,
                catalog::WriteKind::Delete.events(),
                catalog::UpdatedColumns::NONE,
                false,
            ),
        };
        Self {
            target: target.clone(),
            events,
            updated,
            only,
        }
    }
}

/// What a write of a DDL plan does to a table's rows ([`ddl_write`]).
enum DdlWrite {
    /// A load adds rows, replacing each a row it loads meets on a key where it
    /// says so.
    Loads { replaces: bool },
    /// A `TRUNCATE` removes every row.
    Empties,
}

/// What `plan` does to the rows of the tables it writes; `None` where it
/// writes none.
fn ddl_write(plan: &ir::ddl_plan::DdlPlan) -> Option<DdlWrite> {
    use ir::ddl_plan::DdlAction as Action;
    match plan.action {
        Action::BulkLoad => Some(DdlWrite::Loads {
            replaces: match plan.options.duplicates {
                Some(ast::AstDuplicateRows::Replace(_)) => true,
                Some(ast::AstDuplicateRows::Ignore(_)) | None => false,
            },
        }),
        Action::Truncate => Some(DdlWrite::Empties),
        Action::Create
        | Action::Drop
        | Action::Alter
        | Action::Rename
        | Action::Comment
        | Action::Refresh
        | Action::Grant
        | Action::Revoke
        | Action::Execute
        | Action::Configure
        | Action::Inspect
        | Action::Maintenance
        | Action::Lock
        | Action::ControlFlow
        | Action::Transaction
        | Action::Backup
        | Action::Restore
        | Action::Export => None,
    }
}

/// The tables a DDL plan writes rows into, in order, each with whether it
/// writes the table alone (`ONLY`): a load's target; each table a
/// `TRUNCATE` names, or its one target where it lists none. Any other plan
/// writes none.
pub fn ddl_written_tables(plan: &ir::ddl_plan::DdlPlan) -> Vec<(&ir::ddl_plan::DdlTarget, bool)> {
    let target = plan.target.iter().map(|target| (target, false));
    match ddl_write(plan) {
        Some(DdlWrite::Empties) if !plan.truncated.is_empty() => plan
            .truncated
            .iter()
            .map(|table| (&table.target, table.only))
            .collect(),
        Some(DdlWrite::Loads { .. } | DdlWrite::Empties) => target.collect(),
        None => Vec::new(),
    }
}

/// The events a DDL plan's writes raise.
fn ddl_events(plan: &ir::ddl_plan::DdlPlan) -> catalog::WriteEvents {
    match ddl_write(plan) {
        Some(DdlWrite::Loads { replaces: false }) => catalog::WriteKind::Insert.events(),
        Some(DdlWrite::Loads { replaces: true }) => catalog::WriteKind::Replace.events(),
        Some(DdlWrite::Empties) => catalog::WriteKind::Truncate.events(),
        None => catalog::WriteEvents::NONE,
    }
}

/// Each write `stmt`, a statement of `sql` read under `dialect`, makes into
/// a table, in the order its plan makes them, each target as written:
/// lowered once, under no session, where its kind writes rows
/// ([`StatementEffect::Writes`]). What a trigger on a table runs at, read
/// by the context fold and the relation reading alike; none for any other
/// statement.
pub(crate) fn statement_writes(
    stmt: &ast::AstStmt,
    sql: &str,
    synonyms: &ir::dynamic_sql::ScriptSynonyms,
    dialect: &dyn dialect::Dialect,
) -> Vec<TableWrite> {
    match statement_effect(stmt, sql, synonyms) {
        StatementEffect::Writes => {}
        StatementEffect::Nothing
        | StatementEffect::NotRead
        | StatementEffect::Defines(_)
        | StatementEffect::Alters
        | StatementEffect::RunsText
        | StatementEffect::Calls
        | StatementEffect::Runs(_)
        | StatementEffect::Holds(_) => return Vec::new(),
    }
    let functions =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    let session = ir::SessionContext::default();
    let meaning = dialect.syntax_meaning();
    match ir::lower_dispatch::route(stmt) {
        ir::lower_dispatch::StatementRoute::Relational => {
            let Ok((plan, _, bindings, ..)) = ir::lower::lower_query_with_declared_names(
                stmt,
                sql,
                ir::StrictMode::Permissive,
                functions,
                &session,
                None,
                None,
                ir::lower::AroundStatement::under(meaning),
            ) else {
                return Vec::new();
            };
            let name = |column: &ir::ColumnId| {
                bindings
                    .get(*column)
                    .map(|binding| binding.display_name.key())
            };
            let mut writes = Vec::new();
            plan_writes(&plan, &mut writes);
            writes
                .iter()
                .map(|write| TableWrite::of(write, &name))
                .collect()
        }
        ir::lower_dispatch::StatementRoute::Ddl => {
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: &[],
                holes: crate::template::TemplateHoles::default(),
                strict: ir::StrictMode::Permissive,
                func_catalog: functions,
                session: &session,
                meaning,
                catalog: None,
                model_catalog: None,
                reasoning: &facts::reasoning::RecognitionOnly,
                flatten_body_into: None,
            };
            let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) else {
                return Vec::new();
            };
            let events = ddl_events(&plan);
            ddl_written_tables(&plan)
                .into_iter()
                .map(|(target, only)| TableWrite {
                    target: ddl_target_table(target),
                    events,
                    updated: catalog::UpdatedColumns::NONE,
                    only,
                })
                .collect()
        }
        ir::lower_dispatch::StatementRoute::Session
        | ir::lower_dispatch::StatementRoute::Opaque
        | ir::lower_dispatch::StatementRoute::Separator => Vec::new(),
    }
}

/// The kind of write an `INSERT` makes: one that replaces each row a
/// row it adds meets on a key (`replace_into`), one that puts its rows in
/// place of every row (`overwrite`), or one that acts on a conflict as
/// `on_conflict` says.
pub fn insert_kind(
    replace_into: bool,
    overwrite: bool,
    on_conflict: Option<&ir::OnConflict>,
) -> catalog::WriteKind {
    if replace_into {
        return catalog::WriteKind::Replace;
    }
    if overwrite {
        return catalog::WriteKind::Overwrite;
    }
    match on_conflict.map(|conflict| &conflict.action) {
        Some(
            ir::ConflictAction::DoUpdate { .. }
            | ir::ConflictAction::MySqlDuplicateKeyUpdate { .. },
        ) => catalog::WriteKind::InsertOrUpdate,
        Some(ir::ConflictAction::DoNothing) | None => catalog::WriteKind::Insert,
    }
}

/// The events the branches of a `MERGE` raise: each branch's.
fn merge_events(branches: &[ir::MergeBranch]) -> catalog::WriteEvents {
    branches
        .iter()
        .fold(catalog::WriteEvents::NONE, |events, branch| {
            let kind = match &branch.action {
                ir::MergeAction::Insert { .. }
                | ir::MergeAction::InsertStar { .. }
                | ir::MergeAction::InsertAllByName { .. } => catalog::WriteKind::Insert,
                ir::MergeAction::Update { .. }
                | ir::MergeAction::UpdateSetStar { .. }
                | ir::MergeAction::UpdateAllByName { .. } => catalog::WriteKind::Update,
                ir::MergeAction::Delete => catalog::WriteKind::Delete,
                ir::MergeAction::DoNothing => return events,
            };
            events.union(kind.events())
        })
}

/// The columns `assignments` assign, `name` naming each; not read where a
/// column has no name.
fn assigned_columns(
    assignments: &[ir::Assignment],
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::UpdatedColumns {
    let mut columns = Vec::new();
    for column in assignments
        .iter()
        .flat_map(|assignment| &assignment.columns)
    {
        match name(column) {
            Some(column) => columns.push(column),
            None => return catalog::UpdatedColumns::Unknown,
        }
    }
    catalog::UpdatedColumns::Named(columns)
}

/// The columns an `INSERT`'s update on a conflict assigns (`ON CONFLICT
/// … DO UPDATE`, `ON DUPLICATE KEY UPDATE`): none without one.
fn conflict_updated(
    on_conflict: Option<&ir::OnConflict>,
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::UpdatedColumns {
    match on_conflict.map(|conflict| &conflict.action) {
        Some(
            ir::ConflictAction::DoUpdate { assignments, .. }
            | ir::ConflictAction::MySqlDuplicateKeyUpdate { assignments },
        ) => assigned_columns(assignments, name),
        Some(ir::ConflictAction::DoNothing) | None => catalog::UpdatedColumns::NONE,
    }
}

/// The columns the branches of a `MERGE` that update assign; not read
/// where one sets every column.
fn merge_updated(
    branches: &[ir::MergeBranch],
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::UpdatedColumns {
    let mut columns = Vec::new();
    for branch in branches {
        match &branch.action {
            ir::MergeAction::Update { assignments } => match assigned_columns(assignments, name) {
                catalog::UpdatedColumns::Named(named) => columns.extend(named),
                catalog::UpdatedColumns::Unknown => return catalog::UpdatedColumns::Unknown,
            },
            ir::MergeAction::UpdateSetStar { .. } | ir::MergeAction::UpdateAllByName { .. } => {
                return catalog::UpdatedColumns::Unknown
            }
            ir::MergeAction::Insert { .. }
            | ir::MergeAction::InsertStar { .. }
            | ir::MergeAction::InsertAllByName { .. }
            | ir::MergeAction::Delete
            | ir::MergeAction::DoNothing => {}
        }
    }
    catalog::UpdatedColumns::Named(columns)
}
