// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What runs at a write into a table: the hooks a statement sets, and what a
//! trigger's body assigns of the row it is given.

use crate::{ast, catalog, facts, ir, IdentKey};

/// The writes the PostgreSQL trigger `trigger`, a statement of `sql`,
/// runs at, and, of an update, the columns one of which it assigns
/// (`UPDATE OF a, b`; any update where none is listed).
pub fn pg_trigger_events(
    trigger: &ast::AstCreatePgTrigger,
    sql: &str,
) -> (catalog::WriteEvents, Vec<IdentKey>) {
    use catalog::WriteEvents;
    let events = trigger
        .events
        .iter()
        .fold(WriteEvents::NONE, |events, event| {
            events.union(match event.kind {
                ast::PgTriggerEventKind::Insert => WriteEvents::INSERT,
                ast::PgTriggerEventKind::Update { .. } => WriteEvents::UPDATE,
                ast::PgTriggerEventKind::Delete => WriteEvents::DELETE,
                ast::PgTriggerEventKind::Truncate => WriteEvents::TRUNCATE,
            })
        });
    let update_of = pg_update_columns(trigger)
        .filter_map(|span| ir::utils::slice_span(sql, span))
        .map(|column| IdentKey::new_as(column, ir::normalize::NameKind::Column))
        .collect();
    (events, update_of)
}

/// Where the PostgreSQL trigger `trigger` writes each column of its `UPDATE
/// OF`.
pub(crate) fn pg_update_columns(
    trigger: &ast::AstCreatePgTrigger,
) -> impl Iterator<Item = crate::lexer::Span> + '_ {
    let listed = trigger.events.iter().flat_map(|event| match &event.kind {
        ast::PgTriggerEventKind::Update { columns } => columns.as_slice(),
        ast::PgTriggerEventKind::Insert
        | ast::PgTriggerEventKind::Delete
        | ast::PgTriggerEventKind::Truncate => &[],
    });
    listed.copied()
}

/// The writes the MySQL trigger `trigger` runs at.
pub fn mysql_trigger_events(trigger: &ast::AstCreateMysqlTrigger) -> catalog::WriteEvents {
    match trigger.event {
        ast::TriggerEvent::Insert => catalog::WriteEvents::INSERT,
        ast::TriggerEvent::Update => catalog::WriteEvents::UPDATE,
        ast::TriggerEvent::Delete => catalog::WriteEvents::DELETE,
    }
}

/// The writes the T-SQL trigger `trigger` on a table or a view runs at; a
/// database's or the server's runs at none.
pub fn mssql_trigger_events(trigger: &ast::AstCreateMssqlTrigger) -> catalog::WriteEvents {
    use catalog::WriteEvents;
    trigger
        .events
        .iter()
        .fold(WriteEvents::NONE, |events, event| {
            events.union(match event {
                ast::MssqlTriggerEvent::Insert => WriteEvents::INSERT,
                ast::MssqlTriggerEvent::Update => WriteEvents::UPDATE,
                ast::MssqlTriggerEvent::Delete => WriteEvents::DELETE,
                ast::MssqlTriggerEvent::Named(_) => WriteEvents::NONE,
            })
        })
}

/// The names the bodies of `stmts`' triggers read the rows of their tables
/// by, where the statement that defines the trigger holds the body: T-SQL's
/// `inserted` and `deleted`, MySQL's `NEW` and `OLD`; and the arguments of
/// their data metric functions, each the rows of the table the function is
/// called on, which it does not say. `sql` is the statements' text, `session_at` the session one starting at a point runs in.
pub fn own_row_names(
    stmts: &[ast::AstStmt],
    sql: &str,
    session_at: &dyn Fn(u32) -> ir::SessionContext,
) -> Vec<catalog::RowName> {
    let mut names = Vec::new();
    for stmt in stmts {
        let Some(routine) = stmt.routine() else {
            continue;
        };
        let (table, written, stored) = match routine.form {
            ast::AstRoutineForm::MssqlTrigger(trigger) => match trigger.ddl_scope {
                None => (trigger.target_span, "inserted", "deleted"),
                // A database's or the server's trigger reads no table's rows.
                Some(_) => continue,
            },
            ast::AstRoutineForm::MysqlTrigger(trigger) => (trigger.target_table_span, "new", "old"),
            ast::AstRoutineForm::MetricFunction(_) => {
                let arguments = routine.params.iter().filter_map(|param| {
                    let name = ir::utils::slice_span(sql, param.name_span?)?;
                    Some(catalog::RowName {
                        within: stmt.span(),
                        name: catalog::RowNamed::Written(crate::IdentKey::new_as(
                            name,
                            crate::dialect::NameKind::Relation,
                        )),
                        written: true,
                        tables: Vec::new(),
                    })
                });
                names.extend(arguments);
                continue;
            }
            // PostgreSQL's trigger runs a function, whose `NEW` and `OLD` are
            // of every table it is on.
            ast::AstRoutineForm::Procedure(_)
            | ast::AstRoutineForm::Function(_)
            | ast::AstRoutineForm::TableFunction(_)
            | ast::AstRoutineForm::ExternalFunction(_)
            | ast::AstRoutineForm::LoadableFunction(_) => continue,
        };
        let within = stmt.span();
        let Some(table) = trigger_table(table, sql, &session_at(within.start)) else {
            continue;
        };
        names.extend(
            [(written, true), (stored, false)].map(|(name, written)| catalog::RowName {
                within,
                name: catalog::RowNamed::Keyword(name),
                written,
                tables: vec![table.clone()],
            }),
        );
    }
    names
}

/// The table the name at `span` of `sql` names, as `session` places it.
pub fn trigger_table(
    span: crate::lexer::Span,
    sql: &str,
    session: &ir::SessionContext,
) -> Option<crate::context::node_metadata::TableRef> {
    let mut table = super::columns::ddl_target_table(&ir::lower_ddl::target_from(span, sql)?);
    ir::span_extract::apply_session_defaults_to_table_ref(&mut table, session);
    Some(table)
}

/// When the T-SQL trigger `trigger` runs against its statement.
pub(crate) fn mssql_trigger_timing(trigger: &ast::AstCreateMssqlTrigger) -> catalog::HookTiming {
    match trigger.timing {
        ast::MssqlTriggerTiming::After => catalog::HookTiming::After,
        ast::MssqlTriggerTiming::InsteadOf => catalog::HookTiming::InsteadOf,
    }
}

/// Whether the PostgreSQL trigger `trigger` runs for each row, and whether
/// it runs before each row, where an assignment to the row it is given
/// writes the row (`BEFORE … FOR EACH ROW`).
pub fn pg_trigger_rows(trigger: &ast::AstCreatePgTrigger) -> (bool, bool) {
    let per_row = match trigger.for_each {
        Some(ast::PgForEachMode::Row) => true,
        Some(ast::PgForEachMode::Statement) | None => false,
    };
    let before = match trigger.timing {
        ast::PgTriggerTiming::Before => true,
        ast::PgTriggerTiming::After | ast::PgTriggerTiming::InsteadOf => false,
    };
    (per_row, per_row && before)
}

/// When the PostgreSQL trigger `trigger` runs against its statement.
pub(crate) fn pg_trigger_timing(trigger: &ast::AstCreatePgTrigger) -> catalog::HookTiming {
    match trigger.timing {
        ast::PgTriggerTiming::Before => catalog::HookTiming::Before,
        ast::PgTriggerTiming::After => catalog::HookTiming::After,
        ast::PgTriggerTiming::InsteadOf => catalog::HookTiming::InsteadOf,
    }
}

/// When the MySQL trigger `trigger` runs against its statement.
pub(crate) fn mysql_trigger_timing(trigger: &ast::AstCreateMysqlTrigger) -> catalog::HookTiming {
    match trigger.timing {
        ast::TriggerTiming::Before => catalog::HookTiming::Before,
        ast::TriggerTiming::After => catalog::HookTiming::After,
    }
}

/// Whether the MySQL trigger `trigger` runs for each row (always), and
/// whether before each row, where an assignment to `NEW` writes the row.
pub fn mysql_trigger_rows(trigger: &ast::AstCreateMysqlTrigger) -> (bool, bool) {
    let before = match trigger.timing {
        ast::TriggerTiming::Before => true,
        ast::TriggerTiming::After => false,
    };
    (true, before)
}

/// What a statement does to the tables whose rows are rows of another, each
/// table named as written ([`table_links`]).
#[derive(Debug, Clone)]
pub enum LinkRead {
    /// `child`'s rows become rows of `parent`: a partition of it where
    /// `partition`, else a child that inherits it.
    Links {
        child: facts::reasoning::TableIdentity,
        parent: facts::reasoning::TableIdentity,
        partition: bool,
    },
    /// `child`'s rows stop being rows of `parent`.
    Unlinks {
        child: facts::reasoning::TableIdentity,
        parent: facts::reasoning::TableIdentity,
    },
}

/// What `stmt`, a statement of `sql`, does to the tables whose rows are
/// rows of another: `CREATE TABLE … PARTITION OF | INHERITS`, `ALTER TABLE
/// … ATTACH | DETACH PARTITION`, `[NO] INHERIT`; a foreign table as a table. A table whose name is not
/// read is linked to none.
pub(crate) fn table_links(stmt: &ast::AstStmt, sql: &str) -> Vec<LinkRead> {
    let table = |span| {
        ir::lower_ddl::target_from(span, sql).map(|target| {
            facts::reasoning::TableIdentity::from_components(
                target.db.as_deref(),
                target.schema.as_deref(),
                &target.name,
            )
        })
    };
    let made = |name, partition_of: &Option<ast::AstObjectRef>, inherits: &[ast::AstObjectRef]| {
        let Some(child) = table(name) else {
            return Vec::new();
        };
        let partition_of = partition_of.iter().map(|parent| (parent.span, true));
        let inherits = inherits.iter().map(|parent| (parent.span, false));
        partition_of
            .chain(inherits)
            .filter_map(|(parent, partition)| {
                Some(LinkRead::Links {
                    child: child.clone(),
                    parent: table(parent)?,
                    partition,
                })
            })
            .collect()
    };
    let alter = match stmt.table_statement() {
        Some(ast::AstTableStatement::Create(create)) => {
            return made(create.name.span, &create.partition_of, &create.inherits);
        }
        Some(ast::AstTableStatement::Foreign(create)) => {
            return made(create.name.span, &create.partition_of, &create.inherits);
        }
        Some(ast::AstTableStatement::Alter(alter)) => alter,
        // PostgreSQL alone links tables, and has none of these.
        Some(
            ast::AstTableStatement::External(_)
            | ast::AstTableStatement::Snapshot(_)
            | ast::AstTableStatement::Cache(_),
        )
        | None => return Vec::new(),
    };
    let mut out = Vec::new();
    let Some(altered) = table(alter.name.span) else {
        return out;
    };
    for action in &alter.actions {
        let (kind, other) = match &action.kind {
            // `ATTACH PARTITION p`: `p`'s rows become rows of the
            // altered table; `DETACH` ends that.
            ast::AstAlterTableActionKind::AttachPartition { partition, .. } => {
                if let Some(child) = table(partition.span) {
                    out.push(LinkRead::Links {
                        child,
                        parent: altered.clone(),
                        partition: true,
                    });
                }
                continue;
            }
            ast::AstAlterTableActionKind::DetachPartition { partition, .. } => {
                if let Some(child) = table(partition.span) {
                    out.push(LinkRead::Unlinks {
                        child,
                        parent: altered.clone(),
                    });
                }
                continue;
            }
            ast::AstAlterTableActionKind::NamedAction {
                kind,
                name_span: Some(parent),
                ..
            } => (kind, *parent),
            ast::AstAlterTableActionKind::NamedAction {
                name_span: None, ..
            }
            | ast::AstAlterTableActionKind::TriggerState { .. }
            | ast::AstAlterTableActionKind::RenameTo { .. }
            | ast::AstAlterTableActionKind::RenameColumn { .. }
            | ast::AstAlterTableActionKind::ChangeColumn { .. }
            | ast::AstAlterTableActionKind::SwapWith { .. }
            | ast::AstAlterTableActionKind::AddColumn { .. }
            | ast::AstAlterTableActionKind::DropColumn { .. }
            | ast::AstAlterTableActionKind::AlterColumn { .. }
            | ast::AstAlterTableActionKind::AlterColumnList { .. }
            | ast::AstAlterTableActionKind::AddConstraint { .. }
            | ast::AstAlterTableActionKind::DropConstraint { .. }
            | ast::AstAlterTableActionKind::ClusterBy { .. }
            | ast::AstAlterTableActionKind::DropClusteringKey { .. }
            | ast::AstAlterTableActionKind::SuspendRecluster { .. }
            | ast::AstAlterTableActionKind::ResumeRecluster { .. }
            | ast::AstAlterTableActionKind::Set { .. }
            | ast::AstAlterTableActionKind::Unset { .. }
            | ast::AstAlterTableActionKind::AddRowAccessPolicy(_)
            | ast::AstAlterTableActionKind::DropRowAccessPolicy { .. }
            | ast::AstAlterTableActionKind::DropAllRowAccessPolicies { .. }
            | ast::AstAlterTableActionKind::SetRowFilter { .. }
            | ast::AstAlterTableActionKind::DropRowFilter { .. }
            | ast::AstAlterTableActionKind::SetAggregationPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetAggregationPolicy { .. }
            | ast::AstAlterTableActionKind::SetJoinPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetJoinPolicy { .. }
            | ast::AstAlterTableActionKind::SetColumnMaskingPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetColumnMaskingPolicy { .. }
            | ast::AstAlterTableActionKind::SetColumnMask { .. }
            | ast::AstAlterTableActionKind::AddColumnMasked { .. }
            | ast::AstAlterTableActionKind::DropColumnMask { .. }
            | ast::AstAlterTableActionKind::SetColumnProjectionPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetColumnProjectionPolicy { .. }
            | ast::AstAlterTableActionKind::SetTag { .. }
            | ast::AstAlterTableActionKind::UnsetTag { .. }
            | ast::AstAlterTableActionKind::SetColumnTag { .. }
            | ast::AstAlterTableActionKind::UnsetColumnTag { .. }
            | ast::AstAlterTableActionKind::AddSearchOptimization { .. }
            | ast::AstAlterTableActionKind::DropSearchOptimization { .. }
            | ast::AstAlterTableActionKind::SetDataMetricSchedule { .. }
            | ast::AstAlterTableActionKind::UnsetDataMetricSchedule { .. }
            | ast::AstAlterTableActionKind::AddDataMetricFunction { .. }
            | ast::AstAlterTableActionKind::DropDataMetricFunction { .. }
            | ast::AstAlterTableActionKind::AddStorageLifecyclePolicy { .. }
            | ast::AstAlterTableActionKind::DropStorageLifecyclePolicy { .. }
            | ast::AstAlterTableActionKind::SetOptions { .. }
            | ast::AstAlterTableActionKind::SetDefaultCollate { .. }
            | ast::AstAlterTableActionKind::DropPrimaryKey { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetOptions { .. }
            | ast::AstAlterTableActionKind::AlterColumnDropNotNull { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetDataType { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetDefault { .. }
            | ast::AstAlterTableActionKind::AlterColumnDropDefault { .. }
            | ast::AstAlterTableActionKind::SetTblProperties { .. }
            | ast::AstAlterTableActionKind::UnsetTblProperties { .. }
            | ast::AstAlterTableActionKind::RowLevelSecurity { .. }
            | ast::AstAlterTableActionKind::OwnerTo { .. }
            | ast::AstAlterTableActionKind::SetSchema { .. }
            | ast::AstAlterTableActionKind::SwitchTo { .. }
            | ast::AstAlterTableActionKind::GovernanceSpan { .. }
            | ast::AstAlterTableActionKind::Unknown { .. } => continue,
        };
        let Some(parent) = table(other) else {
            continue;
        };
        match kind {
            ast::AstNamedTableAction::Inherit => out.push(LinkRead::Links {
                child: altered.clone(),
                parent,
                partition: false,
            }),
            ast::AstNamedTableAction::NoInherit => out.push(LinkRead::Unlinks {
                child: altered.clone(),
                parent,
            }),
            ast::AstNamedTableAction::DropConstraint
            | ast::AstNamedTableAction::DropIndex
            | ast::AstNamedTableAction::DropForeignKey
            | ast::AstNamedTableAction::DropCheck
            | ast::AstNamedTableAction::DropPartition
            | ast::AstNamedTableAction::DropPeriod
            | ast::AstNamedTableAction::DropSystemVersioning
            | ast::AstNamedTableAction::AddPrivacyPolicy
            | ast::AstNamedTableAction::DropPrivacyPolicy
            | ast::AstNamedTableAction::IdentifierFields
            | ast::AstNamedTableAction::DropSnapshotName
            | ast::AstNamedTableAction::AddPrimaryKey
            | ast::AstNamedTableAction::AddUnique
            | ast::AstNamedTableAction::AddCheck
            | ast::AstNamedTableAction::AddIndex
            | ast::AstNamedTableAction::AddPartition
            | ast::AstNamedTableAction::AddPeriod
            | ast::AstNamedTableAction::AddDefault
            | ast::AstNamedTableAction::CheckConstraint
            | ast::AstNamedTableAction::NocheckConstraint
            | ast::AstNamedTableAction::EnableTrigger
            | ast::AstNamedTableAction::DisableTrigger
            | ast::AstNamedTableAction::ChangeTracking
            | ast::AstNamedTableAction::FiletableNamespace
            | ast::AstNamedTableAction::Rebuild
            | ast::AstNamedTableAction::RenameIndex
            | ast::AstNamedTableAction::RenameConstraint
            | ast::AstNamedTableAction::AlterIndex
            | ast::AstNamedTableAction::AlterConstraint
            | ast::AstNamedTableAction::ValidateConstraint
            | ast::AstNamedTableAction::TableOption
            | ast::AstNamedTableAction::ReplicaIdentity
            | ast::AstNamedTableAction::Distribution
            | ast::AstNamedTableAction::PartitionMaintenance
            | ast::AstNamedTableAction::RuleState
            | ast::AstNamedTableAction::SearchOptimization
            | ast::AstNamedTableAction::DropUnique
            | ast::AstNamedTableAction::ResetOptions
            | ast::AstNamedTableAction::RowLevelSecurity
            | ast::AstNamedTableAction::KeysState
            | ast::AstNamedTableAction::DropFeature { .. }
            | ast::AstNamedTableAction::SetLocation
            | ast::AstNamedTableAction::ReplaceColumns
            | ast::AstNamedTableAction::RefreshSchedule
            | ast::AstNamedTableAction::RefreshFiles
            | ast::AstNamedTableAction::Refresh
            | ast::AstNamedTableAction::SuspendRefresh
            | ast::AstNamedTableAction::ResumeRefresh
            | ast::AstNamedTableAction::AddFiles
            | ast::AstNamedTableAction::RemoveFiles
            | ast::AstNamedTableAction::PredictiveOptimization
            | ast::AstNamedTableAction::AppendFrom => {}
        }
    }
    out
}
