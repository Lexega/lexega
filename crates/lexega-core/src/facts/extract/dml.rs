// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of a write: conflicts, multi-table inserts, overwrites, insert
//! columns, the rows written and the cap on them.

use super::*;
use crate::facts::identity::IdentName;
use crate::ir::column::BindingTable;
use crate::ir::plan::{CteBody, JoinKind as IrJoinKind, RelPlan, SortKey};
use crate::ir::queries::WrittenRows;
use crate::ir::scalar::Lit;
use crate::lexer::token::Span;

// ── The rows a write reaches — public projection ──

/// What the write `stmt`, written in `sql`, does with a row that duplicates
/// an existing row's unique key or whose write raises an error it ignores
/// ([`crate::facts::query::QueryFacts::conflict`]); `None` where it says
/// none.
pub(crate) fn project_conflict(
    stmt: &crate::ast::AstStmt,
    sql: &str,
) -> Option<crate::facts::query::ConflictFacts> {
    use crate::ast::{
        AstConflictAction, AstConflictTarget, AstConflictTargetItemKind, AstTableStatement,
        AstWrite,
    };
    use crate::dialect::NameKind;
    use crate::facts::query::{ConflictFacts, ConflictHandling};
    let written = |span: Span, kind: NameKind| {
        IdentName::written_as(slice_span_text(sql, span).trim(), span, kind)
    };
    let alone = |action: ConflictHandling| ConflictFacts {
        action,
        row_alias: None,
        target_columns: Vec::new(),
        target_constraint: None,
    };
    let of_insert = |insert: &crate::ast::AstInsert| {
        let action = match (
            insert.on_conflict.as_ref(),
            insert.on_duplicate_key_update.is_some(),
            insert.ignore_span.is_some(),
        ) {
            (Some(conflict), _, _) => match conflict.action {
                AstConflictAction::DoNothing(_) => ConflictHandling::SkipRow,
                AstConflictAction::DoUpdate { .. } => ConflictHandling::UpdateRow,
            },
            (None, true, _) => ConflictHandling::UpdateRow,
            (None, false, true) => ConflictHandling::SkipRow,
            (None, false, false) => return None,
        };
        let target_columns = match insert.on_conflict.as_ref().and_then(|c| c.target.as_ref()) {
            Some(AstConflictTarget::Columns { items, .. }) => items
                .iter()
                .filter_map(|item| match &item.kind {
                    AstConflictTargetItemKind::Column(_) => {
                        Some(written(item.span, NameKind::Column))
                    }
                    AstConflictTargetItemKind::Expression(_) => None,
                })
                .collect(),
            Some(AstConflictTarget::Constraint(_)) | None => Vec::new(),
        };
        let target_constraint = match insert.on_conflict.as_ref().and_then(|c| c.target.as_ref()) {
            Some(AstConflictTarget::Constraint(name)) => {
                Some(IdentName::plain_as(name.clone(), NameKind::Relation))
            }
            Some(AstConflictTarget::Columns { .. }) | None => None,
        };
        Some(ConflictFacts {
            action,
            target_constraint,
            row_alias: insert
                .row_alias
                .as_ref()
                .map(|row| written(row.alias.span, NameKind::TableAlias)),
            target_columns,
        })
    };
    // A row that duplicates one of a unique key's.
    let duplicate = |duplicates: Option<crate::ast::AstDuplicateRows>| {
        duplicates.map(|duplicates| alone(duplicate_handling(duplicates)))
    };
    match (stmt.write(), stmt.table_statement()) {
        (Some(write), _) => match write {
            AstWrite::Insert(insert) => of_insert(insert),
            AstWrite::Replace(_) => Some(alone(ConflictHandling::ReplaceRow)),
            AstWrite::Update(update) => {
                update.ignore_span.map(|_| alone(ConflictHandling::SkipRow))
            }
            AstWrite::Delete(delete) => {
                delete.ignore_span.map(|_| alone(ConflictHandling::SkipRow))
            }
            // A load says it in its own facts.
            AstWrite::LoadData(_) => None,
            // Snowflake's and a `MERGE` write no such clause.
            AstWrite::MultiInsert(_) | AstWrite::Merge(_) => None,
        },
        (None, Some(AstTableStatement::Create(table))) => duplicate(table.duplicates),
        (
            None,
            Some(
                AstTableStatement::External(_)
                | AstTableStatement::Foreign(_)
                | AstTableStatement::Snapshot(_)
                | AstTableStatement::Cache(_)
                | AstTableStatement::Alter(_),
            )
            | None,
        ) => None,
    }
}

/// What `duplicates` does with a row that has a unique key's value of a row
/// already there.
pub(super) fn duplicate_handling(
    duplicates: crate::ast::AstDuplicateRows,
) -> crate::facts::query::ConflictHandling {
    use crate::facts::query::ConflictHandling;
    match duplicates {
        crate::ast::AstDuplicateRows::Ignore(_) => ConflictHandling::SkipRow,
        crate::ast::AstDuplicateRows::Replace(_) => ConflictHandling::ReplaceRow,
    }
}

/// What the statement's `MERGE` does, through its `WITH`; `None` for any other
/// statement.
pub(super) fn project_merge(
    plan: &RelPlan,
    source: &str,
) -> Option<crate::facts::query::MergeFacts> {
    let RelPlan::Merge {
        with_schema_evolution,
        remove_duplicates,
        branches,
        ..
    } = plan.inside_with()
    else {
        return None;
    };
    Some(crate::facts::query::MergeFacts {
        with_schema_evolution: *with_schema_evolution,
        remove_duplicates: *remove_duplicates,
        branches: branches
            .iter()
            .map(|branch| project_merge_branch(branch, source))
            .collect(),
    })
}

/// The branches of the statement's multi-table insert, through its `WITH`;
/// `None` for any other statement.
pub(super) fn project_multi_insert(
    plan: &RelPlan,
) -> Option<crate::facts::query::MultiInsertFacts> {
    use crate::facts::query::{MultiInsertBranchFacts, MultiInsertBranchKind, MultiInsertFacts};
    use crate::ir::plan::MultiInsertMode as IrMode;
    let statement = plan.inside_with();
    let RelPlan::MultiInsert {
        mode,
        unconditional_clauses,
        when_clauses,
        else_clauses,
        ..
    } = statement
    else {
        return None;
    };
    let targets = |clauses: &[crate::ir::plan::MultiInsertTarget]| {
        clauses
            .iter()
            .map(|into| project_metadata_table_ref(&into.target, into.target.span))
            .collect::<Vec<_>>()
    };
    let mut branches = Vec::new();
    if !unconditional_clauses.is_empty() {
        branches.push(MultiInsertBranchFacts {
            kind: MultiInsertBranchKind::Unconditional,
            targets: targets(unconditional_clauses),
        });
    }
    branches.extend(when_clauses.iter().map(|when| MultiInsertBranchFacts {
        kind: MultiInsertBranchKind::When,
        targets: targets(&when.targets),
    }));
    if !else_clauses.is_empty() {
        branches.push(MultiInsertBranchFacts {
            kind: MultiInsertBranchKind::Else,
            targets: targets(else_clauses),
        });
    }
    Some(MultiInsertFacts {
        mode: match mode {
            IrMode::UnconditionalAll | IrMode::ConditionalAll => {
                crate::facts::query::MultiInsertMode::All
            }
            IrMode::ConditionalFirst => crate::facts::query::MultiInsertMode::First,
        },
        branches,
    })
}

/// Whether the statement returns the rows it writes to its caller, through
/// its `WITH`: a `RETURNING` list, or an `OUTPUT` whose rows go to the
/// caller.
pub(super) fn returns_rows(plan: &RelPlan) -> bool {
    let statement = plan.inside_with();
    match statement {
        RelPlan::Insert {
            returning, output, ..
        }
        | RelPlan::Update {
            returning, output, ..
        }
        | RelPlan::Delete {
            returning, output, ..
        } => returning.is_some() || output.as_ref().is_some_and(|output| output.to_caller),
        RelPlan::Merge {
            output, returning, ..
        } => returning.is_some() || output.as_ref().is_some_and(|output| output.to_caller),
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::Explain { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. }
        | RelPlan::WithScope { .. } => false,
    }
}

/// What the statement's insert replaces, through its `WITH` and an
/// `EXPLAIN`; `None` for any other statement. A `REPLACE WHERE | ON` that
/// `replaces_every_row` replaces the whole table.
pub(super) fn project_overwrite(
    plan: &RelPlan,
    replaces_every_row: bool,
) -> Option<crate::facts::query::OverwriteFacts> {
    use crate::facts::query::OverwriteFacts;
    use crate::ir::plan::OverwriteScope;
    let statement = plan.inside_with();
    let (RelPlan::Insert { overwrite, .. } | RelPlan::MultiInsert { overwrite, .. }) = statement
    else {
        return None;
    };
    overwrite.as_ref().map(|scope| match scope {
        OverwriteScope::Table => OverwriteFacts::Table,
        OverwriteScope::Partitions => OverwriteFacts::Partitions,
        // A `REPLACE ON` replaces no row where its query returns none, all where it returns any.
        OverwriteScope::Matching { .. } | OverwriteScope::MatchingSource { .. } => {
            match replaces_every_row {
                true => OverwriteFacts::Table,
                false => OverwriteFacts::MatchingRows,
            }
        }
    })
}

/// Whether the statement's insert may add its source's columns, through
/// its `WITH`.
pub(super) fn project_insert_schema_evolution(plan: &RelPlan) -> bool {
    let statement = plan.inside_with();
    matches!(
        statement,
        RelPlan::Insert {
            with_schema_evolution: true,
            ..
        }
    )
}

/// PostgreSQL `INSERT … OVERRIDING { SYSTEM | USER } VALUE` of the
/// `INSERT` `plan`; `None` for any other statement.
pub(super) fn project_insert_overriding(
    plan: &RelPlan,
) -> Option<crate::facts::query::OverridingValueFacts> {
    let statement = plan.inside_with();
    let RelPlan::Insert { overriding, .. } = statement else {
        return None;
    };
    overriding.map(project_overriding)
}

/// The public form of `OVERRIDING { SYSTEM | USER } VALUE`.
pub(super) fn project_overriding(
    overriding: crate::ir::plan::OverridingValue,
) -> crate::facts::query::OverridingValueFacts {
    use crate::facts::query::OverridingValueFacts as Pub;
    use crate::ir::plan::OverridingValue as Ir;
    match overriding {
        Ir::System => Pub::System,
        Ir::User => Pub::User,
    }
}

/// How the statement's insert matches its source's columns to its target's,
/// through its `WITH`: of several targets, `by_position` where one is written
/// so. `None` for a statement that inserts no rows of its own.
pub(super) fn project_insert_columns(
    plan: &RelPlan,
) -> Option<crate::facts::query::InsertColumnsFacts> {
    use crate::facts::query::InsertColumnsFacts;
    use crate::ir::plan::InsertPlacement;
    let placements = match plan.inside_with().write()?.rows {
        WrittenRows::OfItsSource { placements } => placements,
        WrittenRows::Held { .. } => return None,
    };
    let public = |placement: &InsertPlacement| match placement {
        InsertPlacement::Listed => InsertColumnsFacts::Listed,
        InsertPlacement::ByPosition => InsertColumnsFacts::ByPosition,
        InsertPlacement::ByName => InsertColumnsFacts::ByName,
    };
    match placements.contains(&InsertPlacement::ByPosition) {
        true => Some(InsertColumnsFacts::ByPosition),
        false => placements.first().map(public),
    }
}

/// How the `UPDATE` or `DELETE` `plan` reaches the rows of the tables it
/// writes; `None` for any other statement. A predicate is judged always
/// true by its shape alone.
pub(super) fn project_target_rows(
    plan: &RelPlan,
    source: &str,
    bindings: &BindingTable,
) -> Option<crate::facts::query::TargetRowsFacts> {
    use crate::facts::query::{TargetJoin, TargetRowsFacts, WrittenRowsFacts};
    let mut ctes: Vec<&crate::ir::plan::CteBinding> = Vec::new();
    let mut statement = plan;
    while let RelPlan::WithScope {
        ctes: bound, body, ..
    } = statement
    {
        ctes.extend(bound);
        statement = body;
    }
    let write = statement.write()?;
    let (sources, written, positioned) = match write.rows {
        // No list joins the table it writes.
        WrittenRows::OfItsSource { placements: _ } => {
            return write.top.map(|top| TargetRowsFacts {
                written: Vec::new(),
                cap: Some(write_cap(top)),
                order_by: Vec::new(),
                current_of: None,
            })
        }
        WrittenRows::Held {
            from,
            targets,
            current_of,
        } => (from, targets, current_of),
    };
    let written = written
        .into_iter()
        .map(|row| {
            let row = sources.zip(row).and_then(|(sources, row)| {
                let (matched, _) = joins_keep_matched(sources, row, source, bindings)?;
                Some((matched, sources.joined_source(row)?))
            });
            let join = match row {
                None => TargetJoin::NotASource,
                Some((false, _)) => TargetJoin::AllRows,
                Some((true, _)) => TargetJoin::MatchedRows,
            };
            let through_query = row.and_then(|(_, row)| query_rows(row, &ctes, source, bindings));
            WrittenRowsFacts {
                join,
                through_query,
            }
        })
        .collect();
    let current_of = positioned.map(|at| crate::facts::query::CurrentOfFacts {
        cursor: IdentName::written_as(
            slice_span_text(source, at.cursor),
            at.cursor,
            crate::dialect::NameKind::Object,
        ),
        global: at.global,
    });
    Some(TargetRowsFacts {
        written,
        cap: write.top.map(write_cap),
        order_by: Vec::new(),
        current_of,
    })
}

/// The public form of a write's cap on the rows it writes.
pub(super) fn write_cap(top: &crate::ir::plan::DmlTop) -> crate::facts::query::RowCapFacts {
    crate::facts::query::RowCapFacts {
        percent: top.percent,
        count: written_count(&top.count),
        offset_only: false,
    }
}

/// The keys of the `ORDER BY` that decides which rows the `UPDATE` or
/// `DELETE` `plan`'s cap keeps (MySQL `… ORDER BY k LIMIT n`).
pub(super) fn write_cap_order(plan: &RelPlan) -> &[SortKey] {
    let write = plan.inside_with().write();
    write
        .and_then(|write| write.top)
        .map_or(&[], |top| &top.order_by)
}

/// The number `count` writes, where it is a numeric literal.
pub(super) fn written_count(count: &crate::ir::scalar::ScalarExpr) -> Option<f64> {
    let crate::ir::scalar::ScalarExpr::Lit {
        value: Lit::Integer(text) | Lit::Float(text),
        ..
    } = count
    else {
        return None;
    };
    text.parse().ok()
}

/// Whether some join of `plan` over its source `row` keeps only the rows
/// of `row` its condition matches, with the rows of `plan`, which a join
/// above it reads; `None` where `row` is none of the sources `plan` joins.
/// The rows of each join are those of the side holding `row` grown by the
/// other side's, so a chain of joins is read once.
pub(super) fn joins_keep_matched<'b>(
    plan: &RelPlan,
    row: crate::ast::NodeId,
    source: &str,
    bindings: &'b BindingTable,
) -> Option<(bool, crate::ir::queries::LeftRows<'b>)> {
    let (left, right, kind, on, match_condition, using) = match plan {
        RelPlan::Join {
            left,
            right,
            kind,
            on,
            match_condition,
            using,
            ..
        } => (left, right, kind, on, match_condition, using),
        // A source of its own.
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::Explain { .. } => {
            return (plan.node_id() == row)
                .then(|| (false, crate::ir::queries::LeftRows::of(plan, bindings)))
        }
    };
    let (below, side, side_rows) = match joins_keep_matched(left, row, source, bindings) {
        Some((below, rows)) => (below, left.as_ref(), rows),
        None => {
            let (below, rows) = joins_keep_matched(right, row, source, bindings)?;
            (below, right.as_ref(), rows)
        }
    };
    let on_left = std::ptr::eq(side, left.as_ref());
    // A condition that is always true matches every pair of rows.
    let conditioned = match on.as_ref().or(match_condition.as_ref()) {
        Some(condition) => {
            !crate::ir::always_true::is_always_true(condition, source, None, bindings, None)
        }
        None => !using.is_empty(),
    };
    // A right side drops a row of the left where it can yield none for
    // it: what can drop its rows reads that row (`CROSS APPLY`,
    // `LATERAL`), or it yields none for any. However the join is spelled.
    let lateral_drops = on_left
        && right.row_yield(&side_rows, source, bindings) == crate::ir::queries::RowYield::MayBeNone;
    let here = match kind {
        IrJoinKind::Inner | IrJoinKind::LeftSemi | IrJoinKind::RightSemi => {
            conditioned || lateral_drops
        }
        IrJoinKind::Cross => lateral_drops,
        IrJoinKind::FullOuter => false,
        IrJoinKind::LeftOuter | IrJoinKind::Asof => !on_left && conditioned,
        IrJoinKind::RightOuter => on_left && conditioned,
        IrJoinKind::LeftAnti | IrJoinKind::RightAnti => true,
    };
    Some((below || here, side_rows.joined(plan, side)))
}

/// What the query `row`, a write's target row, does to the rows of the
/// table it reads: `None` where `row` is a table's own rows. A CTE it
/// reads through is looked up among `ctes`; a query whose rows are no one
/// table's adds nothing past it.
pub(super) fn query_rows(
    row: &RelPlan,
    ctes: &[&crate::ir::plan::CteBinding],
    source: &str,
    bindings: &BindingTable,
) -> Option<crate::facts::query::TargetQueryFacts> {
    use crate::ir::queries::RowStep;
    match row {
        RelPlan::DerivedTable { .. } | RelPlan::CteRef { .. } => {}
        // A sample of a query's rows is that query's.
        RelPlan::TableSample { input, .. } => return query_rows(input, ctes, source, bindings),
        // A table's own rows, or rows no table of the script holds.
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::Explain { .. } => return None,
    }
    let mut facts = crate::facts::query::TargetQueryFacts::default();
    let mut query = row;
    // Each CTE is entered once: a body that names an earlier CTE moves on.
    for _ in 0..=ctes.len() {
        let Some(steps) = query.one_table_steps() else {
            break;
        };
        let mut next = None;
        for step in steps {
            match step {
                RowStep::Where(predicate) => {
                    if !crate::ir::always_true::is_always_true(
                        predicate, source, None, bindings, None,
                    ) {
                        facts.where_filters = true;
                    }
                    facts.where_unparsed |= crate::ir::always_true::holds_unparsed(predicate);
                }
                RowStep::Limit { count, percent } => {
                    facts.caps.push(crate::facts::query::RowCapFacts {
                        percent,
                        count: count.and_then(written_count),
                        offset_only: count.is_none(),
                    })
                }
                RowStep::Table(_) => {}
                RowStep::Cte { scope, .. } => {
                    next = ctes.iter().find(|cte| cte.scope == scope).and_then(|cte| {
                        match &cte.body {
                            CteBody::NonRecursive(body) => Some(body.as_ref()),
                            CteBody::Recursive { .. } => None,
                        }
                    });
                }
            }
        }
        match next {
            Some(body) => query = body,
            None => break,
        }
    }
    Some(facts)
}
