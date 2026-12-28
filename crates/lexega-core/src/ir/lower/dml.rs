// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `INSERT`, `REPLACE`, `UPDATE`, `DELETE`, `MERGE` and multi-table inserts,
//! with conflicts and `RETURNING`.

use super::*;
use crate::ast::{
    AstColumnRef, AstDelete, AstExpr, AstInsert, AstInsertSourceKind, AstMerge, AstMergeActionKind,
    AstMergeClauseKind, AstMultiInsert, AstMultiInsertIntoClause, AstMultiInsertMode,
    AstMultiInsertWhenClause, AstObjectRef, AstOnConflict, AstReturning, AstStarOf, AstStmt,
    AstTableRef, AstTableSource, AstUpdate,
};
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AssignedValue, Assignment, ConflictAction, ConflictTarget, InsertPlacement, InsertSource,
    JoinKind, JoinMerges, MergeAction, MergeBranch, MergeBranchKind, MergeStarColumn,
    MultiInsertMode, MultiInsertTarget, MultiInsertWhen, OnConflict, OverridingValue, RelPlan,
    ReturnedStar, ReturnedStarRange, Returning, ReturningItem, TargetHints, WrittenPart,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::schema::Unplaced;
use crate::ir::slice_span;
use crate::ir::strict::{DmlShapeCategory, OpaqueReason};
use crate::lexer::Span;
use std::collections::{BTreeMap, BTreeSet};

/// The targets of an assignment whose left-hand side is `column`: each
/// element of a parenthesised list, or the one target.
pub(super) fn assignment_targets(column: &AstExpr) -> Vec<&AstExpr> {
    match column.list_elements() {
        Some(elements) => elements.iter().collect(),
        None => vec![column],
    }
}

/// The column reference an assignment target writes ([`assigned_reference`]).
pub(super) struct AssignedReference<'e> {
    /// The reference, as an expression.
    pub(super) expr: &'e AstExpr,
    pub(super) column_ref: &'e AstColumnRef,
    /// The fields of its value the target writes, outermost first, each where it
    /// is written: `a`, `b` of `col['a'].b`.
    pub(super) fields: Vec<Span>,
}

impl AssignedReference<'_> {
    /// Whether it is a variable; `DEFAULT` is a column's name here.
    fn is_variable(&self) -> bool {
        match self.column_ref.name.kind {
            crate::ast::AstIdentifierKind::Variable => true,
            crate::ast::AstIdentifierKind::Name | crate::ast::AstIdentifierKind::Default => false,
        }
    }
}

/// The column reference an assignment target writes: the target itself, the
/// reference in parentheses, or the column whose element, slice or field it
/// writes. `None` for a target that is no column reference.
pub(super) fn assigned_reference(target: &AstExpr) -> Option<AssignedReference<'_>> {
    let mut fields = Vec::new();
    let mut expr = target;
    while let Some(part) = expr.accessed() {
        fields.extend(part.field);
        expr = part.base;
    }
    fields.reverse();
    if let AstExpr::Ident { column_ref, .. } = expr {
        Some(AssignedReference {
            expr,
            column_ref,
            fields,
        })
    } else {
        None
    }
}

/// Where the name an assignment target writes is written: the column's, or the
/// target itself where it is no column reference.
fn assigned_name(target: &AstExpr) -> Span {
    assigned_reference(target).map_or(target.span(), |written| written.column_ref.name.span)
}

/// The partitions a DML target's `PARTITION ( … )` names (MySQL).
pub(super) fn target_partitions(target: &AstTableRef) -> Vec<Span> {
    target
        .partition_selection
        .as_ref()
        .map(|selection| selection.partition_name_spans.clone())
        .unwrap_or_default()
}

/// The variables the assignment `a` sets: `@v` of `SET @v = …` and of `SET
/// @v = column = …`, by the names as written.
pub(super) fn assignment_variables(a: &crate::ast::AstSetAssignment) -> Vec<Span> {
    let mut variables = crate::ir::dynamic_sql::set_assignment_variables(a);
    if let Some(variable) = &a.variable {
        let written = assigned_reference(&variable.target);
        variables.extend(written.map(|written| written.column_ref.name.span));
    }
    variables
}

/// The plan's form of `WHERE CURRENT OF [GLOBAL] cursor`.
pub(super) fn current_of(written: crate::ast::AstCurrentOf) -> crate::ir::plan::CurrentOf {
    crate::ir::plan::CurrentOf {
        cursor: written.cursor,
        global: written.global.is_some(),
        span: written.span,
    }
}

/// Whether the assignment target `target` is a variable (T-SQL `SET @v =
/// …` in an `UPDATE` or a `MERGE`): it writes no column of the target.
pub(super) fn assigns_a_variable(target: &AstExpr) -> bool {
    assigned_reference(target)
        .is_some_and(|written| written.is_variable() && written.column_ref.qualifier.is_none())
}

/// Whether the assignment target `target` names a column: a name, not a
/// variable.
pub(super) fn assigns_a_column(target: &AstExpr) -> bool {
    assigned_reference(target).is_some_and(|written| !written.is_variable())
}

/// Whether the reference `tr` reads a table: not a derived table, a
/// table function, a `ROWS FROM` or `VALUES`.
pub(super) fn names_a_table(tr: &AstTableRef) -> bool {
    read_name(tr).is_some()
}

/// The name the reference `tr` reads a relation under: a table's name, a
/// stage's reference; `None` for a derived table, a table function, a
/// `ROWS FROM` or `VALUES`.
pub(super) fn read_name(tr: &AstTableRef) -> Option<&AstObjectRef> {
    match &tr.source {
        AstTableSource::Named(name) => Some(name),
        AstTableSource::Stage(stage) => Some(&stage.name),
        AstTableSource::SemanticView(semantic) => Some(&semantic.view),
        // A group that is one table is that table.
        AstTableSource::Joined(joined) => match joined.table.joins.is_empty() {
            true => read_name(&joined.table),
            false => None,
        },
        AstTableSource::Subquery(_)
        | AstTableSource::Values(_)
        | AstTableSource::TableFunction(_)
        | AstTableSource::RowsFrom(_) => None,
    }
}

/// Classify a PostgreSQL `OVERRIDING { SYSTEM | USER } VALUE` span.
/// The AST carries the whole clause as a single span; the text is
/// inspected case-insensitively for the distinguishing keyword. A
/// span that contains neither keyword returns `None` — the caller
/// treats that as "OVERRIDING clause present but unclassifiable" and
/// drops the field so downstream passes do not see a misattributed
/// value.
/// Borrowed view over the source-bearing fields shared by [`AstInsert`]
/// and [`crate::ast::AstReplaceInto`], so both lower through one path.
/// What a `COPY INTO <table>` writes and reads ([`LowerCtx::lower_load`]).
pub(in crate::ir) struct LoadParts<'e> {
    pub(in crate::ir) table_name: &'e AstObjectRef,
    pub(in crate::ir) columns: &'e [crate::ast::AstExpr],
    pub(in crate::ir) columns_span: Option<Span>,
    pub(in crate::ir) column_match: crate::ast::AstLoadColumnMatch,
    pub(in crate::ir) source: &'e Result<crate::ast::AstLoadSource, crate::ast::UnreadText>,
    pub(in crate::ir) validate_span: Option<Span>,
    pub(in crate::ir) schema_evolution_span: Option<Span>,
    pub(in crate::ir) node_id: crate::ast::NodeId,
    pub(in crate::ir) span: Span,
}

/// What an insert-shaped write says of its target
/// ([`LowerCtx::lower_insert_target`]).
pub(super) struct InsertWrite<'e> {
    pub(super) target: Option<&'e AstObjectRef>,
    pub(super) target_node: crate::ast::NodeId,
    /// The columns it lists.
    pub(super) listed: DeclaredColumns<'e>,
    /// Its column list, where it writes one.
    pub(super) columns_span: Option<Span>,
    /// Whether it matches the source's columns by name.
    pub(super) by_name: bool,
    pub(super) alias: Option<IdentKey>,
    pub(super) node_id: crate::ast::NodeId,
    pub(super) span: Span,
}

/// An insert-shaped write's target, the columns it writes and their names,
/// and its source, lowered ([`LowerCtx::lower_insert_target`]).
/// How many columns an insert's source gives by position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceWidth {
    Known(usize),
    /// A source that does not say: a query whose columns are not all known,
    /// rows a bulk-load client sends.
    NotKnown,
    /// `DEFAULT VALUES`, which gives none.
    NoColumns,
}

/// How many columns `source` gives an insert by position.
pub(super) fn source_width(source: &InsertSource) -> SourceWidth {
    match source {
        InsertSource::Values(plan) | InsertSource::Query(plan) => positional_width(plan),
        InsertSource::FromClient => SourceWidth::NotKnown,
        InsertSource::DefaultValues => SourceWidth::NoColumns,
    }
}

/// How many columns `plan` places by position, where it places every
/// column it has.
pub(super) fn positional_width(plan: &RelPlan) -> SourceWidth {
    width_of(&plan.positional_columns())
}

/// How many columns `positions` are, where they place every one.
pub(super) fn width_of(positions: &ColumnPositions) -> SourceWidth {
    match positions.rest {
        Unplaced::Nothing => SourceWidth::Known(positions.known.len()),
        Unplaced::Listed(_) | Unplaced::Open => SourceWidth::NotKnown,
    }
}

pub(super) struct InsertTarget {
    pub(super) target: TableRef,
    pub(super) target_columns: Vec<ColumnId>,
    pub(super) declared: Vec<String>,
    pub(super) placement: InsertPlacement,
    pub(super) source: InsertSource,
}

pub(super) struct InsertSourceParts<'a> {
    source_kind: &'a AstInsertSourceKind,
    values_span: Option<Span>,
    values_rows: &'a [Vec<crate::ast::AstExpr>],
    query: Option<&'a AstStmt>,
    /// The `EXEC` statement whose rows a T-SQL `INSERT … EXEC` inserts.
    execute: Option<&'a AstStmt>,
    set_clause_span: Option<Span>,
    set_assignments: &'a [(String, crate::ast::AstExpr)],
    /// Node id of the `VALUES` / `SET` row source.
    values_node_id: crate::ast::NodeId,
    span: Span,
}

pub(super) fn parse_overriding_value(raw: &str) -> Option<OverridingValue> {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("SYSTEM") {
        Some(OverridingValue::System)
    } else if upper.contains("USER") {
        Some(OverridingValue::User)
    } else {
        None
    }
}

impl<'src> LowerCtx<'src> {
    // ── DML ─────────────────────────────────────────────────────────────

    /// Lower `INSERT INTO t [(cols)] <source> [ON CONFLICT …] [RETURNING …]`.
    ///
    /// `target_columns` is allocated by text-splitting `columns_span`
    /// (one [`ColumnId`] per named column) — the AST surfaces the list
    /// as a single span today, so the lowerer reconstructs the
    /// arity from the source text. Each declared name is bound in
    /// the scope so a following `RETURNING col` resolves to the same
    /// id. `source` dispatches on [`AstInsertSourceKind`] producing an
    /// [`InsertSource::Values`] / [`InsertSource::Query`] /
    /// [`InsertSource::DefaultValues`].
    ///
    /// A writable-CTE `WITH` clause on the INSERT wraps the result in
    /// [`RelPlan::WithScope`] so CTE references inside the INSERT
    /// source or `ON CONFLICT` clause resolve correctly.
    pub(super) fn lower_insert(&mut self, ins: &AstInsert) -> Result<RelPlan, LowerError> {
        if let Some(with) = ins.with_clause.as_ref() {
            return self.lower_dml_with_ctes(with, ins.span, ins.node_id, |ctx| {
                ctx.lower_insert_using(ins)
            });
        }
        self.lower_insert_using(ins)
    }

    /// `ins`, with the query its `USING (…) [AS] name DELETING WHERE` names
    /// in scope under the name.
    pub(super) fn lower_insert_using(&mut self, ins: &AstInsert) -> Result<RelPlan, LowerError> {
        use crate::ast::AstInsertReplace;
        match &ins.replace {
            Some(AstInsertReplace::Deleting {
                using: Some(using), ..
            }) => {
                let query = CteParts {
                    written: None,
                    node_id: using.node_id,
                    name: &using.name,
                    column_list: &[],
                    query: &using.query,
                    span: using.span,
                };
                self.lower_in_cte_scope(
                    [Ok(query)],
                    Vec::new(),
                    false,
                    ins.span,
                    ins.node_id,
                    |ctx| ctx.lower_insert_body(ins),
                )
            }
            Some(
                AstInsertReplace::Deleting { using: None, .. }
                | AstInsertReplace::Where { .. }
                | AstInsertReplace::Using { .. }
                | AstInsertReplace::On { .. },
            )
            | None => self.lower_insert_body(ins),
        }
    }

    /// The table an insert-shaped write (`INSERT`, a load) writes, the
    /// columns it writes and their names, and its source, lowered by
    /// `lower_source` once the listed columns are bound: the columns
    /// listed, empty where none is (positional by the target's schema), or
    /// under `BY NAME` the columns the source names.
    pub(super) fn lower_insert_target(
        &mut self,
        write: InsertWrite<'_>,
        lower_source: impl FnOnce(&mut Self) -> Result<InsertSource, LowerError>,
    ) -> Result<InsertTarget, LowerError> {
        let target = self.lower_dml_target(write.target, write.target_node, write.span)?;
        let mut declared =
            self.in_column_list_of(&target, write.alias.clone(), write.target_node, |ctx| {
                ctx.declared_column_names(&write.listed)
            });
        let mut target_columns =
            self.bind_declared_target_columns(&write.listed, &declared, write.node_id, write.span);

        let source = lower_source(self)?;
        // `BY NAME` stands for the list of the source's column names.
        if write.by_name {
            if let Some(names) = self.by_name_columns(&source) {
                target_columns = self.bind_declared_target_columns(
                    &DeclaredColumns::Text(names.clone()),
                    &names,
                    write.node_id,
                    write.span,
                );
                declared = names;
            }
        }
        let placement = match (write.by_name, declared.is_empty()) {
            (true, _) => InsertPlacement::ByName,
            (false, false) => InsertPlacement::Listed,
            (false, true) => InsertPlacement::ByPosition,
        };
        if placement == InsertPlacement::ByPosition && write.columns_span.is_none() {
            if let Some((columns, names)) = self.catalogued_written_columns(
                &target,
                write.target_node,
                write.node_id,
                write.span,
                source_width(&source),
            ) {
                target_columns = columns;
                declared = names;
            }
        }
        self.name_dml_target(
            &target,
            written_as_one_name(write.target),
            write.alias,
            write.target_node,
            TargetSources::BesideTarget,
        );
        let target = self.target_through_cte(target, write.target, write.target_node);
        self.note_declared_of_target(&write.listed, &target_columns, write.target_node);
        Ok(InsertTarget {
            target,
            target_columns,
            declared,
            placement,
            source,
        })
    }

    /// The columns of `target` a write that lists none writes from a source
    /// of `width`: the first columns the catalog lists for it, in its
    /// order, as many as the source gives, or every one where the source
    /// does not say how many. Each is bound as a column of the write
    /// `stmt_node` and noted as written of the target `target_node` under
    /// its name. `None` where the catalog does not list every column of
    /// `target` in its order, or the source gives none by position.
    pub(super) fn catalogued_written_columns(
        &mut self,
        target: &TableRef,
        target_node: crate::ast::NodeId,
        stmt_node: crate::ast::NodeId,
        stmt_span: Span,
        width: SourceWidth,
    ) -> Option<(Vec<ColumnId>, Vec<String>)> {
        let table = self
            .catalogued_table(target)
            .filter(|table| table.columns_in_order)?;
        let listed = self.listed_columns(table)?;
        let count = match width {
            SourceWidth::Known(given) => given.min(listed.len()),
            SourceWidth::NotKnown => listed.len(),
            SourceWidth::NoColumns => 0,
        };
        if count == 0 {
            return None;
        }
        let names: Vec<String> = listed[..count]
            .iter()
            .map(|column| column.name.name.clone())
            .collect();
        let columns = self.bind_declared_target_columns(
            &DeclaredColumns::Text(names.clone()),
            &names,
            stmt_node,
            stmt_span,
        );
        for (column, name) in columns.iter().zip(&names) {
            let name = IdentKey::new_as(name, NameKind::Column);
            self.note_written_by_name(target_node, *column, name.clone());
            self.note_written_of_target(target_node, *column, name);
        }
        Some((columns, names))
    }

    pub(super) fn lower_insert_body(&mut self, ins: &AstInsert) -> Result<RelPlan, LowerError> {
        // Declared column list; empty when the user omitted the list
        // (positional by target schema). `INSERT BULK` writes the columns
        // it defines.
        let listed = match ins.bulk.as_deref() {
            Some(bulk) => DeclaredColumns::Text(
                bulk.columns
                    .iter()
                    .map(|column| {
                        column
                            .name_span
                            .and_then(|name| slice_span(self.source, name))
                            .unwrap_or("")
                            .to_string()
                    })
                    .collect(),
            ),
            None => self.declared_insert_columns(
                &ins.columns,
                ins.columns_span,
                matches!(ins.source_kind, AstInsertSourceKind::SetAssignments)
                    .then_some(&ins.set_assignments[..]),
            ),
        };
        if let (Some(name), Some(alias)) = (ins.target_table.as_ref(), ins.target_alias_span) {
            self.note_table_alias(name.span, alias);
        }
        let alias = ins
            .target_alias_span
            .map(|s| self.ident_at(s, crate::dialect::NameKind::TableAlias));
        let InsertTarget {
            target,
            target_columns,
            declared,
            placement,
            source,
        } = self.lower_insert_target(
            InsertWrite {
                target: ins.target_table.as_ref(),
                target_node: ins.target_node_id,
                listed,
                columns_span: ins.columns_span,
                by_name: ins.by_name_span.is_some(),
                alias,
                node_id: ins.node_id,
                span: ins.span,
            },
            |ctx| ctx.lower_insert_source(ins),
        )?;
        // A rowset function as the target: the rows of the query it runs on
        // another server.
        let target_call = match ins.target_call.as_deref() {
            Some(call) => Some(self.lower_expr(call, None)?),
            None => None,
        };
        let target = target_call
            .as_ref()
            .and_then(|call| crate::ir::dynamic_sql::remote_query_table(call, self.source))
            .unwrap_or(target);
        let declared: Vec<(IdentKey, ColumnId)> = declared
            .iter()
            .map(|name| IdentKey::new_as(name, NameKind::Column))
            .zip(target_columns.iter().copied())
            .collect();
        // The row this INSERT proposes hides an enclosing INSERT's until
        // the statement ends.
        let enclosing = self.proposed.take();
        // `REPLACE WHERE` reads the target's stored row, before any row
        // is proposed.
        let replaced = ins.replace.as_ref().map(|clause| {
            self.with_target_row(TargetRow::AfterSources, |ctx| match clause {
                crate::ast::AstInsertReplace::Where { condition, .. }
                | crate::ast::AstInsertReplace::Deleting { condition, .. } => ctx
                    .lower_expr_no_aggs(condition, None)
                    .map(|condition| crate::ir::plan::OverwriteScope::Matching {
                        condition: Box::new(condition),
                    }),
                crate::ast::AstInsertReplace::Using { columns, .. } => columns
                    .iter()
                    .map(|column| ctx.lower_expr_no_aggs(column, None))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|keys| crate::ir::plan::OverwriteScope::MatchingSource {
                        on: crate::ir::plan::SourceMatch::Using(keys),
                    }),
                crate::ast::AstInsertReplace::On { condition, .. } => ctx
                    .lower_replace_on(ins, &source, condition)
                    .map(
                        |condition| crate::ir::plan::OverwriteScope::MatchingSource {
                            on: crate::ir::plan::SourceMatch::Condition(Box::new(condition)),
                        },
                    ),
            })
        });
        let reads_the_row = ins.on_conflict.is_some()
            || ins.on_duplicate_key_update.is_some()
            || ins.returning.is_some()
            || ins.output.as_ref().is_some_and(|o| !o.items.is_empty());
        if reads_the_row {
            self.proposed = Some(self.proposed_row(ins, &target, declared.clone()));
        }
        // T-SQL's `OUTPUT inserted.…` reads the row proposed, as `RETURNING` does.
        let output = ins.output.as_ref().map(|o| {
            let versions = RowVersions {
                stored: false,
                written: true,
            };
            self.lower_output_clause(o, ins.node_id, declared.clone(), versions)
        });
        let lowered = self.lower_conflict_and_returning(ins, declared);
        let proposed = std::mem::replace(&mut self.proposed, enclosing);
        let (on_conflict, returning) = lowered?;
        let replaced = replaced.transpose()?;
        let (unplaced_columns, defaulted_columns, returned_merges) = match proposed.as_ref() {
            Some(row) => (
                row.unplaced.iter().map(|(_, column)| *column).collect(),
                row.defaulted.iter().map(|(_, column)| *column).collect(),
                row.merges.iter().map(|(_, merge)| merge.clone()).collect(),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        // A name demanded through a star of the list is read against
        // the proposed row.
        if let Some(kept) = self.returned_rows.get_mut(&ins.node_id) {
            kept.proposed = proposed;
        }
        let output = output.transpose()?;
        let overriding = ins
            .overriding_value_span
            .and_then(|s| slice_span(self.source, s))
            .and_then(parse_overriding_value);
        let target_hints = Box::new(TargetHints {
            table: match ins.table_hints.as_ref() {
                Some(clause) => self.lower_scan_table_hints(clause),
                None => Vec::new(),
            },
            index: Vec::new(),
        });
        let top = match ins.top.as_ref() {
            Some(top) => Some(self.lower_dml_top(top)?),
            None => None,
        };

        let replace_into = ins.replace_span.is_some();
        let with_schema_evolution = ins.with_schema_evolution_span.is_some();
        if with_schema_evolution {
            self.target_written.remove(&ins.target_node_id);
        }

        let (partitions, partition_values) = self.insert_partition(ins.partition.as_ref())?;
        Ok(RelPlan::Insert {
            target,
            target_call,
            target_node: ins.target_node_id,
            target_columns,
            unplaced_columns,
            defaulted_columns,
            target_read_columns: Vec::new(),
            source,
            on_conflict,
            overwrite: match replaced {
                Some(scope) => Some(scope),
                None => (ins.overwrite || ins.overwrite_span.is_some()).then_some(
                    if ins.partition_span.is_some() {
                        crate::ir::plan::OverwriteScope::Partitions
                    } else {
                        crate::ir::plan::OverwriteScope::Table
                    },
                ),
            },
            partitions,
            partition_values,
            replace_into,
            placement,
            overriding,
            with_schema_evolution,
            top,
            returning,
            returned_merges,
            output,
            target_hints,
            node_id: ins.node_id,
            span: ins.span,
            hints: Vec::new(),
        })
    }

    /// The names a `BY NAME` insert's source gives the columns it returns,
    /// in its order: the column list the insert stands for. `None` where
    /// the source does not place every column it has or leaves one
    /// unnamed.
    pub(super) fn by_name_columns(&self, source: &InsertSource) -> Option<Vec<String>> {
        let InsertSource::Query(query) = source else {
            return None;
        };
        let positions = query.positional_columns();
        if !matches!(positions.rest, crate::ir::schema::Unplaced::Nothing) {
            return None;
        }
        positions
            .known
            .iter()
            .map(|column| {
                self.allocator
                    .bindings()
                    .get(*column)
                    .map(|binding| binding.display_name.written())
                    .filter(|name| !name.is_empty())
            })
            .collect()
    }

    /// The row `ins`, an `INSERT` into `target` that declares `declared`,
    /// proposes. A conflict action reads it as `EXCLUDED` under `ON
    /// CONFLICT`, and under `ON DUPLICATE KEY UPDATE` by the row alias,
    /// where one is written, and as `VALUES(c)`.
    pub(super) fn proposed_row(
        &self,
        ins: &AstInsert,
        target: &TableRef,
        declared: Vec<(IdentKey, ColumnId)>,
    ) -> ProposedRow {
        let (name, column_aliases) = match (ins.on_conflict.is_some(), ins.row_alias.as_ref()) {
            (true, _) => (
                Some(IdentKey::new_as(
                    "EXCLUDED",
                    crate::dialect::NameKind::TableAlias,
                )),
                Vec::new(),
            ),
            (false, Some(row_alias)) => (
                Some(self.ident_at(row_alias.alias.span, crate::dialect::NameKind::TableAlias)),
                row_alias
                    .columns
                    .iter()
                    .map(|column| self.column_at(column.span))
                    .collect(),
            ),
            (false, None) => (None, Vec::new()),
        };
        let named = |column: &crate::catalog::CatalogColumn| {
            IdentKey::new_as(&column.name.name, NameKind::Column)
        };
        let catalogued = self
            .catalogued_table(target)
            .filter(|table| self.columns_known(table))
            .map(|table| table.columns.iter().map(named).collect());
        ProposedRow {
            insert: ins.node_id,
            target: ins.target_node_id,
            level: self.outer_alias_frames.len(),
            name,
            by_values_function: ins.on_duplicate_key_update.is_some(),
            readable: false,
            column_aliases,
            alias_span: ins.row_alias.as_ref().map(|row_alias| row_alias.alias.span),
            declared,
            catalogued,
            unplaced: Vec::new(),
            defaulted: Vec::new(),
            updated: Vec::new(),
            updating: false,
            returning: false,
            merges: Vec::new(),
        }
    }

    /// Lower the conflict clause and the `RETURNING` list of `ins`,
    /// whose column list declares `declared`.
    pub(super) fn lower_conflict_and_returning(
        &mut self,
        ins: &AstInsert,
        declared: Vec<(IdentKey, ColumnId)>,
    ) -> Result<(Option<OnConflict>, Option<Returning>), LowerError> {
        // MySQL ON DUPLICATE KEY UPDATE shares the OnConflict carrier with
        // PostgreSQL ON CONFLICT; the two clauses are grammatically disjoint.
        // Either reads the row of the target the proposed row conflicts
        // with.
        let (on_conflict, updated) = match ins.on_conflict.as_ref() {
            Some(oc) => {
                let (on_conflict, updated) = self
                    .with_target_row(TargetRow::AfterSources, |ctx| {
                        ctx.lower_on_conflict(oc, ins.target_node_id)
                    })?;
                (Some(on_conflict), updated)
            }
            None => match ins.on_duplicate_key_update.as_ref() {
                Some(odku) => {
                    let (on_conflict, updated) = self
                        .with_target_row(TargetRow::AfterSources, |ctx| {
                            ctx.lower_on_duplicate_key_update(odku, ins.target_node_id)
                        })?;
                    (Some(on_conflict), updated)
                }
                None => (None, Vec::new()),
            },
        };
        let returning = match ins.returning.as_ref() {
            Some(r) => {
                // The list reads a name the statement writes through
                // `returned_column`, which merges what the inserted row
                // and the row a conflict update left hold under it.
                let mut written = updated.clone();
                written.extend(declared);
                let updating = match on_conflict.as_ref().map(|conflict| &conflict.action) {
                    Some(
                        ConflictAction::DoUpdate { .. }
                        | ConflictAction::MySqlDuplicateKeyUpdate { .. },
                    ) => true,
                    Some(ConflictAction::DoNothing) | None => false,
                };
                if let Some(row) = self.proposed.as_mut() {
                    row.updated = updated;
                    row.updating = updating;
                    row.returning = true;
                }
                // A row the statement inserts had no stored version.
                let versions = RowVersions {
                    stored: updating,
                    written: true,
                };
                let returning = self.lower_returning(r, ins.node_id, written, versions);
                if let Some(row) = self.proposed.as_mut() {
                    row.returning = false;
                }
                Some(returning?)
            }
            None => None,
        };
        Ok((on_conflict, returning))
    }

    /// One fresh [`ColumnId`] per name `declared` of the target-column
    /// list `listed`, each the column the statement writes, defined where
    /// its entry names it; where the list was not read entry by entry, at
    /// `stmt_span`. Shared by INSERT, REPLACE and multi-table INSERT
    /// lowering.
    pub(super) fn bind_declared_target_columns(
        &mut self,
        listed: &DeclaredColumns<'_>,
        declared: &[String],
        stmt_node: crate::ast::NodeId,
        stmt_span: Span,
    ) -> Vec<ColumnId> {
        declared
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let span = match listed {
                    DeclaredColumns::Entries(entries) => {
                        entries.get(index).map_or(stmt_span, assigned_name)
                    }
                    DeclaredColumns::Text(_) | DeclaredColumns::Assigned(_) => stmt_span,
                };
                self.alloc_computed_col(stmt_node, span, ColumnName::Written(name.clone()))
            })
            .collect()
    }

    /// The columns an INSERT, a REPLACE or a multi-table `INTO` lists:
    /// the entries of its column list as parsed, `entries`; the list at
    /// `columns_span` as its text splits, where its entries were not each
    /// read as one; else the columns its MySQL `SET` list, `assigned`,
    /// assigns.
    pub(super) fn declared_insert_columns<'e>(
        &self,
        entries: &'e [AstExpr],
        columns_span: Option<Span>,
        assigned: Option<&'e [(String, AstExpr)]>,
    ) -> DeclaredColumns<'e> {
        if !entries.is_empty() {
            return DeclaredColumns::Entries(entries);
        }
        let split = columns_span
            .and_then(|s| slice_span(self.source, s))
            .map(split_parenthesized_ident_list)
            .unwrap_or_default();
        match assigned {
            Some(assigned) if split.is_empty() => DeclaredColumns::Assigned(assigned),
            Some(_) | None => DeclaredColumns::Text(split),
        }
    }

    /// The name, as written, of each column `listed` declares
    /// ([`Self::written_column_name`]); an entry that is no column reference
    /// is named by its text.
    pub(super) fn declared_column_names(&self, listed: &DeclaredColumns<'_>) -> Vec<String> {
        match listed {
            DeclaredColumns::Entries(entries) => entries
                .iter()
                .map(|entry| {
                    self.written_column_name(entry).unwrap_or_else(|| {
                        slice_span(self.source, entry.span())
                            .unwrap_or("")
                            .to_string()
                    })
                })
                .collect(),
            DeclaredColumns::Text(names) => names.clone(),
            DeclaredColumns::Assigned(assigned) => {
                assigned.iter().map(|(name, _)| name.clone()).collect()
            }
        }
    }

    /// Notes each of `columns`, the columns `listed` declares, as written
    /// of the DML target `target_node` where its entry names a column of
    /// the target ([`Self::names_target_column`]): it is checked against
    /// the target's catalog columns as a read of the target's column is,
    /// and the catalog's tags for it are recorded
    /// ([`Self::record_written_column_tags`]). A name of a `SET` list is
    /// the target's column. A list read as text is not checked.
    pub(super) fn note_declared_of_target(
        &mut self,
        listed: &DeclaredColumns<'_>,
        columns: &[ColumnId],
        target_node: crate::ast::NodeId,
    ) {
        let noted: Vec<(ColumnId, IdentKey)> = match listed {
            DeclaredColumns::Entries(entries) => entries
                .iter()
                .zip(columns)
                .filter(|(entry, _)| self.names_target_column(entry, target_node))
                .filter_map(|(entry, column)| {
                    let name = self.written_column_name(entry)?;
                    Some((*column, IdentKey::new_as(&name, NameKind::Column)))
                })
                .collect(),
            DeclaredColumns::Assigned(assigned) => assigned
                .iter()
                .zip(columns)
                .map(|((name, _), column)| (*column, IdentKey::new_as(name, NameKind::Column)))
                .collect(),
            DeclaredColumns::Text(_) => Vec::new(),
        };
        for (column, name) in noted {
            self.note_written_by_name(target_node, column, name.clone());
            self.note_written_of_target(target_node, column, name);
        }
    }

    /// A `REPLACE ON` condition: it reads the target's stored row and, under
    /// the alias written after a parenthesized query, that query's row.
    pub(super) fn lower_replace_on(
        &mut self,
        ins: &AstInsert,
        source: &InsertSource,
        condition: &AstExpr,
    ) -> Result<ScalarExpr, LowerError> {
        let start = self.from_scope.len();
        if let (Some(plan), Some(alias)) = (source.query(), ins.source_alias_name_span) {
            let alias = self.ident_at(alias, crate::dialect::NameKind::TableAlias);
            self.append_scope_columns(&plan.output_schema(), Some(alias), None);
        }
        let lowered = self.lower_expr_no_aggs(condition, None);
        self.from_scope.split_off(start);
        lowered
    }

    pub(super) fn lower_insert_source(
        &mut self,
        ins: &AstInsert,
    ) -> Result<InsertSource, LowerError> {
        self.lower_insert_source_parts(InsertSourceParts {
            source_kind: &ins.source_kind,
            values_span: ins.values_span,
            values_rows: &ins.values_rows,
            query: ins.query.as_deref(),
            execute: ins.execute.as_deref(),
            set_clause_span: ins.set_clause_span,
            set_assignments: &ins.set_assignments,
            values_node_id: ins.values_node_id,
            span: ins.span,
        })
    }

    pub(super) fn lower_insert_source_parts(
        &mut self,
        parts: InsertSourceParts<'_>,
    ) -> Result<InsertSource, LowerError> {
        match parts.source_kind {
            AstInsertSourceKind::Values => {
                let span = parts.values_span.unwrap_or(parts.span);
                let mut rows: Vec<Vec<ScalarExpr>> = Vec::with_capacity(parts.values_rows.len());
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let lowered = (|| -> Result<(), LowerError> {
                    for row in parts.values_rows {
                        let mut lowered_row = Vec::with_capacity(row.len());
                        for expr in row {
                            lowered_row.push(self.lower_written_value(expr)?);
                        }
                        rows.push(lowered_row);
                    }
                    Ok(())
                })();
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                lowered?;
                // Allocate one ColumnId per value column (arity from the
                // first row; empty VALUES list yields an empty Values).
                let arity = rows.first().map(|r| r.len()).unwrap_or(0);
                let mut columns: Vec<ColumnId> = Vec::with_capacity(arity);
                for _ in 0..arity {
                    columns.push(self.alloc_tuple_col(
                        parts.values_node_id,
                        span,
                        ColumnName::default(),
                    ));
                }
                let values_plan = RelPlan::Values {
                    rows,
                    columns,
                    alias: None,
                    node_id: parts.values_node_id,
                    span,
                    hints: Vec::new(),
                };
                Ok(InsertSource::Values(Box::new(values_plan)))
            }
            AstInsertSourceKind::Query => match parts.query {
                Some(q) => {
                    // INSERT-source SELECT is its own visibility scope,
                    // parallel to scalar subqueries and CTE bodies.
                    // Without the fresh-scope wrap, the parent INSERT's
                    // pre-bound target columns (declared in `(col, …)`
                    // after `INSERT INTO`) leak into source-side
                    // identifier resolution and shadow CTE/derived-table
                    // bindings of the same name — breaking
                    // Q-PROP-CONTRA's origin-equivalence lookup.
                    let plan = self.lower_stmt_in_fresh_scope(q)?;
                    Ok(InsertSource::Query(Box::new(plan)))
                }
                None => Err(LowerError::invalid(
                    parts.span,
                    InvalidInputKind::Dml(DmlShapeCategory::InsertQueryWithoutBody),
                )),
            },
            AstInsertSourceKind::DefaultValues => Ok(InsertSource::DefaultValues),
            AstInsertSourceKind::Bulk => Ok(InsertSource::FromClient),
            // MySQL SET form: one row whose columns carry the assignment
            // names (the declared target columns mirror the same list).
            AstInsertSourceKind::SetAssignments => {
                let span = parts.set_clause_span.unwrap_or(parts.span);
                let mut row: Vec<ScalarExpr> = Vec::with_capacity(parts.set_assignments.len());
                let mut columns: Vec<ColumnId> = Vec::with_capacity(parts.set_assignments.len());
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let lowered = (|| -> Result<(), LowerError> {
                    for (name, expr) in parts.set_assignments {
                        row.push(self.lower_written_value(expr)?);
                        columns.push(self.alloc_tuple_col(
                            parts.values_node_id,
                            span,
                            ColumnName::Written(name.clone()),
                        ));
                    }
                    Ok(())
                })();
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                lowered?;
                let values_plan = RelPlan::Values {
                    rows: vec![row],
                    columns,
                    alias: None,
                    node_id: parts.values_node_id,
                    span,
                    hints: Vec::new(),
                };
                Ok(InsertSource::Values(Box::new(values_plan)))
            }
            // The rows a T-SQL `EXEC` returns: a statement that is no
            // query, whose columns the plan does not know.
            AstInsertSourceKind::Execute => {
                let (span, node_id) = parts
                    .execute
                    .map_or((parts.span, crate::ast::NodeId::new(0)), |exec| {
                        (exec.span(), exec.node_id())
                    });
                let unknown = LowerError::opaque(span, OpaqueReason::NonSelectTopLevel);
                if self.strict.forbids_opaque() {
                    return Err(unknown);
                }
                Ok(InsertSource::Query(Box::new(
                    unknown.into_terminal(node_id),
                )))
            }
            AstInsertSourceKind::Unknown => Err(LowerError::invalid(
                parts.span,
                InvalidInputKind::Dml(DmlShapeCategory::InsertUnknownSource),
            )),
        }
    }

    /// Lower MySQL `ON DUPLICATE KEY UPDATE` to [`OnConflict`] with the
    /// dedicated [`ConflictAction::MySqlDuplicateKeyUpdate`] action,
    /// and give the columns its assignments write, by name. Each writes
    /// the row of the target `target_node`.
    pub(super) fn lower_on_duplicate_key_update(
        &mut self,
        odku: &crate::ast::AstOnDuplicateKeyUpdate,
        target_node: crate::ast::NodeId,
    ) -> Result<(OnConflict, Vec<(IdentKey, ColumnId)>), LowerError> {
        let mut assignments = Vec::with_capacity(odku.assignments.len());
        let mut written = Vec::with_capacity(odku.assignments.len());
        self.with_proposed_row(|ctx| -> Result<(), LowerError> {
            for (col_name, val_expr) in &odku.assignments {
                let id =
                    ctx.alloc_synthetic(val_expr.span(), ColumnName::Written(col_name.clone()));
                let val = ctx.lower_written_value(val_expr)?;
                let name = IdentKey::new_as(col_name, NameKind::Column);
                ctx.note_written_by_name(target_node, id, name.clone());
                ctx.note_written_of_target(target_node, id, name.clone());
                written.push((name, id));
                assignments.push(Assignment {
                    written_node: target_node,
                    columns: vec![id],
                    parts: vec![WrittenPart::Whole],
                    value: AssignedValue::Row(vec![val]),
                    variables: Vec::new(),
                });
            }
            Ok(())
        })?;
        let on_conflict = OnConflict {
            target: ConflictTarget::Unspecified,
            action: ConflictAction::MySqlDuplicateKeyUpdate { assignments },
            where_clause: None,
            span: odku.span,
        };
        Ok((on_conflict, written))
    }

    /// Lower MySQL `REPLACE [INTO] t ...` — delete-then-insert by unique
    /// key — to [`RelPlan::Insert`] with `replace_into: true`.
    pub(super) fn lower_replace_into(
        &mut self,
        rep: &crate::ast::AstReplaceInto,
    ) -> Result<RelPlan, LowerError> {
        let target =
            self.lower_dml_target(rep.target_table.as_ref(), rep.target_node_id, rep.span)?;

        let listed = self.declared_insert_columns(
            &rep.columns,
            rep.columns_span,
            matches!(rep.source_kind, AstInsertSourceKind::SetAssignments)
                .then_some(&rep.set_assignments[..]),
        );
        let alias = rep
            .target_alias_span
            .map(|s| self.ident_at(s, crate::dialect::NameKind::TableAlias));
        let declared = self.in_column_list_of(&target, alias.clone(), rep.target_node_id, |ctx| {
            ctx.declared_column_names(&listed)
        });
        let mut target_columns =
            self.bind_declared_target_columns(&listed, &declared, rep.node_id, rep.span);
        let placement = match declared.is_empty() {
            false => InsertPlacement::Listed,
            true => InsertPlacement::ByPosition,
        };

        let source = self.lower_insert_source_parts(InsertSourceParts {
            source_kind: &rep.source_kind,
            values_span: rep.values_span,
            values_rows: &rep.values_rows,
            query: rep.query.as_deref(),
            execute: None,
            set_clause_span: rep.set_clause_span,
            set_assignments: &rep.set_assignments,
            values_node_id: rep.values_node_id,
            span: rep.span,
        })?;
        if declared.is_empty() && rep.columns_span.is_none() {
            if let Some((columns, _)) = self.catalogued_written_columns(
                &target,
                rep.target_node_id,
                rep.node_id,
                rep.span,
                source_width(&source),
            ) {
                target_columns = columns;
            }
        }
        if let (Some(name), Some(alias)) = (rep.target_table.as_ref(), rep.target_alias_span) {
            self.note_table_alias(name.span, alias);
        }
        self.name_dml_target(
            &target,
            written_as_one_name(rep.target_table.as_ref()),
            alias,
            rep.target_node_id,
            TargetSources::BesideTarget,
        );
        self.note_declared_of_target(&listed, &target_columns, rep.target_node_id);

        let (partitions, partition_values) = self.insert_partition(rep.partition.as_ref())?;
        Ok(RelPlan::Insert {
            target,
            target_call: None,
            target_node: rep.target_node_id,
            target_columns,
            unplaced_columns: Vec::new(),
            defaulted_columns: Vec::new(),
            target_read_columns: Vec::new(),
            source,
            on_conflict: None,
            overwrite: None,
            partitions,
            partition_values,
            replace_into: true,
            placement,
            overriding: None,
            with_schema_evolution: false,
            top: None,
            returning: None,
            returned_merges: Vec::new(),
            output: None,
            target_hints: Default::default(),
            node_id: rep.node_id,
            span: rep.span,
            hints: Vec::new(),
        })
    }

    /// Lower `ON CONFLICT …`, and give the columns a `DO UPDATE` writes,
    /// by name. Each writes the row of the target `target_node`.
    pub(super) fn lower_on_conflict(
        &mut self,
        oc: &AstOnConflict,
        target_node: crate::ast::NodeId,
    ) -> Result<(OnConflict, Vec<(IdentKey, ColumnId)>), LowerError> {
        use crate::ast::{AstConflictAction, AstConflictTarget, AstConflictTargetItemKind};
        let target = match oc.target.as_ref() {
            None => ConflictTarget::Unspecified,
            Some(AstConflictTarget::Constraint(name)) => ConflictTarget::Constraint(
                IdentKey::new_as(name, crate::dialect::NameKind::Relation),
            ),
            Some(AstConflictTarget::Columns { items, .. }) => {
                let any_expr = items
                    .iter()
                    .any(|i| matches!(i.kind, AstConflictTargetItemKind::Expression(_)));
                if any_expr {
                    let mut exprs = Vec::with_capacity(items.len());
                    for it in items {
                        let e = match &it.kind {
                            AstConflictTargetItemKind::Expression(e) => {
                                self.lower_expr_no_aggs(e, None)?
                            }
                            AstConflictTargetItemKind::Column(name) => ScalarExpr::Column {
                                column: self
                                    .alloc_synthetic(it.span, ColumnName::Written(name.clone())),
                                span: it.span,
                            },
                        };
                        exprs.push(e);
                    }
                    ConflictTarget::Expressions(exprs)
                } else {
                    let mut cols = Vec::with_capacity(items.len());
                    for it in items {
                        if let AstConflictTargetItemKind::Column(name) = &it.kind {
                            cols.push(
                                self.alloc_synthetic(it.span, ColumnName::Written(name.clone())),
                            );
                        }
                    }
                    ConflictTarget::Columns(cols)
                }
            }
        };
        let where_clause = match oc.target.as_ref() {
            Some(AstConflictTarget::Columns {
                where_predicate: Some(w),
                ..
            }) => Some(self.lower_expr_no_aggs(w, None)?),
            Some(
                AstConflictTarget::Columns {
                    where_predicate: None,
                    ..
                }
                | AstConflictTarget::Constraint(_),
            )
            | None => None,
        };
        let mut written_columns = Vec::new();
        let action = match &oc.action {
            AstConflictAction::DoNothing(_) => ConflictAction::DoNothing,
            AstConflictAction::DoUpdate {
                set_items,
                where_clause: w,
                ..
            } => {
                let mut assignments = Vec::with_capacity(set_items.len());
                let where_clause =
                    self.with_proposed_row(|ctx| -> Result<Option<ScalarExpr>, LowerError> {
                        for a in set_items {
                            // Each column a row assignment names takes its
                            // position of the value.
                            let mut columns = Vec::new();
                            let mut parts = Vec::new();
                            for reference in assignment_targets(&a.column) {
                                if assigns_a_variable(reference) {
                                    continue;
                                }
                                parts.push(ctx.written_part(a, reference));
                                // A column reference is named by its name:
                                // `t.c` writes `c`.
                                let span = assigned_name(reference);
                                let written =
                                    slice_span(ctx.source, span).unwrap_or("").to_string();
                                let id = ctx.alloc_synthetic(
                                    a.value.span(),
                                    ColumnName::Written(written.clone()),
                                );
                                let name = IdentKey::new_as(&written, NameKind::Column);
                                ctx.note_written_by_name(target_node, id, name.clone());
                                ctx.note_written_of_target(target_node, id, name.clone());
                                written_columns.push((name, id));
                                columns.push(id);
                            }
                            ctx.push_no_agg_frame();
                            ctx.push_no_window_frame();
                            let value = ctx.lower_assigned_value(&a.value, columns.len());
                            ctx.pop_no_window_frame();
                            ctx.pop_no_agg_frame();
                            let variables = ctx.assigned_variables(a);
                            assignments.push(Assignment {
                                written_node: target_node,
                                columns,
                                parts,
                                value: value?,
                                variables,
                            });
                        }
                        match w.as_deref() {
                            Some(w) => Ok(Some(ctx.lower_expr_no_aggs(w, None)?)),
                            None => Ok(None),
                        }
                    })?;
                ConflictAction::DoUpdate {
                    assignments,
                    where_clause,
                }
            }
        };
        let on_conflict = OnConflict {
            target,
            action,
            where_clause,
            span: oc.span,
        };
        Ok((on_conflict, written_columns))
    }

    /// Lower a `RETURNING` list whose statement writes `written`, by
    /// name: an item reads the written column where the statement writes
    /// it and the target's otherwise; of two entries for one name the
    /// first is read. A query nested in an item resolves names in its
    /// own block as any correlated subquery does, and reads a written
    /// column where it would read the target's. A star says what it
    /// ranges over and has no column of its own. The returned rows have
    /// `versions`, which `old` and `new` name. `statement` is the node
    /// of the statement the list is of.
    pub(super) fn lower_returning(
        &mut self,
        r: &AstReturning,
        statement: crate::ast::NodeId,
        written: Vec<(IdentKey, ColumnId)>,
        versions: RowVersions,
    ) -> Result<Returning, LowerError> {
        let aliases = r.with_aliases.as_ref();
        let named = |alias: Option<&crate::ast::AstIdentifier>, default: &str| {
            alias
                .and_then(|alias| slice_span(self.source, alias.span))
                .map_or_else(
                    || IdentKey::new_as(default, crate::dialect::NameKind::TableAlias),
                    |s| IdentKey::new_as(s, crate::dialect::NameKind::TableAlias),
                )
        };
        let names = VersionNames {
            stored: named(aliases.and_then(|a| a.old.as_ref()), "old"),
            written: named(aliases.and_then(|a| a.new.as_ref()), "new"),
        };
        self.lower_returned_items(&r.items, r.span, names, statement, written, versions)
    }

    /// [`Self::lower_returning`] of the items `items` of a list at `span`,
    /// whose versions of the row `names` name: `old` and `new` (or the names
    /// `WITH` gives) for PostgreSQL's `RETURNING`, `deleted` and `inserted`
    /// for T-SQL's `OUTPUT`.
    pub(super) fn lower_returned_items(
        &mut self,
        returned: &[crate::ast::AstReturningItem],
        span: Span,
        names: VersionNames,
        statement: crate::ast::NodeId,
        written: Vec<(IdentKey, ColumnId)>,
        versions: RowVersions,
    ) -> Result<Returning, LowerError> {
        let mut items = Vec::with_capacity(returned.len());
        let mut qualifiers: BTreeMap<usize, Option<Span>> = BTreeMap::new();
        let saved_written = std::mem::replace(&mut self.returned_written, written);
        let saved_hidden = std::mem::take(&mut self.returned_hidden);
        let saved_frames =
            std::mem::replace(&mut self.returned_frames, self.outer_alias_frames.len());
        let saved_returning = std::mem::replace(&mut self.in_returning, true);
        let saved_versions = std::mem::replace(&mut self.returned_versions, versions);
        let saved_names = std::mem::replace(&mut self.returned_version_names, names);
        // The list returns the target's rows.
        let saved_target = std::mem::replace(&mut self.clause.target, TargetRow::Returned);
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let result = (|| -> Result<(), LowerError> {
            for it in returned {
                if let Some(star) = it.expr.as_star() {
                    let modifiers = ReturnedStarModifiers {
                        exclude: self.lower_star_exclude(star.exclude),
                        replace: self.lower_star_replace(star.replace)?,
                        rename: self.lower_star_rename(star.rename),
                    };
                    let (range, qualifier, value) = match star.of {
                        AstStarOf::Sources => (ReturnedStarRange::Statement, None, None),
                        AstStarOf::Named(source) => {
                            let range = self.returned_star_range(source.span);
                            (range, Some(source.span), None)
                        }
                        AstStarOf::Value(value) => {
                            let value = self.lower_expr(value, None)?;
                            (ReturnedStarRange::Unresolved, None, Some(value))
                        }
                    };
                    // The value whose fields it gives is read, and is none of
                    // its columns.
                    let read = usize::from(value.is_some());
                    items.extend(value.map(|expr| ReturningItem::Expr {
                        expr,
                        alias: None,
                        output: None,
                    }));
                    let mut star = self
                        .returned_star_items(range, qualifier, star.span, modifiers, &mut items);
                    star.unplaced += read;
                    qualifiers.insert(items.len(), qualifier);
                    items.push(ReturningItem::Star(star));
                    continue;
                }
                let expr = self.lower_expr(&it.expr, None)?;
                let alias = it.alias.as_ref().map(|a| self.column_at(a.ident.span));
                // The alias, else what names a select item.
                let (display, named_by_text) = match alias.clone() {
                    Some(name) => (ColumnName::Folded(name), None),
                    None => {
                        let dialect = crate::ir::normalize::dialect_in_force();
                        let name = item_name(&it.expr, self.source, dialect.as_ref());
                        (self.unaliased_name(&name), name.text_at())
                    }
                };
                let output = self.alloc_synthetic(it.expr.span(), display);
                if let Some(span) = named_by_text {
                    self.allocator.name_text_at(output, span);
                }
                let output = Some(output);
                items.push(ReturningItem::Expr {
                    expr,
                    alias,
                    output,
                });
            }
            Ok(())
        })();
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        let written = std::mem::replace(&mut self.returned_written, saved_written);
        self.returned_hidden = saved_hidden;
        self.returned_frames = saved_frames;
        self.in_returning = saved_returning;
        self.returned_versions = saved_versions;
        self.returned_version_names = saved_names;
        self.clause.target = saved_target;
        result?;
        // A name read through a star is read against the statement's
        // row when demands are resolved.
        if !qualifiers.is_empty() {
            if let Some(target) = self.block_dml_target_ref() {
                let kept = ReturnedRow {
                    target: target.clone(),
                    written,
                    versions,
                    proposed: None,
                    merging: None,
                    qualifiers,
                };
                self.returned_rows.insert(statement, kept);
            }
        }
        Ok(Returning { items, span })
    }

    /// What the star qualified by the text at `qualifier` ranges over in
    /// the `RETURNING` list being lowered: a version of the returned
    /// row, the row itself through the target's name or alias, or a
    /// source of the statement.
    pub(super) fn returned_star_range(&self, qualifier: Span) -> ReturnedStarRange {
        match self.returned_row_version(slice_span(self.source, qualifier).unwrap_or("")) {
            Some((_, RowVersion::Stored, _)) => return ReturnedStarRange::Stored,
            Some((_, RowVersion::Written, _)) => return ReturnedStarRange::Written,
            None => {}
        }
        let Some(key) = self.qualifier_key(qualifier) else {
            return ReturnedStarRange::Unresolved;
        };
        let target = self.block_dml_target();
        match self.qualified_source(&key) {
            Some((0, node)) if Some(node) == target => ReturnedStarRange::Row,
            Some((0, node)) => ReturnedStarRange::Source(node),
            Some((_, _)) | None => ReturnedStarRange::Unresolved,
        }
    }

    /// The identifier key of the last segment of the qualifier written
    /// at `qualifier`.
    pub(super) fn qualifier_key(&self, qualifier: Span) -> Option<IdentKey> {
        let raw = slice_span(self.source, qualifier)?;
        split_object_ref(raw)
            .last()
            .map(|part| IdentKey::new_as(part, crate::dialect::NameKind::TableAlias))
    }

    /// The star at `span` of the `RETURNING` list being lowered, written
    /// with `qualifier` and `modifiers`, and its items, appended to
    /// `items`: the columns of the sources in `range`, listed, modified,
    /// placed and marked as a projection's star's are. A column of the
    /// returned row reads what an explicit item of its name reads. A
    /// `REPLACE` of a name the star lists no column for is an item with
    /// no column, counted among the star's unplaced ones.
    pub(super) fn returned_star_items(
        &mut self,
        range: ReturnedStarRange,
        qualifier: Option<Span>,
        span: Span,
        modifiers: ReturnedStarModifiers,
        items: &mut Vec<ReturningItem>,
    ) -> ReturnedStar {
        let target = self.block_dml_target();
        let (sources, version): (Vec<crate::ast::NodeId>, RowVersion) = match range {
            ReturnedStarRange::Statement => {
                let others = self.from_source_order.iter().copied();
                let others = others.filter(|source| Some(*source) != target);
                (
                    target.into_iter().chain(others).collect(),
                    self.returned_version(),
                )
            }
            ReturnedStarRange::Row => (target.into_iter().collect(), self.returned_version()),
            ReturnedStarRange::Stored => (target.into_iter().collect(), RowVersion::Stored),
            ReturnedStarRange::Written => (target.into_iter().collect(), RowVersion::Written),
            ReturnedStarRange::Source(node) => (vec![node], self.returned_version()),
            ReturnedStarRange::Unresolved => (Vec::new(), self.returned_version()),
        };
        let key = qualifier.and_then(|q| self.qualifier_key(q));
        let rows = match target {
            Some(target) => StarRows::Returned {
                target,
                version,
                qualifier: qualifier.and_then(|q| slice_span(self.source, q)),
            },
            None => StarRows::Sources,
        };
        let ReturnedStarModifiers {
            exclude,
            mut replace,
            rename,
        } = modifiers;
        let mut enumerated = Vec::new();
        let mut itemized = Vec::new();
        let mut star_listed = Vec::new();
        let listing = StarListing {
            exclude: &exclude,
            replace: &mut replace,
            rename: &rename,
            ilike: None,
            enumerated: &mut enumerated,
            itemized: &mut itemized,
            listed: &mut star_listed,
        };
        let statement = self.current_stmt_node;
        let (columns, places, merges) =
            self.star_columns(listing, &sources, key.as_ref(), rows, statement, span);
        let leaves_out =
            sources.is_empty() || sources.iter().any(|source| !enumerated.contains(source));
        let StarMarks {
            complete,
            unordered,
            mut unplaced,
        } = star_marks(merges, leaves_out, columns.len(), places);
        let listed: BTreeSet<ColumnId> = columns.iter().map(|column| column.output).collect();
        items.extend(columns.into_iter().map(|column| ReturningItem::Expr {
            expr: column.expr,
            alias: column.alias,
            output: Some(column.output),
        }));
        // An entry an item took the expression of reads that item. Any
        // other replaces no column the star lists: its expression is an
        // item that defines none.
        let mut replaced = Vec::with_capacity(replace.len());
        for entry in replace {
            let held = matches!(
                &entry.expr,
                ScalarExpr::Column { column, .. } if listed.contains(column)
            );
            if !held {
                items.push(ReturningItem::Expr {
                    expr: entry.expr,
                    alias: Some(entry.column.clone()),
                    output: None,
                });
                unplaced += 1;
            }
            replaced.push(entry.column);
        }
        ReturnedStar {
            range,
            exclude,
            replaced,
            rename,
            complete,
            unordered,
            unplaced,
            listed: star_listed,
            span,
        }
    }

    /// The version a bare name in the `RETURNING` list being lowered
    /// reads of the returned row: the one the statement leaves, where it
    /// leaves one, else the stored one.
    pub(super) fn returned_version(&self) -> RowVersion {
        match self.returned_versions.written {
            true => RowVersion::Written,
            false => RowVersion::Stored,
        }
    }

    /// Lower `UPDATE t [SET …] [FROM …] [WHERE …] [RETURNING …]`.
    pub(super) fn lower_update(&mut self, upd: &AstUpdate) -> Result<RelPlan, LowerError> {
        if let Some(with) = upd.with_clause.as_ref() {
            return self.lower_dml_with_ctes(with, upd.span, upd.node_id, |ctx| {
                ctx.lower_update_body(upd)
            });
        }
        self.lower_update_body(upd)
    }

    pub(super) fn lower_update_body(&mut self, upd: &AstUpdate) -> Result<RelPlan, LowerError> {
        let Some(target_tr) = upd.target_table.as_deref() else {
            return Err(LowerError::invalid(
                upd.span,
                InvalidInputKind::Dml(DmlShapeCategory::UpdateWithoutTarget),
            ));
        };
        // Where several tables are listed before `SET` the target has an
        // id of its own, and its reference is a source under its own.
        let target_node = upd.target_node_id.unwrap_or(target_tr.node_id);
        // The reference the target is read as: the first listed table, or
        // the FROM item the target names by its alias.
        let target_ref = match upd.target_node_id {
            Some(_) => listed_target(target_tr, &upd.additional_targets),
            None => self
                .item_aliased_as(target_tr, upd.from.iter().map(|tr| tr.as_ref()))
                .map_or(target_tr, |(item, _)| item),
        };
        if let (Some(name), Some(alias)) = (target_ref.source.named(), target_ref.alias.as_ref()) {
            self.note_table_alias(name.span, alias.span);
        }
        let alias = target_ref
            .alias
            .as_ref()
            .map(|a| self.ident_at(a.span, crate::dialect::NameKind::TableAlias));
        // The alias of a derived table names it until the table its
        // query reads is known.
        let mut target = self.lower_table_ref(target_ref).unwrap_or_else(|| {
            TableRef::new(
                alias
                    .as_ref()
                    .map_or_else(String::new, |a| a.as_str().to_string()),
            )
        });
        let target_call = self.dml_target_call(target_ref)?;
        if let Some(remote) = target_call
            .as_ref()
            .and_then(|call| crate::ir::dynamic_sql::remote_query_table(call, self.source))
        {
            target = remote;
        }
        if let Some(name) = read_name(target_ref) {
            if let Some(why) = uncatalogued_name(name.name_kind, false) {
                self.uncatalogued_sources.insert(target_node, why);
            }
            self.note_session_table(name);
        }
        // Tables listed before `SET` (MySQL) are the statement's own
        // sources, one of them the target's row, in every dialect.
        let sources = match upd.target_node_id {
            Some(_) => TargetSources::MayNameTarget,
            None => self.write_target_sources(),
        };
        self.name_dml_target(
            &target,
            written_as_one_name(read_name(target_tr)),
            alias,
            target_node,
            sources,
        );
        let through_cte = upd.target_node_id.is_none()
            && std::ptr::eq(target_ref, target_tr)
            && self.names_cte_written_through(target_tr);

        // The tables listed before `SET`, where there are several, then
        // the FROM clause: each table ref + joins, left-folded as Cross
        // joins (same shape as SELECT's comma-FROM). The target's
        // reference is the target's row; no other item holds one. A CTE
        // the target writes through, where there is no FROM clause, is
        // read as the one FROM item, under the name's node.
        let listed = upd.target_node_id.map(|_| {
            let others = upd.additional_targets.iter().map(|tr| tr.as_ref());
            std::iter::once(target_tr).chain(others)
        });
        let several = listed.is_some();
        let cte_item = (through_cte && upd.from.is_empty()).then(|| cte_target_item(target_tr));
        let from_items = upd.from.iter().map(|tr| tr.as_ref());
        let from = self.lower_dml_from_list(
            listed
                .into_iter()
                .flatten()
                .chain(cte_item.as_ref())
                .chain(from_items),
        )?;
        let target_row = self.target_row_source();
        if let Some(table) =
            self.table_written_through(from.as_deref(), target_row, through_cte, target_tr)
        {
            self.retarget_dml(target_node, &table);
            target = table;
        } else if let Some(read) = target_row.and_then(|row| self.scan_table_refs.get(&row)) {
            // The target is the table of the FROM item that is its row.
            let table = table_of_named_item(&target, read);
            self.retarget_dml(target_node, &table);
            target = table;
        }

        // SET assignments: each column → ColumnId, value → its position of
        // the one value. A value reads the target's row.
        let mut assignments: Vec<Assignment> = Vec::with_capacity(upd.set_assignments.len());
        let mut written: Vec<(IdentKey, ColumnId)> = Vec::with_capacity(upd.set_assignments.len());
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let set_result =
            self.with_target_row(TargetRow::AfterSources, |ctx| -> Result<(), LowerError> {
                // Where several tables are listed, which of them an
                // assignment writes is what holds its column.
                let target_row = several.then(|| ctx.target_row_source()).flatten();
                for a in &upd.set_assignments {
                    let mut columns = Vec::new();
                    let mut parts = Vec::new();
                    let mut written_node = None;
                    // The columns named, where several tables are listed:
                    // each is of the source the assignment writes.
                    let mut named = Vec::new();
                    for reference in assignment_targets(&a.column) {
                        if assigns_a_variable(reference) {
                            continue;
                        }
                        parts.push(ctx.written_part(a, reference));
                        let (name, id) = ctx.bind_assignment_column(reference, a.span)?;
                        if several {
                            let holder = ctx.written_source(reference, target_row)?;
                            written_node.get_or_insert(holder.unwrap_or(target_node));
                            if assigns_a_column(reference) {
                                named.push((id, name.clone()));
                            }
                        } else {
                            ctx.note_target_written(reference, id, name.clone(), target_node);
                        }
                        written.push((name, id));
                        columns.push(id);
                    }
                    let written_node = written_node.unwrap_or(target_node);
                    for (id, name) in named {
                        ctx.note_written_by_name(written_node, id, name);
                    }
                    let value = ctx.lower_assigned_value(&a.value, columns.len())?;
                    let variables = ctx.assigned_variables(a);
                    assignments.push(Assignment {
                        written_node,
                        columns,
                        parts,
                        value,
                        variables,
                    });
                }
                Ok(())
            });
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        set_result?;

        let predicate = match (upd.where_clause.as_deref(), upd.current_of) {
            (Some(w), _) => {
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let p =
                    self.with_target_row(TargetRow::AfterSources, |ctx| ctx.lower_expr(w, None));
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                Some(p?)
            }
            // `WHERE CURRENT OF cursor`: the row the cursor is on.
            (None, Some(current_of)) => Some(ScalarExpr::Opaque {
                span: current_of.span,
                reason: crate::ir::scalar::OpaqueScalarReason::CursorPosition,
            }),
            (None, None) => None,
        };

        let top = self.lower_write_cap(
            upd.top.as_ref(),
            upd.order_by.as_deref(),
            upd.limit.as_deref(),
            upd.limit_keyword_span,
        )?;

        let returning = match upd.returning.as_ref() {
            Some(r) => {
                let versions = RowVersions {
                    stored: true,
                    written: true,
                };
                Some(self.lower_returning(r, upd.node_id, written.clone(), versions)?)
            }
            None => None,
        };
        let output = upd
            .output
            .as_ref()
            .map(|o| {
                let versions = RowVersions {
                    stored: true,
                    written: true,
                };
                self.lower_output_clause(o, upd.node_id, written, versions)
            })
            .transpose()?;
        // The target's hints, where its reference is no FROM item.
        let target_hints = match upd.target_node_id {
            None => Box::new(self.lower_target_hints(target_tr)),
            Some(_) => Box::default(),
        };

        Ok(RelPlan::Update {
            target,
            target_call,
            target_node,
            target_read_columns: Vec::new(),
            partitions: target_partitions(target_tr),
            only: target_tr.only_span,
            assignments,
            from,
            target_row,
            predicate,
            current_of: upd.current_of.map(current_of),
            top,
            returning,
            output,
            node_id: upd.node_id,
            span: upd.span,
            hints: Vec::new(),
            target_hints,
        })
    }

    /// Lower `DELETE FROM t [USING …] [WHERE …] [RETURNING …]`.
    pub(super) fn lower_delete(&mut self, del: &AstDelete) -> Result<RelPlan, LowerError> {
        if let Some(with) = del.with_clause.as_ref() {
            return self.lower_dml_with_ctes(with, del.span, del.node_id, |ctx| {
                ctx.lower_delete_body(del)
            });
        }
        self.lower_delete_body(del)
    }

    pub(super) fn lower_delete_body(&mut self, del: &AstDelete) -> Result<RelPlan, LowerError> {
        let target_tr = match del.target_table.as_deref() {
            Some(tr) => tr,
            None => {
                return Err(LowerError::invalid(
                    del.span,
                    InvalidInputKind::Dml(DmlShapeCategory::DeleteWithoutTarget),
                ));
            }
        };
        // The target as written before `FROM` (MySQL `DELETE t1 FROM …`,
        // T-SQL `DELETE alias FROM …`) has its own id; otherwise the
        // target is the table reference after `FROM`.
        let target_node = del.targets.first().map_or(target_tr.node_id, |t| t.node_id);
        // The FROM list a target written before `FROM` is named among: the
        // first item, MySQL's comma items and a further FROM / USING list.
        let listed = || {
            std::iter::once(target_tr)
                .chain(del.from_rest.iter().map(|tr| tr.as_ref()))
                .chain(del.using.iter().map(|tr| tr.as_ref()))
        };
        // The reference the target is read as: the FROM item a target
        // written before `FROM` names, else that target, a table beside
        // the list. Where none is written before `FROM`, the item of a
        // further FROM / `USING` list the reference after `FROM` names
        // (T-SQL `DELETE FROM o FROM t o …`), else that reference.
        let target_ref = match del.targets.first() {
            Some(written) => self
                .item_named_by(written, listed())
                .map_or(written.as_ref(), |(item, _)| item),
            None => self
                .item_named_by(target_tr, del.using.iter().map(|tr| tr.as_ref()))
                .map_or(target_tr, |(item, _)| item),
        };
        if let Some(name) = read_name(target_ref) {
            if let Some(why) = uncatalogued_name(name.name_kind, false) {
                self.uncatalogued_sources.insert(target_node, why);
            }
            self.note_session_table(name);
        }
        if let (Some(name), Some(alias)) = (target_ref.source.named(), target_ref.alias.as_ref()) {
            self.note_table_alias(name.span, alias.span);
        }
        let alias = target_ref
            .alias
            .as_ref()
            .map(|a| self.ident_at(a.span, crate::dialect::NameKind::TableAlias));
        // A target written before `FROM` that names a derived table
        // (`DELETE x FROM (SELECT …) x`) is written through it; its alias
        // names it until the table its query reads is known, as it names a
        // target that reads no table by name.
        let derived_target =
            target_ref.source.subquery().is_some() && target_node != target_ref.node_id;
        // The target as written: before `FROM`, else the reference after it.
        let written_ref = del
            .targets
            .first()
            .map_or(target_tr, |written| written.as_ref());
        let read = self.lower_table_ref(target_ref).filter(|_| !derived_target);
        let mut target = match read {
            None => TableRef::new(
                alias
                    .as_ref()
                    .map_or_else(String::new, |a| a.as_str().to_string()),
            ),
            Some(read) => {
                let written = (!std::ptr::eq(target_ref, written_ref))
                    .then(|| self.lower_table_ref(written_ref))
                    .flatten();
                match written {
                    Some(written) => table_of_named_item(&written, &read),
                    None => read,
                }
            }
        };
        let target_call = self.dml_target_call(target_ref)?;
        if let Some(remote) = target_call
            .as_ref()
            .and_then(|call| crate::ir::dynamic_sql::remote_query_table(call, self.source))
        {
            target = remote;
        }
        self.name_dml_target(
            &target,
            written_as_one_name(read_name(written_ref)),
            alias,
            target_node,
            self.write_target_sources(),
        );
        let through_cte = self.names_cte_written_through(target_ref);
        // A query the target is written through is a FROM item, its row:
        // the reference itself where the target has an id of its own, else
        // the reference under its name's node.
        let query_item = (std::ptr::eq(target_ref, target_tr)
            && target_tr.joins.is_empty()
            && (derived_target || through_cte))
            .then(|| {
                if target_node == target_tr.node_id {
                    cte_target_item(target_tr)
                } else {
                    target_tr.clone()
                }
            });
        // The first FROM item is a source of its own unless the target,
        // read as that item alone, stands for it. Where no target is
        // written before `FROM`, that item is the target as written.
        let first_is_source = !target_tr.joins.is_empty()
            || (!del.targets.is_empty() && !std::ptr::eq(target_ref, target_tr));
        // T-SQL `DELETE alias FROM list-with-joins` puts the join
        // chain on `target_table.joins` (the parser at
        // `parser/sql_stmt.rs::parse_delete` calls
        // `parse_join_chain(&mut target_table)` after
        // `parse_table_factor`). PG-style `DELETE FROM t USING
        // others` puts the source list on `del.using`. Lower both
        // into the single `using: Option<Box<RelPlan>>` slot the
        // IR exposes — when both are populated they Cross-join into
        // one combined plan, mirroring `lower_dml_from_list`'s left
        // fold for comma-separated sources. Matters for IR-first
        // finding emission (table-hint, table-access) which folds
        // over the relplan tree to find joined Scan nodes.
        let target_with_joins = if first_is_source {
            Some(self.lower_table_ref_with_joins(
                target_tr,
                target_tr.node_id,
                false,
                ChainSide::FromItem,
            )?)
        } else if let Some(item) = &query_item {
            Some(self.lower_table_ref_with_joins(item, item.node_id, false, ChainSide::FromItem)?)
        } else {
            None
        };
        // MySQL's comma FROM list and PostgreSQL's USING list are sources
        // beside the target alike.
        let pg_using = self.lower_dml_from_list(
            del.from_rest
                .iter()
                .chain(del.using.iter())
                .map(|tr| tr.as_ref()),
        )?;
        let using = match (target_with_joins, pg_using) {
            (Some(a), Some(b)) => {
                let span = merge_spans(a.span(), b.span());
                let clause_span = b.span();
                let node_id = b.node_id();
                Some(Box::new(RelPlan::Join {
                    left: Box::new(a),
                    right: b,
                    kind: JoinKind::Cross,
                    on: None,
                    match_condition: None,
                    using: Vec::new(),
                    merges: JoinMerges::none(),
                    natural: false,
                    directed: false,
                    lateral: false,
                    origin: crate::ir::JoinOrigin::Comma,
                    node_id,
                    span,
                    clause_span,
                    hints: Vec::new(),
                    written: None,
                }))
            }
            (Some(a), None) => Some(Box::new(a)),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let target_row = self.target_row_source();
        if let Some(table) =
            self.table_written_through(using.as_deref(), target_row, through_cte, target_ref)
        {
            self.retarget_dml(target_node, &table);
            target = table;
        }
        // The sources further targets written before `FROM` name
        // (`DELETE t1, t2 FROM …`), each a source the list holds.
        let mut deleted_sources: Vec<crate::ast::NodeId> = Vec::new();
        for written in del.targets.iter().skip(1) {
            let Some((_, node)) = self.item_named_by(written, listed()) else {
                continue;
            };
            let held = using
                .as_deref()
                .is_some_and(|sources| sources.joined_source(node).is_some());
            if held && Some(node) != target_row && !deleted_sources.contains(&node) {
                deleted_sources.push(node);
            }
        }
        // The `WHERE` reads the target's row; a `USING` item reads none.
        let predicate = match (del.where_clause.as_deref(), del.current_of) {
            (Some(w), _) => {
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let p =
                    self.with_target_row(TargetRow::AfterSources, |ctx| ctx.lower_expr(w, None));
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                Some(p?)
            }
            // `WHERE CURRENT OF cursor`: the row the cursor is on.
            (None, Some(current_of)) => Some(ScalarExpr::Opaque {
                span: current_of.span,
                reason: crate::ir::scalar::OpaqueScalarReason::CursorPosition,
            }),
            (None, None) => None,
        };
        let top = self.lower_write_cap(
            del.top.as_ref(),
            del.order_by.as_deref(),
            del.limit.as_deref(),
            del.limit_keyword_span,
        )?;
        let returning = match del.returning.as_ref() {
            Some(r) => {
                // A deleted row has no version after the statement.
                let versions = RowVersions {
                    stored: true,
                    written: false,
                };
                Some(self.lower_returning(r, del.node_id, Vec::new(), versions)?)
            }
            None => None,
        };
        let output = del
            .output
            .as_ref()
            .map(|o| {
                let versions = RowVersions {
                    stored: true,
                    written: false,
                };
                self.lower_output_clause(o, del.node_id, Vec::new(), versions)
            })
            .transpose()?;
        // The target's hints, where its reference is no source of its own.
        let target_hints = match first_is_source {
            false => Box::new(self.lower_target_hints(target_tr)),
            true => Box::default(),
        };

        Ok(RelPlan::Delete {
            target,
            target_call,
            target_node,
            target_read_columns: Vec::new(),
            partitions: target_partitions(target_tr),
            only: target_tr.only_span,
            using,
            target_row,
            deleted_sources,
            predicate,
            current_of: del.current_of.map(current_of),
            top,
            returning,
            output,
            node_id: del.node_id,
            span: del.span,
            hints: Vec::new(),
            target_hints,
        })
    }

    /// Lower `MERGE INTO target USING source ON cond WHEN …`.
    pub(super) fn lower_merge(&mut self, mrg: &AstMerge) -> Result<RelPlan, LowerError> {
        if let Some(with) = mrg.with_clause.as_ref() {
            return self
                .lower_dml_with_ctes(with, mrg.span, mrg.node_id, |ctx| ctx.lower_merge_body(mrg));
        }
        self.lower_merge_body(mrg)
    }

    pub(super) fn lower_merge_body(&mut self, mrg: &AstMerge) -> Result<RelPlan, LowerError> {
        let target =
            self.lower_dml_target(mrg.target_table.as_ref(), mrg.target_node_id, mrg.span)?;

        // USING source: either a structured subquery or a direct table
        // reference. The parser stores them in separate fields so the
        // lowering never has to re-parse raw bytes. The table-ref
        // path routes through `lower_table_ref_with_joins` so a CTE
        // name in `USING <name>` resolves to a `CteRef` (not a `Scan`)
        // — preserving cross-scope boundary visibility for ON / WHEN
        // predicates — and incrementally populates `from_scope` so
        // those predicates' column refs bind to source-owned ColumnIds
        // (same as the JOIN-ON handling in
        // [`Self::lower_table_ref_with_joins`]).
        let source_plan = match mrg.using_subquery.as_deref() {
            Some(stmt) => {
                // A derived table under the USING alias, on the USING
                // clause's id; ON / WHEN predicates read its columns.
                // The subquery's own sources are no sources of the MERGE.
                let inner = self.lower_stmt_in_fresh_scope(stmt)?;
                let alias = mrg.using_alias_span.map(|s| self.relation_alias(s));
                let alias_columns = mrg
                    .using_alias_columns
                    .iter()
                    .map(|column| self.column_at(column.span))
                    .collect();
                let span = mrg.using_span.unwrap_or(mrg.span);
                let derived = self.derived_table_source(
                    inner,
                    alias,
                    alias_columns,
                    mrg.using_node_id,
                    mrg.using_node_id,
                    span,
                    DerivedOrigin::Written,
                );
                self.collect_scope_entries(&derived, None);
                derived
            }
            None => match mrg.using_table_ref.as_deref() {
                Some(tr) => {
                    self.lower_table_ref_with_joins(tr, tr.node_id, false, ChainSide::FromItem)?
                }
                None => {
                    return Err(LowerError::invalid(
                        mrg.span,
                        InvalidInputKind::Dml(DmlShapeCategory::MergeWithoutSource),
                    ));
                }
            },
        };
        if let (Some(name), Some(alias)) = (mrg.target_table.as_ref(), mrg.target_alias_span) {
            self.note_table_alias(name.span, alias);
        }
        let alias = mrg
            .target_alias_span
            .map(|s| self.ident_at(s, crate::dialect::NameKind::TableAlias));
        self.name_dml_target(
            &target,
            written_as_one_name(mrg.target_table.as_ref()),
            alias,
            mrg.target_node_id,
            TargetSources::BesideTarget,
        );
        let target = self.target_through_cte(target, mrg.target_table.as_ref(), mrg.target_node_id);

        // `ON` pairs a source row with a target row.
        let on = match mrg.on_condition.as_deref() {
            Some(e) => {
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let p =
                    self.with_target_row(TargetRow::AfterSources, |ctx| ctx.lower_expr(e, None));
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                p?
            }
            None => {
                return Err(LowerError::invalid(
                    mrg.span,
                    InvalidInputKind::Dml(DmlShapeCategory::MergeWithoutOn),
                ));
            }
        };

        // Each branch's writes are the columns it notes as written by name
        // of the target.
        let mut branches: Vec<MergeBranch> = Vec::with_capacity(mrg.clauses.len());
        let mut branch_writes: Vec<Vec<(IdentKey, ColumnId)>> =
            Vec::with_capacity(mrg.clauses.len());
        for clause in &mrg.clauses {
            let noted = |ctx: &Self| {
                ctx.written_by_name
                    .get(&mrg.target_node_id)
                    .map_or(0, Vec::len)
            };
            let before = noted(self);
            let lowered = self.lower_merge_clause(
                clause,
                mrg.node_id,
                mrg.target_node_id,
                &target,
                &source_plan,
            )?;
            let Some(branch) = lowered else {
                continue;
            };
            branches.push(branch);
            let writes = self
                .written_by_name
                .get(&mrg.target_node_id)
                .map_or(&[][..], |written| written.get(before..).unwrap_or(&[]))
                .iter()
                .map(|(column, name)| (name.clone(), *column))
                .collect();
            // A branch that does nothing returns no row.
            if branches.last().is_some_and(|branch| branch.action.acts()) {
                branch_writes.push(writes);
            }
        }

        // Under schema evolution a branch's write may add the column it
        // names: none is checked against the target's catalog columns.
        if mrg.with_schema_evolution_span.is_some() {
            self.target_written.remove(&mrg.target_node_id);
        }

        let merge_written: Vec<(IdentKey, ColumnId)> = self
            .written_by_name
            .get(&mrg.target_node_id)
            .map(|written| {
                written
                    .iter()
                    .map(|(column, name)| (name.clone(), *column))
                    .collect()
            })
            .unwrap_or_default();
        let output = mrg
            .output
            .as_ref()
            .map(|o| {
                let versions = RowVersions {
                    stored: true,
                    written: true,
                };
                self.lower_output_clause(o, mrg.node_id, merge_written, versions)
            })
            .transpose()?;
        let target_hints = Box::new(TargetHints {
            table: mrg
                .target_hints
                .as_deref()
                .map(|clause| self.lower_scan_table_hints(clause))
                .unwrap_or_default(),
            index: Vec::new(),
        });
        let (returning, returned_merges) = match mrg.returning.as_ref() {
            Some(r) => {
                // The list reads a name a branch writes through
                // `returned_column`, which merges what each branch leaves
                // under it.
                let mut written: Vec<(IdentKey, ColumnId)> = Vec::new();
                for (name, column) in branch_writes.iter().flatten() {
                    if !written.iter().any(|(listed, _)| listed == name) {
                        written.push((name.clone(), *column));
                    }
                }
                let merging = MergingRow {
                    node: mrg.node_id,
                    target: mrg.target_node_id,
                    branches: branch_writes,
                    merges: Vec::new(),
                };
                let saved = self.merging.replace(merging);
                let versions = RowVersions {
                    stored: true,
                    written: true,
                };
                let lowered = self.lower_returning(r, mrg.node_id, written, versions);
                let merging = std::mem::replace(&mut self.merging, saved);
                let lowered = lowered?;
                let merges = merging
                    .as_ref()
                    .map(|row| row.merges.iter().map(|(_, merge)| merge.clone()).collect())
                    .unwrap_or_default();
                // A name demanded through a star of the list is read
                // against what the branches write.
                if let Some(kept) = self.returned_rows.get_mut(&mrg.node_id) {
                    kept.merging = merging;
                }
                (Some(lowered), merges)
            }
            None => (None, Vec::new()),
        };

        Ok(RelPlan::Merge {
            target,
            target_node: mrg.target_node_id,
            target_read_columns: Vec::new(),
            only: mrg.only_span,
            top: mrg
                .top
                .as_ref()
                .map(|top| self.lower_dml_top(top))
                .transpose()?,
            source: Box::new(source_plan),
            on,
            branches,
            with_schema_evolution: mrg.with_schema_evolution_span.is_some(),
            remove_duplicates: mrg.remove_duplicates_span.is_some(),
            output,
            returning,
            returned_merges,
            node_id: mrg.node_id,
            span: mrg.span,
            hints: Vec::new(),
            target_hints,
        })
    }

    /// The branch of the MERGE clause `clause`; `None` where its action is
    /// not read.
    pub(super) fn lower_merge_clause(
        &mut self,
        clause: &crate::ast::AstMergeClause,
        merge_node: crate::ast::NodeId,
        target_node: crate::ast::NodeId,
        target: &TableRef,
        source: &RelPlan,
    ) -> Result<Option<MergeBranch>, LowerError> {
        // The rows an arm's condition and action read: a matched pair has
        // a source row and a target row, a source row no target row
        // matches has no target row, and a target row no source row
        // matches has no source row.
        let (kind, rows) = match clause.kind {
            AstMergeClauseKind::Matched => (
                MergeBranchKind::WhenMatched,
                ClauseScope {
                    sources: ClauseSources::Block,
                    target: TargetRow::AfterSources,
                },
            ),
            AstMergeClauseKind::NotMatched | AstMergeClauseKind::NotMatchedByTarget => (
                MergeBranchKind::WhenNotMatched,
                ClauseScope {
                    sources: ClauseSources::Block,
                    target: TargetRow::Absent,
                },
            ),
            AstMergeClauseKind::NotMatchedBySource => (
                MergeBranchKind::WhenNotMatchedBySource,
                ClauseScope {
                    sources: ClauseSources::NoSource,
                    target: TargetRow::AfterSources,
                },
            ),
        };
        let enclosing = std::mem::replace(&mut self.clause, rows);
        let lowered = self.lower_merge_arm(clause, merge_node, target_node, target, source);
        self.clause = enclosing;
        let (predicate, action) = lowered?;
        Ok(action.map(|action| MergeBranch {
            kind,
            predicate,
            action,
            span: clause.span,
        }))
    }

    /// The condition and the action of the MERGE arm `clause`, `None` where
    /// it is not read; the target is `target_node`.
    pub(super) fn lower_merge_arm(
        &mut self,
        clause: &crate::ast::AstMergeClause,
        merge_node: crate::ast::NodeId,
        target_node: crate::ast::NodeId,
        target: &TableRef,
        source: &RelPlan,
    ) -> Result<(Option<ScalarExpr>, Option<MergeAction>), LowerError> {
        let predicate = match clause.and_condition.as_deref() {
            Some(e) => {
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let p = self.lower_expr(e, None);
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                Some(p?)
            }
            None => None,
        };
        let action =
            self.lower_merge_action(&clause.action, merge_node, target_node, target, source)?;
        Ok((predicate, action))
    }

    /// The columns a MERGE action over every target column, at `span`,
    /// writes: one of the `Merge` node's own per column the catalog
    /// declares for `target`, each taking the column of `source` of its
    /// name where the source is known to have one, and each noted as
    /// written by name of the target `target_node`. A column taken from a
    /// scanned table is registered on the scan as a read of it. Empty
    /// where the catalog does not resolve the target.
    pub(super) fn merge_star_columns(
        &mut self,
        merge_node: crate::ast::NodeId,
        target_node: crate::ast::NodeId,
        target: &TableRef,
        source: &RelPlan,
        span: Span,
        except: &[Span],
    ) -> Vec<MergeStarColumn> {
        let declared = self.catalog_col_names_for_table(target);
        if declared.is_empty() {
            return Vec::new();
        }
        let excepted: Vec<IdentKey> = except
            .iter()
            .filter_map(|name| slice_span(self.source, *name))
            .map(|name| IdentKey::new_as(name, NameKind::Column))
            .collect();
        let source_columns = self.named_source_columns(source);
        declared
            .iter()
            .map(|name| IdentKey::new_as(name, NameKind::Column))
            .filter(|key| !excepted.contains(key))
            .map(|key| {
                let taken = match &source_columns {
                    NamedSourceColumns::Table(node, names) => names
                        .get(&key)
                        .map(|declared| self.alloc_table_col(*node, declared, span)),
                    NamedSourceColumns::Listed(columns) => columns.get(&key).copied(),
                    NamedSourceColumns::Unknown => None,
                };
                let written = self.alloc_computed_col(merge_node, span, key.clone());
                self.note_written_by_name(target_node, written, key);
                MergeStarColumn {
                    written,
                    source: taken,
                }
            })
            .collect()
    }

    /// What the MERGE source `source` says of its columns by name: the
    /// names the catalog declares for a scanned table; the columns a
    /// `Values`, or a `DerivedTable` or `CteRef` a star may enumerate,
    /// lists. Nothing for a table the catalog does not know, for a
    /// reference over an unexpanded star and for any other shape, whose
    /// listed columns are not all it has.
    pub(super) fn named_source_columns(&self, source: &RelPlan) -> NamedSourceColumns {
        match source {
            RelPlan::Scan { table, node_id, .. } => {
                let declared: BTreeMap<IdentKey, String> = self
                    .catalog_col_names_for_table(table)
                    .into_iter()
                    .map(|name| (IdentKey::new_as(&name, NameKind::Column), name))
                    .collect();
                if declared.is_empty() {
                    NamedSourceColumns::Unknown
                } else {
                    NamedSourceColumns::Table(*node_id, declared)
                }
            }
            RelPlan::DerivedTable {
                columns, node_id, ..
            }
            | RelPlan::CteRef {
                columns, node_id, ..
            } => match self.closed_source(*node_id) {
                Some(_) => NamedSourceColumns::Listed(self.columns_by_name(columns)),
                None => NamedSourceColumns::Unknown,
            },
            RelPlan::Values { columns, .. } => {
                NamedSourceColumns::Listed(self.columns_by_name(columns))
            }
            RelPlan::ModelRef { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Join { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::Insert { .. }
            | RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => NamedSourceColumns::Unknown,
        }
    }

    /// The named columns among `columns`, by name; the first of a name.
    pub(super) fn columns_by_name(&self, columns: &[ColumnId]) -> BTreeMap<IdentKey, ColumnId> {
        let mut by_name = BTreeMap::new();
        for id in columns {
            let Some(binding) = self.allocator.bindings().get(*id) else {
                continue;
            };
            if !binding.display_name.is_empty() {
                by_name.entry(binding.display_name.key()).or_insert(*id);
            }
        }
        by_name
    }

    pub(super) fn lower_merge_action(
        &mut self,
        action: &AstMergeActionKind,
        merge_node: crate::ast::NodeId,
        target_node: crate::ast::NodeId,
        target: &TableRef,
        source: &RelPlan,
    ) -> Result<Option<MergeAction>, LowerError> {
        match action {
            AstMergeActionKind::Unread(_) => Ok(None),
            AstMergeActionKind::Delete { .. } => Ok(Some(MergeAction::Delete)),
            AstMergeActionKind::DoNothing { .. } => Ok(Some(MergeAction::DoNothing)),
            AstMergeActionKind::UpdateSet { assignments, .. } => {
                let mut out: Vec<Assignment> = Vec::with_capacity(assignments.len());
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let result = (|| -> Result<(), LowerError> {
                    for a in assignments {
                        let mut columns = Vec::new();
                        let mut parts = Vec::new();
                        for reference in assignment_targets(&a.column) {
                            if assigns_a_variable(reference) {
                                continue;
                            }
                            parts.push(self.written_part(a, reference));
                            let (name, id) = self.bind_assignment_column(reference, a.span)?;
                            self.note_target_written(reference, id, name, target_node);
                            columns.push(id);
                        }
                        let value = self.lower_assigned_value(&a.value, columns.len())?;
                        let variables = self.assigned_variables(a);
                        out.push(Assignment {
                            written_node: target_node,
                            columns,
                            parts,
                            value,
                            variables,
                        });
                    }
                    Ok(())
                })();
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                result?;
                Ok(Some(MergeAction::Update { assignments: out }))
            }
            AstMergeActionKind::UpdateSetStar {
                update_span,
                except,
            } => Ok(Some(MergeAction::UpdateSetStar {
                columns: self.merge_star_columns(
                    merge_node,
                    target_node,
                    target,
                    source,
                    *update_span,
                    except,
                ),
                except: except.clone(),
            })),
            AstMergeActionKind::UpdateAllByName { update_span, .. } => {
                Ok(Some(MergeAction::UpdateAllByName {
                    columns: self.merge_star_columns(
                        merge_node,
                        target_node,
                        target,
                        source,
                        *update_span,
                        &[],
                    ),
                }))
            }
            AstMergeActionKind::InsertStar {
                insert_span,
                except,
            } => Ok(Some(MergeAction::InsertStar {
                columns: self.merge_star_columns(
                    merge_node,
                    target_node,
                    target,
                    source,
                    *insert_span,
                    except,
                ),
                except: except.clone(),
            })),
            // The source row, in order, into the columns listed: the value
            // of each is the source's column at its place, up to the first
            // place where that is not known. With no list, into the
            // target's columns in order: the row's values not enumerated.
            AstMergeActionKind::InsertRow {
                insert_span,
                columns,
            } => {
                let target_columns = self.bind_merge_insert_columns(columns, target_node)?;
                let row = source.positional_columns();
                let values = (0..target_columns.len())
                    .map_while(|at| row.at(at).column())
                    .map(|column| ScalarExpr::Column {
                        column,
                        span: *insert_span,
                    })
                    .collect();
                Ok(Some(MergeAction::Insert {
                    target_columns,
                    values,
                    from: crate::ir::plan::MergeInsertFrom::SourceRow,
                    overriding: None,
                }))
            }
            // Every column its default: no value of the source is written.
            AstMergeActionKind::InsertDefaultValues { .. } => Ok(Some(MergeAction::Insert {
                target_columns: Vec::new(),
                values: Vec::new(),
                from: crate::ir::plan::MergeInsertFrom::Defaults,
                overriding: None,
            })),
            AstMergeActionKind::InsertAllByName { insert_span, .. } => {
                Ok(Some(MergeAction::InsertAllByName {
                    columns: self.merge_star_columns(
                        merge_node,
                        target_node,
                        target,
                        source,
                        *insert_span,
                        &[],
                    ),
                }))
            }
            AstMergeActionKind::InsertValues {
                columns,
                values,
                overriding_span,
                ..
            } => {
                let target_columns = self.bind_merge_insert_columns(columns, target_node)?;
                let mut vals: Vec<ScalarExpr> = Vec::with_capacity(values.len());
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let result = (|| -> Result<(), LowerError> {
                    for v in values {
                        vals.push(self.lower_written_value(v)?);
                    }
                    Ok(())
                })();
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                result?;
                Ok(Some(MergeAction::Insert {
                    target_columns,
                    values: vals,
                    from: crate::ir::plan::MergeInsertFrom::Values,
                    overriding: overriding_span
                        .and_then(|span| slice_span(self.source, span))
                        .and_then(parse_overriding_value),
                }))
            }
        }
    }

    /// The target's columns a `MERGE`'s `INSERT (columns)` lists.
    fn bind_merge_insert_columns(
        &mut self,
        columns: &[AstExpr],
        target_node: crate::ast::NodeId,
    ) -> Result<Vec<ColumnId>, LowerError> {
        let mut target_columns = Vec::with_capacity(columns.len());
        for column in columns {
            let (name, id) = self.bind_assignment_column(column, column.span())?;
            if self.names_target_column(column, target_node) {
                self.note_written_of_target(target_node, id, name.clone());
            }
            if assigns_a_column(column) {
                self.note_written_by_name(target_node, id, name);
            }
            target_columns.push(id);
        }
        Ok(target_columns)
    }

    /// Lower Oracle / Snowflake `INSERT ALL | FIRST` multi-table insert.
    pub(super) fn lower_multi_insert(
        &mut self,
        mi: &AstMultiInsert,
    ) -> Result<RelPlan, LowerError> {
        let source_plan = match mi.subquery.as_deref() {
            // The source's names are its own, as an INSERT's source's are.
            Some(q) => self.lower_stmt_in_fresh_scope(q)?,
            None => {
                return Err(LowerError::invalid(
                    mi.span,
                    InvalidInputKind::Dml(DmlShapeCategory::MultiInsertWithoutSource),
                ));
            }
        };
        let mode = match mi.mode {
            AstMultiInsertMode::UnconditionalAll => MultiInsertMode::UnconditionalAll,
            AstMultiInsertMode::ConditionalFirst => MultiInsertMode::ConditionalFirst,
            AstMultiInsertMode::ConditionalAll => MultiInsertMode::ConditionalAll,
        };
        let mut unconditional_clauses: Vec<MultiInsertTarget> =
            Vec::with_capacity(mi.into_clauses.len());
        for c in &mi.into_clauses {
            unconditional_clauses.push(self.lower_multi_insert_target(c, &source_plan)?);
        }
        let mut when_clauses: Vec<MultiInsertWhen> = Vec::with_capacity(mi.when_clauses.len());
        for w in &mi.when_clauses {
            when_clauses.push(self.lower_multi_insert_when(w, &source_plan)?);
        }
        let mut else_clauses: Vec<MultiInsertTarget> =
            Vec::with_capacity(mi.else_into_clauses.len());
        for c in &mi.else_into_clauses {
            else_clauses.push(self.lower_multi_insert_target(c, &source_plan)?);
        }
        Ok(RelPlan::MultiInsert {
            mode,
            overwrite: mi
                .overwrite_span
                .map(|_| crate::ir::plan::OverwriteScope::Table),
            unconditional_clauses,
            when_clauses,
            else_clauses,
            source: Box::new(source_plan),
            node_id: mi.node_id,
            span: mi.span,
            hints: Vec::new(),
        })
    }

    pub(super) fn lower_multi_insert_target(
        &mut self,
        c: &AstMultiInsertIntoClause,
        source: &RelPlan,
    ) -> Result<MultiInsertTarget, LowerError> {
        let target = self.lower_dml_target(c.target_table.as_ref(), c.node_id, c.into_span)?;
        let listed = self.declared_insert_columns(&c.columns, c.columns_span, None);
        let stmt_span = c.target_table.as_ref().map_or(c.into_span, |t| t.span);
        let (declared, mut target_columns) =
            self.in_column_list_of(&target, None, c.node_id, |ctx| {
                let declared = ctx.declared_column_names(&listed);
                let columns =
                    ctx.bind_declared_target_columns(&listed, &declared, c.node_id, stmt_span);
                ctx.note_declared_of_target(&listed, &columns, c.node_id);
                (declared, columns)
            });
        let values = self.lower_multi_insert_rows(&c.values_rows, source)?;
        if declared.is_empty() && c.columns_span.is_none() {
            // An `INTO` writes its `VALUES` row, else the source's row.
            let width = match values.first() {
                Some(row) => SourceWidth::Known(row.len()),
                None => positional_width(source),
            };
            if let Some((columns, _)) =
                self.catalogued_written_columns(&target, c.node_id, c.node_id, stmt_span, width)
            {
                target_columns = columns;
            }
        }
        Ok(MultiInsertTarget {
            target,
            target_node: c.node_id,
            target_columns,
            placement: match c.columns_span {
                Some(_) => InsertPlacement::Listed,
                None => InsertPlacement::ByPosition,
            },
            target_read_columns: Vec::new(),
            values,
            span: c.into_span,
        })
    }

    /// The rows a multi-table `INTO` writes, each value lowered where a
    /// name reads the column of that name `source` outputs.
    pub(super) fn lower_multi_insert_rows(
        &mut self,
        rows: &[Vec<AstExpr>],
        source: &RelPlan,
    ) -> Result<Vec<Vec<ScalarExpr>>, LowerError> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        self.over_source_row(source, |ctx| {
            rows.iter()
                .map(|row| {
                    row.iter()
                        .map(|value| ctx.lower_written_value(value))
                        .collect::<Result<Vec<_>, _>>()
                })
                .collect()
        })
    }

    /// What `lower` reads of a multi-table `INSERT`'s clause: a name is the
    /// column of that name `source`, the insert's query, outputs.
    fn over_source_row<T>(
        &mut self,
        source: &RelPlan,
        lower: impl FnOnce(&mut Self) -> Result<T, LowerError>,
    ) -> Result<T, LowerError> {
        let saved_from_scope_len = self.from_scope.len();
        let listed: Vec<ColumnId> = source.positional_columns().columns().collect();
        self.append_scope_columns(&listed, None, None);
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let lowered = lower(self);
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        self.from_scope.truncate(saved_from_scope_len);
        lowered
    }

    pub(super) fn lower_multi_insert_when(
        &mut self,
        w: &AstMultiInsertWhenClause,
        source: &RelPlan,
    ) -> Result<MultiInsertWhen, LowerError> {
        let condition = self.over_source_row(source, |ctx| ctx.lower_expr(&w.condition, None))?;
        let mut targets: Vec<MultiInsertTarget> = Vec::with_capacity(w.into_clauses.len());
        for c in &w.into_clauses {
            targets.push(self.lower_multi_insert_target(c, source)?);
        }
        let span = merge_spans(w.when_span, w.then_span);
        Ok(MultiInsertWhen {
            condition,
            targets,
            span,
        })
    }
}
