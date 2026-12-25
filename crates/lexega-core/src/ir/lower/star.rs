// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Stars: `*` and `t.*`, their modifiers, and the columns each expands to.

use super::*;
use crate::ast::AstExpr;
use crate::context::node_metadata::IdentKey;
use crate::ir::column::{ColumnId, ColumnName, WrittenColumn};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    CteBinding, CteBody, ProjectExpr, ProjectItem, ProjectStar, RelPlan, Returning, ReturningItem,
    SlotColumn, StarExclude, StarPathPart, StarQualifier, StarRename, StarReplace,
};
use crate::ir::scalar::{ScalarExpr, ScopeId};
use crate::ir::schema::{ColumnPositions, Position, Unplaced};
use crate::ir::slice_span;
use crate::lexer::Span;
use std::collections::BTreeSet;

/// What a body's rows come from, under the operators that pass every
/// column of it.
pub(super) struct BodyRoot<'p> {
    /// The outputs of each `Window` above `node`, outermost first.
    pub(super) window_outputs: Vec<&'p [ColumnId]>,
    pub(super) node: BodyRootNode<'p>,
}

pub(super) enum BodyRootNode<'p> {
    /// The body's root projection.
    Projection {
        node_id: crate::ast::NodeId,
        items: &'p [ProjectItem],
        input: &'p RelPlan,
    },
    /// A set operation, with its branches.
    SetOp(&'p [Box<RelPlan>]),
    /// An `INSERT`, `UPDATE` or `DELETE` with a `RETURNING` list: the
    /// list, the statement's node, and the sources it reads beside its
    /// target.
    Returned {
        returning: &'p Returning,
        statement: crate::ast::NodeId,
        sources: Option<&'p RelPlan>,
    },
    Other,
}

/// The root of `body`: its root projection or set operation, or the
/// statement whose `RETURNING` list its rows are, reached through
/// `Sort`, `Limit`, `Filter`, `TableSample`, `Window` and `WithScope`.
pub(super) fn body_root(body: &RelPlan) -> BodyRoot<'_> {
    let mut window_outputs: Vec<&[ColumnId]> = Vec::new();
    let mut cursor = body;
    let node = loop {
        match cursor {
            RelPlan::Sort { input, .. }
            | RelPlan::Limit { input, .. }
            | RelPlan::Filter { input, .. }
            | RelPlan::TableSample { input, .. } => cursor = input.as_ref(),
            RelPlan::Window {
                input,
                window_outputs: outputs,
                ..
            } => {
                window_outputs.push(outputs);
                cursor = input.as_ref();
            }
            RelPlan::WithScope { body, .. } => cursor = body.as_ref(),
            RelPlan::Project {
                items,
                input,
                node_id,
                ..
            } => {
                break BodyRootNode::Projection {
                    node_id: *node_id,
                    items,
                    input,
                };
            }
            RelPlan::SetOp { inputs, .. } => break BodyRootNode::SetOp(inputs),
            RelPlan::Insert {
                returning, node_id, ..
            } => break returned_root(returning, *node_id, None),
            RelPlan::Update {
                returning,
                node_id,
                from: sources,
                ..
            }
            | RelPlan::Delete {
                returning,
                node_id,
                using: sources,
                ..
            } => break returned_root(returning, *node_id, sources.as_deref()),
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Join { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::Explain { .. }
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
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => break BodyRootNode::Other,
        }
    };
    BodyRoot {
        window_outputs,
        node,
    }
}

/// The root a statement with the node `statement` is, by its
/// `RETURNING` list.
pub(super) fn returned_root<'p>(
    returning: &'p Option<Returning>,
    statement: crate::ast::NodeId,
    sources: Option<&'p RelPlan>,
) -> BodyRootNode<'p> {
    match returning {
        Some(returning) => BodyRootNode::Returned {
            returning,
            statement,
            sources,
        },
        None => BodyRootNode::Other,
    }
}

/// What a star says of the items made for it.
pub(super) struct StarMarks {
    /// They are every column it yields.
    pub(super) complete: bool,
    /// How many of a complete star's are at positions the plan does not
    /// know.
    pub(super) unordered: usize,
    /// How many of an incomplete star's are at positions the plan does
    /// not know.
    pub(super) unplaced: usize,
}

/// How many of the items made for a star lead them at positions the plan
/// knows.
#[derive(Default)]
pub(super) struct StarPlaces {
    /// Where the star does not list every column of its sources.
    placed: usize,
    /// Where it does.
    whole: usize,
}

/// What a star says of the `own` items made for it, `places` of which
/// lead them at positions the plan knows. `merges` is what the plan knows
/// of the columns the joins among the star's sources merge, `leaves_out`
/// that the star ranges over a source it did not enumerate.
pub(super) fn star_marks(
    merges: Merges,
    leaves_out: bool,
    own: usize,
    places: StarPlaces,
) -> StarMarks {
    let complete = !leaves_out
        && match merges {
            Merges::Ordered | Merges::Unordered => true,
            Merges::Unknown => false,
        };
    match complete {
        true => StarMarks {
            complete,
            unordered: own.saturating_sub(places.whole),
            unplaced: 0,
        },
        false => StarMarks {
            complete,
            unordered: 0,
            unplaced: own.saturating_sub(places.placed),
        },
    }
}

/// What each explicit slot of a reference to a body with these
/// `positions` that lists `listed` is in the body: one slot per position,
/// up to the larger of `named` and the columns the body places, then one
/// per column the body lists without placing, unless `named` names a
/// position for every column the body has. A position whose column the
/// body does not know is `Unknown`, and one it does not have `Absent`.
pub(super) fn listed_slots(
    positions: &ColumnPositions,
    listed: Vec<ColumnId>,
    named: usize,
) -> Vec<SlotColumn> {
    let placed: BTreeSet<ColumnId> = positions.known.iter().copied().collect();
    let covered = positions.count().is_some_and(|count| named >= count);
    (0..named.max(positions.known.len()))
        .map(|position| slot_at(positions, position))
        .chain(
            listed
                .into_iter()
                .filter(|column| !covered && !placed.contains(column))
                .map(SlotColumn::Column),
        )
        .collect()
}

/// What a column `demand` makes of a reference is in its body, paired
/// with `paired`: a name with no column is none of a body that `lists`
/// every column, and one a body that may hold more is not known; a
/// position with no column is not known.
pub(super) fn demanded_slot(paired: Option<ColumnId>, demand: &Demand, lists: bool) -> SlotColumn {
    match (paired, demand) {
        (Some(column), Demand::Name(_) | Demand::Position { .. }) => SlotColumn::Column(column),
        (None, Demand::Name(_)) if lists => SlotColumn::Absent,
        (None, Demand::Name(_) | Demand::Position { .. }) => SlotColumn::Unknown,
    }
}

/// What the slot at `position` of a binding over a body with these
/// `positions` is in the body.
pub(super) fn slot_at(positions: &ColumnPositions, position: usize) -> SlotColumn {
    match positions.at(position) {
        Position::Column(column) => SlotColumn::Column(column),
        Position::Unknown => SlotColumn::Unknown,
        Position::Absent | Position::Null => SlotColumn::Absent,
    }
}

/// Whether the root of `body` lists its columns item by item: a
/// projection or a `RETURNING` list with no star, or a set operation of
/// such branches. A star takes its columns' order from its sources or
/// from the catalog, so a body with one, complete or not, has no order
/// the statement's text fixes.
pub(super) fn body_is_itemized(body: &RelPlan) -> bool {
    match body_root(body).node {
        BodyRootNode::Projection { items, .. } => items.iter().all(|item| match item {
            ProjectItem::Expr(_) => true,
            ProjectItem::Star(_) => false,
        }),
        BodyRootNode::SetOp(branches) => branches.iter().all(|branch| body_is_itemized(branch)),
        BodyRootNode::Returned { returning, .. } => returning.items.iter().all(|item| match item {
            ReturningItem::Expr { .. } => true,
            ReturningItem::Star(_) => false,
        }),
        BodyRootNode::Other => false,
    }
}

/// Whether `binding` has a slot for every column of its body, so that a
/// reference to it has no column but the ones the reference lists: its
/// body lists every column it has, and a recursive binding names each
/// column its anchor lists.
pub(super) fn binding_lists_every_column(binding: &CteBinding) -> bool {
    match &binding.body {
        CteBody::NonRecursive(body) => body.positional_columns().lists_every_column(),
        CteBody::Recursive { anchor, .. } => anchor
            .positional_columns()
            .count()
            .is_some_and(|count| count <= binding.output_columns.len()),
    }
}

/// Whether the body of `binding`, or the anchor of a recursive one, lists
/// every column it has without placing them all.
pub(super) fn binding_leaves_columns_unplaced(binding: &CteBinding) -> bool {
    let body = match &binding.body {
        CteBody::NonRecursive(body) => body,
        CteBody::Recursive { anchor, .. } => anchor,
    };
    matches!(body.positional_columns().rest, Unplaced::Listed(_))
}

/// The name under which a star with these modifiers exposes `name` on
/// its sources, with the span to read it at: `name` itself, the
/// renamed-from column when a `RENAME` produces `name`, and nothing when
/// `EXCLUDE`, a `RENAME` away from `name`, a `REPLACE` of it (`replaced`)
/// or an `ILIKE` pattern hides it.
pub(super) fn star_exposes(
    exclude: &[StarExclude],
    rename: &[StarRename],
    replaced: bool,
    ilike: Option<&str>,
    name: &IdentKey,
    span: Span,
) -> Option<(IdentKey, Span)> {
    if exclude.iter().any(|e| e.name == *name) {
        return None;
    }
    if let Some(rename) = rename.iter().find(|r| r.to == *name) {
        return Some((rename.from.clone(), rename.from_span));
    }
    if rename.iter().any(|r| r.from == *name) {
        return None;
    }
    if replaced {
        return None;
    }
    if let Some(pattern) = ilike {
        if !sql_ilike_matches(pattern, name.as_str()) {
            return None;
        }
    }
    Some((name.clone(), span))
}

// ────────────────────────────────────────────────────────────────────────
// Stale-column-ref rebind
// ────────────────────────────────────────────────────────────────────────
//
// Some operators consume input column IDs and emit fresh output IDs
// (Aggregate's grouping keys are the canonical case: `GROUP BY x`
// produces a fresh ColumnId for the grouping output and the original
// `x` ColumnId is no longer in the operator's output schema).
// Lowering does not always rebind references to the consumed IDs in
// expressions of *parent* operators — e.g., a `SELECT x FROM ... GROUP
// BY x` Project's item carries `expr: Column(input_x_id)` and
// `output: groupkey_output_id`, leaving the Project's expression
// referencing a column that does not exist in its input's
// `output_schema()`, so a reader that follows a reference to the
// column it names loses the chain at every renaming operator.
//
// `rebind_stale_column_refs` is a post-lowering pass that walks the
// plan bottom-up. Each operator returns the rename map it exposes to
// its parent (`consumed_input → fresh_output`). At each operator, the
// child's accumulated map is applied to the operator's own scalar
// fields, then combined with this operator's own renames (only
// Aggregate adds renames today) and propagated upward.
//
// The pass is closed-enum exhaustive on `RelPlan` and on
// `ScalarExpr` (via the `ScalarExprMutator` trait). Multi-input
// operators (`Join`, `SetOp`) keep their children's maps separate;
// scope boundaries (`SetOp`, `DerivedTable`, `WithScope`, scalar
// subqueries) consume the inner map and expose nothing upward —
// fresh outer IDs at the boundary make pre-rename refs from outside
// invalid by construction.

impl<'src> LowerCtx<'src> {
    /// Lower a top-level `SELECT *` projection (the `AstProjectionKind::Star`
    /// case).
    pub(super) fn lower_top_star(
        &mut self,
        star: &crate::ast::AstStarProjection,
    ) -> Result<ProjectStar, LowerError> {
        let qualifier = match &star.qualifier {
            None => StarQualifier::Unqualified,
            Some(obj) => StarQualifier::Named(self.star_qualifier_path(obj)),
        };
        Ok(ProjectStar {
            qualifier,
            exclude: self.lower_star_exclude(star.exclude.as_deref()),
            replace: self.lower_star_replace(star.replace.as_deref())?,
            rename: self.lower_star_rename(star.rename.as_deref()),
            ilike: self.lower_star_ilike(star.ilike.as_ref()),
            top_level_pure: true,
            enumerated: Vec::new(),
            itemized: Vec::new(),
            complete: false,
            unordered: 0,
            unplaced: 0,
            produced: 0,
            listed: Vec::new(),
            span: star.star_span,
        })
    }

    /// Detect and lower a star appearing inline in a mixed projection
    /// list (`SELECT a, t.*, b`). Returns `Ok(None)` when the item is
    /// not a star; `Ok(Some(..))` when it is; `Err(..)` when a nested
    /// REPLACE expression fails to lower.
    pub(super) fn lower_inline_star(
        &mut self,
        expr: &AstExpr,
        item_span: Span,
        aliases: Option<&AliasMap>,
    ) -> Result<Option<ProjectStar>, LowerError> {
        match expr {
            AstExpr::UnqualifiedStar {
                exclude,
                replace,
                rename,
                ..
            } => Ok(Some(ProjectStar {
                qualifier: StarQualifier::Unqualified,
                exclude: self.lower_star_exclude(exclude.as_deref()),
                replace: self.lower_star_replace(replace.as_deref())?,
                rename: self.lower_star_rename(rename.as_deref()),
                ilike: None,
                top_level_pure: false,
                enumerated: Vec::new(),
                itemized: Vec::new(),
                complete: false,
                unordered: 0,
                unplaced: 0,
                produced: 0,
                listed: Vec::new(),
                span: item_span,
            })),
            AstExpr::QualifiedStar {
                qualifier,
                exclude,
                replace,
                rename,
                ..
            } => Ok(Some(ProjectStar {
                qualifier: StarQualifier::Named(self.star_qualifier_path(qualifier)),
                exclude: self.lower_star_exclude(exclude.as_deref()),
                replace: self.lower_star_replace(replace.as_deref())?,
                rename: self.lower_star_rename(rename.as_deref()),
                ilike: None,
                top_level_pure: false,
                enumerated: Vec::new(),
                itemized: Vec::new(),
                complete: false,
                unordered: 0,
                unplaced: 0,
                produced: 0,
                listed: Vec::new(),
                span: item_span,
            })),
            AstExpr::QualifiedStarFromExpr { base, .. } => {
                // `expr.*` — struct / object unpacking. Lower the
                // base expression so nested scalar subqueries /
                // correlated refs still propagate through the
                // visitor.
                let lowered = self.lower_expr(base, aliases)?;
                Ok(Some(ProjectStar {
                    qualifier: StarQualifier::FromExpr(Box::new(lowered)),
                    exclude: Vec::new(),
                    replace: Vec::new(),
                    rename: Vec::new(),
                    ilike: None,
                    top_level_pure: false,
                    enumerated: Vec::new(),
                    itemized: Vec::new(),
                    complete: false,
                    unordered: 0,
                    unplaced: 0,
                    produced: 0,
                    listed: Vec::new(),
                    span: item_span,
                }))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn star_qualifier_path(&self, obj: &crate::ast::AstObjectRef) -> Vec<StarPathPart> {
        // Walk the object span via the source slice and map each
        // dot-separated chunk to its (start, end) offsets so each
        // `StarPathPart` carries the source span its identifier
        // occupied. `slice_span` returns text starting at `obj.span.start`,
        // so the cumulative chunk offset within `raw` plus
        // `obj.span.start` reconstructs the absolute span.
        let raw = slice_span(self.source, obj.span).unwrap_or("");
        let base = obj.span.start;
        let parts = split_object_ref(raw);
        let mut cursor: usize = 0;
        let mut out = Vec::with_capacity(parts.len());
        for part in parts {
            // Locate `part` within `raw` starting at `cursor`. The
            // splitter preserves the part text exactly as written so
            // a forward find will always land it (and never crosses
            // a previously consumed prefix).
            let rel_start = match raw[cursor..].find(&part) {
                Some(i) => cursor + i,
                None => {
                    // Defensive: if the splitter and `find` ever
                    // disagree, fall back to a zero-width span at
                    // the cursor rather than panicking. This keeps
                    // structure intact; projection will still find a
                    // valid (empty) slice.
                    cursor
                }
            };
            let rel_end = rel_start + part.len();
            cursor = rel_end;
            let name = IdentKey::new_as(&part, crate::dialect::NameKind::TableAlias);
            out.push(StarPathPart {
                name,
                span: Span {
                    start: base + rel_start as u32,
                    end: base + rel_end as u32,
                },
            });
        }
        out
    }

    pub(super) fn lower_star_exclude(
        &self,
        exclude: Option<&crate::ast::AstExclude>,
    ) -> Vec<StarExclude> {
        let Some(ex) = exclude else {
            return Vec::new();
        };
        ex.columns
            .iter()
            .map(|c| StarExclude {
                name: self.column_at(c.name.span),
                span: c.name.span,
            })
            .collect()
    }

    pub(super) fn lower_star_replace(
        &mut self,
        replace: Option<&crate::ast::AstReplace>,
    ) -> Result<Vec<StarReplace>, LowerError> {
        let Some(rp) = replace else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(rp.items.len());
        for it in &rp.items {
            let expr = self.lower_expr(&it.expr, None)?;
            out.push(StarReplace {
                column: self.column_at(it.column.name.span),
                expr,
                span: it.column.name.span,
            });
        }
        Ok(out)
    }

    pub(super) fn lower_star_rename(
        &self,
        rename: Option<&crate::ast::AstRename>,
    ) -> Vec<StarRename> {
        let Some(rn) = rename else {
            return Vec::new();
        };
        rn.items
            .iter()
            .map(|it| StarRename {
                from: self.column_at(it.column.name.span),
                to: self.column_at(it.alias.span),
                from_span: it.column.name.span,
                to_span: it.alias.span,
            })
            .collect()
    }

    pub(super) fn lower_star_ilike(
        &self,
        ilike: Option<&crate::ast::AstIlikeFilter>,
    ) -> Option<String> {
        let f = ilike?;
        let raw = slice_span(self.source, f.pattern_span).unwrap_or("");
        Some(crate::ir::span_extract::literal_value_or_text(raw))
    }

    /// The row `star` stands for where a value goes, read at `span`: each
    /// column it lists, or the expression a `REPLACE` gives for one. `None`
    /// where it names no source.
    pub(super) fn row_of_star(&mut self, star: ProjectStar, span: Span) -> Option<ScalarExpr> {
        let (depth, qualifier, sources) = match star.qualifier {
            StarQualifier::FromExpr(base) => {
                return Some(ScalarExpr::Row {
                    elements: vec![*base],
                    span,
                })
            }
            StarQualifier::Unqualified => (0, None, self.from_source_order.clone()),
            StarQualifier::Named(path) => {
                let name = path.last()?.name.clone();
                let (depth, source) = self.qualified_source(&name)?;
                (depth, Some(name), vec![source])
            }
            StarQualifier::Source(source) => (0, None, vec![source]),
        };
        let mut elements = self.columns_read(depth, &sources, qualifier.as_ref(), span, |name| {
            !star.exclude.iter().any(|excluded| excluded.name == *name)
                && !star.replace.iter().any(|replaced| replaced.column == *name)
        });
        elements.extend(star.replace.into_iter().map(|replaced| replaced.expr));
        (!sources.is_empty()).then_some(ScalarExpr::Row { elements, span })
    }

    /// The row of the FROM item `name` names, read at `span` as a value,
    /// where the dialect reads a FROM item's name so.
    pub(super) fn row_named(&mut self, name: &IdentKey, span: Span) -> Option<ScalarExpr> {
        if !crate::ir::normalize::dialect_in_force().relation_name_is_its_row() {
            return None;
        }
        let (depth, source) = self.qualified_source(name)?;
        Some(ScalarExpr::Row {
            elements: self.columns_read(depth, &[source], Some(name), span, |_| true),
            span,
        })
    }

    /// Every column of `sources`, FROM items of the block `depth` subquery
    /// boundaries out, that `keeps` keeps, each read at `span`: those a star
    /// lists, `qualifier` its qualifier, then, of each source that may have
    /// others, those together.
    fn columns_read(
        &mut self,
        depth: u32,
        sources: &[crate::ast::NodeId],
        qualifier: Option<&IdentKey>,
        span: Span,
        keeps: impl Fn(&IdentKey) -> bool,
    ) -> Vec<ScalarExpr> {
        let candidates = match depth {
            0 => self.star_candidates(sources, qualifier).0,
            _ => {
                let frame = usize::try_from(depth)
                    .ok()
                    .and_then(|depth| self.outer_from_scope_frames.len().checked_sub(depth))
                    .and_then(|at| self.outer_from_scope_frames.get(at));
                let entries = frame.into_iter().flat_map(|frame| frame.iter());
                self.source_columns(
                    sources,
                    entries.filter(|entry| entry.source_alias.as_ref() == qualifier),
                )
            }
        };
        let listing: BTreeSet<crate::ast::NodeId> = candidates
            .iter()
            .filter_map(|column| column.source)
            .collect();
        let mut read = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if candidate.hidden || !keeps(&candidate.name) {
                continue;
            }
            read.push(match candidate.column {
                StarColumn::Listed(column) => column,
                StarColumn::Declared { table, name } => self.alloc_source_col(table, &name, span),
            });
        }
        for source in sources {
            if listing.contains(source) {
                continue;
            }
            read.push(match self.reference_nodes.contains(source) {
                true => self.alloc_unattributed(None, WrittenColumn::Others, span, false),
                false => self.table_col(*source, WrittenColumn::Others, span),
            });
        }
        read.into_iter()
            .map(|column| match depth {
                0 => ScalarExpr::Column { column, span },
                _ => ScalarExpr::OuterRef {
                    scope: ScopeId(depth),
                    column,
                    span,
                },
            })
            .collect()
    }

    /// Whether `star` covers a source of the current block it did not
    /// enumerate: the source its qualifier names, or any source for an
    /// unqualified star. A qualifier that names no source of the block
    /// and `expr.*` always do.
    pub(super) fn star_leaves_out_a_source(&self, star: &ProjectStar) -> bool {
        match &star.qualifier {
            StarQualifier::Unqualified => self
                .from_source_order
                .iter()
                .any(|source| !star.enumerated.contains(source)),
            StarQualifier::Named(path) => {
                let named = path
                    .last()
                    .and_then(|part| self.from_aliases.get(&part.name));
                match named {
                    Some(source) => !star.enumerated.contains(source),
                    None => true,
                }
            }
            StarQualifier::FromExpr(_) => true,
            StarQualifier::Source(source) => !star.enumerated.contains(source),
        }
    }

    /// Whether the root of the body `plan` holds a star that is not
    /// complete: its root projection's, or that of any branch of a set
    /// operation, as one such branch is enough for a name read through
    /// the body to be a column the plan does not list. Or a star of its
    /// root `RETURNING` list that is not complete.
    pub(super) fn body_root_is_open(&self, plan: &RelPlan) -> bool {
        match body_root(plan).node {
            BodyRootNode::Projection { node_id, .. } => {
                self.unexpanded_star_blocks.contains(&node_id)
            }
            BodyRootNode::SetOp(branches) => {
                branches.iter().any(|branch| self.body_root_is_open(branch))
            }
            BodyRootNode::Returned { returning, .. } => {
                returning.items.iter().any(|item| match item {
                    ReturningItem::Star(star) => !star.complete,
                    ReturningItem::Expr { .. } => false,
                })
            }
            BodyRootNode::Other => false,
        }
    }

    /// Enumerate a `ProjectStar` into concrete `ProjectItem::Expr`
    /// items using [`LowerCtx::from_scope`] when the star's source
    /// columns are resolvable without a catalog (CTE refs, derived
    /// tables, named scan aliases whose `columns` field is populated).
    ///
    /// Each emitted `Expr` carries a fresh `ColumnOrigin::Computed`
    /// output bound to `ScalarExpr::Column { column: <src>, .. }`, so
    /// the existing per-scalar lineage walk maps each star output back
    /// to its FROM-side origin without Star-specific logic.
    ///
    /// The original `ProjectStar` item is always preserved at the end
    /// of the returned vec: star-projection sidecars, strict-mode
    /// assertions, and `ProjectItem::Star` scalar-subquery walks
    /// (REPLACE / `expr.*`) remain visible. A `REPLACE` expression is
    /// held once: by the item it replaces when one is emitted, with the
    /// star's entry reading that item's output. When expansion is not
    /// resolvable (`expr.*`, unknown qualifier alias, empty FROM scope)
    /// only the Star item is returned, so catalog-dependent analyses
    /// still see the star. The star says whether the items are every
    /// column it yields, and how many of them are at positions the plan
    /// does not know.
    pub(super) fn expand_star_items(
        &mut self,
        star: ProjectStar,
        producing_node: crate::ast::NodeId,
        item_span: Span,
    ) -> Vec<ProjectItem> {
        let (mut items, places, merges) = self.star_items(star, producing_node, item_span);
        let own = items.len().saturating_sub(1);
        if let Some(ProjectItem::Star(star)) = items.last_mut() {
            let leaves_out = self.star_leaves_out_a_source(star);
            let marks = star_marks(merges, leaves_out, own, places);
            (star.complete, star.unordered, star.unplaced) =
                (marks.complete, marks.unordered, marks.unplaced);
            star.produced = own;
        }
        items
    }

    /// The registered column `candidate` reads, if any is.
    pub(super) fn star_candidate_column(&self, candidate: &StarCandidate) -> Option<ColumnId> {
        match &candidate.column {
            StarColumn::Listed(column) => Some(*column),
            StarColumn::Declared { table, name } => self
                .columns
                .get_named(*table, &IdentKey::new_as(name, NameKind::Column)),
        }
    }

    /// Rearranges `candidates`, the columns of `sources` in FROM order,
    /// as a bare star lists them: the merged columns of each join before
    /// the columns of its sides, and the columns they stand for hidden.
    /// Returns what the plan knows of those merges: not which columns
    /// they are where a join merges columns it cannot name
    /// (`unknown_merges`), and not their order where it does not know a
    /// join's.
    pub(super) fn arrange_merged(
        &self,
        sources: &[crate::ast::NodeId],
        candidates: &mut Vec<StarCandidate>,
    ) -> Merges {
        let unknown = sources
            .iter()
            .any(|source| self.unknown_merges.contains(source));
        let mut ordered = true;
        if sources
            .iter()
            .any(|source| self.using_merges.contains_key(source))
        {
            let held: Vec<Option<ColumnId>> = candidates
                .iter()
                .map(|candidate| self.star_candidate_column(candidate))
                .collect();
            let mut arranged = Vec::with_capacity(candidates.len() + 1);
            // `sources[..merged]` have their joins' merged columns listed.
            let mut merged = 0;
            for (candidate, column) in std::mem::take(candidates).into_iter().zip(&held) {
                if let StarPlace::Of(item) = candidate.place {
                    if let Some(ahead) = sources[merged..].iter().position(|s| *s == item) {
                        for source in &sources[merged..=merged + ahead] {
                            ordered &= self.push_merged(*source, &mut arranged);
                        }
                        merged += ahead + 1;
                    }
                }
                let hidden = column.is_some_and(|column| self.merged_away.contains(&column));
                arranged.push(StarCandidate {
                    hidden,
                    ..candidate
                });
            }
            for source in &sources[merged..] {
                ordered &= self.push_merged(*source, &mut arranged);
            }
            *candidates = arranged;
        }
        if unknown {
            Merges::Unknown
        } else if ordered {
            Merges::Ordered
        } else {
            Merges::Unordered
        }
    }

    /// Appends to `out` the merged columns of the joins whose left side
    /// begins at `source`, the outermost join's first, each join's in the
    /// order a bare star lists them; a column an outer join merges again
    /// is left to that join. Returns whether the plan knows each join's
    /// order.
    pub(super) fn push_merged(
        &self,
        source: crate::ast::NodeId,
        out: &mut Vec<StarCandidate>,
    ) -> bool {
        let Some(joins) = self.using_merges.get(&source) else {
            return true;
        };
        let mut all_ordered = true;
        for merging in joins.iter().rev() {
            let ordered = merging.ordered;
            all_ordered &= ordered;
            for merged in &merging.columns {
                if self.merged_away.contains(merged) {
                    continue;
                }
                let Some(binding) = self.allocator.bindings().get(*merged) else {
                    continue;
                };
                out.push(StarCandidate {
                    column: StarColumn::Listed(*merged),
                    name: binding.display_name.key(),
                    display: binding.display_name.clone(),
                    source: None,
                    place: StarPlace::Merged {
                        before: source,
                        ordered,
                    },
                    wrapped: false,
                    hidden: false,
                    placed: false,
                    placed_whole: false,
                });
            }
        }
        all_ordered
    }

    /// Marks the leading `candidates`, a star's columns over `sources`
    /// in the star's order, whose position the plan knows: the columns
    /// of the leading sources that list every column, then the first
    /// columns of the next source as far as it places them. Nothing
    /// after a source that lists no column, the first source of a join
    /// whose merged columns the plan does not know, or a column of no
    /// recorded place is marked. `bare` says the star is unqualified.
    pub(super) fn place_star_columns(
        &self,
        sources: &[crate::ast::NodeId],
        bare: bool,
        candidates: &mut [StarCandidate],
    ) {
        let mut known = true;
        // As `known`, where the star lists every column of its sources.
        let mut whole = true;
        // `sources[..passed]` lie before the source being read.
        let mut passed = 0;
        let mut listing: BTreeSet<crate::ast::NodeId> = BTreeSet::new();
        // The source being read, and how many of its columns were seen.
        let mut reading: Option<(crate::ast::NodeId, usize)> = None;
        // The source a column it does not list was read of: no column
        // of a later source is placed.
        let mut open: Option<crate::ast::NodeId> = None;
        for candidate in candidates {
            let at = match candidate.place {
                StarPlace::Of(source) | StarPlace::Merged { before: source, .. } => source,
                StarPlace::Unrecorded => {
                    known = false;
                    whole = false;
                    continue;
                }
            };
            // Whether this column keeps the count going.
            let mut fits = true;
            match sources[passed..].iter().position(|source| *source == at) {
                Some(ahead) => {
                    fits &= sources[passed..passed + ahead]
                        .iter()
                        .all(|source| listing.contains(source));
                    passed += ahead;
                }
                None => fits = false,
            }
            fits &= !(bare && self.unknown_merges.contains(&at));
            let after_open = open
                .is_none_or(|source| matches!(candidate.place, StarPlace::Of(of) if of == source));
            match candidate.place {
                StarPlace::Merged { ordered, .. } => fits &= ordered,
                StarPlace::Of(source) => {
                    let seen = match reading {
                        Some((of, seen)) if of == source => seen,
                        Some(_) | None => 0,
                    };
                    reading = Some((source, seen + 1));
                    if candidate.source.is_some() {
                        listing.insert(source);
                        fits &= self.holds_in_its_order(source, seen, &candidate.column);
                    } else {
                        let next = self
                            .placed_columns
                            .get(&source)
                            .and_then(|placed| placed.get(seen));
                        // An alias's column list places its names, in order.
                        let named = self
                            .alias_column_names
                            .get(&source)
                            .is_some_and(|names| seen < names.len());
                        fits &= named
                            || matches!(
                                &candidate.column,
                                StarColumn::Listed(column) if next == Some(column)
                            );
                        open = Some(source);
                    }
                }
                StarPlace::Unrecorded => {}
            }
            known &= fits && after_open;
            whole &= fits;
            candidate.placed = known;
            candidate.placed_whole = whole;
        }
    }

    /// Whether `column`, the column at index `seen` of those a star lists
    /// of `source`, a source that lists every column, is at that place
    /// among the source's columns: a reference's, where its body places
    /// it; a table's, where the catalog, or the statement that made it,
    /// records the order of its columns.
    pub(super) fn holds_in_its_order(
        &self,
        source: crate::ast::NodeId,
        seen: usize,
        column: &StarColumn,
    ) -> bool {
        if self.unordered_references.contains(&source) {
            let placed = self.placed_columns.get(&source);
            return matches!(
                column,
                StarColumn::Listed(column) if placed.and_then(|placed| placed.get(seen)) == Some(column)
            );
        }
        self.records_column_order(source)
    }

    /// Whether the catalog, or the statement that made it, records the
    /// order of the columns of the table `node` reads, a scan or a DML
    /// target; true for any other source, and for a table it does not
    /// know.
    pub(super) fn records_column_order(&self, node: crate::ast::NodeId) -> bool {
        let target = || {
            let target = self.dml_targets.iter().rev().find(|t| t.node == node)?;
            Some(&target.table)
        };
        self.scan_table_refs
            .get(&node)
            .or_else(target)
            .and_then(|table_ref| self.catalogued_table(table_ref))
            .is_none_or(|table| table.columns_in_order)
    }

    /// The columns the plan knows of `sources`, FROM sources of the
    /// current block in FROM order, each source's in its own order:
    /// those `entries`, the block's scope entries in FROM order, list,
    /// and for a table that lists none the columns the catalog declares
    /// for it. A column of no source keeps its place among the entries.
    /// A listed column with no display name is left out: no name
    /// reaches it.
    pub(super) fn source_columns<'e>(
        &self,
        sources: &[crate::ast::NodeId],
        entries: impl Iterator<Item = &'e FromScopeEntry> + Clone,
    ) -> Vec<StarCandidate> {
        let listing: BTreeSet<crate::ast::NodeId> =
            entries.clone().filter_map(|entry| entry.item).collect();
        let mut out: Vec<StarCandidate> = Vec::new();
        // `sources[..passed]` have their declared columns pushed, or
        // list their own.
        let mut passed = 0;
        for entry in entries {
            let at = entry
                .item
                .and_then(|item| sources[passed..].iter().position(|source| *source == item));
            if let Some(ahead) = at {
                for source in &sources[passed..passed + ahead] {
                    self.push_declared_columns(*source, &listing, &mut out);
                }
                passed += ahead;
            }
            // The written name where the entry answers to it; else the name
            // an alias's column list gives the column.
            let display = match self.allocator.bindings().get(entry.column_id) {
                Some(binding) if !binding.display_name.is_empty() => {
                    match binding.display_name.key() == entry.column_name {
                        true => binding.display_name.clone(),
                        false => ColumnName::Folded(entry.column_name.clone()),
                    }
                }
                Some(_) | None => continue,
            };
            out.push(StarCandidate {
                column: StarColumn::Listed(entry.column_id),
                name: entry.column_name.clone(),
                display,
                source: entry.source,
                place: entry.item.map_or(StarPlace::Unrecorded, StarPlace::Of),
                wrapped: entry.wrapped,
                hidden: false,
                placed: false,
                placed_whole: false,
            });
        }
        for source in &sources[passed..] {
            self.push_declared_columns(*source, &listing, &mut out);
        }
        out
    }

    /// Appends to `out` the columns the export of the model a model
    /// reference `source` reads names, and those the catalog names for the
    /// table `source` reads, a scan or a DML target, in the catalog's order:
    /// every column of the table where the catalog lists them all
    /// ([`Self::listed_columns`]). Where it names some without listing
    /// all, the named ones are of no source that lists its columns: they
    /// are not all the table has, and no position of theirs is known.
    /// A table function source whose every column is known
    /// ([`Self::yielded_columns`]) has those, in order. None for a source
    /// in `listing`, which lists its own, for any other source, and for a
    /// table the catalog does not know.
    pub(super) fn push_declared_columns(
        &self,
        source: crate::ast::NodeId,
        listing: &BTreeSet<crate::ast::NodeId>,
        out: &mut Vec<StarCandidate>,
    ) {
        if listing.contains(&source) {
            return;
        }
        // A source under an alias's column list has those columns first,
        // by position; its other columns are at positions the plan does
        // not know, so they are not all it has.
        if let Some(names) = self.alias_column_names.get(&source) {
            for name in names {
                let Some(written) = written_as(name, NameKind::Column) else {
                    continue;
                };
                out.push(StarCandidate {
                    display: ColumnName::Folded(name.clone()),
                    name: name.clone(),
                    column: StarColumn::Declared {
                        table: source,
                        name: written,
                    },
                    source: None,
                    place: StarPlace::Of(source),
                    wrapped: false,
                    hidden: false,
                    placed: false,
                    placed_whole: false,
                });
            }
            return;
        }
        // A model reference has the columns its model's export names: not
        // said to be all it has, and at no position the plan knows.
        if let Some(known) = self.model_known_columns.get(&source) {
            for name in known {
                let Some(written) = written_as(name, NameKind::Column) else {
                    continue;
                };
                out.push(StarCandidate {
                    display: ColumnName::Folded(name.clone()),
                    name: name.clone(),
                    column: StarColumn::Declared {
                        table: source,
                        name: written,
                    },
                    source: None,
                    place: StarPlace::Of(source),
                    wrapped: false,
                    hidden: false,
                    placed: false,
                    placed_whole: false,
                });
            }
            return;
        }
        // A table function source whose every column is known, as a table
        // the catalog lists every column of.
        if let Some(yielded) = self.function_columns.get(&source) {
            if yielded.complete {
                let written = yielded.named.iter().map(|(_, written)| written.clone());
                let catalogued = yielded.catalogued.iter().map(|name| name.to_string());
                let ordinality = yielded
                    .ordinality
                    .iter()
                    .map(|(_, written)| written.clone());
                for name in written.chain(catalogued).chain(ordinality) {
                    let key = IdentKey::new_as(&name, NameKind::Column);
                    out.push(StarCandidate {
                        display: ColumnName::Folded(key.clone()),
                        name: key,
                        column: StarColumn::Declared {
                            table: source,
                            name,
                        },
                        source: Some(source),
                        place: StarPlace::Of(source),
                        wrapped: false,
                        hidden: false,
                        placed: false,
                        placed_whole: false,
                    });
                }
            }
            return;
        }
        let target = || {
            let target = self.dml_targets.iter().rev().find(|t| t.node == source)?;
            Some(&target.table)
        };
        let Some(table) = self
            .scan_table_refs
            .get(&source)
            .or_else(target)
            .and_then(|table_ref| self.catalogued_table(table_ref))
        else {
            return;
        };
        let (named, lists_every_column) = match self.listed_columns(table) {
            Some(listed) => (listed, true),
            None => (table.columns.as_slice(), false),
        };
        for column in named {
            let name = column.name.name.clone();
            out.push(StarCandidate {
                name: IdentKey::new_as(&name, NameKind::Column),
                display: ColumnName::Written(name.clone()),
                column: StarColumn::Declared {
                    table: source,
                    name,
                },
                source: lists_every_column.then_some(source),
                place: StarPlace::Of(source),
                wrapped: false,
                hidden: false,
                placed: false,
                placed_whole: false,
            });
        }
    }

    /// The columns of a star over `sources`, sources of the current
    /// block in FROM order, in the star's order, each marked where the
    /// plan knows its position: those the block's scope lists, of every
    /// source for a bare star and of the source `qualifier` names
    /// otherwise, and the catalog's for a table that lists none. Also
    /// whether the scope lists any of them, and what the plan knows of
    /// the columns the joins among them merge. A bare star over no source
    /// (a `RETURNING` list's `expr.*`) has none.
    pub(super) fn star_candidates(
        &self,
        sources: &[crate::ast::NodeId],
        qualifier: Option<&IdentKey>,
    ) -> (Vec<StarCandidate>, bool, Merges) {
        let in_range = |entry: &&FromScopeEntry| match qualifier {
            Some(q) => entry.source_alias.as_ref() == Some(q),
            None => !sources.is_empty(),
        };
        let mut candidates = self.source_columns(sources, self.from_scope.iter().filter(in_range));
        let listed = candidates.iter().any(|candidate| match candidate.column {
            StarColumn::Listed(_) => true,
            StarColumn::Declared { .. } => false,
        });
        let bare = qualifier.is_none();
        let merges = match bare && !candidates.is_empty() {
            true => self.arrange_merged(sources, &mut candidates),
            false => Merges::Ordered,
        };
        self.place_star_columns(sources, bare, &mut candidates);
        (candidates, listed, merges)
    }

    /// The items of [`Self::expand_star_items`], the star last; how many
    /// of them lead the list at positions the plan knows; and what the
    /// plan knows of the columns the joins among the star's sources
    /// merge.
    pub(super) fn star_items(
        &mut self,
        mut star: ProjectStar,
        producing_node: crate::ast::NodeId,
        item_span: Span,
    ) -> (Vec<ProjectItem>, StarPlaces, Merges) {
        // `expr.*` requires struct-type resolution, which is out of
        // scope for catalog-driven enumeration. Neither it nor a
        // generator's star enumerates a source, so neither is complete.
        let qualifier_alias: Option<IdentKey> = match &star.qualifier {
            StarQualifier::Unqualified => None,
            StarQualifier::Named(path) => path.last().map(|p| p.name.clone()),
            StarQualifier::FromExpr(_) => {
                return (
                    vec![ProjectItem::Star(star)],
                    StarPlaces::default(),
                    Merges::Ordered,
                )
            }
            // A generator's columns are not known: nothing to expand.
            StarQualifier::Source(_) => {
                return (
                    vec![ProjectItem::Star(star)],
                    StarPlaces::default(),
                    Merges::Ordered,
                )
            }
        };
        // The sources the star ranges over, in FROM order.
        let sources: Vec<crate::ast::NodeId> = match qualifier_alias.as_ref() {
            Some(q) => self.from_aliases.get(q).copied().into_iter().collect(),
            None => self.from_source_order.clone(),
        };
        for source in &sources {
            if self.open_references.contains(source) {
                self.star_read_references
                    .entry(*source)
                    .or_insert(star.span);
            }
            // A model reference's known columns are read of it, as any
            // column read of a source is.
            let known: Vec<IdentKey> = self
                .model_known_columns
                .get(source)
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            for name in known {
                if let Some(written) = written_as(&name, NameKind::Column) {
                    self.alloc_source_col(*source, &written, star.span);
                }
            }
        }
        let listing = StarListing {
            exclude: &star.exclude,
            replace: &mut star.replace,
            rename: &star.rename,
            ilike: star.ilike.as_deref(),
            enumerated: &mut star.enumerated,
            itemized: &mut star.itemized,
            listed: &mut star.listed,
        };
        let (columns, places, merges) = self.star_columns(
            listing,
            &sources,
            qualifier_alias.as_ref(),
            StarRows::Sources,
            producing_node,
            item_span,
        );
        let mut items: Vec<ProjectItem> = columns.into_iter().map(ProjectItem::Expr).collect();
        // The Star stays last: strict-mode assertions, sidecar walks,
        // and REPLACE/RENAME sub-expression walks read it.
        items.push(ProjectItem::Star(star));
        (items, places, merges)
    }

    /// The column `name`, written `raw`, of the source `node` of a star
    /// whose columns are read as `rows` says, read at `span`.
    pub(super) fn star_source_column(
        &mut self,
        rows: StarRows<'_>,
        node: crate::ast::NodeId,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> ColumnId {
        match rows {
            StarRows::Returned {
                target,
                version,
                qualifier,
            } if target == node => {
                self.row_version_column(version, target, name, raw, qualifier, span)
            }
            StarRows::Returned { .. } | StarRows::Sources => self.alloc_source_col(node, raw, span),
        }
    }

    /// The columns a star over `sources`, in the star's order, yields as
    /// items under the modifiers of `star`, each read as `rows` says and
    /// defined at `producing_node`; how many of them lead the list at
    /// positions the plan knows; and what the plan knows of the columns
    /// the joins among `sources` merge. `qualifier` is the alias a qualified
    /// star names. The sources and wrapper columns that became items are
    /// recorded on `star`. A `REPLACE` expression is held once: by the
    /// item it replaces when one is made, with the star's entry reading
    /// that item's output. Where the sources list no column, each
    /// `RENAME` and each `REPLACE` entry is an item at no known position.
    pub(super) fn star_columns(
        &mut self,
        star: StarListing<'_>,
        sources: &[crate::ast::NodeId],
        qualifier: Option<&IdentKey>,
        rows: StarRows<'_>,
        producing_node: crate::ast::NodeId,
        item_span: Span,
    ) -> (Vec<ProjectExpr>, StarPlaces, Merges) {
        use std::collections::{HashMap, HashSet};

        let (candidates, listed, merges) = self.star_candidates(sources, qualifier);

        let exclude: HashSet<IdentKey> = star.exclude.iter().map(|e| e.name.clone()).collect();
        let mut replacements = StarReplacements::new(star.replace);
        let rename: HashMap<IdentKey, (IdentKey, Span)> = star
            .rename
            .iter()
            .map(|r| (r.from.clone(), (r.to.clone(), r.to_span)))
            .collect();

        let mut items: Vec<ProjectExpr> = Vec::with_capacity(candidates.len());
        let mut places = StarPlaces::default();
        for candidate in candidates {
            // A source whose columns the plan knows is enumerated by each
            // of them, whether or not the column becomes an item.
            if let Some(source) = candidate.source {
                if !star.enumerated.contains(&source) {
                    star.enumerated.push(source);
                }
            }
            // A column a `USING` join merges is listed through the
            // merged column.
            if candidate.hidden {
                continue;
            }
            if exclude.contains(&candidate.name) {
                continue;
            }
            // `* ILIKE '<pat>'` keeps the columns whose name matches the
            // pattern, case-insensitively.
            if let Some(pattern) = star.ilike {
                if !sql_ilike_matches(pattern, candidate.name.as_str()) {
                    continue;
                }
            }
            match (candidate.source, &candidate.column) {
                (None, StarColumn::Listed(column)) if candidate.wrapped => {
                    star.itemized.push(*column);
                }
                (Some(_), StarColumn::Listed(_) | StarColumn::Declared { .. })
                | (None, StarColumn::Listed(_) | StarColumn::Declared { .. }) => {}
            }
            let (alias, alias_span) = match rename.get(&candidate.name).cloned() {
                Some((to, at)) => (Some(to), Some(at)),
                None => (None, None),
            };
            let display_name = match alias.as_ref() {
                Some(a) => ColumnName::Folded(a.clone()),
                None => candidate.display,
            };
            // `REPLACE (<expr> AS <col>)` substitutes an expression for
            // the column's value: the column itself is read only where
            // the expression reads it, so a declared column that is
            // replaced is not registered on its scan.
            let (expr, output) = match (replacements.entry(&candidate.name), candidate.column) {
                (Some(entry), StarColumn::Listed(_) | StarColumn::Declared { .. }) => {
                    let output = self.alloc_computed_col(producing_node, item_span, display_name);
                    let expr = replacements.take(star.replace, entry, output, item_span);
                    (expr, output)
                }
                (None, StarColumn::Listed(column)) => {
                    let output = self.alloc_computed_col(producing_node, item_span, display_name);
                    star.listed.push(output);
                    let expr = ScalarExpr::Column {
                        column,
                        span: item_span,
                    };
                    (expr, output)
                }
                (None, StarColumn::Declared { table, name }) => {
                    let column =
                        self.star_source_column(rows, table, &candidate.name, &name, item_span);
                    let output = self.alloc_computed_col(producing_node, item_span, display_name);
                    star.listed.push(output);
                    let expr = ScalarExpr::Column {
                        column,
                        span: item_span,
                    };
                    (expr, output)
                }
            };
            if candidate.placed && places.placed == items.len() {
                places.placed += 1;
            }
            if candidate.placed_whole && places.whole == items.len() {
                places.whole += 1;
            }
            items.push(ProjectExpr {
                generated: Vec::new(),
                output,
                expr,
                alias,
                alias_span,
                span: item_span,
            });
        }
        if !items.is_empty() {
            return (items, places, merges);
        }

        if !listed {
            // Partial expansion from explicit star modifiers. Its sources
            // list no columns here, so it enumerates none. Catalog
            // enumeration above is best-effort: tables outside the
            // attached `catalog_index` (and runs with no catalog at
            // all) reach this point with `candidates` and
            // `catalog_items` both empty. The `RENAME` / `REPLACE`
            // clauses, however, still *name* specific output columns
            // by construction — `RENAME (id AS user_id)` declares a
            // `user_id` slot whose source is `id`; `REPLACE (LOWER(x)
            // AS x)` declares an `x` slot whose value is the
            // replacement expression. Materialise one
            // `ProjectItem::Expr` per such named slot so the
            // enclosing `Project`'s `output_schema` includes them and
            // the binding's `slot_deps` carry meaningful lineage. The
            // unnamed remainder of `*` stays deferred behind the
            // `Star` sentinel.
            if !star.rename.is_empty() || !star.replace.is_empty() {
                let primary_source = sources.first().copied();
                let mut partial_items: Vec<ProjectExpr> = Vec::new();

                for r in star.rename {
                    // RENAME without a known source NodeId can't
                    // ground the output anywhere — skip rather than
                    // invent a Computed column whose origin doesn't
                    // tie back to a table. (`primary_source` is
                    // empty only when the qualifier didn't match any
                    // FROM source, which is itself a malformed
                    // query.)
                    let Some(nid) = primary_source else { continue };
                    let col_name = ColumnName::Folded(r.from.clone()).written();
                    let fresh = self.star_source_column(rows, nid, &r.from, &col_name, r.from_span);
                    let output = self.alloc_computed_col(producing_node, r.to_span, r.to.clone());
                    partial_items.push(ProjectExpr {
                        generated: Vec::new(),
                        output,
                        expr: ScalarExpr::Column {
                            column: fresh,
                            span: r.from_span,
                        },
                        alias: Some(r.to.clone()),
                        alias_span: Some(r.to_span),
                        span: item_span,
                    });
                }

                for r in star.replace.iter_mut() {
                    // `r.expr` is already a fully lowered
                    // `ScalarExpr` carrying its own source-column
                    // references; its column origins were resolved
                    // when the projection list was first lowered.
                    // The output's display name is the replace
                    // target (`r.column`), matching Snowflake
                    // semantics: `* REPLACE (<expr> AS <col>)`
                    // overwrites the column called `<col>` while
                    // preserving the slot's name. The item takes the
                    // expression; the entry reads the item's output.
                    let output = self.alloc_computed_col(producing_node, r.span, r.column.clone());
                    let expr = std::mem::replace(
                        &mut r.expr,
                        ScalarExpr::Column {
                            column: output,
                            span: r.span,
                        },
                    );
                    partial_items.push(ProjectExpr {
                        generated: Vec::new(),
                        output,
                        expr,
                        alias: Some(r.column.clone()),
                        alias_span: Some(r.span),
                        span: r.span,
                    });
                }

                if !partial_items.is_empty() {
                    return (partial_items, StarPlaces::default(), merges);
                }
            }
        }
        (items, places, merges)
    }
}
