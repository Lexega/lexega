// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `WITH` and its CTEs, recursive ones included.

use super::*;
use crate::ast::{
    AstCte, AstQuery, AstSelect, AstSetOpKind, AstSetSelect, AstStmt, AstTableRef, AstWithClause,
    CteItem,
};
use crate::context::node_metadata::IdentKey;
use crate::error::ExpectInvariant;
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::plan::{CteBinding, CteBody, RelPlan, SetOpKind, SlotColumn};
use crate::ir::scalar::ScopeId;
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;
use std::collections::HashMap;

/// What a CTE whose body is a `UNION` lowers to: its recursive binding, or
/// the union its body is.
pub(super) enum UnionCte {
    Recursive(Box<CteBinding>),
    Plain(RelPlan),
}

/// The parts of a CTE the lowering reads: a `WITH` item, or a query a
/// statement names for itself (Snowflake's `USING (…) AS d` of an
/// `INSERT OVERWRITE … DELETING WHERE`).
#[derive(Clone, Copy)]
pub(crate) struct CteParts<'a> {
    /// The CTE as written in a `WITH`, where it is one.
    pub(super) written: Option<&'a AstCte>,
    pub(super) node_id: crate::ast::NodeId,
    pub(super) name: &'a crate::ast::AstIdentifier,
    pub(super) column_list: &'a [crate::ast::AstIdentifier],
    pub(super) query: &'a AstStmt,
    pub(super) span: Span,
}

impl<'a> CteParts<'a> {
    pub(super) fn of(cte: &'a AstCte) -> Self {
        Self {
            written: Some(cte),
            node_id: cte.node_id,
            name: &cte.name,
            column_list: &cte.column_list,
            query: &cte.query,
            span: cte.span,
        }
    }

    /// Its body where that is queries joined by a last `UNION`: the shape a
    /// recursive one has, its anchor before that operator and its step after.
    fn union(&self) -> Option<&'a AstSetSelect> {
        let AstStmt::Query(AstQuery::Set(set)) = self.query else {
            return None;
        };
        let last = set.rest.last()?;
        matches!(last.op, AstSetOpKind::Union).then_some(set)
    }
}

/// `target`, a write's target that names a CTE, as a FROM item of its
/// own: the reference under its name's node, the target keeping its own.
pub(super) fn cte_target_item(target: &AstTableRef) -> AstTableRef {
    let mut item = target.clone();
    if let Some(name) = read_name(target) {
        item.node_id = name.node_id;
    }
    item
}

/// The target of an `UPDATE` that lists `first` and `others` before
/// `SET`: the first listed reference that reads a table, each reference
/// before the joins of its chain; `first` where none does.
pub(super) fn listed_target<'a>(
    first: &'a AstTableRef,
    others: &'a [Box<AstTableRef>],
) -> &'a AstTableRef {
    fn in_chain(tr: &AstTableRef) -> Option<&AstTableRef> {
        if names_a_table(tr) {
            return Some(tr);
        }
        tr.joins.iter().find_map(|join| in_chain(&join.right))
    }
    std::iter::once(first)
        .chain(others.iter().map(|tr| tr.as_ref()))
        .find_map(in_chain)
        .unwrap_or(first)
}

impl<'src> LowerCtx<'src> {
    // ── CTEs / WithScope ────────────────────────────────────────────────

    /// Lower a `SELECT` carrying a `WITH` clause. Allocates a fresh
    /// [`ScopeId`] for the CTE frame, lowers each CTE body in
    /// declaration order — registering the binding so later CTEs and
    /// the main body can reference it — then lowers the body and
    /// wraps the whole thing in [`RelPlan::WithScope`].
    ///
    /// Recursive CTEs (`WITH RECURSIVE`) whose body is a top-level
    /// `SELECT … UNION [ALL/DISTINCT] SELECT …` split into anchor and
    /// step, with the step lowered in a context where the CTE name
    /// is visible (so a self-reference resolves to
    /// [`RelPlan::CteRef`]).
    ///
    /// `RECURSIVE` is a **clause-level hint**:
    /// a CTE under `WITH RECURSIVE` whose body is not UNION-shaped is
    /// lowered as [`CteBody::NonRecursive`] with the CTE name hidden
    /// from its own body, matching SQL:2003 and every major dialect.
    /// The common `WITH RECURSIVE anchor AS (…union…), helper AS
    /// (SELECT … FROM anchor) SELECT …` idiom is lowered without
    /// tripping strict mode.
    pub(super) fn lower_select_with_ctes(
        &mut self,
        sel: &AstSelect,
        with_clause: &AstWithClause,
    ) -> Result<RelPlan, LowerError> {
        self.under_with(with_clause, sel.span, |this| this.lower_select_body(sel))
    }

    /// The query `lower` gives with the CTEs `with_clause` names in scope,
    /// as a [`RelPlan::WithScope`] of `span`.
    pub(super) fn under_with(
        &mut self,
        with_clause: &AstWithClause,
        span: crate::lexer::Span,
        lower: impl FnOnce(&mut Self) -> Result<RelPlan, LowerError>,
    ) -> Result<RelPlan, LowerError> {
        let recursive = with_clause.recursive_span.is_some();
        self.cte_scopes.push(HashMap::new());

        // Push a fresh scope frame, then guarantee pop on every exit
        // path. The `result` is computed inside a closure-equivalent
        // block so a `?` early-return does not leak a frame upward.
        let result: Result<RelPlan, LowerError> = (|| {
            let mut ctes: Vec<CteBinding> = Vec::with_capacity(with_clause.ctes.len());
            self.register_ctes(with_clause, &mut ctes)?;
            let body = lower(self)?;
            Ok(RelPlan::WithScope {
                ctes,
                body: Box::new(body),
                recursive,
                xml_namespaces: self.xml_namespaces_of(with_clause),
                node_id: with_clause.node_id,
                span,
                hints: Vec::new(),
            })
        })();

        self.cte_scopes.pop();
        result
    }

    /// Lower each CTE `with_clause` defines, in written order, registering
    /// it in the innermost CTE scope so the CTEs after it and the body read
    /// it, and append its binding to `ctes`.
    pub(super) fn register_ctes(
        &mut self,
        with_clause: &AstWithClause,
        ctes: &mut Vec<CteBinding>,
    ) -> Result<(), LowerError> {
        let recursive = with_clause.recursive_span.is_some();
        for item in &with_clause.ctes {
            match item {
                CteItem::JinjaBlock(blk) => {
                    // Jinja-generated CTE blocks cannot be
                    // statically lowered; bail out with
                    // UnresolvedJinja so the strict-mode harness
                    // can tally it consistently with other
                    // unresolved-macro fallbacks.
                    return Err(LowerError::opaque(
                        blk.span,
                        OpaqueReason::UnresolvedJinja { macro_name: None },
                    ));
                }
                CteItem::Cte(cte) => {
                    // Each CTE binding gets a unique `ScopeId`
                    // (ScopeId-uniqueness invariant). Consumers
                    // key per-binding state by scope, so a scope
                    // shared across the WITH would let a later
                    // binding overwrite an earlier sibling's
                    // slots and a sibling CteRef resolve onto
                    // the wrong binding.
                    let scope = self.alloc_scope();
                    let parts = CteParts::of(cte);
                    // The tables a `WITH` inside the parentheses of a
                    // recursive union names are read by its anchor and by
                    // its step: they stand beside it, under names only it
                    // reads.
                    let own = match recursive {
                        true => parts.union().and_then(|set| set.with_clause.as_deref()),
                        false => None,
                    };
                    let binding = match own {
                        Some(own) => {
                            self.cte_scopes.push(HashMap::new());
                            let binding = self
                                .register_ctes(own, ctes)
                                .and_then(|()| self.lower_cte(parts, scope, recursive));
                            self.cte_scopes.pop();
                            binding?
                        }
                        None => self.lower_cte(parts, scope, recursive)?,
                    };
                    // The plan holds no recursion limit, search order or
                    // cycle check of a CTE.
                    if cte.recursion_limit.is_some() || cte.search.is_some() || cte.cycle.is_some()
                    {
                        self.partly_held.insert(cte.span);
                    }
                    let name_key =
                        self.ident_at(cte.name.span, crate::dialect::NameKind::TableAlias);
                    let declared_column_names = binding
                        .declared_columns
                        .as_ref()
                        .map(|d| d.iter().cloned().map(ColumnName::Folded).collect())
                        .unwrap_or_default();
                    let body_column_names: Vec<ColumnName> = binding
                        .output_columns
                        .iter()
                        .map(|id| {
                            self.allocator
                                .bindings()
                                .get(*id)
                                .map(|b| b.display_name.clone())
                                .unwrap_or_default()
                        })
                        .collect();
                    // Duplicate names in the same WITH clause: SQL
                    // forbids them but the parser accepts them;
                    // later bindings shadow earlier ones and
                    // analyses match on the last binding.
                    let rows_of = self.cte_rows_of(&binding);
                    let renamed = self.renamed_slots(&binding);
                    self.cte_scopes
                        .last_mut()
                        .expect_invariant("CTEs are registered in an open CTE scope")
                        .insert(
                            name_key,
                            CteScopeEntry {
                                scope,
                                arity: binding.output_columns.len(),
                                placed: crate::ir::pairing::placed_slots(&binding),
                                renamed,
                                lists_every_column: binding_lists_every_column(&binding),
                                unplaced_body: binding_leaves_columns_unplaced(&binding),
                                declared_column_names,
                                body_column_names,
                                rows_of,
                            },
                        );
                    ctes.push(binding);
                }
            }
        }
        Ok(())
    }

    /// The CTE `cte` whose body is the `UNION` `set`, at `scope`, its
    /// declared columns `declared_columns`: recursive, its anchor lowered
    /// without its name visible and its step with it, under `WITH
    /// RECURSIVE` or, where the dialect needs no keyword
    /// (`keyword_free`), where its step reads it; else the union.
    pub(super) fn lower_union_cte(
        &mut self,
        cte: CteParts<'_>,
        set: &AstSetSelect,
        scope: ScopeId,
        declared_columns: Option<Vec<IdentKey>>,
        keyword_free: bool,
    ) -> Result<UnionCte, LowerError> {
        let Some(last) = set.rest.last() else {
            let body = self.lower_query_in_fresh_scope(&set.first)?;
            return Ok(UnionCte::Plain(body));
        };
        let before = before_last(set);
        // Lower the anchor WITHOUT the CTE name visible — the
        // anchor must not self-reference (SQL:2003). Fresh
        // scope: the anchor is a distinct SELECT boundary. Where the
        // dialect needs no keyword, the anchor's branches are lowered as a
        // union's are, and kept for the union the body is where the step
        // does not read the CTE.
        let branches = match keyword_free {
            true => {
                let op = make_set_op_kind(&last.op, last.modifier);
                let pairing = self.set_pairing(last.pairing.as_deref());
                let mut left = Vec::new();
                self.in_nested_frame(false, None, |this| {
                    this.collect_before_last(set, op, &pairing, &mut left)
                })?;
                Some((op, pairing, left))
            }
            false => None,
        };
        let anchor = match &branches {
            Some((op, pairing, left)) => {
                self.branches_as_one(left, *op, pairing, before.node_id(), before.span())
            }
            None => self.lower_query_in_fresh_scope(&before)?,
        };
        // The body is not known closed before its step is lowered, so
        // a star in the step never enumerates a reference to it.
        self.open_bodies.insert(scope);

        // Pre-register the binding so the step can self-reference
        // via `CteRef`. The slots are the declared names, each the
        // anchor's column at its position; with no declared list,
        // the anchor's placed columns and then the columns it lists
        // without placing, each under its own name. Declared columns
        // must agree with the anchor's arity but the lowerer does
        // not enforce the match here (parser-permissive /
        // lexer-dialect split — shape enforcement belongs in a
        // dedicated validator).
        let anchor_positions = anchor.positional_columns();
        let mut slot_columns: Vec<SlotColumn> = match declared_columns.as_ref() {
            Some(declared) => (0..declared.len())
                .map(|i| slot_at(&anchor_positions, i))
                .collect(),
            None => listed_slots(&anchor_positions, anchor.output_schema(), 0),
        };
        let named = declared_columns.as_ref().map_or(0, Vec::len);
        self.slots_through_star(&anchor, &mut slot_columns, named, cte.column_list, cte.span);
        let arity = slot_columns.len();
        let name_key = self.ident_at(cte.name.span, crate::dialect::NameKind::TableAlias);
        let declared_column_names: Vec<ColumnName> = declared_columns
            .as_ref()
            .map(|d| d.iter().cloned().map(ColumnName::Folded).collect())
            .unwrap_or_default();
        // For the recursive forward-declaration the step hasn't
        // lowered yet, so we cannot populate body-derived names.
        // Fall back to the anchor's columns: the anchor has lowered
        // above and its per-slot display_names are already in the
        // binding table.
        let body_column_names: Vec<ColumnName> = slot_columns
            .iter()
            .map(|slot| {
                slot.column()
                    .and_then(|id| self.allocator.bindings().get(id))
                    .map(|b| b.display_name.clone())
                    .unwrap_or_default()
            })
            .collect();
        let forward_placed = crate::ir::pairing::recursive_placed_slots(
            declared_columns.as_ref().map(Vec::len),
            &anchor_positions,
        );
        let forward_renamed = self.renamed_body_slots(
            &anchor,
            declared_columns.as_ref().map_or(0, Vec::len),
            forward_placed,
        );
        self.cte_scopes
            .last_mut()
            .expect_invariant("cte_scopes frame pushed by caller")
            .insert(
                name_key.clone(),
                CteScopeEntry {
                    scope,
                    arity,
                    placed: forward_placed,
                    renamed: forward_renamed,
                    // Not known before the step is lowered.
                    lists_every_column: false,
                    unplaced_body: false,
                    declared_column_names,
                    body_column_names,
                    rows_of: None,
                },
            );

        // Lower the step with the CTE name visible. Any
        // self-reference inside the step resolves to `CteRef`.
        // On step-lowering failure we must remove the partial
        // forward-declaration so subsequent sibling CTEs don't
        // see a half-built binding. Fresh SELECT-level scope
        // so the step does not inherit the anchor's bindings.
        // Where the dialect needs no keyword, a step that did not read the
        // CTE makes the body the union of its branches.
        let lowered_step = match branches {
            Some((op, pairing, left)) => {
                let mut right = Vec::new();
                let lowered = self.in_nested_frame(false, None, |this| {
                    this.collect_set_branches(&last.query, op, &pairing, &mut right)
                });
                match lowered {
                    Ok(()) if self.cte_reads.contains(&scope) => Ok(self.branches_as_one(
                        &right,
                        op,
                        &pairing,
                        last.query.node_id(),
                        last.query.span(),
                    )),
                    Ok(()) => {
                        self.open_bodies.remove(&scope);
                        if let Some(frame) = self.cte_scopes.last_mut() {
                            frame.remove(&name_key);
                        }
                        let body = self.in_nested_frame(false, None, |this| {
                            this.with_own_names(|this| {
                                this.union_of_branches(set, op, &pairing, left, right)
                            })
                        })?;
                        return Ok(UnionCte::Plain(body));
                    }
                    Err(e) => Err(e),
                }
            }
            None => self.lower_query_in_fresh_scope(&last.query),
        };
        let step = match lowered_step {
            Ok(step) => step,
            Err(e) => {
                if let Some(frame) = self.cte_scopes.last_mut() {
                    frame.remove(&name_key);
                }
                return Err(e);
            }
        };

        if !self.body_root_is_open(&anchor) && !self.body_root_is_open(&step) {
            self.open_bodies.remove(&scope);
        }

        // Remove the forward declaration; the caller will
        // re-register the finalized binding after this function
        // returns. Keeping only one registration at a time makes
        // the frame's invariant simple: each key maps to the
        // most recently completed binding.
        if let Some(frame) = self.cte_scopes.last_mut() {
            frame.remove(&name_key);
        }

        let mut output_columns: Vec<ColumnId> = Vec::with_capacity(arity);
        // Per-slot SetOp inputs: recursive-CTE anchor + recursive
        // step outputs share the CTE's output slot. Display name
        // for slot `i` is taken in priority order:
        //   1. `WITH cte(a, b) AS …` declared name at index `i`,
        //   2. anchor branch's binding display name at index `i`
        //      (the documented convention for `alloc_setop_col`),
        //   3. empty (anonymous) only when neither is available.
        let step_columns = crate::ir::pairing::recursive_step_columns(
            declared_columns.as_ref().map(Vec::len),
            &anchor,
            &step,
            &slot_columns,
        );
        for i in 0..arity {
            let branch_inputs: Vec<ColumnId> = [slot_columns[i].column(), step_columns[i]]
                .into_iter()
                .flatten()
                .collect();
            let display: ColumnName = if let Some(name) = declared_columns
                .as_ref()
                .and_then(|d| d.get(i))
                .cloned()
                .map(ColumnName::Folded)
            {
                name
            } else {
                branch_inputs
                    .first()
                    .and_then(|id| self.allocator.bindings().get(*id))
                    .map(|b| b.display_name.clone())
                    .unwrap_or_default()
            };
            let column = self.alloc_setop_col(branch_inputs, display);
            if let Some(declared) = cte.column_list.get(i) {
                self.allocator.name_written_at(column, declared.span);
            }
            output_columns.push(column);
        }

        let union_kind = make_set_op_kind(&last.op, last.modifier);
        let options = self.cte_options(cte.written)?;
        Ok(UnionCte::Recursive(Box::new(CteBinding {
            options,
            name: self.ident_at(cte.name.span, crate::dialect::NameKind::TableAlias),
            name_span: cte.name.span,
            scope,
            declared_columns,
            body: CteBody::Recursive {
                anchor: Box::new(anchor),
                step: Box::new(step),
                union_kind,
            },
            output_columns,
            slot_columns,
            node_id: cte.node_id,
            span: cte.span,
        })))
    }

    /// `inputs`, a set operation's branches lowered, as one plan: the
    /// branch, or the set operation `op` over them at `node_id`.
    pub(super) fn branches_as_one(
        &mut self,
        inputs: &[Box<RelPlan>],
        op: SetOpKind,
        pairing: &SetPairing,
        node_id: crate::ast::NodeId,
        span: Span,
    ) -> RelPlan {
        match inputs {
            [only] => (**only).clone(),
            [] | [_, _, ..] => {
                self.set_op_over(inputs.to_vec(), op, pairing, node_id, span)
                    .0
            }
        }
    }

    /// The set operation `set` over its branches `left` and `right`,
    /// lowered, as [`Self::lower_set_select`] builds it.
    #[allow(clippy::vec_box)] // `RelPlan::SetOp::inputs` is a `Vec<Box<RelPlan>>`
    pub(super) fn union_of_branches(
        &mut self,
        set: &AstSetSelect,
        op: SetOpKind,
        pairing: &SetPairing,
        mut left: Vec<Box<RelPlan>>,
        right: Vec<Box<RelPlan>>,
    ) -> Result<RelPlan, LowerError> {
        let first = set.first.span();
        let span = merge_spans(first, set.last().span());
        left.extend(right);
        let (set_op, output_columns) = self.set_op_over(left, op, pairing, set.node_id, span);
        self.wrap_set_tails(set, set_op, &output_columns)
    }

    /// Lower a single CTE definition. Produces a [`CteBinding`] whose
    /// body is [`CteBody::NonRecursive`] or [`CteBody::Recursive`]
    /// depending on whether the body matches the anchor/step shape.
    ///
    /// `declared_columns` (the optional `WITH cte(a, b) AS (…)`
    /// column list) is carried onto the binding; when present and
    /// non-empty it establishes the arity and names the outputs.
    /// Otherwise the body's output schema determines arity.
    pub(super) fn lower_cte(
        &mut self,
        cte: CteParts<'_>,
        scope: ScopeId,
        parent_recursive: bool,
    ) -> Result<CteBinding, LowerError> {
        let declared_columns = if cte.column_list.is_empty() {
            None
        } else {
            Some(
                cte.column_list
                    .iter()
                    .map(|ident| self.column_at(ident.span))
                    .collect::<Vec<_>>(),
            )
        };

        // Detect a truly-recursive CTE: `WITH RECURSIVE` keyword plus a
        // body that is a top-level `SELECT ... UNION [ALL/DISTINCT]
        // SELECT ...`. Other set operators cannot be recursive
        // anchors in standard SQL. The step-side self-reference is
        // optional — a `WITH RECURSIVE` CTE whose right branch does
        // not actually reference the CTE name still lowers as
        // Recursive in this shape, and downstream analyses treat that
        // degenerate case the same as a non-recursive union.
        // Where the dialect needs no keyword, a CTE whose body is a `UNION`
        // reads itself where its step reads its name: the body is lowered as
        // a union's branches are, the step with the name visible, and is
        // recursive only where the step read it.
        let keyword_free = !parent_recursive
            && !crate::ir::normalize::dialect_in_force().cte_recursion_needs_keyword();
        let union = cte
            .union()
            .filter(|set| parent_recursive || (keyword_free && set.with_clause.is_none()));
        let lowered_body = match union {
            Some(set) => {
                match self.lower_union_cte(
                    cte,
                    set,
                    scope,
                    declared_columns.clone(),
                    keyword_free,
                )? {
                    UnionCte::Recursive(binding) => return Ok(*binding),
                    UnionCte::Plain(body) => Some(body),
                }
            }
            None => None,
        };

        if parent_recursive {
            // `WITH RECURSIVE` with a non-UNION body shape is not an
            // error: per SQL:2003 and every major dialect,
            // `RECURSIVE` is a clause-level hint and
            // the common `WITH RECURSIVE anchor AS (…union…),
            // helper AS (SELECT … FROM anchor) SELECT …` idiom is
            // legal. Fall through to the non-recursive path, which
            // lowers the body with the CTE name **not** in scope —
            // SQL forbids self-reference on non-union bodies, so a
            // name collision here would indicate a parser bug, not
            // legal recursion.
        }

        // Non-recursive: lower the body once. The body's AST is a
        // whole statement node (Select / SetSelect / Insert / Update
        // / Delete — the last three are permitted by PostgreSQL
        // writable CTEs and ride on the DML lowering). Fresh
        // SELECT-level scope so sibling CTEs don't contaminate the
        // binding cache.
        let body = match lowered_body {
            Some(body) => body,
            None => self.lower_stmt_in_fresh_scope(cte.query)?,
        };
        if self.body_root_is_open(&body) {
            self.open_bodies.insert(scope);
        }
        if body_is_itemized(&body) {
            self.itemized_bodies.insert(scope);
        }
        // The explicit slots: the columns the body lists at its root. A
        // pure `SELECT *` body lists what its input lists; a star over a
        // source whose columns are not listed (a scan without a catalog,
        // a reference to such a body) lists nothing, and columns read
        // through a reference are demanded from the body instead. A
        // statement with a `RETURNING` list lists the list's columns.
        // A declared list renames the body's columns by position; a name
        // at a position the star ending the body's select list reads of
        // its source is that source's column there, where one is known
        // ([`Self::star_holding`]), and a name past the body's columns is
        // no column of it. Columns past the names keep the body's. The
        // columns an open body lists without placing follow, each under
        // its own name.
        let mut body_schema: Vec<SlotColumn> = listed_slots(
            &body.positional_columns(),
            body.cte_visible_output_schema(),
            declared_columns.as_ref().map_or(0, Vec::len),
        );
        let named = declared_columns.as_ref().map_or(0, Vec::len);
        self.slots_through_star(&body, &mut body_schema, named, cte.column_list, cte.span);
        let arity = body_schema.len();
        let mut output_columns: Vec<ColumnId> = Vec::with_capacity(arity);
        let cte_span = cte.span;
        // Display name for slot `i` priority:
        //   1. `WITH cte(a, b) AS …` declared name at index `i`,
        //   2. body's output_schema()[i] binding display name
        //      (carries the projection alias / column name through),
        //   3. empty (anonymous) only when neither resolves.
        // The CTE binding still allocates a fresh `Computed` ColumnId
        // per slot — the binding is a positional re-export, not a
        // structural alias of the body's id — but the user-visible
        // name follows the body when no declared list overrides.
        for (idx, slot) in body_schema.iter().enumerate() {
            let display: ColumnName = if let Some(name) = declared_columns
                .as_ref()
                .and_then(|d| d.get(idx))
                .cloned()
                .map(ColumnName::Folded)
            {
                name
            } else {
                slot.column()
                    .and_then(|id| self.allocator.bindings().get(id))
                    .map(|b| b.display_name.clone())
                    .unwrap_or_default()
            };
            let column = self.alloc_computed_col(cte.node_id, cte_span, display);
            if let Some(declared) = cte.column_list.get(idx) {
                self.allocator.name_written_at(column, declared.span);
            }
            output_columns.push(column);
        }
        let slot_columns = body_schema;
        let options = self.cte_options(cte.written)?;
        Ok(CteBinding {
            options,
            name: self.ident_at(cte.name.span, crate::dialect::NameKind::TableAlias),
            name_span: cte.name.span,
            scope,
            declared_columns,
            body: CteBody::NonRecursive(Box::new(body)),
            output_columns,
            slot_columns,
            node_id: cte.node_id,
            span: cte.span,
        })
    }
}
