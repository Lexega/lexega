// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Statements lowered inside another: their frames, their own names, the
//! scopes of a statement's clauses, and remembered and merged names.

use super::*;
use crate::ast::{AstExpr, AstQuery, AstStmt};
use crate::context::node_metadata::IdentKey;
use crate::ir::column::ColumnId;
use crate::ir::dynamic_sql::StatementRef;
use crate::ir::plan::RelPlan;
use crate::ir::scalar::ScalarExpr;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

impl<'src> LowerCtx<'src> {
    /// Lower a statement that appears in a scalar/predicate position —
    /// a scalar subquery, `EXISTS`, `IN (SELECT …)`, quantified
    /// comparison, or `SubqueryArg`. A subquery is a scope boundary:
    ///
    /// - Its aggregates and windows belong to its *own* `Aggregate` /
    ///   `Window` nodes, not the outer query's collection frames. The
    ///   outer `debug_assert!(aggregate_sinks.is_empty())` at the top
    ///   of [`Self::lower_select`] must continue to hold for the
    ///   nested call.
    /// - Its `FROM` bindings belong to its own namespace; they must
    ///   not leak back into the outer query after the subquery
    ///   returns. Lowering treats outer-column references inside a
    ///   subquery as unresolved — consistent with the
    ///   `correlates_with: vec![]` stub at each call site (see
    ///   the comment on [`ScalarExpr::Exists`]). Correlation is
    ///   derived post-lowering.
    ///
    /// All saved state is restored on exit regardless of success so a
    /// subquery-lowering failure cannot corrupt the outer context.
    ///
    /// `aliases` are the select aliases of the block readable in the
    /// clause `stmt` is written in: a bare name in `stmt` that no block
    /// answers before them is one of them.
    pub(super) fn lower_stmt_as_subquery(
        &mut self,
        stmt: &AstStmt,
        aliases: Option<&AliasMap>,
    ) -> Result<RelPlan, LowerError> {
        self.lower_stmt_in_frame(stmt, false, aliases.map(|map| Rc::clone(&map.by_name)))
    }

    /// Lower `stmt` under a fresh SELECT-level resolution scope.
    ///
    /// Resets the per-SELECT resolution tables — `bindings`,
    /// `from_scope`, the FROM aliases — plus the aggregate/window sink
    /// stacks, then restores them on exit, and makes the enclosing
    /// scope a correlation frame for the duration. Used for any AST
    /// node that introduces a new SELECT-visibility boundary: scalar
    /// subqueries (via [`lower_stmt_as_subquery`]), CTE bodies
    /// (both recursive anchor/step and non-recursive), derived tables,
    /// a MERGE's USING subquery and the source of an INSERT. A branch
    /// of a set operation is no such boundary: see
    /// [`Self::lower_stmt_with_own_names`].
    ///
    /// Without this, the lifetime-wide `bindings` HashMap caches an
    /// allocate-on-first-use ColumnId under the column's normalized
    /// name and a later SELECT that references the same column name
    /// (possibly from a *different* underlying table) would find
    /// the stale binding and alias to the wrong source. The issue
    /// surfaces only in corpora with multiple same-named columns
    /// across sibling SELECTs (CTE-heavy governance fixtures,
    /// multi-branch `UNION ALL`s).
    pub(super) fn lower_stmt_in_fresh_scope(
        &mut self,
        stmt: &AstStmt,
    ) -> Result<RelPlan, LowerError> {
        self.lower_stmt_in_frame(stmt, false, None)
    }

    /// [`Self::lower_stmt_in_fresh_scope`] of a query.
    pub(super) fn lower_query_in_fresh_scope(
        &mut self,
        query: &AstQuery,
    ) -> Result<RelPlan, LowerError> {
        self.in_nested_frame(false, None, |this| this.lower_query_with_own_names(query))
    }

    /// As [`Self::lower_stmt_in_fresh_scope`], for the body of a FROM
    /// item that is not lateral: a bare name in `stmt` does not read a
    /// column of the items beside it, and still reads those of the
    /// blocks further out.
    pub(super) fn lower_stmt_beside_siblings(
        &mut self,
        stmt: &AstStmt,
    ) -> Result<RelPlan, LowerError> {
        self.lower_stmt_in_frame(stmt, true, None)
    }

    pub(super) fn lower_stmt_in_frame(
        &mut self,
        stmt: &AstStmt,
        siblings: bool,
        aliases: Option<Rc<HashMap<IdentKey, ColumnId>>>,
    ) -> Result<RelPlan, LowerError> {
        self.in_nested_frame(siblings, aliases, |this| {
            this.lower_stmt_with_own_names(stmt)
        })
    }

    /// Run `lower` as [`Self::lower_stmt_in_frame`] lowers a statement:
    /// a nested block, the enclosing one a correlation frame.
    pub(super) fn in_nested_frame<T>(
        &mut self,
        siblings: bool,
        aliases: Option<Rc<HashMap<IdentKey, ColumnId>>>,
        lower: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let saved_agg = std::mem::take(&mut self.aggregate_sinks);
        let saved_win = std::mem::take(&mut self.window_sinks);
        let saved_generators = std::mem::take(&mut self.generator_sinks);

        // Keep enclosing alias visibility as an explicit fallback
        // frame for qualified correlated refs (`outer_alias.col`) in
        // nested subqueries. A bare name of the nested block sees the
        // sources in scope in the clause it is written in.
        let scopes = match siblings {
            true => Vec::new(),
            false => self.clause_scopes(),
        };
        self.outer_from_scope_frames.push(self.from_scope.clone());
        self.outer_alias_frames.push(self.from_aliases.clone());
        self.outer_source_frames.push(SourceFrame {
            siblings,
            scopes,
            target: self.clause.target,
            aliases,
            unattributed: std::mem::take(&mut self.unattributed),
        });
        let result = lower(self);
        self.outer_from_scope_frames.pop();
        self.outer_alias_frames.pop();
        if let Some(frame) = self.outer_source_frames.pop() {
            self.unattributed = frame.unattributed;
        }

        self.aggregate_sinks = saved_agg;
        self.window_sinks = saved_win;
        self.generator_sinks = saved_generators;
        result
    }

    /// The scopes of the current block in the clause being lowered, as a
    /// block nested in the clause reads them, the nearest first.
    pub(super) fn clause_scopes(&mut self) -> Vec<FrameScope> {
        let entries = self.from_scope.len();
        match self.clause.sources {
            ClauseSources::Block => vec![FrameScope {
                sources: self.from_source_order.clone(),
                entries: 0..entries,
                merged: self.merged_names(),
            }],
            ClauseSources::Join {
                first,
                then_earlier,
            } => {
                let mut scopes = vec![FrameScope {
                    sources: self.sources_in_scope().to_vec(),
                    entries: first.entries..entries,
                    merged: self.merged_names(),
                }];
                if then_earlier {
                    scopes.push(FrameScope {
                        sources: self.from_source_order[..first.sources].to_vec(),
                        entries: 0..first.entries,
                        merged: self.merged_names_among(0..first.sources),
                    });
                }
                scopes
            }
            ClauseSources::NoSource => vec![FrameScope {
                sources: Vec::new(),
                entries: 0..0,
                merged: BTreeMap::new(),
            }],
        }
    }

    /// What an unqualified `name` of the current block is answered as
    /// before its sources are asked: a lambda parameter; what a join in
    /// scope makes of a name it merges; else what the clause scope
    /// remembers a name no source could be chosen for as.
    ///
    /// A join's merged column stands for the two columns it merges, so
    /// it answers the name unless a source in scope outside that join is
    /// known to have the name ([`Self::declared_outside_merge`]); there
    /// the name has two columns and is ambiguous. Over every source of
    /// the block the answer is remembered: an ambiguous name stays
    /// ambiguous, and a merged column is asked about again only for the
    /// sources lowered since.
    /// In a join's condition a merged column of a join before the
    /// join's sides does not answer, one among them is ambiguous only
    /// with a source among them, and nothing is remembered.
    pub(super) fn cached_name(&mut self, name: &IdentKey) -> Option<CachedName> {
        let column = match self.bindings.get(name).copied() {
            Some(BoundName::Parameter(column)) => return Some(CachedName::Parameter(column)),
            Some(BoundName::Merged(column)) => column,
            Some(BoundName::Unplaced(_)) | None => {
                return match self.remembered(name)? {
                    RememberedAnswer::Unattributed(column) => {
                        Some(CachedName::Unattributed(column))
                    }
                    RememberedAnswer::Clear(_) | RememberedAnswer::Ambiguous => None,
                };
            }
        };
        let sources = self.from_source_order.len();
        let checked = match self.clause.sources {
            ClauseSources::Block => match self.remembered(name) {
                Some(RememberedAnswer::Ambiguous) => return Some(CachedName::Ambiguous),
                Some(RememberedAnswer::Clear(clear)) => clear,
                Some(RememberedAnswer::Unattributed(_)) | None => 0,
            },
            ClauseSources::Join { first, .. } => {
                return self.merged_among(name, column, first.sources..sources);
            }
            ClauseSources::NoSource => return None,
        };
        if checked >= sources {
            return Some(CachedName::Merged(column));
        }
        let ambiguous = self.declared_outside_merge(column, name, checked..sources);
        self.remember(
            name,
            match ambiguous {
                true => RememberedAnswer::Ambiguous,
                false => RememberedAnswer::Clear(sources),
            },
        );
        Some(match ambiguous {
            true => CachedName::Ambiguous,
            false => CachedName::Merged(column),
        })
    }

    /// What `column`, the merged column the block binds `name` to,
    /// answers among `sources` of `from_source_order`: itself, or
    /// ambiguous where a source among them outside its join is known to
    /// have the name. `None` where its join does not lie among them.
    pub(super) fn merged_among(
        &self,
        name: &IdentKey,
        column: ColumnId,
        sources: std::ops::Range<usize>,
    ) -> Option<CachedName> {
        let outside = self
            .merge_extents
            .get(&column)
            .is_some_and(|(from, _)| !sources.contains(from));
        if outside {
            return None;
        }
        Some(match self.declared_outside_merge(column, name, sources) {
            true => CachedName::Ambiguous,
            false => CachedName::Merged(column),
        })
    }

    /// What the scope of the clause being lowered remembers `name` as.
    /// Only a scope of every FROM source of the block remembers.
    pub(super) fn remembered(&self, name: &IdentKey) -> Option<RememberedAnswer> {
        let kept = self.remembered.get(name)?;
        (kept.scope == self.clause).then_some(kept.answer)
    }

    /// Keep `answer` for the next read of `name` in the scope of the
    /// clause being lowered, where that scope is of every FROM source of
    /// the block: the sources of a join's condition are that join's.
    pub(super) fn remember(&mut self, name: &IdentKey, answer: RememberedAnswer) {
        match self.clause.sources {
            ClauseSources::Block => {
                let scope = self.clause;
                self.remembered
                    .insert(name.clone(), Remembered { scope, answer });
            }
            ClauseSources::Join { .. } | ClauseSources::NoSource => {}
        }
    }

    /// The names the joins of the current block merge, each as
    /// [`Self::cached_name`] answers it now, asked in name order.
    pub(super) fn merged_names(&mut self) -> BTreeMap<IdentKey, CachedName> {
        let merged: BTreeSet<IdentKey> = self
            .bindings
            .iter()
            .filter(|(_, bound)| match bound {
                BoundName::Merged(_) => true,
                BoundName::Parameter(_) | BoundName::Unplaced(_) => false,
            })
            .map(|(name, _)| name.clone())
            .collect();
        merged
            .into_iter()
            .filter_map(|name| {
                let answer = self.cached_name(&name)?;
                Some((name, answer))
            })
            .collect()
    }

    /// The names the joins of the current block among `sources` of
    /// `from_source_order` merge, each as [`Self::merged_among`] answers
    /// it there.
    pub(super) fn merged_names_among(
        &self,
        sources: std::ops::Range<usize>,
    ) -> BTreeMap<IdentKey, CachedName> {
        self.bindings
            .iter()
            .filter_map(|(name, bound)| match bound {
                BoundName::Merged(column) => {
                    let answer = self.merged_among(name, *column, sources.clone())?;
                    Some((name.clone(), answer))
                }
                BoundName::Parameter(_) | BoundName::Unplaced(_) => None,
            })
            .collect()
    }

    /// Lower `stmt` with name-resolution state of its own: the name
    /// cache, the FROM scope, its aliases and its source order start
    /// empty and are restored on exit, so nothing `stmt` resolves is
    /// visible after it and nothing resolved before it is visible in
    /// it. No correlation frame is pushed: a correlated reference in
    /// `stmt` keeps the depth it has in the enclosing statement. Used
    /// as it is for a branch of a set operation, whose enclosing scope
    /// is the set operation's own.
    pub(super) fn lower_stmt_with_own_names(
        &mut self,
        stmt: &AstStmt,
    ) -> Result<RelPlan, LowerError> {
        self.naming_parameters(stmt, |this| {
            this.with_own_names(|this| this.lower_stmt(stmt))
        })
    }

    /// [`Self::lower_stmt_with_own_names`] of a query.
    pub(super) fn lower_query_with_own_names(
        &mut self,
        query: &AstQuery,
    ) -> Result<RelPlan, LowerError> {
        self.naming_parameters(query, |this| {
            this.with_own_names(|this| this.lower_query(query))
        })
    }

    /// Run `lower` with what `stmt`, the block being entered, reads of the
    /// parameters' names known.
    fn naming_parameters<'s, T>(
        &mut self,
        stmt: impl Into<StatementRef<'s>>,
        lower: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let names_parameters = !self.object_parameters.is_empty();
        if names_parameters {
            let reads = self.parameter_names_read_in(stmt.into());
            self.parameter_name_reads.push(reads);
        }
        let lowered = lower(self);
        if names_parameters {
            self.parameter_name_reads.pop();
        }
        lowered
    }

    /// What `stmt`, the query of the block being entered, reads by qualifier
    /// of the names of the policy's or the function's parameters.
    fn parameter_names_read_in(&self, stmt: StatementRef<'_>) -> QualifiedReads {
        let mut reads = Vec::new();
        crate::ir::dynamic_sql::statement_column_reads(stmt, &mut |read| {
            let Some(qualifier) = &read.qualifier else {
                return;
            };
            let name = self.column_at(read.name.span);
            if self.object_parameters.iter().any(|one| one.name == name) {
                reads.push((self.qualifier_alias(qualifier.span), name));
            }
        });
        QualifiedReads {
            level: self.outer_alias_frames.len(),
            reads,
        }
    }

    /// Run `lower` with the block's name-resolution tables of its own, as
    /// [`Self::lower_stmt_with_own_names`] lowers a statement.
    pub(super) fn with_own_names<T>(&mut self, lower: impl FnOnce(&mut Self) -> T) -> T {
        let saved_bindings = std::mem::take(&mut self.bindings);
        let saved_remembered = std::mem::take(&mut self.remembered);
        let saved_unattributed = std::mem::take(&mut self.unattributed);
        let saved_from_scope = std::mem::take(&mut self.from_scope);
        let saved_aliases = std::mem::take(&mut self.from_aliases);
        let saved_order = std::mem::take(&mut self.from_source_order);
        let saved_clause = std::mem::take(&mut self.clause);
        let saved_hierarchy = self.hierarchy.take();
        let result = lower(self);
        self.hierarchy = saved_hierarchy;
        self.bindings = saved_bindings;
        self.remembered = saved_remembered;
        self.unattributed = saved_unattributed;
        self.from_scope = saved_from_scope;
        self.from_aliases = saved_aliases;
        self.from_source_order = saved_order;
        self.clause = saved_clause;
        result
    }

    /// The FROM sources of the current block the clause being lowered
    /// reads first, in FROM order.
    pub(super) fn sources_in_scope(&self) -> &[crate::ast::NodeId] {
        let first = match self.clause.sources {
            ClauseSources::Block => 0,
            ClauseSources::Join { first, .. } => first.sources,
            ClauseSources::NoSource => return &[],
        };
        self.from_source_order.get(first..).unwrap_or(&[])
    }

    /// Lower `condition`, a join's: the sources of the join's two sides,
    /// those from `first` on, are read first. `then_earlier` says the
    /// sources written before them are read next: the join is of a FROM
    /// item's own chain, not inside parentheses.
    pub(super) fn lower_join_condition(
        &mut self,
        condition: &AstExpr,
        first: ScopeMark,
        then_earlier: bool,
    ) -> Result<ScalarExpr, LowerError> {
        let sources = ClauseSources::Join {
            first,
            then_earlier,
        };
        let enclosing = std::mem::replace(&mut self.clause.sources, sources);
        let lowered = self.lower_expr(condition, None);
        self.clause.sources = enclosing;
        lowered
    }

    /// Lower `f` in a clause where a row of the block's DML target
    /// exists: the target is a source there, standing as `row` says.
    pub(super) fn with_target_row<T>(
        &mut self,
        row: TargetRow,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let enclosing = std::mem::replace(&mut self.clause.target, row);
        let lowered = f(self);
        self.clause.target = enclosing;
        lowered
    }
}
