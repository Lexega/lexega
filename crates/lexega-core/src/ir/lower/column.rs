// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Column references: literals, names, positions, returned and proposed rows,
//! enclosing scopes and the columns a scope knows.

use super::*;
use crate::ast::{AstColumnRef, AstExpr, AstFunctionArg, AstLiteral};
use crate::context::node_metadata::IdentKey;
use crate::ir::column::{ColumnId, ColumnName, WrittenColumn};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{MergedRead, RelationAlias, ResolvedFunc};
use crate::ir::scalar::{BinOpKind, Lit, ScalarExpr, ScopeId};
use crate::ir::slice_span;
use crate::lexer::Span;

impl<'src> LowerCtx<'src> {
    pub(super) fn lower_literal(&self, lit: &AstLiteral) -> ScalarExpr {
        // A money literal is its amount: the number after the currency
        // sign, whose span the literal takes.
        let span = match lit {
            AstLiteral::Money { amount_span, .. } => *amount_span,
            AstLiteral::Number { .. }
            | AstLiteral::String { .. }
            | AstLiteral::Adjacent { .. }
            | AstLiteral::StringWithJinja { .. }
            | AstLiteral::Boolean { .. }
            | AstLiteral::Null { .. }
            | AstLiteral::Interval { .. } => lit.span(),
        };
        let raw = slice_span(self.source, span).unwrap_or("");
        let value = match lit {
            AstLiteral::Null { .. } => Lit::Null,
            AstLiteral::Boolean { .. } => Lit::Bool(raw.eq_ignore_ascii_case("true")),
            AstLiteral::Number { .. } | AstLiteral::Money { .. } => {
                if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                    Lit::Float(raw.to_string())
                } else {
                    Lit::Integer(raw.to_string())
                }
            }
            AstLiteral::Interval {
                value,
                leading,
                trailing,
                ..
            } => Lit::Interval {
                written: raw.to_string(),
                length: crate::facts::extract::interval_literal_value(
                    self.source,
                    *value,
                    *leading,
                    *trailing,
                ),
            },
            AstLiteral::String { .. } | AstLiteral::StringWithJinja { .. } => {
                Lit::Str(raw.to_string())
            }
            // Strings the dialect joins: one string of their joined value.
            AstLiteral::Adjacent { parts } => Lit::Str(
                crate::ir::span_extract::joined_string_literal_text(parts, self.source)
                    .unwrap_or_else(|| raw.to_string()),
            ),
        };
        ScalarExpr::Lit { value, span }
    }

    pub(super) fn lower_column_ref(
        &mut self,
        cref: &AstColumnRef,
        aliases: Option<&AliasMap>,
    ) -> ScalarExpr {
        // A bare name the lexer marks as a variable (`@v`, `@@v`) is the
        // variable.
        let marked = match cref.name.kind {
            crate::ast::AstIdentifierKind::Variable => cref.qualifier.is_none(),
            // A column named `default`, where no value goes.
            crate::ast::AstIdentifierKind::Name | crate::ast::AstIdentifierKind::Default => false,
        };
        if marked {
            let written = slice_span(self.source, cref.name.span).unwrap_or("");
            let name = self.column_at(cref.name.span);
            return self.variable_read(name, written, false, cref.name.span);
        }
        let qualifier = cref.qualifier.as_ref().map(|q| q.span);
        let Some((source, column, fields)) = qualifier.and_then(|q| self.struct_path(q)) else {
            return self.lower_column_at(qualifier, cref.name.span, aliases);
        };
        let base = self.lower_column_at(source, column, aliases);
        let path = fields
            .into_iter()
            .chain([cref.name.span])
            .map(|field| {
                let name = slice_span(self.source, field).unwrap_or("");
                crate::ir::scalar::FieldStep::Field(name.to_string())
            })
            .collect();
        ScalarExpr::FieldAccess {
            base: Box::new(base),
            path,
            cast: None,
            span: Span {
                start: source.unwrap_or(column).start,
                end: cref.name.span.end,
            },
        }
    }

    /// A dotted qualifier at `qualifier` that is a struct path: its last
    /// segment names nothing a column is read through. Returns the
    /// qualifier of the path's column (`None` for a bare one), the
    /// column, and the fields between it and the reference's last name.
    /// A first segment that is a lambda parameter is the column, the
    /// innermost binding of its name. Where the first segment names
    /// something a column is read through, the column is the segment
    /// after it. Where no segment does, the column is the first segment,
    /// a bare name of the block, only if the catalog declares it a
    /// column of the block's one FROM item, no source of an enclosing
    /// block is readable, and no DML target is, beside which a qualifier
    /// that names no source may be the target's proposed, prior or new
    /// row. A path whose last qualifier segment names a source is that
    /// source's column, whatever precedes it.
    pub(super) fn struct_path(&self, qualifier: Span) -> Option<(Option<Span>, Span, Vec<Span>)> {
        let raw = slice_span(self.source, qualifier)?;
        let segments = crate::ir::utils::dotted_name_segments(raw, qualifier.start);
        let (head, rest) = segments.split_first()?;
        if self.lambda_parameter(&self.column_at(*head)).is_some() {
            return Some((None, *head, rest.to_vec()));
        }
        let last = rest.last().unwrap_or(head);
        if self.reads_through(&self.ident_at(*last, crate::dialect::NameKind::TableAlias)) {
            return None;
        }
        if self.reads_through(&self.ident_at(*head, crate::dialect::NameKind::TableAlias)) {
            let (column, fields) = rest.split_first()?;
            return Some((Some(*head), *column, fields.to_vec()));
        }
        let one_source = matches!(self.from_source_order.as_slice(), [_]);
        let alone = self.outer_source_frames.iter().all(|frame| {
            frame.siblings || frame.scopes.iter().all(|scope| scope.sources.is_empty())
        });
        let bare = one_source
            && alone
            && self.dml_targets.is_empty()
            && segments.iter().all(|segment| {
                segment.start < segment.end
                    && !self.reads_through(
                        &self.ident_at(*segment, crate::dialect::NameKind::TableAlias),
                    )
            })
            && self
                .classify_unqualified_column_resolution(
                    &self.ident_at(*head, crate::dialect::NameKind::Column),
                    &self.from_source_order,
                )
                .known_source()
                .is_some();
        bare.then(|| (None, *head, rest.to_vec()))
    }

    /// Whether a column is read through `qualifier`: a pattern variable,
    /// a source, DML target or proposed row of the current block or of
    /// an enclosing one, or the alias the scope entries of a wrapper
    /// carry.
    pub(super) fn reads_through(&self, qualifier: &IdentKey) -> bool {
        let pattern_variable = self
            .match_recognize_symbols
            .as_ref()
            .is_some_and(|symbols| symbols.lookup(qualifier).is_some());
        pattern_variable
            || self.named_in_blocks(qualifier).next().is_some()
            || self
                .from_scope
                .iter()
                .chain(
                    self.outer_from_scope_frames
                        .iter()
                        .flat_map(|frame| frame.iter()),
                )
                .any(|entry| entry.source_alias.as_ref() == Some(qualifier))
    }

    /// The name a column reference's qualifier at `qualifier` reads a
    /// source under: its last segment.
    pub(super) fn qualifier_alias(&self, qualifier: Span) -> IdentKey {
        qualifier_alias_of(slice_span(self.source, qualifier).unwrap_or(""))
    }

    /// SQL Server's graph `MATCH`: the conjunction of its patterns. A
    /// fixed step from a node through an edge to a node is the comparison
    /// of the graph columns it joins, `from.$node_id = edge.$from_id AND
    /// edge.$to_id = to.$node_id`; a path of any length is opaque.
    pub(super) fn lower_graph_match(
        &mut self,
        patterns: &[crate::ast::AstGraphPattern],
        span: Span,
        aliases: Option<&AliasMap>,
    ) -> ScalarExpr {
        use crate::ast::{AstGraphDirection, AstGraphPattern};
        let mut conjuncts = Vec::new();
        for pattern in patterns {
            match pattern {
                AstGraphPattern::Steps { first, steps, .. } => {
                    let mut before = first;
                    for step in steps {
                        let (from, to) = match step.direction {
                            AstGraphDirection::Outgoing => (before, &step.node),
                            AstGraphDirection::Incoming => (&step.node, before),
                        };
                        let joins = [
                            (&from.alias, "$node_id", &step.edge, "$from_id"),
                            (&step.edge, "$to_id", &to.alias, "$node_id"),
                        ];
                        for (left, left_column, right, right_column) in joins {
                            let left_qualifier = slice_span(self.source, left.span).unwrap_or("");
                            let left = self.lower_column_named(
                                Some(left_qualifier),
                                left_column,
                                left.span,
                                aliases,
                            );
                            let right_qualifier = slice_span(self.source, right.span).unwrap_or("");
                            let right = self.lower_column_named(
                                Some(right_qualifier),
                                right_column,
                                right.span,
                                aliases,
                            );
                            conjuncts.push(ScalarExpr::BinOp {
                                op: BinOpKind::Cmp(crate::ir::scalar::ComparisonOp::Eq),
                                left: Box::new(left),
                                right: Box::new(right),
                                span: step.span,
                            });
                        }
                        before = &step.node;
                    }
                }
                AstGraphPattern::ShortestPath { span, .. }
                | AstGraphPattern::LastNodesEqual { span, .. } => {
                    conjuncts.push(ScalarExpr::Opaque {
                        span: *span,
                        reason: crate::ir::scalar::OpaqueScalarReason::GraphPath,
                    });
                }
            }
        }
        match conjuncts.len() {
            1 => conjuncts.remove(0),
            _ => ScalarExpr::LogicalChain {
                op: crate::ir::scalar::LogicalOp::And,
                operands: conjuncts,
                span,
            },
        }
    }

    /// The column the name at `name_span` reads, qualified by the text at
    /// `qualifier` or bare.
    pub(super) fn lower_column_at(
        &mut self,
        qualifier: Option<Span>,
        name_span: Span,
        aliases: Option<&AliasMap>,
    ) -> ScalarExpr {
        let raw_name = slice_span(self.source, name_span).unwrap_or("");
        let qualifier = qualifier.map(|q| slice_span(self.source, q).unwrap_or(""));
        self.lower_column_named(qualifier, raw_name, name_span, aliases)
    }

    /// [`Self::lower_column_at`] of the column named `raw_name` as written,
    /// read at `name_span`: a name the statement writes there, or one a
    /// construct reads without writing it (a graph table's `$node_id`).
    pub(super) fn lower_column_named(
        &mut self,
        qualifier: Option<&str>,
        raw_name: &str,
        name_span: Span,
        aliases: Option<&AliasMap>,
    ) -> ScalarExpr {
        let name = IdentKey::new_as(raw_name, NameKind::Column);
        // Compute the qualifier's table-scope alias (last segment of
        // the qualifier path) up front: `from_scope` resolution uses
        // it for qualified refs, and the allocate-on-first-use
        // fallback uses it to look up the FROM source's `NodeId` in
        // `from_aliases` so the column is born with the correct
        // `ColumnOrigin::Table { table_node }`.
        let qualifier_alias: Option<IdentKey> = qualifier.map(qualifier_alias_of);
        // MATCH_RECOGNIZE intercept: when an
        // expression inside a MEASURES / DEFINE clause carries a
        // qualifier that matches one of the per-MR-node interned
        // pattern variables, emit `PatternVarRef` instead of a
        // plain `Column`. The underlying ColumnId is resolved
        // against the inner row source's column-name scope (the
        // qualifier names a pattern variable, not a relation, so
        // unqualified scope lookup is the right resolution path).
        let mr_symbol = qualifier_alias.as_ref().and_then(|q| {
            self.match_recognize_symbols
                .as_ref()
                .and_then(|t| t.lookup(q))
        });
        if let Some(symbol) = mr_symbol {
            if let Some(column) = self.resolve_from_scope(None, &name) {
                return ScalarExpr::PatternVarRef {
                    symbol,
                    column,
                    span: name_span,
                };
            }
            // Symbol-qualified reference to an unknown column on
            // the inner source. Allocate against the leftmost FROM
            // source (the inner row source — MR has exactly one
            // input). If no source is registered (defensive), fall
            // through to the generic path, which leaves the column
            // unattributed.
            if let Some(source) = self.from_source_order.first().copied() {
                // Raw source text (quote-preserving for case-sensitive
                // identifiers) — see `alloc_table_col`'s contract.
                let fresh = self.alloc_source_col(source, raw_name, name_span);
                return ScalarExpr::PatternVarRef {
                    symbol,
                    column: fresh,
                    span: name_span,
                };
            }
        }
        // In a `RETURNING` list `old` and `new`, where they name nothing
        // in scope, name a version of the returned row.
        let version = qualifier.and_then(|q| Some((q, self.returned_row_version(q)?)));
        if let Some((q, (depth, version, target))) = version {
            return self
                .lower_row_version_column(version, depth, target, &name, q, raw_name, name_span);
        }
        // What the block binds or remembers a bare name as, the select
        // alias of the name readable in the clause, and what the block's
        // joins make of the name among the sources in scope.
        let (cached, alias) = match qualifier_alias {
            None => (
                self.cached_name(&name),
                aliases.and_then(|am| am.named(&name)),
            ),
            Some(_) => (None, None),
        };
        let merged = match cached {
            Some(CachedName::Merged(_) | CachedName::Ambiguous) => cached,
            Some(CachedName::Parameter(_) | CachedName::Unattributed(_)) | None => None,
        };
        let written = self.returned_written_column(qualifier_alias.as_ref(), &name);
        let quoted = is_quoted(raw_name);
        // A bare name that is no lambda parameter or column the statement
        // writes is, first, a value the block's `CONNECT BY` makes; then a
        // variable or routine parameter declared around the statement,
        // where no source in scope is known to hold a column of the name,
        // read as `:v` is.
        let bare = qualifier_alias.is_none()
            && written.is_none()
            && self.lambda_parameter(&name).is_none();
        if bare {
            if let Some(read) = self.object_parameter(&name, merged, quoted, name_span) {
                return read;
            }
            if let Some(column) = self.hierarchy_column(&name, name_span) {
                return ScalarExpr::Column {
                    column,
                    span: name_span,
                };
            }
            if self.reads_declared(&name, merged, quoted) {
                return self.variable_read(name, raw_name, false, name_span);
            }
        }
        // What holds a bare name among the sources in scope in the
        // clause is asked once, here for a name read directly in a
        // `RETURNING` list over FROM items and below for any other. In
        // such a list a name several sources hold is ambiguous.
        // Otherwise a written column wins over every other name; a query
        // nested in the list resolves the name in its own block first
        // (below). A function written bare is no column.
        let returned_directly = qualifier_alias.is_none()
            && self.system_value(&name, merged, quoted).is_none()
            && !matches!(cached, Some(CachedName::Parameter(_)))
            && self.clause.target == TargetRow::Returned
            && !self.from_source_order.is_empty();
        let mut held = match returned_directly {
            true => Some(self.held_in_clause(&name, merged, alias.is_some(), quoted)),
            false => None,
        };
        if let Some((Holder::Several, _)) = held {
            return ScalarExpr::Column {
                column: self.alloc_unattributed_col(None, raw_name, name_span, true),
                span: name_span,
            };
        }
        if let Some((0, column)) = written {
            return ScalarExpr::Column {
                column: self.returned_column(column, &name, raw_name, name_span),
                span: name_span,
            };
        }
        // Next, a bare name there that the target holds is the target's
        // column.
        let target = self.block_dml_target();
        let returned_of = match held {
            Some((Holder::Of(node), _)) if Some(node) == target => target,
            Some((
                Holder::Listed(_)
                | Holder::Alias
                | Holder::Of(_)
                | Holder::Several
                | Holder::Unknown
                | Holder::Absent,
                _,
            ))
            | None => None,
        };
        if let Some(target) = returned_of {
            let column = match self.returned_unlisted_column(target, &name, raw_name, name_span) {
                Some(written) => written,
                None => self.alloc_source_col(target, raw_name, name_span),
            };
            return ScalarExpr::Column {
                column,
                span: name_span,
            };
        }
        // Scope-aware column resolution. When the
        // reference can be resolved against the current SELECT's
        // FROM scope, reuse the ColumnId the source node already
        // owns. This prevents a fresh Table-origin orphan from
        // being allocated and then leaking into `BindingTable` and
        // the lineage walk.
        //
        // Resolution order:
        //   1. Qualified `alias.col`: look up by (last-segment of
        //      qualifier, column name) against `from_scope`.
        //   2. Unqualified `col`: a lambda parameter or a `USING`
        //      join's merged column, then the first-matching scope
        //      entry by column name, then a name the cache holds as
        //      unattributed.
        //   3. Unresolved: allocate-on-first-use.
        //      - Qualified refs still use `from_aliases` when the
        //        qualifier resolves to a known source alias.
        //      - Unqualified refs only stamp to a concrete source
        //        NodeId when exactly one FROM source is in scope.
        //        With multiple sources the column is unattributed, to
        //        avoid fabricating a leftmost-source attribution for
        //        ambiguous references.
        if let Some(q_alias) = qualifier_alias.as_ref() {
            if let Some(id) = self.resolve_from_scope(Some(q_alias), &name) {
                return ScalarExpr::Column {
                    column: id,
                    span: name_span,
                };
            }
            if let Some((scope, id)) = self.resolve_outer_from_scope(Some(q_alias), &name) {
                // Correlated reference: emit a first-class `OuterRef`
                // carrying the correlation depth, instead of
                // a plain `Column` that hides the cross-scope binding.
                return ScalarExpr::OuterRef {
                    scope,
                    column: id,
                    span: name_span,
                };
            }
            // Qualified ref not resolvable via from_scope (the source
            // is a Scan / CteRef whose columns are themselves
            // dynamic) — fall through to the allocator. The
            // alias→source-NodeId map populated by FROM lowering
            // gives us the correct `table_node` so the orphan is
            // born already routed.
        } else {
            // A lambda parameter is the innermost binding of its name,
            // read from the lambda's body or from a query nested in it.
            if let Some((depth, column)) = self.lambda_parameter(&name) {
                return match depth {
                    0 => ScalarExpr::Column {
                        column,
                        span: name_span,
                    },
                    _ => ScalarExpr::OuterRef {
                        scope: ScopeId(depth),
                        column,
                        span: name_span,
                    },
                };
            }
            // A bare, unquoted name the dialect documents as a function with
            // no parentheses is a nullary call, where it is reserved or no
            // source in scope is known to hold a column of the name. Every
            // other bare name is a column.
            if let Some(id) = self.system_value(&name, merged, quoted) {
                return ScalarExpr::FuncCall {
                    func: ResolvedFunc::Resolved {
                        id,
                        span: name_span,
                    },
                    args: Vec::new(),
                    named_args: Vec::new(),
                    distinct: false,
                    span: name_span,
                    non_values: Vec::new(),
                };
            }
            // In a sort key that is the name alone, the block's output of
            // the name comes next.
            let first = match alias {
                Some((AliasPrecedence::OutputFirst, output)) => Some(output),
                Some((AliasPrecedence::ColumnFirst, _)) | None => None,
            };
            if let Some(column) = first {
                return ScalarExpr::Column {
                    column,
                    span: name_span,
                };
            }
            // Then what holds the name among the sources in scope.
            let (holder, target) = match held {
                Some(asked) => asked,
                None => self.held_in_clause(&name, merged, alias.is_some(), quoted),
            };
            held = Some((holder, target));
            let read = match (holder, cached) {
                // A column the sources list: a merged column, which the
                // name reads in place of the two columns it merges, or
                // one a source or a wrapper lists.
                (Holder::Listed(column), _) => Some(column),
                // The column of no source the clause's scope remembers
                // the name as: nothing lists the name since.
                (
                    Holder::Alias
                    | Holder::Of(_)
                    | Holder::Several
                    | Holder::Unknown
                    | Holder::Absent,
                    Some(CachedName::Unattributed(column)),
                ) => Some(column),
                // Lateral SELECT-list alias resolution: a select alias
                // of the name, readable in `WHERE`, `GROUP BY`, `HAVING`,
                // `QUALIFY` and a later select item. A column of no
                // source a clause of the block has read the name as, or
                // one a source of the block has registered under the
                // name, is a source column that shadows the alias, and
                // is what the name reads.
                (Holder::Alias, _) => {
                    let unplaced = match self.bindings.get(&name) {
                        Some(BoundName::Unplaced(column)) => Some(*column),
                        Some(BoundName::Parameter(_) | BoundName::Merged(_)) | None => None,
                    };
                    unplaced
                        .or_else(|| self.registered_column(&name, &self.from_source_order))
                        .or(alias.map(|(_, output)| output))
                }
                // A name a join of the block merges that several sources
                // hold is one column of no source, whatever reads it.
                (Holder::Several, Some(CachedName::Merged(_) | CachedName::Ambiguous)) => {
                    Some(self.alloc_unattributed_col(None, raw_name, name_span, true))
                }
                (Holder::Several, Some(CachedName::Parameter(_)) | None)
                | (
                    Holder::Of(_) | Holder::Unknown | Holder::Absent,
                    Some(CachedName::Parameter(_) | CachedName::Merged(_) | CachedName::Ambiguous)
                    | None,
                ) => None,
            };
            if let Some(column) = read {
                return ScalarExpr::Column {
                    column,
                    span: name_span,
                };
            }
        }
        // No scope entry, cached name or alias of this block answered. A
        // query nested in a `RETURNING` list reads a written column as a
        // correlated reference through a qualifier that names no source
        // (the target). A bare name reads it where the blocks around the
        // query give the name to the statement's target (below).
        if let (Some((depth, column)), Some(_)) = (written, qualifier_alias.as_ref()) {
            return ScalarExpr::OuterRef {
                scope: ScopeId(depth),
                column: self.returned_column(column, &name, raw_name, name_span),
                span: name_span,
            };
        }
        // Allocate-on-first-use fallback. `correlation_depth` is
        // set when a qualified reference resolves to an ENCLOSING scope's
        // source (via `outer_alias_frames`) or to the DML target of an
        // enclosing statement rather than the local FROM —
        // a correlated reference to a base table, whose columns are
        // allocated on demand and never registered in `from_scope` (so
        // `resolve_outer_from_scope` cannot see them). The value is the
        // 1-based correlation depth, lockstep with `resolve_outer_from_scope`
        // (both outer stacks are pushed together in `lower_stmt_in_fresh_scope`).
        let mut correlation_depth: Option<u32> = None;
        // `column_name` carries raw source text (quote-preserving
        // for case-sensitive identifiers) — see `alloc_table_col`.
        // The IdentKey-canonical form is derived for `display_name`
        // inside the helper.
        let col_name = raw_name.to_string();

        // A qualifier that names the row a conflict action's `INSERT`
        // proposes reads that row's column, from a nested query as a
        // correlated reference. A name the row's column aliases do not
        // have is unattributed, below.
        let proposed = qualifier_alias
            .as_ref()
            .and_then(|q_alias| self.qualified_proposed_row(q_alias));
        if let Some(depth) = proposed {
            if let Some(column) = self.proposed_column(&name, &col_name, name_span) {
                return self.proposed_read(depth, column, name_span);
            }
        }

        // Resolve the source `NodeId` only when a concrete
        // source can be identified without inventing one.
        // Ambiguous unqualified refs (multiple FROM sources
        // where the catalog can't disambiguate, or no catalog
        // attached) and unknown qualified refs are
        // unattributed.
        //
        // Catalog-driven disambiguation: when multiple FROM
        // sources are in scope and a `catalog_index` is
        // attached, classify the unqualified reference via
        // `classify_unqualified_column_resolution`. Unique
        // matches route the binding to the source's scan
        // node (so taint / lineage / nullability seeded at
        // that Scan reach the output column); ambiguous
        // matches are unattributed AND record `is_ambiguous`
        // on the public `ColumnReferenceEvent` so
        // `CAT-COL-AMBIGUOUS` fires. The DML target named in the
        // block is one of the sources in the clauses where a row
        // of it exists.
        let mut ambiguous_unqualified = false;
        // A bare name no scope can have, charged to no source, read over
        // sources in scope that include a table the catalog knows: the
        // catalog's tables there lack it.
        let mut lacked_by_tables = false;
        let source = if let Some(q_alias) = qualifier_alias.as_ref() {
            match self.qualified_source(q_alias) {
                // A source of this block, or the DML target
                // named in it.
                Some((0, node)) => Some(node),
                // Correlated reference into an enclosing scope.
                Some((depth, node)) => {
                    correlation_depth = Some(depth);
                    Some(node)
                }
                None => None,
            }
        } else if let Some((local, target)) = held {
            // Where no source in scope in the clause can have the name,
            // the scopes around them are asked.
            let around = match local {
                Holder::Absent => self.enclosing_column(&name, quoted),
                Holder::Listed(_)
                | Holder::Alias
                | Holder::Of(_)
                | Holder::Several
                | Holder::Unknown => Enclosing::Absent,
            };
            // Written inside a conflict action whose row alias lists it,
            // a name is that column of the proposed row before it is the
            // target's or no scope's.
            let to_proposed = match (local, &around) {
                (Holder::Of(node), _) => Some(node) == target.beside,
                (Holder::Absent, Enclosing::Absent) => true,
                (
                    Holder::Absent,
                    Enclosing::Listed(..)
                    | Enclosing::Of(..)
                    | Enclosing::Ambiguous(_)
                    | Enclosing::Unchosen(_)
                    | Enclosing::Alias,
                )
                | (Holder::Listed(_), _)
                | (Holder::Alias, _)
                | (Holder::Several, _)
                | (Holder::Unknown, _) => false,
            };
            let aliased = match to_proposed {
                true => self.proposed_alias_column(&name),
                false => None,
            };
            match aliased {
                Some(AliasedColumn::Written(depth, column)) => {
                    return self.proposed_read(depth, column, name_span);
                }
                Some(AliasedColumn::Unplaced(alias)) => {
                    let alias = slice_span(self.source, alias).unwrap_or("");
                    return ScalarExpr::Column {
                        column: self.alloc_unattributed_col(
                            Some(alias),
                            &col_name,
                            name_span,
                            false,
                        ),
                        span: name_span,
                    };
                }
                None => {}
            }
            match (local, around) {
                (Holder::Of(node), _) => Some(node),
                (Holder::Several, _) => {
                    ambiguous_unqualified = true;
                    None
                }
                // A column the sources list and an alias were read above.
                (Holder::Listed(column), _) => {
                    return ScalarExpr::Column {
                        column,
                        span: name_span,
                    };
                }
                (Holder::Alias, _) | (Holder::Unknown, _) => None,
                // A column of the sources written before the join whose
                // condition this is.
                (Holder::Absent, Enclosing::Listed(0, column)) => {
                    return ScalarExpr::Column {
                        column,
                        span: name_span,
                    };
                }
                (Holder::Absent, Enclosing::Of(0, node)) => Some(node),
                // Correlated reference by a bare name.
                (Holder::Absent, Enclosing::Listed(depth, column)) => {
                    return ScalarExpr::OuterRef {
                        scope: ScopeId(depth),
                        column,
                        span: name_span,
                    };
                }
                (Holder::Absent, Enclosing::Of(depth, node)) => {
                    // Given to the target of the statement whose
                    // `RETURNING` list this query is nested in, the name
                    // reads the column that statement writes under it.
                    let rewritten = match written {
                        Some((out, column))
                            if out == depth && self.returned_target() == Some(node) =>
                        {
                            Some(column)
                        }
                        Some(_) | None => None,
                    };
                    if let Some(column) = rewritten {
                        return ScalarExpr::OuterRef {
                            scope: ScopeId(depth),
                            column: self.returned_column(column, &name, raw_name, name_span),
                            span: name_span,
                        };
                    }
                    correlation_depth = Some(depth);
                    Some(node)
                }
                // A scope around has the name twice, or on no source
                // lowering can choose: the column of no source of that
                // scope's block, of this one for the sources written
                // before a join, and from a block out read as a
                // correlated reference.
                (
                    Holder::Absent,
                    around @ (Enclosing::Ambiguous(depth) | Enclosing::Unchosen(depth)),
                ) => {
                    ambiguous_unqualified = matches!(around, Enclosing::Ambiguous(_));
                    let outer = match depth {
                        0 => None,
                        _ => self.alloc_enclosing_unattributed_col(
                            depth,
                            &col_name,
                            name_span,
                            ambiguous_unqualified,
                        ),
                    };
                    if let Some(column) = outer {
                        return ScalarExpr::OuterRef {
                            scope: ScopeId(depth),
                            column,
                            span: name_span,
                        };
                    }
                    None
                }
                // A select alias of a block out: a column of no source.
                (Holder::Absent, Enclosing::Alias) => None,
                // No scope can have the name. It is a FROM item's row where
                // the dialect reads it so. The only source in scope is
                // charged with it where it is a table or no row of the
                // target exists, else what holds the target's row unless
                // the name names a row in scope (a whole-row reference).
                // Otherwise the name is a column of no source, which the
                // tables in scope lack unless it names a row in scope.
                (Holder::Absent, Enclosing::Absent) => {
                    if let Some(row) = self.row_named(&name, name_span) {
                        return row;
                    }
                    match (self.sources_in_scope(), target.row) {
                        ([only], row)
                            if row.is_none() || self.scan_table_refs.contains_key(only) =>
                        {
                            Some(*only)
                        }
                        (_, Some(row)) if self.named_in_blocks(&name).next().is_none() => Some(row),
                        (_, Some(_)) => None,
                        (sources, None) => {
                            lacked_by_tables = self.reads_a_table(sources)
                                && self.named_in_blocks(&name).next().is_none();
                            None
                        }
                    }
                }
            }
        } else {
            None
        };
        // A qualifier that names a pivot of unlisted values does not say
        // the name is a column of the pivoted table.
        let source = source.filter(|node| !self.may_be_a_pivoted_value(*node, &name, quoted));
        let id = match source {
            Some(node) => match self.returned_unlisted_column(node, &name, raw_name, name_span) {
                Some(written) => written,
                None => self.alloc_source_col(node, &col_name, name_span),
            },
            None => {
                let written = qualifier;
                // A qualifier no source, target or pattern goes by may be a
                // variable that holds a row.
                let row = match (written, &qualifier_alias) {
                    (Some(row), Some(alias)) if !self.reads_through(alias) => Some(row),
                    (Some(_) | None, Some(_) | None) => None,
                };
                if let Some(row) = row {
                    if let Some(field) = self.field_read(row, raw_name, name_span) {
                        return field;
                    }
                }
                let fresh = self.alloc_unattributed_col(
                    written,
                    &col_name,
                    name_span,
                    ambiguous_unqualified,
                );
                // `NEW.email`, or `NEW` whole, in a trigger's body.
                let rows = self.relations.trigger_rows(written.unwrap_or(&col_name));
                if let Some(rows) = rows {
                    self.seed_row_column(fresh, written.map(|_| &name), rows);
                } else if lacked_by_tables {
                    self.record_column_presence(fresh, &name, false);
                }
                // The block has read the name as a column, and the
                // answer is kept for the clause's scope.
                if qualifier_alias.is_none() {
                    self.bindings
                        .entry(name.clone())
                        .or_insert(BoundName::Unplaced(fresh));
                    self.remember(&name, RememberedAnswer::Unattributed(fresh));
                }
                fresh
            }
        };
        match correlation_depth {
            // Correlated base-table reference resolved via an enclosing
            // scope's alias: emit a first-class `OuterRef`. `id` is the
            // on-demand column allocated against the outer source; base
            // columns are Table-origin (never volatile), so the absence of
            // a shared canonical id across references is immaterial to the
            // determinism analysis and only affects representation.
            Some(depth) => ScalarExpr::OuterRef {
                scope: ScopeId(depth),
                column: id,
                span: name_span,
            },
            None => ScalarExpr::Column {
                column: id,
                span: name_span,
            },
        }
    }

    /// The column `<qualifier>.$<index>` or a bare `$<index>` reads, of
    /// the FROM item the qualifier names or of the block's only FROM
    /// item: the column at that position ([`Self::column_at_position`]).
    /// It is unattributed where the qualifier names no source, a bare one
    /// is written over no source or several, the position is past the
    /// columns the plan fixes, or the item is a wrapper's output: by its
    /// position, or by its written text for `$0`, which names none.
    pub(super) fn lower_positional_column(
        &mut self,
        qualifier: Option<Span>,
        dollar_span: Span,
        index_span: Span,
    ) -> ScalarExpr {
        let span = Span {
            start: dollar_span.start,
            end: index_span.end,
        };
        let written = slice_span(self.source, span).unwrap_or("").to_string();
        let q_raw = qualifier.map(|q| slice_span(self.source, q).unwrap_or(""));
        let source = match q_raw {
            Some(q_raw) => {
                let q_alias = match split_object_ref(q_raw).last() {
                    Some(last) => IdentKey::new_as(last, crate::dialect::NameKind::TableAlias),
                    None => IdentKey::new_as(q_raw, crate::dialect::NameKind::TableAlias),
                };
                self.qualified_source(&q_alias)
            }
            None => match self.from_source_order.as_slice() {
                [only] => Some((0, *only)),
                _ => None,
            },
        };
        let index = slice_span(self.source, index_span)
            .and_then(|raw| raw.parse::<u32>().ok())
            .and_then(|position| position.checked_sub(1));
        let named = source.and_then(|(depth, node)| {
            let at = usize::try_from(index?).ok()?;
            Some((depth, self.column_at_position(node, at, span)?))
        });
        match named {
            Some((0, column)) => ScalarExpr::Column { column, span },
            Some((depth, column)) => ScalarExpr::OuterRef {
                scope: ScopeId(depth),
                column,
                span,
            },
            None => {
                let column = match index {
                    Some(index) => WrittenColumn::Position(index),
                    None => WrittenColumn::Name(written),
                };
                ScalarExpr::Column {
                    column: self.alloc_unattributed(q_raw, column, span, false),
                    span,
                }
            }
        }
    }

    /// The column at position `index` (from 0) of the FROM item `node`,
    /// read at `span`: the column there where the plan fixes the item's
    /// columns; for a table the catalog lists in its order, the column
    /// declared there; else the item's column at the position
    /// ([`Self::alloc_positional_col`]). `None` past the columns the plan
    /// fixes, for a wrapper's output, for the one row of a FROM-less
    /// block, which has no columns, and past what a `u32` counts.
    pub(super) fn column_at_position(
        &mut self,
        node: crate::ast::NodeId,
        index: usize,
        span: Span,
    ) -> Option<ColumnId> {
        match self.positional.get(&node).copied() {
            Some(Positions::Fixed(run)) => return run.get(index),
            Some(Positions::Unknown) => return None,
            None if self.row_sources.contains(&node) => return None,
            None => {}
        }
        if let Some(name) = self.declared_column_at(node, index) {
            return Some(self.alloc_table_col(node, &name, span));
        }
        let index = u32::try_from(index).ok()?;
        Some(self.alloc_positional_col(node, index, span))
    }

    /// The name of the column the catalog declares at position `index`
    /// (from 0) of the table the scan `node` reads, where it lists every
    /// column of the table in their order; none past them, and for any
    /// other source.
    pub(super) fn declared_column_at(
        &self,
        node: crate::ast::NodeId,
        index: usize,
    ) -> Option<String> {
        let table = self.catalogued_table(self.scan_table_refs.get(&node)?)?;
        if !table.columns_in_order {
            return None;
        }
        let column = self.listed_columns(table)?.get(index)?;
        Some(column.name.name.clone())
    }

    /// The column the `USING` name `name` at `span` reads in `side`, as
    /// [`Self::side_name`] answers it: a source's column is registered
    /// on the source, and a name the side has several columns of, or
    /// none the plan knows, is the block's unattributed column of the
    /// name, recorded as ambiguous in the first case. A name no source of a side
    /// can have is a column of the side's only source, else one of none, absent
    /// from the catalog where the side reads a table, as a bare read of it is.
    pub(super) fn resolve_join_side_column(
        &mut self,
        side: &JoinSide<'_>,
        name: &IdentKey,
        span: Span,
    ) -> SideColumn {
        let col_name = slice_span(self.source, span).unwrap_or("").to_string();
        let (column, several) = match self.side_name(side, name, is_quoted(&col_name)) {
            SideName::Column(column) => (column, false),
            SideName::Of(node) => (self.alloc_source_col(node, &col_name, span), false),
            SideName::Several => (
                self.alloc_unattributed_col(None, &col_name, span, true),
                true,
            ),
            SideName::Unlisted => (
                self.alloc_unattributed_col(None, &col_name, span, false),
                false,
            ),
            // The only source of a side is charged with a name it lacks, as a
            // block's only source is.
            SideName::Absent => match self.from_source_order[side.sources.clone()] {
                [only] => (self.alloc_source_col(only, &col_name, span), false),
                ref sources => {
                    let reads_a_table = self.reads_a_table(sources);
                    let column = self.alloc_unattributed_col(None, &col_name, span, false);
                    if reads_a_table {
                        self.record_column_presence(column, name, false);
                    }
                    (column, false)
                }
            },
        };
        SideColumn { column, several }
    }

    /// Whether a table is among `sources`.
    pub(super) fn reads_a_table(&self, sources: &[crate::ast::NodeId]) -> bool {
        sources
            .iter()
            .any(|source| self.scan_table_refs.contains_key(source))
    }

    /// What an unqualified `name` reads among the sources of `side`, one
    /// side of a join: what [`Self::holder`] says holds it in a scope of
    /// the side's sources alone, with what a join on the side makes of
    /// it. The side has several columns of the name where the catalog
    /// shows them: a merged column and a table of the side outside its
    /// join that declares the name, or two tables that declare it. A
    /// `USING` join asks this of each name it lists, written quoted where
    /// `quoted`, and a `NATURAL` join of each name both sides list: a
    /// join merges a name only where neither side has several columns of
    /// it.
    pub(super) fn side_name(&self, side: &JoinSide<'_>, name: &IdentKey, quoted: bool) -> SideName {
        let merged = using_merged_in(
            side.plan,
            name,
            self.allocator.bindings(),
            &self.merge_extents,
        )
        .and_then(|merged| self.merged_among(name, merged, side.sources.clone()));
        let scope = ScopeRead {
            sources: &self.from_source_order[side.sources.clone()],
            entries: self.from_scope.part(side.entries.clone()),
            merged,
            aliased: false,
            quoted,
            target: None,
        };
        match self.holder(name, &scope) {
            Holder::Listed(column) => SideName::Column(column),
            Holder::Of(node) => SideName::Of(node),
            Holder::Several => SideName::Several,
            // A side reads no select alias.
            Holder::Alias | Holder::Unknown => SideName::Unlisted,
            Holder::Absent => SideName::Absent,
        }
    }

    /// While a `RETURNING` list is lowered, the column its statement
    /// writes under `name`, read unqualified or through a qualifier that
    /// names no source in scope (the target), with the number of
    /// subquery boundaries between the list and the reference: 0
    /// directly in the list. A lambda parameter of the name hides it
    /// from a bare reference in the lambda's body.
    pub(super) fn returned_written_column(
        &self,
        qualifier: Option<&IdentKey>,
        name: &IdentKey,
    ) -> Option<(u32, ColumnId)> {
        let hidden = qualifier.is_none() && self.returned_hidden.contains(name);
        if self.returned_written.is_empty() || hidden {
            return None;
        }
        if let Some(q) = qualifier {
            let names_a_source = self.named_in_blocks(q).any(|(_, named)| match named {
                QualifiedName::Source(_) => true,
                QualifiedName::Target(_) | QualifiedName::Proposed => false,
            });
            if names_a_source {
                return None;
            }
        }
        let depth = self
            .outer_alias_frames
            .len()
            .checked_sub(self.returned_frames)?;
        let depth = u32::try_from(depth).ok()?;
        self.returned_written
            .iter()
            .find(|(written, _)| written == name)
            .map(|(_, column)| (depth, *column))
    }

    /// The version of the returned row the qualifier written at
    /// `qualifier` names while a `RETURNING` list is lowered, with the
    /// number of subquery boundaries between the list and the reference
    /// and the statement's target: `old` the stored row, `new` the row
    /// the statement leaves, or the names the list gives them. `None` outside such a list, for any other
    /// qualifier, and where something in scope answers to the name.
    pub(super) fn returned_row_version(
        &self,
        qualifier: &str,
    ) -> Option<(u32, RowVersion, crate::ast::NodeId)> {
        if !self.in_returning {
            return None;
        }
        let segments = split_object_ref(qualifier);
        let [only] = segments.as_slice() else {
            return None;
        };
        let key = IdentKey::new_as(only, crate::dialect::NameKind::TableAlias);
        let version = if key == self.returned_version_names.stored {
            RowVersion::Stored
        } else if key == self.returned_version_names.written {
            RowVersion::Written
        } else {
            return None;
        };
        if self.reads_through(&key) {
            return None;
        }
        let depth = self
            .outer_alias_frames
            .len()
            .checked_sub(self.returned_frames)?;
        let target = self
            .dml_targets
            .iter()
            .rev()
            .find(|target| target.level == self.returned_frames)?;
        Some((u32::try_from(depth).ok()?, version, target.node))
    }

    /// The read at `name_span` of `name` in a `version` of the row the
    /// `RETURNING` list being lowered returns, `depth` subquery
    /// boundaries out, through the qualifier written at `qualifier`.
    /// The stored version holds the column of `target`. The other holds
    /// the column the statement writes under the name, else the
    /// target's. A version the statement's rows do not have holds NULL:
    /// the read is of a column of no source.
    pub(super) fn lower_row_version_column(
        &mut self,
        version: RowVersion,
        depth: u32,
        target: crate::ast::NodeId,
        name: &IdentKey,
        qualifier: &str,
        raw: &str,
        name_span: Span,
    ) -> ScalarExpr {
        let column =
            self.row_version_column(version, target, name, raw, Some(qualifier), name_span);
        match depth {
            0 => ScalarExpr::Column {
                column,
                span: name_span,
            },
            depth => ScalarExpr::OuterRef {
                scope: ScopeId(depth),
                column,
                span: name_span,
            },
        }
    }

    /// The column `name`, written `raw`, holds in a `version` of the row
    /// the statement being read returns, read at `span` through the
    /// qualifier `qualifier`, where one is written. The stored version
    /// holds the column of `target`. The other holds the column the
    /// statement writes under the name, else the target's. A version
    /// the statement's rows do not have holds a column of no source.
    pub(super) fn row_version_column(
        &mut self,
        version: RowVersion,
        target: crate::ast::NodeId,
        name: &IdentKey,
        raw: &str,
        qualifier: Option<&str>,
        span: Span,
    ) -> ColumnId {
        let versions = self.returned_versions;
        let column = match version {
            RowVersion::Stored if versions.stored => Some(self.alloc_source_col(target, raw, span)),
            RowVersion::Written if versions.written => {
                let written = self
                    .returned_written
                    .iter()
                    .find(|(written, _)| written == name)
                    .map(|(_, column)| *column);
                Some(match written {
                    Some(written) => self.returned_column(written, name, raw, span),
                    None => match self.returned_unlisted_column(target, name, raw, span) {
                        Some(unlisted) => unlisted,
                        None => self.alloc_source_col(target, raw, span),
                    },
                })
            }
            RowVersion::Stored | RowVersion::Written => None,
        };
        match column {
            Some(column) => column,
            None => self.alloc_unattributed_col(qualifier, raw, span, false),
        }
    }

    /// The column the `INSERT` being lowered writes under `name`: the
    /// one its column list declares, or, with no column list, the
    /// unplaced column of the name, allocated at its first read, the one
    /// at `span`. `None` where a column list lacks the name, and for a
    /// name the catalog does not declare for a target it knows.
    pub(super) fn inserted_column(&mut self, name: &IdentKey, span: Span) -> Option<ColumnId> {
        let row = self.proposed.as_ref()?;
        let undeclared = row
            .catalogued
            .as_ref()
            .is_some_and(|names| !names.contains(name));
        if undeclared {
            return None;
        }
        if !row.declared.is_empty() {
            return row
                .declared
                .iter()
                .find(|(declared, _)| declared == name)
                .map(|(_, column)| *column);
        }
        if let Some((_, column)) = row.unplaced.iter().find(|(unplaced, _)| unplaced == name) {
            return Some(*column);
        }
        let column = self.alloc_computed_col(row.insert, span, name.clone());
        self.proposed
            .as_mut()?
            .unplaced
            .push((name.clone(), column));
        Some(column)
    }

    /// The column of the row the `INSERT` being lowered proposes that a
    /// reference through the row's name reads as `name`, written `raw`
    /// at `span`. Under a row alias with a column list the name is one
    /// of that list; `None` where the list has no such name. Otherwise
    /// it is a column of the target, as [`Self::proposed_target_column`]
    /// gives it.
    pub(super) fn proposed_column(
        &mut self,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> Option<ColumnId> {
        let row = self.proposed.as_ref()?;
        if row.column_aliases.is_empty() {
            return self.proposed_target_column(name, raw, span);
        }
        row.aliased_column(name)
    }

    /// The proposed row's column for the target's column `name`, written
    /// `raw` at `span`: the column the `INSERT` writes under the name,
    /// else the defaulted column of the name, which holds the target
    /// column's default and is allocated at its first read. A name the
    /// catalog does not declare for a target it knows reads the target's
    /// column, which the catalog's presence check then reports.
    pub(super) fn proposed_target_column(
        &mut self,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> Option<ColumnId> {
        if let Some(column) = self.inserted_column(name, span) {
            return Some(column);
        }
        let row = self.proposed.as_ref()?;
        let undeclared = row
            .catalogued
            .as_ref()
            .is_some_and(|names| !names.contains(name));
        if undeclared {
            let target = row.target;
            return Some(self.alloc_source_col(target, raw, span));
        }
        if let Some((_, column)) = row
            .defaulted
            .iter()
            .find(|(defaulted, _)| defaulted == name)
        {
            return Some(*column);
        }
        let column = self.alloc_computed_col(row.insert, span, name.clone());
        self.proposed
            .as_mut()?
            .defaulted
            .push((name.clone(), column));
        Some(column)
    }

    /// What an unqualified `name` reads as one of the row alias's column
    /// names. `None` outside a conflict action, for a name the list
    /// lacks, and for one the target is known to have, which the name
    /// reads instead: the `INSERT`'s column list or the catalog declares
    /// it.
    pub(super) fn proposed_alias_column(&self, name: &IdentKey) -> Option<AliasedColumn> {
        let row = self.proposed.as_ref()?;
        if !row.readable {
            return None;
        }
        let declared = row.declared.iter().any(|(declared, _)| declared == name);
        let catalogued = row
            .catalogued
            .as_ref()
            .is_some_and(|names| names.contains(name));
        if declared || catalogued {
            return None;
        }
        if !row.column_aliases.contains(name) {
            return None;
        }
        let Some(column) = row.aliased_column(name) else {
            return Some(AliasedColumn::Unplaced(row.alias_span?));
        };
        let depth = self.outer_alias_frames.len().checked_sub(row.level)?;
        Some(AliasedColumn::Written(u32::try_from(depth).ok()?, column))
    }

    /// A read at `span` of `column` of the proposed row, `depth`
    /// subquery boundaries out.
    pub(super) fn proposed_read(&self, depth: u32, column: ColumnId, span: Span) -> ScalarExpr {
        match depth {
            0 => ScalarExpr::Column { column, span },
            depth => ScalarExpr::OuterRef {
                scope: ScopeId(depth),
                column,
                span,
            },
        }
    }

    /// What `VALUES(c)` reads inside `ON DUPLICATE KEY UPDATE`: the
    /// proposed row's column for the target's column `c`, whatever names
    /// a row alias gives the row's columns. `None` for any other call.
    pub(super) fn lower_proposed_values(
        &mut self,
        function: &str,
        args: &[Box<AstFunctionArg>],
    ) -> Option<ScalarExpr> {
        let row = self.proposed.as_ref()?;
        if !(row.readable && row.by_values_function && function.eq_ignore_ascii_case("VALUES")) {
            return None;
        }
        let depth = self.outer_alias_frames.len().checked_sub(row.level)?;
        let depth = u32::try_from(depth).ok()?;
        let [arg] = args else {
            return None;
        };
        let AstFunctionArg::Positional(arg) = arg.as_ref() else {
            return None;
        };
        let AstExpr::Ident { column_ref, .. } = arg.as_ref() else {
            return None;
        };
        if column_ref.qualifier.is_some() {
            return None;
        }
        let span = column_ref.name.span;
        let name = self.column_at(span);
        let raw = slice_span(self.source, span).unwrap_or("").to_string();
        let column = self.proposed_target_column(&name, &raw, span)?;
        Some(self.proposed_read(depth, column, span))
    }

    /// The column a `RETURNING` list reads at `span` for `written`, a
    /// column its statement writes under `name`, written `raw`: what an
    /// `INSERT`'s or a `MERGE`'s list reads under the name, and `written`
    /// in any other statement's.
    pub(super) fn returned_column(
        &mut self,
        written: ColumnId,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> ColumnId {
        match self.returned_insert_column(name, raw, span) {
            Some(column) => column,
            None => self
                .returned_merge_column(name, raw, span)
                .unwrap_or(written),
        }
    }

    /// What the `RETURNING` list of the `MERGE` being lowered reads at
    /// `span` under `name`, written `raw`, a name a branch writes: the one
    /// column every branch leaves under it, else a merge of the columns
    /// the branches write under it and, where a branch writes none, the
    /// target's stored one. One merge per name. `None` outside such a list.
    pub(super) fn returned_merge_column(
        &mut self,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> Option<ColumnId> {
        let row = self.merging.as_ref()?;
        if let Some((_, merge)) = row.merges.iter().find(|(merged, _)| merged == name) {
            return Some(merge.column);
        }
        let (node, target) = (row.node, row.target);
        let mut alternatives: Vec<ColumnId> = Vec::new();
        let mut leaves_stored = false;
        for branch in &row.branches {
            match branch.iter().find(|(written, _)| written == name) {
                Some((_, column)) if !alternatives.contains(column) => alternatives.push(*column),
                Some(_) => {}
                None => leaves_stored = true,
            }
        }
        if leaves_stored {
            alternatives.push(self.alloc_source_col(target, raw, span));
        }
        match alternatives.as_slice() {
            [] => return None,
            [one] => return Some(*one),
            [_, _, ..] => {}
        }
        let column = self.alloc_computed_col(node, span, name.clone());
        if let Some(row) = self.merging.as_mut() {
            row.merges.push((
                name.clone(),
                MergedRead {
                    column,
                    alternatives,
                },
            ));
        }
        Some(column)
    }

    /// What a name, written `raw`, that would read a column of the
    /// target `node` reads in the `RETURNING` list of an `INSERT` into
    /// it with no column list: such an `INSERT` writes every column.
    /// `None` anywhere else.
    pub(super) fn returned_unlisted_column(
        &mut self,
        node: crate::ast::NodeId,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> Option<ColumnId> {
        let row = self.proposed.as_ref()?;
        if row.target != node || !row.declared.is_empty() {
            return None;
        }
        self.returned_insert_column(name, raw, span)
    }

    /// What the `RETURNING` list of the `INSERT` being lowered reads at
    /// `span` under `name`, written `raw`, a column the statement writes;
    /// `None` where it writes none, and outside such a list. With no conflict action
    /// that updates, it is the column the `INSERT` writes. With one, the
    /// returned row is the inserted one or the one the update left, so
    /// the list reads a merge of what each holds under the name: the
    /// inserted row the column the `INSERT` writes, the other the column
    /// the update writes, else the target's stored one. Where the
    /// `INSERT` writes none, the merge is of the update's column and the
    /// target's if the `INSERT` has no column list, and the update's
    /// column stands alone if it has one. One merge per name.
    pub(super) fn returned_insert_column(
        &mut self,
        name: &IdentKey,
        raw: &str,
        span: Span,
    ) -> Option<ColumnId> {
        let row = self.proposed.as_ref()?;
        if !row.returning {
            return None;
        }
        if let Some((_, merge)) = row.merges.iter().find(|(merged, _)| merged == name) {
            return Some(merge.column);
        }
        let (insert, target, listed) = (row.insert, row.target, !row.declared.is_empty());
        let updating = row.updating;
        let updated = row
            .updated
            .iter()
            .find(|(updated, _)| updated == name)
            .map(|(_, column)| *column);
        let inserted = self.inserted_column(name, span);
        if !updating {
            return inserted;
        }
        let alternatives = match (inserted, updated) {
            (Some(inserted), Some(updated)) => vec![inserted, updated],
            (None, Some(updated)) if listed => return Some(updated),
            (None, None) => return None,
            (Some(first), None) | (None, Some(first)) => {
                vec![first, self.alloc_source_col(target, raw, span)]
            }
        };
        let column = self.alloc_computed_col(insert, span, name.clone());
        if let Some(row) = self.proposed.as_mut() {
            row.merges.push((
                name.clone(),
                MergedRead {
                    column,
                    alternatives,
                },
            ));
        }
        Some(column)
    }

    /// Lower `f` with the proposed row in scope: a conflict action's
    /// assignments and its `WHERE`.
    pub(super) fn with_proposed_row<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        if let Some(row) = self.proposed.as_mut() {
            row.readable = true;
        }
        let lowered = f(self);
        if let Some(row) = self.proposed.as_mut() {
            row.readable = false;
        }
        lowered
    }

    /// What the scopes around the sources the clause being lowered reads
    /// first answer to an unqualified `name`; asked where none of those
    /// sources can have the name. In a join's condition that reads them,
    /// the sources written before the join answer first, as one scope
    /// of the current block. Then the blocks around the current one,
    /// innermost first, each as it stood in the clause the nested block
    /// is written in; the block of a DML statement asks nothing of them.
    /// The answer is that of the first scope that has the name or could
    /// ([`Self::scope_answer`]). A block whose sources are siblings of
    /// the FROM item being lowered is passed over.
    pub(super) fn enclosing_column(&self, name: &IdentKey, quoted: bool) -> Enclosing {
        self.enclosing_scopes(name, quoted)
            .map(|(depth, scope)| self.scope_answer(name, depth, scope))
            .find(|answer| !matches!(answer, Enclosing::Absent))
            .unwrap_or(Enclosing::Absent)
    }

    /// The scopes around the sources the clause being lowered reads first,
    /// as [`Self::enclosing_column`] asks them for an unqualified `name`,
    /// the nearest first, each with the number of subquery boundaries out
    /// its block is.
    pub(super) fn enclosing_scopes<'a>(
        &'a self,
        name: &'a IdentKey,
        quoted: bool,
    ) -> impl Iterator<Item = (u32, ScopeRead<'a>)> + 'a {
        let earlier = match self.clause.sources {
            ClauseSources::Join {
                first,
                then_earlier: true,
            } => {
                let merged = match self.bindings.get(name) {
                    Some(BoundName::Merged(column)) => {
                        self.merged_among(name, *column, 0..first.sources)
                    }
                    Some(BoundName::Parameter(_) | BoundName::Unplaced(_)) | None => None,
                };
                Some((
                    0,
                    ScopeRead {
                        sources: self.from_source_order.get(..first.sources).unwrap_or(&[]),
                        entries: self.from_scope.part(0..first.entries),
                        merged,
                        aliased: false,
                        quoted,
                        target: None,
                    },
                ))
            }
            ClauseSources::Join {
                then_earlier: false,
                ..
            }
            | ClauseSources::Block
            | ClauseSources::NoSource => None,
        };
        // The block of a DML statement asks nothing of the blocks around it.
        let asks_out = self.block_dml_target().is_none();
        let level = self.outer_alias_frames.len();
        let frames = self
            .outer_from_scope_frames
            .iter()
            .zip(&self.outer_source_frames)
            .zip(&self.outer_alias_frames)
            .rev()
            .enumerate()
            .take_while(move |_| asks_out)
            .filter(|(_, ((_, frame), _))| !frame.siblings)
            .map_while(move |(out, ((entries, frame), aliases))| {
                let depth = u32::try_from(out + 1).ok()?;
                let frame_level = level - out - 1;
                let scopes = frame.scopes.iter().enumerate().map(move |(index, scope)| {
                    // The block's select aliases and its DML target stand
                    // with its nearest scope.
                    let (aliased, target) = match index {
                        0 => (
                            frame
                                .aliases
                                .as_deref()
                                .is_some_and(|aliases| aliases.contains_key(name)),
                            self.target_among(frame_level, frame.target, aliases, &scope.sources)
                                .beside(),
                        ),
                        _ => (false, None),
                    };
                    let read = ScopeRead {
                        sources: &scope.sources,
                        entries: entries.part(scope.entries.clone()),
                        merged: scope.merged.get(name).copied(),
                        aliased,
                        quoted,
                        target,
                    };
                    (depth, read)
                });
                Some(scopes)
            })
            .flatten();
        earlier.into_iter().chain(frames)
    }

    /// The parameter `name` names of the innermost lambda whose body is
    /// being lowered and has one of that name, with the number of subquery
    /// boundaries out the block the lambda is written in is.
    pub(super) fn lambda_parameter(&self, name: &IdentKey) -> Option<(u32, ColumnId)> {
        let parameter = self
            .lambda_parameters
            .iter()
            .rev()
            .find(|parameter| &parameter.name == name)?;
        let depth = self.outer_alias_frames.len().checked_sub(parameter.level)?;
        Some((u32::try_from(depth).ok()?, parameter.column))
    }

    /// The read of the parameter a bare `name`, written at `span`, names of
    /// the policy or function whose expression is being lowered, where no
    /// source in scope is known to hold a column of the name, and none is
    /// read by its qualifier as holding one. `merged` is what the block's
    /// joins make of the name.
    fn object_parameter(
        &self,
        name: &IdentKey,
        merged: Option<CachedName>,
        quoted: bool,
        span: Span,
    ) -> Option<ScalarExpr> {
        let mut parameters = self.object_parameters.iter().rev();
        let parameter = parameters.find(|parameter| &parameter.name == name)?;
        if self.known_in_scope(name, merged, quoted) || self.read_of_a_source(name) {
            return None;
        }
        let column = parameter.column;
        let depth = self.outer_alias_frames.len().checked_sub(parameter.level)?;
        Some(match u32::try_from(depth).ok()? {
            0 => ScalarExpr::Column { column, span },
            depth => ScalarExpr::OuterRef {
                scope: ScopeId(depth),
                column,
                span,
            },
        })
    }

    /// Whether a query around the clause being lowered reads `name` of a
    /// source in scope there by the source's name: `ac.customer_id` says that
    /// `ac` has the column a bare `customer_id` is.
    fn read_of_a_source(&self, name: &IdentKey) -> bool {
        let level = self.outer_alias_frames.len();
        let mut asked = None;
        self.parameter_name_reads.iter().rev().any(|query| {
            // A set operation stands around its branches at their level.
            if asked.replace(query.level) == Some(query.level) {
                return false;
            }
            query.reads.iter().any(|(qualifier, read)| {
                read == name
                    && self.qualified_source(qualifier).is_some_and(|(depth, _)| {
                        level.checked_sub(depth as usize) == Some(query.level)
                    })
            })
        })
    }

    /// The column of the value the block's `CONNECT BY` makes that a bare
    /// `name`, written at `span`, names: the one read under the name
    /// before, else a new one its node computes. None where the block has
    /// no `CONNECT BY` or the name names no such value.
    pub(super) fn hierarchy_column(&mut self, name: &IdentKey, span: Span) -> Option<ColumnId> {
        let node = self.hierarchy.as_ref()?.node;
        if !crate::ir::catalog::names_hierarchy_value(name) {
            return None;
        }
        let read = self
            .hierarchy
            .as_ref()?
            .columns
            .iter()
            .find(|(read, _)| read == name)
            .map(|(_, column)| *column);
        if read.is_some() {
            return read;
        }
        let written = slice_span(self.source, span).unwrap_or("").to_string();
        let column = self.alloc_computed_col(node, span, ColumnName::Written(written));
        self.hierarchy
            .as_mut()?
            .columns
            .push((name.clone(), column));
        Some(column)
    }

    /// The function a bare `name` is a call of with no argument, as the
    /// dialect documents it (`CURRENT_DATE`, `CURRENT_USER`): never a
    /// quoted name, and where the dialect does not reserve the word, not
    /// when a source in scope is known to hold the column. `merged` is
    /// what the block's joins make of the name.
    pub(super) fn system_value(
        &self,
        name: &IdentKey,
        merged: Option<CachedName>,
        quoted: bool,
    ) -> Option<crate::ir::catalog::FunctionId> {
        if quoted || (self.in_script_value && !self.catalog.reads_bare_values_in_scripts()) {
            return None;
        }
        let (id, reading) = self.catalog.bare_value(name.as_str())?;
        match reading {
            crate::ir::catalog::BareValue::Always => Some(id),
            crate::ir::catalog::BareValue::UnlessColumn => {
                (!self.known_in_scope(name, merged, quoted)).then_some(id)
            }
        }
    }

    /// Whether a bare `name`, no column the statement writes, reads a variable
    /// or parameter declared around the statement
    /// ([`crate::dialect::BareVariable`]), or, where no source could hold a
    /// column of the name, one the engine sets. `merged` is what the block's
    /// joins make of the name.
    fn reads_declared(&self, name: &IdentKey, merged: Option<CachedName>, quoted: bool) -> bool {
        use crate::dialect::BareVariable;
        // The one row a query with no FROM reads holds no column.
        let no_source = self.outer_alias_frames.is_empty()
            && self
                .from_source_order
                .iter()
                .all(|source| self.row_sources.contains(source));
        let Some(declared) = self.declared.declared(name) else {
            return no_source
                && !quoted
                && crate::ir::normalize::dialect_in_force().engine_sets_variable(name.as_str());
        };
        match self.meaning.bare_variable {
            BareVariable::BeforeColumn => true,
            // A script's own expression, outside any query, reads it bare.
            BareVariable::Marked if !declared.of_function => self.in_script_value && no_source,
            BareVariable::Marked | BareVariable::NotStated => {
                !self.known_in_scope(name, merged, quoted)
            }
        }
    }

    /// The `field`, read at `span`, of the row the variable `row` holds: a
    /// variable's value, as reading the variable itself is. `None` where no
    /// variable of the name is declared and none is known to hold a row.
    fn field_read(&mut self, row: &str, field: &str, span: Span) -> Option<ScalarExpr> {
        let key = |name: &str| IdentKey::new_as(name, crate::dialect::NameKind::Column);
        let record = key(row);
        let column = match self.held_column(row, false, Some(field), span) {
            Some(column) => VariableColumn::Held(column),
            None => {
                self.declared.declared(&record)?;
                VariableColumn::NotKnown
            }
        };
        let name = format!("{}.{}", record.as_str(), key(field).as_str());
        Some(ScalarExpr::Lit {
            value: Lit::Variable {
                name: IdentKey::from_normalized(name),
                written: format!("{row}.{field}"),
                column,
            },
            span,
        })
    }

    /// Whether a source in scope is known to hold a column `name`
    /// ([`Self::known_to_hold`]), in the clause being lowered or in any
    /// scope around it. `merged` is what the block's joins make of the
    /// name.
    pub(super) fn known_in_scope(
        &self,
        name: &IdentKey,
        merged: Option<CachedName>,
        quoted: bool,
    ) -> bool {
        let (clause, _) = self.clause_scope(merged, false, quoted);
        self.known_to_hold(name, &clause)
            || self
                .enclosing_scopes(name, quoted)
                .any(|(_, scope)| self.known_to_hold(name, &scope))
    }

    /// Whether a source of `scope` is known to hold a column `name`, by
    /// what [`Self::holder`] answers there: a column a source lists, a
    /// table the catalog declares it on or several such, the target where
    /// the catalog declares it on that. A source that only could have the
    /// name is not known to.
    pub(super) fn known_to_hold(&self, name: &IdentKey, scope: &ScopeRead<'_>) -> bool {
        match self.holder(name, scope) {
            Holder::Listed(_) | Holder::Several => true,
            Holder::Of(node) => match scope.target {
                Some(beside) if beside.target.node == node => beside
                    .table
                    .and_then(|table| self.declares(table, name))
                    .unwrap_or(false),
                Some(_) | None => self
                    .classify_unqualified_column_resolution(name, &[node])
                    .known_source()
                    .is_some(),
            },
            Holder::Alias | Holder::Unknown | Holder::Absent => false,
        }
    }

    /// What one scope of a block `depth` subquery boundaries out answers
    /// to an unqualified `name`: what [`Self::holder`] says holds it
    /// there, as the block's own clauses are answered. A select alias of
    /// the name reads the column a source has registered under the name,
    /// which shadows it, where one has. A name the row alias of a
    /// conflict action lists is the proposed row's before it is the
    /// target's, as in the action's own block: the scope does not answer
    /// it.
    pub(super) fn scope_answer(
        &self,
        name: &IdentKey,
        depth: u32,
        scope: ScopeRead<'_>,
    ) -> Enclosing {
        match self.holder(name, &scope) {
            Holder::Listed(column) => Enclosing::Listed(depth, column),
            Holder::Alias => match self.registered_column(name, scope.sources) {
                Some(column) => Enclosing::Listed(depth, column),
                None => Enclosing::Alias,
            },
            Holder::Of(node) => {
                let to_target = scope
                    .target
                    .is_some_and(|beside| beside.target.node == node);
                match to_target && self.proposed_alias_column(name).is_some() {
                    true => Enclosing::Absent,
                    false => Enclosing::Of(depth, node),
                }
            }
            Holder::Several => Enclosing::Ambiguous(depth),
            Holder::Unknown => Enclosing::Unchosen(depth),
            Holder::Absent => Enclosing::Absent,
        }
    }

    /// The target of the statement whose `RETURNING` list is being
    /// lowered.
    pub(super) fn returned_target(&self) -> Option<crate::ast::NodeId> {
        self.dml_targets
            .iter()
            .rev()
            .find(|target| target.level == self.returned_frames)
            .map(|target| target.node)
    }

    /// The name of `kind` written at `span`, normalized.
    pub(super) fn ident_at(&self, span: Span, kind: crate::dialect::NameKind) -> IdentKey {
        IdentKey::new_as(slice_span(self.source, span).unwrap_or(""), kind)
    }

    /// Record `alias`, the alias the statement gives the table whose name
    /// it writes at `name`.
    pub(super) fn note_table_alias(&mut self, name: Span, alias: Span) {
        self.statement_facts.table_aliases.push((name, alias));
    }

    /// The alias written at `span`, as a FROM item gives it a relation.
    pub(super) fn relation_alias(&self, span: Span) -> RelationAlias {
        RelationAlias {
            name: self.ident_at(span, crate::dialect::NameKind::TableAlias),
            span,
        }
    }

    /// The key of the column name written at `span`.
    pub(super) fn column_at(&self, span: Span) -> IdentKey {
        IdentKey::new_as(
            slice_span(self.source, span).unwrap_or(""),
            NameKind::Column,
        )
    }
}
