// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Window functions: their partitions, orders and frames.

use super::*;
use crate::ast::{
    AstExpr, AstFrameBoundKind, AstFunctionArg, AstSetQuantifier, AstWindowFrameKind,
};
use crate::context::node_metadata::IdentKey;
use crate::error::ExpectInvariant;
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::plan::{
    AggregateCall, FrameBound, FrameExclusion, FrameMode, NullTreatment, PartitionedInput,
    ResolvedFunc, SortKey, WindowCall, WindowFrame,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::slice_span;
use crate::ir::strict::{OpaqueReason, WindowContextCategory};
use crate::lexer::Span;

impl<'src> LowerCtx<'src> {
    /// Lower a row count (`TOP`, `LIMIT`, `OFFSET`, `FETCH`). No row of
    /// the block's FROM sources or DML target exists where the count is
    /// read, so a name in it is never a column of its own query.
    pub(super) fn lower_row_count(&mut self, count: &AstExpr) -> Result<ScalarExpr, LowerError> {
        let rows = ClauseScope {
            sources: ClauseSources::NoSource,
            target: TargetRow::Absent,
        };
        let enclosing = std::mem::replace(&mut self.clause, rows);
        let lowered = self.lower_expr_no_aggs(count, None);
        self.clause = enclosing;
        lowered
    }

    /// Enter the lowering scope used for window-function `OVER` clause
    /// sub-expressions (window args, `PARTITION BY`, `ORDER BY`).
    ///
    /// SQL semantics: `OVER (...)` clauses execute *after* aggregation,
    /// so they may legally reference aggregates of the enclosing
    /// SELECT's grouping. The canonical example is
    /// `ROW_NUMBER() OVER (ORDER BY COUNT(*) DESC)` in a query with
    /// `GROUP BY`: the aggregate is computed per group and the window
    /// function ranks groups by it. A nested `OVER` (window inside
    /// window) is forbidden — there is no second analytic phase.
    ///
    /// At call time the aggregate-sink stack may carry a `no-agg`
    /// frame above the SELECT-body's collecting frame (e.g. when the
    /// `WindowFn` is being lowered inside a `QUALIFY` predicate, which
    /// itself forbids plain aggregates). Aggregates inside an `OVER`
    /// clause must promote to the SELECT-body's collecting frame, not
    /// be rejected by an intervening `no-agg` frame. Temporarily lift
    /// any contiguous `no-agg` frames off the top of the stack so the
    /// SELECT-body's collecting frame is exposed; the saved frames are
    /// restored on exit. A `no-window` frame is pushed so any nested
    /// window call inside the `OVER` is rejected.
    ///
    /// Returns the saved frames; the caller MUST pass them to
    /// [`Self::exit_window_over_scope`] in the same order regardless
    /// of intermediate `Result` propagation.
    pub(super) fn enter_window_over_scope(&mut self) -> Vec<Option<Vec<AggregateCall>>> {
        let mut saved: Vec<Option<Vec<AggregateCall>>> = Vec::new();
        while matches!(self.aggregate_sinks.last(), Some(None)) {
            // `last() == Some(None)` ⇒ the stack is non-empty and the
            // top frame is a no-agg frame. `pop()` therefore returns
            // `Some(None)` and never panics; the loop terminates as
            // soon as we hit a collecting frame or empty the stack.
            saved.push(
                self.aggregate_sinks
                    .pop()
                    .expect_invariant("matches Some implies stack is non-empty"),
            );
        }
        self.push_no_window_frame();
        saved
    }

    /// Exit a window-function `OVER` scope previously entered via
    /// [`Self::enter_window_over_scope`]. Restores the saved no-agg
    /// frames in original order and pops the no-window frame.
    pub(super) fn exit_window_over_scope(&mut self, saved: Vec<Option<Vec<AggregateCall>>>) {
        self.pop_no_window_frame();
        for frame in saved.into_iter().rev() {
            self.aggregate_sinks.push(frame);
        }
    }

    /// Lower an `AstExpr::WindowExpr` (arbitrary base expression with
    /// an `OVER` clause, e.g.
    /// `APPROX_QUANTILES(val, 100)[OFFSET(50)] OVER (PARTITION BY grp)`)
    /// into a `WindowCall` collected on the innermost window sink.
    ///
    /// The base expression is lowered in the over-scope (so inner
    /// aggregates promote to the SELECT-body frame) and used as the
    /// single synthetic argument of the window call.
    pub(super) fn lower_window_expr(
        &mut self,
        base: &AstExpr,
        window: &crate::ast::AstWindowSpec,
        span: Span,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        if self.innermost_forbids_windows() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::WindowContext(WindowContextCategory::FunctionInDisallowedContext),
            ));
        }
        if self.innermost_window_sink().is_none() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::WindowContext(
                    WindowContextCategory::FunctionOutsideWindowContext,
                ),
            ));
        }

        // Lower the base expression inside the over-scope so aggregates
        // inside the base (e.g. APPROX_QUANTILES) route to the SELECT
        // collecting frame and nested OVER is rejected.
        let saved_over_frames = self.enter_window_over_scope();
        let base_result = self.lower_expr_or_opaque_local(base, aliases);
        self.exit_window_over_scope(saved_over_frames);
        let base_lowered = base_result?;

        // Named window reference in a WindowExpr is not supported —
        // the base is an arbitrary expression, not a plain function name.
        if let Some(name_span) = window.existing_window_name {
            return Err(LowerError::invalid(
                name_span,
                InvalidInputKind::WindowContext(
                    WindowContextCategory::NamedReferenceOutOfCurrentScope,
                ),
            ));
        }

        let (partition_by, order_by) =
            self.lower_partition_and_order(&window.partition_by, &window.order_by, aliases)?;

        let frame = match window.frame.as_deref() {
            Some(f) => Some(self.lower_window_frame(f, aliases)?),
            None => None,
        };

        let display_name = slice_span(self.source, span).unwrap_or("").to_string();
        let output = self.alloc_synthetic(span, ColumnName::Written(display_name));
        self.allocator.name_text_at(output, span);
        let call = WindowCall {
            func: ResolvedFunc::unresolved("__window_expr__", None, base.span()),
            args: vec![base_lowered],
            distinct: false,
            null_treatment: NullTreatment::Default,
            partition_by,
            order_by,
            frame,
            named_window: None,
            output,
            span,
        };
        match self.innermost_window_sink() {
            Some(sink) => sink.push(call),
            None => unreachable!(
                "innermost_window_sink went from Some to None within lower_window_expr; \
                 push/pop frame discipline must preserve the enclosing collection frame"
            ),
        }
        Ok(ScalarExpr::Column {
            column: output,
            span,
        })
    }

    /// Lower an `AstExpr::WindowFn` into a `WindowCall` collected on
    /// the innermost window sink, returning a scalar `Column`
    /// reference to that window output.
    pub(super) fn lower_window_fn(
        &mut self,
        expr: &AstExpr,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        let AstExpr::WindowFn {
            func_name,
            quantifier,
            args,
            within_group,
            filter,
            null_handling,
            window,
            span,
            ..
        } = expr
        else {
            unreachable!("lower_window_fn called on non-WindowFn variant");
        };
        let span = *span;

        if self.innermost_forbids_windows() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::WindowContext(WindowContextCategory::FunctionInDisallowedContext),
            ));
        }
        if self.innermost_window_sink().is_none() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::WindowContext(
                    WindowContextCategory::FunctionOutsideWindowContext,
                ),
            ));
        }
        if within_group.is_some() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::WindowContext(
                    WindowContextCategory::WithinGroupOutOfCurrentScope,
                ),
            ));
        }
        if filter.is_some() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::WindowContext(
                    WindowContextCategory::FilterClauseOutOfCurrentScope,
                ),
            ));
        }

        let func = self.called_function(func_name)?;

        let distinct = matches!(quantifier, Some((AstSetQuantifier::Distinct, _)));
        let is_star_call = args.len() == 1
            && matches!(
                args[0].as_ref(),
                AstFunctionArg::Positional(inner)
                    if matches!(inner.as_ref(), AstExpr::UnqualifiedStar { .. })
            );

        // Args / PARTITION BY / ORDER BY of an `OVER (...)` clause
        // are lowered under [`Self::enter_window_over_scope`]: the
        // enclosing SELECT-body's aggregate-collection frame is
        // exposed so SQL-legal aggregates like
        // `ROW_NUMBER() OVER (ORDER BY COUNT(*) DESC)` route into it,
        // while a no-window frame forbids nested `OVER` clauses.
        // Frame bounds are *not* covered here — they require constant
        // (non-aggregate) expressions and continue to use
        // [`Self::lower_expr_no_aggs`] inside `lower_window_frame`.
        let saved_over_frames = self.enter_window_over_scope();
        let over_result =
            self.lower_window_over_subexprs(args, is_star_call, window, span, aliases);
        self.exit_window_over_scope(saved_over_frames);
        // `lower_window_over_subexprs` already lowered the inline
        // args/partition_by/order_by, but when a named window is
        // referenced we must merge the base spec's expressions too.
        // Re-do partition_by/order_by/frame using the merged helper
        // when a name is present; otherwise use the inline results
        // directly.
        let (lowered_args, partition_by, order_by, frame, named_window) = if let Some(name_span) =
            window.existing_window_name
        {
            // The inline args were already lowered. Partition / order /
            // frame come from the merged resolver (which re-lowers the
            // base expressions from their AST nodes, so the inline
            // partition_by/order_by returned by lower_window_over_subexprs
            // for the *inline* portion are discarded and recomputed).
            let (lowered_args_inner, _, _) = over_result?;
            let (part, ord, frm, key) = self.lower_named_window_ref(name_span, window, aliases)?;
            (lowered_args_inner, part, ord, frm, key)
        } else {
            let (lowered_args_inner, partition_by, order_by) = over_result?;
            let frame = match window.frame.as_deref() {
                Some(f) => Some(self.lower_window_frame(f, aliases)?),
                None => None,
            };
            (lowered_args_inner, partition_by, order_by, frame, None)
        };

        let null_treatment = match null_handling {
            Some((true, _)) => NullTreatment::Ignore,
            Some((false, _)) => NullTreatment::Respect,
            None => NullTreatment::Default,
        };

        // display_name carries the source text of the window call so
        // lineage / rule surfaces can render `row_number() OVER (...)`
        // rather than an anonymous id.
        let display_name = slice_span(self.source, expr.span())
            .unwrap_or("")
            .to_string();
        let output = self.alloc_synthetic(expr.span(), ColumnName::Written(display_name));
        self.allocator.name_text_at(output, expr.span());
        let call = WindowCall {
            func,
            args: lowered_args,
            distinct,
            null_treatment,
            partition_by,
            order_by,
            frame,
            named_window,
            output,
            span,
        };
        match self.innermost_window_sink() {
            Some(sink) => sink.push(call),
            None => unreachable!(
                "innermost_window_sink went from Some to None within lower_window_fn; \
                 push/pop frame discipline must preserve the enclosing collection frame"
            ),
        }
        Ok(ScalarExpr::Column {
            column: output,
            span,
        })
    }

    /// Lower the sub-expressions of an `OVER (...)` clause: window
    /// args, `PARTITION BY`, and `ORDER BY`. Caller must already have
    /// entered the over-scope via [`Self::enter_window_over_scope`].
    ///
    /// Aggregates are *allowed* in these positions and route to the
    /// SELECT-body's collecting aggregate frame (exposed by the
    /// over-scope guard); nested `OVER` calls are forbidden by the
    /// no-window frame the guard pushed. Window args use plain
    /// [`Self::lower_expr`] for the same reason.
    pub(super) fn lower_named_window_ref(
        &mut self,
        name_span: Span,
        inline_spec: &crate::ast::AstWindowSpec,
        aliases: Option<&AliasMap>,
    ) -> Result<NamedWindowParts, LowerError> {
        let named_key = slice_span(self.source, name_span)
            .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Column));

        let base_spec: Option<crate::ast::AstWindowSpec> = named_key.as_ref().and_then(|key| {
            self.named_window_defs
                .iter()
                .rev()
                .find_map(|scope| scope.get(key).cloned())
        });

        if base_spec.is_none() && self.strict.forbids_opaque() {
            return Err(LowerError::invalid(
                name_span,
                InvalidInputKind::WindowContext(
                    WindowContextCategory::NamedReferenceOutOfCurrentScope,
                ),
            ));
        }

        let partition_source = match base_spec.as_ref() {
            Some(base) if !base.partition_by.is_empty() => &base.partition_by,
            _ => &inline_spec.partition_by,
        };
        let partition_by = partition_source
            .iter()
            .map(|expr| self.lower_expr(expr, aliases))
            .collect::<Result<Vec<_>, _>>()?;

        let mut order_by = Vec::new();
        if let Some(base) = base_spec.as_ref() {
            for item in &base.order_by {
                let expr = self.lower_expr(&item.expr, aliases)?;
                order_by.push(self.sort_key(item, expr));
            }
        }
        for item in &inline_spec.order_by {
            let expr = self.lower_expr(&item.expr, aliases)?;
            order_by.push(self.sort_key(item, expr));
        }

        let frame = if let Some(frame) = inline_spec.frame.as_deref() {
            Some(self.lower_window_frame(frame, aliases)?)
        } else if let Some(base) = base_spec.as_ref() {
            match base.frame.as_deref() {
                Some(frame) => Some(self.lower_window_frame(frame, aliases)?),
                None => None,
            }
        } else {
            None
        };

        Ok((partition_by, order_by, frame, named_key))
    }

    pub(super) fn lower_window_over_subexprs(
        &mut self,
        args: &[Box<crate::ast::AstFunctionArg>],
        is_star_call: bool,
        window: &crate::ast::AstWindowSpec,
        call_span: Span,
        aliases: Option<&AliasMap>,
    ) -> Result<WindowOverParts, LowerError> {
        let lowered_args: Vec<ScalarExpr> = if is_star_call {
            Vec::new()
        } else {
            let mut out = Vec::with_capacity(args.len());
            for arg in args {
                match arg.as_ref() {
                    AstFunctionArg::Positional(inner) => {
                        out.push(self.lower_expr(inner, aliases)?);
                    }
                    // BULK file argument is not a window-call shape, but lower it
                    // as its inner expression for completeness.
                    AstFunctionArg::BulkArg { value, .. }
                    | AstFunctionArg::Introduced {
                        value: crate::ast::AstIntroducedValue::Expr(value),
                        ..
                    } => {
                        out.push(self.lower_expr(value, aliases)?);
                    }
                    AstFunctionArg::Unparsed { span } => {
                        out.push(unparsed_argument(*span));
                    }
                    AstFunctionArg::Table {
                        name,
                        partition_by,
                        order_by,
                        span,
                        ..
                    } => {
                        out.push(self.lower_table_argument(name, partition_by, order_by, *span)?);
                    }
                    // A data type, a date part, a keyword or a name reads nothing.
                    AstFunctionArg::DataType { .. }
                    | AstFunctionArg::NonValue { .. }
                    | AstFunctionArg::Stage { .. }
                    | AstFunctionArg::Introduced {
                        value:
                            crate::ast::AstIntroducedValue::DataType { .. }
                            | crate::ast::AstIntroducedValue::Name(_),
                        ..
                    } => {}
                    AstFunctionArg::Named { .. } | AstFunctionArg::AliasedArg { .. } => {
                        return Err(LowerError::invalid(
                            call_span,
                            InvalidInputKind::WindowContext(
                                WindowContextCategory::NamedArgsOnWindowCall,
                            ),
                        ));
                    }
                    AstFunctionArg::Lambda { .. } => {
                        return Err(LowerError::invalid(
                            call_span,
                            InvalidInputKind::WindowContext(
                                WindowContextCategory::LambdaOnWindowCallOutOfCurrentScope,
                            ),
                        ));
                    }
                }
            }
            out
        };

        let (partition_by, order_by) =
            self.lower_partition_and_order(&window.partition_by, &window.order_by, aliases)?;

        Ok((lowered_args, partition_by, order_by))
    }

    /// The function `raw_name`, written at `span`, names, which the function
    /// catalog does not hold: a user's is placed in the session.
    pub(super) fn named_function(&self, raw_name: &str, span: Span) -> ResolvedFunc {
        let dialect = crate::ir::normalize::dialect_in_force();
        let called = match (dialect.call_prefix(), raw_name.split_once('.')) {
            (Some(prefix), Some((first, rest))) if first.trim().eq_ignore_ascii_case(prefix) => {
                rest
            }
            _ => raw_name,
        };
        let dialects_own = crate::ir::catalog::names_dialects_function_in(
            &crate::ir::lower::routine_name(called),
            &*dialect,
            self.catalog,
        );
        let parts = (!dialects_own).then_some(called);
        let function =
            parts
                .and_then(crate::ir::utils::text_name_parts)
                .map(|(db, schema, name)| {
                    let mut function = TableRef {
                        db,
                        schema,
                        ..TableRef::written(name, span)
                    };
                    function.place_in(crate::ir::ddl_plan::NameScope::Catalog, &self.session);
                    Box::new(function)
                });
        ResolvedFunc::Unresolved {
            raw_name: raw_name.to_string(),
            namespace: None,
            function,
            span,
        }
    }

    /// The function `name` calls: the function catalog's, else one it does
    /// not hold, which a strict lowering refuses.
    fn called_function(
        &self,
        name: &crate::ast::AstIdentifier,
    ) -> Result<ResolvedFunc, LowerError> {
        let raw_name = slice_span(self.source, name.span).unwrap_or("");
        match self.catalog.lookup(raw_name) {
            Some(id) => Ok(ResolvedFunc::Resolved {
                id,
                span: name.span,
            }),
            None if self.strict.forbids_opaque() => Err(LowerError::opaque(
                name.span,
                OpaqueReason::UnknownFunction {
                    raw_name: raw_name.to_string(),
                },
            )),
            None => Ok(self.named_function(raw_name, name.span)),
        }
    }

    /// A table function's call written with an `OVER ( … )` in `TABLE( … )`,
    /// the FROM item at `item`: the call, and the rows it is given together.
    /// What no table function's call takes (a frame, a named window, a
    /// modifier of an aggregate) leaves the item held in part.
    pub(super) fn lower_partitioned_call(
        &mut self,
        expr: &AstExpr,
        item: Span,
    ) -> Result<(ScalarExpr, Option<Box<PartitionedInput>>), LowerError> {
        let AstExpr::WindowFn {
            node_id: _,
            func_name,
            approximate,
            lparen_span: _,
            quantifier,
            args,
            rparen_span,
            within_group,
            filter,
            null_handling,
            over_span,
            window,
            span,
        } = expr
        else {
            unreachable!("lower_partitioned_call called on non-WindowFn variant");
        };
        let func = self.called_function(func_name)?;
        let (positional, named_args, non_values) = self.lower_function_args(args, None, None)?;
        let (partition_by, order_by) =
            self.lower_partition_and_order(&window.partition_by, &window.order_by, None)?;
        let held = approximate.is_none()
            && quantifier.is_none()
            && within_group.is_none()
            && filter.is_none()
            && null_handling.is_none()
            && window.frame.is_none()
            && window.existing_window_name.is_none()
            && args.iter().all(|arg| self.argument_held_whole(arg));
        if !held {
            self.partly_held.insert(item);
        }
        let call = ScalarExpr::FuncCall {
            func,
            args: positional,
            named_args,
            distinct: false,
            non_values,
            span: Span {
                start: func_name.span.start,
                end: rparen_span.end,
            },
        };
        let partitioned = PartitionedInput {
            partition_by,
            order_by,
            span: Span {
                start: over_span.start,
                end: span.end,
            },
        };
        Ok((call, Some(Box::new(partitioned))))
    }

    /// A window's `PARTITION BY` expressions and `ORDER BY` keys, lowered
    /// in the current scope; a table argument's are lowered the same way.
    pub(super) fn lower_partition_and_order(
        &mut self,
        partition_by: &[AstExpr],
        order_by: &[crate::ast::AstOrderItem],
        aliases: Option<&AliasMap>,
    ) -> Result<(Vec<ScalarExpr>, Vec<SortKey>), LowerError> {
        let partition_by = partition_by
            .iter()
            .map(|e| self.lower_expr(e, aliases))
            .collect::<Result<Vec<_>, _>>()?;
        let mut keys = Vec::with_capacity(order_by.len());
        for item in order_by {
            let expr = self.lower_expr(&item.expr, aliases)?;
            keys.push(self.sort_key(item, expr));
        }
        Ok((partition_by, keys))
    }

    pub(super) fn lower_window_frame(
        &mut self,
        frame: &crate::ast::AstWindowFrame,
        aliases: Option<&AliasMap>,
    ) -> Result<WindowFrame, LowerError> {
        let mode = match frame.kind {
            AstWindowFrameKind::Rows => FrameMode::Rows,
            AstWindowFrameKind::Range => FrameMode::Range,
            AstWindowFrameKind::Groups => FrameMode::Groups,
        };
        let exclusion = match frame.exclusion.as_ref().map(|e| e.kind) {
            None | Some(crate::ast::AstFrameExclusionKind::NoOthers) => FrameExclusion::NoOthers,
            Some(crate::ast::AstFrameExclusionKind::CurrentRow) => FrameExclusion::CurrentRow,
            Some(crate::ast::AstFrameExclusionKind::Group) => FrameExclusion::Group,
            Some(crate::ast::AstFrameExclusionKind::Ties) => FrameExclusion::Ties,
        };
        let start = self.lower_window_frame_bound(&frame.start, aliases)?;
        let end = match frame.end.as_ref() {
            Some(b) => self.lower_window_frame_bound(b, aliases)?,
            None => FrameBound::CurrentRow,
        };
        Ok(WindowFrame {
            mode,
            start,
            end,
            exclusion,
        })
    }

    pub(super) fn lower_window_frame_bound(
        &mut self,
        bound: &crate::ast::AstFrameBound,
        aliases: Option<&AliasMap>,
    ) -> Result<FrameBound, LowerError> {
        match bound.kind {
            AstFrameBoundKind::UnboundedPreceding => Ok(FrameBound::UnboundedPreceding),
            AstFrameBoundKind::UnboundedFollowing => Ok(FrameBound::UnboundedFollowing),
            AstFrameBoundKind::CurrentRow => Ok(FrameBound::CurrentRow),
            AstFrameBoundKind::Preceding => {
                let value = match bound.value.as_deref() {
                    Some(v) => self.lower_expr_no_aggs(v, aliases)?,
                    None => {
                        return Err(LowerError::invalid(
                            bound.span,
                            InvalidInputKind::WindowContext(
                                WindowContextCategory::FrameBoundMissingValue,
                            ),
                        ));
                    }
                };
                Ok(FrameBound::Preceding(value))
            }
            AstFrameBoundKind::Following => {
                let value = match bound.value.as_deref() {
                    Some(v) => self.lower_expr_no_aggs(v, aliases)?,
                    None => {
                        return Err(LowerError::invalid(
                            bound.span,
                            InvalidInputKind::WindowContext(
                                WindowContextCategory::FrameBoundMissingValue,
                            ),
                        ));
                    }
                };
                Ok(FrameBound::Following(value))
            }
        }
    }
}
