// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Function calls: arguments, set-returning calls, lambdas and `WITHIN GROUP`.

use super::*;
use crate::ast::{AstExpr, AstFunctionArg, AstSetQuantifier, AstTableSource, AstWithinGroup};
use crate::context::node_metadata::IdentKey;
use crate::error::ExpectInvariant;
use crate::ir::catalog::FunctionKind;
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AggregateCall, GeneratedColumn, NullTreatment, Ordinality, ProjectItem, RelPlan, ResolvedFunc,
    ScanModifier, SortKey,
};
use crate::ir::scalar::{NonValue, NonValueArg, ScalarExpr};
use crate::ir::slice_span;
use crate::ir::strict::{AggregateContextCategory, OpaqueReason};
use crate::lexer::Span;

/// The lateral `TableFunction` of a generator a select list or a `ROWS
/// FROM` calls, numbering its rows where `ordinality` is given.
pub(super) fn generator_function(
    generator: SelectGenerator,
    ordinality: Option<Ordinality>,
) -> RelPlan {
    RelPlan::TableFunction {
        call: generator.call,
        alias: None,
        output_columns: Vec::new(),
        ordinality: ordinality.map(Box::new),
        lateral: true,
        modifier: ScanModifier::default(),
        hints: Vec::new(),
        node_id: generator.node,
        span: generator.span,
    }
}

/// The name of a select or returned item with no alias, `expr` written in
/// `source`: a column reference's name, without its qualifier; for an ODBC
/// escape (`{fn F(…)}`), the text of the expression inside the braces,
/// which a driver sends in its place; else its text.
pub(super) fn unaliased_name(source: &str, expr: &AstExpr) -> String {
    let span = match unaliased_name_at(expr) {
        UnaliasedName::Identifier(span) | UnaliasedName::Text(span) => span,
    };
    slice_span(source, span).unwrap_or("").to_string()
}

/// Where a select or returned item with no alias, `expr`, writes the name
/// [`unaliased_name`] gives it.
pub(super) enum UnaliasedName {
    /// The name of the column reference it is.
    Identifier(Span),
    /// The text of its expression, or of the call an ODBC escape wraps.
    Text(Span),
}

pub(super) fn unaliased_name_at(expr: &AstExpr) -> UnaliasedName {
    if let AstExpr::Ident { column_ref, .. } = expr {
        UnaliasedName::Identifier(column_ref.name.span)
    } else if let AstExpr::FunctionCall {
        odbc_fn: Some(inner),
        ..
    }
    | AstExpr::Extract {
        odbc_fn: Some(inner),
        ..
    }
    | AstExpr::Position {
        odbc_fn: Some(inner),
        ..
    } = expr
    {
        UnaliasedName::Text(*inner)
    } else {
        UnaliasedName::Text(expr.span())
    }
}

/// Whether a call written under the name `written` is the array of a query's
/// rows, which no function makes: `ARRAY(SELECT …)`, and with the query in
/// parentheses of its own where the dialect reserves the word.
pub(crate) fn makes_array_of_rows(
    written: &str,
    args: &[Box<AstFunctionArg>],
    dialect: &dyn crate::dialect::Dialect,
) -> bool {
    let parenthesized = |arg: &AstExpr| matches!(arg, AstExpr::ScalarSubquery { .. });
    one_argument_of(written, "ARRAY", args).is_some_and(|arg| {
        matches!(arg, AstExpr::SubqueryArg { .. })
            || (parenthesized(arg) && dialect.is_reserved_keyword(written))
    })
}

/// The one argument of a call written under the name `written`, where
/// that name is `wanted` in any case and the call has exactly one
/// argument, a positional one that is no `*`. `None` for any other call.
pub(super) fn one_argument_of<'e>(
    written: &str,
    wanted: &str,
    args: &'e [Box<AstFunctionArg>],
) -> Option<&'e AstExpr> {
    if !written.eq_ignore_ascii_case(wanted) {
        return None;
    }
    let [arg] = args else {
        return None;
    };
    match arg.as_ref() {
        AstFunctionArg::Positional(inner) => {
            let star = matches!(inner.as_ref(), AstExpr::UnqualifiedStar { .. });
            (!star).then_some(inner.as_ref())
        }
        AstFunctionArg::Named { .. }
        | AstFunctionArg::Lambda { .. }
        | AstFunctionArg::AliasedArg { .. }
        | AstFunctionArg::BulkArg { .. }
        | AstFunctionArg::Unparsed { .. }
        | AstFunctionArg::Table { .. }
        | AstFunctionArg::DataType { .. }
        | AstFunctionArg::NonValue { .. }
        | AstFunctionArg::Stage { .. }
        | AstFunctionArg::Introduced { .. } => None,
    }
}

/// A call argument written in a grammar the expression reader does not
/// read: opaque, as an expression the parser could not read is.
pub(super) fn unparsed_argument(span: Span) -> ScalarExpr {
    ScalarExpr::Opaque {
        span,
        reason: crate::ir::scalar::OpaqueScalarReason::UnparsedArgument,
    }
}

impl<'src> LowerCtx<'src> {
    /// Lower an `AstExpr::FunctionCall` to either [`ScalarExpr::FuncCall`]
    /// or — when the call is aggregate-shaped and the enclosing context
    /// is collecting aggregates — a [`ScalarExpr::Column`] that
    /// references the aggregate's synthesized output `ColumnId`. In
    /// that latter case an [`AggregateCall`] is pushed onto the
    /// innermost collection frame as a side effect.
    ///
    /// Function identity resolves through the session's
    /// [`FunctionCatalog`]: a catalog hit produces
    /// [`ResolvedFunc::Resolved`] and reads aggregate / window /
    /// scalar shape from the signature; a catalog miss produces
    /// [`ResolvedFunc::Unresolved`] and is treated as scalar shape in
    /// permissive mode (strict mode surfaces
    /// [`OpaqueReason::UnknownFunction`]).
    ///
    /// `first`, where given, is an argument lowered before the call's
    /// written ones: the table a pipe `CALL` passes the function.
    pub(super) fn lower_function_call(
        &mut self,
        expr: &AstExpr,
        aliases: Option<&AliasMap>,
        first: Option<ScalarExpr>,
    ) -> Result<ScalarExpr, LowerError> {
        let AstExpr::FunctionCall {
            node_id,
            func_name,
            quantifier,
            approximate,
            odbc_fn,
            args,
            inline_order_by,
            separator_span,
            having_extreme,
            null_handling,
            limit,
            within_group,
            filter,
            span,
            ..
        } = expr
        else {
            unreachable!("lower_function_call called on non-FunctionCall variant");
        };
        let approximate = *approximate;
        let span = *span;

        let raw_name = slice_span(self.source, func_name.span).unwrap_or("");
        let name_span = func_name.span;

        let proposed = match first {
            Some(_) => None,
            None => self.lower_proposed_values(raw_name, args),
        };
        if let Some(read) = proposed {
            return Ok(read);
        }

        // `ISNULL(x)` with one argument is the test `x IS NULL` wherever
        // one argument is accepted; with two it is a call.
        let unmodified = quantifier.is_none()
            && filter.is_none()
            && within_group.is_none()
            && inline_order_by.is_none()
            && first.is_none();
        if let Some(tested) = one_argument_of(raw_name, "ISNULL", args).filter(|_| unmodified) {
            let arg = Box::new(self.lower_expr(tested, aliases)?);
            return Ok(ScalarExpr::UnaryOp {
                op: crate::ir::scalar::UnaryOpKind::IsNull,
                arg,
                span,
            });
        }

        // Resolve the function through the catalog. `FunctionKind`
        // (not a string-match against `raw_name`) drives aggregate-
        // promotion and window-shape decisions downstream. An
        // unresolved name is treated as `Scalar` shape: the call
        // round-trips by raw name but no aggregate / window inference
        // is attempted for it. Under strict-IR mode the unresolved
        // case is a lowering failure so the caller can tell the
        // catalog is incomplete for the input.
        // Direct spelling wins; the ODBC canonical-name mapping (UCASE →
        // UPPER, CURDATE → CURRENT_DATE, …) applies ONLY under a `{fn …}`
        // escape — bare UCASE(x) is not native SQL and stays unresolved.
        let looked_up = match self.catalog.lookup(raw_name) {
            Some(id) => Some(id),
            None if odbc_fn.is_some() => {
                crate::ir::catalog::odbc_canonical_function_target(raw_name)
                    .and_then(|native| self.catalog.lookup(native))
            }
            None => None,
        };
        let (func, resolved_kind) = match looked_up {
            Some(id) => {
                let kind = self
                    .catalog
                    .kind(id)
                    .expect_invariant("catalog.lookup returned id but catalog.kind is None");
                (
                    ResolvedFunc::Resolved {
                        id,
                        span: name_span,
                    },
                    Some(kind),
                )
            }
            None if self.strict.forbids_opaque() => {
                return Err(LowerError::opaque(
                    name_span,
                    OpaqueReason::UnknownFunction {
                        raw_name: raw_name.to_string(),
                    },
                ));
            }
            None if makes_array_of_rows(
                raw_name,
                args,
                &*crate::ir::normalize::dialect_in_force(),
            ) =>
            {
                (ResolvedFunc::unresolved(raw_name, None, name_span), None)
            }
            None => (self.named_function(raw_name, name_span), None),
        };

        let distinct = matches!(quantifier, Some(AstSetQuantifier::Distinct));
        // `COUNT(*)` reads no column: a call with no argument, which no
        // aggregate is otherwise. Any other function's `*` is the row's
        // columns.
        let counts_rows = ["COUNT", "COUNT_BIG"]
            .iter()
            .any(|count| raw_name.eq_ignore_ascii_case(count));
        let is_star_call = counts_rows
            && first.is_none()
            && args.len() == 1
            && matches!(
                args[0].as_ref(),
                AstFunctionArg::Positional(inner)
                    if matches!(inner.as_ref(), AstExpr::UnqualifiedStar { .. })
            );
        let (lowered_args, lowered_named_args, lowered_non_values) = if is_star_call {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            self.lower_function_args(args, aliases, first)?
        };

        let in_collection_frame = self.innermost_agg_sink().is_some();
        let forbids_aggs = self.innermost_forbids_aggs();
        // A call has aggregate shape if the catalog classifies it as
        // Aggregate / WindowAggregate, or if it carries an aggregate-
        // only modifier (`WITHIN GROUP`, `FILTER (WHERE …)`). Window
        // and plain Scalar kinds are not aggregate-shaped; Unresolved
        // functions default to non-aggregate (modifiers still force
        // aggregate shape because the call syntactically claims it).
        let catalog_says_aggregate = matches!(
            resolved_kind,
            Some(FunctionKind::Aggregate) | Some(FunctionKind::WindowAggregate)
        );
        let is_agg_shape = catalog_says_aggregate
            || within_group.is_some()
            || filter.is_some()
            || inline_order_by.is_some();

        if is_agg_shape && forbids_aggs {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::AggregateContext(AggregateContextCategory::InDisallowedContext),
            ));
        }

        if in_collection_frame && is_agg_shape {
            // Named arguments (`kwarg => value`) on an aggregate-shaped
            // call are carried in `AggregateCall::named_args`, mirroring
            // the positional / named split on `ScalarExpr::FuncCall`.
            // Snowflake permits them on
            // aggregate UDF calls; the IR must preserve the name as
            // part of the call's identity for overload resolution and
            // downstream lineage.
            //
            // FILTER/WITHIN GROUP sub-expressions must not themselves
            // contain aggregates. Push a no-agg frame while lowering
            // them; the outer collection frame is restored after pop.
            let filter_lowered = match filter.as_deref() {
                Some(fc) => Some(self.lower_expr_no_aggs(&fc.expr, aliases)?),
                None => None,
            };
            let within_group_order = match within_group.as_deref() {
                Some(wg) => self.lower_within_group(wg, aliases)?,
                None => Vec::new(),
            };
            let arg_order = match inline_order_by.as_ref() {
                Some(items) => self.lower_inline_order_by(items, aliases)?,
                None => Vec::new(),
            };
            let limit = match limit.as_deref() {
                Some(limit) => Some(self.lower_expr_no_aggs(&limit.value, aliases)?),
                None => None,
            };
            let having = match having_extreme.as_deref() {
                Some(having) => Some(Box::new(crate::ir::plan::AggregateHaving {
                    max: having.max,
                    expr: self.lower_expr_no_aggs(&having.expr, aliases)?,
                })),
                None => None,
            };
            // PG-style inline `ORDER BY` inside the argument list and
            // SQL:2003 `WITHIN GROUP (ORDER BY ...)` are semantically
            // disjoint sorts — one orders the aggregate's input rows,
            // the other parameterizes an ordered-set aggregate. A
            // single call must not populate both; surface a typed
            // lowering error so strict mode rejects and permissive
            // mode produces a single-reason `Opaque`.
            if !arg_order.is_empty() && !within_group_order.is_empty() {
                return Err(LowerError::invalid(
                    span,
                    InvalidInputKind::ConflictingAggregateOrderings,
                ));
            }
            // display_name = source slice of the call (e.g. `sum(x)`).
            let display_name = slice_span(self.source, span).unwrap_or("").to_string();
            let output = self.alloc_synthetic(span, ColumnName::Written(display_name));
            self.allocator.name_text_at(output, span);
            let call = AggregateCall {
                func,
                args: lowered_args,
                named_args: lowered_named_args,
                distinct,
                approximate,
                filter: filter_lowered,
                arg_order,
                within_group_order,
                null_treatment: match null_handling {
                    Some((true, _)) => NullTreatment::Ignore,
                    Some((false, _)) => NullTreatment::Respect,
                    None => NullTreatment::Default,
                },
                limit,
                having,
                output,
                span,
            };
            self.innermost_agg_sink()
                .expect_invariant("in_collection_frame implies innermost_agg_sink is Some")
                .push(call);
            return Ok(ScalarExpr::Column {
                column: output,
                span,
            });
        }

        // Not in a collection frame, or the call is not aggregate-shaped.
        // `FILTER` / `WITHIN GROUP` / inline `ORDER BY` outside a
        // collection frame has no anchor; surface as a typed lowering
        // error rather than silently dropping the modifier.
        if within_group.is_some() || filter.is_some() || inline_order_by.is_some() {
            return Err(LowerError::invalid(
                span,
                InvalidInputKind::AggregateContext(
                    AggregateContextCategory::ModifierOutsideAggregateContext,
                ),
            ));
        }

        let lowered = ScalarExpr::FuncCall {
            func,
            args: lowered_args,
            named_args: lowered_named_args,
            distinct,
            non_values: lowered_non_values,
            span,
        };
        // A scalar call holds neither `APPROXIMATE`, a `SEPARATOR`, null
        // handling, a `LIMIT`, a `HAVING MAX | MIN`, the `BULK` of an
        // argument, a lone `*` argument, nor all of a data type written with
        // a precision, scale or length.
        let modified = approximate
            || is_star_call
            || separator_span.is_some()
            || null_handling.is_some()
            || limit.is_some()
            || having_extreme.is_some()
            || !args.iter().all(|arg| self.argument_held_whole(arg));
        let lowered = if modified {
            self.partly_held(lowered)
        } else {
            lowered
        };
        Ok(self.take_set_returning_call(lowered, *node_id, span))
    }

    /// Whether a call holds all of its argument `arg`: neither the `BULK`
    /// before one nor a data type's precision, scale or length is held.
    pub(super) fn argument_held_whole(&self, arg: &AstFunctionArg) -> bool {
        match arg {
            AstFunctionArg::BulkArg { .. } => false,
            AstFunctionArg::DataType { data_type, .. }
            | AstFunctionArg::Introduced {
                value: crate::ast::AstIntroducedValue::DataType { data_type, .. },
                ..
            } => self.type_held_whole(data_type),
            AstFunctionArg::Introduced {
                value:
                    crate::ast::AstIntroducedValue::Expr(_) | crate::ast::AstIntroducedValue::Name(_),
                ..
            }
            | AstFunctionArg::NonValue { .. }
            | AstFunctionArg::Stage { .. }
            | AstFunctionArg::Positional(_)
            | AstFunctionArg::Named { .. }
            | AstFunctionArg::Lambda { .. }
            | AstFunctionArg::AliasedArg { .. }
            | AstFunctionArg::Unparsed { .. }
            | AstFunctionArg::Table { .. } => true,
        }
    }

    /// `call`, where a select list's set-returning calls are being taken
    /// ([`Self::generator_sinks`]) and it yields rows: a generator at the
    /// call's `node`, read through the column returned in its place.
    pub(super) fn take_set_returning_call(
        &mut self,
        call: ScalarExpr,
        node: crate::ast::NodeId,
        span: Span,
    ) -> ScalarExpr {
        let generates = matches!(
            &call,
            ScalarExpr::FuncCall {
                func: ResolvedFunc::Resolved { id, .. },
                ..
            } if self.catalog.signature(*id).is_some_and(|signature| signature.generates_rows)
        );
        if !generates {
            return call;
        }
        let Some(mut sink) = self.generator_sinks.pop() else {
            return call;
        };
        let written = slice_span(self.source, span).unwrap_or("").to_string();
        let value = self.alloc_table_col(node, &written, span);
        let level = crate::ir::visitor::column_reads(&call)
            .into_iter()
            .filter_map(|(column, _)| {
                sink.iter()
                    .find(|(_, taken)| *taken == column)
                    .map(|(generator, _)| generator.level + 1)
            })
            .max()
            .unwrap_or(0);
        sink.push((
            SelectGenerator {
                call,
                node,
                span,
                level,
            },
            value,
        ));
        self.generator_sinks.push(sink);
        ScalarExpr::Column {
            column: value,
            span,
        }
    }

    /// Record, on the items `lowered` of one select item, the columns read
    /// in place of a call taken as a generator: those of the innermost
    /// sink from `taken` on.
    pub(super) fn write_taken_calls(&self, lowered: &mut [ProjectItem], taken: usize) {
        let Some(calls) = self
            .generator_sinks
            .last()
            .and_then(|sink| sink.get(taken..))
        else {
            return;
        };
        let generated: Vec<GeneratedColumn> = calls
            .iter()
            .map(|(generator, value)| GeneratedColumn {
                column: *value,
                generator: generator.node,
            })
            .collect();
        for item in lowered {
            if let ProjectItem::Expr(expr) = item {
                expr.generated.extend(generated.iter().copied());
            }
        }
    }

    /// Lower function arguments into separate positional / named
    /// lists.
    ///
    /// - `AstFunctionArg::Positional` → appended to `positional`.
    /// - `AstFunctionArg::Named { name, value, .. }` → appended to
    ///   `named` as `(IdentKey::new(name), lowered_value)`. Named
    ///   arguments are order-significant in the IR only to the extent
    ///   the lowerer preserves source order; overload resolution (a
    ///   later phase) is responsible for re-sorting against the
    ///   signature.
    /// - `AstFunctionArg::AliasedArg { value, alias, .. }` — BigQuery
    ///   `STRUCT(1 AS x, 'a' AS y)` — is semantically equivalent to a
    ///   named arg for IR purposes: the `alias` becomes the key and
    ///   the value is lowered normally.
    /// - `AstFunctionArg::Lambda { params, body, .. }` → lowered to a
    ///   [`ScalarExpr::Lambda`] in the `positional` slot. The IR does
    ///   not reserve a separate slot for lambdas; higher-order
    ///   functions consume them positionally.
    pub(super) fn lower_function_args(
        &mut self,
        args: &[Box<AstFunctionArg>],
        aliases: Option<&AliasMap>,
        first: Option<ScalarExpr>,
    ) -> Result<LoweredArgs, LowerError> {
        let mut positional: Vec<ScalarExpr> = Vec::with_capacity(args.len() + 1);
        let mut named: Vec<(IdentKey, ScalarExpr)> = Vec::new();
        let mut non_values: Vec<NonValueArg> = Vec::new();
        // A first argument given stands before the written ones.
        let offset = usize::from(first.is_some());
        positional.extend(first);
        for (written, arg) in args.iter().enumerate() {
            let position = written + offset;
            match arg.as_ref() {
                AstFunctionArg::Positional(inner) => {
                    if let Some(default) = super::dml_target::default_keyword(inner) {
                        positional.push(default);
                        continue;
                    }
                    let mut lowered = self.lower_expr(inner, aliases)?;
                    // A query written as the argument itself, the call's
                    // parentheses its own: the function takes its rows.
                    if let (
                        AstExpr::SubqueryArg { .. },
                        ScalarExpr::ScalarSubquery { function_input, .. },
                    ) = (inner.as_ref(), &mut lowered)
                    {
                        *function_input = true;
                    }
                    positional.push(lowered)
                }
                // OPENROWSET(BULK '<file>', …): the `BULK` prefix is recognition
                // metadata; the lowered argument is the file-path expression, so
                // it flows into the OPENROWSET call facts like any positional.
                AstFunctionArg::BulkArg { value, .. } => {
                    positional.push(self.lower_expr(value, aliases)?)
                }
                // `OVERLAY(s PLACING r FROM 2)`: the value a keyword
                // introduces is read as a positional one; a type or a name
                // (`USING utf8mb4`) is no value.
                AstFunctionArg::Introduced { value, .. } => match value {
                    crate::ast::AstIntroducedValue::Expr(value) => {
                        positional.push(self.lower_expr(value, aliases)?)
                    }
                    crate::ast::AstIntroducedValue::DataType { data_type, .. } => {
                        non_values.push(NonValueArg {
                            position,
                            value: NonValue::Type(lower_data_type(self.source, data_type)),
                        })
                    }
                    crate::ast::AstIntroducedValue::Name(name) => non_values.push(NonValueArg {
                        position,
                        value: NonValue::Name(IdentKey::new_as(
                            slice_span(self.source, name.span).unwrap_or(""),
                            crate::dialect::NameKind::Column,
                        )),
                    }),
                },
                AstFunctionArg::Unparsed { span } => positional.push(unparsed_argument(*span)),
                AstFunctionArg::Table {
                    name,
                    partition_by,
                    order_by,
                    span,
                    ..
                } => positional.push(self.lower_table_argument(
                    name,
                    partition_by,
                    order_by,
                    *span,
                )?),
                AstFunctionArg::Named { name, value, .. } => {
                    let raw = slice_span(self.source, name.span).unwrap_or("");
                    let key = IdentKey::new_as(raw, crate::dialect::NameKind::Column);
                    let value = self.lower_expr(value, aliases)?;
                    named.push((key, value));
                }
                AstFunctionArg::AliasedArg { value, alias, .. } => {
                    let raw = slice_span(self.source, alias.span).unwrap_or("");
                    let key = IdentKey::new_as(raw, crate::dialect::NameKind::Column);
                    let value = self.lower_expr(value, aliases)?;
                    named.push((key, value));
                }
                AstFunctionArg::Lambda {
                    params,
                    body,
                    span: lambda_span,
                    ..
                } => {
                    positional.push(self.lower_lambda(params, body, *lambda_span, aliases)?);
                }
                // `CONVERT(INT, x)`'s type and `DATEADD(day, 1, d)`'s part
                // read nothing.
                AstFunctionArg::DataType { data_type, .. } => non_values.push(NonValueArg {
                    position,
                    value: NonValue::Type(lower_data_type(self.source, data_type)),
                }),
                AstFunctionArg::NonValue { value, .. } => non_values.push(NonValueArg {
                    position,
                    value: match value {
                        crate::ast::AstNonValue::Unit(part) => NonValue::Unit(*part),
                        crate::ast::AstNonValue::Keyword(keyword) => NonValue::Keyword(*keyword),
                    },
                }),
                AstFunctionArg::Stage { stage, .. } => non_values.push(NonValueArg {
                    position,
                    value: NonValue::Stage {
                        stage: self.table_ref_of_name(&stage.name),
                        owner: stage.owner(),
                        path: self.stage_path(stage).map(|(path, _)| path),
                    },
                }),
            }
        }
        Ok((positional, named, non_values))
    }

    /// Lower a table function's argument that is a table (`TABLE t`) as
    /// the argument `(SELECT * FROM t)` lowers: a nested block reading
    /// `name` as a FROM item does (the scan / catalog path), its node the
    /// name's. Its `PARTITION BY` and `ORDER BY` name the table's columns
    /// and are resolved against the read as a window's are.
    pub(super) fn lower_table_argument(
        &mut self,
        name: &crate::ast::AstObjectRef,
        partition_by: &[AstExpr],
        order_by: &[crate::ast::AstOrderItem],
        span: Span,
    ) -> Result<ScalarExpr, LowerError> {
        let node = name.node_id;
        let table = crate::parser::sql_stmt::build_table_ref(
            node,
            name.span,
            AstTableSource::Named(Box::new(name.clone())),
            None, // alias
            None, // alias_columns
            None, // result_alias
            None, // result_alias_columns
            None, // lateral_keyword_span
            None, // time_travel
            None, // sample
            None, // changes
            None, // pivot
            None, // unpivot
            None, // match_recognize
            None, // table_hints
            None, // syntax_id
        );
        let plan = self.in_nested_frame(false, None, |this| {
            this.with_own_names(|this| {
                let source =
                    this.lower_table_ref_with_joins(&table, node, false, ChainSide::FromItem)?;
                // The lists name columns of the table read, and are
                // resolved against it; they partition and order the rows
                // the function is given, which no node of the read holds.
                this.lower_partition_and_order(partition_by, order_by, None)?;
                Ok::<RelPlan, LowerError>(source)
            })
        })?;
        // The function takes the table's rows.
        Ok(ScalarExpr::ScalarSubquery {
            subquery: Box::new(plan),
            correlates_with: Vec::new(),
            span,
            function_input: true,
        })
    }

    /// Lower a lambda argument into [`ScalarExpr::Lambda`]. Each
    /// parameter gets a fresh [`ColumnId`] bound in the local
    /// bindings table for the duration of the body walk; the previous
    /// binding (if any) is saved and restored so the lambda's params
    /// do not leak.
    pub(super) fn lower_lambda(
        &mut self,
        params: &[crate::ast::AstIdentifier],
        body: &AstExpr,
        span: Span,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        // Bind each param to a fresh ColumnId, remembering any prior
        // binding under the same normalized name so we can restore
        // after lowering the body (params are lexically scoped).
        let mut lambda_params: Vec<crate::ir::scalar::LambdaParam> =
            Vec::with_capacity(params.len());
        let mut saved: Vec<(IdentKey, Option<BoundName>)> = Vec::with_capacity(params.len());
        for p in params {
            let raw = slice_span(self.source, p.span).unwrap_or("").to_string();
            let key = IdentKey::new_as(&raw, NameKind::Column);
            let id = self.alloc_synthetic(p.span, ColumnName::Written(raw));
            let prior = self.bindings.insert(key.clone(), BoundName::Parameter(id));
            saved.push((key.clone(), prior));
            lambda_params.push(crate::ir::scalar::LambdaParam {
                name: key,
                id,
                span: p.span,
            });
        }
        // A parameter hides a written column of its name in the body.
        let hidden_before = self.returned_hidden.len();
        self.returned_hidden
            .extend(lambda_params.iter().map(|p| p.name.clone()));
        // A query nested in the body reads the parameters too.
        let enclosing = self.lambda_parameters.len();
        let level = self.outer_alias_frames.len();
        self.lambda_parameters
            .extend(lambda_params.iter().map(|p| LambdaParameter {
                name: p.name.clone(),
                column: p.id,
                level,
            }));
        // Lower the body with the lambda params in scope.
        let lowered_body = self.lower_expr(body, aliases);
        self.lambda_parameters.truncate(enclosing);
        self.returned_hidden.truncate(hidden_before);
        // Restore the prior bindings regardless of success so the outer
        // scope is not corrupted by a lambda's temporary bindings.
        for (key, prior) in saved.into_iter().rev() {
            match prior {
                Some(cached) => {
                    self.bindings.insert(key, cached);
                }
                None => {
                    self.bindings.remove(&key);
                }
            }
        }
        let body = lowered_body?;
        Ok(ScalarExpr::Lambda {
            params: lambda_params,
            body: Box::new(body),
            span,
        })
    }

    /// Lower the `ORDER BY` list inside `WITHIN GROUP (…)`. Aggregates
    /// are forbidden here — the sink is suppressed by the caller.
    pub(super) fn lower_within_group(
        &mut self,
        wg: &AstWithinGroup,
        aliases: Option<&AliasMap>,
    ) -> Result<Vec<SortKey>, LowerError> {
        let mut out = Vec::with_capacity(wg.order_by.len());
        for item in &wg.order_by {
            let expr = self.lower_expr_no_aggs(&item.expr, aliases)?;
            out.push(self.sort_key(item, expr));
        }
        Ok(out)
    }

    /// Lower the inline `ORDER BY` list appearing inside an aggregate's
    /// argument list, e.g. `STRING_AGG(x, ',' ORDER BY y DESC)`. Like
    /// `WITHIN GROUP`, aggregates are forbidden in the sort expressions
    /// themselves — use the no-agg frame.
    pub(super) fn lower_inline_order_by(
        &mut self,
        items: &[Box<crate::ast::AstOrderItem>],
        aliases: Option<&AliasMap>,
    ) -> Result<Vec<SortKey>, LowerError> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let expr = self.lower_expr_no_aggs(&item.expr, aliases)?;
            out.push(self.sort_key(item, expr));
        }
        Ok(out)
    }
}
