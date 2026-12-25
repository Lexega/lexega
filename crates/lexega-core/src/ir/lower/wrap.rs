// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What wraps a table reference: `MATCH_RECOGNIZE`, `PIVOT`, `UNPIVOT`, time
//! travel, `CHANGES`, sampling, `WITH OFFSET` and table hints.

use super::*;
use crate::ast::{AstExpr, AstLiteral, AstObjectRef, AstTableHintKind, AstTableRef};
use crate::context::node_metadata::IdentKey;
use crate::error::ExpectInvariant;
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AfterMatchSkip, AggregateCall, AllRowsMode, ChangesClause, ChangesInformation,
    MatchRecognizeBody, MatchRecognizeDefine, MatchRecognizeMeasure, MeasureModifier,
    NullTreatment, PivotValues, RelPlan, ResolvedFunc, RowsPerMatch, SampleKeyword, SampleSize,
    ScanTableHint, ScanTableHintKind, SortKey, TableSample, TimeTravel, UnpivotColumn, WithOffset,
};
use crate::ir::scalar::{Lit, ScalarExpr};
use crate::ir::slice_span;
use crate::ir::strict::{CatalogLookupKind, OpaqueReason};
use crate::lexer::Span;

/// A part of the name of a column a pivot makes.
pub(super) enum PivotNamePart {
    /// The alias the statement writes for a value, at the span.
    ValueAlias(Span),
    /// Text the dialect derives.
    Text(String),
}

/// Whether `name` is written as one name, no part before it.
pub(super) fn written_as_one_name(name: Option<&AstObjectRef>) -> bool {
    matches!(name.and_then(|name| name.parts.as_deref()), Some([Some(_)]))
}

impl<'src> LowerCtx<'src> {
    /// Wrap `inner` in a `RelPlan::MatchRecognize` if `tr` carries a
    /// MATCH_RECOGNIZE clause; otherwise return `inner` unchanged.
    pub(super) fn maybe_wrap_match_recognize(
        &mut self,
        inner: RelPlan,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        match tr.match_recognize.as_deref() {
            Some(mr) => self.wrap_match_recognize(inner, mr, from_item_node, tr.span),
            None => Ok(inner),
        }
    }

    /// `inner` under the `MATCH_RECOGNIZE` clause `mr`, the result
    /// spanning `span`.
    pub(super) fn wrap_match_recognize(
        &mut self,
        inner: RelPlan,
        mr: &crate::ast::AstMatchRecognize,
        from_item_node: crate::ast::NodeId,
        span: Span,
    ) -> Result<RelPlan, LowerError> {
        // ── Lower PARTITION BY against the inner scan's scope ────
        //
        // Set up `from_scope` from `inner` so column refs in
        // partition_by / order_by / measures / define resolve
        // against the inner row source.
        let block_names = self.enter_wrapper_body(&inner);

        // Helper: every fallible step routes through this so the
        // saved FROM scope is always restored before returning.
        let body_result: Result<MatchRecognizeBody, LowerError> = (|| {
            let partition_by = match mr.partition_by.as_ref() {
                Some(items) => items
                    .iter()
                    .map(|e| self.lower_expr_or_opaque_local(e, None))
                    .collect::<Result<Vec<_>, _>>()?,
                None => Vec::new(),
            };

            let order_by: Vec<SortKey> = match mr.order_by.as_ref() {
                Some(ob) => {
                    let mut keys = Vec::with_capacity(ob.items.len());
                    for item in &ob.items {
                        let expr = self.lower_expr_or_opaque_local(&item.expr, None)?;
                        keys.push(self.sort_key(item, expr));
                    }
                    keys
                }
                None => Vec::new(),
            };

            // ── Build the symbol table ────────────────────────────
            //
            // Symbols are interned in two passes so that DEFINE
            // entries that reference symbols not appearing in the
            // PATTERN text (legal under permissive parsing) still
            // intern, and pattern-parse failures under permissive
            // strictness still leave a populated table containing
            // every DEFINE'd symbol.
            let mut symbols = crate::ir::plan::SymbolTable::default();

            // 1. Parse PATTERN — interns symbols seen in the text.
            let pattern = match crate::ir::match_recognize_pattern::parse_pattern(
                &mr.pattern.pattern_text,
                mr.pattern.span,
                &mut symbols,
            ) {
                Ok(expr) => expr,
                Err(_e) => {
                    // Permissive: keep the body shape but record an
                    // empty pattern. Strict: surface as
                    // LowerError::ParseUpstream.
                    if self.strict.forbids_opaque() {
                        return Err(LowerError::parse_upstream(mr.pattern.span));
                    }
                    crate::ir::plan::PatternExpr::Empty
                }
            };

            // 2. Intern every DEFINE'd symbol (idempotent; first-seen wins).
            for d in &mr.define {
                let key = IdentKey::new_as(&d.symbol, crate::dialect::NameKind::TableAlias);
                let span = d.span;
                symbols.intern(key, d.symbol.clone(), span);
            }

            // 3. Convert AFTER MATCH SKIP — the ToFirst/ToLast
            //    variants reference symbols, so this happens after
            //    all interning is complete.
            let after_match_skip = match mr.after_match_skip.as_ref() {
                None | Some(crate::ast::AstAfterMatchSkip::PastLastRow) => {
                    AfterMatchSkip::PastLastRow
                }
                Some(crate::ast::AstAfterMatchSkip::ToNextRow) => AfterMatchSkip::ToNextRow,
                Some(crate::ast::AstAfterMatchSkip::ToFirstSymbol(s)) => {
                    let key = IdentKey::new_as(s, crate::dialect::NameKind::TableAlias);
                    let id = symbols.intern(key, s.clone(), mr.match_recognize_span);
                    AfterMatchSkip::ToFirst(id)
                }
                Some(crate::ast::AstAfterMatchSkip::ToLastSymbol(s)) => {
                    let key = IdentKey::new_as(s, crate::dialect::NameKind::TableAlias);
                    let id = symbols.intern(key, s.clone(), mr.match_recognize_span);
                    AfterMatchSkip::ToLast(id)
                }
            };

            let rows_per_match = match mr.rows_per_match.as_ref() {
                None | Some(crate::ast::AstRowsPerMatch::OneRowPerMatch) => RowsPerMatch::OneRow,
                Some(crate::ast::AstRowsPerMatch::AllRowsPerMatch { empty_matches }) => {
                    let mode = match empty_matches.as_ref() {
                        None => AllRowsMode::Default,
                        Some(crate::ast::AstEmptyMatchesMode::Show) => AllRowsMode::ShowEmpty,
                        Some(crate::ast::AstEmptyMatchesMode::Omit) => AllRowsMode::OmitEmpty,
                        Some(crate::ast::AstEmptyMatchesMode::WithUnmatched) => {
                            AllRowsMode::WithUnmatched
                        }
                    };
                    RowsPerMatch::AllRows(mode)
                }
            };

            // ── Lower MEASURES and DEFINE under the symbol context ──
            //
            // Install `symbols` so `lower_column_ref` can intercept
            // pattern-variable-qualified refs and emit
            // `ScalarExpr::PatternVarRef`. The table is moved in
            // and out so the lowering helpers see a single owned
            // instance (no clones of growing vectors).
            let prior_mr = self.match_recognize_symbols.replace(symbols);

            // MEASURES
            let measure_lowering: Result<Vec<MatchRecognizeMeasure>, LowerError> = (|| {
                let mut out = Vec::with_capacity(mr.measures.len());
                for m in &mr.measures {
                    let alias_str = slice_span(self.source, m.alias.span).unwrap_or("");
                    let alias_key = IdentKey::new_as(alias_str, NameKind::Column);
                    let modifier = m.semantic_modifier.map(|mod_| match mod_ {
                        crate::ast::AstMeasureSemanticModifier::Running => MeasureModifier::Running,
                        crate::ast::AstMeasureSemanticModifier::Final => MeasureModifier::Final,
                    });
                    let expr = self.lower_expr_or_opaque_local(&m.expr, None)?;
                    let output = self.alloc_computed_col(from_item_node, m.span, alias_key.clone());
                    out.push(MatchRecognizeMeasure {
                        output,
                        modifier,
                        expr,
                        alias: alias_key,
                        span: m.span,
                    });
                }
                Ok(out)
            })();
            let measures = match measure_lowering {
                Ok(v) => v,
                Err(e) => {
                    self.match_recognize_symbols = prior_mr;
                    return Err(e);
                }
            };

            // DEFINE
            let define_lowering: Result<Vec<MatchRecognizeDefine>, LowerError> = (|| {
                let mut out = Vec::with_capacity(mr.define.len());
                for d in &mr.define {
                    let key = IdentKey::new_as(&d.symbol, crate::dialect::NameKind::TableAlias);
                    // Already interned above; lookup is infallible.
                    let symbol = self
                        .match_recognize_symbols
                        .as_ref()
                        .and_then(|t| t.lookup(&key))
                        .expect_invariant("DEFINE symbol interned above");
                    let predicate = self.lower_expr_or_opaque_local(&d.expr, None)?;
                    out.push(MatchRecognizeDefine {
                        symbol,
                        predicate,
                        span: d.span,
                    });
                }
                Ok(out)
            })();
            let define = match define_lowering {
                Ok(v) => v,
                Err(e) => {
                    self.match_recognize_symbols = prior_mr;
                    return Err(e);
                }
            };

            // Take the symbols back out and restore the prior
            // (typically `None`) MR context.
            let symbols = self
                .match_recognize_symbols
                .take()
                .expect_invariant("MR symbol context still installed");
            self.match_recognize_symbols = prior_mr;

            Ok(MatchRecognizeBody {
                partition_by,
                order_by,
                measures,
                rows_per_match,
                after_match_skip,
                pattern,
                define,
                symbols,
                raw_span: mr.span,
            })
        })();

        // Always restore the block's names, even on error.
        self.leave_wrapper_body(block_names);
        let body = body_result?;

        // ── output_columns ────────────────────────────────────────
        //
        //   * AllRows*: inner schema pass-through, then measures.
        //   * OneRow:   partition-key underlying ColumnIds (when
        //               each is a bare `ScalarExpr::Column`), then
        //               measures.  Non-trivial partition exprs
        //               cannot contribute a passthrough id; they
        //               are represented in the body but do not
        //               surface as output columns.
        let mut output_columns: Vec<ColumnId> = match body.rows_per_match {
            RowsPerMatch::AllRows(_) => inner.wrapped_columns(),
            RowsPerMatch::OneRow => body
                .partition_by
                .iter()
                .filter_map(|e| match e {
                    ScalarExpr::Column { column, .. } => Some(*column),
                    _ => None,
                })
                .collect(),
        };
        for m in &body.measures {
            output_columns.push(m.output);
        }

        // Empty `output_columns` would collapse downstream lineage.
        // Fall back to the inner schema (a conservative
        // approximation).
        if output_columns.is_empty() {
            output_columns = inner.wrapped_columns();
        }

        debug_assert!(
            {
                let mut seen = std::collections::HashSet::new();
                output_columns.iter().all(|c| seen.insert(*c))
            },
            "MatchRecognize.output_columns contains duplicates"
        );

        match body.rows_per_match {
            RowsPerMatch::OneRow => {
                self.one_row_matches.insert(from_item_node);
            }
            // Every row of the input passes through, with its columns.
            RowsPerMatch::AllRows(_) => {}
        }
        Ok(RelPlan::MatchRecognize {
            input: Box::new(inner),
            body,
            output_columns,
            node_id: from_item_node,
            span,
            hints: Vec::new(),
        })
    }

    /// Wrap `inner` in `RelPlan::Pivot` if `tr` carries a PIVOT clause.
    pub(super) fn maybe_wrap_pivot(
        &mut self,
        inner: RelPlan,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        match tr.pivot.as_deref() {
            Some(piv) => self.wrap_pivot(inner, piv, from_item_node),
            None => Ok(inner),
        }
    }

    /// `inner` under the `PIVOT` clause `piv`.
    pub(super) fn wrap_pivot(
        &mut self,
        inner: RelPlan,
        piv: &crate::ast::AstPivotClause,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        // PIVOT expressions must bind against the wrapped input's visible
        // schema. Using the ambient FROM scope can mint parallel ColumnIds
        // that are not on the plan output surface.
        let block_names = self.enter_wrapper_body(&inner);

        let lowered = (|| {
            // Lower each aggregate using its own agg frame. The pivot
            // aggregates are independent single-call frames.
            let mut aggregates: Vec<AggregateCall> = Vec::with_capacity(piv.aggregates.len());
            for agg_item in &piv.aggregates {
                self.push_agg_frame();
                // Lower the aggregate expression; it will be pushed into the frame.
                let _out = self.lower_expr(&agg_item.expr, None)?;
                let mut frame = self.pop_agg_frame();
                if frame.len() == 1 {
                    aggregates.push(frame.remove(0));
                } else if frame.is_empty() {
                    // The expression lowered but was not aggregate-shaped —
                    // record it as a no-arg unresolved aggregate.
                    let raw_text = slice_span(self.source, agg_item.expr.span())
                        .unwrap_or("?")
                        .to_string();
                    let output = self.alloc_synthetic(
                        agg_item.expr.span(),
                        ColumnName::Written(raw_text.clone()),
                    );
                    self.allocator.name_text_at(output, agg_item.expr.span());
                    aggregates.push(AggregateCall {
                        func: ResolvedFunc::unresolved(&raw_text, None, agg_item.expr.span()),
                        args: vec![],
                        named_args: vec![],
                        distinct: false,
                        // PIVOT aggregates have no APPROXIMATE modifier.
                        approximate: false,
                        filter: None,
                        arg_order: vec![],
                        within_group_order: vec![],
                        null_treatment: NullTreatment::Default,
                        output,
                        span: agg_item.expr.span(),
                        limit: None,
                        having: None,
                    });
                } else {
                    // Multiple aggregates collected from one item — treat
                    // as the first one for now (the others are nested and
                    // should be rare in practice).
                    aggregates.push(frame.remove(0));
                }
            }

            // pivot_column: prefer a real source column id so lineage can
            // resolve dependencies to leaf sources instead of synthetic ids.
            let pivot_col_id = {
                let key = match piv.for_column.as_ref() {
                    AstExpr::Ident { column_ref, .. } => self.column_at(column_ref.name.span),
                    other => self.column_at(other.span()),
                };
                if let Some(id) = self.resolve_from_scope(None, &key) {
                    id
                } else {
                    let lowered_for_expr = self.lower_expr_no_aggs(&piv.for_column, None)?;
                    match lowered_for_expr {
                        ScalarExpr::Column { column, .. } => column,
                        _ => {
                            // Fallback for non-column FOR expressions that do not
                            // have a direct source-column identity.
                            self.alloc_computed_col(from_item_node, piv.span, key)
                        }
                    }
                }
            };

            let pivot_values = self.lower_pivot_in_values(&piv.in_values, piv.span)?;

            let default_on_null = match piv.default_on_null.as_deref() {
                Some(expr) => Some(self.lower_expr(expr, None)?),
                None => None,
            };

            // One output column per pivot value × aggregate. Three
            // architecturally distinct shapes:
            //
            //   - `ValueList(vs)`: arity is `aggregates.len() *
            //     vs.len()`, each slot named from `(value, agg_alias)`.
            //   - `Subquery(plan)`: the inline subquery's projection
            //     has a statically-known schema; arity is
            //     `aggregates.len() * plan.output_schema().len()`.
            //   - `Any { .. }`: catalog-data gap (distinct values of
            //     the pivot column not in plan). Strict modes emit
            //     `CatalogMissing { kind: PivotAnyDistinctValues }`;
            //     permissive falls back to `Vec::new()`.
            //   - `Opaque { .. }`: Jinja-shaped IN list — not
            //     catalog-recoverable. Stays at zero output columns.
            let pivot_span = piv.span;
            let pivot_node = from_item_node;
            let output_columns: Vec<ColumnId> = match &pivot_values {
                PivotValues::ValueList(vals) => {
                    let agg_count = aggregates.len().max(1);
                    let count = vals.len().saturating_mul(agg_count);
                    // Derive per-column display name from the pivot
                    // value's semantic identifier surface and (when
                    // present) the aggregate's user-supplied alias.
                    // String-literal pivot values become quoted
                    // identifiers so downstream references like
                    // `"view"` resolve against the same slot names the
                    // CTE body exposes.
                    let ast_values = match &piv.in_values {
                        crate::ast::AstPivotInValues::ValueList(vs) => Some(vs),
                        _ => None,
                    };
                    (0..count)
                        .map(|idx| {
                            let v_idx = idx / agg_count;
                            let a_idx = idx % agg_count;
                            let value = ast_values.and_then(|vs| vs.get(v_idx));
                            let aggregate = piv
                                .aggregates
                                .get(a_idx)
                                .and_then(|a| a.alias.as_ref())
                                .map(|ident| ident.span);
                            let (display, written_at) =
                                self.pivot_column_name(value, aggregate, agg_count);
                            let column = self.alloc_computed_col(
                                pivot_node,
                                pivot_span,
                                ColumnName::Written(display),
                            );
                            if let Some(at) = written_at {
                                self.allocator.name_written_at(column, at);
                            }
                            column
                        })
                        .collect()
                }
                PivotValues::Subquery(plan) => {
                    // Subquery's schema is statically known: its
                    // `output_schema()` arity equals the number of
                    // distinct pivot columns the expansion materializes.
                    // Allocate one fresh ColumnId per (aggregate ×
                    // subquery-projected-column). Slot names are left
                    // empty — the subquery's projection drives the
                    // user-visible names downstream; we only care
                    // about arity here.
                    let inner_arity = plan.output_schema().len();
                    let agg_count = aggregates.len().max(1);
                    let count = inner_arity.saturating_mul(agg_count);
                    (0..count)
                        .map(|_| {
                            self.alloc_computed_col(pivot_node, pivot_span, ColumnName::default())
                        })
                        .collect()
                }
                PivotValues::Any { .. } => {
                    // Catalog-data gap. Strict surfaces; permissive
                    // yields no enumerable output columns.
                    if self.strict.forbids_opaque() {
                        return Err(LowerError::opaque(
                            piv.span,
                            OpaqueReason::CatalogMissing {
                                kind: CatalogLookupKind::PivotAnyDistinctValues,
                            },
                        ));
                    }
                    Vec::new()
                }
                PivotValues::Opaque { .. } => {
                    // Jinja-shaped IN list: not catalog-recoverable
                    // by definition. Stays empty.
                    Vec::new()
                }
            };

            // A pivot groups by every column of its input it does not
            // consume: over a table whose columns the catalog declares,
            // it reads each of them.
            match &pivot_values {
                PivotValues::ValueList(_) => {}
                PivotValues::Any { .. } | PivotValues::Subquery(_) | PivotValues::Opaque { .. } => {
                    self.open_pivots.insert(from_item_node);
                }
            }
            if is_table_source(&inner) {
                self.register_declared_columns(from_item_node, piv.span);
            }

            Ok(RelPlan::Pivot {
                input: Box::new(inner),
                aggregates,
                pivot_column: pivot_col_id,
                pivot_values,
                output_columns,
                default_on_null,
                node_id: from_item_node,
                span: piv.span,
                hints: Vec::new(),
            })
        })();

        self.leave_wrapper_body(block_names);
        lowered
    }

    /// The name of the column a pivot makes for `value` and the aggregate
    /// whose alias is written at `aggregate`, of `aggregates` in all, as
    /// the dialect names it ([`crate::dialect::PivotColumnNames`]), and
    /// where the statement writes that name: the value's alias, where the
    /// name is that alias alone.
    pub(super) fn pivot_column_name(
        &self,
        value: Option<&crate::ast::AstPivotValue>,
        aggregate: Option<Span>,
        aggregates: usize,
    ) -> (String, Option<Span>) {
        let text = |span: Span| slice_span(self.source, span).unwrap_or("").to_string();
        let parts: Vec<PivotNamePart> = self
            .pivot_name_parts(value, aggregate, aggregates)
            .into_iter()
            .filter(|part| match part {
                PivotNamePart::ValueAlias(_) => true,
                PivotNamePart::Text(text) => !text.is_empty(),
            })
            .collect();
        let written_at = match parts.as_slice() {
            [PivotNamePart::ValueAlias(span)] => Some(*span),
            [] | [PivotNamePart::Text(_)] | [_, _, ..] => None,
        };
        let name = parts
            .into_iter()
            .map(|part| match part {
                PivotNamePart::ValueAlias(span) => text(span),
                PivotNamePart::Text(text) => text,
            })
            .collect::<Vec<_>>()
            .join("_");
        (name, written_at)
    }

    /// The parts of [`Self::pivot_column_name`], joined by `_`.
    pub(super) fn pivot_name_parts(
        &self,
        value: Option<&crate::ast::AstPivotValue>,
        aggregate: Option<Span>,
        aggregates: usize,
    ) -> Vec<PivotNamePart> {
        use crate::dialect::PivotColumnNames;
        let text = |span: Span| slice_span(self.source, span).unwrap_or("").to_string();
        let aggregate_alias = PivotNamePart::Text(aggregate.map(text).unwrap_or_default());
        let value_alias = value.and_then(|v| v.alias.as_ref()).map(|a| a.span);
        // A string value's text, its quotes off.
        let string_value = value.and_then(|v| {
            let AstExpr::Literal { literal, .. } = v.value.as_ref() else {
                return None;
            };
            match literal {
                AstLiteral::String { span } => {
                    Some(crate::ir::span_extract::literal_value_or_text(
                        slice_span(self.source, *span).unwrap_or(""),
                    ))
                }
                AstLiteral::Number { .. }
                | AstLiteral::Money { .. }
                | AstLiteral::Adjacent { .. }
                | AstLiteral::StringWithJinja { .. }
                | AstLiteral::Boolean { .. }
                | AstLiteral::Null { .. }
                | AstLiteral::Interval { .. } => None,
            }
        });
        // The value's own name: its alias, a string's text, else as written.
        let value_name = || match value_alias {
            Some(span) => PivotNamePart::ValueAlias(span),
            None => PivotNamePart::Text(
                string_value
                    .clone()
                    .or_else(|| value.map(|v| text(v.value.span())))
                    .unwrap_or_default(),
            ),
        };
        match self.meaning.pivot_column_names {
            PivotColumnNames::QuotedValue => match (value_alias, &string_value) {
                (None, Some(string)) => {
                    let suffix = match aggregate {
                        Some(span) => format!(
                            "_{}",
                            self.ident_at(span, crate::dialect::NameKind::Column)
                                .as_str()
                        ),
                        None => String::new(),
                    };
                    let name = format!("'{string}{suffix}'").replace('"', "\"\"");
                    vec![PivotNamePart::Text(format!("\"{name}\""))]
                }
                (Some(_), _) | (None, None) => vec![value_name(), aggregate_alias],
            },
            PivotColumnNames::ValueThenAggregates => match aggregates > 1 {
                true => vec![value_name(), aggregate_alias],
                false => vec![value_name()],
            },
            PivotColumnNames::AliasedValueThenAggregate => match value_alias {
                Some(alias) => vec![PivotNamePart::ValueAlias(alias), aggregate_alias],
                None => vec![value_name()],
            },
            PivotColumnNames::AggregateThenValue => vec![aggregate_alias, value_name()],
            PivotColumnNames::NotStated => {
                let value = match value_alias {
                    Some(alias) => PivotNamePart::ValueAlias(alias),
                    None => PivotNamePart::Text(
                        value
                            .map(|v| self.pivot_value_display_name(v))
                            .unwrap_or_default(),
                    ),
                };
                vec![value, aggregate_alias]
            }
        }
    }

    pub(super) fn pivot_value_display_name(&self, value: &crate::ast::AstPivotValue) -> String {
        if let Some(alias) = value.alias.as_ref() {
            return slice_span(self.source, alias.span)
                .unwrap_or("")
                .to_string();
        }

        match value.value.as_ref() {
            AstExpr::Literal {
                literal: AstLiteral::String { span },
                ..
            }
            | AstExpr::Literal {
                literal: AstLiteral::StringWithJinja { span },
                ..
            } => self.quoted_identifier_from_sql_string(*span),
            _ => slice_span(self.source, value.value.span())
                .unwrap_or("")
                .to_string(),
        }
    }

    pub(super) fn quoted_identifier_from_sql_string(&self, span: Span) -> String {
        let raw = slice_span(self.source, span).unwrap_or("");
        let value = crate::ir::span_extract::literal_value_or_text(raw);
        let escaped = value.replace('"', "\"\"");
        format!("\"{escaped}\"")
    }

    /// Lower `AstPivotInValues` to `PivotValues`.
    pub(super) fn lower_pivot_in_values(
        &mut self,
        in_vals: &crate::ast::AstPivotInValues,
        _clause_span: Span,
    ) -> Result<PivotValues, LowerError> {
        use crate::ast::AstPivotInValues;
        match in_vals {
            AstPivotInValues::ValueList(vals) => {
                let mut out = Vec::with_capacity(vals.len());
                for v in vals {
                    // An entry names a value of the pivot column. Written
                    // as an identifier it is still no column of the
                    // input: it is held as the string literal of the name
                    // the identifier denotes, without its delimiters.
                    let named = if let AstExpr::Ident { column_ref, .. } = v.value.as_ref() {
                        column_ref
                            .qualifier
                            .is_none()
                            .then_some(column_ref.name.span)
                    } else {
                        None
                    };
                    out.push(match named {
                        Some(span) => {
                            let name = self.ident_at(span, crate::dialect::NameKind::Column);
                            ScalarExpr::Lit {
                                value: Lit::Str(format!("'{}'", name.as_str().replace('\'', "''"))),
                                span,
                            }
                        }
                        None => self.lower_expr(&v.value, None)?,
                    });
                }
                Ok(PivotValues::ValueList(out))
            }
            AstPivotInValues::Any(order_by) => {
                let keys = match order_by.as_deref() {
                    Some(items) => self.lower_inline_order_by(items, None)?,
                    None => Vec::new(),
                };
                Ok(PivotValues::Any { order_by: keys })
            }
            AstPivotInValues::Subquery(stmt) => {
                let plan = self.lower_stmt_as_subquery(stmt, None)?;
                Ok(PivotValues::Subquery(Box::new(plan)))
            }
            AstPivotInValues::OpaqueList(span) => Ok(PivotValues::Opaque { span: *span }),
        }
    }

    /// Wrap `inner` in `RelPlan::Unpivot` if `tr` carries an UNPIVOT clause.
    pub(super) fn maybe_wrap_unpivot(
        &mut self,
        inner: RelPlan,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        match tr.unpivot.as_deref() {
            Some(up) => self.wrap_unpivot(inner, up, from_item_node),
            None => Ok(inner),
        }
    }

    /// `inner` under the `UNPIVOT` clause `up`.
    pub(super) fn wrap_unpivot(
        &mut self,
        inner: RelPlan,
        up: &crate::ast::AstUnpivotClause,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        // UNPIVOT IN-list identifiers bind against the wrapped input's
        // visible schema, exactly like PIVOT (see `maybe_wrap_pivot`);
        // a name no column of the input carries yet is a column of the
        // FROM item's source, so it takes that source's id and the
        // source lists it. Saving and restoring `from_scope` keeps any outer-FROM
        // bindings intact for sibling FROM items lowered after this
        // wrapper returns.
        let saved_scope = std::mem::take(&mut self.from_scope);
        self.collect_scope_entries(&inner, None);

        let lowered = {
            // value_columns: one fresh ColumnId per value column in
            // the tuple. The user-supplied identifier(s) after
            // UNPIVOT(...) provide real display names; record them
            // on the binding so lineage surfaces can render
            // `SELECT <value_column> FROM ...`.
            let value_columns: Vec<ColumnId> = up
                .value_columns
                .iter()
                .map(|id| {
                    let display = slice_span(self.source, id.span).unwrap_or("").to_string();
                    let column = self.alloc_computed_col(
                        from_item_node,
                        id.span,
                        ColumnName::Written(display),
                    );
                    self.allocator.name_written_at(column, id.span);
                    column
                })
                .collect();

            // name_column: single fresh ColumnId. The identifier
            // after `FOR` names it in source.
            let name_display = slice_span(self.source, up.name_column.span)
                .unwrap_or("")
                .to_string();
            let name_column = self.alloc_computed_col(
                from_item_node,
                up.name_column.span,
                ColumnName::Written(name_display),
            );
            self.allocator
                .name_written_at(name_column, up.name_column.span);

            // unpivoted_columns: for each IN-list group, one
            // UnpivotColumn. With the `inner`-derived from_scope in
            // place, single-segment refs (`clicks`, `impressions`,
            // …) resolve to the input's actual ColumnIds.
            let unpivoted_columns: Vec<UnpivotColumn> = up
                .columns
                .iter()
                .map(|col| {
                    let columns: Vec<ColumnId> = col
                        .columns
                        .iter()
                        .map(|c| {
                            let key = self.column_at(c.span);
                            if let Some(id) = self.resolve_from_scope(None, &key) {
                                return id;
                            }
                            let cached = self.cached_name(&key);
                            if let Some(column) = cached.and_then(CachedName::column) {
                                return column;
                            }
                            let raw = slice_span(self.source, c.span).unwrap_or("");
                            self.alloc_source_col(from_item_node, raw, c.span)
                        })
                        .collect();
                    let alias = col.alias.as_ref().map(|a| self.column_at(a.span));
                    // Compute span from column list or alias.
                    let span = col
                        .alias
                        .as_ref()
                        .map(|a| a.span)
                        .or_else(|| col.columns.last().map(|c| c.span))
                        .or_else(|| col.columns.first().map(|c| c.span))
                        .unwrap_or(up.unpivot_span);
                    UnpivotColumn {
                        columns,
                        alias,
                        span,
                    }
                })
                .collect();

            // An unpivot passes every column of its input it does not
            // unpivot: over a table whose columns the catalog declares, it
            // reads each of them.
            if is_table_source(&inner) {
                self.register_declared_columns(from_item_node, up.unpivot_span);
            }

            Ok(RelPlan::Unpivot {
                input: Box::new(inner),
                value_columns,
                name_column,
                unpivoted_columns,
                include_nulls: up.include_nulls,
                node_id: from_item_node,
                span: up.unpivot_span,
                hints: Vec::new(),
            })
        };

        self.from_scope = saved_scope;
        lowered
    }

    /// Lower `AstTimeTravelClause` to `TimeTravel`.
    pub(super) fn lower_time_travel_clause(
        &mut self,
        tt: &crate::ast::AstTimeTravelClause,
    ) -> Result<TimeTravel, LowerError> {
        let form = crate::ir::ddl_plan::time_travel_form(tt, self.source);
        self.lower_time_travel_form(form)
    }

    pub(super) fn lower_time_travel_form(
        &mut self,
        form: crate::ir::ddl_plan::TimeTravelForm<'_>,
    ) -> Result<TimeTravel, LowerError> {
        Ok(TimeTravel {
            position: form.position,
            point: form.point,
            range: form.range,
            values: form
                .values
                .into_iter()
                .map(|value| self.lower_time_value(value))
                .collect::<Result<_, _>>()?,
            span: form.span,
        })
    }

    /// Lower `AstChangesClause` to `ChangesClause`.
    ///
    /// Snowflake `CHANGES(INFORMATION => { DEFAULT | APPEND_ONLY })` clause.
    /// The `at_before` field is required in the AST; the `end` field is
    /// optional and always an `AT`-style upper bound.
    pub(super) fn lower_changes_clause(
        &mut self,
        cc: &crate::ast::AstChangesClause,
    ) -> Result<ChangesClause, LowerError> {
        use crate::ast::AstChangesInformation;
        use crate::ir::ddl_plan::at_before_form;
        let information = match cc.information {
            AstChangesInformation::Default => ChangesInformation::Default,
            AstChangesInformation::AppendOnly => ChangesInformation::AppendOnly,
        };
        let at_before = &cc.at_before;
        let at = Some(self.lower_time_travel_form(at_before_form(
            &at_before.kind,
            at_before.is_before,
            at_before.span,
        ))?);
        let end = cc
            .end
            .as_ref()
            .map(|e| self.lower_time_travel_form(at_before_form(&e.kind, false, e.span)))
            .transpose()?;
        Ok(ChangesClause {
            information,
            at,
            end,
        })
    }

    /// One value of a time-travel clause, with its literal.
    pub(super) fn lower_time_value(
        &mut self,
        expr: &crate::ast::AstExpr,
    ) -> Result<crate::ir::plan::TimeValue, LowerError> {
        Ok(crate::ir::plan::TimeValue {
            expr: self.lower_expr(expr, None)?,
            literal: crate::ir::ddl_plan::written_literal(expr, self.source),
        })
    }

    /// Lower `AstSampleClause` to `TableSample`.
    /// and System/Block into another; we map to the canonical IR keyword.
    /// `repeatable` is left `None` because the AST uses the single `seed`
    /// field for both `SEED(n)` and `REPEATABLE(n)` keywords.
    pub(super) fn lower_sample_clause(
        &mut self,
        sample: &crate::ast::AstSampleClause,
    ) -> Result<TableSample, LowerError> {
        use crate::ast::{AstSampleMethod, AstSampleSize};
        let method_keyword = match sample.method.as_ref() {
            Some(AstSampleMethod::Bernoulli) => Some(SampleKeyword::Bernoulli),
            Some(AstSampleMethod::System) => Some(SampleKeyword::System),
            None => crate::ir::normalize::dialect_in_force()
                .samples_by_system_by_default()
                .then_some(SampleKeyword::System),
        };
        let size = match &sample.size {
            AstSampleSize::Probability(e) => SampleSize::Probability(self.lower_expr(e, None)?),
            AstSampleSize::Rows(e) => SampleSize::Rows(self.lower_expr(e, None)?),
            AstSampleSize::Bucket { bucket, buckets } => SampleSize::Bucket {
                bucket: Box::new(self.lower_expr(bucket, None)?),
                buckets: Box::new(self.lower_expr(buckets, None)?),
            },
        };
        let seed = sample
            .seed
            .as_ref()
            .map(|e| self.lower_expr(e, None))
            .transpose()?;
        Ok(TableSample {
            method_keyword,
            size,
            seed,
            repeatable: None,
            span: sample.span,
        })
    }

    /// Lower BigQuery `WITH OFFSET [AS alias]` into typed scan modifier payload.
    pub(super) fn lower_with_offset_clause(
        &self,
        with_offset: &crate::ast::AstWithOffset,
    ) -> WithOffset {
        WithOffset {
            alias: with_offset
                .alias
                .as_ref()
                .map(|alias| self.column_at(alias.span)),
            alias_span: with_offset.alias.as_ref().map(|alias| alias.span),
            span: with_offset.span,
        }
    }

    /// Lower T-SQL table-hint clause into typed scan-hint entries.
    pub(super) fn lower_scan_table_hints(
        &self,
        hints: &crate::ast::AstTableHintClause,
    ) -> Vec<ScanTableHint> {
        hints
            .hints
            .iter()
            .map(|hint| {
                let kind = match &hint.kind {
                    // Closed-enum mapping AST variant → IR variant. Each
                    // documented T-SQL simple-keyword form has its own
                    // typed variant on both sides, so post-parse code
                    // never re-derives the keyword identity from
                    // source text.
                    AstTableHintKind::NoLock => ScanTableHintKind::NoLock,
                    AstTableHintKind::ReadUncommitted => ScanTableHintKind::ReadUncommitted,
                    AstTableHintKind::ReadCommitted => ScanTableHintKind::ReadCommitted,
                    AstTableHintKind::ReadCommittedLock => ScanTableHintKind::ReadCommittedLock,
                    AstTableHintKind::RepeatableRead => ScanTableHintKind::RepeatableRead,
                    AstTableHintKind::Serializable => ScanTableHintKind::Serializable,
                    AstTableHintKind::Snapshot => ScanTableHintKind::Snapshot,
                    AstTableHintKind::UpdLock => ScanTableHintKind::UpdLock,
                    AstTableHintKind::HoldLock => ScanTableHintKind::HoldLock,
                    AstTableHintKind::RowLock => ScanTableHintKind::RowLock,
                    AstTableHintKind::PagLock => ScanTableHintKind::PagLock,
                    AstTableHintKind::TabLock => ScanTableHintKind::TabLock,
                    AstTableHintKind::TabLockX => ScanTableHintKind::TabLockX,
                    AstTableHintKind::XLock => ScanTableHintKind::XLock,
                    AstTableHintKind::ReadPast => ScanTableHintKind::ReadPast,
                    AstTableHintKind::NoWait => ScanTableHintKind::NoWait,
                    AstTableHintKind::NoExpand => ScanTableHintKind::NoExpand,
                    AstTableHintKind::ForceScan => ScanTableHintKind::ForceScan,
                    AstTableHintKind::KeepIdentity => ScanTableHintKind::KeepIdentity,
                    AstTableHintKind::KeepDefaults => ScanTableHintKind::KeepDefaults,
                    AstTableHintKind::IgnoreConstraints => ScanTableHintKind::IgnoreConstraints,
                    AstTableHintKind::IgnoreTriggers => ScanTableHintKind::IgnoreTriggers,
                    AstTableHintKind::OtherSimple => ScanTableHintKind::OtherSimple,
                    AstTableHintKind::Index { values } => ScanTableHintKind::Index {
                        values: values.clone(),
                    },
                    AstTableHintKind::ForceSeek {
                        index_name,
                        columns,
                    } => ScanTableHintKind::ForceSeek {
                        index_name: *index_name,
                        columns: columns.clone(),
                    },
                    AstTableHintKind::SpatialWindowMaxCells { value } => {
                        ScanTableHintKind::KeyValue {
                            key_span: hint.span,
                            value_span: *value,
                        }
                    }
                };
                ScanTableHint {
                    kind,
                    span: hint.span,
                }
            })
            .collect()
    }

    /// Wrap `inner` in `RelPlan::TableSample` if `tr` carries a
    /// `SAMPLE` / `TABLESAMPLE` clause; otherwise return `inner`
    /// unchanged.
    pub(super) fn maybe_wrap_table_sample(
        &mut self,
        inner: RelPlan,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        match tr.sample.as_deref() {
            Some(sample_ast) => self.wrap_table_sample(inner, sample_ast, from_item_node, tr.span),
            None => Ok(inner),
        }
    }

    /// `inner` under the sample `sample_ast`, the result spanning `span`.
    pub(super) fn wrap_table_sample(
        &mut self,
        inner: RelPlan,
        sample_ast: &crate::ast::AstSampleClause,
        from_item_node: crate::ast::NodeId,
        span: Span,
    ) -> Result<RelPlan, LowerError> {
        let sample = self.lower_sample_clause(sample_ast)?;
        Ok(RelPlan::TableSample {
            input: Box::new(inner),
            sample,
            node_id: from_item_node,
            span,
            hints: Vec::new(),
        })
    }
}
