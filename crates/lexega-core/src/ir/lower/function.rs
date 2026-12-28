// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Function calls: arguments, set-returning calls, lambdas and `WITHIN GROUP`.

use super::*;
use crate::ast::{
    AstExpr, AstFunctionArg, AstSetQuantifier, AstStmt, AstTableSource, AstWithinGroup, TrimSide,
};
use crate::context::node_metadata::IdentKey;
use crate::dialect::{Dialect, ItemNaming};
use crate::error::ExpectInvariant;
use crate::ir::catalog::FunctionKind;
use crate::ir::dynamic_sql::unparenthesized;
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AggregateCall, GeneratedColumn, NullTreatment, Ordinality, ProjectItem, RelPlan, ResolvedFunc,
    ScanModifier, SortKey,
};
use crate::ir::scalar::{NonValue, NonValueArg, ScalarExpr};
use crate::ir::slice_span;
use crate::ir::strict::{AggregateContextCategory, OpaqueReason};
use crate::ir::utils::dotted_name_segments;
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

/// What names the column a select or returned item gives that writes no alias
/// ([`item_name`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemName {
    /// The name written there: a column's, a field's or a function's.
    Written(Span),
    /// The name the dialect gives an expression of its kind, written nowhere
    /// (PostgreSQL's `case`).
    Given(String),
    /// No name a reader can write but the text there: its expression, or the one
    /// inside an ODBC escape (`{fn F(…)}`), which a driver sends in its place.
    Text(Span),
}

impl ItemName {
    /// Where the name is written, where it is.
    fn written_at(&self) -> Option<Span> {
        match self {
            ItemName::Written(at) => Some(*at),
            ItemName::Given(_) | ItemName::Text(_) => None,
        }
    }
}

impl ItemName {
    /// Where the text that stands for a name is.
    pub(super) fn text_at(&self) -> Option<Span> {
        match self {
            ItemName::Text(span) => Some(*span),
            ItemName::Written(_) | ItemName::Given(_) => None,
        }
    }
}

impl LowerCtx<'_> {
    /// The name `name` gives a column, as the statement writes it, or the text
    /// that stands for one.
    pub(super) fn unaliased_name(&self, name: &ItemName) -> ColumnName {
        ColumnName::Written(match name {
            ItemName::Written(at) | ItemName::Text(at) => {
                slice_span(self.source, *at).unwrap_or("").to_string()
            }
            ItemName::Given(name) => name.clone(),
        })
    }
}

/// What an expression holds that may name it ([`named_by`]).
enum NamedBy<'e> {
    Column(Span),
    /// The field a dot reads of the value.
    Field(&'e AstExpr, Span),
    /// The field a colon reads of the value.
    PathField(Span),
    /// An element or a slice of the value.
    Element(&'e AstExpr),
    /// The value itself: parentheses, a collation.
    Same(&'e AstExpr),
    /// The value, converted to the type.
    Converted(&'e AstExpr, Span),
    /// A literal of the type.
    Typed(Span),
    /// The function of the name written there.
    Call(Span),
    /// The expression inside an ODBC escape.
    Escaped(Span),
    /// What PostgreSQL's grammar makes a call of the function, or treats as one.
    Function(&'static str),
    Extract,
    /// A `CASE` and its `ELSE`.
    Case(Option<&'e AstExpr>),
    /// The one value of the query.
    Query(&'e AstStmt),
    /// An operator, a test, a literal, a variable, a text a template writes.
    Nothing,
}

fn named_by(expr: &AstExpr) -> NamedBy<'_> {
    match expr {
        AstExpr::Ident { column_ref, .. } => NamedBy::Column(column_ref.name.span),
        AstExpr::ObjectFieldDot {
            base, field_span, ..
        } => NamedBy::Field(base, *field_span),
        AstExpr::ObjectFieldColon { field_span, .. } => NamedBy::PathField(*field_span),
        AstExpr::ArraySubscript { base, .. }
        | AstExpr::ArraySlice { base, .. }
        | AstExpr::ObjectFieldBracket { base, .. } => NamedBy::Element(base),
        AstExpr::Parenthesized { expr, .. } | AstExpr::Collate { expr, .. } => NamedBy::Same(expr),
        AstExpr::Cast {
            expr, target_type, ..
        }
        | AstExpr::TryCast {
            expr, target_type, ..
        }
        | AstExpr::SafeCast {
            expr, target_type, ..
        }
        | AstExpr::TypeCast {
            expr, target_type, ..
        } => NamedBy::Converted(expr, target_type.span()),
        AstExpr::TypedStringLiteral { type_name_span, .. } => NamedBy::Typed(*type_name_span),
        AstExpr::FunctionCall {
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
        } => NamedBy::Escaped(*inner),
        AstExpr::FunctionCall {
            func_name,
            odbc_fn: None,
            ..
        }
        | AstExpr::WindowFn { func_name, .. } => NamedBy::Call(func_name.span),
        AstExpr::WindowExpr { base, .. } => NamedBy::Same(base),
        AstExpr::TvfWithSchema { func_call, .. } => NamedBy::Same(func_call),
        AstExpr::Extract { odbc_fn: None, .. } => NamedBy::Extract,
        AstExpr::Position { odbc_fn: None, .. } => NamedBy::Function("position"),
        AstExpr::Substring { .. } => NamedBy::Function("substring"),
        AstExpr::Trim { spec, .. } => NamedBy::Function(match spec {
            Some((TrimSide::Leading, _)) => "ltrim",
            Some((TrimSide::Trailing, _)) => "rtrim",
            Some((TrimSide::Both, _)) | None => "btrim",
        }),
        AstExpr::AtTimeZone { .. } => NamedBy::Function("timezone"),
        AstExpr::Array { .. } => NamedBy::Function("array"),
        AstExpr::RowConstructor { .. } => NamedBy::Function("row"),
        AstExpr::ExistsSubquery { negated: false, .. } => NamedBy::Function("exists"),
        AstExpr::Case { else_expr, .. } => NamedBy::Case(else_expr.as_deref()),
        AstExpr::ScalarSubquery { subquery, .. } | AstExpr::SubqueryArg { subquery, .. } => {
            NamedBy::Query(subquery)
        }
        AstExpr::ExistsSubquery { negated: true, .. }
        | AstExpr::Literal { .. }
        | AstExpr::Placeholder { .. }
        | AstExpr::JinjaPlaceholder { .. }
        | AstExpr::JinjaConditional { .. }
        | AstExpr::DbtRef { .. }
        | AstExpr::DbtSource { .. }
        | AstExpr::DbtVar { .. }
        | AstExpr::DbtConfig { .. }
        | AstExpr::DbtThis { .. }
        | AstExpr::PositionRef { .. }
        | AstExpr::IdentifierName { .. }
        | AstExpr::ScriptingVarRef { .. }
        | AstExpr::SessionVarRef { .. }
        | AstExpr::InList { .. }
        | AstExpr::InUnnest { .. }
        | AstExpr::InSubquery { .. }
        | AstExpr::GraphMatch { .. }
        | AstExpr::BinaryOp { .. }
        | AstExpr::LogicalChain { .. }
        | AstExpr::OperatorChain { .. }
        | AstExpr::Spread { .. }
        | AstExpr::Object { .. }
        | AstExpr::QuantifiedSubquery { .. }
        | AstExpr::QuantifiedArray { .. }
        | AstExpr::QualifiedStar { .. }
        | AstExpr::UnqualifiedStar { .. }
        | AstExpr::QualifiedStarFromExpr { .. }
        | AstExpr::Prior { .. }
        | AstExpr::ConnectByRoot { .. }
        | AstExpr::IsNull { .. }
        | AstExpr::IsPredicate { .. }
        | AstExpr::IsDistinctFrom { .. }
        | AstExpr::Like { .. }
        | AstExpr::SimilarTo { .. }
        | AstExpr::Between { .. }
        | AstExpr::MatchAgainst { .. }
        | AstExpr::FullTextPredicate { .. }
        | AstExpr::MethodCall { .. }
        | AstExpr::StaticMethodCall { .. }
        | AstExpr::NextValueFor { .. }
        | AstExpr::Error { .. } => NamedBy::Nothing,
    }
}

/// What names the column the select or returned item `expr`, written in `source`
/// with no alias, gives, as `dialect` names it ([`ItemNaming`]).
pub fn item_name(expr: &AstExpr, source: &str, dialect: &dyn Dialect) -> ItemName {
    if let NamedBy::Escaped(inner) = named_by(expr) {
        return ItemName::Text(inner);
    }
    let name = match dialect.item_naming() {
        ItemNaming::Column => match named_by(expr) {
            NamedBy::Column(at) => Some(ItemName::Written(at)),
            NamedBy::Field(..)
            | NamedBy::PathField(_)
            | NamedBy::Element(_)
            | NamedBy::Same(_)
            | NamedBy::Converted(..)
            | NamedBy::Typed(_)
            | NamedBy::Call(_)
            | NamedBy::Escaped(_)
            | NamedBy::Function(_)
            | NamedBy::Extract
            | NamedBy::Case(_)
            | NamedBy::Query(_)
            | NamedBy::Nothing => None,
        },
        ItemNaming::Field => match named_by(unparenthesized(expr)) {
            NamedBy::Column(at) | NamedBy::Field(_, at) => Some(ItemName::Written(at)),
            NamedBy::PathField(_)
            | NamedBy::Element(_)
            | NamedBy::Same(_)
            | NamedBy::Converted(..)
            | NamedBy::Typed(_)
            | NamedBy::Call(_)
            | NamedBy::Escaped(_)
            | NamedBy::Function(_)
            | NamedBy::Extract
            | NamedBy::Case(_)
            | NamedBy::Query(_)
            | NamedBy::Nothing => None,
        },
        ItemNaming::Converted => {
            let expr = unparenthesized(expr);
            let held = match named_by(expr) {
                NamedBy::Converted(held, _) => unparenthesized(held),
                NamedBy::Column(_)
                | NamedBy::Field(..)
                | NamedBy::PathField(_)
                | NamedBy::Element(_)
                | NamedBy::Same(_)
                | NamedBy::Typed(_)
                | NamedBy::Call(_)
                | NamedBy::Escaped(_)
                | NamedBy::Function(_)
                | NamedBy::Extract
                | NamedBy::Case(_)
                | NamedBy::Query(_)
                | NamedBy::Nothing => expr,
            };
            column_or_path_field(held).map(ItemName::Written)
        }
        ItemNaming::WhatItHolds {
            extract,
            type_names,
        } => name_of_what_it_holds(expr, source, dialect, extract, type_names),
    };
    // `@v` and `@@version` name no column: T-SQL gives the item no name,
    // MySQL its text.
    let names_a_column = |name: &ItemName| match name.written_at() {
        Some(at) => !slice_span(source, at).is_some_and(|name| name.starts_with('@')),
        None => true,
    };
    name.filter(names_a_column)
        .unwrap_or_else(|| ItemName::Text(expr.span()))
}

/// The name of the column `expr` is, or of the last field of the path into a
/// value it is, one that starts at a colon (`raw:store.fruit[0]`).
fn column_or_path_field(expr: &AstExpr) -> Option<Span> {
    let mut last = None;
    let mut path = expr;
    loop {
        path = match named_by(path) {
            NamedBy::Column(at) => {
                return match std::ptr::eq(path, expr) {
                    true => Some(at),
                    false => None,
                }
            }
            NamedBy::PathField(at) => return last.or(Some(at)),
            NamedBy::Field(base, at) => {
                last = last.or(Some(at));
                base
            }
            NamedBy::Element(base) => base,
            NamedBy::Same(_)
            | NamedBy::Converted(..)
            | NamedBy::Typed(_)
            | NamedBy::Call(_)
            | NamedBy::Escaped(_)
            | NamedBy::Function(_)
            | NamedBy::Extract
            | NamedBy::Case(_)
            | NamedBy::Query(_)
            | NamedBy::Nothing => return None,
        };
    }
}

/// The name PostgreSQL gives `expr` (`FigureColname`): a column's, a field's or a
/// function's, at any depth of casts, collations, subscripts and `ELSE`s; else
/// `case`, or the type of a cast, of the outermost of them.
fn name_of_what_it_holds(
    expr: &AstExpr,
    source: &str,
    dialect: &dyn Dialect,
    extract: &str,
    type_names: &[(&str, &str)],
) -> Option<ItemName> {
    let type_name = |at: Span| {
        let written = slice_span(source, at)?;
        let key = crate::routines::type_name_key(written, dialect);
        let key = key.split('[').next().unwrap_or(&key).trim();
        let name = type_names
            .iter()
            .find_map(|(documented, catalogued)| (*documented == key).then_some(*catalogued))
            .unwrap_or(key);
        // A type's own name, past its schema's.
        let own = name.rsplit('.').next().unwrap_or(name);
        Some(ItemName::Given(own.to_string()))
    };
    let mut otherwise: Option<ItemName> = None;
    let mut held = expr;
    loop {
        held = match named_by(held) {
            NamedBy::Column(at) | NamedBy::Field(_, at) | NamedBy::PathField(at) => {
                return Some(ItemName::Written(at))
            }
            NamedBy::Call(at) => {
                let written = slice_span(source, at)?;
                let name = *dotted_name_segments(written, at.start).last()?;
                // The grammar makes `trim(x)` a call of `btrim`.
                return Some(match written.eq_ignore_ascii_case("trim") {
                    true => ItemName::Given("btrim".to_string()),
                    false => ItemName::Written(name),
                });
            }
            NamedBy::Function(name) => return Some(ItemName::Given(name.to_string())),
            NamedBy::Extract => return Some(ItemName::Given(extract.to_string())),
            NamedBy::Element(base) | NamedBy::Same(base) => base,
            NamedBy::Converted(value, to) => {
                otherwise = otherwise.or_else(|| type_name(to));
                value
            }
            NamedBy::Typed(of) => return otherwise.or_else(|| type_name(of)),
            NamedBy::Case(value) => {
                otherwise.get_or_insert_with(|| ItemName::Given("case".to_string()));
                match value {
                    Some(value) => value,
                    None => return otherwise,
                }
            }
            // Its one column has a name already, or none at all.
            NamedBy::Query(query) => {
                otherwise = None;
                match first_item(query)? {
                    FirstItem::Aliased(at) => return Some(ItemName::Written(at)),
                    FirstItem::Value(value) => value,
                }
            }
            NamedBy::Escaped(_) | NamedBy::Nothing => return otherwise,
        };
    }
}

/// The first item of a query's select list.
enum FirstItem<'q> {
    /// Its alias.
    Aliased(Span),
    /// The expression of one with no alias.
    Value(&'q AstExpr),
}

/// The first item the query `query` selects; `None` where it lists none, or a
/// template writes it.
fn first_item(query: &AstStmt) -> Option<FirstItem<'_>> {
    let AstStmt::Query(query) = query else {
        return None;
    };
    let items = match &query.leading_select()?.projection.kind {
        crate::ast::AstProjectionKind::Columns(items) => items,
        crate::ast::AstProjectionKind::Star(_) => return None,
    };
    let crate::ast::ProjectionItemKind::SelectItem(item) = &items.first()?.kind else {
        return None;
    };
    match &item.alias {
        Some(alias) => alias.name().map(|name| FirstItem::Aliased(name.span)),
        None => Some(FirstItem::Value(&item.expr)),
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

        let distinct = quantifier
            .as_ref()
            .is_some_and(AstSetQuantifier::is_distinct);
        let is_star_call = first.is_none() && counts_rows(raw_name, args);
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
        let catalog_says_aggregate = resolved_kind.is_some_and(FunctionKind::aggregates);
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

/// Whether the call of `function`, a name as written, on `args` is `COUNT(*)`:
/// it reads no column, so it is a call with no argument, which no aggregate
/// is otherwise. Any other function's `*` is the row's columns.
pub(super) fn counts_rows(function: &str, args: &[Box<AstFunctionArg>]) -> bool {
    let [only] = args else {
        return false;
    };
    let counts = ["COUNT", "COUNT_BIG"]
        .iter()
        .any(|count| function.eq_ignore_ascii_case(count));
    counts && only.is_star()
}
