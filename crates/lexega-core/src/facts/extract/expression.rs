// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The expressions that define an object and are in no query (a policy's
//! condition, a `CHECK`, a default, a function's value): each read into facts
//! as the one value of a row is.

use super::policy::BodyReader;
use super::{slice_span_text, CatalogCtx, QueryWalker};
use crate::ast::{AstExpr, NodeId};
use crate::catalog::CatalogIndex;
use crate::context::node_metadata::IdentKey;
use crate::dialect::NameKind;
use crate::facts::expr::{Expr, NestedQueries, OpaqueExpr, OpaqueExprReason};
use crate::facts::identity::TextOrigin;
use crate::facts::policy::PolicyArgument;
use crate::facts::query::QueryFacts;
use crate::facts::reasoning::{QueryInputs, Reasoning};
use crate::ir::expression_fact::build_scan_index;
use crate::ir::lower::{lower_object_expression, AroundStatement, ObjectNames};
use crate::ir::model_catalog::ModelCatalog;
use crate::ir::{FunctionCatalog, RelPlan, SessionContext};
use crate::lexer::token::Span;

/// Reads such expressions of one statement, and keeps the facts of the
/// queries nested in them.
pub struct ExpressionReader<'a> {
    /// The text the statement is written in.
    pub source: &'a str,
    pub functions: &'a FunctionCatalog,
    pub session: &'a SessionContext,
    /// What the script and the dialect around the statement tell.
    pub around: AroundStatement<'a>,
    pub catalog: Option<&'a CatalogIndex>,
    pub models: Option<&'a ModelCatalog>,
    pub reasoning: &'a dyn Reasoning,
    pub placeholders: &'a [Span],
    nested: std::cell::RefCell<NestedQueries>,
}

/// The statement an expression is of, and what the expression can name.
#[derive(Clone, Copy)]
pub(in crate::facts::extract) struct Of<'a> {
    pub(super) node: NodeId,
    /// Where each parameter of a policy or a function is named.
    pub(super) parameters: &'a [Span],
    /// Where the table whose columns it reads is named, of a policy that
    /// names one.
    pub(super) table: Option<Span>,
}

impl Of<'_> {
    /// An expression of the statement `node` that names no parameter.
    pub(super) fn statement(node: NodeId) -> Self {
        Self {
            node,
            parameters: &[],
            table: None,
        }
    }
}

impl<'a> ExpressionReader<'a> {
    /// `nested_before`: how many nested queries the readings of the statement
    /// before this one found.
    #[allow(clippy::too_many_arguments)] // where one statement is read
    pub fn new(
        source: &'a str,
        functions: &'a FunctionCatalog,
        session: &'a SessionContext,
        around: AroundStatement<'a>,
        catalog: Option<&'a CatalogIndex>,
        models: Option<&'a ModelCatalog>,
        reasoning: &'a dyn Reasoning,
        placeholders: &'a [Span],
        nested_before: usize,
    ) -> Self {
        Self {
            source,
            functions,
            session,
            around,
            catalog,
            models,
            reasoning,
            placeholders,
            nested: std::cell::RefCell::new(NestedQueries::after(nested_before)),
        }
    }

    /// `expr` as facts.
    pub(super) fn value(&self, expr: &AstExpr, of: Of<'_>) -> Expr {
        self.read(expr, of, false)
    }

    /// `expr`, a condition, as facts: `TRUE` where it, or an arm of a `CASE`
    /// it is, holds for every row whatever the values are.
    pub(super) fn condition(&self, expr: &AstExpr, of: Of<'_>) -> Expr {
        self.read(expr, of, true)
    }

    fn read(&self, expr: &AstExpr, of: Of<'_>, condition: bool) -> Expr {
        let parameters: Vec<(IdentKey, Span)> = of
            .parameters
            .iter()
            .map(|&at| {
                let name = slice_span_text(self.source, at).trim();
                (IdentKey::new_as(name, NameKind::Column), at)
            })
            .collect();
        let names = ObjectNames {
            parameters: &parameters,
            table: of.table,
        };
        let lowered = lower_object_expression(
            expr,
            of.node,
            names,
            self.source,
            self.functions,
            self.session,
            self.catalog,
            self.models,
            self.around,
        );
        let Ok(((plan, tables, bindings, _, _), parameters)) = lowered else {
            return self.unread(expr);
        };
        let RelPlan::Values { rows, .. } = &plan else {
            return self.unread(expr);
        };
        let Some(value) = rows.first().and_then(|row| row.first()) else {
            return self.unread(expr);
        };
        let scan_index = build_scan_index(&plan);
        let ctx = CatalogCtx {
            catalog: self.catalog.map(|_| &tables),
            known: Some(&tables),
            function_catalog: self.functions,
            source: self.source,
            scan_index: Some(&scan_index),
            reasoning: self.reasoning,
            placeholders: self.placeholders,
            output_columns: false,
            parameters: &parameters,
            nested_before: 0,
        };
        let reasoning = self.reasoning.for_query(QueryInputs {
            plan: &plan,
            bindings: &bindings,
            catalog: ctx.tables(),
            function_catalog: self.functions,
            source: self.source,
        });
        let mut nested = self.nested.borrow_mut();
        let mut walker = QueryWalker::new(
            &bindings,
            &ctx,
            &plan,
            reasoning.as_ref(),
            Vec::new(),
            &mut nested,
        );
        match condition {
            true => walker.project_condition(value),
            false => walker.project_value(value),
        }
    }

    /// An expression that did not lower, as its text.
    fn unread(&self, expr: &AstExpr) -> Expr {
        Expr::Opaque {
            opaque: OpaqueExpr {
                reason: OpaqueExprReason::UnparsedFragment,
                rendered: slice_span_text(self.source, expr.span()).to_string(),
                origin: TextOrigin::Value(expr.span()),
            },
        }
    }

    /// Hands `read` what tells the values that an expression read here, the
    /// body of a policy or a function with the parameters `arguments`, gives.
    pub(super) fn with_body<R>(
        &self,
        arguments: &[PolicyArgument],
        read: impl FnOnce(&BodyReader<'_>) -> R,
    ) -> R {
        read(&BodyReader {
            functions: self.functions,
            nested: &self.nested.borrow(),
            arguments,
            cast_over_length: self.around.meaning.cast_over_length,
        })
    }

    /// The facts of the queries nested in the expressions read, in the order
    /// their subqueries number them.
    pub(crate) fn into_nested(self) -> Vec<QueryFacts> {
        self.nested.into_inner().into_queries()
    }
}
