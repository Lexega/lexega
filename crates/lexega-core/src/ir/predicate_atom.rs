// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! How a condition is read: what it is built of ([`Condition`], [`Claim`]),
//! the atom one test of a column states, as a [`PredicateFact`], and the
//! [`Constant`]s it holds.

use std::cmp::Ordering;

use super::column::{BindingTable, ColumnId, ColumnOrigin};
use super::constraint_types::{converted_orders, string_orders, Decimal, Moment, Orders};
use super::plan::ResolvedFunc;
use super::predicate_extraction::span_text;
use super::scalar::{
    BinOpKind, ColumnRead, ComparisonOp, IsPredicate, LikeKind, Lit, LogicalOp, OperatorReading,
    QuantifiedRhs, Quantifier, ScalarExpr, SqlType, UnaryOpKind,
};
use crate::context::node_metadata::{
    BetweenBounds, ColumnRef, ColumnSourceType, IdentKey, PredicateFact, PredicateOp,
};
use crate::lexer::Span;

/// The column reference a bound column presents at `span`.
pub fn column_ref_for(bindings: &BindingTable, id: ColumnId, span: Span) -> ColumnRef {
    match bindings.get(id) {
        Some(binding) => {
            let mut col_ref = ColumnRef::new(binding.display_name.written()).with_span(span);
            match &binding.origin {
                // An unattributed column is a column of a table that is
                // not known.
                ColumnOrigin::Table { .. } | ColumnOrigin::Unattributed { .. } => {
                    col_ref = col_ref.with_source_type(ColumnSourceType::BaseTable);
                }
                ColumnOrigin::Computed { .. }
                | ColumnOrigin::Merged { .. }
                | ColumnOrigin::Variable { .. } => {
                    col_ref = col_ref.with_source_type(ColumnSourceType::Unknown);
                }
                ColumnOrigin::SetOp { .. }
                | ColumnOrigin::OuterRef { .. }
                | ColumnOrigin::RecursiveRef { .. } => {}
            }
            col_ref
        }
        None => ColumnRef::new(String::new()).with_span(span),
    }
}

/// The variable, or the named or numbered parameter, `expr` reads: its
/// identity and a reference naming it as written. A named or numbered
/// parameter is known by its text, as a comparison that holds one is; an
/// anonymous `?` is a new value at each read.
pub(crate) fn operand_variable(source: &str, expr: &ScalarExpr) -> Option<(IdentKey, ColumnRef)> {
    let ScalarExpr::Lit { value, span } = expr else {
        return None;
    };
    let (key, written) = match value {
        Lit::Variable { name, written, .. } if written != "?" => (name.clone(), written.clone()),
        Lit::Variable { .. } | Lit::Variant(_) => {
            let text = span_text(source, *span);
            if text.is_empty() || text == "?" {
                return None;
            }
            (
                IdentKey::from_normalized(text.to_string()),
                text.to_string(),
            )
        }
        Lit::Null
        | Lit::Default
        | Lit::Bool(_)
        | Lit::Integer(_)
        | Lit::Float(_)
        | Lit::Str(_)
        | Lit::Interval { .. }
        | Lit::Bytes { .. }
        | Lit::Typed { .. } => return None,
    };
    Some((key, ColumnRef::new(written).with_span(*span)))
}

// ── Conditions ───────────────────────────────────────────────────────────────

/// How a condition is built: the one reading of the boolean operators.
#[derive(Debug, Clone)]
pub enum Condition<'e> {
    /// `AND` / `OR` (MySQL's `||`) of the operands.
    Joined(LogicalOp, Vec<&'e ScalarExpr>),
    /// `XOR` of the operands, left to right: true where an odd number is.
    Odd(Vec<&'e ScalarExpr>),
    Not(&'e ScalarExpr),
    /// The condition alone: `c = TRUE`, `c <> FALSE`, NULL where `c` is.
    Same(&'e ScalarExpr),
    /// `of IS TRUE` / `of IS FALSE`, by `value`; `IS NOT` where `negated`.
    /// Never NULL.
    Truth {
        of: &'e ScalarExpr,
        value: bool,
        negated: bool,
    },
    Test(Test<'e>),
}

/// What a condition that joins no others tests.
#[derive(Debug, Clone, Copy)]
pub enum Test<'e> {
    Compare {
        op: ComparisonOp,
        left: &'e ScalarExpr,
        right: &'e ScalarExpr,
    },
    /// `IS NOT DISTINCT FROM`, `<=>` where `equal`, `IS DISTINCT FROM`
    /// otherwise. Never NULL.
    NullSafe {
        equal: bool,
        left: &'e ScalarExpr,
        right: &'e ScalarExpr,
    },
    /// `IS NULL`; `IS NOT NULL` where `negated`. Never NULL.
    Null {
        operand: &'e ScalarExpr,
        negated: bool,
    },
    /// `IN (…)`, `= ANY (ARRAY[…])`, over the members written; `NOT IN`,
    /// `<> ALL (ARRAY[…])` where `negated`.
    Among {
        operand: &'e ScalarExpr,
        members: &'e [ScalarExpr],
        negated: bool,
    },
    Between {
        operand: &'e ScalarExpr,
        low: &'e ScalarExpr,
        high: &'e ScalarExpr,
        negated: bool,
    },
    /// Another comparison with the rows of a query or the elements of an
    /// array. `op ALL` of none holds, of a NULL operand too.
    Quantified {
        op: ComparisonOp,
        quantifier: Quantifier,
        operand: &'e ScalarExpr,
        right: &'e QuantifiedRhs,
    },
    /// A test that is NULL where the operand is: a pattern match, a regular
    /// expression, an array or JSON operator.
    Strict(&'e ScalarExpr),
    /// Any other expression standing as a condition.
    Other,
}

/// The elements of an array written out: `ARRAY[a, b]`, `[a, b]`.
fn array_elements(array: &ScalarExpr) -> Option<&[ScalarExpr]> {
    match array {
        ScalarExpr::FuncCall {
            func: ResolvedFunc::Unresolved { raw_name, .. },
            args,
            named_args,
            ..
        } => (raw_name == "ARRAY" && named_args.is_empty()).then_some(args.as_slice()),
        ScalarExpr::FuncCall {
            func: ResolvedFunc::Resolved { .. },
            ..
        }
        | ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::Lit { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => None,
    }
}

/// `of IS <predicate>`; `IS NOT` where `negated`.
fn is_test(of: &ScalarExpr, predicate: IsPredicate, negated: bool) -> Condition<'_> {
    let truth = |value: bool| Condition::Truth { of, value, negated };
    match predicate {
        IsPredicate::True => truth(true),
        IsPredicate::False => truth(false),
        // NULL for NULL.
        IsPredicate::JsonValue
        | IsPredicate::JsonArray
        | IsPredicate::JsonObject
        | IsPredicate::JsonScalar
        | IsPredicate::NfcNormalized
        | IsPredicate::NfdNormalized
        | IsPredicate::NfkcNormalized
        | IsPredicate::NfkdNormalized => Condition::Test(Test::Strict(of)),
    }
}

/// `left op right`.
fn binary<'e>(op: BinOpKind, left: &'e ScalarExpr, right: &'e ScalarExpr) -> Condition<'e> {
    match op.reading() {
        OperatorReading::Connective(op) => Condition::Joined(op, vec![left, right]),
        OperatorReading::Xor => Condition::Odd(vec![left, right]),
        OperatorReading::Comparison(op) => compared_truth(op, left, right)
            .unwrap_or(Condition::Test(Test::Compare { op, left, right })),
        OperatorReading::NullSafe { equal } => {
            Condition::Test(Test::NullSafe { equal, left, right })
        }
        OperatorReading::StrictTest => Condition::Test(Test::Strict(left)),
        OperatorReading::OtherTest | OperatorReading::Value => Condition::Test(Test::Other),
    }
}

/// `condition = TRUE` is the condition, and `condition = FALSE` its
/// negation, NULL where it is; `<>` the other way round. `None` where
/// neither side is a condition beside `TRUE` or `FALSE`.
fn compared_truth<'e>(
    op: ComparisonOp,
    left: &'e ScalarExpr,
    right: &'e ScalarExpr,
) -> Option<Condition<'e>> {
    let equal = match op {
        ComparisonOp::Eq => true,
        ComparisonOp::NotEq => false,
        ComparisonOp::Lt | ComparisonOp::LtEq | ComparisonOp::Gt | ComparisonOp::GtEq => {
            return None
        }
    };
    let truth = |expr: &ScalarExpr| match Constant::of(expr, None)? {
        Constant::Bool(value) => Some(value),
        Constant::Null | Constant::Number { .. } | Constant::Text(_) | Constant::Typed { .. } => {
            None
        }
    };
    let (condition, value) = if left.is_condition() {
        (left, truth(right)?)
    } else if right.is_condition() {
        (right, truth(left)?)
    } else {
        return None;
    };
    Some(match value == equal {
        true => Condition::Same(condition),
        false => Condition::Not(condition),
    })
}

impl ScalarExpr {
    /// How the expression is built as a condition. Closed-enum exhaustive:
    /// a new expression, operator or test is read here or not at all.
    pub fn condition(&self) -> Condition<'_> {
        match self {
            ScalarExpr::BinOp {
                op, left, right, ..
            } => binary(*op, left, right),
            ScalarExpr::LogicalChain { op, operands, .. } => {
                Condition::Joined(*op, operands.iter().collect())
            }
            // A run of one connective, or of `XOR`; any other run mixes
            // values and tests.
            ScalarExpr::OperatorChain {
                operands,
                operators,
                ..
            } => {
                let reading = operators.first().map(|op| op.reading());
                let one = operators.iter().all(|op| Some(op.reading()) == reading);
                match reading.filter(|_| one) {
                    Some(OperatorReading::Xor) => Condition::Odd(operands.iter().collect()),
                    Some(OperatorReading::Connective(op)) => {
                        Condition::Joined(op, operands.iter().collect())
                    }
                    Some(
                        OperatorReading::Comparison(_)
                        | OperatorReading::NullSafe { .. }
                        | OperatorReading::StrictTest
                        | OperatorReading::OtherTest
                        | OperatorReading::Value,
                    )
                    | None => Condition::Test(Test::Other),
                }
            }
            ScalarExpr::UnaryOp { op, arg, .. } => match op {
                UnaryOpKind::Not => Condition::Not(arg),
                UnaryOpKind::IsNull => Condition::Test(Test::Null {
                    operand: arg,
                    negated: false,
                }),
                UnaryOpKind::IsNotNull => Condition::Test(Test::Null {
                    operand: arg,
                    negated: true,
                }),
                UnaryOpKind::Is(predicate) => is_test(arg, *predicate, false),
                UnaryOpKind::IsNot(predicate) => is_test(arg, *predicate, true),
                // A value standing as a condition.
                UnaryOpKind::Neg
                | UnaryOpKind::Plus
                | UnaryOpKind::AtLocal
                | UnaryOpKind::Collate
                | UnaryOpKind::Prior
                | UnaryOpKind::Spread
                | UnaryOpKind::BitwiseNot
                | UnaryOpKind::SquareRoot
                | UnaryOpKind::AbsoluteValue
                | UnaryOpKind::Other(_) => Condition::Test(Test::Other),
            },
            ScalarExpr::InList {
                expr,
                list,
                negated,
                span: _,
            } => Condition::Test(Test::Among {
                operand: expr,
                members: list,
                negated: *negated,
            }),
            ScalarExpr::Between {
                expr,
                low,
                high,
                negated,
                span: _,
            } => Condition::Test(Test::Between {
                operand: expr,
                low,
                high,
                negated: *negated,
            }),
            ScalarExpr::QuantifiedCmp {
                op,
                quantifier,
                negated,
                left,
                right,
                span: _,
            } => {
                let (op, quantifier) = match (negated, quantifier) {
                    (false, quantifier) => (*op, *quantifier),
                    (true, Quantifier::Any) => (op.negated(), Quantifier::All),
                    (true, Quantifier::All) => (op.negated(), Quantifier::Any),
                };
                let members = match right {
                    QuantifiedRhs::List(items) => Some(items.as_slice()),
                    QuantifiedRhs::Array(array) => array_elements(array),
                    QuantifiedRhs::Subquery(..) => None,
                };
                let quantified = Test::Quantified {
                    op,
                    quantifier,
                    operand: left,
                    right,
                };
                let among = |negated: bool| match members {
                    // Among no members is nothing, of a NULL operand too.
                    Some(members) if !members.is_empty() => Test::Among {
                        operand: left,
                        members,
                        negated,
                    },
                    Some(_) | None => quantified,
                };
                Condition::Test(match (op, quantifier) {
                    (ComparisonOp::Eq, Quantifier::Any) => among(false),
                    (ComparisonOp::NotEq, Quantifier::All) => among(true),
                    (
                        ComparisonOp::Eq
                        | ComparisonOp::NotEq
                        | ComparisonOp::Lt
                        | ComparisonOp::LtEq
                        | ComparisonOp::Gt
                        | ComparisonOp::GtEq,
                        Quantifier::Any | Quantifier::All,
                    ) => quantified,
                })
            }
            ScalarExpr::Like {
                quantifier: None,
                expr,
                ..
            } => Condition::Test(Test::Strict(expr)),
            // Of patterns written out there is one; an array or a query may
            // hold none.
            ScalarExpr::Like {
                quantifier: Some(_),
                pattern,
                expr,
                ..
            } => Condition::Test(match pattern.as_ref() {
                ScalarExpr::Row { .. } => Test::Strict(expr),
                ScalarExpr::Column { .. }
                | ScalarExpr::OuterRef { .. }
                | ScalarExpr::Lit { .. }
                | ScalarExpr::BinOp { .. }
                | ScalarExpr::LogicalChain { .. }
                | ScalarExpr::OperatorChain { .. }
                | ScalarExpr::UnaryOp { .. }
                | ScalarExpr::FuncCall { .. }
                | ScalarExpr::Case { .. }
                | ScalarExpr::Cast { .. }
                | ScalarExpr::InList { .. }
                | ScalarExpr::Between { .. }
                | ScalarExpr::Like { .. }
                | ScalarExpr::Exists { .. }
                | ScalarExpr::ScalarSubquery { .. }
                | ScalarExpr::QuantifiedCmp { .. }
                | ScalarExpr::RowCmp { .. }
                | ScalarExpr::WindowFn { .. }
                | ScalarExpr::FieldAccess { .. }
                | ScalarExpr::Lambda { .. }
                | ScalarExpr::PatternVarRef { .. }
                | ScalarExpr::Opaque { .. } => Test::Other,
            }),
            ScalarExpr::Lit { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => Condition::Test(Test::Other),
        }
    }

    /// Whether the expression is a condition that is true or false of every
    /// row: `EXISTS`, `IS NULL`, `IS TRUE`, `IS DISTINCT FROM`, and
    /// connectives of those.
    fn is_never_null(&self) -> bool {
        match self.condition() {
            Condition::Joined(_, operands) | Condition::Odd(operands) => {
                operands.into_iter().all(ScalarExpr::is_never_null)
            }
            Condition::Not(of) | Condition::Same(of) => of.is_never_null(),
            Condition::Truth { .. } => true,
            Condition::Test(test) => match test {
                Test::NullSafe { .. } | Test::Null { .. } => true,
                Test::Compare { .. }
                | Test::Among { .. }
                | Test::Between { .. }
                | Test::Quantified { .. }
                | Test::Strict(_) => false,
                Test::Other => match self {
                    ScalarExpr::Exists { .. } => true,
                    ScalarExpr::Lit { .. }
                    | ScalarExpr::Column { .. }
                    | ScalarExpr::OuterRef { .. }
                    | ScalarExpr::BinOp { .. }
                    | ScalarExpr::LogicalChain { .. }
                    | ScalarExpr::OperatorChain { .. }
                    | ScalarExpr::UnaryOp { .. }
                    | ScalarExpr::FuncCall { .. }
                    | ScalarExpr::Row { .. }
                    | ScalarExpr::Case { .. }
                    | ScalarExpr::Cast { .. }
                    | ScalarExpr::InList { .. }
                    | ScalarExpr::Between { .. }
                    | ScalarExpr::Like { .. }
                    | ScalarExpr::ScalarSubquery { .. }
                    | ScalarExpr::QuantifiedCmp { .. }
                    | ScalarExpr::RowCmp { .. }
                    | ScalarExpr::WindowFn { .. }
                    | ScalarExpr::FieldAccess { .. }
                    | ScalarExpr::Lambda { .. }
                    | ScalarExpr::PatternVarRef { .. }
                    | ScalarExpr::Opaque { .. } => false,
                },
            },
        }
    }

    /// Whether the expression's value is a truth value by its shape: a
    /// connective, a comparison or another test.
    fn is_condition(&self) -> bool {
        match self {
            ScalarExpr::Exists { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::QuantifiedCmp { .. } => true,
            ScalarExpr::BinOp { op, .. } => op.reading() != OperatorReading::Value,
            ScalarExpr::OperatorChain { operators, .. } => operators
                .last()
                .is_some_and(|op| op.reading() != OperatorReading::Value),
            ScalarExpr::UnaryOp { op, .. } => match op {
                UnaryOpKind::Not
                | UnaryOpKind::IsNull
                | UnaryOpKind::IsNotNull
                | UnaryOpKind::Is(_)
                | UnaryOpKind::IsNot(_) => true,
                UnaryOpKind::Neg
                | UnaryOpKind::Plus
                | UnaryOpKind::AtLocal
                | UnaryOpKind::Collate
                | UnaryOpKind::Prior
                | UnaryOpKind::Spread
                | UnaryOpKind::BitwiseNot
                | UnaryOpKind::SquareRoot
                | UnaryOpKind::AbsoluteValue
                | UnaryOpKind::Other(_) => false,
            },
            ScalarExpr::Lit { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => false,
        }
    }
}

/// A condition, and whether it is asked to be true or false of a row:
/// `holds` false stands for `NOT expr`.
#[derive(Debug, Clone, Copy)]
pub struct Claim<'e> {
    pub expr: &'e ScalarExpr,
    pub holds: bool,
}

/// How a claim compares two columns ([`Claim::compared_columns`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnComparison {
    /// By an operator, NULL where either column is.
    Operator(ComparisonOp),
    /// NULL as a value like others: `IS NOT DISTINCT FROM`, `<=>` where
    /// `equal`, else `IS DISTINCT FROM`.
    NullSafe { equal: bool },
}

/// What a [`Claim`] holds with.
#[derive(Debug, Clone)]
pub enum Parts<'e> {
    /// It holds where each of these does (`And`), or any of them (`Or`),
    /// and is false where one is, or each: none of them is of the same
    /// connective.
    Joined(LogicalOp, Vec<Claim<'e>>),
    /// It is one claim, of an expression that joins none.
    One(Claim<'e>),
}

impl<'e> Claim<'e> {
    /// That `expr` is true.
    pub fn of(expr: &'e ScalarExpr) -> Self {
        Self { expr, holds: true }
    }

    /// The claims this one is made of, a `NOT` read into them: `NOT (a OR
    /// b)` is `NOT a AND NOT b`, `NOT (a AND b)` is `NOT a OR NOT b`, and
    /// connectives directly in one another are one.
    pub fn parts(self) -> Parts<'e> {
        let resolved = self.resolved();
        match resolved {
            Parts::One(_) => resolved,
            Parts::Joined(op, operands) => {
                let mut claims = Vec::with_capacity(operands.len());
                for operand in operands {
                    operand.gather(op, &mut claims);
                }
                Parts::Joined(op, claims)
            }
        }
    }

    /// [`Claim::parts`] at the top: the operands as they stand.
    fn resolved(self) -> Parts<'e> {
        match self.expr.condition() {
            Condition::Joined(op, operands) => {
                let op = match (op, self.holds) {
                    (op, true) => op,
                    (LogicalOp::And, false) => LogicalOp::Or,
                    (LogicalOp::Or, false) => LogicalOp::And,
                };
                let claims = operands.into_iter().map(|expr| Claim { expr, ..self });
                Parts::Joined(op, claims.collect())
            }
            Condition::Not(expr) => Claim {
                expr,
                holds: !self.holds,
            }
            .resolved(),
            Condition::Same(expr) => Claim { expr, ..self }.resolved(),
            // `c IS TRUE` is true where `c` is, as `NOT (c IS NOT TRUE)` is.
            // Where it is false `c` is false or NULL, and false alone if `c`
            // is never NULL. Of a column it is a test.
            Condition::Truth { of, value, negated }
                if of.is_never_null() || (negated != self.holds && of.is_condition()) =>
            {
                Claim {
                    expr: of,
                    holds: value == (negated != self.holds),
                }
                .resolved()
            }
            Condition::Truth { .. } | Condition::Odd(_) | Condition::Test(_) => Parts::One(self),
        }
    }

    /// Adds this operand of `op`, or, where it joins others by `op` too,
    /// each of those.
    fn gather(self, op: LogicalOp, claims: &mut Vec<Claim<'e>>) {
        match self.resolved() {
            Parts::Joined(inner, operands) if inner == op => {
                for operand in operands {
                    operand.gather(op, claims);
                }
            }
            Parts::Joined(..) => claims.push(self),
            Parts::One(claim) => claims.push(claim),
        }
    }

    /// Whether a claim that joins no others compares a value with itself: it
    /// tells no two rows apart but by whether the value is NULL.
    pub(crate) fn compares_one_value(self) -> bool {
        let test = match self.expr.condition() {
            Condition::Test(test) => test,
            Condition::Truth { .. }
            | Condition::Joined(..)
            | Condition::Odd(_)
            | Condition::Not(_)
            | Condition::Same(_) => return false,
        };
        match test {
            Test::Compare { left, right, .. } | Test::NullSafe { left, right, .. } => {
                one_value(left, right, None)
            }
            Test::Null { .. }
            | Test::Among { .. }
            | Test::Between { .. }
            | Test::Quantified { .. }
            | Test::Strict(_)
            | Test::Other => false,
        }
    }

    /// The comparison the claim states of two whole columns of this query,
    /// its negation in the operator: `a.id = b.id` for `NOT (a.id <> b.id)`.
    pub fn compared_columns(self) -> Option<(ColumnRead<'e>, ColumnComparison, ColumnRead<'e>)> {
        let test = match self.expr.condition() {
            Condition::Test(test) => test,
            Condition::Joined(..)
            | Condition::Odd(_)
            | Condition::Not(_)
            | Condition::Same(_)
            | Condition::Truth { .. } => return None,
        };
        let (by, left, right) = match test {
            Test::Compare { op, left, right } => {
                let op = match self.holds {
                    true => op,
                    false => op.negated(),
                };
                (ColumnComparison::Operator(op), left, right)
            }
            Test::NullSafe { equal, left, right } => {
                let equal = equal == self.holds;
                (ColumnComparison::NullSafe { equal }, left, right)
            }
            Test::Null { .. }
            | Test::Among { .. }
            | Test::Between { .. }
            | Test::Quantified { .. }
            | Test::Strict(_)
            | Test::Other => return None,
        };
        let own = |side: &'e ScalarExpr| {
            side.column_read()
                .filter(|read| read.whole().is_some() && !read.outer)
        };
        Some((own(left)?, by, own(right)?))
    }

    /// The operand a claim that joins no others tests: the one beside a
    /// constant in a comparison, that of a null or truth test, of a list of
    /// constants or of a `BETWEEN`; a column standing as the condition.
    pub fn tested(self, source: Option<&str>) -> Option<&'e ScalarExpr> {
        let test = match self.expr.condition() {
            Condition::Truth { of, .. } => return Some(of),
            Condition::Test(test) => test,
            Condition::Joined(..) | Condition::Odd(_) | Condition::Not(_) | Condition::Same(_) => {
                return None
            }
        };
        let is_constant = |expr: &ScalarExpr| {
            written_constant(expr, source).is_some() || Constant::of(expr, source).is_some()
        };
        match test {
            Test::Compare { left, right, .. } | Test::NullSafe { left, right, .. } => {
                match is_constant(right) {
                    true => Some(left),
                    false => is_constant(left).then_some(right),
                }
            }
            Test::Null { operand, .. } | Test::Between { operand, .. } => Some(operand),
            Test::Among {
                operand, members, ..
            } => members.iter().all(is_constant).then_some(operand),
            Test::Other => Subject::of(self.expr, source).map(|_| self.expr),
            Test::Quantified { .. } | Test::Strict(_) => None,
        }
    }

    /// The atom the claim states, where it is one test of a column, a field
    /// below one, or a variable, with constants: [`PredicateFact::atom`],
    /// the negation in its operator. `refer` names the column a read is of.
    /// A variable or a named parameter is known where `source` names it.
    /// `None` for a claim that states none.
    pub fn atom(
        self,
        source: Option<&str>,
        refer: &dyn Fn(&ColumnRead<'_>) -> ColumnRef,
    ) -> Option<PredicateFact> {
        let span = self.expr.span();
        let constant = |expr: &ScalarExpr| written_constant(expr, source);
        let about = |operand: &ScalarExpr, operator: PredicateOp| {
            let operator = match self.holds {
                true => operator,
                false => operator.negated(),
            };
            Subject::of(operand, source).map(|subject| subject.atom(operator, span, refer))
        };
        // The subject and the constant beside it, either way round.
        let sides = |left: &'e ScalarExpr, right: &'e ScalarExpr| match constant(right) {
            Some(value) => Some((left, value, false)),
            None => constant(left).map(|value| (right, value, true)),
        };
        let same = |left: &ScalarExpr, right: &ScalarExpr| {
            Subject::of(left, source)
                .zip(Subject::of(right, source))
                .is_some_and(|(left, right)| left.same_value(&right))
        };
        let test = match self.expr.condition() {
            Condition::Joined(..) | Condition::Odd(_) | Condition::Not(_) | Condition::Same(_) => {
                return None
            }
            Condition::Truth { of, value, negated } => {
                return about(of, PredicateOp::Truth { value, negated })
            }
            Condition::Test(test) => test,
        };
        match test {
            Test::Compare { op, left, right } => {
                if same(left, right) {
                    return Some(PredicateFact {
                        is_reflexive: true,
                        ..about(left, PredicateOp::Compare(op))?
                    });
                }
                let (operand, value, turned) = sides(left, right)?;
                let op = if turned { op.swapped() } else { op };
                Some(PredicateFact {
                    literal_value: Some(value),
                    ..about(operand, PredicateOp::Compare(op))?
                })
            }
            Test::NullSafe { equal, left, right } => {
                let null = |expr: &ScalarExpr| {
                    Constant::of(expr, source).is_some_and(|value| value == Constant::Null)
                };
                let is_null = match equal {
                    true => PredicateOp::IsNull,
                    false => PredicateOp::IsNotNull,
                };
                if null(right) {
                    return about(left, is_null);
                }
                if null(left) {
                    return about(right, is_null);
                }
                if same(left, right) {
                    return Some(PredicateFact {
                        is_reflexive: true,
                        ..about(left, PredicateOp::NullSafe { equal })?
                    });
                }
                let (operand, value, _) = sides(left, right)?;
                Some(PredicateFact {
                    literal_value: Some(value),
                    ..about(operand, PredicateOp::NullSafe { equal })?
                })
            }
            Test::Null { operand, negated } => about(
                operand,
                match negated {
                    false => PredicateOp::IsNull,
                    true => PredicateOp::IsNotNull,
                },
            ),
            Test::Among {
                operand,
                members,
                negated,
            } => Some(PredicateFact {
                in_list_values: Some(written_constants(members, source)?),
                ..about(
                    operand,
                    match negated {
                        false => PredicateOp::In,
                        true => PredicateOp::NotIn,
                    },
                )?
            }),
            Test::Between {
                operand,
                low,
                high,
                negated,
            } => Some(PredicateFact {
                between_bounds: Some(BetweenBounds {
                    low: constant(low)?,
                    high: constant(high)?,
                }),
                ..about(
                    operand,
                    match negated {
                        false => PredicateOp::Between,
                        true => PredicateOp::NotBetween,
                    },
                )?
            }),
            // A column standing as a condition keeps the rows it is true of,
            // and under `NOT` those it is false of: neither where it is NULL.
            Test::Other => {
                let operator = PredicateOp::Truth {
                    value: self.holds,
                    negated: false,
                };
                Subject::of(self.expr, source).map(|subject| subject.atom(operator, span, refer))
            }
            Test::Quantified { .. } | Test::Strict(_) => None,
        }
    }
}

/// What an atom is about.
pub(crate) enum Subject<'e> {
    /// A column or a field below one, cast or not.
    Column(ColumnRead<'e>),
    /// A variable, or a named or numbered parameter: its identity, and a
    /// reference naming it as written.
    Variable(IdentKey, ColumnRef),
}

impl<'e> Subject<'e> {
    pub(crate) fn of(expr: &'e ScalarExpr, source: Option<&str>) -> Option<Self> {
        match expr.column_read() {
            Some(read) => Some(Subject::Column(read)),
            None => {
                let (key, reference) = operand_variable(source?, expr)?;
                Some(Subject::Variable(key, reference))
            }
        }
    }

    /// Whether both are one value of the row: a variable is one wherever it
    /// is read, and an anonymous `?`, a new value at each read, is no
    /// subject.
    pub(crate) fn same_value(&self, other: &Subject<'_>) -> bool {
        match (self, other) {
            (Subject::Column(own), Subject::Column(theirs)) => own.same_value(theirs),
            (Subject::Variable(own, _), Subject::Variable(theirs, _)) => own == theirs,
            (Subject::Column(_), Subject::Variable(..))
            | (Subject::Variable(..), Subject::Column(_)) => false,
        }
    }

    /// The atom `operator` states of it at `span`.
    pub(crate) fn atom(
        self,
        operator: PredicateOp,
        span: Span,
        refer: &dyn Fn(&ColumnRead<'_>) -> ColumnRef,
    ) -> PredicateFact {
        match self {
            Subject::Column(read) => PredicateFact {
                column_id: Some(read.column),
                field_path: read.path.clone(),
                cast: read.cast.cloned(),
                ..PredicateFact::atom(refer(&read), operator, span)
            },
            Subject::Variable(key, reference) => PredicateFact {
                variable: Some(key),
                ..PredicateFact::atom(reference, operator, span)
            },
        }
    }
}

/// Whether `left` and `right` are one value in every row: the same column,
/// field or variable, under the same casts, signs and arithmetic. A call may
/// give two values, and a cast that is NULL where a value does not convert
/// tells the rows it converts in from the others.
pub(crate) fn one_value(left: &ScalarExpr, right: &ScalarExpr, source: Option<&str>) -> bool {
    if let (Some(left), Some(right)) = (left.column_read(), right.column_read()) {
        return left.same_value(&right);
    }
    if let (Some(left), Some(right)) = (Subject::of(left, source), Subject::of(right, source)) {
        return left.same_value(&right);
    }
    let constant = |expr| Constant::of(expr, source).filter(|value| *value != Constant::Null);
    if let (Some(left), Some(right)) = (constant(left), constant(right)) {
        return left == right;
    }
    if let (Some(left), Some(right)) = (unread_literal(left, source), unread_literal(right, source))
    {
        return left == right;
    }
    let computes = |op: &BinOpKind| op.reading() == OperatorReading::Value;
    match (left, right) {
        (
            ScalarExpr::Cast {
                expr,
                target_type,
                kind,
                span: _,
            },
            ScalarExpr::Cast {
                expr: other,
                target_type: other_type,
                kind: other_kind,
                span: _,
            },
        ) => {
            !kind.null_on_failure()
                && !other_kind.null_on_failure()
                && target_type == other_type
                && one_value(expr, other, source)
        }
        (
            ScalarExpr::BinOp {
                op,
                left,
                right,
                span: _,
            },
            ScalarExpr::BinOp {
                op: other,
                left: other_left,
                right: other_right,
                span: _,
            },
        ) => {
            op == other
                && computes(op)
                && one_value(left, other_left, source)
                && one_value(right, other_right, source)
        }
        (
            ScalarExpr::OperatorChain {
                operands,
                operators,
                span: _,
            },
            ScalarExpr::OperatorChain {
                operands: other_operands,
                operators: others,
                span: _,
            },
        ) => {
            operators == others
                && operators.iter().all(computes)
                && operands.len() == other_operands.len()
                && operands
                    .iter()
                    .zip(other_operands)
                    .all(|(left, right)| one_value(left, right, source))
        }
        (
            ScalarExpr::UnaryOp { op, arg, span: _ },
            ScalarExpr::UnaryOp {
                op: other,
                arg: other_arg,
                span: _,
            },
        ) => op == other && one_value(arg, other_arg, source),
        (
            ScalarExpr::Cast { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. },
            _,
        ) => false,
    }
}

/// The literal in a form not read (`X'01'`) `expr` is, alone or as the
/// argument a `COALESCE` gives: the value it writes.
fn unread_literal<'e>(expr: &'e ScalarExpr, source: Option<&str>) -> Option<&'e Lit> {
    let unread = |expr: &'e ScalarExpr| {
        expr.literal()
            .filter(|literal| literal.is_shown() && Constant::of_literal(literal).is_none())
    };
    unread(expr).or_else(|| first_coalesced(expr, source).and_then(unread))
}

/// The first argument of a `COALESCE`, `NVL` or `IFNULL`, which the call
/// gives wherever it is not NULL.
pub(crate) fn first_coalesced<'e>(
    expr: &'e ScalarExpr,
    source: Option<&str>,
) -> Option<&'e ScalarExpr> {
    match expr {
        ScalarExpr::FuncCall { func, args, .. } => {
            match span_text(source?, func.span())
                .to_ascii_uppercase()
                .as_str()
            {
                "COALESCE" | "NVL" | "IFNULL" => args.first(),
                _ => None,
            }
        }
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::Lit { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => None,
    }
}

// ── Constants ────────────────────────────────────────────────────────────────

/// The value of an expression that reads nothing of the row: no column,
/// subquery, variable or function whose result can vary.
#[derive(Debug, Clone, PartialEq)]
pub enum Constant {
    Null,
    Bool(bool),
    /// A number, and whether it is whole by type: written as an integer
    /// and kept whole by the arithmetic over it.
    Number {
        value: Decimal,
        whole: bool,
    },
    /// A string's value.
    Text(String),
    /// A value of the type `type_name` the string `value`, its quotes
    /// included, writes (`DATE '2024-01-01'`), or an interval as written.
    Typed {
        type_name: String,
        value: String,
    },
}

/// The text the literal lowered at `span` writes: the source's, or, at a
/// parameter marker the caller binds, the bound value's as a literal
/// writes it. A literal the text does not write (one lowering makes) has
/// no such text, so it is never read as a constant.
fn literal_text(source: &str, span: Span) -> std::borrow::Cow<'_, str> {
    let written = span_text(source, span);
    match crate::ir::statement_values::bound_literal_text(written) {
        Some(bound) => std::borrow::Cow::Owned(bound),
        None => std::borrow::Cow::Borrowed(written),
    }
}

/// The value an atom carries of the constant `expr` writes: a literal's as
/// written ([`Lit::atom_value`]), another constant's as a literal writes it.
/// `None` for `NULL` and for an expression that is no constant.
pub fn written_constant(expr: &ScalarExpr, source: Option<&str>) -> Option<String> {
    match expr {
        ScalarExpr::Lit { value, .. } => value.atom_value(),
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::FuncCall { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => Constant::of(expr, source)?.atom_value(),
    }
}

/// [`written_constant`] of each of `list`; `None` where one is none.
pub fn written_constants(list: &[ScalarExpr], source: Option<&str>) -> Option<Vec<String>> {
    list.iter()
        .map(|item| written_constant(item, source))
        .collect()
}

impl Constant {
    /// The value `expr` has on every row, where it reads nothing of the row
    /// and its value does not depend on the dialect, the collation or the
    /// session. `None` where it does, or where it is not decided here.
    ///
    /// `source` is the text the literals and function names are written in.
    /// Without it a call is no constant, and a literal is taken as written.
    ///
    /// Closed-enum exhaustive over [`ScalarExpr`].
    pub fn of(expr: &ScalarExpr, source: Option<&str>) -> Option<Constant> {
        let one = |operand: &ScalarExpr| Constant::of(operand, source);
        match expr {
            ScalarExpr::Lit { value, span } => {
                let constant = Constant::of_literal(value)?;
                match (&constant, source) {
                    (Constant::Bool(value), Some(source)) => {
                        let written = if *value { "TRUE" } else { "FALSE" };
                        literal_text(source, *span)
                            .eq_ignore_ascii_case(written)
                            .then_some(constant)
                    }
                    (Constant::Number { value, .. }, Some(source)) => {
                        let written = Decimal::written(literal_text(source, *span).trim());
                        (written.as_ref() == Some(value)).then_some(constant)
                    }
                    (
                        Constant::Null
                        | Constant::Bool(_)
                        | Constant::Number { .. }
                        | Constant::Text(_)
                        | Constant::Typed { .. },
                        _,
                    ) => Some(constant),
                }
            }

            ScalarExpr::UnaryOp { op, arg, .. } => one(arg)?.under(*op),

            ScalarExpr::BinOp {
                op, left, right, ..
            } => Constant::combined(*op, one(left)?, one(right)?),

            ScalarExpr::LogicalChain { op, operands, .. } => {
                let mut values = operands.iter().map(one);
                let first = values.next()??;
                values.try_fold(first, |folded, value| {
                    Constant::combined(op.as_bin_op(), folded, value?)
                })
            }

            ScalarExpr::OperatorChain {
                operands,
                operators,
                ..
            } => ScalarExpr::fold_chain(operands, operators, one, |folded, op, operand| {
                Constant::combined(op, folded?, one(operand)?)
            })
            .flatten(),

            ScalarExpr::Between {
                expr,
                low,
                high,
                negated,
                ..
            } => {
                let (value, low, high) = (one(expr)?, one(low)?, one(high)?);
                let above = value.compared(ComparisonOp::GtEq, &low)?;
                let below = value.compared(ComparisonOp::LtEq, &high)?;
                Constant::combined(BinOpKind::And, above, below)?.negated_if(*negated)
            }

            ScalarExpr::InList {
                expr,
                list,
                negated,
                ..
            } => {
                let needle = one(expr)?;
                let mut found = Constant::Bool(false);
                for item in list {
                    let equal = needle.compared(ComparisonOp::Eq, &one(item)?)?;
                    found = Constant::combined(BinOpKind::Or, found, equal)?;
                }
                found.negated_if(*negated)
            }

            ScalarExpr::Like {
                kind,
                negated,
                quantifier: None,
                expr,
                pattern,
                escape: None,
                span: _,
            } => {
                let matched = match (one(expr)?, one(pattern)?) {
                    (Constant::Null, _) | (_, Constant::Null) => return Some(Constant::Null),
                    (Constant::Text(text), Constant::Text(pattern)) => like(kind, &text, &pattern)?,
                    (
                        Constant::Bool(_)
                        | Constant::Number { .. }
                        | Constant::Text(_)
                        | Constant::Typed { .. },
                        _,
                    ) => return None,
                };
                Some(Constant::Bool(matched != *negated))
            }

            ScalarExpr::Case {
                operand,
                branches,
                else_,
                ..
            } => {
                let subject = match operand {
                    Some(operand) => Some(one(operand)?),
                    None => None,
                };
                for (when, then) in branches {
                    let condition = one(when)?;
                    let taken = match &subject {
                        Some(subject) => subject
                            .compared(ComparisonOp::Eq, &condition)?
                            .logic()
                            .ok()?,
                        None => condition.logic().ok()?,
                    };
                    if taken == Some(true) {
                        return one(then);
                    }
                }
                match else_ {
                    Some(else_) => one(else_),
                    None => Some(Constant::Null),
                }
            }

            ScalarExpr::Cast {
                expr, target_type, ..
            } => one(expr)?.cast(target_type),

            ScalarExpr::FuncCall { func, args, .. } => {
                let name = span_text(source?, func.span()).to_ascii_uppercase();
                match (name.as_str(), args.as_slice()) {
                    ("COALESCE" | "NVL" | "IFNULL", _) | ("ISNULL", [_, _]) => {
                        for arg in args {
                            let value = one(arg)?;
                            if value != Constant::Null {
                                return Some(value);
                            }
                        }
                        Some(Constant::Null)
                    }
                    ("ISNULL", [arg]) => Some(Constant::Bool(one(arg)? == Constant::Null)),
                    ("NULLIF", [left, right]) => {
                        let left = one(left)?;
                        match left
                            .compared(ComparisonOp::Eq, &one(right)?)?
                            .logic()
                            .ok()?
                        {
                            Some(true) => Some(Constant::Null),
                            Some(false) | None => Some(left),
                        }
                    }
                    ("IF" | "IIF" | "IFF", [condition, then, otherwise]) => {
                        match one(condition)?.logic().ok()? {
                            Some(true) => one(then),
                            Some(false) | None => one(otherwise),
                        }
                    }
                    _ => None,
                }
            }

            ScalarExpr::Like {
                quantifier: Some(_),
                ..
            }
            | ScalarExpr::Like {
                escape: Some(_), ..
            }
            | ScalarExpr::Column { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// The value a literal writes; `None` for a number in a form not read,
    /// for `DEFAULT`, and for a bind parameter or a variable.
    pub fn of_literal(literal: &Lit) -> Option<Constant> {
        let number = |text: &str, whole: bool| {
            Decimal::written(text.trim()).map(|value| Constant::Number { value, whole })
        };
        match literal {
            Lit::Null => Some(Constant::Null),
            Lit::Bool(value) => Some(Constant::Bool(*value)),
            Lit::Integer(text) => number(text, true),
            Lit::Float(text) => number(text, false),
            Lit::Str(raw) => crate::ir::span_extract::string_literal_value(raw).map(Constant::Text),
            Lit::Interval { written, .. } => Some(Constant::Typed {
                type_name: "INTERVAL".to_string(),
                value: written.clone(),
            }),
            Lit::Bytes { tag, value } => Some(Constant::Typed {
                type_name: tag.clone(),
                value: value.clone(),
            }),
            Lit::Typed { type_name, value } => Some(Constant::Typed {
                type_name: type_name.clone(),
                value: value.clone(),
            }),
            Lit::Default | Lit::Variant(_) | Lit::Variable { .. } => None,
        }
    }

    /// The constant as a literal writes it; `None` for `NULL`, and for a
    /// string that holds a character a dialect may read as an escape.
    pub fn atom_value(&self) -> Option<String> {
        match self {
            Constant::Null => None,
            Constant::Bool(value) => Some(value.to_string()),
            Constant::Number { value, .. } => Some(value.to_string()),
            Constant::Text(value) => (!value.contains(['\'', '\\'])).then(|| format!("'{value}'")),
            Constant::Typed { value, .. } => Some(value.clone()),
        }
    }

    /// The value as a condition: a non-zero number is true where a number
    /// stands as one (MySQL); NULL and a string prove nothing.
    pub(crate) fn truth(&self) -> Option<bool> {
        match self {
            Constant::Bool(value) => Some(*value),
            Constant::Number { value, .. } => Some(!value.is_zero()),
            Constant::Null | Constant::Text(_) | Constant::Typed { .. } => None,
        }
    }

    /// Three-valued logic: `None` is NULL; a string has no truth value
    /// this reading decides, so the whole is unknown (`Err`).
    fn logic(&self) -> Result<Option<bool>, ()> {
        match self {
            Constant::Null => Ok(None),
            Constant::Bool(_) | Constant::Number { .. } => Ok(self.truth()),
            Constant::Text(_) | Constant::Typed { .. } => Err(()),
        }
    }

    fn from_logic(value: Option<bool>) -> Constant {
        value.map_or(Constant::Null, Constant::Bool)
    }

    fn negated_if(self, negated: bool) -> Option<Constant> {
        if negated {
            Some(Constant::from_logic(self.logic().ok()?.map(|b| !b)))
        } else {
            Some(self)
        }
    }

    /// `op` of the constant.
    fn under(self, op: UnaryOpKind) -> Option<Constant> {
        use UnaryOpKind as U;
        let is = |value: bool| -> Option<bool> { Some(self.logic().ok()? == Some(value)) };
        match op {
            U::Not => self.negated_if(true),
            U::Neg | U::Plus => match self {
                Constant::Null => Some(Constant::Null),
                Constant::Number { value, whole } => Some(Constant::Number {
                    value: match op == U::Neg {
                        true => value.negated(),
                        false => value,
                    },
                    whole,
                }),
                Constant::Bool(_) | Constant::Text(_) | Constant::Typed { .. } => None,
            },
            U::IsNull => Some(Constant::Bool(self == Constant::Null)),
            U::IsNotNull => Some(Constant::Bool(self != Constant::Null)),
            U::Is(IsPredicate::True) => is(true).map(Constant::Bool),
            U::Is(IsPredicate::False) => is(false).map(Constant::Bool),
            U::IsNot(IsPredicate::True) => is(true).map(|is| Constant::Bool(!is)),
            U::IsNot(IsPredicate::False) => is(false).map(|is| Constant::Bool(!is)),
            // What the text holds is not read.
            U::Is(
                IsPredicate::JsonValue
                | IsPredicate::JsonArray
                | IsPredicate::JsonObject
                | IsPredicate::JsonScalar
                | IsPredicate::NfcNormalized
                | IsPredicate::NfdNormalized
                | IsPredicate::NfkcNormalized
                | IsPredicate::NfkdNormalized,
            )
            | U::IsNot(
                IsPredicate::JsonValue
                | IsPredicate::JsonArray
                | IsPredicate::JsonObject
                | IsPredicate::JsonScalar
                | IsPredicate::NfcNormalized
                | IsPredicate::NfdNormalized
                | IsPredicate::NfkcNormalized
                | IsPredicate::NfkdNormalized,
            ) => None,
            // It depends on the session, the collation or the row before.
            U::AtLocal | U::Collate | U::Prior => None,
            // An arithmetic not folded, and no value of its own.
            U::Spread | U::BitwiseNot | U::SquareRoot | U::AbsoluteValue | U::Other(_) => None,
        }
    }

    /// `left op right`.
    fn combined(op: BinOpKind, left: Constant, right: Constant) -> Option<Constant> {
        let arithmetic = |of: fn(&Decimal, &Decimal, bool) -> Option<Decimal>| {
            let (l, l_whole, r, r_whole) = match (&left, &right) {
                (Constant::Null, _) | (_, Constant::Null) => return Some(Constant::Null),
                (
                    Constant::Number {
                        value: l,
                        whole: l_whole,
                    },
                    Constant::Number {
                        value: r,
                        whole: r_whole,
                    },
                ) => (l, *l_whole, r, *r_whole),
                (
                    Constant::Bool(_)
                    | Constant::Number { .. }
                    | Constant::Text(_)
                    | Constant::Typed { .. },
                    _,
                ) => return None,
            };
            let whole = l_whole && r_whole;
            of(l, r, whole).map(|value| Constant::Number { value, whole })
        };
        match op {
            BinOpKind::And => Some(Constant::from_logic(
                LogicalOp::And.of(left.logic().ok()?, right.logic().ok()?),
            )),
            BinOpKind::Or | BinOpKind::LogicalOr => Some(Constant::from_logic(
                LogicalOp::Or.of(left.logic().ok()?, right.logic().ok()?),
            )),
            BinOpKind::Xor => {
                let (l, r) = (left.logic().ok()?, right.logic().ok()?);
                Some(Constant::from_logic(l.zip(r).map(|(l, r)| l != r)))
            }
            BinOpKind::Cmp(cmp) => left.compared(cmp, &right),
            BinOpKind::IsNotDistinctFrom => left.same_as(&right).map(Constant::Bool),
            BinOpKind::IsDistinctFrom => left.same_as(&right).map(|same| Constant::Bool(!same)),
            BinOpKind::Add => arithmetic(|l, r, _| l.plus(r)),
            BinOpKind::Sub => arithmetic(|l, r, _| l.plus(&r.clone().negated())),
            BinOpKind::Mul => arithmetic(|l, r, _| l.times(r)),
            // Whole numbers divide to a whole number in some dialects and to
            // a fraction in others: only an exact quotient is the same
            // everywhere.
            BinOpKind::Div => {
                arithmetic(|l, r, whole| l.over(r).filter(|value| !whole || value.is_whole()))
            }
            BinOpKind::Mod => arithmetic(|l, r, whole| match whole {
                true => l.whole_over(r).map(|(_, rest)| rest),
                false => None,
            }),
            BinOpKind::IntDiv => arithmetic(|l, r, whole| match whole {
                true => l.whole_over(r).map(|(quotient, _)| quotient),
                false => None,
            }),
            BinOpKind::Concat => match (left, right) {
                (Constant::Null, _) | (_, Constant::Null) => Some(Constant::Null),
                (Constant::Text(l), Constant::Text(r)) => Some(Constant::Text(l + &r)),
                (
                    Constant::Bool(_)
                    | Constant::Number { .. }
                    | Constant::Text(_)
                    | Constant::Typed { .. },
                    _,
                ) => None,
            },
            // Bits, regular expressions, arrays, JSON, text search, periods
            // and time zones: not folded.
            BinOpKind::AtTimeZone
            | BinOpKind::Distance
            | BinOpKind::ArrayContains
            | BinOpKind::ArrayContainedBy
            | BinOpKind::ArrayOverlap
            | BinOpKind::JsonField
            | BinOpKind::JsonFieldText
            | BinOpKind::JsonPath
            | BinOpKind::JsonPathText
            | BinOpKind::JsonContains
            | BinOpKind::JsonExists
            | BinOpKind::JsonExistsAny
            | BinOpKind::JsonExistsAll
            | BinOpKind::QueryMatch
            | BinOpKind::RegexMatch
            | BinOpKind::RegexMatchI
            | BinOpKind::RegexNotMatch
            | BinOpKind::RegexNotMatchI
            | BinOpKind::Shl
            | BinOpKind::Shr
            | BinOpKind::BitXor
            | BinOpKind::BitXorPg
            | BinOpKind::BitAnd
            | BinOpKind::BitOr
            | BinOpKind::Exponent
            | BinOpKind::StartsWith
            | BinOpKind::Overlaps
            | BinOpKind::SoundsLike
            | BinOpKind::MemberOf
            | BinOpKind::JsonDeletePath
            | BinOpKind::Other(_) => None,
        }
    }

    /// Whether the two are the same value, NULL the same as NULL.
    fn same_as(&self, other: &Constant) -> Option<bool> {
        match (self, other) {
            (Constant::Null, Constant::Null) => Some(true),
            (Constant::Null, _) | (_, Constant::Null) => Some(false),
            (
                Constant::Bool(_)
                | Constant::Number { .. }
                | Constant::Text(_)
                | Constant::Typed { .. },
                _,
            ) => self.compared(ComparisonOp::Eq, other)?.logic().ok()?,
        }
    }

    /// `self op other`: NULL where either is, and `None` where the literals
    /// do not decide it: values of two kinds the dialects convert apart,
    /// strings by a collation, dates in forms not read.
    pub fn compared(&self, op: ComparisonOp, other: &Constant) -> Option<Constant> {
        let as_written = |text: &str| crate::ir::span_extract::literal_value_or_text(text);
        let orders = match (self, other) {
            (Constant::Null, _) | (_, Constant::Null) => return Some(Constant::Null),
            (Constant::Number { value: l, .. }, Constant::Number { value: r, .. }) => {
                Orders::one(l.order(r))
            }
            (Constant::Text(l), Constant::Text(r)) => string_orders(l, r),
            (Constant::Bool(l), Constant::Bool(r)) => Orders::one(l.cmp(r)),
            (
                Constant::Typed {
                    type_name: l_type,
                    value: l,
                },
                Constant::Typed {
                    type_name: r_type,
                    value: r,
                },
            ) => {
                if l == r && l_type.eq_ignore_ascii_case(r_type) {
                    Orders::one(Ordering::Equal)
                } else {
                    converted_orders(&as_written(l), &as_written(r))?
                }
            }
            (Constant::Typed { value, .. }, Constant::Text(text)) => {
                converted_orders(&as_written(value), text)?
            }
            (Constant::Text(text), Constant::Typed { value, .. }) => {
                converted_orders(text, &as_written(value))?
            }
            // Beside a number, a string that writes one is that number.
            (Constant::Number { value, .. }, Constant::Text(text)) => {
                Orders::one(value.order(&Decimal::parse(text.trim())?))
            }
            (Constant::Text(text), Constant::Number { value, .. }) => {
                Orders::one(Decimal::parse(text.trim())?.order(value))
            }
            (
                Constant::Number { .. }
                | Constant::Text(_)
                | Constant::Bool(_)
                | Constant::Typed { .. },
                _,
            ) => return None,
        };
        orders.decide(op).map(Constant::Bool)
    }

    /// A cast of the constant, where every dialect casts it alike.
    fn cast(self, target: &SqlType) -> Option<Constant> {
        const WHOLE: &[&str] = &[
            "INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "INT2", "INT4", "INT8", "BYTEINT",
        ];
        const EXACT: &[&str] = &["NUMBER", "NUMERIC", "DECIMAL"];
        const FLOAT: &[&str] = &["FLOAT", "FLOAT8", "DOUBLE", "DOUBLE PRECISION"];
        // A value with a fraction loses digits there.
        const SHORT_FLOAT: &[&str] = &["FLOAT4", "REAL"];
        const TEXT: &[&str] = &[
            "VARCHAR",
            "TEXT",
            "STRING",
            "NVARCHAR",
            "CHARACTER VARYING",
            "CHAR VARYING",
            "NCHAR VARYING",
            "NATIONAL CHARACTER VARYING",
            "NATIONAL CHAR VARYING",
        ];
        // `CHAR` holds one character in some dialects and thirty in others.
        const PADDED_TEXT: &[&str] = &["CHAR", "NCHAR"];
        const MOMENT: &[&str] = &[
            "TIMESTAMP",
            "TIMESTAMP_NTZ",
            "TIMESTAMPNTZ",
            "TIMESTAMP WITHOUT TIME ZONE",
            "DATETIME",
            "DATETIME2",
        ];
        /// The characters a `VARCHAR` with no length keeps in a cast.
        const SHORTEST_VARCHAR: usize = 30;
        // All of the name: `INT[]` is no number, and the words after `CHAR`
        // make it another type.
        let name = target.repr.as_str();
        let number = |value: Decimal, whole: bool| {
            if WHOLE.contains(&name) {
                // A fraction is truncated in some dialects and rounded in
                // others.
                return value
                    .is_whole()
                    .then_some(Constant::Number { value, whole: true });
            }
            let kept = if EXACT.contains(&name) {
                let scale = target
                    .params
                    .trim_matches(['(', ')'])
                    .split_once(',')
                    .and_then(|(_, scale)| scale.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                value.fraction_digits() <= scale
            } else if SHORT_FLOAT.contains(&name) {
                value.is_whole()
            } else {
                FLOAT.contains(&name)
            };
            kept.then_some(Constant::Number { value, whole })
        };
        match self {
            Constant::Null => Some(Constant::Null),
            Constant::Number { value, whole } => number(value, whole),
            Constant::Bool(value) => {
                matches!(name, "BOOLEAN" | "BOOL").then_some(Constant::Bool(value))
            }
            Constant::Text(text) => {
                if name == "DATE" || MOMENT.contains(&name) {
                    // As plainly as every dialect reads it: a date alone, or
                    // for a moment a date and a time to the second.
                    let plain = text.is_ascii()
                        && match text.len() {
                            10 => true,
                            19 => name != "DATE",
                            _ => false,
                        }
                        && Moment::parse(&text).is_some();
                    return plain.then(|| Constant::Typed {
                        type_name: name.to_string(),
                        value: format!("'{text}'"),
                    });
                }
                let kept = if TEXT.contains(&name) {
                    text.chars().count() <= SHORTEST_VARCHAR
                } else {
                    PADDED_TEXT.contains(&name) && text.chars().count() == 1
                };
                if kept && target.params.is_empty() {
                    return Some(Constant::Text(text));
                }
                number(Decimal::parse(text.trim())?, false)
            }
            Constant::Typed { type_name, value } => (type_name.eq_ignore_ascii_case(name)
                && target.params.is_empty())
            .then_some(Constant::Typed { type_name, value }),
        }
    }
}

/// Whether `text` matches `pattern`, where every collation agrees: ASCII
/// text with no trailing space, matched alike with case and without (or
/// without, for `ILIKE`).
fn like(kind: &LikeKind, text: &str, pattern: &str) -> Option<bool> {
    // Dialects read `\` in a pattern apart.
    if !text.is_ascii()
        || !pattern.is_ascii()
        || pattern.contains('\\')
        || text.ends_with(' ')
        || pattern.ends_with(' ')
    {
        return None;
    }
    let exact = like_matches(text.as_bytes(), pattern.as_bytes(), false);
    let folded = like_matches(text.as_bytes(), pattern.as_bytes(), true);
    match kind {
        LikeKind::Like => (exact == folded).then_some(exact),
        LikeKind::ILike => Some(folded),
        LikeKind::RLike | LikeKind::SimilarTo => None,
    }
}

/// `%` matches any run of characters, `_` one character.
fn like_matches(text: &[u8], pattern: &[u8], fold_case: bool) -> bool {
    let same = |a: u8, b: u8| {
        if fold_case {
            a.eq_ignore_ascii_case(&b)
        } else {
            a == b
        }
    };
    let (mut t, mut p) = (0usize, 0usize);
    let mut resume: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'%') => {
                resume = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'_' || same(c, text[t]) => {
                t += 1;
                p += 1;
            }
            Some(_) | None => match resume {
                Some((star, matched)) => {
                    p = star + 1;
                    t = matched + 1;
                    resume = Some((star, matched + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'%')
}
