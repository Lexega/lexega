// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whether a predicate holds for every row.
//!
//! [`is_always_true`] judges one boolean expression by its shape: constant
//! comparisons, boolean structure over them, and disjunctions that exhaust
//! a column's value domain. [`has_tautology_where`] applies it to the
//! predicate that bounds a statement — a DML `WHERE`, a `MERGE … ON`, the
//! immediate scope's `WHERE`.
//!
//! Three shapes are every-row only when a column holds no NULLs:
//! `col IS NOT NULL`, reflexive `x = x`, and a domain-exhausting
//! disjunction with no `IS NULL` arm. They escalate only when the caller
//! supplies a [`NonNullProof`]; without one they stay bounded. Counting
//! [`RowsCounted::ExceptNullCompared`], the last two hold without a proof:
//! the rows they spare are those in which the column they compare is NULL.

use super::column::{BindingTable, ColumnId, ColumnKey, ColumnOrigin};
use super::plan::{OverwriteScope, ProjectItem, RelPlan, SourceMatch};
use super::predicate_atom::{first_coalesced, one_value, Claim, Condition, Constant, Parts, Test};
use super::scalar::{
    ColumnRead, ComparisonOp, FieldPath, Lit, LogicalOp, QuantifiedRhs, Quantifier, ScalarExpr,
    SqlType,
};
use crate::context::node_metadata::{IdentKey, PredicateFact, TableRef};
use crate::facts::reasoning::{QueryReasoning, ReadAt, ReadSite};
use crate::lexer::Span;

/// Proof that a column holds no NULLs where one predicate reads it.
pub trait NonNullProof {
    /// Whether `col` is proven non-null at the predicate's site.
    fn proven_not_null(&self, col: ColumnId) -> bool;
}

/// The proof at one predicate's node: a column the catalog declares
/// NOT NULL where the node's predicate reads it. Nothing else proves.
struct DeclaredAt<'r> {
    reasoning: &'r dyn QueryReasoning,
    node: &'r RelPlan,
}

impl NonNullProof for DeclaredAt<'_> {
    fn proven_not_null(&self, col: ColumnId) -> bool {
        let site = ReadSite {
            node: self.node,
            at: ReadAt::Context,
        };
        self.reasoning.nullability(site, col).declared_not_null()
    }
}

/// The rows a predicate must hold on to hold "for every row".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowsCounted {
    /// Every row.
    All,
    /// Every row but one in which a column the predicate compares with
    /// itself (`x = x`), or whose values its disjuncts cover
    /// (`x = 1 OR x <> 1`), is NULL. A test of NULL itself
    /// (`x IS NOT NULL`) is judged as under [`RowsCounted::All`].
    ExceptNullCompared,
}

/// What one judgment knows of NULLs: the proof of columns that hold none,
/// and the rows it counts.
#[derive(Clone, Copy)]
struct Nulls<'p> {
    proof: Option<&'p dyn NonNullProof>,
    counted: RowsCounted,
}

impl Nulls<'_> {
    fn proven_not_null(&self, col: ColumnId) -> bool {
        self.proof.is_some_and(|p| p.proven_not_null(col))
    }

    /// Whether the rows in which `col`, compared with itself or with every
    /// value, is NULL need not be matched.
    fn compared_null_rows_spared(&self, col: Option<ColumnId>) -> bool {
        match self.counted {
            RowsCounted::ExceptNullCompared => true,
            RowsCounted::All => col.is_some_and(|col| self.proven_not_null(col)),
        }
    }
}

/// Whether the statement's outer-scope WHERE / ON predicate holds for every row.
///
/// Returns `true` when the statement's outer-scope WHERE / ON
/// predicate is a syntactic tautology (per [`is_always_true`]):
///
/// - **UPDATE / DELETE**: the explicit `WHERE` expression.
/// - **MERGE**: the `ON` expression (the MERGE-bounding predicate;
///   `is_always_true` is invoked with `target = None` so the
///   IN-subquery self-reference branch is suppressed).
/// - **SELECT / INSERT…SELECT / CTAS / CVAS / CMVAS and every
///   other query-bearing shape**: each WHERE the rows of some block pass
///   ([`RelPlan::reading_blocks`]), its own and those of the CTEs and
///   derived tables they come through unchanged. A block is the query's,
///   or a branch of its set operation: that branch reads its tables whole,
///   as one with no WHERE does.
///
/// `Explain` and `WithScope` wrappers transparently delegate to
/// their inner body.
///
/// `reasoning` answers whether a column is never NULL where a
/// predicate reads it: at the predicate's `Filter`, or at the node of
/// the statement that writes. Without it nothing is proven non-null.
/// `counted` is the rows the predicate must hold on.
pub fn has_tautology_where(
    plan: &RelPlan,
    source: &str,
    bindings: &BindingTable,
    reasoning: Option<&dyn QueryReasoning>,
    counted: RowsCounted,
) -> bool {
    some_bounding_predicate(plan, &mut |pred, target, node| {
        let proof = reasoning.map(|reasoning| DeclaredAt { reasoning, node });
        let proof = proof.as_ref().map(|proof| proof as &dyn NonNullProof);
        constant_truth(pred, source, target, bindings, Nulls { proof, counted }) == Some(true)
    })
}

/// Whether the statement is an insert whose `REPLACE WHERE` or `REPLACE ON`
/// condition holds for every row of its target by its shape alone, NULLs
/// included, so that it replaces every row. Through a `WITH` and an
/// `EXPLAIN`.
pub fn replaces_every_row(plan: &RelPlan, source: &str, bindings: &BindingTable) -> bool {
    let RelPlan::Insert {
        target,
        overwrite: Some(scope),
        ..
    } = plan.wrapped_statement()
    else {
        return false;
    };
    let condition = match scope {
        OverwriteScope::Matching { condition } => condition,
        OverwriteScope::MatchingSource { on } => match on {
            SourceMatch::Condition(condition) => condition,
            // It compares columns of the target with the source's.
            SourceMatch::Using(_) => return false,
        },
        // No condition says which rows.
        OverwriteScope::Table | OverwriteScope::Partitions => return false,
    };
    let nulls = Nulls {
        proof: None,
        counted: RowsCounted::All,
    };
    constant_truth(condition, source, Some(target), bindings, nulls) == Some(true)
}

/// Whether the predicate that bounds the statement, the one
/// [`has_tautology_where`] judges, holds text the parser did not read.
pub fn has_unparsed_where(plan: &RelPlan) -> bool {
    some_bounding_predicate(plan, &mut |pred, _, _| holds_unparsed(pred))
}

/// Whether `expr` holds text the parser did not read, at any depth, the
/// queries it holds included.
pub fn holds_unparsed(expr: &ScalarExpr) -> bool {
    struct Unparsed {
        found: bool,
    }
    impl<'a> super::visitor::RelPlanVisitor<'a> for Unparsed {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::ParseRecovery { .. } = plan {
                self.found = true;
            }
            if !self.found {
                super::visitor::walk_rel_plan(self, plan);
            }
        }
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::Opaque { reason, .. } = expr {
                self.found |= reason.is_unparsed();
            }
            if !self.found {
                super::visitor::walk_scalar_expr(self, expr);
            }
        }
    }
    let mut unparsed = Unparsed { found: false };
    super::visitor::RelPlanVisitor::visit_scalar_expr(&mut unparsed, expr);
    unparsed.found
}

/// Whether `judged` holds of some predicate that bounds the statement
/// (see [`has_tautology_where`]), given the predicate, the table an
/// `UPDATE` / `DELETE` writes, and the node the predicate is read at.
fn some_bounding_predicate(
    plan: &RelPlan,
    judged: &mut dyn FnMut(&ScalarExpr, Option<&TableRef>, &RelPlan) -> bool,
) -> bool {
    match plan {
        RelPlan::Update {
            target,
            predicate: Some(pred),
            ..
        }
        | RelPlan::Delete {
            target,
            predicate: Some(pred),
            ..
        } => judged(pred, Some(target), plan),
        // MERGE passes `target: None`: the ON predicate's
        // every-row judgment must NOT enable the IN-subquery
        // self-reference branch (which keys on the DML target), and the
        // realistic MERGE footgun (`ON 1=1` / `ON TRUE` / domain
        // exhaustion) is caught via the constant / coverage paths that
        // need no target. Reflexive `t.col = t.col` over an aliased
        // MERGE target is an obscure shape left as a sound under-call.
        RelPlan::Merge { on, .. } => judged(on, None, plan),
        RelPlan::Explain { body, .. } => some_bounding_predicate(body, judged),
        // A query's rows may pass the WHERE of the CTEs it binds: read
        // with them in scope.
        RelPlan::WithScope { body, .. } => match body.as_ref() {
            RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::Explain { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. }
            | RelPlan::InvalidInput { .. } => some_bounding_predicate(body, judged),
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Insert { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. } => some_block_bounded(plan, judged),
        },

        RelPlan::Update {
            predicate: None, ..
        }
        | RelPlan::Delete {
            predicate: None, ..
        } => false,

        // Query-bearing shapes: walk the immediate scope for a
        // WHERE Filter whose predicate is always-true. INSERT…SELECT
        // and CTAS reach through to their source SELECT's Filter the
        // same way `some_branch_has_where()` does.
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Insert { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. } => some_block_bounded(plan, judged),

        RelPlan::ParseRecovery { .. } | RelPlan::Opaque { .. } | RelPlan::InvalidInput { .. } => {
            false
        }
    }
}

/// True iff `disjuncts`, the operands of one `OR`, provably exhaust a
/// column's value domain — the disjunctive arm of [`is_always_true`].
///
/// The atom each disjunct states ([`Claim::atom`]) becomes a
/// `PredicateFact` in its own OR branch, and
/// [`super::constraint_types::detect_tautologies_in_scope`] judges them.
///
/// What it finds covers every non-NULL value of a column. The whole `OR` is
/// TRUE for every row where a disjunct holds of its NULL too, or the rows
/// in which it is NULL are not counted. Disjuncts that state no atom
/// cannot weaken the proof — OR is monotone.
fn disjuncts_exhaust_a_domain(
    disjuncts: &[Claim<'_>],
    source: &str,
    bindings: &BindingTable,
    nulls: Nulls<'_>,
) -> bool {
    use super::constraint_types::{detect_tautologies_in_scope, pred_to_col_key};
    use super::predicate_atom::column_ref_for;
    use crate::context::node_metadata::{LogicalOperator, OperandStanding, OrOperand};

    let refer = |read: &ColumnRead<'_>| column_ref_for(bindings, read.column, read.span);
    let facts: Vec<PredicateFact> = disjuncts
        .iter()
        .zip(1u32..)
        .filter_map(|(claim, branch)| {
            Some(PredicateFact {
                or_branch_id: branch,
                logical_operator: Some(LogicalOperator::Or),
                disjunct: Some(OrOperand {
                    or: Span::default(),
                    standing: OperandStanding::Whole,
                }),
                ..claim.atom(Some(source), &refer)?
            })
        })
        .collect();
    detect_tautologies_in_scope(&facts, bindings, 0, 0)
        .iter()
        .any(|finding| {
            finding.covers_null
                || facts.iter().any(|f| {
                    pred_to_col_key(f, bindings) == finding.key
                        && nulls.compared_null_rows_spared(f.whole_column())
                })
        })
}

/// True iff `predicate` is a syntactic tautology — a SQL always-true
/// shape, including the disjunctive domain-exhaustion arm below.
/// Both [`has_tautology_where`] and the facts of a policy's condition
/// consume this answer.
///
/// The check is **structural**: it matches specific syntactic shapes:
///
/// - An expression that reads nothing of the row and is true
///   ([`Constant::of`]): `TRUE`, `1 = 1`, `2 IN (1, 2)`,
///   `COALESCE(1, x) = 1`.
/// - `@a <> 1`, `@a NOT IN (1, 2)`, `@a IS NOT NULL`: a variable has one value
///   on every row, taken to be set and to be none of those it is compared with.
/// - `IS NOT NULL` over a column proven to hold no NULL.
/// - `AND` of always-true expressions; `OR` with at least one
///   always-true operand; `XOR` of an always-true and an always-false
///   operand.
/// - `CASE WHEN … THEN …` with every branch — including `ELSE`
///   — provably always-true.
/// - `EXISTS (SELECT … no FROM)`: synthetic Bare-SELECT shape.
/// - `<col> = ANY(<self-referential subquery>)` over an UPDATE /
///   DELETE target column (encoded as `IN (SELECT col FROM
///   target)` after lowering).
/// - An OR-chain whose bare atoms exhaust a column's value domain
///   across distinct disjuncts (`x = lit OR x <> lit`,
///   `x IS NULL OR x IS NOT NULL`, complementary ranges, boolean
///   exhaustion), witnessed by the same detector that powers the
///   analyzer's tautology warnings
///   (`super::constraint_types::detect_tautologies_in_scope`).
///   Accepted only when a disjunct covers the NULL row,
///   so the proof holds under three-valued logic — decoy disjuncts
///   cannot un-prove it (OR is monotone). See
///   `disjuncts_exhaust_a_domain`.
///
/// `source` is the original SQL text, which names the functions
/// a constant calls. `target` is the DML target table
/// ([`has_tautology_where`] passes `None` for MERGE),
/// used by the IN-subquery self-reference branch. `bindings` is
/// the lowering's `BindingTable`, used to resolve column names.
///
/// Closed-enum exhaustive over [`ScalarExpr`].
pub fn is_always_true(
    predicate: &ScalarExpr,
    source: &str,
    target: Option<&TableRef>,
    bindings: &BindingTable,
    proof: Option<&dyn NonNullProof>,
) -> bool {
    let nulls = Nulls {
        proof,
        counted: RowsCounted::All,
    };
    constant_truth(predicate, source, target, bindings, nulls) == Some(true)
}

/// Whether `predicate` is true on every row (`Some(true)`), false on
/// every row (`Some(false)`), or neither is proven (`None`).
fn constant_truth(
    predicate: &ScalarExpr,
    source: &str,
    target: Option<&TableRef>,
    bindings: &BindingTable,
    nulls: Nulls<'_>,
) -> Option<bool> {
    Judge {
        source,
        target,
        bindings,
        nulls,
    }
    .claim(Claim::of(predicate))
}

/// Judges the claims of one predicate.
struct Judge<'a> {
    source: &'a str,
    target: Option<&'a TableRef>,
    bindings: &'a BindingTable,
    nulls: Nulls<'a>,
}

impl Judge<'_> {
    /// Whether `claim` is true on every row, false on every row, or neither
    /// is proven.
    ///
    /// Each operand of a connective is judged once, whichever answer the
    /// caller is after, so the cost is linear in the size of the predicate.
    /// The depth of the recursion is the depth of the expression, which
    /// lowering bounds; a long `AND` / `OR` is one N-ary chain node.
    fn claim(&self, claim: Claim<'_>) -> Option<bool> {
        // A predicate that reads nothing of the row has one value on every row.
        if let Some(value) = Constant::of(claim.expr, Some(self.source)) {
            return value.truth().map(|truth| truth == claim.holds);
        }
        match claim.parts() {
            Parts::Joined(LogicalOp::And, claims) => {
                conjunction_truth(claims, |claim| self.claim(claim))
            }
            Parts::Joined(LogicalOp::Or, claims) => disjunction_truth(
                &claims,
                |claim| self.claim(claim),
                || disjuncts_exhaust_a_domain(&claims, self.source, self.bindings, self.nulls),
            ),
            Parts::One(claim) => self.test(claim.expr).map(|always| always == claim.holds),
        }
    }

    /// [`Judge::claim`] that `expr`, which joins no conditions, is true.
    ///
    /// The always-false side is bounded to what `NOT <expr>` and a side of
    /// `XOR` need: `col IS NULL` over a column proven non-null, a value
    /// compared with itself for a difference, and the connectives over those.
    fn test(&self, expr: &ScalarExpr) -> Option<bool> {
        let test = match expr.condition() {
            Condition::Test(test) => test,
            Condition::Joined(..) | Condition::Not(_) | Condition::Same(_) => return None,
            // True where exactly one side is, side by side from the left.
            Condition::Odd(operands) => {
                let mut sides = operands.into_iter().map(|side| self.claim(Claim::of(side)));
                let first = sides.next()??;
                return sides.try_fold(first, |odd, side| side.map(|side| odd != side));
            }
            // Never NULL: `c IS NOT TRUE` holds where `c` is false always.
            Condition::Truth { of, value, negated } => {
                return self
                    .claim(Claim {
                        expr: of,
                        holds: value,
                    })
                    .map(|holds| holds != negated)
            }
        };
        match test {
            Test::Compare { op, left, right } => {
                let equal = self.equal(left, right);
                match op {
                    ComparisonOp::Eq => equal,
                    ComparisonOp::NotEq => equal.map(|equal| !equal),
                    // Which of two values is the larger is not known.
                    ComparisonOp::LtEq | ComparisonOp::GtEq => equal.filter(|equal| *equal),
                    ComparisonOp::Lt | ComparisonOp::Gt => {
                        equal.filter(|equal| *equal).map(|equal| !equal)
                    }
                }
            }
            Test::NullSafe { equal, left, right } => {
                let is_null = |side| Constant::of(side, Some(self.source)) == Some(Constant::Null);
                if one_value(left, right, Some(self.source)) {
                    // NULL or not.
                    Some(equal)
                } else if is_null(right) {
                    self.null(left, !equal)
                } else if is_null(left) {
                    self.null(right, !equal)
                } else {
                    self.equal(left, right).map(|same| same == equal)
                }
            }
            Test::Among {
                operand,
                members,
                negated,
            } => any_true(members.iter().map(|member| self.equal(operand, member)))
                .map(|found| found != negated),
            Test::Null { operand, negated } => self.null(operand, negated),
            Test::Quantified {
                op: ComparisonOp::Eq,
                quantifier: Quantifier::Any,
                operand,
                right: QuantifiedRhs::Subquery(plan, _),
            } => in_subquery_is_self_referential(operand, plan, self.target, self.bindings)
                .then_some(true),
            Test::Quantified { .. }
            | Test::Between { .. }
            // A pattern match is never statically always-true.
            | Test::Strict(_) => None,
            Test::Other => self.value(expr),
        }
    }

    /// [`Judge::test`] of an expression that is no test: a value standing as
    /// a condition. Closed-enum exhaustive over [`ScalarExpr`].
    fn value(&self, expr: &ScalarExpr) -> Option<bool> {
        let always = |expr: &ScalarExpr| self.claim(Claim::of(expr)) == Some(true);
        match expr {
            ScalarExpr::Case {
                branches, else_, ..
            } => (!branches.is_empty()
                && branches.iter().all(|(_, result)| always(result))
                && else_.as_deref().is_some_and(always))
            .then_some(true),
            ScalarExpr::Exists {
                subquery, negated, ..
            } => subquery
                .always_gives_a_row(self.source, self.bindings)
                .then_some(!*negated),
            ScalarExpr::ScalarSubquery { subquery, .. } => subquery
                .one_value()
                .and_then(|value| self.claim(Claim::of(value))),
            // `COALESCE(<always-true>, …)` / `NVL` / `IFNULL`: the first
            // argument is non-null and true, so the call returns it
            // regardless of the rest.
            ScalarExpr::FuncCall { .. } => first_coalesced(expr, Some(self.source))
                .is_some_and(always)
                .then_some(true),
            // A constant is judged by its value before.
            ScalarExpr::Lit { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// Whether `operand IS NULL`, or `IS NOT NULL` where `negated`.
    ///
    /// `col IS NOT NULL` filters out the rows where `col` is NULL, so it is
    /// every-row only when `col` is *proven* non-null (`DELETE FROM t WHERE
    /// deleted_at IS NOT NULL` keeps the rows that were never deleted); and
    /// `col IS NULL` is always false only then. A variable or a parameter is
    /// NULL on every row or on none, so its test spares no row: it is taken
    /// to be set.
    fn null(&self, operand: &ScalarExpr, negated: bool) -> Option<bool> {
        match operand.literal() {
            Some(_) => Some(negated),
            None => self
                .column_that_decides_null(operand)
                .filter(|column| self.nulls.proven_not_null(*column))
                .map(|_| negated),
        }
    }

    /// Whether `left = right` in every row counted, in none, or not known.
    ///
    /// One value ([`one_value`]) equals itself but where it is NULL: under
    /// three-valued logic `NULL = NULL` is UNKNOWN, so it does only when it
    /// holds a value whatever the row or is *proven* non-null, or the rows
    /// where it is NULL are not counted.
    ///
    /// Two values no row changes are equal in every row or in none. Where the
    /// text does not show which, they are taken to be two: a variable holds
    /// one value of many, and dialects and collations compare two kinds of
    /// constant, or two spellings of a string, apart.
    fn equal(&self, left: &ScalarExpr, right: &ScalarExpr) -> Option<bool> {
        let source = Some(self.source);
        if one_value(left, right, source) {
            let never_null = self.holds_a_value(left)
                || self
                    .nulls
                    .compared_null_rows_spared(self.column_that_decides_null(left));
            return never_null.then_some(true);
        }
        let decided = Constant::of(left, source)
            .zip(Constant::of(right, source))
            .and_then(|(left, right)| left.compared(ComparisonOp::Eq, &right));
        match decided {
            Some(equal) => equal.truth(),
            None => (self.holds_a_value(left) && self.holds_a_value(right)).then_some(false),
        }
    }

    /// Whether `expr` has one value other than NULL whatever the row: a
    /// constant, or a variable or a parameter, taken to be set.
    fn holds_a_value(&self, expr: &ScalarExpr) -> bool {
        match Constant::of(expr, Some(self.source)) {
            Some(constant) => constant != Constant::Null,
            None => expr.literal().is_some_and(Lit::holds_a_value),
        }
    }

    /// The column `expr` is NULL where and only where it is: a whole column,
    /// or the one a variable is drawn from. A field may be missing from a
    /// column that is not NULL.
    fn column_that_decides_null(&self, expr: &ScalarExpr) -> Option<ColumnId> {
        if let ScalarExpr::Lit { value, .. } = expr {
            return value.held_column();
        }
        expr.column_read()
            .filter(|read| !read.outer)
            .and_then(|read| read.whole())
    }
}

/// `AND` of `operands`, each judged once: always false where one is,
/// always true where all are.
fn conjunction_truth<'e>(
    operands: impl IntoIterator<Item = Claim<'e>>,
    truth: impl Fn(Claim<'e>) -> Option<bool>,
) -> Option<bool> {
    let mut all_true = true;
    for operand in operands {
        match truth(operand) {
            Some(false) => return Some(false),
            Some(true) => {}
            None => all_true = false,
        }
    }
    all_true.then_some(true)
}

/// `OR` of `operands`, each judged once: always true where one is, or
/// where `exhausts_the_domain` says the disjuncts cover every row;
/// always false where all are.
fn disjunction_truth<'e>(
    operands: &[Claim<'e>],
    truth: impl Fn(Claim<'e>) -> Option<bool>,
    exhausts_the_domain: impl FnOnce() -> bool,
) -> Option<bool> {
    match any_true(operands.iter().map(|operand| truth(*operand))) {
        Some(true) => Some(true),
        decided @ (Some(false) | None) => match exhausts_the_domain() {
            true => Some(true),
            false => decided,
        },
    }
}

/// Whether one of `truths` is true, none is, or neither is proven.
fn any_true(truths: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut all_false = true;
    for truth in truths {
        match truth {
            Some(true) => return Some(true),
            Some(false) => {}
            None => all_false = false,
        }
    }
    all_false.then_some(false)
}

/// The name a column read from a table is compared under: a table
/// column's name, and an unattributed column's qualifier, segment by
/// segment, and name, so one written through a qualifier equals no bare
/// column. `None` for any other column.
fn compared_name(origin: &ColumnOrigin) -> Option<(Vec<IdentKey>, ColumnKey)> {
    match origin {
        ColumnOrigin::Table { column, .. } => Some((Vec::new(), column.key())),
        ColumnOrigin::Unattributed {
            qualifier, column, ..
        } => Some(super::lower::unattributed_key(qualifier.as_deref(), column)),
        ColumnOrigin::Computed { .. }
        | ColumnOrigin::Merged { .. }
        | ColumnOrigin::SetOp { .. }
        | ColumnOrigin::OuterRef { .. }
        | ColumnOrigin::RecursiveRef { .. }
        | ColumnOrigin::Variable { .. } => None,
    }
}

/// What an operand of a self-referential `IN` reads.
#[derive(PartialEq)]
pub(crate) struct ComparedOperand {
    /// The column's [`compared_name`].
    name: (Vec<IdentKey>, ColumnKey),
    /// The field path a field access reads below the column; empty for
    /// the column itself.
    path: FieldPath,
    /// The cast of that field access.
    cast: Option<SqlType>,
}

/// What an operand of a self-referential `IN` reads: the compared name
/// of a column, with the field path and cast of a field access over
/// it. `None` for any other operand ([`ScalarExpr::column_read`]), and for a
/// column of an enclosing query.
fn compared_operand(expr: &ScalarExpr, bindings: &BindingTable) -> Option<ComparedOperand> {
    let read = expr.column_read().filter(|read| !read.outer)?;
    Some(ComparedOperand {
        name: compared_name(&bindings.get(read.column)?.origin)?,
        path: read.path,
        cast: read.cast.cloned(),
    })
}

fn in_subquery_is_self_referential(
    outer: &ScalarExpr,
    plan: &RelPlan,
    target: Option<&TableRef>,
    bindings: &BindingTable,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    let Some(outer_name) = compared_operand(outer, bindings) else {
        return false;
    };

    let mut current = plan;
    let mut project_items: Option<&Vec<ProjectItem>> = None;
    loop {
        match current {
            RelPlan::WithScope { body, .. } | RelPlan::Explain { body, .. } => current = body,
            RelPlan::Project {
                input,
                items,
                distinct,
                ..
            } => {
                if *distinct {
                    return false;
                }
                if project_items.is_some() {
                    return false;
                }
                project_items = Some(items);
                current = input;
            }
            RelPlan::Scan { table, .. } => {
                let Some(items) = project_items else {
                    return false;
                };
                if table != target {
                    return false;
                }
                if items.len() != 1 {
                    return false;
                }
                let ProjectItem::Expr(inner_proj) = &items[0] else {
                    return false;
                };
                return compared_operand(&inner_proj.expr, bindings)
                    .is_some_and(|inner| inner == outer_name);
            }
            RelPlan::Filter { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Window { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Values { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::Insert { .. }
            | RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. }
            | RelPlan::InvalidInput { .. } => return false,
        }
    }
}

/// Whether `judged` holds of every `WHERE` the rows of some block of the
/// query `plan` pass ([`RelPlan::reading_blocks`]), where they pass one.
fn some_block_bounded(
    plan: &RelPlan,
    judged: &mut dyn FnMut(&ScalarExpr, Option<&TableRef>, &RelPlan) -> bool,
) -> bool {
    plan.reading_blocks().into_iter().any(|block| {
        let mut filters = block.filters.into_iter().peekable();
        filters.peek().is_some() && filters.all(|(predicate, node)| judged(predicate, None, node))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{
        lower_query_full_with_bindings, CatalogDialect, FunctionCatalog, SessionContext, StrictMode,
    };
    use crate::lexer::{tokenize, tokenize_with_dialect};
    use crate::parser::{parse_script, try_parse_script_with_dialect};

    /// Whether the `WHERE` of the one statement `src` is always true.
    fn tautology(src: &str) -> bool {
        let tokens = tokenize(src);
        let script = parse_script(src, &tokens.tokens).expect("parse");
        tautology_of(src, &script)
    }

    /// As [`tautology`], with `src` read as MySQL.
    fn mysql_tautology(src: &str) -> bool {
        let mysql = crate::dialect::mysql();
        let tokens = tokenize_with_dialect(src, mysql.as_ref());
        let script =
            try_parse_script_with_dialect(src, &tokens.tokens, mysql.as_ref()).expect("parse");
        assert_eq!(script.stmts.len(), 1, "{src}");
        tautology_of(src, &script)
    }

    fn tautology_of(src: &str, script: &crate::ast::AstScript) -> bool {
        let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
            &script.stmts[0],
            src,
            StrictMode::Permissive,
            &FunctionCatalog::for_dialect(CatalogDialect::Default),
            &SessionContext::default(),
            None,
        )
        .expect("lower");
        has_tautology_where(&plan, src, &bindings, None, RowsCounted::All)
    }

    /// Whether the `WHERE` of `src` holds on every row but those where a
    /// column it compares is NULL.
    fn non_null_tautology(src: &str) -> bool {
        let tokens = tokenize(src);
        let script = parse_script(src, &tokens.tokens).expect("parse");
        let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
            &script.stmts[0],
            src,
            StrictMode::Permissive,
            &FunctionCatalog::for_dialect(CatalogDialect::Default),
            &SessionContext::default(),
            None,
        )
        .expect("lower");
        has_tautology_where(&plan, src, &bindings, None, RowsCounted::ExceptNullCompared)
    }

    #[test]
    fn a_comparison_of_a_column_with_itself_spares_only_its_null_rows() {
        let _folding = crate::ir::normalize::default_folding();
        for spares_nulls in [
            "DELETE FROM t WHERE x = x",
            "DELETE FROM t WHERE x >= x",
            "DELETE FROM t WHERE x <= x",
            "DELETE FROM t WHERE x = 1 OR x <> 1",
            "DELETE FROM t WHERE x < 10 OR x > 5",
            "DELETE FROM t WHERE x = x OR c > 0",
            "DELETE FROM t WHERE NOT (NOT (x = x))",
        ] {
            assert!(!tautology(spares_nulls), "{spares_nulls}");
            assert!(non_null_tautology(spares_nulls), "{spares_nulls}");
        }
        assert!(non_null_tautology("UPDATE t SET a = 1 WHERE 1 = 1"));
        for bounded in [
            // A test of NULL itself is a filter.
            "DELETE FROM t WHERE x IS NOT NULL",
            "DELETE FROM t WHERE NOT (x IS NULL)",
            "DELETE FROM t WHERE x = x AND c > 0",
            "DELETE FROM t WHERE x <> x",
            "DELETE FROM t WHERE x < x",
            "DELETE FROM t WHERE x = y",
            "DELETE FROM t WHERE x < 5 OR x > 10",
        ] {
            assert!(!non_null_tautology(bounded), "{bounded}");
        }
    }

    #[test]
    fn a_predicate_that_reads_nothing_of_the_row_is_judged_by_its_value() {
        let _folding = crate::ir::normalize::default_folding();
        for every_row in [
            "DELETE FROM t WHERE 1 BETWEEN 0 AND 2",
            "DELETE FROM t WHERE 'x' LIKE '%'",
            "DELETE FROM t WHERE 'abc' LIKE 'a_c'",
            "DELETE FROM t WHERE 2 > 1 AND 'a' = 'a'",
            "DELETE FROM t WHERE 1 + 1 = 2",
            "DELETE FROM t WHERE 1 = 1.0",
            "DELETE FROM t WHERE 6 / 3 = 2",
            "DELETE FROM t WHERE CAST('1' AS INT) = 1",
            "DELETE FROM t WHERE COALESCE(NULL, 1) = 1",
            "DELETE FROM t WHERE NULLIF(1, 2) = 1",
            "DELETE FROM t WHERE CASE WHEN 1 = 1 THEN TRUE ELSE FALSE END",
            "DELETE FROM t WHERE CASE 2 WHEN 1 THEN FALSE WHEN 2 THEN TRUE END",
            "DELETE FROM t WHERE 1 IN (3, 2, 1)",
            "DELETE FROM t WHERE 4 NOT IN (3, 2, 1)",
            "DELETE FROM t WHERE NOT 1 = 2",
            "DELETE FROM t WHERE NULL IS NULL",
            "DELETE FROM t WHERE 'a' || 'b' = 'ab'",
            "UPDATE t SET a = 1 WHERE -1 < 0 OR c > 0",
        ] {
            assert!(tautology(every_row), "{every_row}");
        }
        for bounded in [
            "DELETE FROM t WHERE 1 BETWEEN 2 AND 3",
            "DELETE FROM t WHERE c BETWEEN 0 AND 2",
            // NULL holds for no row.
            "DELETE FROM t WHERE NULL = NULL",
            "DELETE FROM t WHERE 1 BETWEEN NULL AND 2",
            "DELETE FROM t WHERE 1 IN (2, NULL)",
            // Collations differ on case and trailing spaces.
            "DELETE FROM t WHERE 'a' = 'A'",
            "DELETE FROM t WHERE 'ab' LIKE 'A%'",
            "DELETE FROM t WHERE 'a' = 'a '",
            // Dialects divide whole numbers apart, and cast a fraction
            // to a whole number apart.
            "DELETE FROM t WHERE 5 / 2 = 2",
            "DELETE FROM t WHERE CAST(1.5 AS INT) = 1",
            // A string's truth is not read.
            "DELETE FROM t WHERE 'yes'",
            "DELETE FROM t WHERE 1 / 0 = 1",
        ] {
            assert!(!tautology(bounded), "{bounded}");
        }
    }

    #[test]
    fn a_number_or_a_truth_test_stands_as_a_condition() {
        let _folding = crate::ir::normalize::default_folding();
        for every_row in [
            "DELETE FROM t WHERE 1",
            "DELETE FROM t WHERE 1 IS TRUE",
            "DELETE FROM t WHERE 0 IS NOT TRUE",
            "DELETE FROM t WHERE NULL IS NOT TRUE",
            "DELETE FROM t WHERE (1 = 2) IS FALSE",
        ] {
            assert!(mysql_tautology(every_row), "{every_row}");
        }
        for bounded in ["DELETE FROM t WHERE 0", "DELETE FROM t WHERE NULL IS TRUE"] {
            assert!(!mysql_tautology(bounded), "{bounded}");
        }
    }

    #[test]
    fn an_exclusive_or_of_a_true_side_and_a_false_side_is_always_true() {
        let _folding = crate::ir::normalize::default_folding();
        for every_row in [
            "DELETE FROM t WHERE 1 = 1 XOR 1 = 2",
            "DELETE FROM t WHERE 1 = 2 XOR 1 = 1",
            "DELETE FROM t WHERE TRUE XOR FALSE",
            "DELETE FROM t WHERE FALSE XOR TRUE",
            "DELETE FROM t WHERE NOT (1 = 1) XOR TRUE",
            // `AND` binds tighter, and is false whatever `c` is.
            "DELETE FROM t WHERE 1 = 1 XOR 1 = 2 AND c > 0",
            "UPDATE t SET a = 1 WHERE (1 = 1 XOR 1 = 1) XOR TRUE",
        ] {
            assert!(mysql_tautology(every_row), "{every_row}");
        }
        for bounded in [
            // A side that depends on the row.
            "DELETE FROM t WHERE 1 = 1 XOR c > 0",
            "DELETE FROM t WHERE c > 0 XOR 1 = 2",
            // Always false: both sides true, or both false.
            "DELETE FROM t WHERE 1 = 1 XOR 1 = 1",
            "DELETE FROM t WHERE FALSE XOR 1 = 2",
            "DELETE FROM t WHERE NOT (1 = 1 XOR 1 = 2)",
        ] {
            assert!(!mysql_tautology(bounded), "{bounded}");
        }
        // And its negation where it is always false.
        assert!(mysql_tautology("DELETE FROM t WHERE NOT (1 = 1 XOR 1 = 1)"));
    }

    #[test]
    fn a_long_xor_chain_is_judged_in_linear_time() {
        let _folding = crate::ir::normalize::default_folding();
        // Each operand depends on its row: not every row matches. Lowering
        // keeps the chain no deeper than it keeps any expression.
        let operands: Vec<String> = (0..2_000).map(|i| format!("c{i} > 0")).collect();
        assert!(!mysql_tautology(&format!(
            "DELETE FROM t WHERE {}",
            operands.join(" XOR ")
        )));
        // A run of operands that are each always true is always true
        // where their number is odd, and always false where it is even.
        let run = |operands: usize| vec!["1 = 1"; operands].join(" XOR ");
        assert!(mysql_tautology(&format!("DELETE FROM t WHERE {}", run(51))));
        assert!(!mysql_tautology(&format!(
            "DELETE FROM t WHERE {}",
            run(50)
        )));
        assert!(mysql_tautology(&format!(
            "DELETE FROM t WHERE NOT ({})",
            run(50)
        )));
    }

    #[test]
    fn a_self_referential_in_compares_a_qualifier_segment_by_segment() {
        let _folding = crate::ir::normalize::default_folding();
        assert!(tautology(
            "DELETE FROM t WHERE zz.s.id IN (SELECT zz.s.id FROM t)"
        ));
        // A quoted segment is the unquoted one it normalizes to.
        assert!(tautology(
            "DELETE FROM t WHERE \"ZZ\".s.id IN (SELECT zz.s.id FROM t)"
        ));
        assert!(!tautology(
            "DELETE FROM t WHERE \"zz\".s.id IN (SELECT zz.s.id FROM t)"
        ));
        assert!(!tautology(
            "DELETE FROM t WHERE yy.s.id IN (SELECT zz.s.id FROM t)"
        ));
    }
}
