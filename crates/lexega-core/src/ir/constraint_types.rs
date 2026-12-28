// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Value-domain constraint types.
//!
//! The wire shapes that describe what a predicate says about one column's
//! values, and the detector for OR-branch patterns that are always true.
//!
//! ## Surface
//!
//! - [`IrRangeBound`] — a bound (inclusive flag + value-as-string).
//! - [`IrConstraint`] — closed enum over the seven modelled constraint
//!   shapes.
//! - [`IrColumnConstraints`] — the constraints recorded for one column.
//! - [`IrConstraintSet`] — `IdentKey`-keyed map of column constraints,
//!   the wire shape carried on `CteColumnSchema.constraint_set` /
//!   `ResolvedModel.constraint_set`.
//! - [`pred_to_col_key`] — the binding-aware key predicates are bucketed
//!   by.
//! - [`detect_tautologies_in_scope`] — always-true OR-branch patterns,
//!   reported as [`TautologyFinding`]s.
//! - [`literal_orders`] — the orders two literals can stand in, and
//!   [`literal_equality`], whether they are equal, in the dialect in force.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::context::node_metadata::{IdentKey, OperandStanding, PredicateFact};
use crate::ir::column::BindingTable;
use crate::ir::normalize_identifier_as;
use crate::ir::scalar::{ComparisonOp, LogicalOp, SqlType};
use crate::lexer::Span;

// ────────────────────────────────────────────────────────────────────────
// Core types
// ────────────────────────────────────────────────────────────────────────

/// A bound in a range constraint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IrRangeBound {
    /// The literal value as a string (compared numerically when possible).
    pub value: String,
    /// True if the bound is inclusive (>=, <=), false if exclusive (>, <).
    pub inclusive: bool,
}

/// A single constraint on a column's value domain.
///
/// Closed enum over the seven modelled shapes. Constraint kinds outside
/// this set (`LIKE`, `BETWEEN`, structural sub-path equality) have no
/// representation here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum IrConstraint {
    /// Column equals a specific literal: `col = 'X'`.
    Eq(String),
    /// Column does not equal a specific literal: `col <> 'X'`.
    NotEq(String),
    /// Column is in a set of literals: `col IN ('A', 'B', 'C')`.
    InSet(Vec<String>),
    /// Column is not in a set: `col NOT IN ('A', 'B')`.
    NotInSet(Vec<String>),
    /// Column satisfies a range: `col > 3 AND col < 10`.
    Range {
        lower: Option<IrRangeBound>,
        upper: Option<IrRangeBound>,
    },
    /// Column IS NULL.
    IsNull,
    /// Column IS NOT NULL.
    IsNotNull,
}

impl IrConstraint {
    /// Whether a column that holds `value` meets the constraint; `None`
    /// where the literals do not show it.
    pub fn admits(&self, value: &str) -> Option<bool> {
        let is = |op: ComparisonOp, other: &str| {
            literal_orders(value, other, ComparedBy::OneOperand).decide(op)
        };
        let among = |values: &[String]| {
            let mut decided = Some(false);
            for other in values {
                match is(ComparisonOp::Eq, other) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => decided = None,
                }
            }
            decided
        };
        match self {
            IrConstraint::Eq(other) => is(ComparisonOp::Eq, other),
            IrConstraint::NotEq(other) => is(ComparisonOp::NotEq, other),
            IrConstraint::InSet(values) => among(values),
            IrConstraint::NotInSet(values) => among(values).map(|among| !among),
            IrConstraint::Range { lower, upper } => LogicalOp::And.of(
                lower.as_ref().map_or(Some(true), |bound| {
                    is(bound.reaching(ComparisonOp::Gt), &bound.value)
                }),
                upper.as_ref().map_or(Some(true), |bound| {
                    is(bound.reaching(ComparisonOp::Lt), &bound.value)
                }),
            ),
            IrConstraint::IsNull => Some(false),
            IrConstraint::IsNotNull => Some(true),
        }
    }
}

impl IrRangeBound {
    /// The comparison a value within the bound passes: `beyond` (`>` of a
    /// lower bound, `<` of an upper one), or that or equal where the bound
    /// is inclusive.
    fn reaching(&self, beyond: ComparisonOp) -> ComparisonOp {
        match (beyond, self.inclusive) {
            (ComparisonOp::Gt | ComparisonOp::GtEq, true) => ComparisonOp::GtEq,
            (ComparisonOp::Lt | ComparisonOp::LtEq, true) => ComparisonOp::LtEq,
            (ComparisonOp::GtEq, false) => ComparisonOp::Gt,
            (ComparisonOp::LtEq, false) => ComparisonOp::Lt,
            (op, _) => op,
        }
    }
}

/// What an atom that holds of a row states of its column there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomStatement {
    /// Which values the column has, where it is not NULL; `None` where the
    /// atom does not show it.
    pub values: Option<IrConstraint>,
    /// Whether the column may be NULL there.
    pub admits_null: bool,
}

impl PredicateFact {
    /// What the atom states of its column in the rows it holds of.
    pub fn states(&self) -> AtomStatement {
        use crate::context::node_metadata::{PredicateOp, PredicateQuantifier};
        let operator = match self.is_negated {
            true => self.operator.negated(),
            false => self.operator,
        };
        let not_null = |values: Option<IrConstraint>| AtomStatement {
            values,
            admits_null: false,
        };
        let value = self.literal_value.as_ref();
        let lower = |inclusive: bool| {
            value.map(|value| IrConstraint::Range {
                lower: Some(IrRangeBound {
                    value: value.clone(),
                    inclusive,
                }),
                upper: None,
            })
        };
        let upper = |inclusive: bool| {
            value.map(|value| IrConstraint::Range {
                lower: None,
                upper: Some(IrRangeBound {
                    value: value.clone(),
                    inclusive,
                }),
            })
        };
        match operator {
            PredicateOp::Compare(ComparisonOp::Eq) => {
                not_null(value.cloned().map(IrConstraint::Eq))
            }
            PredicateOp::Compare(ComparisonOp::NotEq) => {
                not_null(value.cloned().map(IrConstraint::NotEq))
            }
            PredicateOp::Compare(ComparisonOp::Gt) => not_null(lower(false)),
            PredicateOp::Compare(ComparisonOp::GtEq) => not_null(lower(true)),
            PredicateOp::Compare(ComparisonOp::Lt) => not_null(upper(false)),
            PredicateOp::Compare(ComparisonOp::LtEq) => not_null(upper(true)),
            PredicateOp::NullSafe { equal: true } => AtomStatement {
                values: value.cloned().map(IrConstraint::Eq),
                // Equal to another column, both may be NULL.
                admits_null: value.is_none(),
            },
            PredicateOp::NullSafe { equal: false } => AtomStatement {
                values: value.cloned().map(IrConstraint::NotEq),
                admits_null: true,
            },
            PredicateOp::Truth { value, negated } => {
                let falsehoods = falsehoods();
                AtomStatement {
                    values: Some(match value == negated {
                        true => IrConstraint::InSet(falsehoods),
                        false => IrConstraint::NotInSet(falsehoods),
                    }),
                    admits_null: negated,
                }
            }
            PredicateOp::IsNull => AtomStatement {
                values: Some(IrConstraint::IsNull),
                admits_null: true,
            },
            PredicateOp::IsNotNull => not_null(Some(IrConstraint::IsNotNull)),
            PredicateOp::In => not_null(self.in_list_values.clone().map(IrConstraint::InSet)),
            // Not in a query's rows, of which there may be none.
            PredicateOp::NotIn => AtomStatement {
                values: self.in_list_values.clone().map(IrConstraint::NotInSet),
                admits_null: self.has_subquery,
            },
            PredicateOp::Between => not_null(self.between_bounds.as_ref().map(|bounds| {
                let bound = |value: &String| {
                    Some(IrRangeBound {
                        value: value.clone(),
                        inclusive: true,
                    })
                };
                IrConstraint::Range {
                    lower: bound(&bounds.low),
                    upper: bound(&bounds.high),
                }
            })),
            // Below the one bound or above the other.
            PredicateOp::NotBetween | PredicateOp::Strict => not_null(None),
            PredicateOp::Quantified {
                op: _,
                quantifier: PredicateQuantifier::Any,
            } => not_null(None),
            // Each of no elements compares as asked.
            PredicateOp::Quantified {
                op: _,
                quantifier: PredicateQuantifier::All,
            } => AtomStatement {
                values: None,
                admits_null: true,
            },
        }
    }
}

/// The values `IS FALSE` holds of in the dialect in force: `0` too where a
/// number stands as a condition.
fn falsehoods() -> Vec<String> {
    use crate::ir::CatalogDialect as D;
    let dialect = D::from_dialect_name(crate::ir::normalize::dialect_in_force().name());
    let mut values = vec!["false".to_string()];
    match dialect {
        D::MySql => values.push("0".to_string()),
        D::PostgreSql
        | D::Snowflake
        | D::BigQuery
        | D::Databricks
        | D::Redshift
        | D::MsSql
        | D::Default => {}
    }
    values
}

/// All constraints on a single column (AND-connected within the same scope).
///
/// Carries both the recorded [`IrConstraint`] entries (the only
/// representation of `NotEq` / `NotInSet` facts) and a denormalised
/// summary (eq / in-set / range / null flags). A writer keeps the two in
/// step.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IrColumnConstraints {
    /// The recorded constraints, in insertion order.
    #[serde(default)]
    pub constraints: Vec<IrConstraint>,

    // Serialization-friendly summaries for CTE/DT schema storage:
    /// Equality value, if column is constrained to a single value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eq_value: Option<String>,
    /// IN-set values, if column is constrained to a set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_values: Option<Vec<String>>,
    /// Lower bound (inclusive flag stored separately).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower_bound: Option<String>,
    #[serde(default)]
    pub lower_inclusive: bool,
    /// Upper bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_bound: Option<String>,
    #[serde(default)]
    pub upper_inclusive: bool,
    /// IS NULL constraint.
    #[serde(default)]
    pub is_null: bool,
    /// IS NOT NULL constraint.
    #[serde(default)]
    pub is_not_null: bool,
    /// The rows these are said of hold none: a filter contradicted what
    /// its input held of the column. What the summary says is that
    /// filter's claim; no row holds a value a reader could contradict.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub holds_no_row: bool,
}

impl IrColumnConstraints {
    pub fn new() -> Self {
        Self::default()
    }
}

// ────────────────────────────────────────────────────────────────────────
// IrConstraintSet — IdentKey-keyed surface (CTE / model wire shape)
// ────────────────────────────────────────────────────────────────────────

/// Constraints for all columns visible at a CTE or model boundary.
/// Wire-shape for `CteColumnSchema.constraint_set` /
/// `ResolvedModel.constraint_set` / `ModelEntry.constraint_set`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct IrConstraintSet {
    /// Per-column constraints (AND-connected within same OR branch).
    columns: BTreeMap<IdentKey, IrColumnConstraints>,
}

impl IrConstraintSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.columns.is_empty()
    }

    pub fn get(&self, col: &IdentKey) -> Option<&IrColumnConstraints> {
        self.columns.get(col)
    }

    pub fn insert(&mut self, col: IdentKey, constraints: IrColumnConstraints) {
        self.columns.insert(col, constraints);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&IdentKey, &IrColumnConstraints)> {
        self.columns.iter()
    }

    pub fn get_mut(&mut self, col: &IdentKey) -> Option<&mut IrColumnConstraints> {
        self.columns.get_mut(col)
    }

    /// The constraints recorded for `col`, inserting an empty entry when
    /// there is none.
    pub fn get_or_insert_default(&mut self, col: IdentKey) -> &mut IrColumnConstraints {
        self.columns.entry(col).or_default()
    }
}

// ────────────────────────────────────────────────────────────────────────
// Column keys
// ────────────────────────────────────────────────────────────────────────

/// Build a binding-aware column key from a [`PredicateFact`]. The
/// IR's projection sets `column.resolved_table` whenever the column
/// binds to a base-table scan, which is the structural identity that
/// distinguishes `u.status` (resolved to `users`) from `o.status`
/// (resolved to `orders`) even when neither carries a literal
/// qualifier on the [`crate::context::node_metadata::ColumnRef`].
///
/// Order of preference (strictest first):
///
///   1. `resolved_table` (set by `ir::predicate_extraction::column_id_to_ref`
///      when the binding origin is [`crate::ir::column::ColumnOrigin::Table`]).
///   2. The literal `qualifier` string captured at AST construction.
///   3. The bare column name.
///
/// All three layers normalize via [`normalize_identifier`](crate::ir::normalize_identifier) so the
/// resulting [`IdentKey`] is the case-folded canonical form; every
/// consumer that buckets predicates by column uses this one key.
///
/// An atom over a field of a column, or over a cast of either, keys by the
/// column id followed by its path and the type, so it shares a bucket with
/// neither the bare column nor another path or type.
pub fn pred_to_col_key(pred: &PredicateFact, bindings: &BindingTable) -> IdentKey {
    // A variable's atom is keyed by the variable, apart from every column.
    if let Some(variable) = &pred.variable {
        return IdentKey::from_normalized(format!("var:{}", variable.as_str()));
    }
    match column_id_to_col_key(pred.column_id, bindings) {
        Some(key) if pred.whole_column().is_some() => key,
        Some(key) => IdentKey::from_normalized(format!(
            "{}{}{}",
            key.as_str(),
            pred.field_path.suffix_text(),
            pred.cast.as_ref().map(cast_text).unwrap_or_default(),
        )),
        None => IdentKey::new_as(
            &pred_column_identity(&pred.column),
            crate::dialect::NameKind::Column,
        ),
    }
}

/// A cast as it follows the name of what it casts.
pub(crate) fn cast_text(target: &SqlType) -> String {
    format!("::{}{}", target.repr, target.params)
}

/// Canonicalize a `ColumnId` to a bucket key.
///
/// The id is the identity: every reference to a column of a source
/// carries the source's one id for it, and a computed, set-operation,
/// outer or recursive id each represents a distinct synthesized value.
/// Two aliases of one table (`t AS a`, `t AS b`) are distinct sources
/// with distinct ids.
///
/// Returns `None` when there is no id; callers fall back to a
/// text-based identity for those edge paths.
pub fn column_id_to_col_key(
    column_id: Option<crate::ir::column::ColumnId>,
    _bindings: &BindingTable,
) -> Option<IdentKey> {
    column_id.map(|cid| {
        IdentKey::new_as(
            &format!("cid:{}", cid.as_u32()),
            crate::dialect::NameKind::Column,
        )
    })
}

/// User-visible column display string, each part folded. `T.col` when
/// the column resolves to a base table; falls back to `alias.col` / `col`
/// when the lineage didn't reach a base table. The folded form of the
/// `column` field on the customer-facing `ColumnConstraintEvent`.
pub fn pred_column_identity(col: &crate::context::node_metadata::ColumnRef) -> String {
    let name = normalize_identifier_as(&col.name, crate::dialect::NameKind::Column);
    match pred_column_qualifier(col, |s| {
        normalize_identifier_as(s, crate::dialect::NameKind::TableAlias)
    }) {
        Some(qualifier) => format!("{qualifier}.{name}"),
        None => name,
    }
}

/// What [`pred_column_identity`] puts before a column's name, each part
/// spelled by `part`: the table the column resolves to, else the
/// reference's qualifier.
fn pred_column_qualifier(
    col: &crate::context::node_metadata::ColumnRef,
    part: impl Fn(&str) -> String,
) -> Option<String> {
    if let Some(t) = &col.resolved_table {
        let name = part(&t.name);
        return Some(match (&t.db, &t.schema) {
            (Some(d), Some(s)) => format!("{}.{}.{}", part(d), part(s), name),
            (None, Some(s)) => format!("{}.{}", part(s), name),
            (Some(d), None) => format!("{}..{}", part(d), name),
            (None, None) => name,
        });
    }
    col.qualifier.as_deref().map(part)
}

/// A predicate's column as the statement writes it: what
/// [`pred_column_identity`] puts before its name, each part as written,
/// and the column, by its id where the predicate reads it whole and by its
/// name as the predicate holds it (with the path of a field it reads, and
/// the type it casts to).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WrittenPredicateColumn {
    pub qualifier: Option<String>,
    pub column: Option<crate::ir::column::ColumnId>,
    pub name: String,
}

impl WrittenPredicateColumn {
    /// The column `pred` reads.
    pub fn of(pred: &PredicateFact) -> Self {
        Self {
            qualifier: pred_column_qualifier(&pred.column, str::to_string),
            column: pred.whole_column(),
            name: pred.column.name.clone(),
        }
    }

    /// A variable or a name with nothing before it, as written.
    pub fn named(name: &str) -> Self {
        Self {
            qualifier: None,
            column: None,
            name: name.to_string(),
        }
    }

    /// `qualifier.name`, the column named by `spell` where it spells it,
    /// else by the name the predicate holds.
    pub fn spelled(&self, spell: impl Fn(crate::ir::column::ColumnId) -> Option<String>) -> String {
        let name = self
            .column
            .and_then(spell)
            .unwrap_or_else(|| self.name.clone());
        match &self.qualifier {
            Some(qualifier) => format!("{qualifier}.{name}"),
            None => name,
        }
    }
}

/// One always-true OR-branch pattern found by
/// [`detect_tautologies_in_scope`].
#[derive(Debug, Clone)]
pub struct TautologyFinding {
    /// Human-readable description.
    pub message: String,
    /// The column the pattern sits on ([`pred_column_identity`]), or the
    /// variable's name as written.
    pub column: String,
    /// Bucket key of the column or the variable ([`pred_to_col_key`]).
    pub key: IdentKey,
    /// Whether an operand of the `OR` holds where the column is NULL.
    pub covers_null: bool,
    /// The column as the statement writes it, or the variable.
    pub written: WrittenPredicateColumn,
    /// Typed identity of that column, when the predicates carry one.
    pub column_id: Option<crate::ir::column::ColumnId>,
    /// Leftmost witness predicate.
    pub span: Span,
}

/// Earlier-by-start-position span between two witness predicates of an
/// OR-branch tautology. Picking the leftmost witness keeps the
/// emitted `:line:col` stable when the predicate-list order shifts
/// under refactoring.
fn witness_span(a: Span, b: Span) -> Span {
    if a.start <= b.start {
        a
    } else {
        b
    }
}

/// The `OR` the atom is a whole operand of ([`PredicateFact::disjunct`]).
/// An atom that is one conjunct of an operand is none.
fn operand_of(atom: &PredicateFact) -> Option<Span> {
    atom.disjunct
        .filter(|place| match place.standing {
            OperandStanding::Whole => true,
            OperandStanding::Conjunct { .. } | OperandStanding::Within => false,
        })
        .map(|place| place.or)
}

/// Whether `p` is one of the two conjuncts of an operand of the `OR` that
/// `negative`, a `NOT BETWEEN`, is a whole operand of, another operand than
/// it: a bound of the interval that operand is.
fn interval_bound_beside(p: &PredicateFact, negative: &PredicateFact) -> bool {
    match (p.disjunct, operand_of(negative)) {
        (Some(bound), Some(or)) => {
            bound.or == or
                && p.or_branch_id != negative.or_branch_id
                && match bound.standing {
                    OperandStanding::Conjunct { count } => count == 2,
                    OperandStanding::Whole | OperandStanding::Within => false,
                }
        }
        (Some(_), None) | (None, Some(_)) | (None, None) => false,
    }
}

/// The operands of one `OR` that test one column, together with what each
/// states of it ([`PredicateFact::states`]).
struct Operands<'p> {
    atoms: Vec<(&'p PredicateFact, AtomStatement)>,
    /// Every atom of the column in the scope: an operand made of two bounds
    /// is among them alone.
    all: &'p [&'p PredicateFact],
}

impl<'p> Operands<'p> {
    /// The atom of an operand beside `atom` that holds of every value `held`
    /// accepts.
    fn beside(
        &self,
        atom: &PredicateFact,
        held: impl Fn(&PredicateFact, &IrConstraint) -> bool,
    ) -> Option<&'p PredicateFact> {
        self.atoms.iter().find_map(|(other, states)| {
            let values = states.values.as_ref()?;
            (other.or_branch_id != atom.or_branch_id && held(other, values)).then_some(*other)
        })
    }

    /// Two atoms whose operands together hold of every value of the column
    /// that is not NULL, and how they do.
    fn cover_every_value(&self) -> Option<(Span, &'static str)> {
        self.excluded_and_admitted()
            .or_else(|| self.half_lines())
            .or_else(|| self.outside_and_within())
            .or_else(|| self.not_null_and_null())
            .or_else(|| self.true_and_false())
    }

    /// `x <> 1` leaves out a value another operand holds of: `x = 1`,
    /// `x <> 2`, `x > 0`; `x NOT IN (…)` some, each of which another does.
    fn excluded_and_admitted(&self) -> Option<(Span, &'static str)> {
        self.atoms.iter().find_map(|(atom, states)| {
            let left_out: &[String] = match states.values.as_ref()? {
                IrConstraint::NotEq(value) => std::slice::from_ref(value),
                IrConstraint::NotInSet(values) => values,
                IrConstraint::Eq(_)
                | IrConstraint::InSet(_)
                | IrConstraint::Range { .. }
                | IrConstraint::IsNull
                | IrConstraint::IsNotNull => return None,
            };
            let mut witness = atom.span;
            for value in left_out {
                let other = self.beside(atom, |_, values| values.admits(value) == Some(true))?;
                witness = witness_span(witness, other.span);
            }
            Some((
                witness,
                "holds of every value one of them leaves out in another",
            ))
        })
    }

    /// `x < a` and `x > b` that leave no gap: `a > b`, or `a = b` with one
    /// of the bounds inclusive.
    fn half_lines(&self) -> Option<(Span, &'static str)> {
        self.atoms.iter().find_map(|(atom, states)| {
            let Some(IrConstraint::Range {
                lower: Some(lower),
                upper: None,
            }) = &states.values
            else {
                return None;
            };
            let other = self.beside(atom, |_, values| match values {
                IrConstraint::Range {
                    lower: None,
                    upper: Some(upper),
                } => {
                    let reaches = if lower.inclusive || upper.inclusive {
                        ComparisonOp::GtEq
                    } else {
                        ComparisonOp::Gt
                    };
                    literal_orders(&upper.value, &lower.value, ComparedBy::OneOperand)
                        .decide(reaches)
                        == Some(true)
                }
                IrConstraint::Range { .. }
                | IrConstraint::Eq(_)
                | IrConstraint::NotEq(_)
                | IrConstraint::InSet(_)
                | IrConstraint::NotInSet(_)
                | IrConstraint::IsNull
                | IrConstraint::IsNotNull => false,
            })?;
            Some((
                witness_span(atom.span, other.span),
                "is below one bound or above the other",
            ))
        })
    }

    /// `x NOT BETWEEN a AND b` beside an operand that holds of all of `a` to
    /// `b`: a `BETWEEN` or two bounds at least as wide, one bound, `<>` of a
    /// value outside, or another interval's outside.
    fn outside_and_within(&self) -> Option<(Span, &'static str)> {
        use crate::context::node_metadata::PredicateOp;
        let bound = |value: &str| {
            Some(IrRangeBound {
                value: value.to_string(),
                inclusive: true,
            })
        };
        self.atoms.iter().find_map(|(atom, _)| {
            if atom.operator != PredicateOp::NotBetween {
                return None;
            }
            let bounds = atom.between_bounds.as_ref()?;
            let within = IrConstraint::Range {
                lower: bound(&bounds.low),
                upper: bound(&bounds.high),
            };
            let ends = |values: &IrConstraint| {
                values.admits(&bounds.low) == Some(true)
                    && values.admits(&bounds.high) == Some(true)
            };
            let other = self
                .beside(atom, |_, values| match values {
                    IrConstraint::Range { .. } => ends(values),
                    IrConstraint::NotEq(value) => within.admits(value) == Some(false),
                    IrConstraint::NotInSet(values) => values
                        .iter()
                        .all(|value| within.admits(value) == Some(false)),
                    IrConstraint::Eq(_)
                    | IrConstraint::InSet(_)
                    | IrConstraint::IsNull
                    | IrConstraint::IsNotNull => false,
                })
                .or_else(|| {
                    self.atoms.iter().find_map(|(other, _)| {
                        let apart = other.operator == PredicateOp::NotBetween
                            && other.or_branch_id != atom.or_branch_id
                            && other.between_bounds.as_ref().is_some_and(|theirs| {
                                let decided = |a: &str, b: &str| {
                                    literal_orders(a, b, ComparedBy::OneOperand)
                                        .decide(ComparisonOp::Lt)
                                        == Some(true)
                                };
                                decided(&bounds.high, &theirs.low)
                                    || decided(&theirs.high, &bounds.low)
                            });
                        apart.then_some(*other)
                    })
                })
                .or_else(|| {
                    // `>= a` AND `<= b`, the two conjuncts of one operand,
                    // written so or read from a `BETWEEN`.
                    let beside: Vec<&PredicateFact> = self
                        .all
                        .iter()
                        .copied()
                        .filter(|p| interval_bound_beside(p, atom))
                        .collect();
                    beside.iter().copied().find(|first| {
                        let operand: Vec<IrConstraint> = beside
                            .iter()
                            .filter(|p| p.or_branch_id == first.or_branch_id)
                            .filter_map(|p| p.states().values)
                            .collect();
                        operand.len() == 2 && operand.iter().all(ends)
                    })
                })?;
            Some((
                witness_span(atom.span, other.span),
                "is outside an interval or within it",
            ))
        })
    }

    /// `x IS NOT NULL` beside an operand that holds of NULL. Alone it is a
    /// filter.
    fn not_null_and_null(&self) -> Option<(Span, &'static str)> {
        let (atom, _) = self
            .atoms
            .iter()
            .find(|(_, states)| states.values == Some(IrConstraint::IsNotNull))?;
        let (other, _) = self.atoms.iter().find(|(_, states)| states.admits_null)?;
        Some((
            witness_span(atom.span, other.span),
            "is NULL or is not NULL",
        ))
    }

    /// `x = TRUE`, `x = FALSE` and `x IS NULL`: every value a boolean has.
    fn true_and_false(&self) -> Option<(Span, &'static str)> {
        let equal = |truth: &str| {
            self.atoms.iter().find(|(_, states)| match &states.values {
                Some(IrConstraint::Eq(value)) => value.eq_ignore_ascii_case(truth),
                Some(
                    IrConstraint::NotEq(_)
                    | IrConstraint::InSet(_)
                    | IrConstraint::NotInSet(_)
                    | IrConstraint::Range { .. }
                    | IrConstraint::IsNull
                    | IrConstraint::IsNotNull,
                )
                | None => false,
            })
        };
        let ((yes, _), (no, _)) = (equal("true")?, equal("false")?);
        let (null, _) = self
            .atoms
            .iter()
            .find(|(_, states)| states.values == Some(IrConstraint::IsNull))?;
        Some((
            witness_span(witness_span(yes.span, no.span), null.span),
            "is TRUE, FALSE or NULL",
        ))
    }
}

/// Detect tautological predicate patterns across OR branches, among the
/// predicates of one scope.
///
/// Returns one [`TautologyFinding`] per detected tautology:
/// - a column compared with itself (`x = x`, `NOT (x <> x)`), wherever it
///   stands: true for every value but NULL;
/// - an `OR` whose operands, each a test of one column, together hold of
///   every value it can have but NULL: `x = 1 OR x <> 1`, `x <> 1 OR x <>
///   2`, `x >= 5 OR x < 5`, `x IN (…) OR x NOT IN (…)`. Only operands that
///   are one test whole count.
///
/// Only predicates whose `scope_id` and `join_scope_id` match the targets are
/// considered. `span` is the leftmost witness predicate.
pub fn detect_tautologies_in_scope(
    predicates: &[PredicateFact],
    bindings: &BindingTable,
    target_scope_id: u32,
    target_join_scope_id: u32,
) -> Vec<TautologyFinding> {
    use crate::context::node_metadata::PredicateOp;
    let mut findings = Vec::new();

    // Bucketed by the binding-aware key, so tautology detection across
    // multi-alias self-joins doesn't conflate predicates that sit on
    // separate scans; a variable's atom by the variable.
    let mut by_column: BTreeMap<IdentKey, Vec<&PredicateFact>> = BTreeMap::new();
    for pred in predicates {
        if pred.scope_id != target_scope_id || pred.join_scope_id != target_join_scope_id {
            continue;
        }
        by_column
            .entry(pred_to_col_key(pred, bindings))
            .or_default()
            .push(pred);
    }

    for (key, preds) in &by_column {
        let Some(first) = preds.first() else {
            continue;
        };
        // A column by its folded name; a variable by its name as written.
        let (col, written) = match &first.variable {
            None => (
                pred_column_identity(&first.column),
                WrittenPredicateColumn::of(first),
            ),
            Some(_) => (
                first.column.name.clone(),
                WrittenPredicateColumn::named(&first.column.name),
            ),
        };
        let found = |how: &str, covers_null: bool, span: Span| TautologyFinding {
            message: format!("{col} {how}: always true (tautology)"),
            column: col.clone(),
            key: key.clone(),
            covers_null,
            written: written.clone(),
            // Every predicate of the bucket reads the one column.
            column_id: first.column_id,
            span,
        };
        let mut by_or: BTreeMap<(u32, u32), Vec<(&PredicateFact, AtomStatement)>> = BTreeMap::new();
        for pred in preds {
            if let Some(or) = operand_of(pred) {
                by_or
                    .entry((or.start, or.end))
                    .or_default()
                    .push((*pred, pred.states()));
            }
        }

        let reflexive = preds.iter().find(|p| {
            p.is_reflexive
                && match p.operator {
                    PredicateOp::Compare(op) => match op {
                        ComparisonOp::Eq | ComparisonOp::GtEq | ComparisonOp::LtEq => !p.is_negated,
                        ComparisonOp::NotEq | ComparisonOp::Lt | ComparisonOp::Gt => p.is_negated,
                    },
                    PredicateOp::NullSafe { equal } => equal != p.is_negated,
                    PredicateOp::IsNull
                    | PredicateOp::IsNotNull
                    | PredicateOp::In
                    | PredicateOp::NotIn
                    | PredicateOp::Between
                    | PredicateOp::NotBetween
                    | PredicateOp::Quantified { .. }
                    | PredicateOp::Truth { .. }
                    | PredicateOp::Strict => false,
                }
        });
        if let Some(atom) = reflexive {
            let null_beside = operand_of(atom)
                .and_then(|or| by_or.get(&(or.start, or.end)))
                .is_some_and(|operands| operands.iter().any(|(_, states)| states.admits_null));
            findings.push(found("compared with itself", null_beside, atom.span));
        }

        for atoms in by_or.into_values() {
            let covers_null = atoms.iter().any(|(_, states)| states.admits_null);
            let operands = Operands { atoms, all: preds };
            if let Some((span, how)) = operands.cover_every_value() {
                findings.push(found(how, covers_null, span));
            }
        }
    }

    findings
}

// ────────────────────────────────────────────────────────────────────────
// Literal comparison
// ────────────────────────────────────────────────────────────────────────

/// Whether two literal values one operand is compared with are equal, as
/// the dialect in force compares them by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiteralEquality {
    /// Equal under every collation the dialect may compare them by.
    Equal,
    /// Different under every such collation.
    Distinct,
    /// Not decided: literals of different kinds, which the operand reads
    /// through a cast, strings the dialect's default collation may compare
    /// equal, or strings that are one number, date or time.
    Undecided,
}

/// Whether the literal values `a` and `b`, as an atom carries them, are
/// equal.
pub fn literal_equality(a: &str, b: &str) -> LiteralEquality {
    match literal_orders(a, b, ComparedBy::OneOperand).decide(ComparisonOp::Eq) {
        Some(true) => LiteralEquality::Equal,
        Some(false) => LiteralEquality::Distinct,
        None => LiteralEquality::Undecided,
    }
}

/// What two literals are compared by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparedBy {
    /// Each other: two strings compare as strings.
    EachOther,
    /// One operand whose type the statement does not show, a column: it may
    /// read two strings as two numbers, dates or times.
    OneOperand,
}

/// The orders a value can stand in to another: one where the literals show
/// it, more where it depends on a collation or a type they do not show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Orders {
    less: bool,
    equal: bool,
    greater: bool,
}

impl Orders {
    const ANY: Orders = Orders {
        less: true,
        equal: true,
        greater: true,
    };
    /// Different, and which comes first is not shown.
    const APART: Orders = Orders {
        less: true,
        equal: false,
        greater: true,
    };

    pub(crate) fn one(order: Ordering) -> Orders {
        Orders {
            less: order.is_lt(),
            equal: order.is_eq(),
            greater: order.is_gt(),
        }
    }

    /// The orders of the second value to the first.
    fn reversed(self) -> Orders {
        Orders {
            less: self.greater,
            equal: self.equal,
            greater: self.less,
        }
    }

    fn or(self, other: Orders) -> Orders {
        Orders {
            less: self.less || other.less,
            equal: self.equal || other.equal,
            greater: self.greater || other.greater,
        }
    }

    /// Whether the first value `op` the second holds: in every order, in
    /// none, or, undecided, in some only.
    pub fn decide(self, op: ComparisonOp) -> Option<bool> {
        let holds = |order: Ordering| match op {
            ComparisonOp::Eq => order.is_eq(),
            ComparisonOp::NotEq => order.is_ne(),
            ComparisonOp::Lt => order.is_lt(),
            ComparisonOp::LtEq => order.is_le(),
            ComparisonOp::Gt => order.is_gt(),
            ComparisonOp::GtEq => order.is_ge(),
        };
        let mut each = [
            (self.less, Ordering::Less),
            (self.equal, Ordering::Equal),
            (self.greater, Ordering::Greater),
        ]
        .into_iter()
        .filter(|(can, _)| *can)
        .map(|(_, order)| holds(order));
        let first = each.next()?;
        each.all(|next| next == first).then_some(first)
    }
}

/// The orders the literal `a` can stand in to `b`, each as an atom carries
/// it: numbers by value, strings by the dialect's default collation and by
/// what else `by` may read them as. Literals of different kinds, and two of
/// a kind not read here, are in no known order.
pub fn literal_orders(a: &str, b: &str, by: ComparedBy) -> Orders {
    match (LiteralValue::of(a), LiteralValue::of(b)) {
        (LiteralValue::Str(a), LiteralValue::Str(b)) => {
            let text = string_orders(&a, &b);
            match by {
                ComparedBy::EachOther => text,
                ComparedBy::OneOperand => text.or(converted_orders(&a, &b).unwrap_or(text)),
            }
        }
        (LiteralValue::Number(a), LiteralValue::Number(b)) => Orders::one(a.order(&b)),
        (LiteralValue::Bool(a), LiteralValue::Bool(b)) => Orders::one(a.cmp(&b)),
        (LiteralValue::Bool(a), LiteralValue::Number(b)) => b.beside(a).reversed(),
        (LiteralValue::Number(a), LiteralValue::Bool(b)) => a.beside(b),
        (LiteralValue::Other(a), LiteralValue::Other(b)) if a == b => Orders::one(Ordering::Equal),
        (
            LiteralValue::Str(_)
            | LiteralValue::Number(_)
            | LiteralValue::Bool(_)
            | LiteralValue::Other(_),
            _,
        ) => Orders::ANY,
    }
}

/// A literal value as an atom carries it, by kind.
enum LiteralValue<'a> {
    /// A string literal's value.
    Str(String),
    Number(Decimal),
    Bool(bool),
    /// Any other literal, as written.
    Other(&'a str),
}

impl<'a> LiteralValue<'a> {
    fn of(text: &'a str) -> Self {
        if let Some(value) = super::span_extract::string_literal_value(text) {
            return Self::Str(value);
        }
        let text = text.trim();
        if let Some(number) = Decimal::written(text) {
            Self::Number(number)
        } else if text.eq_ignore_ascii_case("true") {
            Self::Bool(true)
        } else if text.eq_ignore_ascii_case("false") {
            Self::Bool(false)
        } else {
            Self::Other(text)
        }
    }
}

/// The number written `text`, as a literal writes one: digits, with a decimal
/// point or an exponent. `None` for any other text.
pub(crate) fn decimal_value(text: &str) -> Option<f64> {
    Decimal::parse(text)?;
    text.parse().ok()
}

/// A decimal number written in digits, exactly: `0.digits × 10^exponent`,
/// `digits` without leading or trailing zeros; zero has no digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimal {
    negative: bool,
    digits: String,
    exponent: i64,
}

impl Decimal {
    /// The digits after the point a quotient may have and be the same in
    /// every dialect: MySQL keeps four more than the dividend has.
    const SHARED_QUOTIENT_DIGITS: u32 = 4;

    /// `[+-]digits[.digits][(e|E)[+-]digits]`.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (negative, unsigned) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        let (mantissa, scale) = match unsigned.find(['e', 'E']) {
            Some(at) => (&unsigned[..at], unsigned[at + 1..].parse::<i64>().ok()?),
            None => (unsigned, 0),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let is_digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
        if (whole.is_empty() && fraction.is_empty()) || !is_digits(whole) || !is_digits(fraction) {
            return None;
        }
        let all = format!("{whole}{fraction}");
        Self::normal(negative, &all, i64::try_from(whole.len()).ok()?, scale)
    }

    /// `0.digits × 10^(places + scale)`.
    fn normal(negative: bool, digits: &str, places: i64, scale: i64) -> Option<Self> {
        let significant = digits.trim_start_matches('0');
        let leading = digits.len() - significant.len();
        let digits = significant.trim_end_matches('0');
        if digits.is_empty() {
            return Some(Self {
                negative: false,
                digits: String::new(),
                exponent: 0,
            });
        }
        let exponent = places
            .checked_sub(i64::try_from(leading).ok()?)?
            .checked_add(scale)?;
        Some(Self {
            negative,
            digits: digits.to_string(),
            exponent,
        })
    }

    /// The number the literal `text` writes in the dialect in force: with
    /// `_` between digits, in base 2, 8 or 16 where the dialect reads that
    /// as a number, with the suffix Databricks gives it for its type.
    pub(crate) fn written(text: &str) -> Option<Self> {
        use crate::ir::CatalogDialect as D;
        if let Some(number) = Self::parse(text) {
            return Some(number);
        }
        let bytes = text.as_bytes();
        let grouped = |at: usize| {
            at > 0
                && bytes[at - 1].is_ascii_hexdigit()
                && bytes.get(at + 1).is_some_and(u8::is_ascii_hexdigit)
        };
        if bytes
            .iter()
            .enumerate()
            .any(|(at, byte)| *byte == b'_' && !grouped(at))
        {
            return None;
        }
        let digits = text.replace('_', "");
        let radix = |prefix: &str, radix: u32| {
            let (head, rest) = digits.split_at_checked(2)?;
            if !head.eq_ignore_ascii_case(prefix) {
                return None;
            }
            Self::from_scaled(i128::from_str_radix(rest, radix).ok()?, 0)
        };
        let dialect = D::from_dialect_name(crate::ir::normalize::dialect_in_force().name());
        Self::parse(&digits).or_else(|| match dialect {
            D::PostgreSql => radix("0x", 16)
                .or_else(|| radix("0o", 8))
                .or_else(|| radix("0b", 2)),
            D::BigQuery => radix("0x", 16),
            D::Databricks => ["BD", "L", "S", "Y", "D", "F"].iter().find_map(|suffix| {
                let at = digits.len().checked_sub(suffix.len())?;
                let (number, tail) = digits.split_at_checked(at)?;
                tail.eq_ignore_ascii_case(suffix)
                    .then(|| Self::parse(number))?
            }),
            // `0xFF` is a binary string there.
            D::MySql | D::MsSql => None,
            D::Snowflake | D::Redshift | D::Default => None,
        })
    }

    /// Whether this number is less than, equal to or greater than `other`.
    pub fn order(&self, other: &Decimal) -> Ordering {
        if self.negative != other.negative {
            return other.negative.cmp(&self.negative);
        }
        let magnitude = match (self.digits.is_empty(), other.digits.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self
                .exponent
                .cmp(&other.exponent)
                .then_with(|| self.digits.cmp(&other.digits)),
        };
        if self.negative {
            magnitude.reverse()
        } else {
            magnitude
        }
    }

    /// The orders of the number to a truth value, which is 1 or 0 beside
    /// it: a number other than those may be read as true instead.
    fn beside(&self, truth: bool) -> Orders {
        let one = Self {
            negative: false,
            digits: "1".to_string(),
            exponent: 1,
        };
        let zero = Self {
            negative: false,
            digits: String::new(),
            exponent: 0,
        };
        let as_number = self.order(if truth { &one } else { &zero });
        if truth && !self.is_zero() && as_number.is_ne() {
            Orders::ANY
        } else {
            Orders::one(as_number)
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    /// The digits after the decimal point.
    pub(crate) fn fraction_digits(&self) -> i64 {
        (i64::try_from(self.digits.len()).unwrap_or(i64::MAX) - self.exponent).max(0)
    }

    pub(crate) fn is_whole(&self) -> bool {
        self.fraction_digits() == 0
    }

    pub(crate) fn negated(self) -> Self {
        Self {
            negative: !self.negative && !self.digits.is_empty(),
            ..self
        }
    }

    /// The number as `mantissa × 10^power`.
    fn scaled(&self) -> Option<(i128, i64)> {
        if self.digits.is_empty() {
            return Some((0, 0));
        }
        let mantissa: i128 = self.digits.parse().ok()?;
        let power = self
            .exponent
            .checked_sub(i64::try_from(self.digits.len()).ok()?)?;
        Some((if self.negative { -mantissa } else { mantissa }, power))
    }

    /// `mantissa × 10^power`.
    fn from_scaled(mantissa: i128, power: i64) -> Option<Self> {
        let digits = mantissa.unsigned_abs().to_string();
        Self::normal(
            mantissa < 0,
            &digits,
            i64::try_from(digits.len()).ok()?,
            power,
        )
    }

    /// Both numbers as whole multiples of one power of ten.
    fn aligned(&self, other: &Decimal) -> Option<(i128, i128, i64)> {
        let ((left, left_power), (right, right_power)) = (self.scaled()?, other.scaled()?);
        let power = left_power.min(right_power);
        let raised = |mantissa: i128, from: i64| {
            let by = u32::try_from(from.checked_sub(power)?).ok()?;
            mantissa.checked_mul(10i128.checked_pow(by)?)
        };
        Some((
            raised(left, left_power)?,
            raised(right, right_power)?,
            power,
        ))
    }

    pub(crate) fn plus(&self, other: &Decimal) -> Option<Self> {
        let (left, right, power) = self.aligned(other)?;
        Self::from_scaled(left.checked_add(right)?, power)
    }

    pub(crate) fn times(&self, other: &Decimal) -> Option<Self> {
        let ((left, left_power), (right, right_power)) = (self.scaled()?, other.scaled()?);
        Self::from_scaled(
            left.checked_mul(right)?,
            left_power.checked_add(right_power)?,
        )
    }

    /// The quotient, where it ends within the digits every dialect keeps.
    pub(crate) fn over(&self, other: &Decimal) -> Option<Self> {
        let (left, right, _) = self.aligned(other)?;
        let left = left.checked_mul(10i128.pow(Self::SHARED_QUOTIENT_DIGITS))?;
        if right == 0 || left % right != 0 {
            return None;
        }
        Self::from_scaled(left / right, -i64::from(Self::SHARED_QUOTIENT_DIGITS))
    }

    /// The whole quotient, its fraction dropped, and the remainder.
    pub(crate) fn whole_over(&self, other: &Decimal) -> Option<(Self, Self)> {
        let (left, right, power) = self.aligned(other)?;
        if right == 0 {
            return None;
        }
        Some((
            Self::from_scaled(left / right, 0)?,
            Self::from_scaled(left % right, power)?,
        ))
    }
}

impl std::fmt::Display for Decimal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const MOST_ZEROS: usize = 40;
        if self.digits.is_empty() {
            return f.write_str("0");
        }
        if self.negative {
            f.write_str("-")?;
        }
        let digits = self.digits.as_str();
        match usize::try_from(self.exponent) {
            Ok(places) if places >= digits.len() && places <= MOST_ZEROS => {
                write!(f, "{digits}{}", "0".repeat(places - digits.len()))
            }
            Ok(places) if places > 0 && places < digits.len() => {
                write!(f, "{}.{}", &digits[..places], &digits[places..])
            }
            Ok(_) | Err(_) => write!(f, "0.{digits}e{}", self.exponent),
        }
    }
}

/// Whether two string values are equal under the dialect in force's
/// default collation. Where it may ignore case, strings equal but for case
/// are undecided, as are strings with other than ASCII characters, which
/// such a collation may fold as well; where it ignores trailing spaces
/// (PAD SPACE), strings equal but for those are undecided.
fn string_equality(a: &str, b: &str) -> LiteralEquality {
    use crate::ir::CatalogDialect as D;
    if a == b {
        return LiteralEquality::Equal;
    }
    let (case, trailing_spaces) =
        match D::from_dialect_name(crate::ir::normalize::dialect_in_force().name()) {
            D::PostgreSql | D::Snowflake | D::BigQuery | D::Databricks => (false, false),
            D::Redshift => (false, true),
            D::MySql | D::MsSql | D::Default => (true, true),
        };
    if case && (!a.is_ascii() || !b.is_ascii()) {
        return LiteralEquality::Undecided;
    }
    let (a, b) = if trailing_spaces {
        (a.trim_end_matches(' '), b.trim_end_matches(' '))
    } else {
        (a, b)
    };
    if a == b || (case && a.eq_ignore_ascii_case(b)) {
        LiteralEquality::Undecided
    } else {
        LiteralEquality::Distinct
    }
}

/// The orders of two string values: by [`string_equality`] whether they can
/// be equal, and one of less and greater only where every collation says it.
pub(crate) fn string_orders(a: &str, b: &str) -> Orders {
    let apart = match collated_order(a, b) {
        Some(order) => Orders::one(order),
        None => Orders::APART,
    };
    match string_equality(a, b) {
        LiteralEquality::Equal => Orders::one(Ordering::Equal),
        LiteralEquality::Distinct => apart,
        LiteralEquality::Undecided => apart.or(Orders::one(Ordering::Equal)),
    }
}

/// The order of two different strings under every collation: both ASCII, and
/// the first place where they differ holds letters or digits, or one string
/// ends there, alike with case folded or not. Collations place letters of
/// other alphabets, and signs and spaces, apart.
fn collated_order(a: &str, b: &str) -> Option<Ordering> {
    if !a.is_ascii() || !b.is_ascii() {
        return None;
    }
    let order = |a: &str, b: &str| {
        let differing = a.bytes().zip(b.bytes()).find(|(a, b)| a != b);
        match differing {
            Some((a, b)) => {
                (a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric()).then(|| a.cmp(&b))
            }
            None => Some(a.len().cmp(&b.len())),
        }
    };
    let folded = order(&a.to_ascii_lowercase(), &b.to_ascii_lowercase())?;
    let trimmed = order(a.trim_end_matches(' '), b.trim_end_matches(' '))?;
    (folded.is_ne() && order(a, b)? == folded && trimmed == folded).then_some(folded)
}

/// The orders of two strings an operand reads as values of another type it
/// may have: two numbers, dates, times or truth values. `None` where no
/// such type reads both.
pub(crate) fn converted_orders(a: &str, b: &str) -> Option<Orders> {
    let (a, b) = (a.trim(), b.trim());
    let numbers = Decimal::parse(a)
        .zip(Decimal::parse(b))
        .map(|(a, b)| Orders::one(a.order(&b)));
    let truths = truth_word(a)
        .zip(truth_word(b))
        .map(|(a, b)| Orders::one(a.cmp(&b)));
    let times = written_time(a)
        .zip(written_time(b))
        .map(|(a, b)| Orders::one(a.cmp(&b)));
    let moments = match (Moment::parse(a), Moment::parse(b)) {
        (Some(a), Some(b)) => Some(a.orders(&b)),
        (None, None) if writes_another_date(a) && writes_another_date(b) => Some(Orders::ANY),
        (Some(_), None) if writes_another_date(b) => Some(Orders::ANY),
        (None, Some(_)) if writes_another_date(a) => Some(Orders::ANY),
        (Some(_) | None, None) | (None, Some(_)) => None,
    };
    [numbers, truths, times, moments]
        .into_iter()
        .flatten()
        .reduce(Orders::or)
}

/// The truth value a string gives a boolean column.
fn truth_word(text: &str) -> Option<bool> {
    let is = |words: &[&str]| words.iter().any(|word| text.eq_ignore_ascii_case(word));
    if is(&["true", "t", "yes", "y", "on", "1"]) {
        Some(true)
    } else if is(&["false", "f", "no", "n", "off", "0"]) {
        Some(false)
    } else {
        None
    }
}

/// `H:M`, `H:M:S` or `H:M:S.f`.
fn written_time(text: &str) -> Option<chrono::NaiveTime> {
    use chrono::NaiveTime;
    NaiveTime::parse_from_str(text, "%H:%M:%S%.f")
        .or_else(|_| NaiveTime::parse_from_str(text, "%H:%M"))
        .ok()
}

/// A date, or a date and time, a string writes year first.
pub(crate) struct Moment {
    /// The date and time as written, midnight where no time is.
    wall: chrono::NaiveDateTime,
    /// The offset from UTC written after it, in seconds.
    offset: Option<i32>,
}

impl Moment {
    /// `YYYY-M-D` or `YYYYMMDD`, a time after a space or a `T`, and an
    /// offset (`Z`, `+01`, `-05:30`).
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (date, time) = match text.split_once([' ', 'T', 't']) {
            Some((date, time)) => (date, Some(time.trim())),
            None => (text, None),
        };
        let year_first = |digits: &[u8]| digits.iter().take(4).all(u8::is_ascii_digit);
        let date = match (date.as_bytes(), date.len()) {
            ([_, _, _, _, b'-', ..], _) if year_first(date.as_bytes()) => {
                chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?
            }
            (digits, 8) if digits.iter().all(u8::is_ascii_digit) => {
                chrono::NaiveDate::parse_from_str(date, "%Y%m%d").ok()?
            }
            _ => return None,
        };
        let Some(time) = time else {
            return Some(Self {
                wall: date.and_time(chrono::NaiveTime::MIN),
                offset: None,
            });
        };
        let (time, offset) = match time.find(['Z', 'z', '+', '-']) {
            Some(at) => (time[..at].trim_end(), Some(written_offset(&time[at..])?)),
            None => (time, None),
        };
        Some(Self {
            wall: date.and_time(written_time(time)?),
            offset,
        })
    }

    /// The orders of two moments: as written and by their dates alone, as a
    /// column of either type reads them; as instants too where each writes
    /// its offset; not shown where only one does.
    fn orders(&self, other: &Moment) -> Orders {
        let written = Orders::one(self.wall.cmp(&other.wall))
            .or(Orders::one(self.wall.date().cmp(&other.wall.date())));
        let instant = |moment: &Moment, offset: i32| {
            moment
                .wall
                .checked_sub_signed(chrono::Duration::seconds(i64::from(offset)))
        };
        match (self.offset, other.offset) {
            (None, None) => written,
            (Some(own), Some(theirs)) => match (instant(self, own), instant(other, theirs)) {
                (Some(own), Some(theirs)) => written.or(Orders::one(own.cmp(&theirs))),
                (Some(_) | None, None) | (None, Some(_)) => Orders::ANY,
            },
            (Some(_), None) | (None, Some(_)) => Orders::ANY,
        }
    }
}

/// `Z`, `+HH`, `+HHMM` or `+HH:MM`, in seconds.
fn written_offset(text: &str) -> Option<i32> {
    if text.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let (sign, rest) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    let digits = rest.replace(':', "");
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (hours, minutes) = match digits.len() {
        1 | 2 => (digits.parse::<i32>().ok()?, 0),
        4 => (
            digits[..2].parse::<i32>().ok()?,
            digits[2..].parse::<i32>().ok()?,
        ),
        _ => return None,
    };
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Whether `text` looks like a date in a form [`Moment`] does not read:
/// numbers between slashes (`1/2/2024`), day first with points
/// (`31.1.2024`), or with its month in letters (`5 Jan 2024`). A guess by
/// shape, which only ever leaves a comparison undecided.
fn writes_another_date(text: &str) -> bool {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let words: Vec<&str> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let [first, second, third, ..] = words.as_slice() else {
        return false;
    };
    let number = |word: &str| word.len() <= 4 && word.bytes().all(|b| b.is_ascii_digit());
    let month = |word: &str| {
        word.get(..3)
            .is_some_and(|head| MONTHS.iter().any(|month| head.eq_ignore_ascii_case(month)))
            && word.bytes().all(|b| b.is_ascii_alphabetic())
    };
    let separated = |by: char| text[first.len()..].starts_with(by);
    let in_numbers = number(first)
        && number(second)
        && number(third)
        && (separated('/') || (separated('.') && third.len() == 4));
    in_numbers
        || (number(third) && ((month(first) && number(second)) || (number(first) && month(second))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::node_metadata::{ColumnRef, OrOperand, PredicateContext, PredicateOp};
    use crate::ir::normalize::NameKind;

    /// An atom on a column `name` the plan gave no id, in OR branch
    /// `branch` of one `OR`.
    fn atom(name: &str, operator: PredicateOp, branch: u32) -> PredicateFact {
        PredicateFact {
            column: ColumnRef::new(name.to_string()),
            operator,
            literal_value: None,
            rhs_text: None,
            has_temporal: false,
            has_subquery: false,
            subquery_column: None,
            subquery_table: None,
            function_calls: Vec::new(),
            context: PredicateContext::Where,
            logical_operator: None,
            or_branch_id: branch,
            disjunct: Some(OrOperand {
                or: Span::default(),
                standing: OperandStanding::Whole,
            }),
            not_isolation_id: 0,
            scope_id: 0,
            join_scope_id: 0,
            in_list_values: None,
            between_bounds: None,
            is_negated: false,
            is_reflexive: false,
            span: Span::default(),
            column_id: None,
            variable: None,
            field_path: crate::ir::scalar::FieldPath::empty(),
            cast: None,
        }
    }

    #[test]
    fn a_field_path_keys_apart_from_its_column_and_other_paths() {
        use crate::ir::column::ColumnId;
        use crate::ir::scalar::{FieldPath, FieldStep};
        let _folding = crate::ir::normalize::default_folding();
        let on = |path: &[&str]| PredicateFact {
            column_id: Some(ColumnId::new(3)),
            field_path: FieldPath::from_field_steps(
                &path
                    .iter()
                    .map(|field| FieldStep::Field((*field).to_string()))
                    .collect::<Vec<_>>(),
            ),
            ..atom("addr", PredicateOp::IsNull, 0)
        };
        let bindings = BindingTable::default();
        let key = |path: &[&str]| pred_to_col_key(&on(path), &bindings);
        assert_eq!(
            key(&[]),
            column_id_to_col_key(Some(ColumnId::new(3)), &bindings).expect("an id keys")
        );
        // An element's name keeps its case in Snowflake.
        assert_ne!(key(&["zip"]), key(&["ZIP"]));
        assert_eq!(key(&["zip"]), key(&["\"zip\""]));
        assert_ne!(key(&["zip"]), key(&[]));
        assert_ne!(key(&["zip"]), key(&["city"]));
        assert_ne!(key(&["zip"]), key(&["zip", "code"]));
    }

    #[test]
    fn literal_values_compare_by_value_kind_and_the_dialects_collation() {
        use LiteralEquality::{Distinct, Equal, Undecided};
        let rows: &[(&str, &str, &str, LiteralEquality)] = &[
            ("snowflake", "1", "1.0", Equal),
            ("snowflake", "1.50", "1.5", Equal),
            ("snowflake", "10", "1e1", Equal),
            ("snowflake", "0.05", "5E-2", Equal),
            ("snowflake", "0", "0.000", Equal),
            ("snowflake", "1", "2", Distinct),
            (
                "snowflake",
                "12345678901234567890",
                "12345678901234567891",
                Distinct,
            ),
            ("snowflake", "'1.0'", "1", Undecided),
            ("snowflake", "true", "'true'", Undecided),
            ("snowflake", "true", "TRUE", Equal),
            ("postgresql", "'a'", "'A'", Distinct),
            ("postgresql", "'a'", "'a '", Distinct),
            ("snowflake", "'a'", "'A'", Distinct),
            ("bigquery", "'a'", "'A'", Distinct),
            ("databricks", "'a'", "'A'", Distinct),
            ("redshift", "'a'", "'A'", Distinct),
            ("snowflake", "'é'", "'e'", Distinct),
            ("snowflake", "'a'", "'a '", Distinct),
            ("redshift", "'a'", "'a '", Undecided),
            ("mysql", "'a'", "'a '", Undecided),
            ("mssql", "'A'", "'a  '", Undecided),
            ("mysql", "'é'", "'e'", Undecided),
            ("postgresql", "'é'", "'e'", Distinct),
            ("mysql", "'active'", "'inactive'", Distinct),
            ("mysql", "'a'", "'a'", Equal),
        ];
        for (dialect, a, b, expected) in rows {
            let _dialect = crate::ir::normalize::set_normalization_dialect(dialect);
            assert_eq!(literal_equality(a, b), *expected, "[{dialect}] {a} and {b}");
        }
    }

    #[test]
    fn a_variable_compared_with_itself_is_kept_apart_from_a_column_of_its_name() {
        let _folding = crate::ir::normalize::default_folding();
        let variable = PredicateFact {
            is_reflexive: true,
            variable: Some(IdentKey::new_as("id", NameKind::Column)),
            ..atom("id", PredicateOp::Compare(ComparisonOp::Eq), 0)
        };
        let predicates = [
            variable,
            atom("id", PredicateOp::IsNull, 1),
            atom("id", PredicateOp::IsNotNull, 2),
        ];
        let findings = detect_tautologies_in_scope(&predicates, &BindingTable::default(), 0, 0);
        let mut columns: Vec<&str> = findings.iter().map(|f| f.column.as_str()).collect();
        columns.sort_unstable();
        assert_eq!(columns, vec!["ID", "id"], "{findings:#?}");
        // A column atom compared with itself is not the variable's.
        let column = PredicateFact {
            is_reflexive: true,
            ..atom("id", PredicateOp::Compare(ComparisonOp::Eq), 0)
        };
        let findings = detect_tautologies_in_scope(&[column], &BindingTable::default(), 0, 0);
        let columns: Vec<&str> = findings.iter().map(|f| f.column.as_str()).collect();
        assert_eq!(columns, vec!["ID"], "{findings:#?}");
    }
}
