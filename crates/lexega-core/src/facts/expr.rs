// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Public expression tree.
//!
//! Mirrors the IR's `ScalarExpr` semantically without exposing IR
//! variant names. Customer predicates can match `WHERE func(col) = lit`
//! patterns by traversing into typed variant payloads.
//!
//! Recursive through `Box<Expr>`. Path access into a sum-type variant
//! follows the convention `path.<snake_case_variant_name>.<field>` —
//! e.g. `Expr::BinaryOp(b)` is accessed as `path.binary_op.left`,
//! `path.binary_op.op`, etc.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::lexer::token::Span;

use super::identity::{ColumnRef, IdentName, TableRef};
use super::literal::{DataType, LiteralValue};

/// A SQL expression. The `kind:` tag identifies the shape (`column`,
/// `literal`, `func_call`, `binary_op`, …); the matching field of the
/// same name carries that shape's data — predicate paths look like
/// `path.binary_op.left`, `path.func_call.name`,
/// `path.subquery.kind`, and so on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Expression"))]
pub enum Expr {
    /// Column reference.
    Column { column: ColumnRef },

    /// Literal value.
    #[serde(serialize_with = "serialize_literal")]
    #[cfg_attr(feature = "schema", schemars(with = "LiteralFields"))]
    Literal {
        literal: LiteralValue,
        /// Where the source writes the literal.
        #[serde(default = "super::identity::TextOrigin::printed")]
        origin: super::identity::TextOrigin,
    },

    /// Function call (scalar, table-valued, aggregate-as-expression, …).
    FuncCall { func_call: FuncCallExpr },

    /// Binary operator: arithmetic, comparison, string, bitwise, JSON.
    /// Never `AND` / `OR`, which are a `logical_chain`.
    BinaryOp { binary_op: BinaryOpExpr },

    /// Every `AND` / `OR`: two or more operands joined by the same one.
    LogicalChain { logical_chain: LogicalChainExpr },

    /// A run of three or more operands joined by arithmetic,
    /// concatenation or bitwise operators of one precedence level.
    OperatorChain { operator_chain: OperatorChainExpr },

    /// Unary operator: NOT, -, +, IS NULL, IS NOT NULL.
    UnaryOp { unary_op: UnaryOpExpr },

    /// `CASE … WHEN … THEN … ELSE … END`.
    Case { case: CaseExpr },

    /// `CAST` / `TRY_CAST` / `SAFE_CAST`.
    Cast { cast: CastExpr },

    /// Tuple expression: `(a, b, c)` or `ROW(a, b)`.
    Tuple { elements: Vec<Expr> },

    /// `expr IN (v1, v2, ...)` — distinct from `BinaryOp(In, …)`
    /// when the RHS is a constant list.
    InList { in_list: InListExpr },

    /// `EXISTS` / `NOT EXISTS` / scalar / `IN` subquery.
    Subquery { subquery: SubqueryExpr },

    /// `<expr> <cmp> { ANY | ALL } (<subquery|list>)` — typed
    /// quantified comparison. Covers `x = ANY (...)`, `x <> ALL (...)`,
    /// `x [NOT] IN (...)` (the IN form lowers to
    /// `op: eq, quantifier: any, negated: <bool>`). The rule engine
    /// can match the full structural shape — operator, quantifier,
    /// negation, and the subquery / list RHS — without resorting to
    /// string heuristics or losing the quantifier.
    QuantifiedCmp { quantified_cmp: QuantifiedCmpExpr },

    /// `tbl.*` / `*` (star expansion before projection).
    Star { star: StarExpr },

    /// Array / dictionary / set literal.
    Collection { collection: CollectionExpr },

    /// Lateral / correlated outer-scope reference.
    OuterColumn { outer_column: OuterColumnRef },

    /// Bind variable / named parameter / placeholder.
    Parameter { parameter: ParameterRef },

    /// Window function reference (within `OVER (…)`).
    Window { window: Box<WindowExpr> },

    /// Field access into a STRUCT / OBJECT / VARIANT — `obj.field`.
    FieldAccess { field_access: FieldAccessExpr },

    /// Index access into an array / map — `arr[idx]`.
    IndexAccess { index_access: IndexAccessExpr },

    /// A slice of an array — `arr[lower:upper]`, either bound optional: an
    /// array of the elements in that range.
    SliceAccess { slice_access: SliceAccessExpr },

    /// SQL Server `CONTAINS ( … )` / `FREETEXT ( … )`: a full-text search
    /// of columns.
    FullTextSearch {
        full_text_search: FullTextSearchExpr,
    },

    /// Expression could not be fully typed. Match `kind: opaque` plus
    /// `opaque.reason: <reason>`; `rendered` is display-only.
    Opaque { opaque: OpaqueExpr },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FuncCallExpr {
    pub name: IdentName,
    pub schema: Option<IdentName>,
    pub args: Vec<Expr>,
    /// Arguments given by name (`format => 'csv'`), and the fields of a
    /// `STRUCT` named with `AS` (`STRUCT(1 AS x)`), in the order written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_args: Vec<NamedArgument>,
    /// The stages it is passed (Snowflake `GET_PRESIGNED_URL(@s/a,
    /// 'x.pdf')`), which `args` leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageArgument>,
    /// Catalog-flagged: `CURRENT_DATE`, `NOW`, `GETDATE`, etc.
    pub is_temporal: bool,
    pub is_deterministic: bool,
    pub is_aggregate: bool,
    pub is_window: bool,
    /// `true` when the function name resolves to a catalog entry.
    pub catalog_resolved: bool,
    pub source_span: Option<Span>,
}

/// A stage passed to a function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StageArgument {
    /// Its place among the call's written arguments, from 0.
    pub position: usize,
    pub stage: super::identity::TableRef,
    /// The path within the stage, as written after its `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// An argument given by name (`name => value`), or a `STRUCT` field
/// (`value AS name`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct NamedArgument {
    /// The name as the dialect folds it. Its `raw` is that folded name
    /// too, not the name as written (Snowflake `input =>` and `"INPUT" =>`
    /// are both `INPUT`).
    pub name: IdentName,
    pub value: Expr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct BinaryOpExpr {
    /// Never `and` / `or`: an `AND` or `OR` is a `logical_chain`.
    pub op: BinaryOp,
    pub left: Box<Expr>,
    pub right: Box<Expr>,
    /// The escape character a `LIKE` / `ILIKE` / `SIMILAR TO` pattern is
    /// written with (`ESCAPE '!'`). Omitted where none is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escape: Option<Box<Expr>>,
}

/// Two or more operands joined by the same `AND` / `OR`: the one shape
/// every `AND` and `OR` has, in every clause of every statement. `a AND b`
/// is a chain of two operands, and `a AND b AND c` one chain of three
/// rather than nested two-operand nodes, so a long `WHERE` clause stays
/// flat. An operand is never a chain of the same connective:
/// `(a AND b) AND c` is the chain of `a`, `b` and `c`, and
/// `x BETWEEN lo AND hi` is the chain of `x >= lo` and `x <= hi`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct LogicalChainExpr {
    pub op: LogicalChainOp,
    /// Operands in source order; always two or more, none of them a
    /// chain of `op`.
    pub operands: Vec<Expr>,
}

impl Expr {
    /// `operands` joined by `op`, as [`LogicalChainExpr`] says every
    /// `AND` and `OR` is held: an operand that is a chain of `op` gives
    /// its operands in its place.
    pub(crate) fn logical_chain(
        op: LogicalChainOp,
        operands: impl IntoIterator<Item = Expr>,
    ) -> Expr {
        let mut flat = Vec::new();
        for operand in operands {
            if let Expr::LogicalChain { logical_chain } = operand {
                if logical_chain.op == op {
                    flat.extend(logical_chain.operands);
                } else {
                    flat.push(Expr::LogicalChain { logical_chain });
                }
            } else {
                flat.push(operand);
            }
        }
        Expr::LogicalChain {
            logical_chain: LogicalChainExpr { op, operands: flat },
        }
    }
}

/// A run of three or more operands joined by operators of one precedence
/// level: `a + b - c`, `x || y || z`, `a * b / c`. It is computed from the
/// left, `((a + b) - c)`: `operators[0]` joins the first two operands, and
/// each later operator joins the value so far with the next operand.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct OperatorChainExpr {
    /// Operands in source order; always three or more.
    pub operands: Vec<Expr>,
    /// The operator between each two operands, in source order; one
    /// fewer than the operands.
    pub operators: Vec<BinaryOp>,
}

/// The connective joining a logical chain's operands: `and` or `or`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LogicalChainOp {
    And,
    Or,
}

/// The operator of a `binary_op` or an `operator_chain`, and an operator a
/// change names. `and` and `or` are no expression's operator, an `AND` or
/// `OR` being a `logical_chain`; a change's `binary_operator_changed` can
/// name them.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BinaryOp {
    // Comparison
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    IsDistinctFrom,
    IsNotDistinctFrom,
    Like,
    ILike,
    NotLike,
    NotILike,
    Similar,
    NotSimilar,
    In,
    NotIn,

    // Arithmetic
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,

    // Logical
    And,
    Or,

    // String
    Concat,

    // Bitwise
    BitAnd,
    BitOr,
    BitXor,
    ShiftLeft,
    ShiftRight,

    // JSON / array
    JsonGet,
    JsonGetText,
    ArrayContains,
    ArrayOverlap,

    // Regular-expression match: `RLIKE`, `REGEXP`, PostgreSQL `~`
    MatchesRegex,
    /// `NOT RLIKE`, `NOT REGEXP`, PostgreSQL `!~`.
    NotMatchesRegex,
    /// PostgreSQL `~*`: the match ignores case.
    MatchesRegexInsensitive,
    /// PostgreSQL `!~*`.
    NotMatchesRegexInsensitive,

    /// Dialect-specific operator. Predicate `op.kind: other` +
    /// `op.other.raw: { matches: "@>" }` for matching.
    Other(IdentName),
}

impl BinaryOp {
    /// Whether the operator writes its operands one after another (`||`).
    pub(crate) fn joins_text(&self) -> bool {
        match self {
            Self::Concat => true,
            Self::Eq
            | Self::Neq
            | Self::Lt
            | Self::Lte
            | Self::Gt
            | Self::Gte
            | Self::IsDistinctFrom
            | Self::IsNotDistinctFrom
            | Self::Like
            | Self::ILike
            | Self::NotLike
            | Self::NotILike
            | Self::Similar
            | Self::NotSimilar
            | Self::In
            | Self::NotIn
            | Self::Add
            | Self::Sub
            | Self::Mul
            | Self::Div
            | Self::Mod
            | Self::Pow
            | Self::And
            | Self::Or
            | Self::BitAnd
            | Self::BitOr
            | Self::BitXor
            | Self::ShiftLeft
            | Self::ShiftRight
            | Self::JsonGet
            | Self::JsonGetText
            | Self::ArrayContains
            | Self::ArrayOverlap
            | Self::MatchesRegex
            | Self::NotMatchesRegex
            | Self::MatchesRegexInsensitive
            | Self::NotMatchesRegexInsensitive
            | Self::Other(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct UnaryOpExpr {
    pub op: UnaryOp,
    pub operand: Box<Expr>,
}

/// `<lhs> <cmp> { ANY | ALL } (<rhs>)`. `negated` lifts surface-level
/// negation out of `NOT IN` and explicit-NOT parens so the LHS,
/// comparison operator, quantifier, and negation are all directly
/// matchable; the RHS is a subquery, a constant list or an array (see
/// `QuantifiedRhsExpr`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct QuantifiedCmpExpr {
    pub op: ComparisonOp,
    pub quantifier: Quantifier,
    pub negated: bool,
    pub lhs: Box<Expr>,
    pub rhs: QuantifiedRhsExpr,
    /// The `ESCAPE` of a pattern match (`LIKE ANY (…) ESCAPE '!'`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escape: Option<Box<Expr>>,
    pub source_span: Option<Span>,
}

/// Right-hand side of a quantified comparison. Tagged-enum `kind` so
/// rules can predicate on the shape (subquery, constant list or array)
/// before drilling further.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuantifiedRhsExpr {
    Subquery {
        subquery: Box<SubqueryExpr>,
    },
    List {
        items: Vec<Expr>,
    },
    /// An array, compared element by element (PostgreSQL `id = ANY (ids)`,
    /// BigQuery `id IN UNNEST(ids)`).
    /// Which elements it holds is not known, nor whether it holds any.
    Array {
        array: Box<Expr>,
    },
}

/// Comparison operator at the head of a quantified comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ComparisonOperator"))]
pub enum ComparisonOp {
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    /// `LIKE ANY | SOME | ALL ( … )`: a pattern match with each pattern.
    Like,
    ILike,
    /// `RLIKE ANY ( … )`, PostgreSQL `~ ANY (…)`.
    MatchesRegex,
    /// `SIMILAR TO ANY ( … )`.
    Similar,
}

/// Quantifier on a quantified comparison. `Any` covers both `ANY` and
/// `SOME` SQL spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Quantifier {
    Any,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "UnaryOperator"))]
pub enum UnaryOp {
    Not,
    Negate,
    Plus,
    IsNull,
    IsNotNull,
    IsTrue,
    IsFalse,
    IsUnknown,
    IsNotUnknown,
    /// `CONNECT BY`'s `PRIOR`: the value of the parent row.
    Prior,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CaseExpr {
    /// Present for `CASE expr WHEN val ...`; omitted for
    /// `CASE WHEN cond ...`.
    pub operand: Option<Box<Expr>>,
    pub branches: Vec<CaseBranch>,
    pub else_branch: Option<Box<Expr>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CaseBranch {
    pub condition: Expr,
    pub result: Expr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CastExpr {
    pub expr: Box<Expr>,
    pub target_type: DataType,
    pub cast_kind: CastKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "CastType"))]
pub enum CastKind {
    /// `CAST(expr AS type)` — fails on conversion error.
    Strict,
    /// `TRY_CAST(expr AS type)` — returns NULL on conversion error.
    Try,
    /// BigQuery `SAFE_CAST(expr AS type)` — returns NULL on error.
    Safe,
}

impl CastKind {
    /// Whether a value that does not convert is NULL, not an error.
    pub fn null_on_failure(self) -> bool {
        match self {
            Self::Strict => false,
            Self::Try | Self::Safe => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct InListExpr {
    pub expr: Box<Expr>,
    pub values: Vec<Expr>,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SubqueryExpr {
    pub kind: SubqueryKind,
    pub correlated: bool,
    pub source_span: Option<Span>,
    /// The facts of the subquery's query. A rule's path goes on in them
    /// (`subquery.inner_facts.scopes`). Printed facts hold a number here:
    /// the query's place in `nested_queries`, where 0 is the first.
    #[cfg_attr(feature = "schema", schemars(with = "super::query::QueryFacts"))]
    pub inner_facts: NestedQuery,
}

/// A nested query, by its place in the `nested_queries` of the statement, or
/// of the side of a diff, that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NestedQuery(pub u32);

/// The nested queries one reading of a statement finds, numbered on from
/// those the readings before it found.
#[derive(Debug, Default)]
pub struct NestedQueries {
    before: u32,
    queries: Vec<super::query::QueryFacts>,
    /// Which of `queries` read nothing and give one row of one column.
    one_value: Vec<bool>,
}

impl NestedQueries {
    /// Those of a reading of a statement `before` queries were found in.
    pub fn after(before: usize) -> Self {
        Self {
            before: before as u32,
            queries: Vec::new(),
            one_value: Vec::new(),
        }
    }

    /// `one_value`: whether the query reads nothing and gives one row of one
    /// column.
    pub(crate) fn hold(&mut self, query: super::query::QueryFacts, one_value: bool) -> NestedQuery {
        let place = NestedQuery(self.before + self.queries.len() as u32);
        self.queries.push(query);
        self.one_value.push(one_value);
        place
    }

    /// The value of the query at `place` where it reads nothing: `(SELECT x)`
    /// is `x`.
    pub(crate) fn one_value_of(&self, place: NestedQuery) -> Option<&Expr> {
        let at = usize::try_from(place.0.checked_sub(self.before)?).ok()?;
        if !*self.one_value.get(at)? {
            return None;
        }
        let scope = self.queries.get(at)?.scopes.first()?;
        scope.projections.first().map(|projection| &projection.expr)
    }

    /// The queries this reading found.
    pub fn into_queries(self) -> Vec<super::query::QueryFacts> {
        self.queries
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "SubqueryType"))]
pub enum SubqueryKind {
    Scalar,
    Exists,
    NotExists,
    InSubquery,
    NotInSubquery,
    Lateral,
    /// The right side of a comparison with `ANY` or `SOME` (`x > ANY
    /// (SELECT …)`): true where it holds for some row. `= ANY` is
    /// `in_subquery`.
    Any,
    /// The right side of a comparison with `ALL` (`x > ALL (SELECT …)`):
    /// true where it holds for every row. `<> ALL` is `not_in_subquery`.
    All,
    /// A function's argument, written without parentheses of its own
    /// (`ARRAY(SELECT …)`): the function takes every row it yields.
    FunctionInput,
}

/// A full-text search predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FullTextSearchExpr {
    pub predicate: FullTextPredicate,
    /// The columns searched; empty with `all_columns`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<Expr>,
    /// `*`: every full-text indexed column of the table.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_columns: bool,
    /// The search condition (`CONTAINS`) or text (`FREETEXT`).
    pub search: Box<Expr>,
    /// `LANGUAGE term`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<Box<Expr>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FullTextPredicate {
    /// `CONTAINS`: words, phrases and prefixes.
    Contains,
    /// `FREETEXT`: text matched by meaning.
    Freetext,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StarExpr {
    pub qualifier: Option<TableRef>,
    pub exclude: Vec<IdentName>,
    pub replace: Vec<StarReplacement>,
    pub rename: Vec<StarRename>,
}

/// A column a star's `REPLACE (<expr> AS <column>)` gives another value;
/// the select item the star yields for it holds the expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StarReplacement {
    pub column: IdentName,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StarRename {
    pub from: IdentName,
    pub to: IdentName,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CollectionExpr {
    pub kind: CollectionKind,
    pub elements: Vec<Expr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "CollectionType"))]
pub enum CollectionKind {
    Array,
    Dict,
    Set,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct OuterColumnRef {
    pub column: ColumnRef,
    /// 1 = parent scope, 2 = grandparent, …
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ParameterRef {
    pub name: Option<IdentName>,
    pub position: Option<u32>,
    pub kind: ParameterKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ParameterType"))]
pub enum ParameterKind {
    /// Bind parameter (`?`, `$1`, `:param`).
    Bind,
    /// PL/pgSQL / Snowflake-scripting variable.
    Variable,
    /// Session variable (e.g. `@var` in MSSQL).
    SessionVar,
    /// Stored-procedure / function argument.
    ProcArg,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct WindowExpr {
    pub function: WindowFunctionName,
    pub args: Vec<Expr>,
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<super::query::OrderByEvent>,
    pub frame: Option<super::query::WindowFrame>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WindowFunctionName {
    RowNumber,
    Rank,
    DenseRank,
    PercentRank,
    CumeDist,
    Ntile,
    Lag,
    Lead,
    FirstValue,
    LastValue,
    NthValue,
    Aggregate(super::query::AggregateFunction),
    Other(IdentName),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FieldAccessExpr {
    pub object: Box<Expr>,
    pub field: IdentName,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct IndexAccessExpr {
    pub collection: Box<Expr>,
    pub index: Box<Expr>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SliceAccessExpr {
    pub collection: Box<Expr>,
    /// The first position of the slice; absent where none is written
    /// (`arr[:n]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower: Option<Box<Expr>>,
    /// The last position of the slice; absent where none is written
    /// (`arr[n:]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper: Option<Box<Expr>>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct OpaqueExpr {
    pub reason: OpaqueExprReason,
    /// Display only; never participates in predicate matching.
    pub rendered: String,
    /// Where the source writes the expression `rendered` is the text of.
    #[serde(skip, default = "super::identity::TextOrigin::printed")]
    pub(crate) origin: super::identity::TextOrigin,
}

impl Serialize for OpaqueExpr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = serializer.serialize_struct("OpaqueExpr", 2)?;
        out.serialize_field("reason", &self.reason)?;
        match self.origin.printed_text(&self.rendered) {
            Some(printed) => out.serialize_field("rendered", &printed)?,
            None => out.serialize_field("rendered", &self.rendered)?,
        }
        out.end()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OpaqueExprReason {
    DialectSpecificFunction,
    UnparsedFragment,
    UnresolvedReference,
    /// dbt `{{ ... }}` template in expression position.
    JinjaTemplate,
    /// PL/pgSQL variable, snowscripting variable, etc.
    ProceduralReference,
    /// Predicate predicate-of-the-predicate; rare.
    NestedOpaque,
}

pub use super::identity::ScopeIdentity as ExprScopeIdentity;

/// A literal as it serializes: each secret it holds masked where a report
/// prints it ([`LiteralValue::printed`]).
/// The fields [`Expr::Literal`] serializes ([`serialize_literal`]).
#[cfg(feature = "schema")]
#[derive(JsonSchema)]
// Only its schema is used: a literal is serialized by `serialize_literal`.
#[allow(dead_code)]
struct LiteralFields {
    literal: LiteralValue,
}

fn serialize_literal<S: serde::Serializer>(
    literal: &LiteralValue,
    origin: &super::identity::TextOrigin,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct;
    let mut out = serializer.serialize_struct("Literal", 1)?;
    match literal.printed(&|text| origin.printed_text(text)) {
        Some(printed) => out.serialize_field("literal", &printed)?,
        None => out.serialize_field("literal", literal)?,
    }
    out.end()
}
