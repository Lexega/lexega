// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR scalar expressions.
//!
//! `ScalarExpr` is **not** the AST expression type. Lowering rewrites AST
//! expressions to this smaller, normalized tree:
//!
//! - Names are resolved to [`ColumnId`]s.
//! - Correlated references are explicit [`ScalarExpr::OuterRef`] nodes — not
//!   just plain column references — so nested-plan analyses see correlation
//!   without a second pass.
//! - Variant semi-structured paths (`payload:a.b::INT`) become a dedicated
//!   [`ScalarExpr::FieldAccess`] rather than a chain of function calls.
//! - Subqueries appearing in scalar position carry their own lowered
//!   [`RelPlan`] plus an explicit correlation set.
//!
//! # CLOSED ENUM
//!
//! `ScalarExpr`, `Lit`, `Quantifier`, `QuantifiedRhs`, `FieldStep`,
//! `UnaryOpKind`, `ComparisonOp`, `BinOpKind`, `LikeKind` and
//! `OpaqueScalarReason` are **closed** (see `plan.rs` for the full rule).
//! Exhaustive matches in `schema.rs`, `visitor.rs`, `pretty.rs`, and
//! `outer_refs.rs` make drift a compile error, not a silent regression.
//!
//! `UnaryOpKind`, `ComparisonOp`, and `BinOpKind` type the `op` fields
//! on `UnaryOp` / `QuantifiedCmp` / `BinOp`. The typed taxonomies bind
//! every consumer to a closed-enum match; the IR-side `String → typed`
//! conversion happens once at lowering and never again. Downstream
//! analyses must not stringify and re-parse the operator.

use super::column::ColumnId;
use super::plan::{RelPlan, WindowCall};
use crate::facts::expr::CastKind;
use crate::facts::literal::{DataType, IntervalValue};
use crate::lexer::Span;
use std::borrow::Cow;

/// Identifies a query scope for correlation.
///
/// Assigned during lowering: every `RelPlan` that introduces a new name
/// scope (a subquery, a CTE body, a lateral join right side) gets one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeId(pub u32);

/// A type an expression writes. Two are the same type by `repr` and `params`,
/// however each is written.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(from = "StoredType")]
pub struct SqlType {
    /// The type's name, uppercased.
    pub repr: String,
    /// The length, precision and scale written after the name, as
    /// `(10,2)` without spaces; empty where none is written or `repr`
    /// already holds them.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub params: String,
    /// The type by its parts, as facts give it.
    #[serde(skip_serializing)]
    pub data_type: Box<DataType>,
}

/// What a serialized [`SqlType`] holds: what tells it from another.
#[derive(serde::Deserialize)]
struct StoredType {
    repr: String,
    #[serde(default)]
    params: String,
}

impl From<StoredType> for SqlType {
    fn from(stored: StoredType) -> Self {
        Self {
            params: stored.params,
            ..Self::named(&stored.repr)
        }
    }
}

impl SqlType {
    /// The type named `name`, which no text of the statement writes as one.
    pub fn named(name: &str) -> Self {
        Self {
            repr: name.to_ascii_uppercase(),
            params: String::new(),
            data_type: Box::new(crate::facts::extract::classify_catalog_data_type(name)),
        }
    }

    fn compared(&self) -> (&str, &str) {
        (&self.repr, &self.params)
    }
}

impl PartialEq for SqlType {
    fn eq(&self, other: &Self) -> bool {
        self.compared() == other.compared()
    }
}

impl Eq for SqlType {}

impl std::hash::Hash for SqlType {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.compared().hash(state);
    }
}

/// IR-level scalar expression. Smaller surface than `AstExpr`:
/// names are resolved, aliases inlined, variant-path access is dedicated.
#[derive(Debug, Clone)]
pub enum ScalarExpr {
    /// Reference to a [`ColumnId`] in the current scope.
    Column { column: ColumnId, span: Span },

    /// Reference to a column from an enclosing scope (correlation).
    OuterRef {
        scope: ScopeId,
        column: ColumnId,
        span: Span,
    },

    /// Literal constant.
    Lit { value: Lit, span: Span },

    /// Binary operator, typed via the closed [`BinOpKind`].
    /// The `String → typed` conversion happens once at lowering;
    /// consumers match the taxonomy and never restringify. Pattern-match
    /// operators (`LIKE` / `ILIKE` / `RLIKE` / `SIMILAR TO`) are NOT
    /// here — they are the dedicated [`ScalarExpr::Like`] variant.
    BinOp {
        op: BinOpKind,
        left: Box<ScalarExpr>,
        right: Box<ScalarExpr>,
        span: Span,
    },

    /// N-ary `AND` / `OR` run, mirroring `AstExpr::LogicalChain`.
    /// The parser already flattens long same-operator
    /// chains; keeping them flat here is what bounds walk depth at
    /// `O(1)` instead of `O(operands)`.
    ///
    /// Consumers must treat this as the N-way generalisation of
    /// [`ScalarExpr::BinOp`] with [`BinOpKind::And`] / [`BinOpKind::Or`]
    /// — short chains still lower to `BinOp`, so both spellings of the
    /// same connective reach every walk. `operands` is in source order
    /// and never shorter than 2.
    LogicalChain {
        op: LogicalOp,
        operands: Vec<ScalarExpr>,
        span: Span,
    },

    /// A run of three or more operands joined by left-associative
    /// operators of one precedence level, mirroring
    /// `AstExpr::OperatorChain`: `a + b - c`, `x || y || z`. It means the
    /// left fold `((a op1 b) op2 c) …`: `operators[i]` joins the fold of
    /// `operands[..=i]` with `operands[i + 1]`, and
    /// `operators.len() == operands.len() - 1`.
    ///
    /// Two operands are a [`ScalarExpr::BinOp`], so both spellings reach
    /// every consumer. A consumer that reads what the operators do reads
    /// the fold through `ScalarExpr::fold_chain`.
    OperatorChain {
        operands: Vec<ScalarExpr>,
        operators: Vec<BinOpKind>,
        span: Span,
    },

    /// Unary operator. `op` is a closed-enum classification of the
    /// surface-level operator that the parser produced; see
    /// [`UnaryOpKind`] for the variant set. Typed so consumers
    /// pattern-match the taxonomy instead of
    /// `op.eq_ignore_ascii_case("…")`.
    UnaryOp {
        op: UnaryOpKind,
        arg: Box<ScalarExpr>,
        span: Span,
    },

    /// Function call with resolved function identity.
    ///
    /// The argument list is split:
    /// - `args` — positional arguments, in source order.
    /// - `named_args` — named (`x => 1`) or dialect-aliased
    ///   (`@x AS style`) arguments. Both spellings normalize into the
    ///   same [`IdentKey`](crate::context::node_metadata::IdentKey)-keyed list here; the name is part of the
    ///   call's identity for overload resolution.
    ///
    /// Lambda arguments (`x -> x + 1`) are not a separate slot: they
    /// ride in `args` as [`ScalarExpr::Lambda`] values.
    ///
    /// An argument that is no value (a type, a date or time part, a
    /// keyword) reads no column and is in `non_values`, not `args`.
    FuncCall {
        func: super::plan::ResolvedFunc,
        args: Vec<ScalarExpr>,
        named_args: Vec<(crate::context::node_metadata::IdentKey, ScalarExpr)>,
        distinct: bool,
        /// The arguments that are no values, by their written position.
        non_values: Vec<NonValueArg>,
        span: Span,
    },

    /// A row of values: `(a, b)` or `ROW(a, b)`.
    Row {
        elements: Vec<ScalarExpr>,
        /// The row as written, parentheses or `ROW(…)` included.
        span: Span,
    },

    /// `CASE … WHEN … THEN … ELSE … END`. `operand` is `Some` for simple CASE.
    Case {
        operand: Option<Box<ScalarExpr>>,
        branches: Vec<(ScalarExpr, ScalarExpr)>,
        else_: Option<Box<ScalarExpr>>,
        span: Span,
    },

    Cast {
        expr: Box<ScalarExpr>,
        target_type: SqlType,
        kind: CastKind,
        span: Span,
    },

    InList {
        expr: Box<ScalarExpr>,
        list: Vec<ScalarExpr>,
        negated: bool,
        span: Span,
    },

    Between {
        expr: Box<ScalarExpr>,
        low: Box<ScalarExpr>,
        high: Box<ScalarExpr>,
        negated: bool,
        span: Span,
    },

    /// `<expr> [NOT] {LIKE | ILIKE | RLIKE | SIMILAR TO} <pattern>
    /// [ESCAPE <escape>]`. Lifted out of `BinOp` so that —
    /// like [`InList`](Self::InList), [`Between`](Self::Between), and [`Exists`](Self::Exists) — negation is a typed
    /// `negated: bool` rather than a string prefix, and the `ESCAPE`
    /// operand is a first-class field rather than a synthetic wrapper
    /// `BinOp`. Column-flow analyses recurse into `expr`, `pattern`, and
    /// `escape` exactly as they recursed into a `BinOp`'s operands.
    Like {
        kind: LikeKind,
        negated: bool,
        /// `LIKE ANY | SOME | ALL ( … )`: `expr` is compared with each
        /// pattern, `pattern` a `Row` of the patterns written, or, where the
        /// dialect compares with them, an array or a query.
        quantifier: Option<Quantifier>,
        expr: Box<ScalarExpr>,
        pattern: Box<ScalarExpr>,
        escape: Option<Box<ScalarExpr>>,
        span: Span,
    },

    /// `EXISTS (subquery)`. `correlates_with` names the outer columns the
    /// subquery references, so analyses can treat a non-correlated subquery
    /// as a constant-wrt-row expression.
    Exists {
        subquery: Box<RelPlan>,
        correlates_with: Vec<ColumnId>,
        negated: bool,
        span: Span,
    },

    /// Scalar subquery in value position.
    ScalarSubquery {
        subquery: Box<RelPlan>,
        correlates_with: Vec<ColumnId>,
        /// The query is a function's argument written without parentheses
        /// of its own (`ARRAY(SELECT …)`): the function takes every row it
        /// yields, not one value.
        function_input: bool,
        span: Span,
    },

    /// `x = ANY (subquery)`, `x < ALL (list)`, `x [NOT] IN (subquery)`,
    /// etc. The comparison operator is typed via [`ComparisonOp`]
    /// (closed enum). `negated` carries surface-level negation
    /// — `NOT IN (subq)` lowers to `{ op: Eq, quantifier: Any,
    /// negated: true, .. }` directly; the lowerer never wraps in
    /// `UnaryOp(Not, …)` for the canonical NOT-IN shape. This mirrors
    /// the `negated: bool` field on [`InList`](Self::InList), [`Between`](Self::Between), and
    /// [`Exists`](Self::Exists).
    QuantifiedCmp {
        op: ComparisonOp,
        quantifier: Quantifier,
        negated: bool,
        left: Box<ScalarExpr>,
        /// A subquery, a value list or an array.
        right: QuantifiedRhs,
        span: Span,
    },

    /// A row of expressions compared with the rows a subquery yields:
    /// `(a, b) = (SELECT x, y …)`, `(a, b) [NOT] IN (SELECT x, y …)`,
    /// `(a, b) < ALL (SELECT x, y …)`. Element `i` is compared with the
    /// subquery's column at position `i`.
    RowCmp {
        op: ComparisonOp,
        /// `None` where the subquery yields the one row compared; `Some`
        /// where each row it yields is (`IN` is `= ANY`).
        quantifier: Option<Quantifier>,
        /// `NOT IN`, as on [`QuantifiedCmp`](Self::QuantifiedCmp); false
        /// without a quantifier.
        negated: bool,
        left: Vec<ScalarExpr>,
        /// The row as written, parentheses or `ROW(…)` included.
        left_span: Span,
        subquery: Box<RelPlan>,
        correlates_with: Vec<ColumnId>,
        /// The subquery as written: with its parentheses where there is no
        /// quantifier.
        subquery_span: Span,
        span: Span,
    },

    /// Window-function invocation at scalar position. The [`WindowCall`] owns
    /// the partition/order/frame; the scalar expression just references it.
    WindowFn { call: Box<WindowCall>, span: Span },

    /// Semi-structured field access: `payload:a.b[2]::INT`.
    FieldAccess {
        base: Box<ScalarExpr>,
        path: Vec<FieldStep>,
        /// Optional cast attached via `::TYPE`.
        cast: Option<SqlType>,
        span: Span,
    },

    /// Lambda expression: `x -> x + 1`, `(x, i) -> x * i`. Appears in
    /// higher-order function arguments such as Snowflake's
    /// `FILTER(arr, x -> x > 5)` or BigQuery's `ARRAY_TRANSFORM`. The
    /// lambda binds its `params` to fresh [`ColumnId`]s visible only
    /// inside `body`; outside the body those ids are out of scope.
    Lambda {
        /// Parameters in source order. Each parameter is bound to a
        /// fresh [`ColumnId`] by the lowerer and `body` is lowered
        /// with that binding in scope. A single-parameter lambda has
        /// `params.len() == 1`.
        params: Vec<LambdaParam>,
        body: Box<ScalarExpr>,
        /// Full span from the first parameter to the end of the body.
        span: Span,
    },

    /// Reference to an input column qualified by a MATCH_RECOGNIZE
    /// pattern variable. Only legal inside the MEASURES / DEFINE
    /// expressions of a single `RelPlan::MatchRecognize` node;
    /// `symbol` indexes that node's `SymbolTable`.
    ///
    /// For column-flow analyses (lineage, nullability, taint,
    /// constraints, expression-fact projection) treat this exactly
    /// like [`ScalarExpr::Column { column }`] — the symbol is
    /// metadata that pattern-aware analyses may consult, not a
    /// data-flow modifier.
    PatternVarRef {
        symbol: super::plan::SymbolId,
        column: ColumnId,
        span: Span,
    },

    /// An expression not lowered to structure, kept as its span, with why.
    Opaque {
        span: Span,
        reason: OpaqueScalarReason,
    },
}

/// Why an expression is a [`ScalarExpr::Opaque`].
#[derive(Debug, Clone)]
pub enum OpaqueScalarReason {
    /// Text the parser could not read (its recovery node).
    ParseError,
    /// A call argument the parser keeps unparsed.
    UnparsedArgument,
    /// A `GROUP BY` position not resolved to a select item.
    GroupByPosition,
    /// `*` or `t.*` where a value goes.
    StarInScalarPosition,
    /// `ANY` / `ALL` after an operator that compares nothing.
    QuantifierWithoutComparison,
    /// A stand-in for an expression a reader does not carry.
    NotCarried,
    /// A graph path of any length (`SHORTEST_PATH`, `LAST_NODE(a) =
    /// LAST_NODE(b)`): one node reaches another.
    GraphPath,
    /// A name written with `IDENTIFIER(…)` read as a value, a part of
    /// which gives text not known at the statement.
    NameAtRunTime,
    /// The condition of `WHERE CURRENT OF cursor`: the row the cursor is
    /// on.
    CursorPosition,
    /// Permissive lowering of an expression that failed, its error kept.
    Lowering(super::lower::LowerErrorKind),
}

impl OpaqueScalarReason {
    /// The reason as text, for fingerprints and display.
    pub fn tag(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow;
        match self {
            OpaqueScalarReason::ParseError => Cow::Borrowed("parse_error_expr"),
            OpaqueScalarReason::UnparsedArgument => Cow::Borrowed("unparsed_argument"),
            OpaqueScalarReason::GroupByPosition => Cow::Borrowed("group_by_position_unresolved"),
            OpaqueScalarReason::StarInScalarPosition => Cow::Borrowed("star_in_scalar_position"),
            OpaqueScalarReason::QuantifierWithoutComparison => {
                Cow::Borrowed("ANY/ALL after no comparison operator")
            }
            OpaqueScalarReason::NotCarried => Cow::Borrowed("derived-facts-sourced"),
            OpaqueScalarReason::GraphPath => Cow::Borrowed("graph_path"),
            OpaqueScalarReason::NameAtRunTime => Cow::Borrowed("name_at_run_time"),
            OpaqueScalarReason::CursorPosition => Cow::Borrowed("cursor_position"),
            OpaqueScalarReason::Lowering(kind) => Cow::Owned(kind.label()),
        }
    }

    /// Whether the expression is text the parser did not read.
    pub fn is_unparsed(&self) -> bool {
        match self {
            OpaqueScalarReason::ParseError | OpaqueScalarReason::UnparsedArgument => true,
            OpaqueScalarReason::Lowering(kind) => match kind {
                super::lower::LowerErrorKind::ParseUpstream => true,
                super::lower::LowerErrorKind::Opaque(_)
                | super::lower::LowerErrorKind::InvalidInput(_) => false,
            },
            OpaqueScalarReason::GroupByPosition
            | OpaqueScalarReason::StarInScalarPosition
            | OpaqueScalarReason::QuantifierWithoutComparison
            | OpaqueScalarReason::NotCarried
            | OpaqueScalarReason::GraphPath
            | OpaqueScalarReason::NameAtRunTime
            | OpaqueScalarReason::CursorPosition => false,
        }
    }
}

/// One parameter of a [`ScalarExpr::Lambda`]. Carries the source-level
/// identifier (for diagnostics) and the fresh [`ColumnId`] the body
/// may reference.
#[derive(Debug, Clone)]
pub struct LambdaParam {
    pub name: crate::context::node_metadata::IdentKey,
    pub id: ColumnId,
    pub span: Span,
}

/// An argument of a [`ScalarExpr::FuncCall`] that is no value: the `INT`
/// of `CONVERT(INT, x)`, the `day` of `DATEADD(day, 1, d)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct NonValueArg {
    /// Its position among the call's written arguments.
    pub position: usize,
    pub value: NonValue,
}

/// What a [`NonValueArg`] is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum NonValue {
    Type(SqlType),
    Unit(crate::ast::DatePart),
    Keyword(crate::ast::ArgKeyword),
    /// A name that is no column: the `utf8mb4` of MySQL's
    /// `CONVERT(s USING utf8mb4)`.
    Name(crate::context::node_metadata::IdentKey),
    /// A stage a file function is passed (Snowflake
    /// `GET_PRESIGNED_URL(@s/a, 'x.pdf')`), and the path within it.
    Stage {
        /// The stage, or the table whose own stage it is.
        stage: crate::context::node_metadata::TableRef,
        owner: crate::ast::StageOwner,
        path: Option<String>,
    },
}

/// Quantifier on a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantifier {
    Any, // or SOME
    All,
}

/// Right-hand side of a quantified comparison.
#[derive(Debug, Clone)]
pub enum QuantifiedRhs {
    Subquery(Box<RelPlan>, Vec<ColumnId>),
    List(Vec<ScalarExpr>),
    /// An array, compared element by element. Which elements it holds is
    /// not known, nor whether it holds any.
    Array(Box<ScalarExpr>),
}

/// Typed classification of `ScalarExpr::UnaryOp.op`. Closed;
/// every variant the lowerer emits has a dedicated kind.
///
/// Variants enumerate the COMPLETE set emitted by `src/ir/lower/`:
///
/// - `Not` — `BinaryOperator::Not` produced by the parser (prefix `NOT`).
/// - `Neg` / `Plus` — unary arithmetic.
/// - `IsNull` / `IsNotNull` — `IS [NOT] NULL` postfix.
/// - `AtLocal` — Snowflake / T-SQL `AT LOCAL` on timestamps.
/// - `Collate` — `x COLLATE 'collation_name'`.
/// - `Prior` — Oracle hierarchical `CONNECT BY PRIOR`.
/// - `Spread` — Snowflake `**` spread operator.
/// - `BitwiseNot` — prefix `~`.
/// - `SquareRoot` / `AbsoluteValue` — PostgreSQL's prefix `|/` and `@`.
/// - `Is` / `IsNot` — `IS [NOT] TRUE`, `FALSE`, `JSON …`, `… NORMALIZED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnaryOpKind {
    Not,
    Neg,
    Plus,
    IsNull,
    IsNotNull,
    AtLocal,
    Collate,
    Prior,
    Spread,
    BitwiseNot,
    SquareRoot,
    AbsoluteValue,
    Is(IsPredicate),
    IsNot(IsPredicate),
    /// A prefix operator with no variant of its own, by its name (`!!`,
    /// `||/`): what it does is not known.
    Other(crate::ast::OperatorName),
}

/// When the value an operator gives is NULL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NullResult {
    /// Never, whatever its operands are.
    Never,
    /// Only where an operand is, or where the operation has no value for
    /// operands that are not (a zero divisor, an absent key).
    WithAnOperand,
    /// Not known.
    NotKnown,
}

impl UnaryOpKind {
    /// Whether the operator gives a value that is not NULL of a NULL.
    pub fn absorbs_null(self) -> bool {
        self.null_result() == NullResult::Never
    }

    pub fn null_result(self) -> NullResult {
        match self {
            Self::IsNull | Self::IsNotNull => NullResult::Never,
            Self::Is(predicate) | Self::IsNot(predicate) => match predicate {
                IsPredicate::True | IsPredicate::False => NullResult::Never,
                IsPredicate::JsonValue
                | IsPredicate::JsonArray
                | IsPredicate::JsonObject
                | IsPredicate::JsonScalar
                | IsPredicate::NfcNormalized
                | IsPredicate::NfdNormalized
                | IsPredicate::NfkcNormalized
                | IsPredicate::NfkdNormalized => NullResult::WithAnOperand,
            },
            Self::Not
            | Self::Neg
            | Self::Plus
            | Self::AtLocal
            | Self::Collate
            | Self::Prior
            | Self::Spread
            | Self::BitwiseNot
            | Self::SquareRoot
            | Self::AbsoluteValue => NullResult::WithAnOperand,
            Self::Other(_) => NullResult::NotKnown,
        }
    }

    /// Surface-level SQL spelling — round-trip for
    /// [`crate::context::node_metadata::PredicateFact::operator`]
    /// string output and for [`crate::ir::pretty`] display.
    /// Closed-enum exhaustive; adding a variant fails compilation here.
    pub fn as_sql_str(self) -> Cow<'static, str> {
        let text = match self {
            Self::Not => "NOT",
            Self::Neg => "-",
            Self::Plus => "+",
            Self::IsNull => "IS NULL",
            Self::IsNotNull => "IS NOT NULL",
            Self::AtLocal => "AT LOCAL",
            Self::Collate => "COLLATE",
            Self::Prior => "PRIOR",
            Self::Spread => "**",
            Self::BitwiseNot => "~",
            Self::SquareRoot => "|/",
            Self::AbsoluteValue => "@",
            Self::Is(predicate) => predicate.as_is_sql_str(),
            Self::IsNot(predicate) => predicate.as_is_not_sql_str(),
            Self::Other(name) => return name.to_string().into(),
        };
        text.into()
    }
}

/// What a [`UnaryOpKind::Is`] or [`UnaryOpKind::IsNot`] tests. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsPredicate {
    True,
    False,
    /// `IS JSON`, `IS JSON VALUE`.
    JsonValue,
    JsonArray,
    JsonObject,
    JsonScalar,
    /// `IS NORMALIZED`, `IS NFC NORMALIZED`.
    NfcNormalized,
    NfdNormalized,
    NfkcNormalized,
    NfkdNormalized,
}

impl IsPredicate {
    /// `IS <predicate>`.
    fn as_is_sql_str(self) -> &'static str {
        match self {
            Self::True => "IS TRUE",
            Self::False => "IS FALSE",
            Self::JsonValue => "IS JSON",
            Self::JsonArray => "IS JSON ARRAY",
            Self::JsonObject => "IS JSON OBJECT",
            Self::JsonScalar => "IS JSON SCALAR",
            Self::NfcNormalized => "IS NFC NORMALIZED",
            Self::NfdNormalized => "IS NFD NORMALIZED",
            Self::NfkcNormalized => "IS NFKC NORMALIZED",
            Self::NfkdNormalized => "IS NFKD NORMALIZED",
        }
    }

    /// `IS NOT <predicate>`.
    fn as_is_not_sql_str(self) -> &'static str {
        match self {
            Self::True => "IS NOT TRUE",
            Self::False => "IS NOT FALSE",
            Self::JsonValue => "IS NOT JSON",
            Self::JsonArray => "IS NOT JSON ARRAY",
            Self::JsonObject => "IS NOT JSON OBJECT",
            Self::JsonScalar => "IS NOT JSON SCALAR",
            Self::NfcNormalized => "IS NOT NFC NORMALIZED",
            Self::NfdNormalized => "IS NOT NFD NORMALIZED",
            Self::NfkcNormalized => "IS NOT NFKC NORMALIZED",
            Self::NfkdNormalized => "IS NOT NFKD NORMALIZED",
        }
    }
}

impl std::fmt::Display for UnaryOpKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_sql_str())
    }
}

/// Connective of a [`ScalarExpr::LogicalChain`]. Closed — a chain node
/// admits exactly the two associative boolean connectives, so this is
/// deliberately narrower than [`BinOpKind`] rather than a reuse of its
/// `And` / `Or` variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogicalOp {
    And,
    Or,
}

impl LogicalOp {
    /// Surface-level SQL spelling. Closed-enum exhaustive.
    pub fn as_sql_str(self) -> &'static str {
        match self {
            Self::And => "AND",
            Self::Or => "OR",
        }
    }

    /// The truth the connective gives two operands, `None` being NULL: `AND`
    /// is false and `OR` true where either is, whatever the other.
    pub fn of(self, left: Option<bool>, right: Option<bool>) -> Option<bool> {
        let deciding = match self {
            Self::And => false,
            Self::Or => true,
        };
        if left == Some(deciding) || right == Some(deciding) {
            Some(deciding)
        } else {
            left.and(right)
        }
    }

    /// The two-operand [`BinOpKind`] spelling of the same connective.
    /// Lets a consumer route a chain through logic already keyed on
    /// `BinOpKind` without restating the taxonomy.
    pub fn as_bin_op(self) -> BinOpKind {
        match self {
            Self::And => BinOpKind::And,
            Self::Or => BinOpKind::Or,
        }
    }
}

impl std::fmt::Display for LogicalOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_sql_str())
    }
}

/// Typed classification of `ScalarExpr::QuantifiedCmp.op`. Closed —
/// covers the six comparison operators a SQL quantified
/// comparison can syntactically take (`x = ANY (...)`,
/// `x <> ALL (...)`, etc.). Arithmetic / logical / pattern operators
/// are NOT representable here because they're never valid as the
/// comparison head of a quantified subquery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComparisonOp {
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
}

impl ComparisonOp {
    /// Surface-level SQL spelling. Closed-enum exhaustive.
    pub fn as_sql_str(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::NotEq => "<>",
            Self::Lt => "<",
            Self::LtEq => "<=",
            Self::Gt => ">",
            Self::GtEq => ">=",
        }
    }

    /// The comparison `NOT (a op b)` is: `=` and `<>`, `<` and `>=`,
    /// `<=` and `>`. Each holds where the other is false and both are
    /// NULL where either operand is.
    pub fn negated(self) -> Self {
        match self {
            Self::Eq => Self::NotEq,
            Self::NotEq => Self::Eq,
            Self::Lt => Self::GtEq,
            Self::LtEq => Self::Gt,
            Self::Gt => Self::LtEq,
            Self::GtEq => Self::Lt,
        }
    }

    /// The comparison `b op a` is, for `a op b`.
    pub fn swapped(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::NotEq => Self::NotEq,
            Self::Lt => Self::Gt,
            Self::LtEq => Self::GtEq,
            Self::Gt => Self::Lt,
            Self::GtEq => Self::LtEq,
        }
    }
}

impl std::fmt::Display for ComparisonOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_sql_str())
    }
}

/// Typed classification of `ScalarExpr::BinOp.op`. Closed; the
/// `String → typed` conversion happens once at lowering.
///
/// Comparison operators nest the existing closed [`ComparisonOp`] via
/// [`BinOpKind::Cmp`] so the taxonomy is shared with
/// [`ScalarExpr::QuantifiedCmp`]. Pattern-match operators
/// (`LIKE`/`ILIKE`/`RLIKE`/`SIMILAR TO`) are NOT representable here —
/// they lower to the dedicated [`ScalarExpr::Like`] variant. The
/// prefix-`NOT` operator is not here either; it lowers to
/// [`UnaryOpKind::Not`] or a negated [`ScalarExpr::QuantifiedCmp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOpKind {
    // Arithmetic
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    // Integer division (MySQL and Spark `DIV`): the quotient without its fraction
    IntDiv,
    // Comparison (shares the closed taxonomy with QuantifiedCmp)
    Cmp(ComparisonOp),
    // Null-safe comparison
    IsDistinctFrom,
    IsNotDistinctFrom,
    // Logical connectives
    And,
    Or,
    // Exclusive OR (MySQL `XOR`): NULL where an operand is
    Xor,
    // String concatenation vs MySQL logical-or spelling (both `||`)
    Concat,
    LogicalOr,
    // `expr AT TIME ZONE zone`
    AtTimeZone,
    // PostgreSQL geometric
    Distance,
    // PostgreSQL array
    ArrayContains,
    ArrayContainedBy,
    ArrayOverlap,
    // PostgreSQL JSON
    JsonField,
    JsonFieldText,
    JsonPath,
    JsonPathText,
    JsonContains,
    JsonExists,
    // PostgreSQL regex operators
    RegexMatch,
    RegexMatchI,
    RegexNotMatch,
    RegexNotMatchI,
    // Bitwise
    Shl,
    Shr,
    BitXor,
    BitXorPg,
    BitAnd,
    BitOr,
    // PostgreSQL `^`
    Exponent,
    // PostgreSQL `@@`: a text-search vector matches a query, or a JSON path
    // predicate holds
    QueryMatch,
    // PostgreSQL `?|` / `?&`: any / all of the keys are top-level keys
    JsonExistsAny,
    JsonExistsAll,
    // PostgreSQL `^@`: the string starts with the other
    StartsWith,
    // `(s1, e1) OVERLAPS (s2, e2)`: two periods overlap
    Overlaps,
    // MySQL `a SOUNDS LIKE b`: `SOUNDEX(a) = SOUNDEX(b)`
    SoundsLike,
    // MySQL `a MEMBER OF (b)`: the value is an element of the JSON array
    MemberOf,
    // PostgreSQL `#-`: the document without what is at the path
    JsonDeletePath,
    // An operator with no variant of its own, by its name (PostgreSQL's
    // `<<=`, `-|-`, one an extension defines): what it does is not known
    Other(crate::ast::OperatorName),
}

/// What a [`BinOpKind`] does with its operands in a condition. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorReading {
    /// It joins two conditions.
    Connective(LogicalOp),
    /// True where exactly one of two conditions is.
    Xor,
    /// It compares two values: NULL where either is.
    Comparison(ComparisonOp),
    /// It compares two values, NULL equal to NULL: never NULL.
    NullSafe { equal: bool },
    /// A test of another kind, NULL where an operand is.
    StrictTest,
    /// A test that may hold with a NULL operand.
    OtherTest,
    /// It computes a value that is no condition.
    Value,
}

impl BinOpKind {
    /// Whether the operands may change places in every reading: `a = b` is
    /// `b = a`. `+` is none: T-SQL reads it as string concatenation too.
    pub fn takes_either_order(self) -> bool {
        match self {
            Self::Cmp(op) => match op {
                ComparisonOp::Eq | ComparisonOp::NotEq => true,
                ComparisonOp::Lt | ComparisonOp::LtEq | ComparisonOp::Gt | ComparisonOp::GtEq => {
                    false
                }
            },
            Self::Mul
            | Self::IsDistinctFrom
            | Self::IsNotDistinctFrom
            | Self::And
            | Self::Or
            | Self::LogicalOr
            | Self::Xor
            | Self::BitAnd
            | Self::BitOr
            | Self::BitXor
            | Self::BitXorPg
            | Self::Distance
            | Self::ArrayOverlap
            | Self::Overlaps
            | Self::SoundsLike
            | Self::QueryMatch => true,
            Self::Add
            | Self::Sub
            | Self::Div
            | Self::Mod
            | Self::IntDiv
            | Self::Concat
            | Self::AtTimeZone
            | Self::ArrayContains
            | Self::ArrayContainedBy
            | Self::JsonField
            | Self::JsonFieldText
            | Self::JsonPath
            | Self::JsonPathText
            | Self::JsonContains
            | Self::JsonExists
            | Self::RegexMatch
            | Self::RegexMatchI
            | Self::RegexNotMatch
            | Self::RegexNotMatchI
            | Self::Shl
            | Self::Shr
            | Self::Exponent
            | Self::JsonExistsAny
            | Self::JsonExistsAll
            | Self::StartsWith
            | Self::MemberOf
            | Self::JsonDeletePath
            | Self::Other(_) => false,
        }
    }

    /// What the operator does with its operands in a condition.
    pub fn reading(self) -> OperatorReading {
        match self {
            Self::And => OperatorReading::Connective(LogicalOp::And),
            Self::Or | Self::LogicalOr => OperatorReading::Connective(LogicalOp::Or),
            Self::Xor => OperatorReading::Xor,
            Self::Cmp(op) => OperatorReading::Comparison(op),
            Self::IsNotDistinctFrom => OperatorReading::NullSafe { equal: true },
            Self::IsDistinctFrom => OperatorReading::NullSafe { equal: false },
            Self::RegexMatch
            | Self::RegexMatchI
            | Self::RegexNotMatch
            | Self::RegexNotMatchI
            | Self::StartsWith
            | Self::SoundsLike
            | Self::ArrayContains
            | Self::ArrayContainedBy
            | Self::ArrayOverlap
            | Self::JsonContains
            | Self::JsonExists
            | Self::JsonExistsAny
            | Self::JsonExistsAll
            | Self::QueryMatch
            | Self::MemberOf => OperatorReading::StrictTest,
            // A period with one NULL end can overlap another; what an
            // operator known by its name alone does is not known.
            Self::Overlaps | Self::Other(_) => OperatorReading::OtherTest,
            Self::Add
            | Self::Sub
            | Self::Mul
            | Self::Div
            | Self::Mod
            | Self::IntDiv
            | Self::Concat
            | Self::AtTimeZone
            | Self::Distance
            | Self::JsonField
            | Self::JsonFieldText
            | Self::JsonPath
            | Self::JsonPathText
            | Self::Shl
            | Self::Shr
            | Self::BitXor
            | Self::BitXorPg
            | Self::BitAnd
            | Self::BitOr
            | Self::Exponent
            | Self::JsonDeletePath => OperatorReading::Value,
        }
    }

    /// Whether the operator gives a value that is not NULL of every NULL
    /// operand.
    pub fn absorbs_null(self) -> bool {
        self.null_result() == NullResult::Never
    }

    pub fn null_result(self) -> NullResult {
        if let Self::Other(_) = self {
            return NullResult::NotKnown;
        }
        match self.reading() {
            OperatorReading::NullSafe { .. } => NullResult::Never,
            OperatorReading::Connective(_)
            | OperatorReading::Xor
            | OperatorReading::Comparison(_)
            | OperatorReading::StrictTest
            | OperatorReading::OtherTest
            | OperatorReading::Value => NullResult::WithAnOperand,
        }
    }

    /// The [`LogicalOp`] this operator is, where it is a connective:
    /// `AND` and `&&` are `And`; `OR` and MySQL's `||` are `Or`. The
    /// inverse of [`LogicalOp::as_bin_op`].
    pub fn as_logical_op(self) -> Option<LogicalOp> {
        match self.reading() {
            OperatorReading::Connective(op) => Some(op),
            OperatorReading::Xor
            | OperatorReading::Comparison(_)
            | OperatorReading::NullSafe { .. }
            | OperatorReading::StrictTest
            | OperatorReading::OtherTest
            | OperatorReading::Value => None,
        }
    }

    /// Surface-level SQL spelling. Closed-enum exhaustive; used for the
    /// [`crate::context::node_metadata::PredicateFact::operator`]
    /// round-trip and for [`crate::ir::pretty`] display.
    pub fn as_sql_str(self) -> Cow<'static, str> {
        let text = match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Mod => "%",
            Self::IntDiv => "DIV",
            Self::Cmp(c) => c.as_sql_str(),
            Self::IsDistinctFrom => "IS DISTINCT FROM",
            Self::IsNotDistinctFrom => "IS NOT DISTINCT FROM",
            Self::And => "AND",
            Self::Or => "OR",
            Self::Xor => "XOR",
            Self::Concat => "||",
            Self::LogicalOr => "||",
            Self::AtTimeZone => "AT TIME ZONE",
            Self::Distance => "<->",
            Self::ArrayContains => "@>",
            Self::ArrayContainedBy => "<@",
            Self::ArrayOverlap => "&&",
            Self::JsonField => "->",
            Self::JsonFieldText => "->>",
            Self::JsonPath => "#>",
            Self::JsonPathText => "#>>",
            Self::JsonContains => "@?",
            Self::JsonExists => "??",
            Self::RegexMatch => "~",
            Self::RegexMatchI => "~*",
            Self::RegexNotMatch => "!~",
            Self::RegexNotMatchI => "!~*",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::BitXor => "^",
            Self::BitXorPg => "#",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::Exponent => "^",
            Self::QueryMatch => "@@",
            Self::JsonExistsAny => "?|",
            Self::JsonExistsAll => "?&",
            Self::StartsWith => "^@",
            Self::Overlaps => "OVERLAPS",
            Self::SoundsLike => "SOUNDS LIKE",
            Self::MemberOf => "MEMBER OF",
            Self::JsonDeletePath => "#-",
            Self::Other(name) => return name.to_string().into(),
        };
        text.into()
    }
}

impl std::fmt::Display for BinOpKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_sql_str())
    }
}

/// Pattern-match operator carried by [`ScalarExpr::Like`]. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LikeKind {
    Like,
    ILike,
    RLike,
    SimilarTo,
}

impl LikeKind {
    /// Surface-level SQL spelling of the match keyword (without any
    /// leading `NOT`, which is carried by `ScalarExpr::Like.negated`).
    pub fn as_sql_str(self) -> &'static str {
        match self {
            Self::Like => "LIKE",
            Self::ILike => "ILIKE",
            Self::RLike => "RLIKE",
            Self::SimilarTo => "SIMILAR TO",
        }
    }

    /// Map a source keyword (already trimmed and uppercased at the
    /// lowering boundary) to a typed kind. The parser only produces
    /// `LIKE` / `ILIKE` / `RLIKE` / `REGEXP` for `AstExpr::Like`;
    /// `REGEXP` is `RLIKE`, anything else is the standard `LIKE`.
    pub fn from_keyword(kw: &str) -> Self {
        match kw {
            "ILIKE" | "~~*" | "!~~*" => Self::ILike,
            "RLIKE" | "REGEXP" => Self::RLike,
            "SIMILAR TO" => Self::SimilarTo,
            _ => Self::Like,
        }
    }
}

impl std::fmt::Display for LikeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_sql_str())
    }
}

/// One step in a semi-structured path.
///
/// `FieldStep` is the **source-faithful** representation kept on
/// [`ScalarExpr::FieldAccess`]. The formatter, pretty-printer, and
/// [`crate::ir::expression_fact::ExpressionFact`](crate::context::node_metadata::ExpressionFact) accessor string
/// consume this directly. Identifier-keyed analysis maps consume
/// [`FieldPath`] (a derived projection) instead.
#[derive(Debug, Clone)]
pub enum FieldStep {
    /// `payload:foo` — dot/colon field lookup. Name kept as written (quoting
    /// distinguishes case-sensitivity per Snowflake rules).
    Field(String),
    /// `payload[2]` — array index.
    Index(i64),
    /// `payload[expr]` — array index via expression.
    IndexExpr(Box<ScalarExpr>),
    /// `a[lower:upper]` — an array slice, either bound optional: an array
    /// of the base's elements in that range, not an element.
    Slice {
        lower: Option<Box<ScalarExpr>>,
        upper: Option<Box<ScalarExpr>>,
    },
}

/// One segment of a [`FieldPath`].
///
/// Closed enum.
///
/// Distinguished from [`FieldStep`]:
/// - `FieldStep` is source-faithful (raw quoted string, full
///   sub-expression for dynamic indexes); preserves bytes for the
///   formatter and pretty-printer.
/// - `FieldPathSegment` is the *projection* used as a map key by
///   the four IR analyses (lineage, taint, constraints,
///   nullability). Field names normalize through [`IdentKey`](crate::context::node_metadata::IdentKey) so
///   case folding is consistent with every other identifier-keyed
///   map; dynamic indexes collapse to a single [`Self::Dynamic`]
///   token.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldPathSegment {
    /// Static field selector, identifier-key normalized.
    Field(crate::context::node_metadata::IdentKey),
    /// Static array index.
    Index(i64),
    /// Dynamic index (`payload[idx_expr]`) — analyses treat path
    /// lookup at or beyond a `Dynamic` segment as the conservative
    /// whole-prefix fact.
    Dynamic,
}

/// Path projection over [`ScalarExpr::FieldAccess`].
///
/// `FieldPath::empty()` represents the whole base column —
/// `ColumnId`-keyed analysis facts are equivalent to
/// `(ColumnId, FieldPath::empty())` entries. Non-empty paths describe
/// sub-structure facts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FieldPath(Vec<FieldPathSegment>);

impl FieldPath {
    /// The empty path. Equivalent to "the whole base column".
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// Project a sequence of source-faithful [`FieldStep`]s into a
    /// path key. Dynamic-index segments collapse to
    /// [`FieldPathSegment::Dynamic`]; everything past a `Dynamic`
    /// segment is still recorded so the path length is preserved
    /// for prefix comparisons (e.g. `payload[expr]:"id"` keeps
    /// the `:"id"` tail).
    pub fn from_field_steps(steps: &[FieldStep]) -> Self {
        let mut out = Vec::with_capacity(steps.len());
        for step in steps {
            out.push(match step {
                FieldStep::Field(name) => {
                    FieldPathSegment::Field(crate::context::node_metadata::IdentKey::new_as(
                        name,
                        crate::dialect::NameKind::Element,
                    ))
                }
                FieldStep::Index(i) => FieldPathSegment::Index(*i),
                FieldStep::IndexExpr(_) | FieldStep::Slice { .. } => FieldPathSegment::Dynamic,
            });
        }
        Self(out)
    }

    /// True iff the path has no segments.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of segments.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Read-only view of segments.
    pub fn segments(&self) -> &[FieldPathSegment] {
        &self.0
    }

    /// Take the first `n` segments as a fresh path. Saturates at
    /// [`FieldPath::len`] (i.e. `prefix(len()) == self.clone()`,
    /// `prefix(0) == empty()`). Used by analyses that emit one
    /// fact per ancestor of a path-keyed assertion (e.g.
    /// `IS NOT NULL` on `payload:"a":"b"` implies the same on
    /// `payload`, `payload:"a"`, and `payload:"a":"b"`).
    pub fn prefix(&self, n: usize) -> Self {
        let take = n.min(self.0.len());
        Self(self.0[..take].to_vec())
    }

    /// True iff `self` is a (non-strict) prefix of `other`.
    ///
    /// Prefix semantics:
    /// - The empty path is a prefix of every path (whole-base
    ///   facts cover sub-paths).
    /// - A path is a prefix of itself.
    /// - A path containing a `Dynamic` segment is treated
    ///   conservatively at that position: it matches any concrete
    ///   segment in `other` at that position, so a constraint over
    ///   `payload[expr]` is treated as covering `payload[5]` (the
    ///   dynamic could have selected it).
    pub fn is_prefix_of(&self, other: &Self) -> bool {
        if self.0.len() > other.0.len() {
            return false;
        }
        for (s, o) in self.0.iter().zip(other.0.iter()) {
            match (s, o) {
                (FieldPathSegment::Dynamic, _) | (_, FieldPathSegment::Dynamic) => {
                    // Dynamic on either side: conservatively match.
                }
                (FieldPathSegment::Field(a), FieldPathSegment::Field(b)) if a == b => {}
                (FieldPathSegment::Index(a), FieldPathSegment::Index(b)) if a == b => {}
                (FieldPathSegment::Field(_), _) | (FieldPathSegment::Index(_), _) => return false,
            }
        }
        true
    }

    /// True iff this path contains a [`FieldPathSegment::Dynamic`].
    /// Useful for analyses that want to widen to whole-base when
    /// the path is not concrete.
    pub fn has_dynamic(&self) -> bool {
        self.0.iter().any(|segment| match segment {
            FieldPathSegment::Dynamic => true,
            FieldPathSegment::Field(_) | FieldPathSegment::Index(_) => false,
        })
    }

    /// Whether the two paths name one field: none does that holds a dynamic
    /// index, whose element is not known.
    pub fn same_field(&self, other: &Self) -> bool {
        !self.has_dynamic() && self == other
    }

    /// Append `suffix`'s segments after `self`'s. Used by lineage
    /// path-composition: when a lineage source
    /// at path `p` is read through an outer `FieldAccess` of path
    /// `q`, the resulting source's path is `p ++ q`.
    ///
    /// This is associative; `compose(p, empty()) == p` and
    /// `compose(empty(), p) == p`.
    pub fn extend(&self, suffix: &FieldPath) -> Self {
        if suffix.0.is_empty() {
            return self.clone();
        }
        if self.0.is_empty() {
            return suffix.clone();
        }
        let mut out = Vec::with_capacity(self.0.len() + suffix.0.len());
        out.extend(self.0.iter().cloned());
        out.extend(suffix.0.iter().cloned());
        Self(out)
    }

    /// The path as it follows a column's name: `.field` per field,
    /// `[n]` per index, `[?]` per dynamic index; empty for the empty path.
    pub(crate) fn suffix_text(&self) -> String {
        self.0
            .iter()
            .map(|segment| match segment {
                FieldPathSegment::Field(name) => format!(".{}", name.as_str()),
                FieldPathSegment::Index(i) => format!("[{i}]"),
                FieldPathSegment::Dynamic => "[?]".to_string(),
            })
            .collect()
    }
}

/// Literal value.
///
/// Intentionally coarse: numeric and temporal values carry their
/// raw source text, not decoded values. That decoding is catalog-dependent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Lit {
    Null,
    /// `DEFAULT` written where a value goes (`VALUES (1, DEFAULT)`, `SET c
    /// = DEFAULT`): the default the written column declares.
    Default,
    Bool(bool),
    Integer(String),
    Float(String),
    /// Single-quoted string literal, raw.
    Str(String),
    /// An interval (`INTERVAL '1' DAY`) as written, and its length where the
    /// text says one.
    Interval {
        written: String,
        length: Option<IntervalValue>,
    },
    /// `X'...'` or `B'...'` etc. The leading tag is preserved.
    Bytes {
        tag: String,
        value: String,
    },
    /// `DATE '2024-01-01'` etc. The leading type keyword is preserved.
    Typed {
        type_name: String,
        value: String,
    },
    /// Snowflake variant literals: `PARSE_JSON('...')` lowered here.
    Variant(String),
    /// A variable or routine parameter declared around the statement, or a
    /// name the lexer marks as a variable (`@v`): `name` is its identity,
    /// keyed as a column's name is, `written` the name as written. Snowflake's
    /// `:v` and `$v` too.
    Variable {
        name: crate::context::node_metadata::IdentKey,
        written: String,
        column: VariableColumn,
    },
}

impl Lit {
    /// The value an atom carries of the literal: a string or a typed literal
    /// with its quotes, a number and an interval as written, `true` or
    /// `false`. `None` for `NULL` and `DEFAULT`, and for a bind parameter or
    /// a variable, whose value the statement does not show.
    pub fn atom_value(&self) -> Option<String> {
        match self {
            Lit::Null | Lit::Default => None,
            Lit::Bool(b) => Some(b.to_string()),
            Lit::Integer(s) | Lit::Float(s) | Lit::Str(s) | Lit::Interval { written: s, .. } => {
                Some(s.clone())
            }
            Lit::Bytes { value, .. } | Lit::Typed { value, .. } => Some(value.clone()),
            Lit::Variant(_) | Lit::Variable { .. } => None,
        }
    }

    /// Whether the statement shows the value: not a variable's or a parameter's,
    /// nor a column's default.
    pub fn is_shown(&self) -> bool {
        match self {
            Lit::Variable { .. } | Lit::Variant(_) | Lit::Default => false,
            Lit::Null
            | Lit::Bool(_)
            | Lit::Integer(_)
            | Lit::Float(_)
            | Lit::Str(_)
            | Lit::Interval { .. }
            | Lit::Bytes { .. }
            | Lit::Typed { .. } => true,
        }
    }

    /// Whether the literal is a value other than NULL, a variable or a
    /// parameter taken to be set.
    pub(crate) fn holds_a_value(&self) -> bool {
        match self {
            Lit::Null | Lit::Default => false,
            Lit::Bool(_)
            | Lit::Integer(_)
            | Lit::Float(_)
            | Lit::Str(_)
            | Lit::Interval { .. }
            | Lit::Bytes { .. }
            | Lit::Typed { .. }
            | Lit::Variant(_)
            | Lit::Variable { .. } => true,
        }
    }

    /// The text of a string literal.
    pub fn text(&self) -> Option<&str> {
        match self {
            Lit::Str(text) => Some(text),
            Lit::Null
            | Lit::Default
            | Lit::Bool(_)
            | Lit::Integer(_)
            | Lit::Float(_)
            | Lit::Interval { .. }
            | Lit::Bytes { .. }
            | Lit::Typed { .. }
            | Lit::Variant(_)
            | Lit::Variable { .. } => None,
        }
    }

    /// The whole number this is, as a count of rows is written.
    pub fn count(&self) -> Option<u64> {
        match self {
            Lit::Integer(written) | Lit::Float(written) => written.parse().ok(),
            Lit::Null
            | Lit::Default
            | Lit::Bool(_)
            | Lit::Str(_)
            | Lit::Interval { .. }
            | Lit::Bytes { .. }
            | Lit::Typed { .. }
            | Lit::Variant(_)
            | Lit::Variable { .. } => None,
        }
    }

    /// Whether this is a number.
    pub fn is_number(&self) -> bool {
        match self {
            Lit::Integer(_) | Lit::Float(_) => true,
            Lit::Null
            | Lit::Default
            | Lit::Bool(_)
            | Lit::Str(_)
            | Lit::Interval { .. }
            | Lit::Bytes { .. }
            | Lit::Typed { .. }
            | Lit::Variant(_)
            | Lit::Variable { .. } => false,
        }
    }

    /// The column a variable's value is, where the script's reading knows of
    /// one: the variable is read as that column is.
    pub fn held_column(&self) -> Option<ColumnId> {
        match self {
            Lit::Variable {
                column: VariableColumn::Held(column),
                ..
            } => Some(*column),
            Lit::Variable {
                column: VariableColumn::NotKnown | VariableColumn::Engine | VariableColumn::RowsRead,
                ..
            } => None,
            Lit::Null
            | Lit::Default
            | Lit::Bool(_)
            | Lit::Integer(_)
            | Lit::Float(_)
            | Lit::Str(_)
            | Lit::Interval { .. }
            | Lit::Bytes { .. }
            | Lit::Typed { .. }
            | Lit::Variant(_) => None,
        }
    }
}

/// What the script's reading knows of the value a variable holds where the
/// statement starts. Which value a variable holds is no part of which
/// variable it is: any two compare, and hash, alike.
#[derive(Debug, Clone, Copy, Default)]
pub enum VariableColumn {
    /// The value is this column's
    /// ([`crate::ir::column::ColumnOrigin::Variable`]).
    Held(ColumnId),
    /// The script does not show it: a parameter of a routine no call here
    /// runs, a variable code not read may have set.
    #[default]
    NotKnown,
    /// The engine sets it (`@@ROWCOUNT`, `SQLROWCOUNT`): drawn from no
    /// column.
    Engine,
    /// The statement reads the rows it holds, each column of them a column
    /// of its own.
    RowsRead,
}

impl PartialEq for VariableColumn {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for VariableColumn {}

impl std::hash::Hash for VariableColumn {
    fn hash<H: std::hash::Hasher>(&self, _state: &mut H) {}
}

/// The stored value an expression reads: a column of this query or of one
/// around it, or a field below one.
#[derive(Debug, Clone)]
pub struct ColumnRead<'e> {
    pub column: ColumnId,
    /// The field below the column, no dynamic index in it; empty for the
    /// whole column.
    pub path: FieldPath,
    /// The cast written on the column or field (`a::INT`, `v:a::INT`):
    /// another value than it.
    pub cast: Option<&'e SqlType>,
    /// Whether the column is an enclosing query's.
    pub outer: bool,
    pub span: Span,
}

impl ColumnRead<'_> {
    /// The column, where the read is of all of it as stored.
    pub fn whole(&self) -> Option<ColumnId> {
        (self.path.is_empty() && self.cast.is_none()).then_some(self.column)
    }

    /// Whether both read one value of the row.
    pub fn same_value(&self, other: &ColumnRead<'_>) -> bool {
        self.column == other.column && self.path.same_field(&other.path) && self.cast == other.cast
    }
}

/// A call taken apart ([`ScalarExpr::into_call`]).
pub(crate) struct FunctionCall {
    pub(crate) func: super::plan::ResolvedFunc,
    pub(crate) args: Vec<ScalarExpr>,
    pub(crate) named_args: Vec<(crate::context::node_metadata::IdentKey, ScalarExpr)>,
    pub(crate) distinct: bool,
}

impl ScalarExpr {
    /// The literal, variable or parameter the expression is.
    pub fn literal(&self) -> Option<&Lit> {
        match self {
            ScalarExpr::Lit { value, .. } => Some(value),
            ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::PatternVarRef { .. }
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
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// The column of this query the expression is, alone.
    pub fn own_column(&self) -> Option<ColumnId> {
        match self {
            ScalarExpr::Column { column, .. } => Some(*column),
            ScalarExpr::OuterRef { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Lit { .. }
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
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// [`Self::own_column`], to be named otherwise.
    pub(crate) fn own_column_mut(&mut self) -> Option<&mut ColumnId> {
        match self {
            ScalarExpr::Column { column, .. } => Some(column),
            ScalarExpr::OuterRef { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Lit { .. }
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
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// The column the expression itself is a read of: of this query, of one
    /// around it, or of a pattern's symbol.
    pub fn named_column(&self) -> Option<ColumnId> {
        match self {
            ScalarExpr::Column { column, .. }
            | ScalarExpr::OuterRef { column, .. }
            | ScalarExpr::PatternVarRef { column, .. } => Some(*column),
            ScalarExpr::Lit { .. }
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
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// The column of this query the expression is the value of in another
    /// form, so NULL wherever it is: the column, cast, a field below it, with
    /// a sign or a collation.
    pub fn null_with(&self) -> Option<ColumnId> {
        match self {
            ScalarExpr::Column { column, .. } => Some(*column),
            ScalarExpr::Cast { expr, .. } | ScalarExpr::FieldAccess { base: expr, .. } => {
                expr.null_with()
            }
            ScalarExpr::UnaryOp { op, arg, .. } => match op {
                UnaryOpKind::Neg
                | UnaryOpKind::Plus
                | UnaryOpKind::Not
                | UnaryOpKind::AtLocal
                | UnaryOpKind::Collate
                | UnaryOpKind::BitwiseNot
                | UnaryOpKind::SquareRoot
                | UnaryOpKind::AbsoluteValue => arg.null_with(),
                UnaryOpKind::IsNull
                | UnaryOpKind::IsNotNull
                | UnaryOpKind::Is(_)
                | UnaryOpKind::IsNot(_)
                // Another row's value; several values.
                | UnaryOpKind::Prior
                | UnaryOpKind::Spread
                // Not known.
                | UnaryOpKind::Other(_) => None,
            },
            ScalarExpr::OuterRef { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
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
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// The stored value the expression reads. `None` for any other
    /// expression, for a field under a dynamic index, which names no one
    /// field, and for a column of a pattern's symbol, whose row the symbol
    /// chooses.
    pub fn column_read(&self) -> Option<ColumnRead<'_>> {
        match self {
            ScalarExpr::Column { column, span } => Some(ColumnRead {
                column: *column,
                path: FieldPath::empty(),
                cast: None,
                outer: false,
                span: *span,
            }),
            ScalarExpr::OuterRef { column, span, .. } => Some(ColumnRead {
                column: *column,
                path: FieldPath::empty(),
                cast: None,
                outer: true,
                span: *span,
            }),
            ScalarExpr::FieldAccess {
                base,
                path,
                cast,
                span: _,
            } => {
                let read = base.column_read().filter(|read| read.cast.is_none())?;
                let path = read.path.extend(&FieldPath::from_field_steps(path));
                (!path.has_dynamic()).then_some(ColumnRead {
                    path,
                    cast: cast.as_ref(),
                    ..read
                })
            }
            // A cast that is NULL where the value does not convert tells the
            // rows it converts in from the others.
            ScalarExpr::Cast { kind, .. } if kind.null_on_failure() => None,
            ScalarExpr::Cast {
                expr,
                target_type,
                kind: _,
                span: _,
            } => {
                let read = expr.column_read().filter(|read| read.cast.is_none())?;
                Some(ColumnRead {
                    cast: Some(target_type),
                    ..read
                })
            }
            ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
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
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// Whether the expression is a value the script does not show, which may
    /// be drawn from a column it does not name: a parameter or variable whose
    /// value is not known, a parameter marker, text not read.
    pub fn is_a_value_not_shown(&self) -> bool {
        match self {
            ScalarExpr::Opaque { .. } => true,
            ScalarExpr::Lit { value, .. } => match value {
                Lit::Variant(_) => true,
                Lit::Variable { column, .. } => match column {
                    VariableColumn::NotKnown => true,
                    VariableColumn::Held(_) | VariableColumn::Engine | VariableColumn::RowsRead => {
                        false
                    }
                },
                Lit::Null
                | Lit::Default
                | Lit::Bool(_)
                | Lit::Integer(_)
                | Lit::Float(_)
                | Lit::Str(_)
                | Lit::Interval { .. }
                | Lit::Bytes { .. }
                | Lit::Typed { .. } => false,
            },
            ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::PatternVarRef { .. }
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
            | ScalarExpr::Lambda { .. } => false,
        }
    }

    /// Source span.
    pub fn span(&self) -> Span {
        match self {
            ScalarExpr::Column { span, .. }
            | ScalarExpr::OuterRef { span, .. }
            | ScalarExpr::Lit { span, .. }
            | ScalarExpr::BinOp { span, .. }
            | ScalarExpr::LogicalChain { span, .. }
            | ScalarExpr::OperatorChain { span, .. }
            | ScalarExpr::UnaryOp { span, .. }
            | ScalarExpr::FuncCall { span, .. }
            | ScalarExpr::Row { span, .. }
            | ScalarExpr::Case { span, .. }
            | ScalarExpr::Cast { span, .. }
            | ScalarExpr::InList { span, .. }
            | ScalarExpr::Between { span, .. }
            | ScalarExpr::Like { span, .. }
            | ScalarExpr::Exists { span, .. }
            | ScalarExpr::ScalarSubquery { span, .. }
            | ScalarExpr::QuantifiedCmp { span, .. }
            | ScalarExpr::RowCmp { span, .. }
            | ScalarExpr::WindowFn { span, .. }
            | ScalarExpr::FieldAccess { span, .. }
            | ScalarExpr::Lambda { span, .. }
            | ScalarExpr::PatternVarRef { span, .. }
            | ScalarExpr::Opaque { span, .. } => *span,
        }
    }

    /// `NOT` over this, where it is a predicate that holds its own negation:
    /// `NOT (x IN (…))` is `x NOT IN (…)`, and NULL where that is. The
    /// expression itself for any other, and for a `LIKE ANY` or `LIKE ALL`,
    /// whose `NOT` is of each comparison.
    // The expression goes back to the caller whole where it is another.
    #[allow(clippy::result_large_err)]
    pub(crate) fn negated(mut self) -> Result<ScalarExpr, ScalarExpr> {
        match &mut self {
            ScalarExpr::InList { negated, .. }
            | ScalarExpr::Between { negated, .. }
            | ScalarExpr::Exists { negated, .. }
            | ScalarExpr::QuantifiedCmp { negated, .. }
            | ScalarExpr::Like {
                negated,
                quantifier: None,
                ..
            }
            | ScalarExpr::RowCmp {
                negated,
                quantifier: Some(_),
                ..
            } => *negated = !*negated,
            ScalarExpr::Like {
                quantifier: Some(_),
                ..
            }
            | ScalarExpr::RowCmp {
                quantifier: None, ..
            }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::Opaque { .. } => return Err(self),
        }
        Ok(self)
    }

    /// The function this calls, with its positional and its named arguments;
    /// the expression itself where it is no call.
    // The expression goes back to the caller whole where it is another.
    #[allow(clippy::result_large_err)]
    pub(crate) fn into_call(self) -> Result<FunctionCall, ScalarExpr> {
        match self {
            ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                distinct,
                non_values: _,
                span: _,
            } => Ok(FunctionCall {
                func,
                args,
                named_args,
                distinct,
            }),
            other @ (ScalarExpr::Row { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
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
            | ScalarExpr::Opaque { .. }) => Err(other),
        }
    }

    /// The function this expression calls, where it is a call.
    #[doc(hidden)]
    pub fn called_function(&self) -> Option<&super::plan::ResolvedFunc> {
        match self {
            ScalarExpr::FuncCall { func, .. } => Some(func),
            ScalarExpr::Row { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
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

    /// The left fold of the run of operators `operators` joins `operands`
    /// with ([`ScalarExpr::OperatorChain`]): `first` reads the first
    /// operand, then `step` the fold so far, each operator and the operand
    /// right of it, in order. `None` where the run has no operand.
    pub(crate) fn fold_chain<T>(
        operands: &[ScalarExpr],
        operators: &[BinOpKind],
        first: impl FnOnce(&ScalarExpr) -> T,
        mut step: impl FnMut(T, BinOpKind, &ScalarExpr) -> T,
    ) -> Option<T> {
        let (head, rest) = operands.split_first()?;
        Some(
            operators
                .iter()
                .zip(rest)
                .fold(first(head), |folded, (op, operand)| {
                    step(folded, *op, operand)
                }),
        )
    }
}
