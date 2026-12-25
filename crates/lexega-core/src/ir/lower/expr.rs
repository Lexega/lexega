// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Expressions: casts, operators, predicates and data types.

use super::*;
use crate::ast::{
    AstCte, AstExpr, AstLiteral, AstSelect, AstWithClause, BinaryOperator,
    ForUpdateWaitPolicy as AstForUpdateWaitPolicy, LockStrength as AstLockStrength,
    LogicalChainOperator,
};
use crate::context::node_metadata::IdentKey;
use crate::facts::expr::CastKind;
use crate::ir::plan::{CreateSideOption, CreateSideOptionKind, ResolvedFunc, SortKey};
use crate::ir::scalar::{ComparisonOp, Lit, NonValue, NonValueArg, ScalarExpr};
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;

/// Extract a type representation from an `AstDataType` for use in
/// [`crate::ir::scalar::SqlType`]. Uses only spans available without the
/// syntax arena: the uppercased name, its words one space apart and the
/// bounds of an array after them, and the length, precision and scale
/// written with it.
pub(super) fn lower_data_type(
    source: &str,
    dtype: &crate::ast::AstDataType,
) -> crate::ir::scalar::SqlType {
    use crate::ast::AstDataType;
    let text = |span: Span| -> String {
        slice_span(source, span)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    };
    let upper = |span: Span| slice_span(source, span).unwrap_or("").to_ascii_uppercase();
    let (repr, params) = match dtype {
        AstDataType::Simple { name_span } => (upper(*name_span), String::new()),
        AstDataType::WithPrecision {
            name_span,
            precision_span,
            ..
        } => (upper(*name_span), format!("({})", text(*precision_span))),
        AstDataType::WithPrecisionScale {
            name_span,
            precision_span,
            scale_span,
            ..
        } => (
            upper(*name_span),
            format!("({},{})", text(*precision_span), text(*scale_span)),
        ),
        AstDataType::Parameterized { span, .. } | AstDataType::CompoundInterval { span, .. } => {
            (upper(*span), String::new())
        }
        AstDataType::Compound {
            words,
            params_span,
            bounds,
            ..
        } => {
            let words: Vec<String> = words.iter().map(|word| upper(*word)).collect();
            // `int ARRAY` is `int[]`, and `int ARRAY[3]` is `int[3]`.
            let bounds: String = bounds
                .iter()
                .map(|bound| {
                    let bound = text(*bound).to_ascii_uppercase();
                    match bound.strip_prefix("ARRAY") {
                        Some("") => "[]".to_string(),
                        Some(sized) => sized.to_string(),
                        None => bound,
                    }
                })
                .collect();
            let params = params_span.map(text).unwrap_or_default();
            (format!("{}{bounds}", words.join(" ")), params)
        }
    };
    crate::ir::scalar::SqlType {
        repr,
        params,
        data_type: Box::new(crate::facts::extract::data_type_of(dtype, source)),
    }
}

/// Project an [`crate::ast::BinaryOperator`] to a typed
/// [`crate::ir::scalar::ComparisonOp`]. Returns `Some` only for the six
/// comparison operators that SQL grammar permits at the head of a
/// quantified subquery (`x = ANY (...)`, `x <> ALL (...)`, etc.).
/// Returns `None` for arithmetic, logical, pattern, and dialect-specific
/// operators — the parser must not produce those in quantified-head
/// position, so the lowering site that consumes the `None` treats it
/// as a parser-invariant violation.
///
/// Closed-enum exhaustive — adding a new `BinaryOperator` variant
/// fails compilation here and forces an explicit classification.
pub(super) fn ast_binop_to_comparison_op(
    op: BinaryOperator,
) -> Option<crate::ir::scalar::ComparisonOp> {
    use crate::ir::scalar::ComparisonOp;
    use BinaryOperator::*;
    match op {
        Equal => Some(ComparisonOp::Eq),
        NotEqual => Some(ComparisonOp::NotEq),
        LessThan => Some(ComparisonOp::Lt),
        LessThanOrEqual => Some(ComparisonOp::LtEq),
        GreaterThan => Some(ComparisonOp::Gt),
        GreaterThanOrEqual => Some(ComparisonOp::GtEq),
        // NullSafeEqual is not a plain ComparisonOp — it lowers to
        // BinOpKind::IsNotDistinctFrom via classify_binary_operator.
        Plus | Minus | Multiply | Divide | Modulo | IntegerDivide | And | Or | Not | LogicalAnd
        | Xor | Concat | LogicalOr | Like | ILike | RLike | Distance | NullSafeEqual
        | ArrayContains | ArrayContainedBy | ArrayOverlap | JsonField | JsonFieldText
        | JsonPath | JsonPathText | JsonContains | JsonExists | RegexMatch | RegexMatchI
        | RegexNotMatch | RegexNotMatchI | LeftShift | RightShift | BitwiseXor | BitwiseXorPg
        | BitwiseAnd | BitwiseOr | Exponent | BitwiseNot | Positive | Assign | QueryMatch
        | JsonExistsAny | JsonExistsAll | StartsWith | Overlaps | SquareRoot | AbsoluteValue
        | SoundsLike | MemberOf | BinaryCast => None,
    }
}

/// Classification of an AST [`BinaryOperator`] for lowering into the IR
/// scalar layer — exactly one total match site over `BinaryOperator`.
/// Comparison operators fold into [`crate::ir::scalar::BinOpKind::Cmp`];
/// pattern-match operators route to [`ScalarExpr::Like`] via
/// [`BinOpClass::Like`]; the prefix `NOT` is structural
/// (lowers to [`crate::ir::scalar::UnaryOpKind::Not`] or a negated
/// [`ScalarExpr::QuantifiedCmp`]), and so are the other prefix operators
/// (a unary kind of their right operand) and MySQL's prefix `BINARY` (a
/// cast to `BINARY`).
pub(crate) enum BinOpClass {
    Kind(crate::ir::scalar::BinOpKind),
    Like(crate::ir::scalar::LikeKind),
    PrefixNot,
    Prefix(crate::ir::scalar::UnaryOpKind),
    PrefixCastToBinary,
    /// MySQL's `@v := expr`: the value of `expr`, the right operand.
    AssignedValue,
}

pub(crate) fn classify_binary_operator(op: BinaryOperator) -> BinOpClass {
    use crate::ir::scalar::{BinOpKind as K, ComparisonOp as C, LikeKind as L, UnaryOpKind as U};
    use BinaryOperator::*;
    match op {
        Plus => BinOpClass::Kind(K::Add),
        Minus => BinOpClass::Kind(K::Sub),
        Multiply => BinOpClass::Kind(K::Mul),
        Divide => BinOpClass::Kind(K::Div),
        Modulo => BinOpClass::Kind(K::Mod),
        IntegerDivide => BinOpClass::Kind(K::IntDiv),
        Equal => BinOpClass::Kind(K::Cmp(C::Eq)),
        NotEqual => BinOpClass::Kind(K::Cmp(C::NotEq)),
        LessThan => BinOpClass::Kind(K::Cmp(C::Lt)),
        LessThanOrEqual => BinOpClass::Kind(K::Cmp(C::LtEq)),
        GreaterThan => BinOpClass::Kind(K::Cmp(C::Gt)),
        GreaterThanOrEqual => BinOpClass::Kind(K::Cmp(C::GtEq)),
        // MySQL / Spark `<=>` is the operator spelling of IS NOT DISTINCT FROM.
        NullSafeEqual => BinOpClass::Kind(K::IsNotDistinctFrom),
        // MySQL's `&&` is its `AND`.
        And | LogicalAnd => BinOpClass::Kind(K::And),
        Or => BinOpClass::Kind(K::Or),
        Xor => BinOpClass::Kind(K::Xor),
        Not => BinOpClass::PrefixNot,
        Concat => BinOpClass::Kind(K::Concat),
        LogicalOr => BinOpClass::Kind(K::LogicalOr),
        Like => BinOpClass::Like(L::Like),
        ILike => BinOpClass::Like(L::ILike),
        RLike => BinOpClass::Like(L::RLike),
        Distance => BinOpClass::Kind(K::Distance),
        ArrayContains => BinOpClass::Kind(K::ArrayContains),
        ArrayContainedBy => BinOpClass::Kind(K::ArrayContainedBy),
        ArrayOverlap => BinOpClass::Kind(K::ArrayOverlap),
        JsonField => BinOpClass::Kind(K::JsonField),
        JsonFieldText => BinOpClass::Kind(K::JsonFieldText),
        JsonPath => BinOpClass::Kind(K::JsonPath),
        JsonPathText => BinOpClass::Kind(K::JsonPathText),
        JsonContains => BinOpClass::Kind(K::JsonContains),
        JsonExists => BinOpClass::Kind(K::JsonExists),
        RegexMatch => BinOpClass::Kind(K::RegexMatch),
        RegexMatchI => BinOpClass::Kind(K::RegexMatchI),
        RegexNotMatch => BinOpClass::Kind(K::RegexNotMatch),
        RegexNotMatchI => BinOpClass::Kind(K::RegexNotMatchI),
        LeftShift => BinOpClass::Kind(K::Shl),
        RightShift => BinOpClass::Kind(K::Shr),
        BitwiseXor => BinOpClass::Kind(K::BitXor),
        BitwiseXorPg => BinOpClass::Kind(K::BitXorPg),
        BitwiseAnd => BinOpClass::Kind(K::BitAnd),
        BitwiseOr => BinOpClass::Kind(K::BitOr),
        Exponent => BinOpClass::Kind(K::Exponent),
        QueryMatch => BinOpClass::Kind(K::QueryMatch),
        JsonExistsAny => BinOpClass::Kind(K::JsonExistsAny),
        JsonExistsAll => BinOpClass::Kind(K::JsonExistsAll),
        StartsWith => BinOpClass::Kind(K::StartsWith),
        Overlaps => BinOpClass::Kind(K::Overlaps),
        SoundsLike => BinOpClass::Kind(K::SoundsLike),
        MemberOf => BinOpClass::Kind(K::MemberOf),
        BitwiseNot => BinOpClass::Prefix(U::BitwiseNot),
        Positive => BinOpClass::Prefix(U::Plus),
        SquareRoot => BinOpClass::Prefix(U::SquareRoot),
        AbsoluteValue => BinOpClass::Prefix(U::AbsoluteValue),
        BinaryCast => BinOpClass::PrefixCastToBinary,
        Assign => BinOpClass::AssignedValue,
    }
}

/// What an `IS [NOT]` tests, as the plan holds it.
pub(super) fn lower_is_predicate(
    predicate: crate::ast::AstIsPredicate,
) -> crate::ir::scalar::IsPredicate {
    use crate::ast::AstIsPredicate as A;
    use crate::ir::scalar::IsPredicate as P;
    match predicate {
        A::True => P::True,
        A::False => P::False,
        A::JsonValue => P::JsonValue,
        A::JsonArray => P::JsonArray,
        A::JsonObject => P::JsonObject,
        A::JsonScalar => P::JsonScalar,
        A::NfcNormalized => P::NfcNormalized,
        A::NfdNormalized => P::NfdNormalized,
        A::NfkcNormalized => P::NfkcNormalized,
        A::NfkdNormalized => P::NfkdNormalized,
    }
}

// ── Create-as-query free-function helpers ───────────────────────────────

/// Push a typed side-option entry when the corresponding AST span is
/// present. No-op when the span is absent; keeps the caller sites in
/// `lower_create_*` dense and diff-readable.
pub(super) fn push_opt(
    out: &mut Vec<CreateSideOption>,
    span: Option<Span>,
    kind: CreateSideOptionKind,
) {
    if let Some(s) = span {
        out.push(CreateSideOption { kind, span: s });
    }
}

impl<'src> LowerCtx<'src> {
    // ── Scalar expressions ──────────────────────────────────────────────

    /// Lower an expression, but under permissive strictness absorb a
    /// `LowerError` as a typed `ScalarExpr::Opaque` carrying the
    /// failure's reason tag. Used inside container constructs where
    /// a single sub-expression failure must not collapse the entire
    /// surrounding plan node (currently MATCH_RECOGNIZE bodies —
    /// pattern, partition_by, order_by, measures
    /// and define are all locally recoverable).
    ///
    /// Strict mode (`forbids_opaque()`) propagates the error
    /// unchanged so the strictness harness still
    /// surfaces the underlying gap.
    pub(super) fn lower_expr_or_opaque_local(
        &mut self,
        expr: &AstExpr,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        match self.lower_expr(expr, aliases) {
            Ok(s) => Ok(s),
            Err(e) if self.strict.forbids_opaque() => Err(e),
            Err(e) => Ok(ScalarExpr::Opaque {
                span: e.span,
                reason: crate::ir::scalar::OpaqueScalarReason::Lowering(e.kind),
            }),
        }
    }

    /// Guarded entry to expression lowering. Bookkeeping is incremented
    /// before the recursive body and restored after it on both the `Ok`
    /// and `Err` paths — it cannot leak, because the wrapper has no `?`
    /// between the two.
    pub(super) fn lower_expr(
        &mut self,
        expr: &AstExpr,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        // Parentheses lower to their operand. Stepping through them here
        // keeps a run of them from costing a frame and a depth level each.
        let mut expr = expr;
        while let AstExpr::Parenthesized { expr: inner, .. } = expr {
            expr = inner;
        }

        let frame = match enter_nested() {
            Some(frame) if self.expr_depth < MAX_LOWER_EXPR_DEPTH => frame,
            Some(_) | None => {
                return Err(LowerError::opaque(
                    expr.span(),
                    OpaqueReason::ExpressionTooDeep {
                        depth: self.expr_depth,
                    },
                ));
            }
        };

        self.expr_depth += 1;
        let lowered = self.lower_expr_inner(expr, aliases);
        self.expr_depth -= 1;
        drop(frame);
        lowered
    }

    /// Whether `span` overlaps the stand-in of a macro call the render could
    /// not resolve.
    pub(super) fn holds_unresolved_macro(&self, span: Span) -> bool {
        let first = self
            .holes
            .macros
            .partition_point(|stand_in| stand_in.end <= span.start);
        self.holes
            .macros
            .get(first)
            .is_some_and(|stand_in| stand_in.overlaps(span))
    }

    /// Whether `span` lies within the name a render wrote for a variable
    /// the run has no value for (`${region}` written as `region`).
    pub(super) fn names_unresolved_variable(&self, span: Span) -> bool {
        let first = self
            .holes
            .variables
            .partition_point(|written| written.end <= span.start);
        self.holes
            .variables
            .get(first)
            .is_some_and(|written| written.start <= span.start && span.end <= written.end)
    }

    /// The namespaces `with` declares in `XMLNAMESPACES ( … )`.
    pub(super) fn xml_namespaces_of(
        &self,
        with: &AstWithClause,
    ) -> Vec<crate::ir::plan::XmlNamespace> {
        let written = |span: Span| {
            (
                slice_span(self.source, span).unwrap_or("").to_string(),
                span,
            )
        };
        let uri = |span: Span| {
            let text = slice_span(self.source, span).unwrap_or("");
            (
                crate::ir::span_extract::literal_value_or_name(text.trim()),
                span,
            )
        };
        with.xml_namespaces
            .iter()
            .flat_map(|namespaces| namespaces.items.iter())
            .map(|item| match item {
                crate::ast::AstXmlNamespace::Prefixed { uri: at, prefix } => {
                    crate::ir::plan::XmlNamespace {
                        prefix: Some(written(*prefix)),
                        uri: uri(*at),
                    }
                }
                crate::ast::AstXmlNamespace::Default { uri: at } => crate::ir::plan::XmlNamespace {
                    prefix: None,
                    uri: uri(*at),
                },
            })
            .collect()
    }

    /// BigQuery `AS STRUCT | AS VALUE`, written at `qualifier`.
    pub(super) fn select_as_of(
        &self,
        qualifier: Option<Span>,
    ) -> Option<crate::ir::plan::SelectAs> {
        // The qualifier is `AS` and one word.
        let word = slice_span(self.source, qualifier?)?
            .split_whitespace()
            .last()?;
        if word.eq_ignore_ascii_case("STRUCT") {
            Some(crate::ir::plan::SelectAs::Struct)
        } else if word.eq_ignore_ascii_case("VALUE") {
            Some(crate::ir::plan::SelectAs::Value)
        } else {
            None
        }
    }

    /// The clauses `sel` writes after its rows; `None` where it writes none.
    pub(super) fn block_tail(
        &mut self,
        sel: &AstSelect,
    ) -> Result<Option<Box<crate::ir::plan::BlockTail>>, LowerError> {
        use crate::ast::{AstResultFormatKind, AstResultMode};
        use crate::ir::plan::{
            BlockTail, QueryHint, ResultFormat, ResultFormatKind, ResultMode, RowLock,
            RowLockStrength, RowLockWait,
        };
        let written = |span: Span| {
            (
                slice_span(self.source, span).unwrap_or("").to_string(),
                span,
            )
        };
        let mut locking = Vec::new();
        for clause in sel.for_update.as_deref().into_iter().flatten() {
            let wait = match clause.wait_policy.as_ref() {
                None => RowLockWait::Wait,
                Some(AstForUpdateWaitPolicy::NoWait { .. }) => RowLockWait::NoWait,
                Some(AstForUpdateWaitPolicy::SkipLocked { .. }) => RowLockWait::SkipLocked,
                Some(AstForUpdateWaitPolicy::Wait { duration, .. }) => {
                    RowLockWait::Seconds(self.lower_expr(duration, None)?)
                }
            };
            locking.push(RowLock {
                strength: match clause.lock_strength {
                    AstLockStrength::Update => RowLockStrength::Update,
                    AstLockStrength::NoKeyUpdate => RowLockStrength::NoKeyUpdate,
                    AstLockStrength::Share => RowLockStrength::Share,
                    AstLockStrength::KeyShare => RowLockStrength::KeyShare,
                },
                of: clause.of_tables.iter().map(|span| written(*span)).collect(),
                wait,
                span: clause.span,
            });
        }
        let result_format = sel.for_json_xml.map(|format| ResultFormat {
            format: match format.kind {
                AstResultFormatKind::Json => ResultFormatKind::Json,
                AstResultFormatKind::Xml => ResultFormatKind::Xml,
                AstResultFormatKind::Browse => ResultFormatKind::Browse,
            },
            mode: format.mode.map(|mode| match mode {
                AstResultMode::Raw => ResultMode::Raw,
                AstResultMode::Auto => ResultMode::Auto,
                AstResultMode::Explicit => ResultMode::Explicit,
                AstResultMode::Path => ResultMode::Path,
            }),
            span: format.span,
        });
        let into_variables = match sel.into_target.as_deref() {
            Some(crate::ast::AstSelectIntoTarget::ScriptingVars { vars, .. }) => {
                vars.iter().map(|span| written(*span)).collect()
            }
            Some(
                crate::ast::AstSelectIntoTarget::NewTable(_)
                | crate::ast::AstSelectIntoTarget::OutFile(_),
            )
            | None => Vec::new(),
        };
        let query_hints = sel
            .post_locking_extension_clauses
            .iter()
            .flat_map(|options| options.hints.iter())
            .map(|hint| QueryHint {
                name: slice_span(self.source, hint.name)
                    .unwrap_or("")
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect::<Vec<_>>()
                    .join("_"),
                value: hint
                    .value
                    .and_then(|span| slice_span(self.source, span))
                    .and_then(|number| number.trim().parse::<u64>().ok()),
                span: hint.span,
            })
            .collect::<Vec<_>>();
        let mut partitioning = Vec::new();
        for clause in sel.pre_limit_extension_clauses.iter() {
            let mut keys = Vec::with_capacity(clause.items.len());
            for item in &clause.items {
                let expr = self.lower_expr(&item.expr, None)?;
                keys.push(self.sort_key(item, expr));
            }
            partitioning.push(crate::ir::plan::PartitionClause {
                kind: match clause.kind {
                    crate::ast::AstPartitionKind::Distribute => {
                        crate::ir::plan::PartitionKind::Distribute
                    }
                    crate::ast::AstPartitionKind::Sort => crate::ir::plan::PartitionKind::Sort,
                    crate::ast::AstPartitionKind::Cluster => {
                        crate::ir::plan::PartitionKind::Cluster
                    }
                },
                keys,
                span: clause.span,
            });
        }
        // The parser reads no other word as a select option.
        let options = sel
            .select_options
            .iter()
            .filter_map(|span| {
                use crate::ir::plan::SelectOption;
                let word = slice_span(self.source, *span).unwrap_or("");
                [
                    ("HIGH_PRIORITY", SelectOption::HighPriority),
                    ("STRAIGHT_JOIN", SelectOption::StraightJoin),
                    ("SQL_SMALL_RESULT", SelectOption::SqlSmallResult),
                    ("SQL_BIG_RESULT", SelectOption::SqlBigResult),
                    ("SQL_BUFFER_RESULT", SelectOption::SqlBufferResult),
                    ("SQL_NO_CACHE", SelectOption::SqlNoCache),
                    ("SQL_CALC_FOUND_ROWS", SelectOption::SqlCalcFoundRows),
                ]
                .into_iter()
                .find(|(written, _)| word.eq_ignore_ascii_case(written))
                .map(|(_, option)| option)
            })
            .collect::<Vec<_>>();
        let privacy = match sel.privacy.as_ref() {
            Some(privacy) => {
                let mut options = Vec::with_capacity(privacy.options.len());
                for option in &privacy.options {
                    let key = slice_span(self.source, option.key)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let value = self.lower_expr(&option.value, None)?;
                    options.push((key, value, option.value.span()));
                }
                Some(Box::new(crate::ir::plan::Privacy {
                    kind: match privacy.kind {
                        crate::ast::AstSelectPrivacyKind::DifferentialPrivacy => {
                            crate::ir::plan::PrivacyKind::DifferentialPrivacy
                        }
                        crate::ast::AstSelectPrivacyKind::AggregationThreshold => {
                            crate::ir::plan::PrivacyKind::AggregationThreshold
                        }
                    },
                    options,
                }))
            }
            None => None,
        };
        let tail = BlockTail {
            locking,
            result_format,
            into_variables,
            query_hints,
            partitioning,
            options,
            privacy,
        };
        let empty = tail.locking.is_empty()
            && tail.result_format.is_none()
            && tail.into_variables.is_empty()
            && tail.query_hints.is_empty()
            && tail.partitioning.is_empty()
            && tail.options.is_empty()
            && tail.privacy.is_none();
        Ok((!empty).then(|| Box::new(tail)))
    }

    /// What `join` writes beyond its kind and condition; `None` where it
    /// writes none of it.
    pub(super) fn join_written(
        &mut self,
        join: &crate::ast::AstJoin,
    ) -> Result<Option<Box<crate::ir::plan::JoinWritten>>, LowerError> {
        use crate::ast::AstJoinHintKind;
        use crate::ir::plan::{JoinNearest, JoinSide, JoinStrategy};
        // The side `FIRST ( x )` reads first, `LAST ( x )` last: `x` is the
        // right side where it names the right table's alias, else the left.
        let read_first = join.read_order.as_ref().map(|order| {
            let named = self.ident_at(order.alias.span, crate::dialect::NameKind::TableAlias);
            let right = join
                .right
                .alias
                .as_ref()
                .map(|alias| self.ident_at(alias.span, crate::dialect::NameKind::TableAlias));
            let names_right = right.is_some_and(|right| right == named);
            match (order.first, names_right) {
                (true, true) | (false, false) => JoinSide::Right,
                (true, false) | (false, true) => JoinSide::Left,
            }
        });
        let strategy = join.join_hint.as_ref().map(|hint| match hint.kind {
            AstJoinHintKind::Loop => JoinStrategy::Loop,
            AstJoinHintKind::Hash => JoinStrategy::Hash,
            AstJoinHintKind::Merge => JoinStrategy::Merge,
            AstJoinHintKind::Remote => JoinStrategy::Remote,
        });
        let nearest = match join.nearest.as_deref() {
            Some(nearest) => Some(JoinNearest {
                approximate: !nearest.exact,
                count: match &nearest.count {
                    Some(count) => Some(self.lower_expr(count, None)?),
                    None => None,
                },
                by_similarity: nearest.similarity,
                expr: self.lower_expr(&nearest.expr, None)?,
            }),
            None => None,
        };
        let using_alias = match &join.constraint {
            crate::ast::AstJoinConstraint::Using(using) => using.alias.as_ref().map(|alias| {
                (
                    slice_span(self.source, alias.name.span)
                        .unwrap_or("")
                        .to_string(),
                    alias.name.span,
                )
            }),
            crate::ast::AstJoinConstraint::On(_) | crate::ast::AstJoinConstraint::None => None,
        };
        let any = read_first.is_some()
            || strategy.is_some()
            || nearest.is_some()
            || using_alias.is_some();
        Ok(any.then(|| {
            Box::new(crate::ir::plan::JoinWritten {
                read_first,
                strategy,
                nearest,
                using_alias,
            })
        }))
    }

    /// The options `cte` writes; `None` where it writes none.
    pub(super) fn cte_options(
        &mut self,
        cte: Option<&AstCte>,
    ) -> Result<Option<Box<crate::ir::plan::CteOptions>>, LowerError> {
        let Some(cte) = cte else {
            return Ok(None);
        };
        let written = |span: Span| {
            (
                slice_span(self.source, span).unwrap_or("").to_string(),
                span,
            )
        };
        let names = |names: &[crate::ast::AstIdentifier]| -> Vec<(String, Span)> {
            names.iter().map(|name| written(name.span)).collect()
        };
        let search = cte
            .search
            .as_ref()
            .map(|search| crate::ir::plan::CteSearch {
                depth_first: search.depth_first,
                by: names(&search.by),
                set: written(search.set.span),
            });
        let cycle = cte.cycle.as_ref().map(|cycle| crate::ir::plan::CteCycle {
            columns: names(&cycle.columns),
            mark: written(cycle.mark.span),
            path: written(cycle.path.span),
        });
        let max_recursion = match &cte.recursion_limit {
            Some(limit) => Some(self.lower_expr(&limit.level, None)?),
            None => None,
        };
        let any = cte.materialized.is_some()
            || search.is_some()
            || cycle.is_some()
            || max_recursion.is_some();
        Ok(any.then(|| {
            Box::new(crate::ir::plan::CteOptions {
                materialized: cte.materialized,
                search,
                cycle,
                max_recursion,
            })
        }))
    }

    /// What the written `gb` says beyond its keys; `None` for keys alone.
    pub(super) fn written_grouping(
        &self,
        gb: &crate::ast::AstGroupBy,
    ) -> Option<crate::ir::plan::WrittenGrouping> {
        use crate::ast::{
            AstGroupByQuantifierKind, AstGroupByVariant, AstGroupByWithModifier,
            AstGroupElementKind,
        };
        use crate::ir::plan::GroupingOperator;
        let with = gb.with_modifier.map(|modifier| match modifier {
            AstGroupByWithModifier::Rollup => GroupingOperator::Rollup,
            AstGroupByWithModifier::Cube => GroupingOperator::Cube,
        });
        let (operator, set_count) = match &gb.variant {
            AstGroupByVariant::Standard(items) => {
                let keys = u32::try_from(items.len()).ok();
                let count = match with {
                    Some(GroupingOperator::Rollup) => {
                        keys.and_then(|n| u64::from(n).checked_add(1))
                    }
                    Some(GroupingOperator::Cube) => keys.and_then(|n| 2u64.checked_pow(n)),
                    Some(GroupingOperator::Sets) | None => Some(1),
                };
                (with, count)
            }
            AstGroupByVariant::All => (with, Some(1)),
            AstGroupByVariant::Elements(elements) => {
                let operator = elements.iter().find_map(|element| match &element.kind {
                    AstGroupElementKind::Rollup { .. } => Some(GroupingOperator::Rollup),
                    AstGroupElementKind::Cube { .. } => Some(GroupingOperator::Cube),
                    AstGroupElementKind::GroupingSets { .. } => Some(GroupingOperator::Sets),
                    AstGroupElementKind::Expr(_) | AstGroupElementKind::EmptySet => None,
                });
                let count = elements.iter().try_fold(1u64, |count, element| {
                    count.checked_mul(group_element_sets(&element.kind)?)
                });
                (operator.or(with), count)
            }
            AstGroupByVariant::JinjaPlaceholder(_) => (with, None),
        };
        let quantifier = gb.quantifier.map(|quantifier| quantifier.kind);
        let distinct = matches!(quantifier, Some(AstGroupByQuantifierKind::Distinct));
        let every_group = matches!(quantifier, Some(AstGroupByQuantifierKind::All))
            && crate::ir::normalize::dialect_in_force().group_by_all_keeps_every_group();
        let says_more = operator.is_some() || distinct || every_group;
        says_more.then_some(crate::ir::plan::WrittenGrouping {
            operator,
            set_count,
            distinct,
            every_group,
        })
    }

    /// The sort key of the written `item`, its expression lowered to
    /// `expr`. A `COLLATE` written over the whole expression is the
    /// collation the key sorts under; the key is what it applies to.
    pub(super) fn sort_key(
        &mut self,
        item: &crate::ast::AstOrderItem,
        expr: ScalarExpr,
    ) -> SortKey {
        let collation = if let AstExpr::Collate { collation, .. } = &item.expr {
            Some((
                slice_span(self.source, *collation)
                    .unwrap_or("")
                    .to_string(),
                *collation,
            ))
        } else {
            None
        };
        let expr = match expr {
            ScalarExpr::UnaryOp {
                op: crate::ir::scalar::UnaryOpKind::Collate,
                arg,
                ..
            } if collation.is_some() => *arg,
            expr => expr,
        };
        SortKey {
            expr,
            ascending: self.sort_ascending(item),
            nulls_first: item.nulls_first,
            span: item.span,
            collation,
        }
    }

    /// Marks `expr` as leaving out part of what the query wrote, and
    /// returns it.
    /// Whether an order item sorts ascending: as its `ASC`, `DESC`, `USING <`
    /// or `USING >` says, else ascending. One ordered by another operator's
    /// `USING` sorts as that operator's family does, which the plan does not
    /// know: the item is held in part.
    pub(super) fn sort_ascending(&mut self, item: &crate::ast::AstOrderItem) -> bool {
        if item.using.is_some() && item.asc.is_none() {
            self.partly_held.insert(item.span);
        }
        item.asc.unwrap_or(true)
    }

    pub(super) fn partly_held(&mut self, expr: ScalarExpr) -> ScalarExpr {
        self.partly_held.insert(expr.span());
        expr
    }

    /// A cast of `expr` to `target_type`. A type written with a
    /// precision, scale or length is held by its name alone.
    pub(super) fn lower_cast(
        &mut self,
        expr: &AstExpr,
        target_type: &crate::ast::AstDataType,
        kind: CastKind,
        span: Span,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        let lowered = ScalarExpr::Cast {
            expr: Box::new(self.lower_expr(expr, aliases)?),
            target_type: lower_data_type(self.source, target_type),
            kind,
            span,
        };
        Ok(if self.type_held_whole(target_type) {
            lowered
        } else {
            self.partly_held(lowered)
        })
    }

    /// Whether the [`SqlType`] lowered from `data_type` holds all of it: a
    /// precision, scale or length is not held, and the name is held in
    /// upper case, which is another name where it is quoted in another
    /// case.
    pub(super) fn type_held_whole(&self, data_type: &crate::ast::AstDataType) -> bool {
        use crate::ast::AstDataType;
        match data_type {
            AstDataType::WithPrecision { .. } | AstDataType::WithPrecisionScale { .. } => false,
            AstDataType::Simple { name_span } => {
                let name = slice_span(self.source, *name_span).unwrap_or("");
                IdentKey::new_as(name, crate::dialect::NameKind::Column)
                    == IdentKey::new_as(
                        &name.to_ascii_uppercase(),
                        crate::dialect::NameKind::Column,
                    )
            }
            AstDataType::Parameterized { .. } | AstDataType::CompoundInterval { .. } => true,
            AstDataType::Compound {
                words, params_span, ..
            } => {
                let upper = |word: &Span| {
                    let name = slice_span(self.source, *word).unwrap_or("");
                    IdentKey::new_as(name, crate::dialect::NameKind::Column)
                        == IdentKey::new_as(
                            &name.to_ascii_uppercase(),
                            crate::dialect::NameKind::Column,
                        )
                };
                params_span.is_none() && words.iter().all(upper)
            }
        }
    }

    pub(super) fn lower_expr_inner(
        &mut self,
        expr: &AstExpr,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        match expr {
            AstExpr::Literal { literal, .. } => {
                let lowered = self.lower_literal(literal);
                Ok(match literal {
                    // The currency sign is not held.
                    AstLiteral::Money { .. } => self.partly_held(lowered),
                    AstLiteral::Number { .. }
                    | AstLiteral::String { .. }
                    | AstLiteral::Adjacent { .. }
                    | AstLiteral::StringWithJinja { .. }
                    | AstLiteral::Boolean { .. }
                    | AstLiteral::Null { .. }
                    | AstLiteral::Interval { .. } => lowered,
                })
            }
            // A name the stand-in of a macro call the render could not
            // resolve writes, whole or in part, is SQL text the run cannot
            // see: an unknown value, no column.
            AstExpr::Ident { column_ref, .. }
                if self.holds_unresolved_macro(column_ref.name.span) =>
            {
                let reason = OpaqueReason::UnresolvedJinja { macro_name: None };
                if self.strict.forbids_opaque() {
                    return Err(LowerError::opaque(column_ref.span(), reason));
                }
                Ok(ScalarExpr::Opaque {
                    span: column_ref.span(),
                    reason: crate::ir::scalar::OpaqueScalarReason::Lowering(
                        LowerErrorKind::Opaque(reason),
                    ),
                })
            }
            // A bare name a render wrote for a variable the run has no
            // value for (`${region}` written as `region`) is that variable,
            // whose value is not known: no column.
            AstExpr::Ident { column_ref, .. }
                if column_ref.qualifier.is_none()
                    && self.names_unresolved_variable(column_ref.name.span) =>
            {
                let written = slice_span(self.source, column_ref.name.span).unwrap_or("");
                Ok(ScalarExpr::Lit {
                    value: Lit::Variable {
                        name: self.column_at(column_ref.name.span),
                        written: written.to_string(),
                        column: VariableColumn::NotKnown,
                    },
                    span: column_ref.name.span,
                })
            }
            // A column whose name has a word written against a template
            // (`c_{{ s }}`) is known only once rendered. One a template
            // writes whole after its qualifier (`t.{{ c }}`) is read by its
            // name as written.
            AstExpr::Ident { column_ref, .. }
                if column_ref.name.templated.as_ref().is_some_and(|name| {
                    name.pieces
                        .iter()
                        .any(|piece| matches!(piece, crate::ast::AstNamePiece::Word(_)))
                }) =>
            {
                Err(LowerError::opaque(
                    column_ref.name.span,
                    OpaqueReason::UnresolvedJinja { macro_name: None },
                ))
            }
            AstExpr::Ident { column_ref, .. } => {
                let lowered = self.lower_column_ref(column_ref, aliases);
                if let (Some(marker), ScalarExpr::Column { column, .. }) =
                    (column_ref.outer_join_marker, &lowered)
                {
                    self.outer_join_marks.push((*column, marker));
                }
                Ok(lowered)
            }
            AstExpr::Parenthesized { expr: inner, .. } => self.lower_expr(inner, aliases),
            AstExpr::LogicalChain {
                operator,
                operands,
                span,
                ..
            } => {
                let lowered = operands
                    .iter()
                    .map(|item| self.lower_expr(item, aliases))
                    .collect::<Result<Vec<_>, _>>()?;
                if lowered.is_empty() {
                    // Parser invariant: LogicalChain must have ≥2 operands.
                    // An empty chain is a malformed parse; return a null literal
                    // so the enclosing statement stays concrete.
                    return Ok(ScalarExpr::Lit {
                        value: Lit::Null,
                        span: *span,
                    });
                }
                let op = match operator {
                    LogicalChainOperator::And => crate::ir::scalar::LogicalOp::And,
                    LogicalChainOperator::Or => crate::ir::scalar::LogicalOp::Or,
                };
                // Kept flat. Folding this into a `BinOp`
                // spine made every downstream walk recurse once per
                // operand, which is what overflowed the stack on wide
                // `WHERE` clauses.
                Ok(ScalarExpr::LogicalChain {
                    op,
                    operands: lowered,
                    span: *span,
                })
            }
            // Kept flat, as `LogicalChain` is. Every operator of a run
            // lowers to a `BinOpKind`; one that does not is a run the
            // parser could not have built.
            AstExpr::OperatorChain {
                operands,
                operators,
                span,
                ..
            } => {
                let operators = operators
                    .iter()
                    .map(
                        |operator| match classify_binary_operator(operator.operator) {
                            BinOpClass::Kind(op) => Ok(op),
                            BinOpClass::PrefixNot
                            | BinOpClass::Prefix(_)
                            | BinOpClass::AssignedValue
                            | BinOpClass::PrefixCastToBinary
                            | BinOpClass::Like(_) => Err(LowerError::parse_upstream(*span)),
                        },
                    )
                    .collect::<Result<Vec<_>, _>>()?;
                let operands = operands
                    .iter()
                    .map(|operand| self.lower_expr(operand, aliases))
                    .collect::<Result<Vec<_>, _>>()?;
                if operands.len() != operators.len() + 1 {
                    return Err(LowerError::parse_upstream(*span));
                }
                Ok(ScalarExpr::OperatorChain {
                    operands,
                    operators,
                    span: *span,
                })
            }
            AstExpr::BinaryOp {
                left,
                operator,
                right,
                span,
                ..
            } => {
                match classify_binary_operator(*operator) {
                    BinOpClass::PrefixNot => {
                        // Parser currently represents prefix NOT as BinaryOp
                        // with a dummy left operand; preserve semantics by
                        // lowering to UnaryOp on the right operand.
                        let arg = Box::new(self.lower_expr(right, aliases)?);
                        // Canonicalize `NOT (x = ANY ...)` / `NOT (x IN ...)`
                        // by folding the negation into the QuantifiedCmp's
                        // typed `negated` field. Downstream consumers see the
                        // canonical single-shape representation regardless of
                        // whether the user wrote `NOT IN`, `<> ALL`, or parens.
                        if let ScalarExpr::QuantifiedCmp {
                            op,
                            quantifier,
                            negated,
                            left: q_left,
                            right: q_right,
                            span: q_span,
                        } = *arg
                        {
                            return Ok(ScalarExpr::QuantifiedCmp {
                                op,
                                quantifier,
                                negated: !negated,
                                left: q_left,
                                right: q_right,
                                span: q_span,
                            });
                        }
                        // As a quantified comparison of a row.
                        if let ScalarExpr::RowCmp {
                            op,
                            quantifier: quantifier @ Some(_),
                            negated,
                            left: row,
                            left_span,
                            subquery,
                            correlates_with,
                            subquery_span,
                            span: q_span,
                        } = *arg
                        {
                            return Ok(ScalarExpr::RowCmp {
                                op,
                                quantifier,
                                negated: !negated,
                                left: row,
                                left_span,
                                subquery,
                                correlates_with,
                                subquery_span,
                                span: q_span,
                            });
                        }
                        Ok(ScalarExpr::UnaryOp {
                            op: crate::ir::scalar::UnaryOpKind::Not,
                            arg,
                            span: *span,
                        })
                    }
                    BinOpClass::Prefix(op) => {
                        // A prefix operator has an empty left operand; only
                        // the right one is lowered.
                        let arg = Box::new(self.lower_expr(right, aliases)?);
                        Ok(ScalarExpr::UnaryOp {
                            op,
                            arg,
                            span: *span,
                        })
                    }
                    BinOpClass::AssignedValue => self.lower_expr(right, aliases),
                    BinOpClass::PrefixCastToBinary => Ok(ScalarExpr::Cast {
                        expr: Box::new(self.lower_expr(right, aliases)?),
                        target_type: crate::ir::scalar::SqlType::named("BINARY"),
                        kind: CastKind::Strict,
                        span: *span,
                    }),
                    BinOpClass::Like(kind) => {
                        // Operator-syntax pattern match (`a RLIKE b`) shares
                        // one representation with predicate-syntax
                        // `AstExpr::Like`; operator syntax has no ESCAPE.
                        let lowered_expr = Box::new(self.lower_expr(left, aliases)?);
                        let lowered_pattern = Box::new(self.lower_expr(right, aliases)?);
                        Ok(ScalarExpr::Like {
                            kind,
                            negated: false,
                            expr: lowered_expr,
                            pattern: lowered_pattern,
                            escape: None,
                            span: *span,
                            quantifier: None,
                        })
                    }
                    BinOpClass::Kind(op) => {
                        // A row compared with a subquery.
                        if let (
                            crate::ir::scalar::BinOpKind::Cmp(comparison),
                            AstExpr::ScalarSubquery {
                                subquery,
                                span: subquery_span,
                                ..
                            },
                            Some(elements),
                        ) = (op, right.as_ref(), left.row_elements(self.source))
                        {
                            let (row, subquery) =
                                self.lower_compared_row(&elements, subquery, aliases)?;
                            return Ok(ScalarExpr::RowCmp {
                                op: comparison,
                                quantifier: None,
                                negated: false,
                                left: row,
                                left_span: left.span(),
                                subquery: Box::new(subquery),
                                correlates_with: Vec::new(),
                                subquery_span: *subquery_span,
                                span: *span,
                            });
                        }
                        let left_lowered = Box::new(self.lower_expr(left, aliases)?);
                        let right_lowered = Box::new(self.lower_expr(right, aliases)?);
                        Ok(ScalarExpr::BinOp {
                            op,
                            left: left_lowered,
                            right: right_lowered,
                            span: *span,
                        })
                    }
                }
            }
            AstExpr::Case {
                operand,
                whens,
                else_expr,
                span,
                ..
            } => {
                let lowered_operand = match operand {
                    Some(op) => Some(Box::new(self.lower_expr(op, aliases)?)),
                    None => None,
                };
                let mut branches = Vec::with_capacity(whens.len());
                for when in whens {
                    branches.push((
                        self.lower_expr(&when.cond, aliases)?,
                        self.lower_expr(&when.result, aliases)?,
                    ));
                }
                let lowered_else = match else_expr {
                    Some(e) => Some(Box::new(self.lower_expr(e, aliases)?)),
                    None => None,
                };
                Ok(ScalarExpr::Case {
                    operand: lowered_operand,
                    branches,
                    else_: lowered_else,
                    span: *span,
                })
            }
            AstExpr::IsNull {
                expr,
                not_span,
                span,
                ..
            } => {
                let arg = Box::new(self.lower_expr(expr, aliases)?);
                Ok(ScalarExpr::UnaryOp {
                    op: if not_span.is_some() {
                        crate::ir::scalar::UnaryOpKind::IsNotNull
                    } else {
                        crate::ir::scalar::UnaryOpKind::IsNull
                    },
                    arg,
                    span: *span,
                })
            }
            AstExpr::IsPredicate {
                expr,
                not_span,
                predicate,
                span,
                ..
            } => {
                let arg = Box::new(self.lower_expr(expr, aliases)?);
                let predicate = lower_is_predicate(*predicate);
                Ok(ScalarExpr::UnaryOp {
                    op: if not_span.is_some() {
                        crate::ir::scalar::UnaryOpKind::IsNot(predicate)
                    } else {
                        crate::ir::scalar::UnaryOpKind::Is(predicate)
                    },
                    arg,
                    span: *span,
                })
            }
            AstExpr::IsDistinctFrom {
                left,
                right,
                not_span,
                span,
                ..
            } => {
                let left_lowered = Box::new(self.lower_expr(left, aliases)?);
                let right_lowered = Box::new(self.lower_expr(right, aliases)?);
                Ok(ScalarExpr::BinOp {
                    op: if not_span.is_some() {
                        crate::ir::scalar::BinOpKind::IsNotDistinctFrom
                    } else {
                        crate::ir::scalar::BinOpKind::IsDistinctFrom
                    },
                    left: left_lowered,
                    right: right_lowered,
                    span: *span,
                })
            }
            AstExpr::Like {
                expr,
                not_span,
                like_kind_span,
                quantifier,
                pattern,
                escape_clause,
                span,
                ..
            } => {
                let lowered_expr = Box::new(self.lower_expr(expr, aliases)?);
                let quantifier = quantifier.as_ref().map(|(quantifier, _)| match quantifier {
                    crate::ast::AstQuantifier::Any => crate::ir::scalar::Quantifier::Any,
                    crate::ast::AstQuantifier::All => crate::ir::scalar::Quantifier::All,
                });
                // A quantifier's patterns are the list written, one pattern
                // or several, unless the dialect compares with an array.
                let listed = quantifier.is_some()
                    && !crate::ir::normalize::dialect_in_force().compares_array_elements();
                let lowered_pattern = Box::new(
                    if let (Some(_), AstExpr::RowConstructor { elements, span, .. }) =
                        (quantifier, pattern.as_ref())
                    {
                        let mut lowered = Vec::with_capacity(elements.len());
                        for element in elements {
                            lowered.push(self.lower_expr(element, aliases)?);
                        }
                        ScalarExpr::Row {
                            elements: lowered,
                            span: *span,
                        }
                    } else if let (
                        true,
                        AstExpr::Parenthesized {
                            expr: inner, span, ..
                        },
                    ) = (listed, pattern.as_ref())
                    {
                        ScalarExpr::Row {
                            elements: vec![self.lower_expr(inner, aliases)?],
                            span: *span,
                        }
                    } else {
                        self.lower_expr(pattern, aliases)?
                    },
                );
                let keyword = slice_span(self.source, *like_kind_span)
                    .unwrap_or("LIKE")
                    .trim()
                    .to_ascii_uppercase();
                let escape = match escape_clause {
                    Some(e) => Some(Box::new(self.lower_expr(e, aliases)?)),
                    None => None,
                };
                let kind = crate::ir::scalar::LikeKind::from_keyword(&keyword);
                // `!~~` / `!~~*` negate within the operator.
                let negated = not_span.is_some() || keyword.starts_with('!');
                let lowered = ScalarExpr::Like {
                    kind,
                    negated,
                    quantifier,
                    expr: lowered_expr,
                    pattern: lowered_pattern,
                    escape,
                    span: *span,
                };
                // A keyword with no kind of its own falls to `LIKE`: not
                // held.
                Ok(
                    if kind != crate::ir::scalar::LikeKind::Like
                        || matches!(keyword.as_str(), "LIKE" | "~~" | "!~~")
                    {
                        lowered
                    } else {
                        self.partly_held(lowered)
                    },
                )
            }
            AstExpr::SimilarTo {
                expr,
                not_span,
                pattern,
                escape_clause,
                span,
                ..
            } => {
                let lowered_expr = Box::new(self.lower_expr(expr, aliases)?);
                let lowered_pattern = Box::new(self.lower_expr(pattern, aliases)?);
                let escape = match escape_clause {
                    Some(e) => Some(Box::new(self.lower_expr(e, aliases)?)),
                    None => None,
                };
                Ok(ScalarExpr::Like {
                    kind: crate::ir::scalar::LikeKind::SimilarTo,
                    negated: not_span.is_some(),
                    expr: lowered_expr,
                    pattern: lowered_pattern,
                    escape,
                    span: *span,
                    quantifier: None,
                })
            }
            // ── InList ──────────────────────────────────────────────
            // The negation flag is carried explicitly on the AST node
            // (the parser populates it from `SyntaxInList.not_keyword`
            // at construction time). Lowering simply forwards it to the
            // [`ScalarExpr::InList`] variant.
            AstExpr::InList {
                expr,
                list,
                negated,
                span,
                ..
            } => {
                let lowered_expr = Box::new(self.lower_expr(expr, aliases)?);
                let mut lowered_list = Vec::with_capacity(list.len());
                for item in list {
                    lowered_list.push(self.lower_expr(item, aliases)?);
                }
                Ok(ScalarExpr::InList {
                    expr: lowered_expr,
                    list: lowered_list,
                    negated: *negated,
                    span: *span,
                })
            }
            AstExpr::GraphMatch { patterns, span, .. } => {
                Ok(self.lower_graph_match(patterns, *span, aliases))
            }
            // `x IN UNNEST(a)` is `x = ANY (a)`, and `NOT IN` its negation.
            AstExpr::InUnnest {
                expr,
                not_span,
                array,
                span,
                ..
            } => Ok(ScalarExpr::QuantifiedCmp {
                op: ComparisonOp::Eq,
                quantifier: crate::ir::scalar::Quantifier::Any,
                negated: not_span.is_some(),
                left: Box::new(self.lower_expr(expr, aliases)?),
                right: crate::ir::scalar::QuantifiedRhs::Array(Box::new(
                    self.lower_expr(array, aliases)?,
                )),
                span: *span,
            }),
            // ── Between ─────────────────────────────────────────────
            // The negation flag is carried explicitly on the AST node
            // (the parser populates it from
            // `SyntaxBetweenExpr.not_keyword` at construction time).
            AstExpr::Between {
                expr,
                lower,
                upper,
                negated,
                span,
                ..
            } => {
                let lowered = ScalarExpr::Between {
                    expr: Box::new(self.lower_expr(expr, aliases)?),
                    low: Box::new(self.lower_expr(lower, aliases)?),
                    high: Box::new(self.lower_expr(upper, aliases)?),
                    negated: *negated,
                    span: *span,
                };
                // `SYMMETRIC` is in neither the AST nor the plan.
                Ok(self.partly_held(lowered))
            }
            // ── Cast family ─────────────────────────────────────────
            AstExpr::Cast {
                expr,
                target_type,
                span,
                ..
            } => self.lower_cast(expr, target_type, CastKind::Strict, *span, aliases),
            AstExpr::TryCast {
                expr,
                target_type,
                span,
                ..
            } => self.lower_cast(expr, target_type, CastKind::Try, *span, aliases),
            AstExpr::SafeCast {
                expr,
                target_type,
                span,
                ..
            } => self.lower_cast(expr, target_type, CastKind::Safe, *span, aliases),
            // PostgreSQL :: operator.
            AstExpr::TypeCast {
                expr,
                target_type,
                span,
                ..
            } => self.lower_cast(expr, target_type, CastKind::Strict, *span, aliases),
            // ── Typed literal ────────────────────────────────────────
            // e.g. DATE '2024-01-01', TIMESTAMP '...', INTERVAL '1' YEAR
            AstExpr::TypedStringLiteral {
                type_name_span,
                value_span,
                odbc_kind,
                span,
                ..
            } => {
                // ODBC escape form ({d '…'}): the source introducer is `d`,
                // not `DATE` — use the canonical name so facts are identical
                // to the native spelling.
                let type_name = match odbc_kind {
                    Some(kind) => kind.canonical_type_name().to_string(),
                    None => slice_span(self.source, *type_name_span)
                        .unwrap_or("")
                        .to_ascii_uppercase(),
                };
                let value = slice_span(self.source, *value_span)
                    .unwrap_or("")
                    .to_string();
                Ok(ScalarExpr::Lit {
                    value: Lit::Typed { type_name, value },
                    span: *span,
                })
            }
            // ── Jinja / dbt template nodes ───────────────────────────
            // These survive into the IR only when the renderer couldn't
            // resolve them. Surface as UnresolvedJinja so the harness
            // counts them under the correct opaque-reason bucket.
            AstExpr::JinjaPlaceholder { span, .. }
            | AstExpr::DbtRef { span, .. }
            | AstExpr::DbtSource { span, .. }
            | AstExpr::DbtVar { span, .. }
            | AstExpr::DbtConfig { span, .. }
            | AstExpr::DbtThis { span, .. } => Err(LowerError::opaque(
                *span,
                OpaqueReason::UnresolvedJinja { macro_name: None },
            )),
            // ── Expressions lowered in-place to ScalarExpr::Opaque ───
            // ── EXTRACT(field FROM expr) ──────────────────────────
            // Modelled as a FuncCall so inner column refs are tracked
            // by lineage / nullability / taint analyses.
            AstExpr::Extract {
                part, expr, span, ..
            } => {
                let arg = self.lower_expr_or_opaque_local(expr, aliases)?;
                let lowered = ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("EXTRACT", None, *span),
                    args: vec![arg],
                    distinct: false,
                    named_args: Vec::new(),
                    non_values: part
                        .iter()
                        .map(|part| NonValueArg {
                            position: 0,
                            value: NonValue::Unit(*part),
                        })
                        .collect(),
                    span: *span,
                };
                // A field the dialect names no part is not held.
                Ok(match part {
                    Some(_) => lowered,
                    None => self.partly_held(lowered),
                })
            }
            // ── POSITION(needle IN haystack) ─────────────────────────
            AstExpr::Position {
                needle,
                haystack,
                span,
                ..
            } => {
                let lowered_needle = self.lower_expr_or_opaque_local(needle, aliases)?;
                let lowered_haystack = self.lower_expr_or_opaque_local(haystack, aliases)?;
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("POSITION", None, *span),
                    args: vec![lowered_needle, lowered_haystack],
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                })
            }
            // ── MATCH(cols) AGAINST (search [modifier]) ──────────────
            // Modelled as a FuncCall wrapping the lowered MATCH call and
            // the search expression so column refs in both are tracked by
            // lineage / taint. The search modifier is a keyword argument
            // after them.
            AstExpr::MatchAgainst {
                match_call,
                search,
                modifier,
                span,
                ..
            } => {
                let lowered_match = self.lower_expr_or_opaque_local(match_call, aliases)?;
                let lowered_search = self.lower_expr_or_opaque_local(search, aliases)?;
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("MATCH_AGAINST", None, *span),
                    args: vec![lowered_match, lowered_search],
                    distinct: false,
                    named_args: Vec::new(),
                    non_values: modifier
                        .iter()
                        .map(|modifier| NonValueArg {
                            position: 2,
                            value: NonValue::Keyword(crate::ast::ArgKeyword::TextSearch(
                                modifier.kind,
                            )),
                        })
                        .collect(),
                    span: *span,
                })
            }
            // SQL Server full-text predicate: a call whose keyword argument
            // says which, how many of its arguments are the columns, and
            // whether a language term is last.
            AstExpr::FullTextPredicate {
                kind,
                columns,
                search,
                language,
                span,
                ..
            } => {
                let mut args = Vec::new();
                let listed = match columns {
                    crate::ast::AstFullTextColumns::All(_) => None,
                    crate::ast::AstFullTextColumns::Listed(listed) => {
                        for column in listed {
                            args.push(self.lower_expr_or_opaque_local(column, aliases)?);
                        }
                        Some(u32::try_from(listed.len()).unwrap_or(u32::MAX))
                    }
                };
                args.push(self.lower_expr_or_opaque_local(search, aliases)?);
                if let Some(language) = language {
                    args.push(self.lower_expr_or_opaque_local(language, aliases)?);
                }
                let name = match kind {
                    crate::ast::AstFullTextKind::Contains => "CONTAINS",
                    crate::ast::AstFullTextKind::Freetext => "FREETEXT",
                };
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved(name, None, *span),
                    args,
                    distinct: false,
                    named_args: Vec::new(),
                    non_values: vec![NonValueArg {
                        position: 0,
                        value: NonValue::Keyword(crate::ast::ArgKeyword::FullText {
                            kind: *kind,
                            columns: listed,
                            language: language.is_some(),
                        }),
                    }],
                    span: *span,
                })
            }
            // ── TRIM([spec] [chars] FROM source) ─────────────────────
            // Modelled as a FuncCall so inner column refs (chars + source)
            // are tracked by lineage / nullability / taint. The side
            // trimmed is a keyword argument before them.
            AstExpr::Trim {
                spec,
                chars,
                source,
                span,
                ..
            } => {
                let mut args = Vec::with_capacity(2);
                if let Some(chars_expr) = chars {
                    args.push(self.lower_expr_or_opaque_local(chars_expr, aliases)?);
                }
                args.push(self.lower_expr_or_opaque_local(source, aliases)?);
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("TRIM", None, *span),
                    args,
                    distinct: false,
                    named_args: Vec::new(),
                    non_values: spec
                        .iter()
                        .map(|(side, _)| NonValueArg {
                            position: 0,
                            value: NonValue::Keyword(crate::ast::ArgKeyword::Trim(*side)),
                        })
                        .collect(),
                    span: *span,
                })
            }
            // ── SUBSTRING(source FROM start [FOR length]) ────────────
            AstExpr::Substring {
                source,
                from,
                for_len,
                span,
                ..
            } => {
                let mut args = Vec::with_capacity(3);
                args.push(self.lower_expr_or_opaque_local(source, aliases)?);
                if let Some(from_expr) = from {
                    args.push(self.lower_expr_or_opaque_local(from_expr, aliases)?);
                }
                if let Some(for_expr) = for_len {
                    args.push(self.lower_expr_or_opaque_local(for_expr, aliases)?);
                }
                let lowered = ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("SUBSTRING", None, *span),
                    args,
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                };
                // A length alone is held where a start alone would be.
                Ok(match (from, for_len) {
                    (None, Some(_)) => self.partly_held(lowered),
                    (None, None) | (Some(_), None) | (Some(_), Some(_)) => lowered,
                })
            }
            // ── expr AT TIME ZONE zone / AT LOCAL ────────────────────
            AstExpr::AtTimeZone {
                expr, zone, span, ..
            } => {
                let left = Box::new(self.lower_expr_or_opaque_local(expr, aliases)?);
                match zone {
                    Some(z) => {
                        let right = Box::new(self.lower_expr_or_opaque_local(z, aliases)?);
                        Ok(ScalarExpr::BinOp {
                            op: crate::ir::scalar::BinOpKind::AtTimeZone,
                            left,
                            right,
                            span: *span,
                        })
                    }
                    None => Ok(ScalarExpr::UnaryOp {
                        op: crate::ir::scalar::UnaryOpKind::AtLocal,
                        arg: left,
                        span: *span,
                    }),
                }
            }
            // ── ROW(e, e, ...) / (e, e, ...) row constructor ─────────
            AstExpr::RowConstructor { elements, span, .. } => {
                let mut lowered = Vec::with_capacity(elements.len());
                for e in elements {
                    lowered.push(self.lower_expr_or_opaque_local(e, aliases)?);
                }
                Ok(ScalarExpr::Row {
                    elements: lowered,
                    span: *span,
                })
            }
            // ── expr COLLATE spec ─────────────────────────────────────
            // The collation spec is owned by the syntax layer; model as
            // a unary operator so the inner column refs are visible.
            AstExpr::Collate { expr, span, .. } => {
                let arg = Box::new(self.lower_expr_or_opaque_local(expr, aliases)?);
                // The collation is in neither the AST nor the plan.
                Ok(self.partly_held(ScalarExpr::UnaryOp {
                    op: crate::ir::scalar::UnaryOpKind::Collate,
                    arg,
                    span: *span,
                }))
            }
            // ── Scalar subquery ──────────────────────────────────────
            AstExpr::ScalarSubquery { subquery, span, .. } => {
                let plan = self
                    .lower_stmt_as_subquery(subquery, aliases)
                    .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
                Ok(ScalarExpr::ScalarSubquery {
                    subquery: Box::new(plan),
                    correlates_with: vec![],
                    span: *span,
                    function_input: false,
                })
            }
            // ── EXISTS (subquery) ─────────────────────────────────────
            AstExpr::ExistsSubquery {
                subquery,
                negated,
                span,
                ..
            } => {
                let plan = self
                    .lower_stmt_as_subquery(subquery, aliases)
                    .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
                Ok(ScalarExpr::Exists {
                    subquery: Box::new(plan),
                    correlates_with: vec![],
                    negated: *negated,
                    span: *span,
                })
            }
            // ── [NOT] IN (subquery) ───────────────────────────────────
            // `x IN (SELECT ...)` is semantically equivalent to
            // `x = ANY (SELECT ...)`. The negation lifts directly into
            // the typed `negated: bool` field on `QuantifiedCmp` (no
            // `UnaryOp(Not, ...)` wrap) — mirroring the existing
            // `InList { negated, .. }` / `Between { negated, .. }` /
            // `Exists { negated, .. }` discipline.
            AstExpr::InSubquery {
                expr,
                subquery,
                negated,
                span,
                ..
            } => {
                if let Some(elements) = expr.row_elements(self.source) {
                    let (row, plan) = self.lower_compared_row(&elements, subquery, aliases)?;
                    return Ok(ScalarExpr::RowCmp {
                        op: crate::ir::scalar::ComparisonOp::Eq,
                        quantifier: Some(crate::ir::scalar::Quantifier::Any),
                        negated: *negated,
                        left: row,
                        left_span: expr.span(),
                        subquery: Box::new(plan),
                        correlates_with: Vec::new(),
                        subquery_span: subquery.span(),
                        span: *span,
                    });
                }
                let lhs = self.lower_expr(expr, aliases)?;
                let plan = self
                    .lower_stmt_as_subquery(subquery, aliases)
                    .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
                Ok(ScalarExpr::QuantifiedCmp {
                    op: crate::ir::scalar::ComparisonOp::Eq,
                    quantifier: crate::ir::scalar::Quantifier::Any,
                    negated: *negated,
                    left: Box::new(lhs),
                    right: crate::ir::scalar::QuantifiedRhs::Subquery(Box::new(plan), vec![]),
                    span: *span,
                })
            }
            // ── expr = ANY/ALL (subquery) ─────────────────────────────
            AstExpr::QuantifiedSubquery {
                left,
                operator,
                quantifier,
                subquery,
                span,
                ..
            } => {
                let q = match quantifier {
                    crate::ast::AstQuantifier::Any => crate::ir::scalar::Quantifier::Any,
                    crate::ast::AstQuantifier::All => crate::ir::scalar::Quantifier::All,
                };
                let cmp_op = match ast_binop_to_comparison_op(*operator) {
                    Some(c) => c,
                    None => {
                        // SQL grammar guarantees the head of a quantified
                        // subquery is a comparison operator. The parser
                        // never constructs `AstExpr::QuantifiedSubquery`
                        // with a non-comparison `operator`; if this fires,
                        // the parser invariant has been violated upstream.
                        panic!(
                            "lower_expr: quantified subquery operator {:?} is not a comparison; parser invariant violated",
                            operator
                        );
                    }
                };
                if let Some(elements) = left.row_elements(self.source) {
                    let (row, plan) = self.lower_compared_row(&elements, subquery, aliases)?;
                    return Ok(ScalarExpr::RowCmp {
                        op: cmp_op,
                        quantifier: Some(q),
                        negated: false,
                        left: row,
                        left_span: left.span(),
                        subquery: Box::new(plan),
                        correlates_with: Vec::new(),
                        subquery_span: subquery.span(),
                        span: *span,
                    });
                }
                let lhs = self.lower_expr(left, aliases)?;
                let plan = self
                    .lower_stmt_as_subquery(subquery, aliases)
                    .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
                Ok(ScalarExpr::QuantifiedCmp {
                    op: cmp_op,
                    quantifier: q,
                    negated: false,
                    left: Box::new(lhs),
                    right: crate::ir::scalar::QuantifiedRhs::Subquery(Box::new(plan), vec![]),
                    span: *span,
                })
            }
            // ── expr = ANY/ALL (array) ────────────────────────────────
            AstExpr::QuantifiedArray {
                left,
                operator,
                quantifier,
                array,
                span,
                ..
            } => {
                let quantifier = match quantifier {
                    crate::ast::AstQuantifier::Any => crate::ir::scalar::Quantifier::Any,
                    crate::ast::AstQuantifier::All => crate::ir::scalar::Quantifier::All,
                };
                // The parser builds the node for a comparison only.
                let Some(op) = ast_binop_to_comparison_op(*operator) else {
                    return Ok(ScalarExpr::Opaque {
                        span: *span,
                        reason: crate::ir::scalar::OpaqueScalarReason::QuantifierWithoutComparison,
                    });
                };
                Ok(ScalarExpr::QuantifiedCmp {
                    op,
                    quantifier,
                    negated: false,
                    left: Box::new(self.lower_expr(left, aliases)?),
                    right: crate::ir::scalar::QuantifiedRhs::Array(Box::new(
                        self.lower_expr(array, aliases)?,
                    )),
                    span: *span,
                })
            }
            // ── Array subscript / semi-structured field access ────────
            // expr[idx] — lower base and index; represent as FieldAccess
            // with an index step if index is an integer literal, otherwise
            // IndexExpr.
            AstExpr::ArraySubscript {
                base, index, span, ..
            } => {
                let base_lowered = self.lower_expr(base, aliases)?;
                let index_lowered = self.lower_expr(index, aliases)?;
                let step = crate::ir::scalar::FieldStep::IndexExpr(Box::new(index_lowered));
                Ok(ScalarExpr::FieldAccess {
                    base: Box::new(base_lowered),
                    path: vec![step],
                    cast: None,
                    span: *span,
                })
            }
            AstExpr::ArraySlice {
                base,
                lower,
                upper,
                span,
                ..
            } => {
                let base_lowered = self.lower_expr(base, aliases)?;
                let mut bound = |written: &Option<Box<AstExpr>>| {
                    written
                        .as_deref()
                        .map(|expr| self.lower_expr(expr, aliases).map(Box::new))
                        .transpose()
                };
                let lower = bound(lower)?;
                let upper = bound(upper)?;
                Ok(ScalarExpr::FieldAccess {
                    base: Box::new(base_lowered),
                    path: vec![crate::ir::scalar::FieldStep::Slice { lower, upper }],
                    cast: None,
                    span: *span,
                })
            }
            // ── Colon field access: expr:field ────────────────────────
            AstExpr::ObjectFieldColon {
                base,
                field_span,
                span,
                ..
            } => {
                let base_lowered = self.lower_expr(base, aliases)?;
                let name = slice_span(self.source, *field_span)
                    .unwrap_or("")
                    .to_string();
                Ok(ScalarExpr::FieldAccess {
                    base: Box::new(base_lowered),
                    path: vec![crate::ir::scalar::FieldStep::Field(name)],
                    cast: None,
                    span: *span,
                })
            }
            // ── Bracket field access: expr['field'] ───────────────────
            AstExpr::ObjectFieldBracket {
                base, field, span, ..
            } => {
                let base_lowered = self.lower_expr(base, aliases)?;
                let field_lowered = self.lower_expr(field, aliases)?;
                let step = crate::ir::scalar::FieldStep::IndexExpr(Box::new(field_lowered));
                Ok(ScalarExpr::FieldAccess {
                    base: Box::new(base_lowered),
                    path: vec![step],
                    cast: None,
                    span: *span,
                })
            }
            // ── Dot field access: expr.field ──────────────────────────
            AstExpr::ObjectFieldDot {
                base,
                field_span,
                span,
                ..
            } => {
                let base_lowered = self.lower_expr(base, aliases)?;
                let name = slice_span(self.source, *field_span)
                    .unwrap_or("")
                    .to_string();
                Ok(ScalarExpr::FieldAccess {
                    base: Box::new(base_lowered),
                    path: vec![crate::ir::scalar::FieldStep::Field(name)],
                    cast: None,
                    span: *span,
                })
            }
            // ── Array literal: [e, e, ...] ────────────────────────────
            // Modelled as FuncCall(ARRAY, elements) so all element
            // column refs are tracked by IR analyses.
            AstExpr::Array {
                elements,
                has_array_keyword,
                span,
                ..
            } => {
                let mut args = Vec::with_capacity(elements.len());
                for el in elements {
                    args.push(self.lower_expr_or_opaque_local(el, aliases)?);
                }
                let lowered = ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("ARRAY", None, *span),
                    args,
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                };
                // After the keyword an element type may be written, which
                // is in neither the AST nor the plan.
                Ok(if *has_array_keyword {
                    self.partly_held(lowered)
                } else {
                    lowered
                })
            }
            // ── Object literal: {k: v, ...} ───────────────────────────
            // Modelled as FuncCall(OBJECT_CONSTRUCT, [k, v, ...]) so
            // all value column refs are visible to IR analyses.
            AstExpr::Object { entries, span, .. } => {
                let mut args = Vec::with_capacity(entries.len() * 2);
                for (k, v) in entries {
                    args.push(self.lower_expr_or_opaque_local(k, aliases)?);
                    args.push(self.lower_expr_or_opaque_local(v, aliases)?);
                }
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("OBJECT_CONSTRUCT", None, *span),
                    args,
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                })
            }
            // ── Bind parameter placeholder: ? ──────────────────────────
            // The variable the statement running the text binds a value to;
            // any other text the parser keeps so is a value not known.
            AstExpr::Placeholder { span, .. } => {
                let marker = slice_span(self.source, *span)
                    .and_then(|written| crate::ir::variable::marker_key(written, span.start));
                Ok(match marker {
                    Some(marker) => self.marker_read(marker, *span),
                    None => ScalarExpr::Lit {
                        value: Lit::Variant("?".to_string()),
                        span: *span,
                    },
                })
            }
            // ── Positional column ref: $2, qualifier.$2 ───────────────
            AstExpr::PositionRef {
                qualifier,
                dollar_span,
                index_span,
                ..
            } if qualifier.is_some() || dollar_span.start < dollar_span.end => {
                let qualifier = qualifier.as_ref().map(|q| q.span);
                Ok(self.lower_positional_column(qualifier, *dollar_span, *index_span))
            }
            // A `GROUP BY` integer that names no select item lowering
            // can count to: a column of the select list the plan does
            // not hold.
            AstExpr::PositionRef { .. } => Ok(ScalarExpr::Opaque {
                span: expr.span(),
                reason: crate::ir::scalar::OpaqueScalarReason::GroupByPosition,
            }),
            // ── PRIOR expr (hierarchical queries) ─────────────────────
            // UnaryOp preserves the inner column refs for taint/lineage.
            AstExpr::Prior { expr, span, .. } => {
                let arg = Box::new(self.lower_expr_or_opaque_local(expr, aliases)?);
                Ok(ScalarExpr::UnaryOp {
                    op: crate::ir::scalar::UnaryOpKind::Prior,
                    arg,
                    span: *span,
                })
            }
            // `CONNECT_BY_ROOT expr`: the root row's value of `expr`, read
            // as a call over it, so its columns are read.
            AstExpr::ConnectByRoot { expr, span, .. } => {
                let lowered = self.lower_expr_or_opaque_local(expr, aliases)?;
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved("CONNECT_BY_ROOT", None, *span),
                    args: vec![lowered],
                    distinct: false,
                    named_args: Vec::new(),
                    non_values: Vec::new(),
                    span: *span,
                })
            }
            // ── Spread: ** expr ───────────────────────────────────────
            AstExpr::Spread { expr, span, .. } => {
                let arg = Box::new(self.lower_expr_or_opaque_local(expr, aliases)?);
                Ok(ScalarExpr::UnaryOp {
                    op: crate::ir::scalar::UnaryOpKind::Spread,
                    arg,
                    span: *span,
                })
            }
            // ── A name written with IDENTIFIER(…) ─────────────────────
            // The column its parts name, its qualifier given as text; where
            // a part's text is not known at the statement, opaque.
            AstExpr::IdentifierName { name, span, .. } => {
                let parts = crate::ir::utils::identifier_name_parts(self.source, name);
                match parts.as_deref().and_then(<[String]>::split_last) {
                    Some((column, qualifier)) => {
                        let qualifier = (!qualifier.is_empty()).then(|| qualifier.join("."));
                        Ok(self.lower_column_named(qualifier.as_deref(), column, *span, aliases))
                    }
                    None => Ok(ScalarExpr::Opaque {
                        span: *span,
                        reason: crate::ir::scalar::OpaqueScalarReason::NameAtRunTime,
                    }),
                }
            }
            // ── Scripting variable ref: :my_var ───────────────────────
            // A parameter marker the caller binds is the value bound to it;
            // any other is a named variant literal, with no column refs.
            AstExpr::ScriptingVarRef {
                name_span, span, ..
            } => {
                let name = slice_span(self.source, *name_span)
                    .unwrap_or(":var")
                    .to_string();
                let bound = crate::ir::statement_values::bound_in_force(
                    &crate::ir::dynamic_sql::variable_key(&name),
                );
                Ok(match bound {
                    Some(bound) => ScalarExpr::Lit {
                        value: bound_literal(bound),
                        span: *span,
                    },
                    None => {
                        let key = crate::ir::dynamic_sql::variable_key(&name);
                        self.variable_read(key, &name, false, *span)
                    }
                })
            }
            // ── Session variable ref: $my_var ─────────────────────────
            // A value, not a column; modelled as the scripting variable
            // is, named as written.
            AstExpr::SessionVarRef { span, .. } => {
                let name = slice_span(self.source, *span).unwrap_or("$var").to_string();
                let key = crate::ir::dynamic_sql::variable_key(&name);
                Ok(self.variable_read(key, &name, true, *span))
            }
            // ── Star where a value goes ───────────────────────────────
            // `OBJECT_CONSTRUCT(*)`, `struct(t.*)`, `to_jsonb(t.*)`: the
            // row's columns. A select list's own star and `COUNT(*)` are
            // read before this.
            AstExpr::UnqualifiedStar { span, .. }
            | AstExpr::QualifiedStar { span, .. }
            | AstExpr::QualifiedStarFromExpr { span, .. } => {
                let star = self.lower_inline_star(expr, *span, aliases)?;
                let row = star.and_then(|star| self.row_of_star(star, *span));
                Ok(row.unwrap_or(ScalarExpr::Opaque {
                    span: *span,
                    reason: crate::ir::scalar::OpaqueScalarReason::StarInScalarPosition,
                }))
            }
            // ── TVF with schema clause: OPENJSON(...) WITH (...) ──────
            // The WITH schema clause is a result-schema declaration; the
            // inner func_call is already a FunctionCall and carries the
            // column refs. Lower it directly.
            AstExpr::TvfWithSchema { func_call, .. } => {
                // The declared schema is not held.
                let call = self.lower_expr(func_call, aliases)?;
                Ok(self.partly_held(call))
            }
            // ── Method call: expr.method(args) ───────────────────────
            // Modelled as FuncCall(method_name, [receiver, arg1, ...])
            // so all column refs (base + args) are visible to analyses.
            AstExpr::MethodCall {
                base,
                method_name_span,
                args,
                span,
                ..
            } => {
                let method_name = slice_span(self.source, *method_name_span)
                    .unwrap_or("method")
                    .to_string();
                let mut lowered_args = Vec::with_capacity(args.len() + 1);
                lowered_args.push(self.lower_expr_or_opaque_local(base, aliases)?);
                for a in args {
                    lowered_args.push(self.lower_expr_or_opaque_local(a, aliases)?);
                }
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved(method_name, None, *method_name_span),
                    args: lowered_args,
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                })
            }
            // `NEXT VALUE FOR seq`: a call that advances the sequence, the
            // sequence named as PostgreSQL's `nextval('seq')` names it.
            AstExpr::NextValueFor {
                keywords_span,
                sequence,
                span,
                ..
            } => {
                let written = slice_span(self.source, sequence.span)
                    .unwrap_or("")
                    .to_string();
                let keywords = slice_span(self.source, *keywords_span)
                    .unwrap_or("NEXT VALUE FOR")
                    .to_string();
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved(keywords, None, *keywords_span),
                    args: vec![ScalarExpr::Lit {
                        value: Lit::Str(written),
                        span: sequence.span,
                    }],
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                })
            }
            // A static method is a function in its type's namespace.
            AstExpr::StaticMethodCall {
                type_span,
                method_name_span,
                args,
                span,
                ..
            } => {
                let method_name = slice_span(self.source, *method_name_span)
                    .unwrap_or("method")
                    .to_string();
                let type_name = slice_span(self.source, *type_span).map(str::to_string);
                let mut lowered_args = Vec::with_capacity(args.len());
                for a in args {
                    lowered_args.push(self.lower_expr_or_opaque_local(a, aliases)?);
                }
                Ok(ScalarExpr::FuncCall {
                    func: ResolvedFunc::unresolved(method_name, type_name, *method_name_span),
                    args: lowered_args,
                    distinct: false,
                    named_args: Vec::new(),
                    span: *span,
                    non_values: Vec::new(),
                })
            }
            // ── Subquery used as function argument ─────────────────────
            AstExpr::SubqueryArg { subquery, span, .. } => {
                let plan = self
                    .lower_stmt_as_subquery(subquery, aliases)
                    .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
                Ok(ScalarExpr::ScalarSubquery {
                    subquery: Box::new(plan),
                    correlates_with: vec![],
                    span: *span,
                    function_input: false,
                })
            }
            // ── Jinja conditional in expression position ──────────────
            AstExpr::JinjaConditional { span, .. } => Err(LowerError::opaque(
                *span,
                OpaqueReason::UnresolvedJinja { macro_name: None },
            )),
            // ── Parser error recovery node ────────────────────────────
            AstExpr::Error { span, .. } => Ok(ScalarExpr::Opaque {
                span: *span,
                reason: crate::ir::scalar::OpaqueScalarReason::ParseError,
            }),
            AstExpr::FunctionCall { .. } => self.lower_function_call(expr, aliases, None),
            AstExpr::WindowFn { .. } => self.lower_window_fn(expr, aliases),
            AstExpr::WindowExpr {
                base, window, span, ..
            } => self.lower_window_expr(base, window, *span, aliases),
        }
    }

    /// Lower an expression with "no aggregates" and "no windows"
    /// frames on top of the sink stacks. Used for sub-expressions that
    /// must not themselves contain set-reducing or analytic operators
    /// (`WHERE`, `GROUP BY`, `FILTER (WHERE …)`, `WITHIN GROUP`
    /// ordering, window frame bounds). The outer frames are preserved
    /// so the enclosing context resumes unchanged after the pop.
    pub(super) fn lower_expr_no_aggs(
        &mut self,
        expr: &AstExpr,
        aliases: Option<&AliasMap>,
    ) -> Result<ScalarExpr, LowerError> {
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let result = self.lower_expr(expr, aliases);
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        result
    }
}
