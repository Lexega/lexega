// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the text of a value is computed from, where the call or the query
//! that gives it is written ([`ValueOf`]).

use super::{
    call_evaluation, call_name, cuts_text, dialect_catalog, positional_argument, text_pieces,
    unparenthesized, HoleQuoting, TextFill, TextPiece,
};
use crate::ast::{
    AstExpr, AstFunctionArg, AstLiteral, AstProjectionKind, AstResultFormatKind, AstResultMode,
    AstSelect, AstStmt, BinaryOperator, ProjectionItemKind,
};
use crate::dialect::Dialect;
use crate::ir::catalog::{Determinism, FunctionCatalog, FunctionKind};
use crate::lexer::token::Span;

/// What the text of a value ([`TextPiece::Value`]) is computed from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ValueOf {
    /// The text of `pieces` with some of its ends cut off:
    /// `SUBSTRING(v, 1, LEN(v) - 1)`, `STUFF(v, 1, 2, '')`.
    Cut {
        pieces: Vec<TextPiece>,
        cut: TextCut,
    },
    /// What a query gives of its rows, `pieces` the text one row gives: that
    /// of one row, or, where `many`, of each in turn, `separator` between two
    /// (`STRING_AGG`, `FOR XML PATH('')`).
    Rows {
        pieces: Vec<TextPiece>,
        separator: Vec<TextPiece>,
        many: bool,
    },
    /// A call whose value depends on these arguments and on nothing else;
    /// `rearranges` where its text is made of characters of theirs alone.
    Call {
        arguments: Vec<Vec<TextPiece>>,
        rearranges: bool,
    },
    /// The column the name at the span names, whatever it holds.
    Column(Span),
    /// A number, a date, a time or an id: its text holds no quote.
    Plain,
}

impl ValueOf {
    /// The start of the text written at `at`, which this says what it is
    /// computed from, as much of it as a short type keeps: that of a plain
    /// value is one.
    pub(super) fn start(self, at: Span) -> Self {
        match self {
            ValueOf::Plain | ValueOf::Column(_) => self,
            ValueOf::Cut { .. } | ValueOf::Rows { .. } | ValueOf::Call { .. } => ValueOf::Call {
                arguments: vec![vec![TextPiece::Value {
                    at,
                    quoting: HoleQuoting::Raw,
                    of: Some(Box::new(self)),
                }]],
                rearranges: true,
            },
        }
    }
}

/// The functions whose every value is a number, a date or a time in each
/// dialect that has them.
const PLAIN: &[&str] = &[
    "ABS",
    "ASCII",
    "AVG",
    "BIT_LENGTH",
    "CEIL",
    "CEILING",
    "CHARACTER_LENGTH",
    "CHAR_LENGTH",
    "COUNT",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "DATEADD",
    "DATEDIFF",
    "DATEPART",
    "DATE_PART",
    "DAY",
    "DENSE_RANK",
    "EXP",
    "EXTRACT",
    "FLOOR",
    "GETDATE",
    "HOUR",
    "LEN",
    "LENGTH",
    "LOCALTIME",
    "LOCALTIMESTAMP",
    "MINUTE",
    "MOD",
    "MONTH",
    "NOW",
    "NTILE",
    "OCTET_LENGTH",
    "POWER",
    "QUARTER",
    "RAND",
    "RANDOM",
    "RANK",
    "ROUND",
    "ROW_NUMBER",
    "SECOND",
    "SIGN",
    "SQRT",
    "SUM",
    "SYSDATE",
    "YEAR",
];

/// The functions whose text is one of the texts given or made of characters of
/// theirs, or a plain value written as a format says.
const REARRANGE: &[&str] = &[
    "ANY_VALUE",
    "FIRST_VALUE",
    "FORMAT",
    "GREATEST",
    "LAG",
    "LAST_VALUE",
    "LEAD",
    "LEAST",
    "LEFT",
    "LOWER",
    "LPAD",
    "LTRIM",
    "MAX",
    "MIN",
    "NTH_VALUE",
    "NULLIF",
    "REVERSE",
    "RIGHT",
    "RPAD",
    "RTRIM",
    "SPLIT_PART",
    "STUFF",
    "SUBSTR",
    "SUBSTRING",
    "TO_CHAR",
    "TRIM",
    "UPPER",
];

/// Whether the bare word `name` gives a number, a date or a time where no
/// variable has the name: `@@ROWCOUNT`, `CURRENT_TIMESTAMP`.
pub fn gives_plain_value(name: &str, dialect: &dyn Dialect) -> bool {
    let words = ["CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP"];
    let words = words.iter().chain(&["LOCALTIME", "LOCALTIMESTAMP"]);
    words
        .chain(dialect.plain_system_variables())
        .any(|one| name.eq_ignore_ascii_case(one))
}

/// Whether every value of the function `name` is a number, a date, a time or an
/// id.
pub fn function_gives_plain_value(name: &str, dialect: &dyn Dialect) -> bool {
    PLAIN
        .iter()
        .chain(dialect.plain_value_functions())
        .any(|one| name.eq_ignore_ascii_case(one))
}

/// Whether the function `name` of `catalog`, given plain values alone, gives
/// one: its value is one of them or made of their characters.
pub fn keeps_plain_values(name: &str, catalog: &FunctionCatalog) -> bool {
    REARRANGE.iter().any(|one| name.eq_ignore_ascii_case(one))
        || call_evaluation(name, catalog).is_some()
}

/// `pieces`, each name in them, at any depth, that `plain` says names a column
/// of plain values read as one ([`ValueOf::Plain`]).
pub fn with_plain_values(pieces: Vec<TextPiece>, plain: &dyn Fn(Span) -> bool) -> Vec<TextPiece> {
    changed(pieces, &|piece| {
        let named = if let TextPiece::Variable {
            name,
            at,
            quoting: HoleQuoting::Raw,
            session: false,
            ..
        } = &piece
        {
            Some((*name, *at))
        } else if let TextPiece::Value {
            at, of: Some(of), ..
        } = &piece
        {
            match **of {
                ValueOf::Column(name) => Some((name, *at)),
                ValueOf::Cut { .. }
                | ValueOf::Rows { .. }
                | ValueOf::Call { .. }
                | ValueOf::Plain => None,
            }
        } else {
            None
        };
        match named {
            Some((name, at)) if plain(name) => TextPiece::Value {
                at,
                quoting: HoleQuoting::Raw,
                of: Some(Box::new(ValueOf::Plain)),
            },
            Some(_) | None => piece,
        }
    })
}

/// `pieces`, each as `change` gives it once those it is computed from are.
fn changed(pieces: Vec<TextPiece>, change: &dyn Fn(TextPiece) -> TextPiece) -> Vec<TextPiece> {
    let each = |pieces: Vec<TextPiece>| changed(pieces, change);
    let all = |pieces: Vec<Vec<TextPiece>>| pieces.into_iter().map(each).collect();
    pieces
        .into_iter()
        .map(|piece| {
            change(match piece {
                TextPiece::Value { at, quoting, of } => TextPiece::Value {
                    at,
                    quoting,
                    of: of.map(|of| {
                        Box::new(match *of {
                            ValueOf::Cut { pieces, cut } => ValueOf::Cut {
                                pieces: each(pieces),
                                cut: TextCut {
                                    start_of: each(cut.start_of),
                                    before: each(cut.before),
                                    after: each(cut.after),
                                    ..cut
                                },
                            },
                            ValueOf::Rows {
                                pieces,
                                separator,
                                many,
                            } => ValueOf::Rows {
                                pieces: each(pieces),
                                separator: each(separator),
                                many,
                            },
                            ValueOf::Call {
                                arguments,
                                rearranges,
                            } => ValueOf::Call {
                                arguments: all(arguments),
                                rearranges,
                            },
                            ValueOf::Column(name) => ValueOf::Column(name),
                            ValueOf::Plain => ValueOf::Plain,
                        })
                    }),
                },
                TextPiece::Rewritten {
                    at,
                    quoting,
                    pieces,
                    fill,
                } => TextPiece::Rewritten {
                    at,
                    quoting,
                    pieces: each(pieces),
                    fill: fill.map(|fill| {
                        Box::new(TextFill {
                            written: each(fill.written),
                            ..*fill
                        })
                    }),
                },
                TextPiece::Choice { at, choices } => TextPiece::Choice {
                    at,
                    choices: all(choices),
                },
                TextPiece::Literal(_)
                | TextPiece::QuotedLiteral(_)
                | TextPiece::QuotedName(_)
                | TextPiece::TemplateText { .. }
                | TextPiece::Verbatim(_)
                | TextPiece::Character { .. }
                | TextPiece::Variable { .. }
                | TextPiece::Break => piece,
            })
        })
        .collect()
}

/// How much of a text a call cuts off, and what it writes there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TextCut {
    /// How many characters go from the text's start, and as many more as the
    /// text of `start_of` has, none where it is empty: `LEN(@head)`.
    pub start: usize,
    pub start_of: Vec<TextPiece>,
    /// How many go from its end.
    pub end: usize,
    /// Whether the blanks at the text's end are not counted: T-SQL's `LEN`
    /// leaves them out, so they go before the characters of `end`, and add to
    /// those of `start` where that is counted from the end.
    pub blanks: bool,
    /// The text written before what is left, and after it.
    pub before: Vec<TextPiece>,
    pub after: Vec<TextPiece>,
}

/// What the value of `expr` is computed from, read as `dialect` reads it;
/// `None` where that is not known.
pub(super) fn value_of(expr: &AstExpr, source: &str, dialect: &dyn Dialect) -> Option<ValueOf> {
    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let _frame = crate::ir::lower::enter_nested()?;
    let reader = Reader { source, dialect };
    if let AstExpr::Ident { column_ref, .. } = expr {
        Some(ValueOf::Column(column_ref.name.span))
    } else if let AstExpr::FunctionCall {
        func_name, args, ..
    } = expr
    {
        let written = source.get(func_name.span.start as usize..func_name.span.end as usize)?;
        let name = call_name(written)?;
        if reader.plain(name.as_str()) {
            return Some(ValueOf::Plain);
        }
        // A word of the call's own is no value.
        let args: Vec<&AstExpr> = args
            .iter()
            .filter(|arg| !matches!(***arg, AstFunctionArg::NonValue { .. }))
            .map(|arg| positional_argument(arg))
            .collect::<Option<_>>()?;
        reader.call(name.as_str(), &args)
    } else if let AstExpr::Substring {
        source: text,
        from: Some(from),
        for_len,
        ..
    } = expr
    {
        let args: Vec<&AstExpr> = [&**text, &**from]
            .into_iter()
            .chain(for_len.as_deref())
            .collect();
        reader.call("SUBSTRING", &args)
    } else if let AstExpr::ScalarSubquery { subquery, .. } = expr {
        reader.rows(subquery)
    } else if let AstExpr::MethodCall {
        base,
        method_name_span,
        args,
        ..
    } = expr
    {
        reader.xml_text(base, *method_name_span, args)
    } else if let AstExpr::ArraySubscript { base, .. } = expr {
        // One of the array's elements, whichever.
        Some(ValueOf::Call {
            arguments: vec![reader.pieces(base)],
            rearranges: false,
        })
    } else if let AstExpr::Array { elements, .. } = expr {
        let elements: Vec<_> = elements.iter().map(|each| reader.pieces(each)).collect();
        (!elements.is_empty()).then_some(ValueOf::Call {
            arguments: elements,
            rearranges: false,
        })
    } else if let AstExpr::WindowFn { func_name, .. } = expr {
        let name = call_name(reader.written(func_name.span))?;
        reader.plain(name.as_str()).then_some(ValueOf::Plain)
    } else if let AstExpr::Extract { .. } | AstExpr::Position { .. } = expr {
        Some(ValueOf::Plain)
    } else if let AstExpr::BinaryOp {
        operator: BinaryOperator::Minus,
        ..
    } = expr
    {
        dialect
            .minus_gives_a_plain_value()
            .then_some(ValueOf::Plain)
    } else {
        None
    }
}

struct Reader<'a> {
    source: &'a str,
    dialect: &'a dyn Dialect,
}

impl Reader<'_> {
    fn pieces(&self, expr: &AstExpr) -> Vec<TextPiece> {
        text_pieces(expr, self.source, self.dialect)
    }

    fn written(&self, span: Span) -> &str {
        self.source
            .get(span.start as usize..span.end as usize)
            .unwrap_or("")
    }

    /// Whether every value of the function `name` is plain.
    fn plain(&self, name: &str) -> bool {
        function_gives_plain_value(name, self.dialect)
    }

    fn call(&self, name: &str, args: &[&AstExpr]) -> Option<ValueOf> {
        let is = |names: &[&str]| names.iter().any(|one| name.eq_ignore_ascii_case(one));
        // Where it writes values into a template, that is read as the text.
        if is(&["FORMAT"]) && self.dialect.format_function_builds_sql() {
            return None;
        }
        if is(&["STRING_AGG", "LISTAGG"]) {
            let (value, separator) = match args {
                [value] => (value, Vec::new()),
                [value, separator] => (value, self.pieces(separator)),
                [..] => return None,
            };
            return Some(ValueOf::Rows {
                pieces: self.columns_as_values(self.pieces(value)),
                separator,
                many: true,
            });
        }
        if let ([array, _], true) = (args, is(&["GET"])) {
            return Some(ValueOf::Call {
                arguments: vec![self.pieces(array)],
                rearranges: false,
            });
        }
        if let Some(cut) = self.cut(name, args) {
            return Some(ValueOf::Cut {
                pieces: self.pieces(args.first()?),
                cut,
            });
        }
        let catalog = dialect_catalog(self.dialect);
        let signature = catalog.lookup(name).and_then(|id| catalog.signature(id));
        // A plain value written as a format says: what the format writes itself
        // holds no quote either.
        if let ([value, format], true) = (args, is(&["FORMAT", "TO_CHAR", "DATE_FORMAT"])) {
            let format = crate::ir::span_extract::string_literal_value(
                self.written(unparenthesized(format).span()),
            );
            if format.is_some_and(|format| !format.contains(['\'', '"', '[', ']', '`', '\\'])) {
                return Some(ValueOf::Call {
                    arguments: vec![self.pieces(value)],
                    rearranges: true,
                });
            }
        }
        let rearranges = is(REARRANGE);
        let computes = rearranges
            || signature.is_some_and(|signature| {
                signature.kind == FunctionKind::Scalar
                    && signature.determinism == Determinism::Deterministic
            });
        (computes && !args.is_empty()).then(|| ValueOf::Call {
            arguments: args.iter().map(|arg| self.pieces(arg)).collect(),
            rearranges,
        })
    }

    /// What the call of `name` cuts off its first argument, where it says how
    /// many characters go from an end of it.
    fn cut(&self, name: &str, args: &[&AstExpr]) -> Option<TextCut> {
        let is = |names: &[&str]| names.iter().any(|one| name.eq_ignore_ascii_case(one));
        let text = args.first()?;
        match args {
            [_, from] if is(&["SUBSTRING", "SUBSTR"]) => Some(TextCut {
                start: self.number(from)?.checked_sub(1)?,
                ..TextCut::default()
            }),
            [_, from, length] if is(&["SUBSTRING", "SUBSTR"]) => {
                let from = self.number(from)?;
                if from == 0 && !self.dialect.substring_counts_before_the_first() {
                    return None;
                }
                let (less, blanks) = self.less_than_length(length, text)?;
                // The last character kept is `from + length - 1`.
                let end = (less + 1).saturating_sub(from);
                Some(TextCut {
                    start: from.saturating_sub(1),
                    end,
                    blanks: blanks && end > 0,
                    ..TextCut::default()
                })
            }
            [_, length] if is(&["LEFT"]) => {
                let (end, blanks) = self.less_than_length(length, text)?;
                Some(TextCut {
                    end,
                    blanks,
                    ..TextCut::default()
                })
            }
            [_, length] if is(&["RIGHT"]) => {
                let (start, blanks) = self.less_than_length(length, text)?;
                Some(TextCut {
                    start,
                    blanks,
                    ..TextCut::default()
                })
            }
            [_, from, count, written] if is(&["STUFF"]) => {
                if self.number(from) == Some(1) {
                    let (start, start_of) = match self.number(count) {
                        Some(count) => (count, Vec::new()),
                        None => (0, self.pieces(self.measured(count)?.1)),
                    };
                    return Some(TextCut {
                        start,
                        start_of,
                        before: self.pieces(written),
                        ..TextCut::default()
                    });
                }
                let count = self.number(count)?;
                // From `LEN(v) - k` on: the last `k + 1`.
                let (less, blanks) = self.less_than_length(from, text)?;
                (count > less).then(|| TextCut {
                    end: less + 1,
                    blanks,
                    after: self.pieces(written),
                    ..TextCut::default()
                })
            }
            [..] => None,
        }
    }

    /// The whole number `expr` writes.
    fn number(&self, expr: &AstExpr) -> Option<usize> {
        if let AstExpr::Literal {
            literal: AstLiteral::Number { span, .. },
            ..
        } = unparenthesized(expr)
        {
            self.written(*span).trim().parse().ok()
        } else {
            None
        }
    }

    /// How many less than the length of `text` the number `expr` is, where it
    /// is `LEN(text)` or that less a number, and whether that length leaves
    /// out the blanks at the text's end.
    fn less_than_length(&self, expr: &AstExpr, text: &AstExpr) -> Option<(usize, bool)> {
        let expr = unparenthesized(expr);
        if let AstExpr::BinaryOp {
            left,
            operator: BinaryOperator::Minus,
            right,
            ..
        } = expr
        {
            let _frame = crate::ir::lower::enter_nested()?;
            let (less, blanks) = self.less_than_length(left, text)?;
            return Some((less.checked_add(self.number(right)?)?, blanks));
        }
        let (blanks, measured) = self.measured(expr)?;
        self.same(measured, text).then_some((0, blanks))
    }

    /// The text whose length the call `expr` gives, and whether that length
    /// leaves out the blanks at its end.
    fn measured<'e>(&self, expr: &'e AstExpr) -> Option<(bool, &'e AstExpr)> {
        let AstExpr::FunctionCall {
            func_name, args, ..
        } = unparenthesized(expr)
        else {
            return None;
        };
        let name = call_name(self.written(func_name.span))?;
        let is = |one: &str| name.as_str().eq_ignore_ascii_case(one);
        let [arg] = args.as_slice() else {
            return None;
        };
        let measures = ["LEN", "LENGTH", "CHAR_LENGTH", "CHARACTER_LENGTH"]
            .into_iter()
            .any(is);
        let blanks = is("LEN") && self.dialect.len_leaves_out_end_blanks();
        Some((blanks, positional_argument(arg).filter(|_| measures)?))
    }

    /// Whether the two are written alike.
    fn same(&self, one: &AstExpr, other: &AstExpr) -> bool {
        let plain = |expr: &AstExpr| -> String {
            self.written(unparenthesized(expr).span())
                .split_whitespace()
                .flat_map(|word| word.chars())
                .collect()
        };
        plain(one).eq_ignore_ascii_case(&plain(other))
    }

    /// The rows of the subquery `query`, which reads a table: its one row, or
    /// each that `FOR XML PATH('')` writes after the other.
    fn rows(&self, query: &AstStmt) -> Option<ValueOf> {
        let AstStmt::Select(select) = query else {
            return None;
        };
        if select.from.is_empty() {
            return None;
        }
        let AstProjectionKind::Columns(items) = &select.projection.kind else {
            return None;
        };
        let [item] = items.as_slice() else {
            return None;
        };
        let ProjectionItemKind::SelectItem(item) = &item.kind else {
            return None;
        };
        let name = item.alias.as_ref().and_then(|alias| alias.name());
        let many = match &select.for_json_xml {
            None => false,
            Some(_) if self.writes_rows_in_turn(select, name.map(|name| name.span)) => true,
            Some(_) => return None,
        };
        let pieces = self.columns_as_values(self.pieces(&item.expr));
        // One plain value, however short a type it is converted to.
        if let ([TextPiece::Value { of: Some(of), .. }], false) = (pieces.as_slice(), many) {
            if **of == ValueOf::Plain {
                return Some(ValueOf::Plain);
            }
        }
        Some(ValueOf::Rows {
            pieces,
            separator: Vec::new(),
            many,
        })
    }

    /// Whether `select`'s result is the text of its rows with no tag around
    /// one: `FOR XML PATH('')`, its column, named at `name` where it is, given
    /// no name or that of a text node.
    fn writes_rows_in_turn(&self, select: &AstSelect, name: Option<Span>) -> bool {
        let Some(format) = &select.for_json_xml else {
            return false;
        };
        let path =
            format.kind == AstResultFormatKind::Xml && format.mode == Some(AstResultMode::Path);
        let row = self.written(format.span).split_once('(').and_then(|rest| {
            let (argument, _) = rest.1.split_once(')')?;
            crate::ir::span_extract::string_literal_value(argument)
        });
        let untagged = name.is_none_or(|name| {
            let name = self.written(name);
            ["[text()]", "[data()]", "\"text()\"", "\"data()\""]
                .iter()
                .any(|node| name.eq_ignore_ascii_case(node))
        });
        path && row.as_deref() == Some("") && untagged
    }

    /// The text of `(SELECT … FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)')`:
    /// that of the query's rows.
    fn xml_text(&self, base: &AstExpr, method: Span, args: &[AstExpr]) -> Option<ValueOf> {
        let [path, kind] = args else {
            return None;
        };
        let literal = |expr: &AstExpr| {
            crate::ir::span_extract::string_literal_value(self.written(expr.span()))
        };
        let whole = [".", "text()[1]", "./text()[1]", "(./text())[1]", "(.)[1]"]
            .contains(&literal(path)?.trim());
        if !whole
            || !self.written(method).eq_ignore_ascii_case("value")
            || cuts_text(&literal(kind)?, self.dialect)
        {
            return None;
        }
        let AstExpr::ScalarSubquery { subquery, .. } = unparenthesized(base) else {
            return None;
        };
        let rows = self.rows(subquery)?;
        matches!(rows, ValueOf::Rows { many: true, .. }).then_some(rows)
    }

    /// `pieces`, written in a query, each bare name in them a column's value:
    /// a variable there is marked (`@v`, `:v`, `$v`).
    fn columns_as_values(&self, pieces: Vec<TextPiece>) -> Vec<TextPiece> {
        changed(pieces, &|piece| {
            if let TextPiece::Variable {
                name,
                at,
                quoting,
                session: false,
                cut,
            } = piece
            {
                if !self.marked(name) {
                    return TextPiece::Value {
                        at,
                        quoting: if cut { HoleQuoting::Raw } else { quoting },
                        of: (cut || quoting == HoleQuoting::Raw)
                            .then(|| Box::new(ValueOf::Column(name))),
                    };
                }
            }
            piece
        })
    }

    /// Whether the name at `name` is marked a variable's.
    fn marked(&self, name: Span) -> bool {
        let before = self.source.get(..name.start as usize).unwrap_or("");
        self.written(name).starts_with('@') || before.ends_with([':', '$'])
    }
}
