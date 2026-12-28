// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the text of a value is computed from, where the call or the query
//! that gives it is written ([`ValueOf`]).

use super::{
    call_evaluation, call_name, cuts_text, dialect_catalog, is_code_page_type, positional_argument,
    text_pieces_with, type_written, unparenthesized, writes_digits, HoleQuoting, Makes, Narrowed,
    Reading, TextFill, TextPiece,
};
use crate::ast::{
    AstExpr, AstFunctionArg, AstLiteral, AstProjectionKind, AstQuery, AstResultFormatKind,
    AstResultMode, AstSelect, AstStmt, AstWritten, BinaryOperator, ProjectionItemKind,
};
use crate::dialect::{Dialect, WrittenClause};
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
    /// A call whose value depends on these arguments and on nothing else.
    Call {
        arguments: Vec<Vec<TextPiece>>,
        makes: CallText,
    },
    /// The digits of the binary value `pieces` give, where they give one; else
    /// their text, or, where it `cuts`, maybe only its start.
    Digits { pieces: Vec<TextPiece>, cuts: bool },
    /// The column `name` names, whatever it holds, or, where `cut`, maybe only
    /// its start; `narrowed` where a character of it may be another
    /// (`Conversion::narrows`).
    Column {
        name: Span,
        cut: bool,
        narrowed: bool,
    },
    /// A piece of SQL the server writes out of its catalog, whatever it is
    /// asked for: the names and the strings in it are quoted.
    Clause(WrittenClause),
    /// A number, a date, a time or an id: its text holds no quote.
    Plain,
    /// The text of `pieces`, written as the value's [`HoleQuoting`] says:
    /// `quote_literal(a || b)`; `narrowed` where what is written is converted
    /// after it (`Conversion::narrows`).
    Quoted {
        pieces: Vec<TextPiece>,
        narrowed: bool,
    },
    /// The text of `pieces`, converted so that a character of it may be another
    /// (`Conversion::narrows`).
    Narrowed { pieces: Vec<TextPiece> },
}

/// What the text of a call ([`ValueOf::Call`]) is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallText {
    /// It is the text of one of the arguments, whole: `MAX(v)`.
    OneOfThem,
    /// Of characters of theirs alone: `LOWER(v)`.
    TheirCharacters,
    /// Of any text.
    Other,
}

impl ValueOf {
    /// Whether it is made of something, and no column's value as it is.
    pub(super) fn is_computed(&self) -> bool {
        match self {
            ValueOf::Column { .. } => false,
            ValueOf::Cut { .. }
            | ValueOf::Rows { .. }
            | ValueOf::Call { .. }
            | ValueOf::Digits { .. }
            | ValueOf::Clause(_)
            | ValueOf::Quoted { .. }
            | ValueOf::Narrowed { .. }
            | ValueOf::Plain => true,
        }
    }

    /// The start of the text written at `at`, which this says what it is
    /// computed from, as much of it as a short type keeps: that of a plain
    /// value is one.
    pub(super) fn start(self, at: Span) -> Self {
        match self {
            ValueOf::Plain => self,
            ValueOf::Column { name, narrowed, .. } => ValueOf::Column {
                name,
                cut: true,
                narrowed,
            },
            ValueOf::Clause(_)
            | ValueOf::Cut { .. }
            | ValueOf::Rows { .. }
            | ValueOf::Digits { .. }
            | ValueOf::Quoted { .. }
            | ValueOf::Narrowed { .. }
            | ValueOf::Call { .. } => ValueOf::Call {
                arguments: vec![vec![TextPiece::Value {
                    at,
                    quoting: HoleQuoting::Raw,
                    of: Some(Box::new(self)),
                }]],
                makes: CallText::TheirCharacters,
            },
        }
    }
}

impl ValueOf {
    /// What this says of the text written at `at`, where that is converted so
    /// that a character of it may be another (`Conversion::narrows`).
    pub(super) fn narrowed(self, at: Span) -> Self {
        match self {
            ValueOf::Plain => self,
            ValueOf::Column { name, cut, .. } => ValueOf::Column {
                name,
                cut,
                narrowed: true,
            },
            ValueOf::Clause(_)
            | ValueOf::Cut { .. }
            | ValueOf::Rows { .. }
            | ValueOf::Digits { .. }
            | ValueOf::Quoted { .. }
            | ValueOf::Narrowed { .. }
            | ValueOf::Call { .. } => ValueOf::Narrowed {
                pieces: vec![TextPiece::Value {
                    at,
                    quoting: HoleQuoting::Raw,
                    of: Some(Box::new(self)),
                }],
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
    "ARRAY_TO_STRING",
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
    "PARSENAME",
    "REVERSE",
    "RIGHT",
    "RPAD",
    "RTRIM",
    "SPLIT_PART",
    "STUFF",
    "SUBSTR",
    "SUBSTRING",
    "TO_CHAR",
    "TO_VARCHAR",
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

/// The functions whose every value is one of the values given, whole.
const CHOOSE: &[&str] = &[
    "ANY_VALUE",
    "FIRST_VALUE",
    "GREATEST",
    "LAG",
    "LAST_VALUE",
    "LEAD",
    "LEAST",
    "MAX",
    "MIN",
    "NTH_VALUE",
    "NULLIF",
];

/// Whether every value of the function `name` of `catalog` is one of the values
/// it is given, whole.
pub fn gives_one_of_its_values(name: &str, catalog: &FunctionCatalog) -> bool {
    CHOOSE.iter().any(|one| name.eq_ignore_ascii_case(one))
        || call_evaluation(name, catalog).is_some()
}

/// What is known of the text of a column's every value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownText {
    /// It is a plain value's ([`ValueOf::Plain`]).
    Plain,
    /// It is one word of the script's own.
    Word,
    /// It is one of the string literals of the script written there.
    Literals(Vec<Span>),
    /// It is names written quoted, with nothing but `.` and words of the
    /// script's own between them.
    Name,
    /// It is a piece of SQL the server writes ([`ValueOf::Clause`]).
    Clause(WrittenClause),
    /// It is any text of a type of one code page
    /// ([`crate::dialect::Dialect::code_page_types`]).
    CodePage,
}

/// `pieces`, each name in them, at any depth, that `known` says names a column
/// whose text is known read as one.
pub fn with_plain_values(
    pieces: Vec<TextPiece>,
    known: &dyn Fn(Span) -> Option<KnownText>,
) -> Vec<TextPiece> {
    changed(pieces, &|piece| {
        // Whatever it holds, no conversion makes a quote of it.
        if let TextPiece::Variable {
            name,
            session: false,
            ..
        } = piece
        {
            match known(name) {
                Some(KnownText::CodePage) => return of_a_code_page(piece),
                Some(
                    KnownText::Plain
                    | KnownText::Word
                    | KnownText::Literals(_)
                    | KnownText::Name
                    | KnownText::Clause(_),
                )
                | None => {}
            }
        }
        let named = if let TextPiece::Variable {
            name,
            at,
            quoting: HoleQuoting::Raw,
            session: false,
            cut,
            narrowed,
        } = &piece
        {
            Some((*name, *at, *cut, narrowed.as_written()))
        } else if let TextPiece::Value {
            at, of: Some(of), ..
        } = &piece
        {
            match **of {
                ValueOf::Column {
                    name,
                    cut,
                    narrowed,
                } => Some((name, *at, cut, narrowed)),
                ValueOf::Cut { .. }
                | ValueOf::Rows { .. }
                | ValueOf::Call { .. }
                | ValueOf::Digits { .. }
                | ValueOf::Clause(_)
                | ValueOf::Quoted { .. }
                | ValueOf::Narrowed { .. }
                | ValueOf::Plain => None,
            }
        } else {
            None
        };
        match named {
            Some((name, at, cut, narrowed)) => match known(name) {
                Some(KnownText::Plain) => TextPiece::Value {
                    at,
                    quoting: HoleQuoting::Raw,
                    of: Some(Box::new(ValueOf::Plain)),
                },
                Some(KnownText::Word) => TextPiece::Value {
                    at,
                    quoting: HoleQuoting::OwnText,
                    of: None,
                },
                // The start of a quoted name may lack its closing quote.
                Some(KnownText::Name) if !cut => {
                    let quoted = TextPiece::Value {
                        at,
                        quoting: HoleQuoting::IdentQuoter,
                        of: None,
                    };
                    match narrowed {
                        true => TextPiece::Value {
                            at,
                            quoting: HoleQuoting::Raw,
                            of: Some(Box::new(ValueOf::Narrowed {
                                pieces: vec![quoted],
                            })),
                        },
                        false => quoted,
                    }
                }
                Some(KnownText::Clause(clause)) if !cut => TextPiece::Value {
                    at,
                    quoting: HoleQuoting::Raw,
                    of: Some(Box::new(ValueOf::Clause(clause))),
                },
                Some(KnownText::Literals(literals)) if !cut => match literals.as_slice() {
                    [literal] => TextPiece::Literal(*literal),
                    [_, ..] | [] => TextPiece::Choice {
                        at,
                        choices: literals
                            .into_iter()
                            .map(|literal| vec![TextPiece::Literal(literal)])
                            .collect(),
                    },
                },
                Some(KnownText::CodePage) => of_a_code_page(piece),
                Some(KnownText::Name | KnownText::Clause(_) | KnownText::Literals(_)) | None => {
                    piece
                }
            },
            None => piece,
        }
    })
}

/// `piece`, a variable or a column whose type is one of one code page.
fn of_a_code_page(piece: TextPiece) -> TextPiece {
    match piece {
        TextPiece::Variable {
            name,
            at,
            quoting,
            session,
            cut,
            ..
        } => TextPiece::Variable {
            name,
            at,
            quoting,
            session,
            cut,
            narrowed: Narrowed::Before,
        },
        TextPiece::Value {
            at,
            quoting,
            of: Some(of),
        } => TextPiece::Value {
            at,
            quoting,
            of: Some(Box::new(of.narrowed(at))),
        },
        TextPiece::Value { .. }
        | TextPiece::Literal(_)
        | TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break => piece,
    }
}

/// `pieces`, each column in them, at any depth, and each value not known what
/// it is computed from, that `held` says is known, by where it is written and,
/// of a column, where its own name is, read as the variable written where it
/// answers.
pub fn with_columns_held(
    pieces: Vec<TextPiece>,
    held: &dyn Fn(Span, Option<Span>) -> Option<Span>,
) -> Vec<TextPiece> {
    // The column's name, whether what the value gives may be only its start, and
    // whether it is narrowed; `None` where it is no column.
    let column = |of: Option<&ValueOf>| match of {
        None => Some((None, false, false)),
        Some(ValueOf::Column {
            name,
            cut,
            narrowed,
        }) => Some((Some(*name), *cut, *narrowed)),
        Some(
            ValueOf::Cut { .. }
            | ValueOf::Rows { .. }
            | ValueOf::Call { .. }
            | ValueOf::Digits { .. }
            | ValueOf::Clause(_)
            | ValueOf::Quoted { .. }
            | ValueOf::Narrowed { .. }
            | ValueOf::Plain,
        ) => None,
    };
    changed(pieces, &|piece| match &piece {
        TextPiece::Value {
            at,
            quoting: HoleQuoting::Raw,
            of,
        } => {
            let read = column(of.as_deref())
                .and_then(|(name, cut, narrowed)| Some((held(*at, name)?, cut, narrowed)));
            match read {
                Some((name, cut, narrowed)) => TextPiece::Variable {
                    name,
                    at: *at,
                    quoting: HoleQuoting::Raw,
                    session: false,
                    cut,
                    narrowed: match narrowed {
                        true => Narrowed::Written,
                        false => Narrowed::Nowhere,
                    },
                },
                None => piece,
            }
        }
        TextPiece::Value { .. }
        | TextPiece::Literal(_)
        | TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Variable { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break => piece,
    })
}

/// `pieces` as they are with no conversion of them to a type of one code page.
pub fn with_no_character_changed(pieces: Vec<TextPiece>) -> Vec<TextPiece> {
    changed(pieces, &|piece| match piece {
        TextPiece::Variable {
            name,
            at,
            quoting,
            session,
            cut,
            narrowed: _,
        } => TextPiece::Variable {
            name,
            at,
            quoting,
            session,
            cut,
            narrowed: Narrowed::Nowhere,
        },
        TextPiece::Rewritten {
            at,
            quoting,
            pieces,
            fill,
            narrowed: _,
        } => TextPiece::Rewritten {
            at,
            quoting,
            pieces,
            fill,
            narrowed: false,
        },
        TextPiece::Value {
            at,
            quoting,
            of: Some(of),
        } => TextPiece::Value {
            at,
            quoting,
            of: Some(Box::new(match *of {
                ValueOf::Narrowed { pieces } => ValueOf::Call {
                    arguments: vec![pieces],
                    makes: CallText::OneOfThem,
                },
                ValueOf::Quoted { pieces, .. } => ValueOf::Quoted {
                    pieces,
                    narrowed: false,
                },
                ValueOf::Column { name, cut, .. } => ValueOf::Column {
                    name,
                    cut,
                    narrowed: false,
                },
                of @ (ValueOf::Cut { .. }
                | ValueOf::Rows { .. }
                | ValueOf::Call { .. }
                | ValueOf::Digits { .. }
                | ValueOf::Clause(_)
                | ValueOf::Plain) => of,
            })),
        },
        piece @ (TextPiece::Value { of: None, .. }
        | TextPiece::Literal(_)
        | TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break) => piece,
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
                            ValueOf::Call { arguments, makes } => ValueOf::Call {
                                arguments: all(arguments),
                                makes,
                            },
                            ValueOf::Digits { pieces, cuts } => ValueOf::Digits {
                                pieces: each(pieces),
                                cuts,
                            },
                            ValueOf::Quoted { pieces, narrowed } => ValueOf::Quoted {
                                pieces: each(pieces),
                                narrowed,
                            },
                            ValueOf::Narrowed { pieces } => ValueOf::Narrowed {
                                pieces: each(pieces),
                            },
                            of @ (ValueOf::Column { .. } | ValueOf::Clause(_) | ValueOf::Plain) => {
                                of
                            }
                        })
                    }),
                },
                TextPiece::Rewritten {
                    at,
                    quoting,
                    pieces,
                    fill,
                    narrowed,
                } => TextPiece::Rewritten {
                    at,
                    quoting,
                    narrowed,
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

/// What the value of `expr` is computed from, read as `reading` says; `None`
/// where that is not known.
pub(super) fn value_of(expr: &AstExpr, source: &str, reading: &Reading<'_>) -> Option<ValueOf> {
    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let _frame = crate::ir::lower::enter_nested()?;
    let dialect = reading.dialect;
    let reader = Reader {
        source,
        dialect,
        reading,
    };
    if gives_plain_text(expr, source, dialect) {
        Some(ValueOf::Plain)
    } else if let AstExpr::Ident { column_ref, .. } = expr {
        Some(ValueOf::Column {
            name: column_ref.name.span,
            cut: false,
            narrowed: false,
        })
    } else if let AstExpr::FunctionCall {
        func_name, args, ..
    } = expr
    {
        let written = source.get(func_name.span.start as usize..func_name.span.end as usize)?;
        let name = call_name(written)?;
        if let Some(clause) = dialect.written_clause(name.as_str(), args.len()) {
            return Some(ValueOf::Clause(clause));
        }
        if let Some(digits) = reader.digits(name.as_str(), args) {
            return Some(digits);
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
    } else if let AstExpr::Trim {
        source: text,
        chars,
        ..
    } = expr
    {
        let args: Vec<&AstExpr> = std::iter::once(&**text).chain(chars.as_deref()).collect();
        reader.call("TRIM", &args)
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
            makes: CallText::Other,
        })
    } else if let AstExpr::Array { elements, .. } = expr {
        let elements: Vec<_> = elements.iter().map(|each| reader.pieces(each)).collect();
        (!elements.is_empty()).then_some(ValueOf::Call {
            arguments: elements,
            makes: CallText::Other,
        })
    } else {
        None
    }
}

/// Whether what `expr` is, its operands apart, says its every value is plain
/// ([`ValueOf::Plain`]).
pub(super) fn gives_plain_text(expr: &AstExpr, source: &str, dialect: &dyn Dialect) -> bool {
    let named = |name: Span| {
        source
            .get(name.start as usize..name.end as usize)
            .and_then(call_name)
    };
    match expr {
        AstExpr::FunctionCall {
            func_name, args, ..
        } => named(func_name.span).is_some_and(|name| {
            function_gives_plain_value(name.as_str(), dialect)
                || is_plain_property(name.as_str(), args, source, dialect)
        }),
        AstExpr::WindowFn { func_name, .. } => named(func_name.span)
            .is_some_and(|name| function_gives_plain_value(name.as_str(), dialect)),
        AstExpr::BinaryOp { left, operator, .. } => {
            // `-a`: no JSON value without a key.
            let negated = expr.prefix_operation().is_some();
            operator_gives_plain_text(*operator, dialect)
                || Makes::of(*operator).is_a_difference()
                    && (negated || is_a_number(left, source, dialect))
        }
        // A run's value is what its last operator makes.
        AstExpr::OperatorChain {
            operands,
            operators,
            ..
        } => operators.last().is_some_and(|last| {
            let differences = || {
                let mut all = operators.iter();
                all.all(|operator| Makes::of(operator.operator).is_a_difference())
            };
            operator_gives_plain_text(last.operator, dialect)
                || differences()
                    && operands
                        .first()
                        .is_some_and(|first| is_a_number(first, source, dialect))
        }),
        // A truth value.
        AstExpr::LogicalChain { .. }
        | AstExpr::ExistsSubquery { .. }
        | AstExpr::InSubquery { .. }
        | AstExpr::QuantifiedSubquery { .. }
        | AstExpr::QuantifiedArray { .. }
        | AstExpr::MatchAgainst { .. }
        | AstExpr::FullTextPredicate { .. }
        | AstExpr::InList { .. }
        | AstExpr::InUnnest { .. }
        | AstExpr::Between { .. }
        | AstExpr::IsNull { .. }
        | AstExpr::IsPredicate { .. }
        | AstExpr::IsDistinctFrom { .. }
        | AstExpr::Like { .. }
        | AstExpr::SimilarTo { .. } => true,
        // A number or a moment.
        AstExpr::Extract { .. }
        | AstExpr::Position { .. }
        | AstExpr::NextValueFor { .. }
        | AstExpr::AtTimeZone { .. } => true,
        AstExpr::Ident { .. }
        | AstExpr::Literal { .. }
        | AstExpr::Placeholder { .. }
        | AstExpr::JinjaPlaceholder { .. }
        | AstExpr::DbtRef { .. }
        | AstExpr::DbtSource { .. }
        | AstExpr::DbtVar { .. }
        | AstExpr::DbtConfig { .. }
        | AstExpr::DbtThis { .. }
        | AstExpr::PositionRef { .. }
        | AstExpr::GraphMatch { .. }
        | AstExpr::IdentifierName { .. }
        | AstExpr::Case { .. }
        | AstExpr::Spread { .. }
        | AstExpr::Array { .. }
        | AstExpr::Object { .. }
        | AstExpr::WindowExpr { .. }
        | AstExpr::TvfWithSchema { .. }
        | AstExpr::ScriptingVarRef { .. }
        | AstExpr::SessionVarRef { .. }
        | AstExpr::QualifiedStar { .. }
        | AstExpr::UnqualifiedStar { .. }
        | AstExpr::Prior { .. }
        | AstExpr::ConnectByRoot { .. }
        | AstExpr::Cast { .. }
        | AstExpr::TryCast { .. }
        | AstExpr::SafeCast { .. }
        | AstExpr::TypeCast { .. }
        | AstExpr::Trim { .. }
        | AstExpr::Substring { .. }
        | AstExpr::Collate { .. }
        | AstExpr::ScalarSubquery { .. }
        | AstExpr::SubqueryArg { .. }
        | AstExpr::Parenthesized { .. }
        | AstExpr::RowConstructor { .. }
        | AstExpr::ArraySubscript { .. }
        | AstExpr::ArraySlice { .. }
        | AstExpr::ObjectFieldColon { .. }
        | AstExpr::ObjectFieldBracket { .. }
        | AstExpr::ObjectFieldDot { .. }
        | AstExpr::MethodCall { .. }
        | AstExpr::StaticMethodCall { .. }
        | AstExpr::QualifiedStarFromExpr { .. }
        | AstExpr::JinjaConditional { .. }
        | AstExpr::TypedStringLiteral { .. }
        | AstExpr::Error { .. } => false,
    }
}

/// Whether every value the operator gives is plain, whatever its operands.
fn operator_gives_plain_text(operator: BinaryOperator, dialect: &dyn Dialect) -> bool {
    match Makes::of(operator) {
        Makes::Plain => true,
        Makes::Difference => dialect.minus_gives_a_plain_value(),
        Makes::Text | Makes::TextOrSum | Makes::Operand | Makes::Other => false,
    }
}

/// Whether `expr` says it is a number: a literal, or a value
/// [`gives_plain_text`] says is plain.
fn is_a_number(expr: &AstExpr, source: &str, dialect: &dyn Dialect) -> bool {
    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return false;
    };
    match expr.written() {
        Some(AstWritten::Literal(literal)) => match literal {
            AstLiteral::Number { .. } | AstLiteral::Money { .. } => true,
            AstLiteral::String { .. }
            | AstLiteral::Adjacent { .. }
            | AstLiteral::StringWithJinja { .. }
            | AstLiteral::Boolean { .. }
            | AstLiteral::Null { .. }
            | AstLiteral::Interval { .. } => false,
        },
        Some(AstWritten::Name(_) | AstWritten::Variable) => false,
        None => gives_plain_text(unparenthesized(expr), source, dialect),
    }
}

/// Whether the call of `name` asks for a property whose every value is plain.
fn is_plain_property(
    name: &str,
    args: &[Box<AstFunctionArg>],
    source: &str,
    dialect: &dyn Dialect,
) -> bool {
    let Some((function, properties)) = dialect.plain_properties() else {
        return false;
    };
    let [arg] = args else {
        return false;
    };
    let asked = positional_argument(arg).and_then(|property| {
        let at = unparenthesized(property).span();
        let written = source.get(at.start as usize..at.end as usize)?;
        crate::ir::span_extract::string_literal_value(written)
    });
    name.eq_ignore_ascii_case(function)
        && asked.is_some_and(|asked| {
            let mut plain = properties.iter();
            plain.any(|one| asked.trim().eq_ignore_ascii_case(one))
        })
}

struct Reader<'a> {
    source: &'a str,
    dialect: &'a dyn Dialect,
    reading: &'a Reading<'a>,
}

impl Reader<'_> {
    fn pieces(&self, expr: &AstExpr) -> Vec<TextPiece> {
        text_pieces_with(expr, self.source, self.reading)
    }

    fn written(&self, span: Span) -> &str {
        self.source
            .get(span.start as usize..span.end as usize)
            .unwrap_or("")
    }

    /// What `CONVERT(type, value, style)` gives where the style writes a binary
    /// value's digits.
    fn digits(&self, name: &str, args: &[Box<AstFunctionArg>]) -> Option<ValueOf> {
        let is = |one: &str| name.eq_ignore_ascii_case(one);
        let [to, value, style @ ..] = args else {
            return None;
        };
        let AstFunctionArg::DataType { data_type, .. } = to.as_ref() else {
            return None;
        };
        if !(is("CONVERT") || is("TRY_CONVERT")) || !writes_digits(style, self.source) {
            return None;
        }
        let value = unparenthesized(positional_argument(value)?);
        let hashed = if let AstExpr::FunctionCall { func_name, .. } = value {
            call_name(self.written(func_name.span)).is_some_and(|name| {
                let functions = self.dialect.binary_value_functions();
                functions
                    .iter()
                    .any(|one| name.as_str().eq_ignore_ascii_case(one))
            })
        } else {
            false
        };
        Some(match hashed {
            true => ValueOf::Plain,
            false => ValueOf::Digits {
                pieces: self.pieces(value),
                cuts: cuts_text(type_written(data_type, self.source), self.dialect),
            },
        })
    }

    fn call(&self, name: &str, args: &[&AstExpr]) -> Option<ValueOf> {
        let is = |names: &[&str]| names.iter().any(|one| name.eq_ignore_ascii_case(one));
        // Where it writes values into a template, that is read as the text.
        if is(&["FORMAT"]) && self.dialect.format_function_builds_sql() {
            return None;
        }
        let elements = match args {
            [array, separator] if is(&["ARRAY_TO_STRING"]) => self
                .elements_of_rows(array)
                .map(|value| vec![value, *separator]),
            [..] => None,
        };
        if elements.is_some() || is(&["STRING_AGG", "LISTAGG"]) {
            let (value, separator) = match elements.as_deref().unwrap_or(args) {
                [value] => (value, self.own_separator(name, value)),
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
                makes: CallText::Other,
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
        let formatted = match args {
            [value, format] if is(&["FORMAT", "TO_CHAR", "TO_VARCHAR", "DATE_FORMAT"]) => {
                Some((value, format))
            }
            // A zone after the value is a text of its own.
            [format, value]
                if is(&[
                    "FORMAT_DATE",
                    "FORMAT_DATETIME",
                    "FORMAT_TIME",
                    "FORMAT_TIMESTAMP",
                ]) =>
            {
                Some((value, format))
            }
            [..] => None,
        };
        if let Some((value, format)) = formatted {
            let format = crate::ir::span_extract::string_literal_value(
                self.written(unparenthesized(format).span()),
            );
            if format.is_some_and(|format| !format.contains(['\'', '"', '[', ']', '`', '\\'])) {
                return Some(ValueOf::Call {
                    arguments: vec![self.pieces(value)],
                    makes: CallText::TheirCharacters,
                });
            }
        }
        let makes = if is(CHOOSE) {
            CallText::OneOfThem
        } else if is(REARRANGE) {
            CallText::TheirCharacters
        } else {
            CallText::Other
        };
        let computes = match (makes, signature) {
            (CallText::OneOfThem | CallText::TheirCharacters, _) => true,
            (CallText::Other, Some(signature)) => match (signature.kind, signature.determinism) {
                (FunctionKind::Scalar, Determinism::Deterministic) => true,
                (FunctionKind::Scalar, Determinism::Stable | Determinism::Volatile)
                | (
                    FunctionKind::Aggregate | FunctionKind::Window | FunctionKind::WindowAggregate,
                    _,
                ) => false,
            },
            (CallText::Other, None) => false,
        };
        // Any but the first is converted to the first's type.
        let functions = self.dialect.first_argument_typed_functions();
        let typed_by = args.first().filter(|_| is(functions));
        let narrows = typed_by.is_some_and(|first| (self.reading.converts)(first).narrows);
        let argument = |(place, arg): (usize, &&AstExpr)| match narrows && place > 0 {
            true => vec![TextPiece::Value {
                at: arg.span(),
                quoting: HoleQuoting::Raw,
                of: Some(Box::new(ValueOf::Narrowed {
                    pieces: self.pieces(arg),
                })),
            }],
            false => self.pieces(arg),
        };
        (computes && !args.is_empty()).then(|| ValueOf::Call {
            arguments: args.iter().enumerate().map(argument).collect(),
            makes,
        })
    }

    /// What the aggregate `name` writes between two values where the call, given
    /// `value`, writes no separator: `STRING_AGG`'s comma.
    fn own_separator(&self, name: &str, value: &AstExpr) -> Vec<TextPiece> {
        let at = value.span();
        let comma = name.eq_ignore_ascii_case("STRING_AGG");
        comma
            .then(|| TextPiece::TemplateText {
                literal: at,
                within: at,
                text: Some(",".to_string()),
            })
            .into_iter()
            .collect()
    }

    /// The value each row gives an element of the array `expr` is, where it is
    /// `ARRAY_AGG(value)`.
    fn elements_of_rows<'e>(&self, expr: &'e AstExpr) -> Option<&'e AstExpr> {
        let AstExpr::FunctionCall {
            func_name, args, ..
        } = unparenthesized(expr)
        else {
            return None;
        };
        let name = call_name(self.written(func_name.span))?;
        let [value] = args.as_slice() else {
            return None;
        };
        positional_argument(value).filter(|_| name.as_str().eq_ignore_ascii_case("ARRAY_AGG"))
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
        let AstStmt::Query(AstQuery::Select(select)) = query else {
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
        let narrows = is_code_page_type(&literal(kind)?, self.dialect);
        let AstExpr::ScalarSubquery { subquery, .. } = unparenthesized(base) else {
            return None;
        };
        let rows = self.rows(subquery)?;
        let rows = matches!(rows, ValueOf::Rows { many: true, .. }).then_some(rows)?;
        Some(match narrows {
            true => rows.narrowed(base.span()),
            false => rows,
        })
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
                narrowed,
            } = piece
            {
                if !self.marked(name) {
                    let raw = cut || quoting.is_raw();
                    let column = |narrowed: bool| {
                        Box::new(ValueOf::Column {
                            name,
                            cut,
                            narrowed,
                        })
                    };
                    return TextPiece::Value {
                        at,
                        quoting: if cut { HoleQuoting::Raw } else { quoting },
                        of: Some(match raw {
                            true => column(narrowed.anywhere()),
                            false => Box::new(ValueOf::Quoted {
                                pieces: vec![TextPiece::Value {
                                    at: name,
                                    quoting: HoleQuoting::Raw,
                                    of: Some(column(narrowed.anywhere() && !narrowed.as_written())),
                                }],
                                narrowed: narrowed.as_written(),
                            }),
                        }),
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
