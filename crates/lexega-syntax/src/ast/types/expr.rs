// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Expressions: operators, literals, data types, date parts, function
//! arguments, windows, graph patterns and `CASE`.

use super::*;
use crate::lexer::Span;

/// Generates a `node_id` match expression for enums where ALL variants are
/// inline structs with a `node_id` field (e.g., `AstExpr`).
///
/// Usage: `impl_node_id_match!(self, EnumName, [Variant1, Variant2, ...])`
macro_rules! impl_node_id_match {
    ($self:ident, $Enum:ident, [ $( $v:ident ),* $(,)? ]) => {
        match $self {
            $( $Enum::$v { node_id, .. } => *node_id, )*
        }
    };
}

/// Lock strength for FOR locking clause
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStrength {
    /// FOR UPDATE - strongest lock, prevents all modifications
    Update,
    /// FOR NO KEY UPDATE - like UPDATE but allows SELECT FOR KEY SHARE (PostgreSQL)
    NoKeyUpdate,
    /// FOR SHARE - shared lock, prevents modifications but allows other FOR SHARE
    Share,
    /// FOR KEY SHARE - weakest lock, prevents deletion and key changes (PostgreSQL)
    KeyShare,
}

/// Wait policy for FOR locking clause
#[derive(Debug, Clone)]
pub enum ForUpdateWaitPolicy {
    /// NOWAIT - return error immediately if rows can't be locked
    NoWait { nowait_span: Span },
    /// `WAIT <seconds>` - wait up to specified seconds for lock (Snowflake/Oracle)
    Wait {
        wait_span: Span,
        /// Duration expression (typically a number literal)
        duration: Box<AstExpr>,
    },
    /// SKIP LOCKED - skip rows that can't be locked immediately (PostgreSQL)
    SkipLocked {
        /// Span covering "SKIP LOCKED"
        skip_locked_span: Span,
    },
}

#[derive(Debug, Clone)]
pub enum AstQuantifier {
    Any,
    All,
}

/// Search modifier inside `MATCH ... AGAINST (expr <modifier>)` (MySQL
/// full-text search). The span covers the entire modifier text and is
/// emitted verbatim by the formatter.
#[derive(Debug, Clone)]
pub struct AstTextSearchModifier {
    pub kind: AstTextSearchModifierKind,
    pub span: Span,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum AstTextSearchModifierKind {
    /// `IN BOOLEAN MODE`
    Boolean,
    /// `IN NATURAL LANGUAGE MODE`
    NaturalLanguage,
    /// `IN NATURAL LANGUAGE MODE WITH QUERY EXPANSION`
    NaturalLanguageQueryExpansion,
    /// `WITH QUERY EXPANSION`
    QueryExpansion,
}

/// A date or time part, as a call's unit argument (`DATEADD(day, 1, d)`),
/// EXTRACT's field or an INTERVAL's unit names it. Each dialect's spellings
/// are read by [`crate::dialect::Dialect::date_part`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum DatePart {
    Millennium,
    Century,
    Decade,
    Year,
    IsoYear,
    YearOfWeek,
    YearOfWeekIso,
    Quarter,
    Month,
    Week,
    IsoWeek,
    /// BigQuery `WEEK(<weekday>)`: weeks starting on that day.
    WeekStarting(Weekday),
    Day,
    DayOfWeek,
    DayOfWeekIso,
    DayOfYear,
    Hour,
    Minute,
    Second,
    Millisecond,
    Microsecond,
    Nanosecond,
    Epoch,
    EpochMillisecond,
    EpochMicrosecond,
    EpochNanosecond,
    Timezone,
    TimezoneHour,
    TimezoneMinute,
    Julian,
    Date,
    Time,
    DateTime,
    SecondMicrosecond,
    MinuteMicrosecond,
    MinuteSecond,
    HourMicrosecond,
    HourSecond,
    HourMinute,
    DayMicrosecond,
    DaySecond,
    DayMinute,
    DayHour,
    YearMonth,
}

impl DatePart {
    /// The part `word` names by its name or plural, the same in every
    /// dialect. A dialect's abbreviations are its own
    /// ([`crate::dialect::Dialect::date_part`]).
    pub fn from_name(word: &str) -> Option<Self> {
        let upper = crate::dialect::AsciiUpper::new(word);
        Some(match upper.as_str() {
            "MILLENNIUM" | "MILLENNIA" => Self::Millennium,
            "CENTURY" | "CENTURIES" => Self::Century,
            "DECADE" | "DECADES" => Self::Decade,
            "YEAR" | "YEARS" => Self::Year,
            "ISOYEAR" => Self::IsoYear,
            "YEAROFWEEK" => Self::YearOfWeek,
            "YEAROFWEEKISO" => Self::YearOfWeekIso,
            "QUARTER" | "QUARTERS" => Self::Quarter,
            "MONTH" | "MONTHS" => Self::Month,
            "WEEK" | "WEEKS" => Self::Week,
            "ISOWEEK" | "WEEKISO" | "ISO_WEEK" => Self::IsoWeek,
            "DAY" | "DAYS" => Self::Day,
            "DAYOFWEEK" | "WEEKDAY" => Self::DayOfWeek,
            "DAYOFWEEKISO" | "DAYOFWEEK_ISO" | "ISODOW" => Self::DayOfWeekIso,
            "DAYOFYEAR" => Self::DayOfYear,
            "HOUR" | "HOURS" => Self::Hour,
            "MINUTE" | "MINUTES" => Self::Minute,
            "SECOND" | "SECONDS" => Self::Second,
            "MILLISECOND" | "MILLISECONDS" => Self::Millisecond,
            "MICROSECOND" | "MICROSECONDS" => Self::Microsecond,
            "NANOSECOND" | "NANOSECONDS" => Self::Nanosecond,
            "EPOCH" | "EPOCH_SECOND" | "EPOCH_SECONDS" => Self::Epoch,
            "EPOCH_MILLISECOND" | "EPOCH_MILLISECONDS" => Self::EpochMillisecond,
            "EPOCH_MICROSECOND" | "EPOCH_MICROSECONDS" => Self::EpochMicrosecond,
            "EPOCH_NANOSECOND" | "EPOCH_NANOSECONDS" => Self::EpochNanosecond,
            "TIMEZONE" => Self::Timezone,
            "TIMEZONE_HOUR" => Self::TimezoneHour,
            "TIMEZONE_MINUTE" => Self::TimezoneMinute,
            "JULIAN" => Self::Julian,
            "DATE" => Self::Date,
            "TIME" => Self::Time,
            "DATETIME" => Self::DateTime,
            "SECOND_MICROSECOND" => Self::SecondMicrosecond,
            "MINUTE_MICROSECOND" => Self::MinuteMicrosecond,
            "MINUTE_SECOND" => Self::MinuteSecond,
            "HOUR_MICROSECOND" => Self::HourMicrosecond,
            "HOUR_SECOND" => Self::HourSecond,
            "HOUR_MINUTE" => Self::HourMinute,
            "DAY_MICROSECOND" => Self::DayMicrosecond,
            "DAY_SECOND" => Self::DaySecond,
            "DAY_MINUTE" => Self::DayMinute,
            "DAY_HOUR" => Self::DayHour,
            "YEAR_MONTH" => Self::YearMonth,
            _ => return None,
        })
    }

    /// The part an ODBC `SQL_TSI_<unit>` interval names
    /// (`{fn TIMESTAMPADD(SQL_TSI_DAY, …)}`).
    pub(crate) fn from_odbc_interval(word: &str) -> Option<Self> {
        let upper = crate::dialect::AsciiUpper::new(word);
        match upper.as_str().strip_prefix("SQL_TSI_")? {
            "FRAC_SECOND" => Some(Self::Nanosecond),
            unit @ ("SECOND" | "MINUTE" | "HOUR" | "DAY" | "WEEK" | "MONTH" | "QUARTER"
            | "YEAR") => Self::from_name(unit),
            _ => None,
        }
    }

    /// Whether an INTERVAL literal's unit may be this part.
    pub fn is_interval_unit(self) -> bool {
        match self {
            Self::Year
            | Self::Quarter
            | Self::Month
            | Self::Week
            | Self::Day
            | Self::Hour
            | Self::Minute
            | Self::Second
            | Self::Millisecond
            | Self::Microsecond => true,
            Self::Millennium
            | Self::Century
            | Self::Decade
            | Self::IsoYear
            | Self::YearOfWeek
            | Self::YearOfWeekIso
            | Self::IsoWeek
            | Self::WeekStarting(_)
            | Self::DayOfWeek
            | Self::DayOfWeekIso
            | Self::DayOfYear
            | Self::Nanosecond
            | Self::Epoch
            | Self::EpochMillisecond
            | Self::EpochMicrosecond
            | Self::EpochNanosecond
            | Self::Timezone
            | Self::TimezoneHour
            | Self::TimezoneMinute
            | Self::Julian
            | Self::Date
            | Self::Time
            | Self::DateTime
            | Self::SecondMicrosecond
            | Self::MinuteMicrosecond
            | Self::MinuteSecond
            | Self::HourMicrosecond
            | Self::HourSecond
            | Self::HourMinute
            | Self::DayMicrosecond
            | Self::DaySecond
            | Self::DayMinute
            | Self::DayHour
            | Self::YearMonth => false,
        }
    }

    /// Whether this is one of MySQL's compound interval units
    /// (`HOUR_MINUTE`, `DAY_SECOND`, …).
    pub(crate) fn is_compound_interval_unit(self) -> bool {
        match self {
            Self::SecondMicrosecond
            | Self::MinuteMicrosecond
            | Self::MinuteSecond
            | Self::HourMicrosecond
            | Self::HourSecond
            | Self::HourMinute
            | Self::DayMicrosecond
            | Self::DaySecond
            | Self::DayMinute
            | Self::DayHour
            | Self::YearMonth => true,
            Self::Year
            | Self::Quarter
            | Self::Month
            | Self::Week
            | Self::Day
            | Self::Hour
            | Self::Minute
            | Self::Second
            | Self::Millisecond
            | Self::Microsecond
            | Self::Millennium
            | Self::Century
            | Self::Decade
            | Self::IsoYear
            | Self::YearOfWeek
            | Self::YearOfWeekIso
            | Self::IsoWeek
            | Self::WeekStarting(_)
            | Self::DayOfWeek
            | Self::DayOfWeekIso
            | Self::DayOfYear
            | Self::Nanosecond
            | Self::Epoch
            | Self::EpochMillisecond
            | Self::EpochMicrosecond
            | Self::EpochNanosecond
            | Self::Timezone
            | Self::TimezoneHour
            | Self::TimezoneMinute
            | Self::Julian
            | Self::Date
            | Self::Time
            | Self::DateTime => false,
        }
    }
}

/// A day of the week, as BigQuery's `WEEK(<weekday>)` names it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Weekday {
    Sunday,
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
}

impl Weekday {
    pub fn from_name(word: &str) -> Option<Self> {
        Some(match crate::dialect::AsciiUpper::new(word).as_str() {
            "SUNDAY" => Self::Sunday,
            "MONDAY" => Self::Monday,
            "TUESDAY" => Self::Tuesday,
            "WEDNESDAY" => Self::Wednesday,
            "THURSDAY" => Self::Thursday,
            "FRIDAY" => Self::Friday,
            "SATURDAY" => Self::Saturday,
            _ => return None,
        })
    }
}

/// The side `TRIM(<side> [chars] FROM s)` trims.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum TrimSide {
    Both,
    Leading,
    Trailing,
}

impl TrimSide {
    pub(crate) fn from_name(word: &str) -> Option<Self> {
        Some(match crate::dialect::AsciiUpper::new(word).as_str() {
            "BOTH" => Self::Both,
            "LEADING" => Self::Leading,
            "TRAILING" => Self::Trailing,
            _ => return None,
        })
    }
}

/// A Unicode normalization form, as `NORMALIZE(s, NFKC)` names it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum NormalForm {
    Nfc,
    Nfd,
    Nfkc,
    Nfkd,
}

impl NormalForm {
    pub(crate) fn from_name(word: &str) -> Option<Self> {
        Some(match crate::dialect::AsciiUpper::new(word).as_str() {
            "NFC" => Self::Nfc,
            "NFD" => Self::Nfd,
            "NFKC" => Self::Nfkc,
            "NFKD" => Self::Nfkd,
            _ => return None,
        })
    }
}

/// A keyword written as a call's argument: no value and no type.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum ArgKeyword {
    Trim(TrimSide),
    NormalForm(NormalForm),
    /// The search modifier of MySQL `MATCH (…) AGAINST (…)`.
    TextSearch(AstTextSearchModifierKind),
    /// A SQL Server full-text predicate: its kind, how many of the call's
    /// first arguments are the columns searched (`None` for `*`, every
    /// full-text indexed column), and whether a `LANGUAGE` term is its last.
    FullText {
        kind: AstFullTextKind,
        columns: Option<u32>,
        language: bool,
    },
}

/// Which SQL Server full-text predicate.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum AstFullTextKind {
    /// `CONTAINS`: a search condition of words, phrases and prefixes.
    Contains,
    /// `FREETEXT`: text matched by meaning.
    Freetext,
}

/// The columns a full-text predicate searches.
#[derive(Debug, Clone)]
pub enum AstFullTextColumns {
    /// `*`: every full-text indexed column of the table.
    All(Span),
    /// One column, a parenthesized list, or `PROPERTY ( column, 'name' )`.
    Listed(Vec<AstExpr>),
}

/// Data type representation for CAST and type conversion operations.
///
/// Supports:
/// - Simple types: VARCHAR, INTEGER, DATE, etc.
/// - Types with precision: VARCHAR(50), NUMBER(10)
/// - Types with precision and scale: NUMBER(10,2), DECIMAL(5,4)
#[derive(Debug, Clone)]
pub enum AstDataType {
    /// Simple type without parameters: VARCHAR, INTEGER, DATE, etc.
    Simple { name_span: Span },
    /// Type with precision: VARCHAR(50), NUMBER(10)
    WithPrecision {
        syntax_id: crate::syntax::SyntaxTypePrecisionId,
        name_span: Span,
        precision_span: Span,
        /// All of it, through the closing parenthesis.
        span: Span,
    },
    /// Type with precision and scale: NUMBER(10,2), DECIMAL(5,4)
    WithPrecisionScale {
        syntax_id: crate::syntax::SyntaxTypePrecisionScaleId,
        name_span: Span,
        precision_span: Span,
        scale_span: Span,
        /// All of it, through the closing parenthesis.
        span: Span,
    },
    /// A type whose parameters are held as written: in angle brackets
    /// (BigQuery `ARRAY<STRING>`, `STRUCT<a INT64, b STRING>`), or in
    /// parentheses that hold other types (Snowflake `ARRAY(NUMBER)`,
    /// `VECTOR(FLOAT, 256)`), a schema collection (T-SQL
    /// `xml(CONTENT dbo.schemas)`) or modifiers that are names (PostgreSQL
    /// `geometry(Point, 4326)`). The entire type is captured as a single
    /// span.
    Parameterized {
        syntax_id: crate::syntax::SyntaxParameterizedTypeId,
        /// Span covering the full type from its name through its closing
        /// `>` or `)`.
        span: Span,
        /// What its angle brackets hold, read as types where they are.
        params: AstTypeParams,
    },
    /// Compound interval type: INTERVAL YEAR [(p)] [TO MONTH], INTERVAL DAY(2) TO SECOND(3), etc.
    /// The entire type expression is captured as a single span.
    CompoundInterval {
        syntax_id: crate::syntax::SyntaxCompoundIntervalId,
        /// Span covering the full type from INTERVAL through the last unit/precision
        span: Span,
    },
    /// A type written as more than a name and what its parentheses hold: a
    /// name of several words (`double precision`, `character varying(10)`),
    /// a time zone (`timestamp(3) with time zone`), a character set (MySQL
    /// `CHAR(10) CHARACTER SET utf8mb4`) or an array (`int[]`, `int ARRAY`)
    Compound {
        /// Each word, on both sides of the parentheses; the whole element
        /// type where it is [`Self::Parameterized`] or
        /// [`Self::CompoundInterval`]
        words: Vec<Span>,
        /// The length, precision and scale, with their parentheses
        params_span: Option<Span>,
        /// Each bound of an array, in order: `[]`, `[3]`, `ARRAY` or
        /// `ARRAY[3]`; empty where the type is no array
        bounds: Vec<Span>,
        /// The collation the type writes, where the dialect's type takes one:
        /// `STRING COLLATE UTF8_LCASE`
        collation: Option<Span>,
        /// All of it
        span: Span,
    },
}

impl AstDataType {
    /// All of it, as written.
    pub fn span(&self) -> Span {
        match self {
            AstDataType::Simple { name_span } => *name_span,
            AstDataType::WithPrecision { span, .. }
            | AstDataType::WithPrecisionScale { span, .. }
            | AstDataType::Parameterized { span, .. }
            | AstDataType::CompoundInterval { span, .. }
            | AstDataType::Compound { span, .. } => *span,
        }
    }

    /// The collation the type writes (`STRING COLLATE UTF8_LCASE`).
    pub fn collation(&self) -> Option<Span> {
        match self {
            AstDataType::Compound { collation, .. } => *collation,
            AstDataType::Simple { .. }
            | AstDataType::WithPrecision { .. }
            | AstDataType::WithPrecisionScale { .. }
            | AstDataType::Parameterized { .. }
            | AstDataType::CompoundInterval { .. } => None,
        }
    }
}

/// What a parameterized type's angle brackets hold ([`AstDataType::Parameterized`]).
#[derive(Debug, Clone)]
pub enum AstTypeParams {
    /// Held as written: parentheses (`VECTOR(FLOAT, 256)`), or angle
    /// brackets not read as types.
    Written,
    /// The element type: `ARRAY<STRING>`, `RANGE<DATE>`.
    Element(Box<AstDataType>),
    /// The key and value types: `MAP<STRING, INT64>`.
    KeyValue(Box<AstDataType>, Box<AstDataType>),
    /// The fields of a `STRUCT<…>`, in order.
    Fields(Vec<AstTypeField>),
    /// The schema collection a typed `xml` validates against: T-SQL
    /// `xml (DOCUMENT sales.OrderSchema)`; `document` where `DOCUMENT` is
    /// written.
    SchemaCollection {
        document: bool,
        collection: AstObjectRef,
    },
}

/// A field of a `STRUCT<…>`: `[name [:]] type [NOT NULL] …`.
#[derive(Debug, Clone)]
pub struct AstTypeField {
    /// `None` for a field written as a type alone (`STRUCT<INT64>`).
    pub name: Option<Span>,
    pub data_type: Box<AstDataType>,
    pub not_null: Option<Span>,
    /// All of it, with what it holds after its type (`COMMENT '…'`,
    /// `OPTIONS (…)`).
    pub span: Span,
}

/// Logical chain operator for flattened OR/AND expressions.
/// Used in `AstExpr::LogicalChain` to represent chains without deep nesting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalChainOperator {
    /// Chain of OR expressions: `a OR b OR c OR ...`
    Or,
    /// Chain of AND expressions: `a AND b AND c AND ...`
    And,
}

impl LogicalChainOperator {
    /// The operator between two operands that means the same.
    pub(crate) fn written_alone(self) -> BinaryOperator {
        match self {
            Self::Or => BinaryOperator::Or,
            Self::And => BinaryOperator::And,
        }
    }
}

/// An operator written before its one operand ([`AstExpr::prefix_operation`]).
#[derive(Debug, Clone, Copy)]
pub struct AstPrefixOperation<'a> {
    pub operator: BinaryOperator,
    pub syntax_id: crate::syntax::SyntaxBinaryOpId,
    pub operand: &'a AstExpr,
}

/// An operator between two operands of an [`AstExpr::OperatorChain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstChainOperator {
    pub operator: BinaryOperator,
    /// The operator token, as a [`AstExpr::BinaryOp`] holds it
    pub syntax_id: crate::syntax::SyntaxBinaryOpId,
}

/// Binary operators used in binary operation expressions.
///
/// Classifies operators by type (arithmetic, comparison, logical, string, pattern matching).
/// Parser maps token text to this enum, providing type-safe operator identity and
/// enabling efficient formatting without string extraction.
///
/// Aliases are normalized (e.g., both `!=` and `<>` map to `NotEqual`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOperator {
    // Arithmetic operators
    /// Addition: `+`
    Plus,
    /// Subtraction: `-`
    Minus,
    /// Multiplication: `*`
    Multiply,
    /// Division: `/`
    Divide,
    /// Modulo: `%`, or `MOD` (MySQL)
    Modulo,
    /// Integer division: `DIV` (MySQL, Databricks)
    IntegerDivide,

    // Comparison operators
    /// Equal: `=`
    Equal,
    /// Not equal: `!=` or `<>`
    NotEqual,
    /// Less than: `<`
    LessThan,
    /// Less than or equal: `<=`
    LessThanOrEqual,
    /// Greater than: `>`
    GreaterThan,
    /// Greater than or equal: `>=`
    GreaterThanOrEqual,
    /// Null-safe equality: `<=>` (MySQL / Spark) — equivalent to
    /// `IS NOT DISTINCT FROM`
    NullSafeEqual,

    // Logical operators
    /// Logical AND: `AND`
    And,
    /// Logical OR: `OR`
    Or,
    /// Logical NOT: `NOT`
    Not,
    /// Logical AND: `&&` (MySQL)
    LogicalAnd,
    /// Logical exclusive OR: `XOR` (MySQL)
    Xor,

    // String operators
    /// String concatenation: `||` (Snowflake, PostgreSQL)
    Concat,
    /// Logical OR: `||` (MySQL default behavior)
    LogicalOr,

    // Pattern matching operators
    /// Pattern match (case-sensitive): `LIKE`
    Like,
    /// Pattern match (case-insensitive): `ILIKE`
    ILike,
    /// Regex match: `RLIKE` or `REGEXP`
    RLike,

    // PostgreSQL geometric operators
    /// Geometric distance: `<->`
    Distance,

    // PostgreSQL array operators
    /// Array contains: `@>`
    ArrayContains,
    /// Array contained by: `<@`
    ArrayContainedBy,
    /// Array overlap: `&&`
    ArrayOverlap,

    // PostgreSQL JSON operators
    /// JSON field access (object): `->`
    JsonField,
    /// JSON field access (text): `->>`
    JsonFieldText,
    /// JSON path (object): `#>`
    JsonPath,
    /// JSON path (text): `#>>`
    JsonPathText,
    /// JSON contains: `@?`
    JsonContains,
    /// JSON exists: `??`
    JsonExists,

    // PostgreSQL regex operators
    /// Regex match: `~`
    RegexMatch,
    /// Regex match case-insensitive: `~*`
    RegexMatchI,
    /// Regex not match: `!~`
    RegexNotMatch,
    /// Regex not match case-insensitive: `!~*`
    RegexNotMatchI,

    // Bitwise operators
    /// Left shift: `<<`
    LeftShift,
    /// Right shift: `>>`
    RightShift,
    /// Bitwise XOR: `^` (MySQL, T-SQL, BigQuery, Databricks)
    BitwiseXor,
    /// Bitwise XOR (PostgreSQL): `#`
    BitwiseXorPg,
    /// Bitwise AND: `&`
    BitwiseAnd,
    /// Bitwise OR: `|`
    BitwiseOr,
    /// Exponentiation: `^` (PostgreSQL)
    Exponent,
    /// Bitwise NOT: the prefix `~`. Like the prefix `NOT`, it is a binary
    /// operation whose left operand is an empty literal.
    BitwiseNot,
    /// The prefix `+`, which gives its operand's value: a binary operation
    /// whose left operand is an empty literal.
    Positive,
    /// MySQL's assignment where a value stands, `@v := expr`: the value of
    /// `expr` (the right operand), which the variable (the left) is assigned.
    Assign,

    // PostgreSQL text-search, JSON and string operators
    /// Text-search or JSON path match: `@@`
    QueryMatch,
    /// Any of the keys exists: `?|`
    JsonExistsAny,
    /// All of the keys exist: `?&`
    JsonExistsAll,
    /// Starts with: `^@`
    StartsWith,
    /// Two periods overlap: `(s1, e1) OVERLAPS (s2, e2)`
    Overlaps,
    /// Square root: the prefix `|/`, with an empty left operand
    SquareRoot,
    /// Absolute value: the prefix `@`, with an empty left operand
    AbsoluteValue,

    // MySQL operators
    /// `SOUNDEX(a) = SOUNDEX(b)`: `a SOUNDS LIKE b`
    SoundsLike,
    /// An element of a JSON array: `a MEMBER OF (b)`
    MemberOf,
    /// A cast to `BINARY`: the prefix `BINARY`, with an empty left operand
    BinaryCast,

    // PostgreSQL's operators with no variant of their own
    /// Delete at a JSON path: `#-`
    JsonDeletePath,
    /// An operator between two operands, by its name: `<<=`, `-|-`, one an
    /// extension defines
    Other(OperatorName),
    /// An operator before its operand, by its name (`!!`, `||/`), with an
    /// empty left operand
    OtherPrefix(OperatorName),
}

/// The name of an operator, as written: up to 15 of the 17 characters
/// PostgreSQL writes one in, each a digit of the number held.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OperatorName(u64);

impl OperatorName {
    const CHARACTERS: &'static str = "+-*/<>=~!@#%^&|`?";

    /// The operator written as `text`; `None` for other text, and for a
    /// longer one.
    pub fn of(text: &str) -> Option<Self> {
        let mut held = 0u64;
        for c in text.chars().rev() {
            let digit = Self::CHARACTERS.find(c)? as u64 + 1;
            held = held.checked_mul(Self::BASE)?.checked_add(digit)?;
        }
        (held > 0).then_some(Self(held))
    }

    /// One more than the characters: no digit is 0.
    const BASE: u64 = 18;
}

impl std::fmt::Display for OperatorName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut held = self.0;
        while held > 0 {
            let digit = (held % Self::BASE) as usize;
            f.write_str(Self::CHARACTERS.get(digit - 1..digit).unwrap_or_default())?;
            held /= Self::BASE;
        }
        Ok(())
    }
}

impl std::fmt::Debug for OperatorName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OperatorName({self})")
    }
}

impl BinaryOperator {
    /// Whether what it joins, or denies, are conditions.
    pub(crate) fn takes_conditions(self) -> bool {
        match self {
            Self::Not | Self::And | Self::Or | Self::LogicalAnd | Self::LogicalOr | Self::Xor => {
                true
            }
            Self::Plus
            | Self::Minus
            | Self::Multiply
            | Self::Divide
            | Self::Modulo
            | Self::IntegerDivide
            | Self::Equal
            | Self::NotEqual
            | Self::LessThan
            | Self::LessThanOrEqual
            | Self::GreaterThan
            | Self::GreaterThanOrEqual
            | Self::NullSafeEqual
            | Self::Concat
            | Self::Like
            | Self::ILike
            | Self::RLike
            | Self::Distance
            | Self::ArrayContains
            | Self::ArrayContainedBy
            | Self::ArrayOverlap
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
            | Self::LeftShift
            | Self::RightShift
            | Self::BitwiseXor
            | Self::BitwiseXorPg
            | Self::BitwiseAnd
            | Self::BitwiseOr
            | Self::Exponent
            | Self::BitwiseNot
            | Self::Positive
            | Self::Assign
            | Self::QueryMatch
            | Self::JsonExistsAny
            | Self::JsonExistsAll
            | Self::StartsWith
            | Self::Overlaps
            | Self::SquareRoot
            | Self::AbsoluteValue
            | Self::SoundsLike
            | Self::MemberOf
            | Self::BinaryCast
            | Self::JsonDeletePath
            | Self::Other(_)
            | Self::OtherPrefix(_) => false,
        }
    }
}

/// What an `IS [NOT]` predicate tests ([`AstExpr::IsPredicate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIsPredicate {
    /// `IS TRUE`
    True,
    /// `IS FALSE`
    False,
    /// `IS JSON`, `IS JSON VALUE`
    JsonValue,
    /// `IS JSON ARRAY`
    JsonArray,
    /// `IS JSON OBJECT`
    JsonObject,
    /// `IS JSON SCALAR`
    JsonScalar,
    /// `IS NORMALIZED`, `IS NFC NORMALIZED`
    NfcNormalized,
    /// `IS NFD NORMALIZED`
    NfdNormalized,
    /// `IS NFKC NORMALIZED`
    NfkcNormalized,
    /// `IS NFKD NORMALIZED`
    NfkdNormalized,
}

/// - **Special**: CASE expressions, CAST, BETWEEN, IN, LIKE
/// - **Complex**: Array indexing, binary/unary operations
///
/// Every expression variant includes span information for source location.
#[derive(Debug, Clone)]
pub enum AstExpr {
    Ident {
        node_id: crate::ast::NodeId,
        column_ref: AstColumnRef,
    },
    Literal {
        node_id: crate::ast::NodeId,
        literal: AstLiteral,
    },
    /// Placeholder for bind parameters: `?`, a positional `:<n>`, or `$<n>`
    /// where the dialect reads that as a parameter.
    /// Used in prepared statements and cursor declarations with bind parameters.
    Placeholder {
        node_id: crate::ast::NodeId,
        span: Span,
    },
    /// Jinja template placeholder: {{ ... }}, {% ... %}, or {# ... #}
    /// Preserves exact Jinja syntax without parsing internal structure.
    /// Used for dbt templates and other Jinja-based SQL generation.
    JinjaPlaceholder {
        node_id: crate::ast::NodeId,
        kind: JinjaKind,
        span: Span,
        /// Optional parsed Jinja expression
        /// None means expression was not parsed or parsing failed
        expr: Option<crate::ast::JinjaExpr>,
        /// CST link for {{ expr }} interpolations with individual tokens.
        /// When Some, the formatter emits via CST tokens for proper trivia.
        syntax_id: Option<crate::syntax::SyntaxJinjaInterpolationId>,
    },
    /// dbt ref() function call: ref('model_name') or {{ ref('model_name') }}
    /// First-class AST node for model references, enabling lineage tracking.
    DbtRef {
        node_id: crate::ast::NodeId,
        /// Span of the 'ref' function name token
        func_name_span: Span,
        /// Span of the opening parenthesis
        lparen_span: Span,
        /// The model name being referenced (e.g., "orders", "customers")
        model_name: String,
        /// Span of the model name string literal (including quotes)
        model_name_span: Span,
        /// Optional package name for cross-project refs: ref('package', 'model')
        package_name: Option<String>,
        /// Span of the package name string literal (including quotes), if present
        package_name_span: Option<Span>,
        /// Span of the closing parenthesis
        rparen_span: Span,
        /// Span covering the entire ref(...) expression
        span: Span,
    },
    /// dbt source() function call: source('source_name', 'table_name')
    /// First-class AST node for source references, enabling lineage tracking.
    DbtSource {
        node_id: crate::ast::NodeId,
        /// Span of the 'source' function name token
        func_name_span: Span,
        /// Span of the opening parenthesis
        lparen_span: Span,
        /// The source name (e.g., "raw_data", "external")
        source_name: String,
        /// Span of the source name string literal (including quotes)
        source_name_span: Span,
        /// The table name within the source
        table_name: String,
        /// Span of the table name string literal (including quotes)
        table_name_span: Span,
        /// Span of the closing parenthesis
        rparen_span: Span,
        /// Span covering the entire source(...) expression
        span: Span,
    },
    /// dbt var() function call: var('variable_name') or var('name', default)
    /// First-class AST node for variable references.
    DbtVar {
        node_id: crate::ast::NodeId,
        /// Span of the 'var' function name token
        func_name_span: Span,
        /// Span of the opening parenthesis
        lparen_span: Span,
        /// The variable name being referenced
        var_name: String,
        /// Span of the variable name string literal (including quotes)
        var_name_span: Span,
        /// Optional default value (as raw expression string)
        default_value: Option<String>,
        /// Span of the default value expression, if present
        default_value_span: Option<Span>,
        /// Span of the closing parenthesis
        rparen_span: Span,
        /// Span covering the entire var(...) expression
        span: Span,
    },
    /// dbt config() function call: config(materialized='table', ...)
    /// First-class AST node for model configuration.
    DbtConfig {
        node_id: crate::ast::NodeId,
        /// Span of the 'config' function name token
        func_name_span: Span,
        /// Span of the opening parenthesis
        lparen_span: Span,
        /// Raw config arguments as key-value pairs
        /// Stored as strings since values can be complex expressions
        args: Vec<(String, String)>,
        /// Span of the closing parenthesis
        rparen_span: Span,
        /// Span covering the entire config(...) expression
        span: Span,
    },
    /// dbt this reference: this or this()
    /// Refers to the current model being compiled.
    DbtThis {
        node_id: crate::ast::NodeId,
        /// Span of the 'this' token
        this_span: Span,
        /// Optional parentheses for this() form
        parens: Option<(Span, Span)>,
        /// Span covering the entire this or this() expression
        span: Span,
    },
    /// Positional column reference: `$<n>` or `qualifier.$<n>` (e.g., `src.$1`)
    PositionRef {
        node_id: crate::ast::NodeId,
        /// Optional qualifier for qualified position refs (e.g., "src" in src.$1)
        qualifier: Option<AstObjectRef>,
        /// Span covering the dot before dollar (only present when qualified)
        dot_span: Option<Span>,
        dollar_span: Span,
        index_span: Span,
    },
    /// `[NOT] IN` list predicate: `<expr> [NOT] IN (expr, expr, ...)`.
    ///
    /// `negated` is `true` when the source spelled `NOT IN`. The
    /// `NOT` keyword's token id also lives on the syntax arena's
    /// [`crate::syntax::SyntaxInList::not_keyword`] for the formatter;
    /// this AST field exists so analyses (constraint extraction,
    /// linter rules) can determine the predicate's polarity without
    /// threading the syntax arena.
    InList {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxInListId,
        expr: Box<AstExpr>,
        list: Vec<AstExpr>,
        negated: bool,
        span: Span,
    },
    /// Whether an array holds a value: `<expr> [NOT] IN UNNEST(<array>)`
    /// (BigQuery)
    InUnnest {
        node_id: crate::ast::NodeId,
        expr: Box<AstExpr>,
        not_span: Option<Span>,
        in_span: Span,
        /// `UNNEST` through `)`
        unnest_span: Span,
        array: Box<AstExpr>,
        span: Span,
    },
    /// SQL Server's graph predicate, `MATCH (<pattern> [AND <pattern>]…)`.
    GraphMatch {
        node_id: crate::ast::NodeId,
        /// The `MATCH` keyword.
        match_span: Span,
        /// `(` through `)`.
        pattern_span: Span,
        /// Each pattern, in order, whether `AND` or `,` stands between two.
        patterns: Vec<AstGraphPattern>,
        span: Span,
    },
    /// A name used as a value one or more of whose parts is
    /// `IDENTIFIER(…)` (`IDENTIFIER('c')`, `t.IDENTIFIER(:col)`), every part
    /// as written: a column it names.
    IdentifierName {
        node_id: crate::ast::NodeId,
        name: Box<AstIdentifierName>,
        span: Span,
    },
    Case {
        node_id: crate::ast::NodeId,
        /// Typed syntax node for CASE expression structure (CASE/END/ELSE tokens).
        /// Leading/trailing trivia for these keywords are owned by the syntax layer.
        syntax_id: crate::syntax::SyntaxCaseExprId,
        kind: AstCaseKind,
        operand: Option<Box<AstExpr>>,
        whens: Vec<Box<AstCaseWhen>>, // Boxed: was 840 bytes each
        else_expr: Option<Box<AstExpr>>,
        /// Span covering the entire CASE expression.
        span: Span,
    },
    /// `[NOT] IN (subquery)` predicate: `<expr> [NOT] IN (SELECT ... [UNION/INTERSECT/EXCEPT ...])`.
    /// Structural tokens (NOT/IN keywords) are owned by the syntax layer;
    /// `negated` mirrors `SyntaxInSubquery::not_keyword.is_some()` so consumers
    /// can determine the predicate's polarity without threading the syntax
    /// arena, matching
    /// the [`AstExpr::InList`] convention.
    /// The subquery can be a single SELECT or a set operation (UNION/INTERSECT/EXCEPT).
    InSubquery {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxInSubqueryId,
        expr: Box<AstExpr>,
        subquery: Box<AstStmt>,
        negated: bool,
        span: Span,
    },
    /// Binary operation expression: `<left> <operator> <right>`.
    /// Operator token is owned by the syntax layer, operator identity stored here.
    BinaryOp {
        node_id: crate::ast::NodeId,
        left: Box<AstExpr>,
        operator: BinaryOperator,
        syntax_id: crate::syntax::SyntaxBinaryOpId,
        right: Box<AstExpr>,
        span: Span,
    },
    /// A run of three or more operands joined by `OR` (MySQL's `||` among
    /// them), or by `AND` (`&&`), however long: a walk of it is no deeper
    /// than one of a single condition. Two operands are a
    /// [`AstExpr::BinaryOp`].
    ///
    /// `operator_syntax_ids` holds one operator between each pair.
    LogicalChain {
        node_id: crate::ast::NodeId,
        operator: LogicalChainOperator,
        /// The operands in left-to-right order
        operands: Vec<Box<AstExpr>>,
        /// Syntax IDs for each operator token (for formatting with proper trivia)
        operator_syntax_ids: Vec<crate::syntax::SyntaxBinaryOpId>,
        /// Span covering the entire chain
        span: Span,
    },
    /// A run of three or more operands joined by left-associative
    /// operators of one precedence level: additive (`+`, `-`, `||` as
    /// concatenation, `<->`), multiplicative (`*`, `/`, `%`, `DIV`, `MOD`),
    /// bitwise (`<<`, `>>`, `^`, `#`, `&`, `|`) or `XOR`. It means the left
    /// fold `((a op1 b) op2 c) …`. Two operands are a [`AstExpr::BinaryOp`].
    ///
    /// Invariant: `operators.len() == operands.len() - 1`.
    OperatorChain {
        node_id: crate::ast::NodeId,
        /// The operands in left-to-right order
        operands: Vec<Box<AstExpr>>,
        /// `operators[i]` joins `operands[i]` and `operands[i + 1]`
        operators: Vec<AstChainOperator>,
        /// Span covering the entire chain
        span: Span,
    },
    /// EXISTS (subquery) predicate in WHERE/QUALIFY/etc.
    /// Structural tokens (EXISTS / parens) are owned by the syntax
    /// layer. `negated` carries the semantic NOT-EXISTS flag at the
    /// AST level so downstream consumers don't have to reach into the
    /// CST to recover it.
    /// Mirrors the existing `negated: bool` discipline on
    /// `AstExpr::InSubquery`, `AstExpr::QuantifiedSubquery`, etc.
    /// The subquery is an AstStmt to support set operations (UNION/INTERSECT/EXCEPT).
    ExistsSubquery {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxExistsSubqueryId,
        subquery: Box<AstStmt>,
        negated: bool,
        span: Span,
    },
    /// Spread operator: ** <array_expr>, which expands an array into a
    /// list of individual values for IN clauses and function calls.
    Spread {
        node_id: crate::ast::NodeId,
        stars_span: Span,
        expr: Box<AstExpr>,
        span: Span,
    },
    /// Array literal: `[expr, expr, ...]` or `ARRAY[expr, expr, ...]` or `ARRAY<type>[expr, ...]`
    /// Structural tokens (brackets) are owned by the syntax layer.
    Array {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxArrayLiteralId,
        elements: Vec<AstExpr>,
        span: Span,
        /// If true, this array uses PostgreSQL/BigQuery ARRAY[...] syntax vs Snowflake [...]
        has_array_keyword: bool,
        /// Span covering the ARRAY keyword and optional type params (e.g., `ARRAY<FLOAT64>`).
        /// Used by the formatter to emit the keyword from source.
        array_keyword_span: Option<Span>,
    },
    /// Object literal: {key: value, key2: value2, ...} or {} for empty object
    /// Snowflake syntax for inline object construction, equivalent to OBJECT_CONSTRUCT().
    /// Structural tokens (curly braces) are owned by the syntax layer.
    Object {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxObjectLiteralId,
        /// Key-value pairs. Keys can be identifiers or string literals.
        entries: Vec<(AstExpr, AstExpr)>,
        span: Span,
    },
    /// Window function call with OVER clause: func_name(args) OVER (window_spec)
    /// Examples: ROW_NUMBER() OVER (ORDER BY id), SUM(amount) OVER (PARTITION BY category)
    /// Also supports DISTINCT and WITHIN GROUP like regular function calls
    WindowFn {
        node_id: crate::ast::NodeId,
        func_name: AstIdentifier,
        /// `APPROXIMATE` modifier span when the windowed call is preceded by
        /// `APPROXIMATE` (e.g. `APPROXIMATE COUNT(DISTINCT x) OVER (...)`).
        /// Span-based to match `WindowFn`'s span-oriented header (cf. `quantifier`).
        approximate: Option<Span>,
        lparen_span: Span,
        /// Optional DISTINCT or ALL keyword inside the function call
        quantifier: Option<(AstSetQuantifier, Span)>,
        args: Vec<Box<AstFunctionArg>>, // Boxed: was 384 bytes each
        rparen_span: Span,
        /// Optional WITHIN GROUP clause (before OVER)
        within_group: Option<Box<AstWithinGroup>>,
        /// Optional FILTER (WHERE expr) clause (PG aggregate/window modifier)
        filter: Option<Box<AstFilterClause>>,
        /// Optional IGNORE/RESPECT NULLS clause (after rparen, before OVER)
        /// Span covers both keywords: "IGNORE NULLS" or "RESPECT NULLS"
        /// If Some: true = IGNORE NULLS, false = RESPECT NULLS
        null_handling: Option<(bool, Span)>,
        over_span: Span,
        window: Box<AstWindowSpec>,
        span: Span,
    },
    /// Generic windowed expression: <base_expr> OVER (window_spec)
    /// Unlike WindowFn (which is tightly coupled to a function call), this wraps
    /// an arbitrary expression with an OVER clause. Used when the base expression
    /// is not a bare function call — e.g., BigQuery's
    /// `APPROX_QUANTILES(val, 100)[OFFSET(50)] OVER (PARTITION BY grp)`
    /// where the base is an ArraySubscript containing a FunctionCall.
    WindowExpr {
        node_id: crate::ast::NodeId,
        /// The expression before OVER — can be any expression (ArraySubscript, FunctionCall, etc.)
        base: Box<AstExpr>,
        /// Span of the OVER clause (from OVER keyword through closing paren)
        over_span: Span,
        /// Window specification (PARTITION BY, ORDER BY, frame)
        window: Box<AstWindowSpec>,
        /// Full span from base expression start to OVER clause end
        span: Span,
    },
    /// Table-valued function with schema clause: `OPENJSON(...) WITH (col type [path], ...)`
    ///
    /// MSSQL syntax for defining the result schema of TVFs like OPENJSON, OPENXML.
    /// The WITH clause specifies column names, types, and optional JSON path mappings.
    /// Parsed as a postfix operator on FunctionCall (like OVER for window functions).
    TvfWithSchema {
        node_id: crate::ast::NodeId,
        /// The function call expression (OPENJSON, OPENXML, etc.)
        func_call: Box<AstExpr>,
        /// Span covering `WITH (col1 type1 [path1], ...)` — emitted verbatim by formatter
        with_schema_span: Span,
        /// Full span from function call start through WITH clause end
        span: Span,
    },
    /// Quantified subquery comparison: `<expr> <op> ANY/ALL (SELECT ...)`.
    /// Structural tokens (operator and quantifier keywords) are owned by the syntax layer.
    /// The subquery is an AstStmt to support set operations (UNION/INTERSECT/EXCEPT).
    QuantifiedSubquery {
        node_id: crate::ast::NodeId,
        left: Box<AstExpr>,
        operator: BinaryOperator,
        syntax_id: crate::syntax::SyntaxQuantifiedSubqueryId,
        quantifier: AstQuantifier,
        subquery: Box<AstStmt>,
        span: Span,
    },
    /// Comparison with each element of an array: `<expr> <op> ANY/ALL (<array>)`
    /// (PostgreSQL). The operator and quantifier tokens are in the syntax layer.
    QuantifiedArray {
        node_id: crate::ast::NodeId,
        left: Box<AstExpr>,
        operator: BinaryOperator,
        syntax_id: crate::syntax::SyntaxQuantifiedSubqueryId,
        quantifier: AstQuantifier,
        /// The array, with its parentheses ([`Self::Parenthesized`])
        array: Box<AstExpr>,
        span: Span,
    },
    /// Scripting variable reference, e.g. :my_variable, used inside
    /// Snowflake Scripting expressions (including DML inside blocks).
    /// Structural token (leading colon) is owned by the syntax layer.
    ScriptingVarRef {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxScriptingVarId,
        name_span: Span,
        span: Span,
    },
    /// Session variable reference, e.g. Snowflake's `$my_variable`, where
    /// the dialect reads `$name` so
    /// ([`crate::dialect::Dialect::dollar_name_is_session_variable`]).
    /// `name_span` covers the name without its `$`.
    SessionVarRef {
        node_id: crate::ast::NodeId,
        name_span: Span,
        span: Span,
    },
    /// Qualified star projection: table_name.* or alias.*
    /// Used in SELECT list to expand all columns from a specific table.
    /// Can include EXCLUDE, REPLACE, and RENAME modifiers like unqualified star.
    /// Example: SELECT t1.*, t2.* EXCLUDE (id) FROM t1 JOIN t2
    QualifiedStar {
        node_id: crate::ast::NodeId,
        qualifier: AstObjectRef,
        star_span: Span,
        exclude: Option<Box<AstExclude>>,
        replace: Option<Box<AstReplace>>,
        rename: Option<Box<AstRename>>,
        span: Span,
    },
    /// Unqualified star projection: *
    /// Used in SELECT list when mixed with other columns/expressions.
    /// Can include EXCLUDE, REPLACE, and RENAME modifiers.
    /// Example: SELECT col1, * EXCLUDE (id), col2 FROM t
    UnqualifiedStar {
        node_id: crate::ast::NodeId,
        star_span: Span,
        exclude: Option<Box<AstExclude>>,
        replace: Option<Box<AstReplace>>,
        rename: Option<Box<AstRename>>,
        span: Span,
    },
    /// PRIOR expression for CONNECT BY hierarchical queries.
    /// Syntax: `PRIOR <expr>`
    /// References the parent level in a hierarchical query.
    /// Example: CONNECT BY manager_id = PRIOR employee_id
    Prior {
        node_id: crate::ast::NodeId,
        prior_span: Span,
        expr: Box<AstExpr>,
        span: Span,
    },
    /// `CONNECT_BY_ROOT <expr>` (Snowflake): the value of `expr` at the
    /// root of the hierarchy a `CONNECT BY` query's row descends from.
    ConnectByRoot {
        node_id: crate::ast::NodeId,
        keyword_span: Span,
        expr: Box<AstExpr>,
        span: Span,
    },
    /// `IS [NOT] NULL` predicate: `<expr> IS [NOT] NULL`.
    ///
    /// PostgreSQL's postfix `<expr> ISNULL` and `<expr> NOTNULL` are this
    /// node too. The one word is `is_span` or `not_span`, and a keyword the
    /// spelling does not have is an empty span where it would stand.
    /// `<expr> IS [NOT] UNKNOWN` is this node, `null_span` its `UNKNOWN`.
    IsNull {
        node_id: crate::ast::NodeId,
        expr: Box<AstExpr>,
        is_span: Span,
        not_span: Option<Span>,
        null_span: Span,
        span: Span,
    },
    /// `<expr> IS [NOT] <predicate>`: `TRUE`, `FALSE`, `JSON [VALUE |
    /// ARRAY | OBJECT | SCALAR]`, `[NFC | NFD | NFKC | NFKD] NORMALIZED`.
    /// `predicate_span` covers the words after `IS [NOT]`.
    IsPredicate {
        node_id: crate::ast::NodeId,
        expr: Box<AstExpr>,
        is_span: Span,
        not_span: Option<Span>,
        predicate: AstIsPredicate,
        predicate_span: Span,
        span: Span,
    },
    /// `IS [NOT] DISTINCT FROM` predicate: `<expr1> IS [NOT] DISTINCT FROM <expr2>`
    /// NULL-safe equality comparison
    IsDistinctFrom {
        node_id: crate::ast::NodeId,
        left: Box<AstExpr>,
        right: Box<AstExpr>,
        is_span: Span,
        not_span: Option<Span>,
        distinct_span: Span,
        from_span: Span,
        span: Span,
    },
    /// `[NOT] LIKE/ILIKE/RLIKE` predicate: `<expr> [NOT] LIKE/ILIKE/RLIKE pattern [ESCAPE char]`
    Like {
        node_id: crate::ast::NodeId,
        expr: Box<AstExpr>,
        not_span: Option<Span>,
        like_kind_span: Span,
        /// `ANY | SOME | ALL` after the operator (`SOME` is `Any`), with the
        /// word's span: `pattern` is then the parenthesized patterns, an
        /// array or a query.
        quantifier: Option<(AstQuantifier, Span)>,
        pattern: Box<AstExpr>,
        escape_clause: Option<Box<AstExpr>>,
        /// `Some` when the escape clause was written as the ODBC form
        /// `{escape 'c'}`; covers `{`..`}` and the formatter emits it verbatim.
        odbc_escape_span: Option<Span>,
        span: Span,
    },
    /// `[NOT] SIMILAR TO` predicate: `<expr> [NOT] SIMILAR TO pattern [ESCAPE char]`
    /// SQL-standard regex-like pattern matching (PostgreSQL).
    /// SIMILAR TO uses SQL regular expression patterns (_, %, |, *, +, etc.).
    SimilarTo {
        node_id: crate::ast::NodeId,
        expr: Box<AstExpr>,
        not_span: Option<Span>,
        /// Span covering both SIMILAR and TO tokens
        similar_to_span: Span,
        pattern: Box<AstExpr>,
        escape_clause: Option<Box<AstExpr>>,
        /// `Some` when the escape clause was written as the ODBC form
        /// `{escape 'c'}`; covers `{`..`}` and the formatter emits it verbatim.
        odbc_escape_span: Option<Span>,
        span: Span,
    },
    /// CAST expression: CAST(expr AS type)
    /// Structural tokens (CAST keyword, parens, AS) are owned by the syntax layer.
    Cast {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxCastExprId,
        expr: Box<AstExpr>,
        target_type: AstDataType,
        span: Span,
    },
    /// TRY_CAST expression: TRY_CAST(expr AS type) - returns NULL on conversion failure
    /// Structural tokens (TRY_CAST keyword, parens, AS) are owned by the syntax layer.
    TryCast {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxTryCastId,
        expr: Box<AstExpr>,
        target_type: AstDataType,
        span: Span,
    },
    /// SAFE_CAST expression: SAFE_CAST(expr AS type) - BigQuery equivalent of TRY_CAST
    /// Returns NULL on conversion failure instead of raising an error.
    /// Structural tokens (SAFE_CAST keyword, parens, AS) are owned by the syntax layer.
    SafeCast {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxSafeCastId,
        expr: Box<AstExpr>,
        target_type: AstDataType,
        span: Span,
    },
    /// Type cast with :: operator: expr::type (PostgreSQL-style)
    /// Structural token (double-colon) is owned by the syntax layer.
    TypeCast {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxTypeCastId,
        expr: Box<AstExpr>,
        target_type: AstDataType,
        span: Span,
    },
    /// EXTRACT expression: EXTRACT(field FROM expr)
    /// Extracts a date/time field from a timestamp or interval.
    /// The field is a date part like YEAR, MONTH, DAY, DOW, HOUR, MINUTE, SECOND, etc.
    /// Structural tokens (EXTRACT keyword, parens, FROM) are owned by the syntax layer.
    Extract {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxExtractId,
        /// The date/time field to extract (e.g., DOW, YEAR, MONTH)
        field_span: Span,
        /// The part the field names in the dialect
        /// ([`crate::dialect::Dialect::date_part`]); `None` for a word it
        /// names no part.
        part: Option<DatePart>,
        /// The expression to extract from
        expr: Box<AstExpr>,
        /// Where written in an ODBC escape, `{fn EXTRACT(…)}`: the span of
        /// the expression inside the braces; `span` covers the braces.
        odbc_fn: Option<Span>,
        span: Span,
    },
    /// POSITION expression: POSITION(needle IN haystack)
    /// Returns the position of the first occurrence of needle within haystack.
    /// Structural tokens (POSITION keyword, parens, IN) are owned by the syntax layer.
    Position {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxPositionId,
        /// The needle expression (substring to search for)
        needle: Box<AstExpr>,
        /// The haystack expression (string to search in)
        haystack: Box<AstExpr>,
        /// Where written in an ODBC escape, `{fn POSITION(…)}`: the span of
        /// the expression inside the braces; `span` covers the braces.
        odbc_fn: Option<Span>,
        span: Span,
    },
    /// Full-text search predicate: `MATCH (cols) AGAINST (expr [modifier])`
    /// (MySQL). Recognized as a postfix on a function call named MATCH —
    /// nothing else is legal in that position, so recognition is ungated.
    /// All structural tokens are carried as spans (no syntax node).
    MatchAgainst {
        node_id: crate::ast::NodeId,
        /// The `MATCH(col, ...)` call (always `AstExpr::FunctionCall`).
        match_call: Box<AstExpr>,
        /// Span of the AGAINST keyword (lexes as an identifier).
        against_span: Span,
        lparen_span: Span,
        /// The search expression (typically a string literal).
        search: Box<AstExpr>,
        /// Typed search modifier; span covers the full modifier text.
        modifier: Option<AstTextSearchModifier>,
        rparen_span: Span,
        span: Span,
    },
    /// SQL Server full-text predicate: `{ CONTAINS | FREETEXT } ( { column |
    /// ( column [, …] ) | * | PROPERTY ( … ) } , search [ , LANGUAGE term ]
    /// )`. Recognized where the dialect has these predicates; the formatter
    /// emits it as written.
    FullTextPredicate {
        node_id: crate::ast::NodeId,
        kind: AstFullTextKind,
        columns: AstFullTextColumns,
        /// The search condition (`CONTAINS`) or text (`FREETEXT`).
        search: Box<AstExpr>,
        /// `LANGUAGE term`: the term.
        language: Option<Box<AstExpr>>,
        span: Span,
    },
    /// TRIM expression: `TRIM([BOTH|LEADING|TRAILING] [chars] FROM source)`
    /// ANSI trim syntax (distinct from the comma form TRIM(source) which
    /// parses as a plain function call). The trim-spec keyword and the optional
    /// trim-characters expression precede FROM. Structural tokens (TRIM
    /// identifier, parens, spec keyword, FROM) are owned by the syntax layer.
    Trim {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxTrimId,
        /// The side trimmed (BOTH / LEADING / TRAILING) and the span of its
        /// keyword; None when unspecified. The formatter emits the keyword
        /// from source, as EXTRACT's `field_span`.
        spec: Option<(TrimSide, Span)>,
        /// Optional trim-characters expression (the set of characters to strip).
        chars: Option<Box<AstExpr>>,
        /// The source string being trimmed.
        source: Box<AstExpr>,
        span: Span,
    },
    /// SUBSTRING expression: SUBSTRING(source FROM start [FOR length])
    /// ANSI substring syntax (distinct from the comma form
    /// SUBSTRING(source, start, length) which parses as a plain function call).
    /// Structural tokens (SUBSTRING identifier, parens, FROM, FOR) are owned by
    /// the syntax layer.
    Substring {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxSubstringId,
        /// The source string.
        source: Box<AstExpr>,
        /// The start position (after FROM). None for SUBSTRING(s FOR n).
        from: Option<Box<AstExpr>>,
        /// The length (after FOR). None for SUBSTRING(s FROM n).
        for_len: Option<Box<AstExpr>>,
        span: Span,
    },
    /// COLLATE expression: expr COLLATE 'spec'
    /// Specifies collation rules for string comparison and sorting.
    /// Structural tokens (COLLATE keyword, spec literal) are owned by the syntax layer.
    Collate {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxCollateId,
        expr: Box<AstExpr>,
        /// The collation's name or string, as written.
        collation: Span,
        span: Span,
    },
    /// `[NOT] BETWEEN` predicate: `<expr> [NOT] BETWEEN lower AND upper`
    /// Structural tokens (NOT/BETWEEN/AND) are owned by the syntax layer.
    /// `<expr> [NOT] BETWEEN <lower> AND <upper>`.
    ///
    /// `negated` is `true` when the source spelled `NOT BETWEEN`.
    /// Mirror of the `InList.negated` field's rationale.
    Between {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxBetweenExprId,
        expr: Box<AstExpr>,
        lower: Box<AstExpr>,
        upper: Box<AstExpr>,
        negated: bool,
        span: Span,
    },
    /// Regular function call: func_name(arg1, arg2, ...)
    /// Examples: COUNT(*), SUM(amount), AVG(salary), UPPER(name)
    /// Supports optional modifiers for aggregate functions:
    /// - DISTINCT/ALL quantifier: COUNT(DISTINCT id)
    /// - WITHIN GROUP clause: LISTAGG(...) WITHIN GROUP (ORDER BY ...)
    /// - Named arguments: FLATTEN(INPUT => expr)
    ///
    /// Structural tokens (function name identifier and parentheses, optional DISTINCT/ALL
    /// keyword) are owned by the typed syntax layer via `syntax_id`. The AST here
    /// only contains the semantic pieces: quantifier kind, arguments, WITHIN GROUP, etc.
    FunctionCall {
        node_id: crate::ast::NodeId,
        /// Typed syntax node for the function call header (name, parens, DISTINCT/ALL).
        syntax_id: crate::syntax::SyntaxFunctionCallId,
        /// `APPROXIMATE` aggregate modifier (Redshift): `APPROXIMATE COUNT(DISTINCT x)`,
        /// `APPROXIMATE PERCENTILE_DISC(...)`. A semantic modifier on the aggregate
        /// — parallel to `quantifier` (DISTINCT/ALL); the keyword token is owned by
        /// the syntax node (`approximate_keyword`). Lowered to `AggregateCall::approximate`.
        approximate: bool,
        /// Where written as an ODBC escape `{fn F(args)}`: the span of the
        /// call inside the braces; `span` then includes the braces and the
        /// formatter re-emits the whole span.
        odbc_fn: Option<Span>,
        /// Semantic function name (identifier node reused by other analyses).
        func_name: AstIdentifier,
        /// Optional DISTINCT or ALL quantifier inside the function call.
        /// The span for the keyword itself is owned by the syntax node.
        quantifier: Option<AstSetQuantifier>,
        /// Function arguments (positional or named).
        args: Vec<Box<AstFunctionArg>>, // Boxed: was 384 bytes each
        /// Optional ORDER BY clause inside the function call for aggregate ordering.
        /// PostgreSQL syntax: ARRAY_AGG(expr ORDER BY expr [ASC|DESC] [NULLS FIRST|LAST])
        /// Stored as raw span and emitted verbatim by the formatter.
        order_by_span: Option<Span>,
        /// Structured ORDER BY items for PG-style inline aggregate
        /// ordering. Populated in parallel with `order_by_span` so
        /// the formatter keeps its verbatim emission (via the span)
        /// while consumers can read the structured keys. `None` when
        /// no inline `ORDER BY` was present.
        inline_order_by: Option<Vec<Box<AstOrderItem>>>,
        /// MySQL GROUP_CONCAT `SEPARATOR 'str'` tail inside the call
        /// parens. Span covers `SEPARATOR` through the string literal;
        /// emitted verbatim between the (optional) inline ORDER BY and
        /// the closing paren. Dialect-gated at parse time.
        separator_span: Option<Span>,
        /// BigQuery `HAVING { MAX | MIN } <expr>` inside an aggregate's
        /// parentheses.
        having_extreme: Option<Box<AstHavingExtreme>>,
        /// `IGNORE NULLS` (`true`) or `RESPECT NULLS`, inside the parentheses
        /// (`ARRAY_AGG(x IGNORE NULLS)`) or after them, with its span.
        null_handling: Option<(bool, Span)>,
        /// BigQuery `LIMIT n` inside an aggregate's parentheses, after its
        /// `ORDER BY` where one is written.
        limit: Option<Box<AstCallLimit>>,
        /// Optional WITHIN GROUP clause (for ordered aggregate functions like LISTAGG).
        within_group: Option<Box<AstWithinGroup>>,
        /// Optional FILTER (WHERE expr) clause (PG aggregate modifier).
        filter: Option<Box<AstFilterClause>>,
        /// Span covering the entire function call, including WITHIN GROUP/FILTER if present.
        span: Span,
    },
    /// Scalar subquery: (SELECT ...) that returns a single value
    /// Used in SELECT list, WHERE conditions, etc.
    ///
    /// Structural tokens (parentheses) are owned by the syntax layer via
    /// `syntax_id`. The AST here stores only the semantic SELECT/set operation and
    /// the overall span. The subquery is an AstStmt to support UNION/INTERSECT/EXCEPT.
    ScalarSubquery {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxSubqueryId,
        subquery: Box<AstStmt>,
        span: Span,
    },
    /// Subquery without its own parentheses: a function argument, as in
    /// ARRAY(SELECT ...), where the parens belong to the function call, or a
    /// PL/pgSQL assignment's value written with a query's clauses (`x :=
    /// y FROM t`), which runs as `SELECT y FROM t`; that select's
    /// `select_span` is empty, where its list starts.
    ///
    /// Unlike ScalarSubquery, this has no syntax_id because there are no
    /// structural tokens (parens) to track — the formatter emits just the SELECT.
    SubqueryArg {
        node_id: crate::ast::NodeId,
        subquery: Box<AstStmt>,
        span: Span,
    },
    /// Parenthesized expression: (expr)
    /// Preserves explicit parentheses for precedence control and clarity.
    /// The structural tokens (parens) are owned by the syntax layer via `syntax_id`.
    /// Example: (a + b) * c, WHERE (x > 5 AND y < 10) OR z = 0
    Parenthesized {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxParenExprId,
        expr: Box<AstExpr>,
        span: Span,
    },
    /// Row value constructor (tuple): (expr, expr, ...)
    /// SQL-92 standard row value constructor for comparisons.
    /// Example: (a, b) IN (SELECT x, y FROM t), (col1, col2) = (1, 2)
    /// Structural tokens (parens, commas) owned by syntax layer.
    RowConstructor {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxRowConstructorId,
        elements: Vec<AstExpr>,
        span: Span,
    },
    /// Array subscript: `expr[index]`
    /// Example: `arr[0]`, `arr[i+1]`, `data:items[5]`
    /// Structural tokens (brackets) are owned by the syntax layer.
    ArraySubscript {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxArraySubscriptId,
        base: Box<AstExpr>,
        index: Box<AstExpr>,
        span: Span,
    },
    /// Array slice: `expr[lower:upper]`, either bound optional
    /// (PostgreSQL: `a[2:]`, `a[:n]`, `a[:]`). Yields an array, not an
    /// element.
    ArraySlice {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxArraySliceId,
        base: Box<AstExpr>,
        lower: Option<Box<AstExpr>>,
        upper: Option<Box<AstExpr>>,
        span: Span,
    },
    /// Object field access with colon notation: expr:field
    /// Example: data:name, obj:customer:address, src:salesperson.name
    /// Note: field can be unquoted identifier or quoted string
    /// Structural token (colon) is owned by the syntax layer.
    ObjectFieldColon {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxColonFieldId,
        base: Box<AstExpr>,
        field_span: Span,
        span: Span,
    },
    /// Object field access with bracket notation: expr['field']
    /// Example: obj['name'], data['complex-field'], src['field with spaces']
    /// Structural tokens (brackets) are owned by the syntax layer.
    ObjectFieldBracket {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxBracketFieldId,
        base: Box<AstExpr>,
        field: Box<AstExpr>,
        span: Span,
    },
    /// Object field access with dot notation: expr.field
    /// Example: data['key'].subfield, func().result
    /// Used for Snowflake semi-structured data access when dot follows a bracket or other expression.
    /// Structural token (dot) is owned by the syntax layer.
    ObjectFieldDot {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxDotFieldId,
        base: Box<AstExpr>,
        field_span: Span,
        span: Span,
    },
    /// Method call on an expression: expr.method(args)
    /// Example: (SELECT ... FOR XML PATH(''), TYPE).value('.', 'NVARCHAR(MAX)')
    /// Used for MSSQL XML methods (.value, .query, .nodes, .modify, .exist) and similar patterns.
    MethodCall {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxDotFieldId,
        base: Box<AstExpr>,
        method_name_span: Span,
        args: Vec<AstExpr>,
        lparen_span: Span,
        rparen_span: Span,
        span: Span,
    },
    /// `NEXT VALUE FOR sequence` (T-SQL, the SQL standard): the sequence's
    /// next number. An `OVER (ORDER BY …)` after it makes it a window
    /// expression's base.
    NextValueFor {
        node_id: crate::ast::NodeId,
        /// `NEXT VALUE FOR`.
        keywords_span: Span,
        sequence: AstObjectRef,
        span: Span,
    },
    /// T-SQL static method of a type: `geography::STGeomFromWKB(@b, 4326)`,
    /// `sys.geometry::Point(1, 2, 0)`, `tSQLtPrivate::Info()`.
    StaticMethodCall {
        node_id: crate::ast::NodeId,
        /// The type as written before `::`: `geography`, `[sys].[geometry]`.
        type_span: Span,
        /// The `::` between the type and the method.
        colons_span: Span,
        method_name_span: Span,
        args: Vec<AstExpr>,
        lparen_span: Span,
        rparen_span: Span,
        span: Span,
    },
    /// Qualified star from expression: expr.*
    /// Example: data['key'].*
    /// Used when .* follows an arbitrary expression (not just an identifier).
    QualifiedStarFromExpr {
        node_id: crate::ast::NodeId,
        base: Box<AstExpr>,
        star_span: Span,
        span: Span,
    },
    /// Jinja conditional expression: {% if %}...{% elif %}...{% else %}...{% endif %}
    /// Used when Jinja control flow appears in expression contexts like FROM, WHERE, JOIN ON.
    /// Example: FROM {% if prod %}prod{% else %}dev{% endif %}.orders
    ///          WHERE {% if filter %}status = 'active'{% endif %}
    JinjaConditional {
        node_id: crate::ast::NodeId,
        /// Opening {% if %} or {% for %} delimiter
        opening: Box<JinjaBlockDelimiter>,
        /// Content in the "then" branch (expression or unparsed span)
        then_body: Box<JinjaBody>,
        /// Optional {% elif %} branches (delimiter + body)
        elif_branches: Box<Vec<(JinjaBlockDelimiter, JinjaBody)>>,
        /// Optional {% else %} branch (delimiter + body)
        else_branch: Option<Box<(JinjaBlockDelimiter, JinjaBody)>>,
        /// Closing {% endif %} or {% endfor %} delimiter
        closing: Box<JinjaBlockDelimiter>,
        span: Span,
    },
    /// AT TIME ZONE expression: expr AT TIME ZONE zone
    /// Converts timestamp between time zones.
    /// Also covers AT LOCAL (where zone is None, meaning session timezone).
    /// Structural tokens (AT, TIME, ZONE, LOCAL) are owned by the syntax layer.
    AtTimeZone {
        node_id: crate::ast::NodeId,
        syntax_id: crate::syntax::SyntaxAtTimeZoneId,
        /// The timestamp/time expression being converted
        expr: Box<AstExpr>,
        /// The timezone expression (string literal, interval, column ref, etc.)
        /// None for AT LOCAL (uses session timezone)
        zone: Option<Box<AstExpr>>,
        span: Span,
    },
    /// Typed string literal: TYPE_NAME 'string_value'
    /// BigQuery syntax for typed literals like DATE '2024-01-15', TIMESTAMP '...', etc.
    /// Supported type names: DATE, TIME, DATETIME, TIMESTAMP, NUMERIC, BIGNUMERIC,
    /// DECIMAL, BIGDECIMAL, JSON
    TypedStringLiteral {
        node_id: crate::ast::NodeId,
        /// Span of the type name keyword (e.g., "DATE", "TIMESTAMP").
        /// For the ODBC escape form this is the introducer (`d`/`t`/`ts`/`guid`).
        type_name_span: Span,
        /// Span of the string literal (e.g., "'2024-01-15'")
        value_span: Span,
        /// `Some` when written as an ODBC escape (`{d '…'}` etc.); `span` then
        /// includes the braces and the formatter re-emits it verbatim. Lowering
        /// uses the canonical type name instead of slicing `type_name_span`.
        odbc_kind: Option<OdbcLiteralKind>,
        /// Combined span covering both tokens (braces included for ODBC form)
        span: Span,
    },
    /// Error placeholder for unparseable expression content.
    /// Used for LSP error recovery - allows parsing to continue past invalid expressions.
    /// Contains diagnostic information about what went wrong.
    Error {
        /// Unique identifier for this error node
        node_id: crate::ast::NodeId,
        /// Source location of the error (covers the unparseable content)
        span: Span,
        /// Human-readable error message
        message: String,
        /// Tokens that were skipped (for debugging, limited to first N)
        partial_tokens: Vec<String>,
    },
}

/// One pattern of SQL Server's graph `MATCH`.
#[derive(Debug, Clone)]
pub enum AstGraphPattern {
    /// Nodes joined by fixed steps: `a -(e)-> b <-(f)- c`.
    Steps {
        first: AstGraphNode,
        steps: Vec<AstGraphStep>,
        span: Span,
    },
    /// `SHORTEST_PATH(<path> [AND <path>]…)`: paths of any length.
    ShortestPath {
        keyword_span: Span,
        paths: Vec<AstGraphPath>,
        span: Span,
    },
    /// `LAST_NODE(a) = LAST_NODE(b)`: two paths ending at one node.
    LastNodesEqual {
        left: AstGraphNode,
        right: AstGraphNode,
        span: Span,
    },
}

/// A node of a graph pattern: its alias, or `LAST_NODE(alias)`.
#[derive(Debug, Clone)]
pub struct AstGraphNode {
    pub alias: AstIdentifier,
    /// `LAST_NODE`, where the node is written as the last of a path.
    pub last_node_span: Option<Span>,
    pub span: Span,
}

/// The way an edge points between two nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGraphDirection {
    /// `-(edge)->`: from the node before to the node after.
    Outgoing,
    /// `<-(edge)-`: from the node after to the node before.
    Incoming,
}

/// A fixed step: an edge, then the node it reaches.
#[derive(Debug, Clone)]
pub struct AstGraphStep {
    pub direction: AstGraphDirection,
    pub edge: AstIdentifier,
    pub node: AstGraphNode,
    pub span: Span,
}

/// A path of any length: a node outside the parentheses, the steps
/// repeated inside them, and how often they may repeat.
#[derive(Debug, Clone)]
pub struct AstGraphPath {
    /// The node outside the parentheses.
    pub anchor: AstGraphNode,
    /// Whether the anchor comes before the parentheses
    /// (`a(-(e)->b)+`) or after them (`(a-(e)->)+b`).
    pub anchor_first: bool,
    /// Each step inside the parentheses: its edge and direction, and its
    /// node (the node it reaches where the anchor comes first, the node it
    /// leaves where the anchor comes after).
    pub repeated: Vec<AstGraphStep>,
    pub quantifier: AstGraphQuantifier,
    pub span: Span,
}

/// How often a path's steps repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGraphQuantifier {
    /// `+`: once or more.
    OnceOrMore(Span),
    /// `{1, n}`: one to `n` times; the span is the braces'.
    UpTo { span: Span, most: Span },
}

/// Body content within a Jinja control block
/// Can be either a parsed SQL expression or an unparsed span for complex/fragment content
#[derive(Debug, Clone)]
pub enum JinjaBody {
    /// Parsed as a complete SQL expression (e.g., column reference, function call)
    Expression(Box<AstExpr>),
    /// Unparsed content span (e.g., SQL fragments like "AND x > 5", ORDER BY modifiers, complex FOR loops)
    Unparsed(Span),
}

/// A `*` of a select list, which gives several columns ([`AstExpr::as_star`]).
#[derive(Debug, Clone, Copy)]
pub struct AstStar<'a> {
    pub of: AstStarOf<'a>,
    pub exclude: Option<&'a AstExclude>,
    pub replace: Option<&'a AstReplace>,
    pub rename: Option<&'a AstRename>,
    pub span: Span,
}

/// Whose columns a `*` gives.
#[derive(Debug, Clone, Copy)]
pub enum AstStarOf<'a> {
    /// `*`: those of every source.
    Sources,
    /// `t.*`: those of the source named.
    Named(&'a AstObjectRef),
    /// `(expr).*`: the fields of a value.
    Value(&'a AstExpr),
}

/// What an expression names a part of, or writes in parentheses
/// ([`AstExpr::accessed`]).
#[derive(Debug, Clone, Copy)]
pub struct AstAccess<'a> {
    pub base: &'a AstExpr,
    /// The field of `base` it names, as written; `None` for an element or a slice
    /// of an array, and for `base` itself in parentheses.
    pub field: Option<Span>,
}

/// An expression that is one literal or one name ([`AstExpr::written`]).
#[derive(Debug, Clone, Copy)]
pub enum AstWritten<'a> {
    Literal(&'a AstLiteral),
    /// A bare or qualified name: a column, or a variable the dialect writes
    /// as one (`v`, `@v`).
    Name(&'a AstColumnRef),
    /// A variable or a parameter the dialect marks: `:v`, `$v`, `$1`, `?`.
    Variable,
}

impl AstExpr {
    /// The query this expression is, in parentheses or not.
    pub fn query(&self) -> Option<&AstStmt> {
        match self {
            AstExpr::ScalarSubquery { subquery, .. } | AstExpr::SubqueryArg { subquery, .. } => {
                Some(subquery)
            }
            AstExpr::Parenthesized { expr, .. } => expr.query(),
            AstExpr::JinjaPlaceholder { .. }
            | AstExpr::DbtRef { .. }
            | AstExpr::DbtSource { .. }
            | AstExpr::DbtVar { .. }
            | AstExpr::DbtConfig { .. }
            | AstExpr::DbtThis { .. }
            | AstExpr::PositionRef { .. }
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::ArraySubscript { .. }
            | AstExpr::ArraySlice { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldBracket { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. }
            | AstExpr::Literal { .. }
            | AstExpr::Ident { .. }
            | AstExpr::Placeholder { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. } => None,
        }
    }

    /// The operation this expression is, where its operator is written before
    /// its operand: `NOT a`, `-a`, `~a`. The parser gives such a
    /// [`AstExpr::BinaryOp`] a literal of no text as its left operand; the
    /// `AND b` a template adds to a condition has a placeholder there.
    pub fn prefix_operation(&self) -> Option<AstPrefixOperation<'_>> {
        let AstExpr::BinaryOp {
            left,
            operator,
            syntax_id,
            right,
            ..
        } = self
        else {
            return None;
        };
        let AstExpr::Literal { literal, .. } = left.as_ref() else {
            return None;
        };
        let at = literal.span();
        (at.start == at.end).then_some(AstPrefixOperation {
            operator: *operator,
            syntax_id: *syntax_id,
            operand: right,
        })
    }

    /// The integer of a position of the select list, an integer written
    /// alone as a `GROUP BY` key; a `$1` is none.
    pub fn select_position(&self) -> Option<Span> {
        let AstExpr::PositionRef {
            qualifier: None,
            dollar_span,
            index_span,
            ..
        } = self
        else {
            return None;
        };
        (dollar_span.start == dollar_span.end).then_some(*index_span)
    }

    /// The elements of a parenthesised list `(a, b)`.
    pub fn list_elements(&self) -> Option<&[AstExpr]> {
        let AstExpr::RowConstructor { elements, .. } = self else {
            return None;
        };
        Some(elements)
    }

    /// The name of the collation written over the whole expression, `a
    /// COLLATE "C"`, parentheses around it left out.
    pub fn collation(&self) -> Option<Span> {
        match self {
            AstExpr::Collate { collation, .. } => Some(*collation),
            AstExpr::Parenthesized { expr, .. } => expr.collation(),
            AstExpr::JinjaPlaceholder { .. }
            | AstExpr::DbtRef { .. }
            | AstExpr::DbtSource { .. }
            | AstExpr::DbtVar { .. }
            | AstExpr::DbtConfig { .. }
            | AstExpr::DbtThis { .. }
            | AstExpr::PositionRef { .. }
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::ScalarSubquery { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::ArraySubscript { .. }
            | AstExpr::ArraySlice { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldBracket { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. }
            | AstExpr::Literal { .. }
            | AstExpr::Ident { .. }
            | AstExpr::Placeholder { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. } => None,
        }
    }

    /// Whether the parser did not read the expression.
    pub fn is_unread(&self) -> bool {
        match self {
            AstExpr::Error { .. } => true,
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
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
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
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. } => false,
        }
    }

    /// The type's name and the string of a literal written with its type, `DATE
    /// '2024-01-15'`.
    pub fn typed_literal(&self) -> Option<(Span, Span)> {
        let AstExpr::TypedStringLiteral {
            type_name_span,
            value_span,
            ..
        } = self
        else {
            return None;
        };
        Some((*type_name_span, *value_span))
    }

    /// The literal or the name this expression is, parentheses around it left
    /// out. `None` for any other.
    pub fn written(&self) -> Option<AstWritten<'_>> {
        match self {
            AstExpr::Literal { literal, .. } => Some(AstWritten::Literal(literal)),
            AstExpr::Ident { column_ref, .. } => Some(AstWritten::Name(column_ref)),
            AstExpr::Placeholder { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. } => Some(AstWritten::Variable),
            AstExpr::Parenthesized { expr, .. } => expr.written(),
            AstExpr::JinjaPlaceholder { .. }
            | AstExpr::DbtRef { .. }
            | AstExpr::DbtSource { .. }
            | AstExpr::DbtVar { .. }
            | AstExpr::DbtConfig { .. }
            | AstExpr::DbtThis { .. }
            | AstExpr::PositionRef { .. }
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::ScalarSubquery { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::ArraySubscript { .. }
            | AstExpr::ArraySlice { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldBracket { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. } => None,
        }
    }

    /// The names this condition holds only with a value in: `a` of `a IS NOT
    /// NULL`, alone or beside others that an `AND` joins to it.
    pub fn names_not_null(&self) -> Vec<&AstColumnRef> {
        match self {
            AstExpr::Parenthesized { expr, .. } => expr.names_not_null(),
            AstExpr::IsNull { expr, not_span, .. } => match (not_span, expr.written()) {
                (Some(_), Some(AstWritten::Name(name))) => vec![name],
                (Some(_), Some(AstWritten::Literal(_) | AstWritten::Variable) | None)
                | (None, _) => Vec::new(),
            },
            AstExpr::LogicalChain {
                operator, operands, ..
            } => match operator {
                LogicalChainOperator::And => {
                    let of_each = operands.iter().flat_map(|operand| operand.names_not_null());
                    of_each.collect()
                }
                LogicalChainOperator::Or => Vec::new(),
            },
            AstExpr::BinaryOp {
                left,
                operator: BinaryOperator::And,
                right,
                ..
            } => {
                let mut names = left.names_not_null();
                names.extend(right.names_not_null());
                names
            }
            AstExpr::BinaryOp { .. }
            | AstExpr::Ident { .. }
            | AstExpr::Literal { .. }
            | AstExpr::Placeholder { .. }
            | AstExpr::JinjaPlaceholder { .. }
            | AstExpr::DbtRef { .. }
            | AstExpr::DbtSource { .. }
            | AstExpr::DbtVar { .. }
            | AstExpr::DbtConfig { .. }
            | AstExpr::DbtThis { .. }
            | AstExpr::PositionRef { .. }
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::ScalarSubquery { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. }
            | AstExpr::ArraySubscript { .. }
            | AstExpr::ArraySlice { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::ObjectFieldBracket { .. } => Vec::new(),
        }
    }

    /// The value this expression casts, however the cast is written.
    pub fn cast_value(&self) -> Option<&AstExpr> {
        match self {
            AstExpr::Cast { expr, .. }
            | AstExpr::TypeCast { expr, .. }
            | AstExpr::TryCast { expr, .. }
            | AstExpr::SafeCast { expr, .. } => Some(expr),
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
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::ScalarSubquery { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. }
            | AstExpr::Parenthesized { .. }
            | AstExpr::ArraySubscript { .. }
            | AstExpr::ArraySlice { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::ObjectFieldBracket { .. } => None,
        }
    }

    /// Where the literal this expression is, or casts, is written: the string
    /// of one written with its type (`TIMESTAMP '…'`). Parentheses are left
    /// out.
    pub fn literal_span(&self) -> Option<Span> {
        if let Some((_, value)) = self.typed_literal() {
            return Some(value);
        }
        if let Some(value) = self.cast_value() {
            return value.literal_span();
        }
        match self.written()? {
            AstWritten::Literal(literal) => Some(literal.span()),
            AstWritten::Name(_) | AstWritten::Variable => None,
        }
    }

    /// What this expression names a part of: an element or a slice of an array, a
    /// field of an object; or writes in parentheses. `None` for any other.
    pub fn accessed(&self) -> Option<AstAccess<'_>> {
        let part = |base, field| Some(AstAccess { base, field });
        match self {
            AstExpr::Parenthesized { expr, .. } => part(expr, None),
            AstExpr::ArraySubscript { base, .. } | AstExpr::ArraySlice { base, .. } => {
                part(base, None)
            }
            AstExpr::ObjectFieldColon {
                base, field_span, ..
            }
            | AstExpr::ObjectFieldDot {
                base, field_span, ..
            } => part(base, Some(*field_span)),
            AstExpr::ObjectFieldBracket { base, field, .. } => part(base, Some(field.span())),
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
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::ScalarSubquery { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. } => None,
        }
    }

    /// The star this expression is; `None` for one that gives one column.
    pub fn as_star(&self) -> Option<AstStar<'_>> {
        if let AstExpr::UnqualifiedStar {
            exclude,
            replace,
            rename,
            span,
            node_id: _,
            star_span: _,
        } = self
        {
            Some(AstStar {
                of: AstStarOf::Sources,
                exclude: exclude.as_deref(),
                replace: replace.as_deref(),
                rename: rename.as_deref(),
                span: *span,
            })
        } else if let AstExpr::QualifiedStar {
            qualifier,
            exclude,
            replace,
            rename,
            span,
            node_id: _,
            star_span: _,
        } = self
        {
            Some(AstStar {
                of: AstStarOf::Named(qualifier),
                exclude: exclude.as_deref(),
                replace: replace.as_deref(),
                rename: rename.as_deref(),
                span: *span,
            })
        } else if let AstExpr::QualifiedStarFromExpr {
            base,
            span,
            node_id: _,
            star_span: _,
        } = self
        {
            Some(AstStar {
                of: AstStarOf::Value(base),
                exclude: None,
                replace: None,
                rename: None,
                span: *span,
            })
        } else {
            None
        }
    }

    /// The elements of the array it writes out, parentheses around it left out;
    /// `None` for any other expression.
    pub fn array_elements(&self) -> Option<&[AstExpr]> {
        match self {
            AstExpr::Array { elements, .. } => Some(elements),
            AstExpr::Parenthesized { expr, .. } => expr.array_elements(),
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
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
            | AstExpr::FunctionCall { .. }
            | AstExpr::ScalarSubquery { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::ArraySubscript { .. }
            | AstExpr::ArraySlice { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldBracket { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. } => None,
        }
    }

    /// The fields of this expression where it is a BigQuery or Databricks
    /// struct, `STRUCT('a' AS b, 'c')`, its type written or not.
    pub fn struct_elements<'e>(&'e self, source: &str) -> Option<Vec<&'e AstExpr>> {
        let (name, args) = self.function_call()?;
        let written = source.get(name.start as usize..name.end as usize)?;
        let word = written.split('<').next().unwrap_or(written).trim();
        if !word.eq_ignore_ascii_case("STRUCT") {
            return None;
        }
        args.iter()
            .map(|arg| match arg.as_ref() {
                AstFunctionArg::Positional(element) => Some(element.as_ref()),
                AstFunctionArg::AliasedArg { value, .. } => Some(value.as_ref()),
                AstFunctionArg::Named { .. }
                | AstFunctionArg::Lambda { .. }
                | AstFunctionArg::BulkArg { .. }
                | AstFunctionArg::Unparsed { .. }
                | AstFunctionArg::Table { .. }
                | AstFunctionArg::DataType { .. }
                | AstFunctionArg::NonValue { .. }
                | AstFunctionArg::Stage { .. }
                | AstFunctionArg::Introduced { .. } => None,
            })
            .collect()
    }

    /// The name and the arguments of the function call it is.
    pub fn function_call(&self) -> Option<(Span, &[Box<AstFunctionArg>])> {
        match self {
            AstExpr::FunctionCall {
                func_name, args, ..
            } => Some((func_name.span, args)),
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
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Case { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::BinaryOp { .. }
            | AstExpr::LogicalChain { .. }
            | AstExpr::OperatorChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Cast { .. }
            | AstExpr::TryCast { .. }
            | AstExpr::SafeCast { .. }
            | AstExpr::TypeCast { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::Trim { .. }
            | AstExpr::Substring { .. }
            | AstExpr::Collate { .. }
            | AstExpr::Between { .. }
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
            | AstExpr::NextValueFor { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::AtTimeZone { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. } => None,
        }
    }

    /// The elements of this expression where it is a row: a parenthesised
    /// list, or a `ROW(…)` call (any case) with positional arguments only
    /// and no modifier. `source` is the text the expression was parsed from.
    pub fn row_elements<'e>(&'e self, source: &str) -> Option<Vec<&'e AstExpr>> {
        if let AstExpr::RowConstructor { elements, .. } = self {
            return Some(elements.iter().collect());
        }
        let AstExpr::FunctionCall {
            approximate: false,
            odbc_fn: None,
            func_name,
            quantifier: None,
            args,
            order_by_span: None,
            inline_order_by: None,
            separator_span: None,
            within_group: None,
            filter: None,
            ..
        } = self
        else {
            return None;
        };
        if !source
            .get(func_name.span.start as usize..func_name.span.end as usize)
            .is_some_and(|name| name.eq_ignore_ascii_case("ROW"))
        {
            return None;
        }
        args.iter()
            .map(|arg| match arg.as_ref() {
                AstFunctionArg::Positional(element) => Some(element.as_ref()),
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
            })
            .collect()
    }

    /// The text the expression is written over, a column's qualifier
    /// included.
    pub fn span(&self) -> Span {
        match self {
            AstExpr::Ident { column_ref, .. } => column_ref.span(),
            AstExpr::Literal { literal, .. } => literal.span(),
            AstExpr::Placeholder { span, .. } => *span,
            AstExpr::JinjaPlaceholder { span, .. } => *span,
            AstExpr::PositionRef {
                qualifier,
                dollar_span,
                index_span,
                ..
            } => Span {
                start: qualifier
                    .as_ref()
                    .map(|q| q.span.start)
                    .unwrap_or(dollar_span.start),
                end: index_span.end,
            },
            AstExpr::InList { span, .. } => *span,
            AstExpr::InUnnest { span, .. } => *span,
            AstExpr::GraphMatch { span, .. } => *span,
            AstExpr::IdentifierName { span, .. } => *span,
            AstExpr::Case { span, .. } => *span,
            AstExpr::InSubquery { span, .. } => *span,
            AstExpr::BinaryOp { span, .. } => *span,
            AstExpr::LogicalChain { span, .. } => *span,
            AstExpr::OperatorChain { span, .. } => *span,
            AstExpr::ExistsSubquery { span, .. } => *span,
            AstExpr::Spread { span, .. } => *span,
            AstExpr::Array { span, .. } => *span,
            AstExpr::Object { span, .. } => *span,
            AstExpr::WindowFn { span, .. } => *span,
            AstExpr::WindowExpr { span, .. } => *span,
            AstExpr::TvfWithSchema { span, .. } => *span,
            AstExpr::QuantifiedSubquery { span, .. } => *span,
            AstExpr::QuantifiedArray { span, .. } => *span,
            AstExpr::ScriptingVarRef { span, .. } => *span,
            AstExpr::SessionVarRef { span, .. } => *span,
            AstExpr::QualifiedStar { span, .. } => *span,
            AstExpr::UnqualifiedStar { span, .. } => *span,
            AstExpr::Prior { span, .. } => *span,
            AstExpr::ConnectByRoot { span, .. } => *span,
            AstExpr::IsNull { span, .. } => *span,
            AstExpr::IsPredicate { span, .. } => *span,
            AstExpr::IsDistinctFrom { span, .. } => *span,
            AstExpr::Like { span, .. } => *span,
            AstExpr::SimilarTo { span, .. } => *span,
            AstExpr::Cast { span, .. } => *span,
            AstExpr::TryCast { span, .. } => *span,
            AstExpr::SafeCast { span, .. } => *span,
            AstExpr::TypeCast { span, .. } => *span,
            AstExpr::Extract { span, .. } => *span,
            AstExpr::MatchAgainst { span, .. } => *span,
            AstExpr::FullTextPredicate { span, .. } => *span,
            AstExpr::Position { span, .. } => *span,
            AstExpr::Trim { span, .. } => *span,
            AstExpr::Substring { span, .. } => *span,
            AstExpr::Collate { span, .. } => *span,
            AstExpr::Between { span, .. } => *span,
            AstExpr::FunctionCall { span, .. } => *span,
            AstExpr::ScalarSubquery { span, .. } => *span,
            AstExpr::SubqueryArg { span, .. } => *span,
            AstExpr::Parenthesized { span, .. } => *span,
            AstExpr::RowConstructor { span, .. } => *span,
            AstExpr::ArraySubscript { span, .. } => *span,
            AstExpr::ArraySlice { span, .. } => *span,
            AstExpr::ObjectFieldColon { span, .. } => *span,
            AstExpr::ObjectFieldBracket { span, .. } => *span,
            AstExpr::ObjectFieldDot { span, .. } => *span,
            AstExpr::MethodCall { span, .. } => *span,
            AstExpr::StaticMethodCall { span, .. } => *span,
            AstExpr::NextValueFor { span, .. } => *span,
            AstExpr::QualifiedStarFromExpr { span, .. } => *span,
            AstExpr::JinjaConditional { span, .. } => *span,
            AstExpr::DbtRef { span, .. } => *span,
            AstExpr::DbtSource { span, .. } => *span,
            AstExpr::DbtVar { span, .. } => *span,
            AstExpr::DbtConfig { span, .. } => *span,
            AstExpr::DbtThis { span, .. } => *span,
            AstExpr::AtTimeZone { span, .. } => *span,
            AstExpr::TypedStringLiteral { span, .. } => *span,
            AstExpr::Error { span, .. } => *span,
        }
    }

    /// Returns the unique node ID for this expression.
    pub fn node_id(&self) -> crate::ast::NodeId {
        // All AstExpr variants are inline structs with a `node_id` field.
        // This is kept as a manual match (rather than macro-generated) because
        // AstExpr::span() derives the span of a column, a literal and a
        // position reference from their parts, which makes the shared macro
        // awkward. But the node_id() access is completely uniform.
        impl_node_id_match!(
            self,
            AstExpr,
            [
                Ident,
                Literal,
                Placeholder,
                JinjaPlaceholder,
                PositionRef,
                InList,
                InUnnest,
                GraphMatch,
                IdentifierName,
                Case,
                InSubquery,
                BinaryOp,
                LogicalChain,
                OperatorChain,
                ExistsSubquery,
                Spread,
                Array,
                Object,
                WindowFn,
                WindowExpr,
                TvfWithSchema,
                QuantifiedSubquery,
                QuantifiedArray,
                ScriptingVarRef,
                SessionVarRef,
                QualifiedStar,
                UnqualifiedStar,
                Prior,
                ConnectByRoot,
                IsNull,
                IsPredicate,
                IsDistinctFrom,
                Like,
                SimilarTo,
                Cast,
                TryCast,
                SafeCast,
                TypeCast,
                Extract,
                MatchAgainst,
                FullTextPredicate,
                Position,
                Trim,
                Substring,
                Collate,
                Between,
                FunctionCall,
                ScalarSubquery,
                SubqueryArg,
                Parenthesized,
                RowConstructor,
                ArraySubscript,
                ArraySlice,
                ObjectFieldColon,
                ObjectFieldBracket,
                ObjectFieldDot,
                MethodCall,
                StaticMethodCall,
                NextValueFor,
                QualifiedStarFromExpr,
                JinjaConditional,
                DbtRef,
                DbtSource,
                DbtVar,
                DbtConfig,
                DbtThis,
                AtTimeZone,
                TypedStringLiteral,
                Error,
            ]
        )
    }
}

/// Jinja template syntax kind.
/// Identifies which type of Jinja delimiter was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JinjaKind {
    /// Expression: {{ ... }}
    /// Outputs a value, e.g., {{ ref('table_name') }}
    Expression,
    /// Statement: {% ... %}
    /// Control flow, e.g., {% if condition %}, {% for item in list %}
    Statement,
    /// Comment: {# ... #}
    /// Template comments that don't appear in output
    Comment,
}

#[derive(Debug, Clone)]
pub enum AstLiteral {
    Number {
        span: Span,
    },
    /// A money literal such as T-SQL `$100` or `$1.50`. `span` is the
    /// literal as written, with a leading `+` where one is; `amount_span`
    /// is the number after the currency sign.
    Money {
        span: Span,
        amount_span: Span,
    },
    String {
        span: Span,
    },
    /// String literals written one after another, which the dialect joins
    /// into one ([`crate::dialect::Dialect::adjacent_string_literals_join`]):
    /// MySQL `'a' 'b'`, Databricks `"a" "b"`, the value `'ab'`. Each part
    /// is one literal as written.
    Adjacent {
        parts: Vec<Span>,
    },
    /// A string literal containing Jinja expressions, e.g., `'prefix{{ var }}suffix'`
    /// The span covers the entire string from opening to closing quote.
    StringWithJinja {
        span: Span,
    },
    Boolean {
        span: Span,
    },
    Null {
        span: Span,
    },
    /// `INTERVAL value [unit [TO unit]]`, as written: `span` from `INTERVAL`
    /// (an ODBC escape's braces included) through its last unit.
    Interval {
        span: Span,
        /// The value: a string (`'0-0 0 4:0:0'`, `'4 hours'`) or a count
        /// (`4`, `n + 1`).
        value: Span,
        /// Its qualifier's unit, and the unit after `TO`.
        leading: Option<Span>,
        trailing: Option<Span>,
    },
}

impl AstLiteral {
    /// The string literals whose values, joined, are its value: one, or
    /// several written one after another; none for one that is no string, or
    /// that a template writes into.
    pub fn strings(&self) -> &[Span] {
        match self {
            AstLiteral::String { span } => std::slice::from_ref(span),
            AstLiteral::Adjacent { parts } => parts,
            AstLiteral::StringWithJinja { .. }
            | AstLiteral::Number { .. }
            | AstLiteral::Money { .. }
            | AstLiteral::Boolean { .. }
            | AstLiteral::Null { .. }
            | AstLiteral::Interval { .. } => &[],
        }
    }

    pub fn span(&self) -> Span {
        match self {
            AstLiteral::Number { span } => *span,
            AstLiteral::Money { span, .. } => *span,
            AstLiteral::String { span } => *span,
            AstLiteral::Adjacent { parts } => Span {
                start: parts.first().map_or(0, |part| part.start),
                end: parts.last().map_or(0, |part| part.end),
            },
            AstLiteral::StringWithJinja { span } => *span,
            AstLiteral::Boolean { span } => *span,
            AstLiteral::Null { span } => *span,
            AstLiteral::Interval { span, .. } => *span,
        }
    }
}

/// Window specification for OVER clause.
///
/// The structural tokens (OVER keyword, parentheses, PARTITION BY, ORDER BY keywords)
/// are owned by the syntax layer via `syntax_id`. The AST only stores semantic content.
#[derive(Debug, Clone)]
pub struct AstWindowSpec {
    pub node_id: crate::ast::NodeId,
    /// Reference to the typed syntax node that owns all structural tokens.
    /// The formatter uses this for O(1) token access with trivia preservation.
    pub syntax_id: crate::syntax::SyntaxOverClauseId,
    /// Optional reference to an existing named window (for bare `OVER w` or `OVER (w ...)`)
    pub existing_window_name: Option<Span>,
    /// Partition expressions (semantic content only)
    pub partition_by: Vec<AstExpr>,
    /// Order by items (semantic content only)
    pub order_by: Vec<AstOrderItem>,
    /// Optional window frame specification
    pub frame: Option<Box<AstWindowFrame>>,
}

/// A WINDOW clause in a SELECT statement.
/// Syntax: WINDOW w AS (window_spec) [, w2 AS (window_spec2), ...]
#[derive(Debug, Clone)]
pub struct AstWindowClause {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire WINDOW clause (from WINDOW keyword to end of last definition)
    pub span: Span,
    /// Span covering the WINDOW keyword itself
    pub window_keyword_span: Span,
    /// Named window definitions
    pub definitions: Vec<AstWindowDefinition>,
}

/// A single named window definition within a WINDOW clause.
/// Syntax: name AS (window_spec)
#[derive(Debug, Clone)]
pub struct AstWindowDefinition {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire definition (name AS (...))
    pub span: Span,
    /// Window name identifier span
    pub name_span: Span,
    /// Span covering the AS keyword
    pub as_keyword_span: Span,
    /// The window specification (reuses SyntaxOverClause for structural tokens)
    pub window_spec: AstWindowSpec,
}

/// WITHIN GROUP clause for ordered aggregate functions like LISTAGG
/// Syntax: WITHIN GROUP (ORDER BY expr [ASC|DESC], ...)
#[derive(Debug, Clone)]
pub struct AstWithinGroup {
    pub node_id: crate::ast::NodeId,
    pub within_span: Span,
    pub group_span: Span,
    pub lparen_span: Span,
    /// What orders the group.
    pub order: AstWithinGroupOrder,
    /// The `ORDER BY` items; none for `GRAPH PATH`.
    pub order_by: Vec<AstOrderItem>,
    pub rparen_span: Span,
    pub span: Span,
}

/// What orders an [`AstWithinGroup`].
#[derive(Debug, Clone, Copy)]
pub enum AstWithinGroupOrder {
    /// `ORDER BY …`: its two keywords.
    OrderBy { order_span: Span, by_span: Span },
    /// SQL Server's `GRAPH PATH`: the order of the path a
    /// `MATCH(SHORTEST_PATH(…))` traverses. Its two keywords.
    GraphPath { graph_span: Span, path_span: Span },
}

/// FILTER (WHERE expr) clause on aggregate or window function calls.
/// Example: `count(*) FILTER (WHERE status = 'active')`
#[derive(Debug, Clone)]
pub struct AstFilterClause {
    pub node_id: crate::ast::NodeId,
    /// The filter predicate expression (the expr inside WHERE)
    pub expr: Box<AstExpr>,
    /// Span covering "FILTER (WHERE expr)" — the entire clause
    pub span: Span,
}

/// Function call argument - either positional or named
/// Examples:
/// - Positional: `func(expr1, expr2)`
/// - Named: `func(PARAM => value)`
/// - Lambda: `func(array, x -> x > 5)`
/// - Mixed: `func(expr1, PARAM => value, expr2)`
#[derive(Debug, Clone)]
pub enum AstFunctionArg {
    /// Positional argument: any expression
    Positional(Box<AstExpr>),
    /// Named argument with => syntax
    /// Example: INPUT => b.payload, ROWCOUNT => 100
    Named {
        name: AstIdentifier,
        arrow_span: Span,
        value: Box<AstExpr>,
    },
    /// Lambda expression with -> syntax (Snowflake array functions)
    /// Example: FILTER(arr, x -> x > 5), TRANSFORM(arr, (x, i) -> x + i)
    Lambda {
        /// Lambda parameter(s) - single identifier or multiple in parentheses
        params: Vec<AstIdentifier>,
        /// Span of the -> arrow token
        arrow_span: Span,
        /// Lambda body expression
        body: Box<AstExpr>,
        /// Full span from params to end of body
        span: Span,
    },
    /// Aliased argument with AS syntax (BigQuery STRUCT constructors)
    /// Example: STRUCT(1 AS x, 'hello' AS y)
    AliasedArg {
        /// The value expression
        value: Box<AstExpr>,
        /// Span of the AS keyword
        as_span: Span,
        /// The alias identifier
        alias: AstIdentifier,
    },
    /// T-SQL `OPENROWSET(BULK '<file>', …)` first argument: the `BULK`
    /// identifier prefix immediately followed by the file-path literal, with no
    /// comma between them. The `BULK` form reads a file from the database
    /// server's filesystem — a data-access surface distinct from the
    /// remote-server (provider / connection-string) forms.
    BulkArg {
        /// Span of the `BULK` identifier prefix.
        bulk_span: Span,
        /// The file-path expression (typically a string literal).
        value: Box<AstExpr>,
    },
    /// An argument of a table-valued function called in `FROM`, written in
    /// a grammar the expression reader does not read (BigQuery's `MODEL
    /// d.m`, MySQL `JSON_TABLE`'s `'$[*]' COLUMNS (…)`): its text up to the
    /// next `,` or `)` of the call.
    Unparsed { span: Span },
    /// An argument of a table-valued function called in `FROM` that is a
    /// table: `TABLE name` (BigQuery `ML.PREDICT(MODEL m, TABLE t)`) or
    /// `TABLE ( name )` (Databricks), with the `PARTITION BY` and `ORDER BY`
    /// lists Databricks writes after it, read as a window's.
    Table {
        /// The `TABLE` keyword.
        table_keyword: Option<Span>,
        name: Box<AstObjectRef>,
        partition_by: Vec<AstExpr>,
        order_by: Vec<AstOrderItem>,
        span: Span,
    },
    /// An argument the dialect says names a data type
    /// ([`crate::dialect::Dialect::non_value_arguments`]): the `INT` of
    /// T-SQL's `CONVERT(INT, x)`, the `SIGNED` of MySQL's
    /// `CONVERT(x, SIGNED)`. With `named`, one given by name after `TYPE`
    /// (Snowflake `response_format => TYPE OBJECT(a STRING)`).
    DataType {
        named: Option<Box<AstNamedType>>,
        data_type: AstDataType,
        span: Span,
    },
    /// An argument the dialect says is no value and no type
    /// ([`crate::dialect::Dialect::non_value_arguments`]): the `day` of
    /// `DATEADD(day, 1, d)`, the `NFKC` of `NORMALIZE(s, NFKC)`.
    NonValue { value: AstNonValue, span: Span },
    /// A stage, with the path written against it: the `@s/a` of Snowflake's
    /// `GET_PRESIGNED_URL(@s/a, 'x.pdf')`.
    Stage {
        stage: Box<crate::ast::AstStageRef>,
        span: Span,
    },
    /// An argument a keyword introduces in place of a comma
    /// ([`crate::dialect::Dialect::introduced_arguments`]): `PLACING r` of
    /// `OVERLAY(s PLACING r FROM 2)`, `USING utf8mb4` of MySQL's
    /// `CONVERT(s USING utf8mb4)`.
    Introduced {
        keyword_span: Span,
        value: AstIntroducedValue,
    },
}

impl AstFunctionArg {
    /// Whether the argument is a `*` alone.
    pub fn is_star(&self) -> bool {
        match self {
            AstFunctionArg::Positional(value) => {
                matches!(value.as_ref(), AstExpr::UnqualifiedStar { .. })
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
            | AstFunctionArg::Introduced { .. } => false,
        }
    }
}

/// What is written before the data type of an argument given by name:
/// `response_format => TYPE`.
#[derive(Debug, Clone)]
pub struct AstNamedType {
    pub name: AstIdentifier,
    pub arrow_span: Span,
    pub type_keyword_span: Span,
}

/// What follows the keyword of an [`AstFunctionArg::Introduced`].
#[derive(Debug, Clone)]
pub enum AstIntroducedValue {
    /// A value: `PLACING r`, T-SQL's `USING 'en-US'`.
    Expr(Box<AstExpr>),
    /// A data type: `AS CHAR(4)`.
    DataType { data_type: AstDataType, span: Span },
    /// A name that is no value and no column: `USING utf8mb4`, `NAME n`.
    Name(AstIdentifier),
}

impl AstIntroducedValue {
    /// The span of what follows the keyword.
    pub fn span(&self) -> Span {
        match self {
            Self::Expr(value) => value.span(),
            Self::DataType { span, .. } => *span,
            Self::Name(name) => name.span,
        }
    }
}

/// What an [`AstFunctionArg::NonValue`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNonValue {
    Unit(DatePart),
    Keyword(ArgKeyword),
}

#[derive(Debug, Clone)]
pub struct AstWindowFrame {
    pub node_id: crate::ast::NodeId,
    /// Span covering ROWS or RANGE keyword
    pub kind_span: Span,
    pub kind: AstWindowFrameKind,
    /// Span covering BETWEEN keyword (None if single bound without BETWEEN)
    pub between_span: Option<Span>,
    pub start: AstFrameBound,
    /// Span covering AND keyword between bounds (None if no end bound)
    pub and_span: Option<Span>,
    pub end: Option<AstFrameBound>,
    /// `EXCLUDE …`, where written.
    pub exclusion: Option<AstFrameExclusion>,
}

#[derive(Debug, Clone)]
pub enum AstWindowFrameKind {
    Rows,
    Range,
    Groups,
}

/// A frame's `EXCLUDE CURRENT ROW | GROUP | TIES | NO OTHERS`.
#[derive(Debug, Clone)]
pub struct AstFrameExclusion {
    pub kind: AstFrameExclusionKind,
    /// From `EXCLUDE` through its last word.
    pub span: Span,
}

#[derive(Debug, Clone, Copy)]
pub enum AstFrameExclusionKind {
    CurrentRow,
    Group,
    Ties,
    NoOthers,
}

#[derive(Debug, Clone)]
pub enum AstFrameBoundKind {
    UnboundedPreceding,
    UnboundedFollowing,
    CurrentRow,
    Preceding,
    Following,
}

#[derive(Debug, Clone)]
pub struct AstFrameBound {
    pub node_id: crate::ast::NodeId,
    pub kind: AstFrameBoundKind,
    pub value: Option<Box<AstExpr>>,
    /// Span covering the entire frame bound (e.g., "UNBOUNDED PRECEDING", "CURRENT ROW", "5 FOLLOWING")
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstCaseWhen {
    pub node_id: crate::ast::NodeId,
    pub prefix_inline_fragments: Vec<JinjaInlineFragment>,
    pub when_span: Span,
    pub cond: AstExpr,
    pub then_span: Span,
    pub result: AstExpr,
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
}

#[derive(Debug, Clone)]
pub enum AstCaseKind {
    Simple,
    Searched,
}
