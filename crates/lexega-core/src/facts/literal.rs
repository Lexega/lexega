// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Public literal-value and data-type taxonomy.
//!
//! Typed numeric / temporal / interval distinctions enable predicates
//! like `literal: { gt: 100 }` to evaluate numerically rather than
//! lexicographically.

use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveTime};
use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use super::identity::IdentName;

/// A typed SQL literal. Comparison operators (`gt` / `lt` / etc.)
/// behave by kind: numeric for `integer` / `float` / `decimal`,
/// chronological for `date` / `time` / `timestamp` / `interval`,
/// lexicographic for `string`. Other kinds only support `eq` / `neq`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiteralValue {
    Null,
    /// `DEFAULT` written where a value goes: the default the written column
    /// declares.
    Default,
    Bool {
        value: bool,
    },
    Integer {
        value: i64,
    },
    Decimal {
        precision: Option<u8>,
        scale: Option<u8>,
        repr: String,
    },
    Float {
        value: f64,
    },
    String {
        value: String,
    },
    Date {
        value: NaiveDate,
    },
    Time {
        value: NaiveTime,
    },
    Timestamp {
        value: DateTime<FixedOffset>,
    },
    Interval(IntervalValue),
    Bytes {
        value: Vec<u8>,
    },
    Array {
        elements: Vec<LiteralValue>,
    },
    /// JSON / dictionary literal. Field names use `String` (not
    /// `IdentName`) because object keys can be arbitrary strings, not
    /// SQL identifiers.
    Object {
        fields: BTreeMap<String, LiteralValue>,
    },
    /// Dialect-specific or unparseable literal. Predicates match against
    /// `repr` only.
    Other {
        repr: String,
    },
}

impl LiteralValue {
    /// This literal as a report prints it, where that differs, `print`
    /// giving how a text of it prints ([`super::identity::TextOrigin::printed_text`]):
    /// each string it holds as `print` gives it, and a number, a binary
    /// value, a date, a time or an interval masked whole where `print`
    /// masks its text; a truth value and NULL as they are.
    pub(crate) fn printed(&self, print: &dyn Fn(&str) -> Option<String>) -> Option<LiteralValue> {
        let whole = |text: String| {
            print(&text).is_some().then(|| LiteralValue::Other {
                repr: super::MASKED_VALUE.to_string(),
            })
        };
        match self {
            LiteralValue::Integer { value } => whole(value.to_string()),
            LiteralValue::Decimal { repr, .. } => whole(repr.clone()),
            LiteralValue::Float { value } => whole(value.to_string()),
            LiteralValue::Date { value } => whole(value.to_string()),
            LiteralValue::Time { value } => whole(value.to_string()),
            LiteralValue::Timestamp { value } => whole(value.to_string()),
            LiteralValue::Interval(_) | LiteralValue::Bytes { .. } => whole(String::new()),
            LiteralValue::String { .. } | LiteralValue::Other { .. } => {
                let mut literal = self.clone();
                let mut changed = false;
                literal.for_each_written_text_mut(&mut |text| {
                    if let Some(printed) = print(text) {
                        *text = printed;
                        changed = true;
                    }
                });
                changed.then_some(literal)
            }
            LiteralValue::Array { elements } => {
                let printed: Vec<Option<LiteralValue>> = elements
                    .iter()
                    .map(|element| element.printed(print))
                    .collect();
                printed
                    .iter()
                    .any(Option::is_some)
                    .then(|| LiteralValue::Array {
                        elements: printed
                            .into_iter()
                            .zip(elements)
                            .map(|(printed, element)| printed.unwrap_or_else(|| element.clone()))
                            .collect(),
                    })
            }
            LiteralValue::Object { fields } => {
                let printed: Vec<(&String, &LiteralValue, Option<LiteralValue>)> = fields
                    .iter()
                    .map(|(key, value)| (key, value, value.printed(print)))
                    .collect();
                printed
                    .iter()
                    .any(|(_, _, printed)| printed.is_some())
                    .then(|| LiteralValue::Object {
                        fields: printed
                            .into_iter()
                            .map(|(key, value, printed)| {
                                (key.clone(), printed.unwrap_or_else(|| value.clone()))
                            })
                            .collect(),
                    })
            }
            LiteralValue::Null | LiteralValue::Default | LiteralValue::Bool { .. } => None,
        }
    }

    /// Visit each string this literal holds as written: a string's value
    /// and an unparsed literal's text, in arrays and objects too.
    pub(crate) fn for_each_written_text_mut(&mut self, f: &mut dyn FnMut(&mut String)) {
        match self {
            LiteralValue::String { value } => f(value),
            LiteralValue::Other { repr } => f(repr),
            LiteralValue::Array { elements } => {
                for element in elements {
                    element.for_each_written_text_mut(f);
                }
            }
            LiteralValue::Object { fields } => {
                for value in fields.values_mut() {
                    value.for_each_written_text_mut(f);
                }
            }
            LiteralValue::Null
            | LiteralValue::Default
            | LiteralValue::Bool { .. }
            | LiteralValue::Integer { .. }
            | LiteralValue::Decimal { .. }
            | LiteralValue::Float { .. }
            | LiteralValue::Date { .. }
            | LiteralValue::Time { .. }
            | LiteralValue::Timestamp { .. }
            | LiteralValue::Interval(_)
            | LiteralValue::Bytes { .. } => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct IntervalValue {
    pub years: i32,
    pub months: i32,
    pub days: i32,
    pub hours: i32,
    pub minutes: i32,
    pub seconds: i32,
    pub microseconds: i32,
}

/// Typed SQL data type. Catalog-driven for column refs; parser-driven
/// for cast expressions and ALTER TABLE column type changes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DataType {
    pub kind: DataTypeKind,
    pub precision: Option<u32>,
    pub scale: Option<u32>,
    /// The length of a character or binary type (`VARCHAR(200)`).
    pub length: Option<u32>,
    /// The element of an array (`ARRAY<STRING>`, `int[]`), or the value of
    /// a map.
    pub element_type: Option<Box<DataType>>,
    /// The key of a map (`MAP<STRING, INT64>`).
    pub key_type: Option<Box<DataType>>,
    /// The fields of a struct, in order (`STRUCT<city STRING, …>`).
    pub fields: Vec<DataTypeField>,
    pub timezone: Option<String>,
    /// The schema collection a typed `xml` validates against: T-SQL
    /// `xml (DOCUMENT sales.OrderSchema)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xml_schema: Option<XmlSchemaFacts>,
    /// Dialect-original spelling, preserved for `matches:` glob
    /// predicates over dialect-specific shapes.
    pub raw: String,
}

/// The XML schema collection a typed `xml` validates its values against.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct XmlSchemaFacts {
    pub collection: super::identity::TableRef,
    /// `document`: each value is one document with a single top element
    /// (`DOCUMENT`); `content`: a fragment (`CONTENT`, the default).
    pub content: XmlContent,
}

/// What a typed `xml` value may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum XmlContent {
    Document,
    Content,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DataTypeKind {
    // Numeric
    Boolean,
    TinyInt,
    SmallInt,
    Integer,
    BigInt,
    Real,
    Double,
    Numeric,
    Decimal,

    // String
    Char,
    Varchar,
    Text,
    NChar,
    NVarchar,
    Clob,

    // Binary
    Binary,
    Varbinary,
    Blob,
    Bytes,

    // Temporal
    Date,
    Time,
    Timestamp,
    TimestampTz,
    TimestampLtz,
    TimestampNtz,
    Interval,

    // Structured
    Array,
    Map,
    Object,
    Struct,
    Variant,
    Json,
    Jsonb,

    // Misc
    Uuid,
    Geography,
    Geometry,
    Vector,
    /// SQL Server and PostgreSQL `xml`.
    Xml,

    // Network
    Inet,
    Cidr,
    MacAddr,

    /// Dialect-specific type kinds. Predicates can fall back to
    /// `data_type.raw: { matches: ... }` for matching on the original
    /// spelling.
    Other(IdentName),
}

impl DataTypeKind {
    /// Whether a value of the type is a date, a time or both.
    pub fn is_temporal(&self) -> bool {
        match self {
            DataTypeKind::Date
            | DataTypeKind::Time
            | DataTypeKind::Timestamp
            | DataTypeKind::TimestampTz
            | DataTypeKind::TimestampLtz
            | DataTypeKind::TimestampNtz => true,
            DataTypeKind::Boolean
            | DataTypeKind::TinyInt
            | DataTypeKind::SmallInt
            | DataTypeKind::Integer
            | DataTypeKind::BigInt
            | DataTypeKind::Real
            | DataTypeKind::Double
            | DataTypeKind::Numeric
            | DataTypeKind::Decimal
            | DataTypeKind::Char
            | DataTypeKind::Varchar
            | DataTypeKind::Text
            | DataTypeKind::NChar
            | DataTypeKind::NVarchar
            | DataTypeKind::Clob
            | DataTypeKind::Binary
            | DataTypeKind::Varbinary
            | DataTypeKind::Blob
            | DataTypeKind::Bytes
            | DataTypeKind::Interval
            | DataTypeKind::Array
            | DataTypeKind::Map
            | DataTypeKind::Object
            | DataTypeKind::Struct
            | DataTypeKind::Variant
            | DataTypeKind::Json
            | DataTypeKind::Jsonb
            | DataTypeKind::Uuid
            | DataTypeKind::Geography
            | DataTypeKind::Geometry
            | DataTypeKind::Vector
            | DataTypeKind::Xml
            | DataTypeKind::Inet
            | DataTypeKind::Cidr
            | DataTypeKind::MacAddr
            | DataTypeKind::Other(_) => false,
        }
    }
}

impl DataTypeKind {
    /// Whether the one number a type of this kind is written with is its
    /// length, as a character or binary type's is.
    pub(crate) fn sized_by_length(&self) -> bool {
        match self {
            Self::Char
            | Self::Varchar
            | Self::Text
            | Self::NChar
            | Self::NVarchar
            | Self::Clob
            | Self::Binary
            | Self::Varbinary
            | Self::Blob
            | Self::Bytes => true,
            Self::Boolean
            | Self::TinyInt
            | Self::SmallInt
            | Self::Integer
            | Self::BigInt
            | Self::Real
            | Self::Double
            | Self::Numeric
            | Self::Decimal
            | Self::Date
            | Self::Time
            | Self::Timestamp
            | Self::TimestampTz
            | Self::TimestampLtz
            | Self::TimestampNtz
            | Self::Interval
            | Self::Array
            | Self::Map
            | Self::Object
            | Self::Struct
            | Self::Variant
            | Self::Json
            | Self::Jsonb
            | Self::Uuid
            | Self::Geography
            | Self::Geometry
            | Self::Vector
            | Self::Xml
            | Self::Inet
            | Self::Cidr
            | Self::MacAddr
            | Self::Other(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DataTypeField {
    pub name: Option<IdentName>,
    pub data_type: DataType,
    pub nullable: bool,
}
