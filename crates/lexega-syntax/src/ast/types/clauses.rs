// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Words and clauses kept as written: `OR REPLACE` and its kin, clauses the
//! parser does not know, and policy properties.

use super::*;
use crate::lexer::Span;

/// The word after `OR` in `CREATE OR REPLACE`, Snowflake's and T-SQL's
/// `CREATE OR ALTER`, and Databricks' `CREATE OR REFRESH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstOrWord {
    Replace,
    Alter,
    Refresh,
}

impl AstOrWord {
    pub(crate) const ALL: [AstOrWord; 3] =
        [AstOrWord::Replace, AstOrWord::Alter, AstOrWord::Refresh];

    pub(crate) fn written(self) -> &'static str {
        match self {
            AstOrWord::Replace => "REPLACE",
            AstOrWord::Alter => "ALTER",
            AstOrWord::Refresh => "REFRESH",
        }
    }
}

/// An `OR <word>` clause of a CREATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstOrClause {
    pub word: AstOrWord,
    /// From `OR` through its word.
    pub span: Span,
}

// ============================================================================
// Defensive Design: Unknown Clause Preservation
// ============================================================================
//
// These types enable the parser to handle unknown/future Snowflake features
// without breaking. When Snowflake adds new properties/clauses to open-ended
// statements (CREATE/ALTER STAGE, WAREHOUSE, INTEGRATION, etc.), the parser
// captures them as AstUnknownClause entries instead of failing.
//
// This pattern applies ONLY to open-ended statement families with KEY=VALUE
// properties, NOT to structured clauses like SELECT/WHERE/JOIN.

/// Represents an unknown clause or property that the parser doesn't recognize.
///
/// When encountering syntax we don't know how to parse (e.g., a new Snowflake
/// feature added after this parser was written), we preserve the exact source
/// span instead of failing. This allows:
///
/// 1. Forward compatibility - new Snowflake features don't break the parser
/// 2. Semantic preservation - formatter can emit unknown syntax unchanged
/// 3. Visibility - diagnostics can warn about unrecognized syntax
///

#[derive(Debug, Clone)]
pub struct AstUnknownClause {
    /// Unique node identifier for this clause
    pub node_id: crate::ast::NodeId,

    /// Property key or clause keyword span (if identifiable).
    /// When we can identify the introducer keyword (e.g., "SET", "ENCRYPTION"),
    /// we store its span here for better diagnostics.
    pub introducer: Option<Span>,

    /// The whole construct, kept as written: no fact reads it.
    pub text: UnreadText,

    /// What kind of unknown thing this is
    pub kind: UnknownKind,
}

/// Classification of unknown syntax kinds for diagnostics and handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownKind {
    /// Unknown property (KEY = VALUE we don't recognize)
    Property,

    /// Entire clause we don't recognize
    Clause,

    /// Value format we don't recognize
    Value,

    /// Unrecognized ALTER action body within a known statement type
    /// (e.g. an `ALTER SHARE` action we haven't structurally modeled).
    /// The statement classification (`StatementKind`) is correct;
    /// only the per-action shape is opaque.
    AlterAction,
}

/// A decomposed property from a CREATE policy statement.
///
/// Instead of storing a monolithic span covering `PROPERTY_NAME = VALUE`,
/// this stores each component separately, enabling:
/// - Equals-sign alignment in the formatter
/// - Accurate value extraction (no need to tokenize the name/eq)
///
/// Used by CREATE PASSWORD POLICY, CREATE SESSION POLICY, and similar statements.
#[derive(Debug, Clone, Copy)]
pub struct CreatePolicyProperty {
    /// Span covering the property name identifier (e.g. `PASSWORD_MIN_LENGTH`)
    pub name_span: Span,
    /// Span covering the `=` operator
    pub eq_span: Span,
    /// Span covering the value (e.g. `12`, `'string'`, `(...)`)
    pub value_span: Span,
    /// Span covering the entire property (`name = value`)
    pub full_span: Span,
}

impl CreatePolicyProperty {
    /// Length of the property name text.
    pub fn name_len(&self) -> usize {
        (self.name_span.end - self.name_span.start) as usize
    }
}
