// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! SQL Dialect abstraction
//!
//! This module defines the `Dialect` trait which describes dialect-specific
//! SQL behavior: keywords, identifier and string quoting, comment forms,
//! operators, and the grammar shape of statements that diverge between
//! dialects.
//!
//! # Philosophy: Parse Permissively
//!
//! The lexer asks the dialect how to tokenize. The parser asks it capability
//! questions — whether `||` concatenates, which `GRANT` grammar applies —
//! where one token sequence means different things in different dialects,
//! and never asks for its name. It does not reject a statement for belonging
//! to another dialect, and the formatter preserves whatever was parsed.
//! Dialect validation is left to the database at execution time.
//!
//! This approach:
//! - Avoids being an incorrect gatekeeper
//! - Handles real-world SQL that mixes dialect features
//! - Lets authoritative database errors guide users

use std::sync::Arc;

/// Stack-allocated ASCII uppercase copy of a word, for keyword matching
/// without the heap allocation `str::to_uppercase()` costs on every call.
///
/// SQL keywords are pure ASCII and shorter than the buffer, so a word that
/// is longer or holds a non-ASCII byte is kept as the empty string, which
/// matches no keyword.
pub(crate) struct AsciiUpper {
    buf: [u8; 64],
    len: usize,
}

impl AsciiUpper {
    #[inline]
    pub(crate) fn new(word: &str) -> Self {
        let bytes = word.as_bytes();
        let mut buf = [0u8; 64];
        if bytes.len() > buf.len() || !bytes.is_ascii() {
            return AsciiUpper { buf, len: 0 };
        }
        for (slot, byte) in buf.iter_mut().zip(bytes) {
            *slot = byte.to_ascii_uppercase();
        }
        AsciiUpper {
            buf,
            len: bytes.len(),
        }
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        // The buffer holds ASCII only, which is always valid UTF-8.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

/// One argument of a call that a dialect reads as no value
/// ([`Dialect::non_value_arguments`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonValueArgument {
    /// Its position among the call's written arguments, from 0.
    pub position: usize,
    /// What is written there.
    pub kind: NonValueKind,
    /// The number of arguments the call must have for this one to be read
    /// so; `None` for any number.
    pub arity: Option<usize>,
}

/// What a [`NonValueArgument`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonValueKind {
    /// A data type: `CONVERT(INT, x)`.
    DataType,
    /// A date or time part, as [`Dialect::date_part`] reads it.
    DatePart,
    /// A Unicode normalization form: `NORMALIZE(s, NFKC)`.
    NormalForm,
}

/// What a set operation's `BY NAME`, written with no mode, keeps
/// ([`Dialect::set_by_name_mode`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetByNameMode {
    /// Every column: the columns every branch must have.
    Every,
    /// Every column of every branch, in the order first seen, NULL where a
    /// branch lacks one, as `FULL` keeps.
    Full,
}

/// How a select list runs a call of a function that yields rows
/// ([`Dialect::select_list_generators`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectListGenerators {
    /// As a value of the row it is computed for.
    Computed,
    /// Each over the rows the select list reads, as a lateral join:
    /// Databricks `SELECT id, explode(tags) AS tag FROM t`.
    LateralView,
    /// Together, paired by position, as one lateral `ROWS FROM (…)` item:
    /// PostgreSQL `SELECT unnest(a), generate_series(1, 3) FROM t`. Each
    /// yields one column, its value.
    RowsFrom,
}

impl SelectListGenerators {
    /// Whether the calls of one select list run together, paired by
    /// position.
    pub fn in_lockstep(self) -> bool {
        match self {
            SelectListGenerators::RowsFrom => true,
            SelectListGenerators::Computed | SelectListGenerators::LateralView => false,
        }
    }
}

/// What a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` written directly after a
/// join's right table, with no join condition after it, applies to
/// ([`Dialect::wrapper_after_right_table`]): `a CROSS JOIN b PIVOT (…)`,
/// `a NATURAL JOIN b UNPIVOT (…)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperTarget {
    /// That table: Snowflake writes a wrapper after a table's name.
    Table,
    /// The join as a whole: Databricks reads a join's right side as a
    /// table that carries no wrapper, so the wrapper extends the joined
    /// relation.
    Join,
}

/// What a routine the dialect defines does with an argument it takes
/// ([`Dialect::system_routine`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentUse {
    /// A name, an option or a value it reads: nothing it runs.
    Value,
    /// The name of a principal, a role, an option, an object or a file, or
    /// an option's numeric setting: never a credential, so a report shows
    /// it.
    Name,
    /// A boolean option: nothing it runs.
    Flag,
    /// SQL text it runs in the session.
    RunsSql,
    /// SQL text it sends another server to run.
    RunsSqlRemotely,
    /// SQL text a job runs later, in a session of its own: a SQL Server
    /// Agent job step's T-SQL.
    RunsSqlInJob,
    /// SQL text the routine runs at once in a session of its own, which
    /// sees none of the caller's variables: Database Mail's `@query`, the
    /// command Citus sends its nodes.
    RunsSqlInOwnSession,
    /// Text it writes, as given, into SQL of its own that it runs: a table's
    /// name or a condition (`connectby`, `sp_MSforeachtable`'s `@whereand`).
    WritesIntoSql,
    /// An operating-system command, or a script or package a job runs.
    Command,
    /// A password.
    Credential,
    /// A connection string, or the name of a connection, whose secret
    /// values are credentials.
    ConnectionString,
    /// The server the routine sends SQL to, by name: `OPENQUERY`'s linked
    /// server. Read as a value is.
    Server,
}

impl ArgumentUse {
    /// Whether the routine runs the argument as SQL text, here or on
    /// another server.
    pub fn runs_sql(self) -> bool {
        match self {
            ArgumentUse::RunsSql
            | ArgumentUse::RunsSqlRemotely
            | ArgumentUse::RunsSqlInJob
            | ArgumentUse::RunsSqlInOwnSession => true,
            ArgumentUse::Value
            | ArgumentUse::Server
            | ArgumentUse::Name
            | ArgumentUse::Flag
            | ArgumentUse::WritesIntoSql
            | ArgumentUse::Command
            | ArgumentUse::Credential
            | ArgumentUse::ConnectionString => false,
        }
    }

    /// Whether what the argument holds is run as SQL: as text of its own
    /// ([`Self::runs_sql`]), or as part of the routine's.
    pub fn reaches_sql(self) -> bool {
        match self {
            ArgumentUse::RunsSql
            | ArgumentUse::RunsSqlRemotely
            | ArgumentUse::RunsSqlInJob
            | ArgumentUse::RunsSqlInOwnSession
            | ArgumentUse::WritesIntoSql => true,
            ArgumentUse::Value
            | ArgumentUse::Server
            | ArgumentUse::Name
            | ArgumentUse::Flag
            | ArgumentUse::Command
            | ArgumentUse::Credential
            | ArgumentUse::ConnectionString => false,
        }
    }

    /// Whether an argument written as `written` can be used so.
    fn takes(self, written: WrittenValue) -> bool {
        match written {
            WrittenValue::Text => match self {
                ArgumentUse::Flag => false,
                ArgumentUse::Value
                | ArgumentUse::Server
                | ArgumentUse::Name
                | ArgumentUse::RunsSql
                | ArgumentUse::RunsSqlRemotely
                | ArgumentUse::RunsSqlInJob
                | ArgumentUse::RunsSqlInOwnSession
                | ArgumentUse::WritesIntoSql
                | ArgumentUse::Command
                | ArgumentUse::Credential
                | ArgumentUse::ConnectionString => true,
            },
            WrittenValue::Flag => match self {
                ArgumentUse::Flag
                | ArgumentUse::Value
                | ArgumentUse::Server
                | ArgumentUse::Name => true,
                ArgumentUse::RunsSql
                | ArgumentUse::RunsSqlRemotely
                | ArgumentUse::RunsSqlInJob
                | ArgumentUse::RunsSqlInOwnSession
                | ArgumentUse::WritesIntoSql
                | ArgumentUse::Command
                | ArgumentUse::Credential
                | ArgumentUse::ConnectionString => false,
            },
            WrittenValue::Other => true,
        }
    }
}

/// A parameter of a routine the dialect defines: its documented name,
/// with no `@`, and what the routine does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemParameter {
    pub name: &'static str,
    /// What the routine does with the argument; where `chosen` is given,
    /// what it does where the argument `chosen` names holds another text.
    pub reads: ArgumentUse,
    /// Where another argument of the call chooses what the routine does
    /// with this one.
    pub chosen: Option<ChosenUse>,
}

impl SystemParameter {
    /// Each use the routine may make of the argument.
    pub fn uses(&self) -> impl Iterator<Item = ArgumentUse> {
        std::iter::once(self.reads).chain(self.chosen.map(|chosen| chosen.reads))
    }
}

/// What a routine does with an argument another argument of the call
/// chooses ([`SystemParameter::chosen`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChosenUse {
    /// The parameter whose argument chooses.
    pub by: &'static str,
    /// The text, ASCII case and white space around it aside, that chooses
    /// `reads`.
    pub text: &'static str,
    /// What the routine does with the argument where the argument given to
    /// `by` holds `text`, is not given, or is not one string literal: the
    /// call does not show it holds another text.
    pub reads: ArgumentUse,
}

/// One way a routine the dialect defines is called: its parameters in
/// order, how many of them every call gives, and what it does with each
/// argument past them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemForm {
    pub parameters: &'static [SystemParameter],
    pub required: usize,
    /// `None` where it takes no more.
    pub rest: Option<ArgumentUse>,
}

/// A routine the dialect defines, with each way it is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemRoutine {
    pub name: &'static str,
    pub forms: &'static [SystemForm],
}

/// A routine the dialect defines that renames an object
/// ([`Dialect::rename_routine`]), by the names of its parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenameRoutine {
    /// The routine, one of [`Dialect::system_routines`].
    pub name: &'static str,
    /// The object's name as it stands; a column's, its table's name and
    /// its own.
    pub object: &'static str,
    /// The object's new name, its own part alone.
    pub new_name: &'static str,
    /// The kind of object, where the call gives one.
    pub kind: &'static str,
    /// The kind written for a column, in any case.
    pub column_kind: &'static str,
}

/// What a dialect's `SET name = value` gives its value to
/// ([`Dialect::set_assigns`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetAssigns {
    /// A variable a script declares.
    ScriptVariable,
    /// A variable of the session (Snowflake: "Variables (session)").
    SessionVariable,
    /// A configuration parameter (Databricks: "SET").
    Configuration,
}

/// A setting whose value the dialect's documentation gives as a name, a
/// format, a number, a duration, a switch, a path or a public key, never a
/// credential: a report may print the value a statement gives it
/// ([`Dialect::shown_settings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownSetting {
    /// Its name, matched in any case.
    pub name: &'static str,
    /// Where the dialect's documentation describes it.
    pub documented: &'static str,
}

const fn setting(name: &'static str, documented: &'static str) -> ShownSetting {
    ShownSetting { name, documented }
}

/// What names the column of a select item written with no alias
/// ([`Dialect::item_naming`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemNaming {
    /// The column it is; an item that is no column alone has no name a reader
    /// can write but its text.
    Column,
    /// The column it is, or the field it reads with a dot.
    Field,
    /// The column it is, or the field a path into a value ends in, converted to
    /// a type or not.
    Converted,
    /// The column or the field it holds, the function it calls, else the type it
    /// is converted to.
    WhatItHolds {
        /// The function `EXTRACT(… FROM …)` calls.
        extract: &'static str,
        /// The name the catalog gives a type, by the one a statement writes,
        /// where they differ.
        type_names: &'static [(&'static str, &'static str)],
    },
}

/// A data type the dialect's documentation gives other names: each names
/// the one type, with the one length or precision where none is written
/// ([`Dialect::type_synonyms`]). Every name is in lower case, its words one
/// space apart, without a length, a precision or array bounds. A name may
/// head two of them, each implying another length (Snowflake's `CHAR` is
/// `VARCHAR(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeSynonyms {
    /// The type's name.
    pub name: &'static str,
    /// Each other name of it.
    pub aliases: &'static [&'static str],
    /// The length, precision and scale each of these names means where
    /// none is written, as `(38,0)`; empty where the documentation states
    /// none, or states one that depends on where the type is written.
    pub implied: &'static str,
    /// The scale a precision written without one means, as `0`; empty
    /// where the type takes no scale.
    pub scale: &'static str,
}

/// What a word written right after `ALTER TABLE … DROP [IF EXISTS]` names
/// where it is not `COLUMN` ([`Dialect::table_drop_name`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableDropName {
    /// No column: the grammar requires `COLUMN` (BigQuery), or the word is
    /// a constraint's name (T-SQL).
    NoColumn,
    /// The column it names, unless the word leads the drop of something
    /// else and more of that drop is written after it.
    Column,
}

/// A routine of the dialect's own that its documentation gives other
/// names, each calling the one routine ([`Dialect::routine_synonyms`]).
/// Every name is in upper case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutineSynonyms {
    /// The routine's name.
    pub name: &'static str,
    /// Each other name of it.
    pub others: &'static [&'static str],
    /// The number of arguments with which the other names call the
    /// routine (`IFNULL(a, b)` is `COALESCE(a, b)`); `None` where they
    /// call it with any number.
    pub arity: Option<usize>,
}

const fn routine_synonyms(name: &'static str, others: &'static [&'static str]) -> RoutineSynonyms {
    RoutineSynonyms {
        name,
        others,
        arity: None,
    }
}

const fn routine_synonyms_at(
    name: &'static str,
    arity: usize,
    others: &'static [&'static str],
) -> RoutineSynonyms {
    RoutineSynonyms {
        name,
        others,
        arity: Some(arity),
    }
}

const fn synonyms(name: &'static str, aliases: &'static [&'static str]) -> TypeSynonyms {
    TypeSynonyms {
        name,
        aliases,
        implied: "",
        scale: "",
    }
}

const fn synonyms_of(
    name: &'static str,
    implied: &'static str,
    aliases: &'static [&'static str],
) -> TypeSynonyms {
    TypeSynonyms {
        name,
        aliases,
        implied,
        scale: "",
    }
}

/// An exact numeric type: a precision written without a scale means
/// scale 0.
const fn decimals(
    name: &'static str,
    implied: &'static str,
    aliases: &'static [&'static str],
) -> TypeSynonyms {
    TypeSynonyms {
        name,
        aliases,
        implied,
        scale: "0",
    }
}

/// What a call writes as an argument, as far as telling a routine's forms
/// apart needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrittenValue {
    /// A string literal.
    Text,
    /// `TRUE` or `FALSE`.
    Flag,
    /// Anything else: a variable, a number, an expression.
    Other,
}

impl WrittenValue {
    /// What `expr` is written as, parentheses around it aside: a
    /// concatenation, or a string added to anything, is text.
    pub fn of(expr: &crate::ast::AstExpr) -> Self {
        use crate::ast::{AstExpr as E, AstLiteral, BinaryOperator};
        let text = |is_text: bool| match is_text {
            true => WrittenValue::Text,
            false => WrittenValue::Other,
        };
        match expr {
            E::Parenthesized { expr, .. } => WrittenValue::of(expr),
            E::BinaryOp {
                left,
                operator,
                right,
                ..
            } => text(
                *operator == BinaryOperator::Concat
                    || (*operator == BinaryOperator::Plus
                        && [left, right]
                            .into_iter()
                            .any(|operand| WrittenValue::of(operand) == WrittenValue::Text)),
            ),
            E::OperatorChain {
                operands,
                operators,
                ..
            } => {
                let concatenates = operators
                    .iter()
                    .any(|joined| joined.operator == BinaryOperator::Concat);
                let adds_text = operators
                    .iter()
                    .any(|joined| joined.operator == BinaryOperator::Plus)
                    && operands
                        .iter()
                        .any(|operand| WrittenValue::of(operand) == WrittenValue::Text);
                text(concatenates || adds_text)
            }
            E::Literal { literal, .. } => match literal {
                AstLiteral::String { .. }
                | AstLiteral::Adjacent { .. }
                | AstLiteral::StringWithJinja { .. } => WrittenValue::Text,
                AstLiteral::Boolean { .. } => WrittenValue::Flag,
                AstLiteral::Number { .. }
                | AstLiteral::Money { .. }
                | AstLiteral::Null { .. }
                | AstLiteral::Interval { .. } => WrittenValue::Other,
            },
            E::FunctionCall { .. }
            | E::Case { .. }
            | E::Cast { .. }
            | E::TryCast { .. }
            | E::SafeCast { .. }
            | E::TypeCast { .. }
            | E::Collate { .. }
            | E::ScriptingVarRef { .. }
            | E::SessionVarRef { .. }
            | E::Ident { .. }
            | E::LogicalChain { .. }
            | E::ScalarSubquery { .. }
            | E::SubqueryArg { .. }
            | E::ExistsSubquery { .. }
            | E::InSubquery { .. }
            | E::QuantifiedSubquery { .. }
            | E::QuantifiedArray { .. }
            | E::MatchAgainst { .. }
            | E::FullTextPredicate { .. }
            | E::Spread { .. }
            | E::InList { .. }
            | E::Between { .. }
            | E::IsNull { .. }
            | E::IsPredicate { .. }
            | E::IsDistinctFrom { .. }
            | E::Like { .. }
            | E::SimilarTo { .. }
            | E::Array { .. }
            | E::RowConstructor { .. }
            | E::Placeholder { .. }
            | E::JinjaPlaceholder { .. }
            | E::JinjaConditional { .. }
            | E::DbtRef { .. }
            | E::DbtSource { .. }
            | E::DbtVar { .. }
            | E::DbtConfig { .. }
            | E::DbtThis { .. }
            | E::PositionRef { .. }
            | E::InUnnest { .. }
            | E::GraphMatch { .. }
            | E::IdentifierName { .. }
            | E::Object { .. }
            | E::WindowFn { .. }
            | E::WindowExpr { .. }
            | E::TvfWithSchema { .. }
            | E::QualifiedStar { .. }
            | E::UnqualifiedStar { .. }
            | E::QualifiedStarFromExpr { .. }
            | E::Prior { .. }
            | E::ConnectByRoot { .. }
            | E::Extract { .. }
            | E::Position { .. }
            | E::Trim { .. }
            | E::Substring { .. }
            | E::ArraySubscript { .. }
            | E::ArraySlice { .. }
            | E::ObjectFieldColon { .. }
            | E::ObjectFieldBracket { .. }
            | E::ObjectFieldDot { .. }
            | E::MethodCall { .. }
            | E::StaticMethodCall { .. }
            | E::NextValueFor { .. }
            | E::AtTimeZone { .. }
            | E::TypedStringLiteral { .. }
            | E::Error { .. } => WrittenValue::Other,
        }
    }
}

/// An argument as a call writes it: the parameter it is written to, where
/// written by name (with or without its `@`), and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenArgument<'a> {
    pub name: Option<&'a str>,
    pub value: WrittenValue,
    /// The value of the one string literal the argument is: `None` for
    /// any other argument, and where the caller reads none.
    pub text: Option<&'a str>,
}

impl SystemForm {
    /// What the form does with each of `arguments`; `None` where the call
    /// does not fit it: too few arguments, one at a position or a name the
    /// form takes none at, a string where it takes a flag, a flag where it
    /// takes neither a flag nor a value.
    fn uses(&self, arguments: &[WrittenArgument<'_>]) -> Option<Vec<ArgumentUse>> {
        if arguments.len() < self.required {
            return None;
        }
        arguments
            .iter()
            .enumerate()
            .map(|(position, argument)| {
                let reads = match argument.name {
                    Some(name) => {
                        let name = name.trim().trim_start_matches('@');
                        self.parameters
                            .iter()
                            .find(|parameter| parameter.name.eq_ignore_ascii_case(name))
                            .map(|parameter| self.use_of(parameter, arguments))
                    }
                    None => self
                        .parameters
                        .get(position)
                        .map(|parameter| self.use_of(parameter, arguments))
                        .or(self.rest),
                }?;
                reads.takes(argument.value).then_some(reads)
            })
            .collect()
    }

    /// What the form does with the argument given to `parameter`, among
    /// `arguments`: the use another argument chooses, where one does.
    fn use_of(
        &self,
        parameter: &SystemParameter,
        arguments: &[WrittenArgument<'_>],
    ) -> ArgumentUse {
        let Some(chosen) = parameter.chosen else {
            return parameter.reads;
        };
        let other = self
            .given_to(chosen.by, arguments)
            .and_then(|argument| argument.text)
            .is_some_and(|text| !text.trim().eq_ignore_ascii_case(chosen.text));
        match other {
            true => parameter.reads,
            false => chosen.reads,
        }
    }

    /// The argument among `arguments` given to the parameter `name`: the
    /// one written to it by name, else the one at its position written by
    /// none.
    fn given_to<'w, 'a>(
        &self,
        name: &str,
        arguments: &'w [WrittenArgument<'a>],
    ) -> Option<&'w WrittenArgument<'a>> {
        let at = self
            .parameters
            .iter()
            .position(|parameter| parameter.name.eq_ignore_ascii_case(name))?;
        arguments
            .iter()
            .enumerate()
            .find_map(|(position, argument)| {
                let given = match argument.name {
                    Some(written) => written
                        .trim()
                        .trim_start_matches('@')
                        .eq_ignore_ascii_case(name),
                    None => position == at,
                };
                given.then_some(argument)
            })
    }
}

/// The use of an argument two forms read as `a` and `b`, where both read
/// nothing it runs or takes a secret in beyond a connection's: the one
/// that reads more of it.
fn shown_alike(a: ArgumentUse, b: ArgumentUse) -> Option<ArgumentUse> {
    use ArgumentUse::{ConnectionString, Flag, Name, Value};
    let shown = |reads: ArgumentUse| matches!(reads, Value | Name | Flag | ConnectionString);
    if a == b {
        Some(a)
    } else if !(shown(a) && shown(b)) {
        None
    } else if a == ConnectionString || b == ConnectionString {
        Some(ConnectionString)
    } else {
        Some(Value)
    }
}

impl SystemRoutine {
    /// Whether a form the call with `arguments` fits reads one of them as
    /// `reads`.
    pub fn fits_reading(&self, arguments: &[WrittenArgument<'_>], reads: ArgumentUse) -> bool {
        self.forms
            .iter()
            .filter_map(|form| form.uses(arguments))
            .any(|uses| uses.contains(&reads))
    }

    /// What the routine does with each of `arguments`, the arguments of a
    /// call written in order: the use every form the call fits gives it,
    /// a value one form reads and another reads as a flag or a connection
    /// read as the one that reads more of it; `None` where two such forms
    /// give it other uses, or the call fits none.
    pub fn argument_uses(&self, arguments: &[WrittenArgument<'_>]) -> Vec<Option<ArgumentUse>> {
        let mut agreed: Option<Vec<Option<ArgumentUse>>> = None;
        for uses in self.forms.iter().filter_map(|form| form.uses(arguments)) {
            match agreed.as_mut() {
                None => agreed = Some(uses.into_iter().map(Some).collect()),
                Some(agreed) => {
                    for (held, now) in agreed.iter_mut().zip(uses) {
                        *held = held.and_then(|held| shown_alike(held, now));
                    }
                }
            }
        }
        agreed.unwrap_or_else(|| vec![None; arguments.len()])
    }

    /// What a report masks of each of `arguments`, the arguments of a call
    /// written in order, where forms the call fits read one apart: the use
    /// of the forms that masks the most of it, among those that show it,
    /// mask a connection's secrets in it or mask the string literals of
    /// SQL text in it; `None` where a form takes it as a password or a
    /// command, or the call fits no form.
    pub fn masking_uses(&self, arguments: &[WrittenArgument<'_>]) -> Vec<Option<ArgumentUse>> {
        use ArgumentUse::{
            Command, ConnectionString, Credential, Flag, Name, RunsSql, RunsSqlInJob,
            RunsSqlInOwnSession, RunsSqlRemotely, Server, Value, WritesIntoSql,
        };
        let masks = |reads: ArgumentUse| match reads {
            Value | Server | Name | Flag | WritesIntoSql => Some(0),
            ConnectionString => Some(1),
            RunsSql | RunsSqlRemotely | RunsSqlInJob | RunsSqlInOwnSession => Some(2),
            Command | Credential => None,
        };
        let mut most: Option<Vec<Option<ArgumentUse>>> = None;
        for uses in self.forms.iter().filter_map(|form| form.uses(arguments)) {
            match most.as_mut() {
                None => {
                    most = Some(
                        uses.into_iter()
                            .map(|reads| masks(reads).map(|_| reads))
                            .collect(),
                    )
                }
                Some(most) => {
                    for (held, now) in most.iter_mut().zip(uses) {
                        *held = match (*held, masks(now)) {
                            (Some(held), Some(rank)) if masks(held) >= Some(rank) => Some(held),
                            (Some(_), Some(_)) => Some(now),
                            (None, _) | (_, None) => None,
                        };
                    }
                }
            }
        }
        most.unwrap_or_else(|| vec![None; arguments.len()])
    }

    /// The documented parameter each of `arguments`, the arguments of a
    /// call written in order, is given to: the one it is written to by
    /// name, else the one at its position, in every form the call fits;
    /// `None` where two such forms give it other parameters, or the call
    /// fits none.
    pub fn parameters_given(&self, arguments: &[WrittenArgument<'_>]) -> Vec<Option<&'static str>> {
        let mut agreed: Option<Vec<Option<&'static str>>> = None;
        for form in self
            .forms
            .iter()
            .filter(|form| form.uses(arguments).is_some())
        {
            let given = arguments.iter().enumerate().map(|(position, argument)| {
                let parameter = match argument.name {
                    Some(name) => {
                        let name = name.trim().trim_start_matches('@');
                        form.parameters
                            .iter()
                            .find(|parameter| parameter.name.eq_ignore_ascii_case(name))
                    }
                    None => form.parameters.get(position),
                };
                parameter.map(|parameter| parameter.name)
            });
            match agreed.as_mut() {
                None => agreed = Some(given.collect()),
                Some(agreed) => {
                    for (held, now) in agreed.iter_mut().zip(given) {
                        *held = held.filter(|held| Some(*held) == now);
                    }
                }
            }
        }
        agreed.unwrap_or_else(|| vec![None; arguments.len()])
    }

    /// Whether some form of the routine runs an argument as SQL text, or
    /// writes one into SQL it runs.
    pub fn reaches_sql(&self) -> bool {
        self.forms.iter().any(|form| {
            form.parameters
                .iter()
                .flat_map(SystemParameter::uses)
                .chain(form.rest)
                .any(ArgumentUse::reaches_sql)
        })
    }
}

impl NonValueArgument {
    const fn at(position: usize, kind: NonValueKind) -> Self {
        Self {
            position,
            kind,
            arity: None,
        }
    }
}

/// An argument a keyword introduces in a call
/// ([`Dialect::introduced_arguments`]): `PLACING r` of
/// `OVERLAY(s PLACING r)`, `USING utf8mb4` of MySQL's `CONVERT(s USING utf8mb4)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntroducedArgument {
    /// The keyword, in any case.
    pub keyword: &'static str,
    /// What follows it.
    pub value: IntroducedValue,
}

/// What follows the keyword of an [`IntroducedArgument`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntroducedValue {
    /// An expression: `PLACING r`, T-SQL's `USING 'en-US'`.
    Expr,
    /// A data type: `AS CHAR(4)`.
    DataType,
    /// A name that is no value and no column: `USING utf8mb4`, `NAME n`.
    Name,
}

const fn introduced(keyword: &'static str, value: IntroducedValue) -> IntroducedArgument {
    IntroducedArgument { keyword, value }
}

/// `OVERLAY(s PLACING r FROM a [FOR b])`.
const OVERLAY_ARGUMENTS: &[IntroducedArgument] = &[
    introduced("PLACING", IntroducedValue::Expr),
    introduced("FROM", IntroducedValue::Expr),
    introduced("FOR", IntroducedValue::Expr),
];
/// PostgreSQL's `XMLELEMENT(NAME n, …)`.
const XML_NAME_ARGUMENT: &[IntroducedArgument] = &[introduced("NAME", IntroducedValue::Name)];
/// MySQL's `CONVERT(s USING cs)` and `CHAR(n, … USING cs)`.
const CHARSET_ARGUMENT: &[IntroducedArgument] = &[introduced("USING", IntroducedValue::Name)];
/// MySQL's `WEIGHT_STRING(s AS CHAR(n))`.
const AS_TYPE_ARGUMENT: &[IntroducedArgument] = &[introduced("AS", IntroducedValue::DataType)];
/// T-SQL's `PARSE(s AS t [USING culture])` and `TRY_PARSE`.
const PARSE_ARGUMENTS: &[IntroducedArgument] = &[
    introduced("AS", IntroducedValue::DataType),
    introduced("USING", IntroducedValue::Expr),
];

const TYPE_FIRST: &[NonValueArgument] = &[NonValueArgument::at(0, NonValueKind::DataType)];
const TYPE_SECOND: &[NonValueArgument] = &[NonValueArgument::at(1, NonValueKind::DataType)];
const PART_FIRST: &[NonValueArgument] = &[NonValueArgument::at(0, NonValueKind::DatePart)];
const PART_SECOND: &[NonValueArgument] = &[NonValueArgument::at(1, NonValueKind::DatePart)];
const PART_THIRD: &[NonValueArgument] = &[NonValueArgument::at(2, NonValueKind::DatePart)];
const FORM_SECOND: &[NonValueArgument] = &[NonValueArgument::at(1, NonValueKind::NormalForm)];
/// Snowflake `TRUNC(date, part)`; `TRUNC(number, scale)` takes values.
const PART_SECOND_OF_TWO: &[NonValueArgument] = &[NonValueArgument {
    position: 1,
    kind: NonValueKind::DatePart,
    arity: Some(2),
}];
/// Databricks `DATEADD(unit, n, d)`; `DATEADD(d, n)` takes values.
const PART_FIRST_OF_THREE: &[NonValueArgument] = &[NonValueArgument {
    position: 0,
    kind: NonValueKind::DatePart,
    arity: Some(3),
}];

/// The non-value arguments of a call directly inside an ODBC `{fn …}`
/// escape, in ODBC's own grammar, whatever the dialect.
pub(crate) fn odbc_non_value_arguments(function: &str) -> &'static [NonValueArgument] {
    match AsciiUpper::new(function).as_str() {
        "CONVERT" => TYPE_SECOND,
        "TIMESTAMPADD" | "TIMESTAMPDIFF" => PART_FIRST,
        _ => &[],
    }
}

/// What a dialect's published keyword list lets a keyword be
/// ([`Dialect::keyword_class`]). A word the list does not hold is an
/// identifier anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeywordClass {
    /// Neither an identifier nor a select item's label, with or without
    /// `AS`.
    Reserved,
    /// Not an identifier, a table's alias or a select item's label written
    /// bare; a select item's label after `AS` (PostgreSQL's reserved
    /// `AS_LABEL` keywords).
    ReservedLabelAfterAs,
    /// Not an identifier or a table's alias; a select item's label, with or
    /// without `AS` (PostgreSQL's reserved `BARE_LABEL` keywords).
    ReservedBareLabel,
    /// An identifier and a select item's label, never a table's alias.
    NotTableAlias,
    /// An identifier and a table's alias; a select item's label only after
    /// `AS` (PostgreSQL's unreserved `AS_LABEL` keywords).
    LabelAfterAs,
    /// An identifier, an alias and a label.
    Unreserved,
}

impl KeywordClass {
    /// Whether the keyword is an unquoted identifier.
    pub(crate) fn is_identifier(self) -> bool {
        match self {
            KeywordClass::Reserved
            | KeywordClass::ReservedLabelAfterAs
            | KeywordClass::ReservedBareLabel => false,
            KeywordClass::NotTableAlias | KeywordClass::LabelAfterAs | KeywordClass::Unreserved => {
                true
            }
        }
    }

    /// Whether the keyword is a table's alias, with or without `AS`.
    pub(crate) fn is_table_alias(self) -> bool {
        match self {
            KeywordClass::Reserved
            | KeywordClass::ReservedLabelAfterAs
            | KeywordClass::ReservedBareLabel
            | KeywordClass::NotTableAlias => false,
            KeywordClass::LabelAfterAs | KeywordClass::Unreserved => true,
        }
    }

    /// Whether the keyword is a select item's label written without `AS`.
    pub(crate) fn is_bare_label(self) -> bool {
        match self {
            KeywordClass::Reserved
            | KeywordClass::ReservedLabelAfterAs
            | KeywordClass::LabelAfterAs => false,
            KeywordClass::ReservedBareLabel
            | KeywordClass::NotTableAlias
            | KeywordClass::Unreserved => true,
        }
    }

    /// Whether the keyword is a select item's label written after `AS`.
    pub(crate) fn is_label_after_as(self) -> bool {
        match self {
            KeywordClass::Reserved => false,
            KeywordClass::ReservedLabelAfterAs
            | KeywordClass::ReservedBareLabel
            | KeywordClass::NotTableAlias
            | KeywordClass::LabelAfterAs
            | KeywordClass::Unreserved => true,
        }
    }
}

/// Where a word is read as the name of what precedes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LabelPosition {
    /// A column's label: a select item's, a pivot value's, a measure's.
    ColumnLabel {
        /// Whether `AS` is written before it.
        after_as: bool,
    },
    /// A table's alias, a DML target's included.
    TableAlias {
        /// Whether `AS` is written before it.
        after_as: bool,
    },
    /// The label of a block, a loop or a statement (`name:`, `<<name>>`):
    /// any word, the procedural languages' keyword lists not being the SQL
    /// one (PL/pgSQL's `<<outer>>`).
    StatementLabel,
}

/// Whether `word` can name what precedes it at `position` in `dialect`:
/// the class its keyword list gives the word ([`Dialect::keyword_class`]),
/// read by the vendor's rule. A word with no class is answered by the
/// dialect's keyword methods: for a built-in dialect, a word its list does
/// not hold can; a dialect defined outside this crate says.
pub(crate) fn can_be_label(dialect: &dyn Dialect, word: &str, position: LabelPosition) -> bool {
    let Some(class) = dialect.keyword_class(word) else {
        return match position {
            LabelPosition::ColumnLabel { after_as: false } => {
                dialect.keyword_can_be_bare_column_label(word)
            }
            LabelPosition::ColumnLabel { after_as: true } => {
                dialect.keyword_can_be_unquoted_identifier(word)
                    || dialect.keyword_can_be_bare_column_label(word)
            }
            LabelPosition::TableAlias { .. } => dialect.keyword_can_be_unquoted_alias(word),
            LabelPosition::StatementLabel => true,
        };
    };
    match position {
        LabelPosition::ColumnLabel { after_as: false } => class.is_bare_label(),
        LabelPosition::ColumnLabel { after_as: true } => class.is_label_after_as(),
        LabelPosition::TableAlias { .. } => class.is_table_alias(),
        LabelPosition::StatementLabel => true,
    }
}

/// The trait's keyword answers of a built-in dialect, each read from its
/// keyword table (`$table`, a function of the upper-cased word).
macro_rules! keyword_answers {
    ($table:ident) => {
        fn keyword_class(&self, word: &str) -> Option<KeywordClass> {
            $table(AsciiUpper::new(word).as_str())
        }

        fn is_reserved_keyword(&self, word: &str) -> bool {
            self.keyword_class(word)
                .is_some_and(|class| !class.is_identifier())
        }

        fn is_keyword(&self, word: &str) -> bool {
            self.keyword_class(word).is_some()
        }

        fn keyword_can_be_unquoted_identifier(&self, word: &str) -> bool {
            self.keyword_class(word)
                .is_none_or(KeywordClass::is_identifier)
        }

        fn keyword_can_be_unquoted_alias(&self, word: &str) -> bool {
            self.keyword_class(word)
                .is_none_or(KeywordClass::is_table_alias)
        }

        fn keyword_can_be_bare_column_label(&self, word: &str) -> bool {
            self.keyword_class(word)
                .is_none_or(KeywordClass::is_bare_label)
        }
    };
}

/// Snowflake's keywords: "Reserved & limited keywords"
/// (docs.snowflake.com/en/sql-reference/reserved-keywords). A word limited only
/// as a table name or alias in `FROM` is [`KeywordClass::NotTableAlias`]; one
/// limited only in `SHOW` or as a `CREATE TABLE` column is unreserved.
/// The unreserved words are the others the grammar reads as keywords.
fn snowflake_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "ALL" | "ALTER" | "AND" | "ANY" | "AS" | "BETWEEN" | "BY" | "CASE" | "CAST" | "CHECK"
        | "COLUMN" | "CONNECT" | "CREATE" | "CURRENT" | "CURRENT_DATE" | "CURRENT_TIME"
        | "CURRENT_TIMESTAMP" | "CURRENT_USER" | "DELETE" | "DISTINCT" | "DROP" | "ELSE"
        | "EXISTS" | "FALSE" | "FOLLOWING" | "FOR" | "FROM" | "GRANT" | "GROUP" | "HAVING"
        | "ILIKE" | "IN" | "INCREMENT" | "INSERT" | "INTERSECT" | "INTO" | "IS" | "LIKE"
        | "LOCALTIME" | "LOCALTIMESTAMP" | "MINUS" | "NOT" | "NULL" | "OF" | "ON" | "OR"
        | "ORDER" | "QUALIFY" | "REGEXP" | "REVOKE" | "RLIKE" | "ROW" | "ROWS" | "SAMPLE"
        | "SELECT" | "SET" | "SOME" | "START" | "TABLE" | "TABLESAMPLE" | "THEN" | "TO"
        | "TRIGGER" | "TRUE" | "TRY_CAST" | "UNION" | "UNIQUE" | "UPDATE" | "VALUES" | "WHEN"
        | "WHENEVER" | "WHERE" | "WINDOW" | "WITH" => KeywordClass::Reserved,
        "CROSS" | "FULL" | "INNER" | "JOIN" | "LATERAL" | "LEFT" | "NATURAL" | "RIGHT"
        | "USING" => KeywordClass::NotTableAlias,
        "ACCESS" | "ACCOUNT" | "ACTION" | "ARRAY" | "ASC" | "ASOF" | "AT" | "BEFORE" | "BEGIN"
        | "BIGINT" | "BODY" | "BOOLEAN" | "BREAK" | "CALL" | "CALLER" | "CASCADE" | "CATCH"
        | "CHAR" | "CHARACTER" | "CLUSTER" | "COMMENT" | "COMMIT" | "COMPRESSION" | "CONFLICT"
        | "CONNECTION" | "CONSTRAINT" | "CONTINUE" | "COPY" | "CREDENTIALS" | "DATABASE"
        | "DATE" | "DECIMAL" | "DECLARE" | "DEFAULT" | "DEFINE" | "DESC" | "DESCRIBE"
        | "DIRECTORY" | "DO" | "DOUBLE" | "ELSEIF" | "ENABLE" | "ENCRYPTION" | "END" | "ESCAPE"
        | "EXCEPT" | "EXCEPTION" | "EXCLUDE" | "EXECUTE" | "FILE" | "FIRST" | "FLATTEN"
        | "FLOAT" | "FOREIGN" | "FORMAT" | "FUNCTION" | "GSCLUSTER" | "IF" | "IMMEDIATE"
        | "IMMUTABLE" | "INDEX" | "INT" | "INTEGER" | "INTEGRATION" | "INTERVAL" | "ISSUE"
        | "KEY" | "LANGUAGE" | "LAST" | "LIMIT" | "LOOP" | "MASKING" | "MATCH_RECOGNIZE"
        | "MATERIALIZED" | "MEASURES" | "MERGE" | "NETWORK" | "NO" | "NOTHING" | "NOTIFY"
        | "NULLS" | "NUMBER" | "NUMERIC" | "OBJECT" | "OFFSET" | "ORGANIZATION" | "OUTER"
        | "OVER" | "OWNER" | "PARTITION" | "PATTERN" | "PIPE" | "PIVOT" | "POLICY"
        | "PRECEDING" | "PRIMARY" | "PROCEDURE" | "RAISE" | "RANGE" | "REAL" | "RECURSIVE"
        | "REFERENCES" | "RENAME" | "REPEAT" | "REPLACE" | "RESTRICT" | "RETURN" | "RETURNING"
        | "ROLE" | "ROLLBACK" | "SCHEMA" | "SECURE" | "SEQUENCE" | "SHARE" | "SHOW"
        | "SMALLINT" | "STAGE" | "STORAGE" | "STREAM" | "STRING" | "TAG" | "TASK" | "TEMPORARY"
        | "TEXT" | "TIME" | "TIMESTAMP" | "TINYINT" | "TOP" | "TRANSACTION" | "TRANSIENT"
        | "TRUNCATE" | "TRY" | "TYPE" | "UNBOUNDED" | "UNPIVOT" | "UNTIL" | "URL" | "USE"
        | "USER" | "VARCHAR" | "VARIANT" | "VIEW" | "VOLATILE" | "WAREHOUSE" | "WHILE" | "WORK" => {
            KeywordClass::Unreserved
        }
        _ => return None,
    })
}

/// PostgreSQL 17's keywords (`src/include/parser/kwlist.h`): unreserved and
/// column-name keywords are identifiers, type-or-function-name and reserved
/// keywords are not; each is a bare column label or needs `AS`, and after
/// `AS` any keyword is a column label (`ColLabel`).
fn postgres_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "ARRAY" | "AS" | "CREATE" | "EXCEPT" | "FETCH" | "FOR" | "FROM" | "GRANT" | "GROUP"
        | "HAVING" | "INTERSECT" | "INTO" | "ISNULL" | "LIMIT" | "NOTNULL" | "OFFSET" | "ON"
        | "ORDER" | "OVERLAPS" | "RETURNING" | "TO" | "UNION" | "WHERE" | "WINDOW" | "WITH" => {
            KeywordClass::ReservedLabelAfterAs
        }
        "ALL" | "ANALYSE" | "ANALYZE" | "AND" | "ANY" | "ASC" | "ASYMMETRIC" | "AUTHORIZATION"
        | "BINARY" | "BOTH" | "CASE" | "CAST" | "CHECK" | "COLLATE" | "COLLATION" | "COLUMN"
        | "CONCURRENTLY" | "CONSTRAINT" | "CROSS" | "CURRENT_CATALOG" | "CURRENT_DATE"
        | "CURRENT_ROLE" | "CURRENT_SCHEMA" | "CURRENT_TIME" | "CURRENT_TIMESTAMP"
        | "CURRENT_USER" | "DEFAULT" | "DEFERRABLE" | "DESC" | "DISTINCT" | "DO" | "ELSE"
        | "END" | "FALSE" | "FOREIGN" | "FREEZE" | "FULL" | "ILIKE" | "IN" | "INITIALLY"
        | "INNER" | "IS" | "JOIN" | "LATERAL" | "LEADING" | "LEFT" | "LIKE" | "LOCALTIME"
        | "LOCALTIMESTAMP" | "NATURAL" | "NOT" | "NULL" | "ONLY" | "OR" | "OUTER" | "PLACING"
        | "PRIMARY" | "REFERENCES" | "RIGHT" | "SELECT" | "SESSION_USER" | "SIMILAR" | "SOME"
        | "SYMMETRIC" | "SYSTEM_USER" | "TABLE" | "TABLESAMPLE" | "THEN" | "TRAILING" | "TRUE"
        | "UNIQUE" | "USER" | "USING" | "VARIADIC" | "VERBOSE" | "WHEN" => {
            KeywordClass::ReservedBareLabel
        }
        "CHAR" | "CHARACTER" | "DAY" | "FILTER" | "HOUR" | "MINUTE" | "MONTH" | "OVER"
        | "PRECISION" | "SECOND" | "VARYING" | "WITHIN" | "WITHOUT" | "YEAR" => {
            KeywordClass::LabelAfterAs
        }
        "ABORT" | "ABSENT" | "ABSOLUTE" | "ACCESS" | "ACTION" | "ADD" | "ADMIN" | "AFTER"
        | "AGGREGATE" | "ALSO" | "ALTER" | "ALWAYS" | "ASENSITIVE" | "ASSERTION" | "ASSIGNMENT"
        | "AT" | "ATOMIC" | "ATTACH" | "ATTRIBUTE" | "BACKWARD" | "BEFORE" | "BEGIN"
        | "BETWEEN" | "BIGINT" | "BIT" | "BOOLEAN" | "BREADTH" | "BY" | "CACHE" | "CALL"
        | "CALLED" | "CASCADE" | "CASCADED" | "CATALOG" | "CHAIN" | "CHARACTERISTICS"
        | "CHECKPOINT" | "CLASS" | "CLOSE" | "CLUSTER" | "COALESCE" | "COLUMNS" | "COMMENT"
        | "COMMENTS" | "COMMIT" | "COMMITTED" | "COMPRESSION" | "CONDITIONAL" | "CONFIGURATION"
        | "CONFLICT" | "CONNECTION" | "CONSTRAINTS" | "CONTENT" | "CONTINUE" | "CONVERSION"
        | "COPY" | "COST" | "CSV" | "CUBE" | "CURRENT" | "CURSOR" | "CYCLE" | "DATA"
        | "DATABASE" | "DEALLOCATE" | "DEC" | "DECIMAL" | "DECLARE" | "DEFAULTS" | "DEFERRED"
        | "DEFINER" | "DELETE" | "DELIMITER" | "DELIMITERS" | "DEPENDS" | "DEPTH" | "DETACH"
        | "DICTIONARY" | "DISABLE" | "DISCARD" | "DOCUMENT" | "DOMAIN" | "DOUBLE" | "DROP"
        | "EACH" | "EMPTY" | "ENABLE" | "ENCODING" | "ENCRYPTED" | "ENUM" | "ERROR" | "ESCAPE"
        | "EVENT" | "EXCLUDE" | "EXCLUDING" | "EXCLUSIVE" | "EXECUTE" | "EXISTS" | "EXPLAIN"
        | "EXPRESSION" | "EXTENSION" | "EXTERNAL" | "EXTRACT" | "FAMILY" | "FINALIZE" | "FIRST"
        | "FLOAT" | "FOLLOWING" | "FORCE" | "FORMAT" | "FORWARD" | "FUNCTION" | "FUNCTIONS"
        | "GENERATED" | "GLOBAL" | "GRANTED" | "GREATEST" | "GROUPING" | "GROUPS" | "HANDLER"
        | "HEADER" | "HOLD" | "IDENTITY" | "IF" | "IMMEDIATE" | "IMMUTABLE" | "IMPLICIT"
        | "IMPORT" | "INCLUDE" | "INCLUDING" | "INCREMENT" | "INDENT" | "INDEX" | "INDEXES"
        | "INHERIT" | "INHERITS" | "INLINE" | "INOUT" | "INPUT" | "INSENSITIVE" | "INSERT"
        | "INSTEAD" | "INT" | "INTEGER" | "INTERVAL" | "INVOKER" | "ISOLATION" | "JSON"
        | "JSON_ARRAY" | "JSON_ARRAYAGG" | "JSON_EXISTS" | "JSON_OBJECT" | "JSON_OBJECTAGG"
        | "JSON_QUERY" | "JSON_SCALAR" | "JSON_SERIALIZE" | "JSON_TABLE" | "JSON_VALUE"
        | "KEEP" | "KEY" | "KEYS" | "LABEL" | "LANGUAGE" | "LARGE" | "LAST" | "LEAKPROOF"
        | "LEAST" | "LEVEL" | "LISTEN" | "LOAD" | "LOCAL" | "LOCATION" | "LOCK" | "LOCKED"
        | "LOGGED" | "MAPPING" | "MATCH" | "MATCHED" | "MATERIALIZED" | "MAXVALUE" | "MERGE"
        | "MERGE_ACTION" | "METHOD" | "MINVALUE" | "MODE" | "MOVE" | "NAME" | "NAMES"
        | "NATIONAL" | "NCHAR" | "NESTED" | "NEW" | "NEXT" | "NFC" | "NFD" | "NFKC" | "NFKD"
        | "NO" | "NONE" | "NORMALIZE" | "NORMALIZED" | "NOTHING" | "NOTIFY" | "NOWAIT"
        | "NULLIF" | "NULLS" | "NUMERIC" | "OBJECT" | "OF" | "OFF" | "OIDS" | "OLD" | "OMIT"
        | "OPERATOR" | "OPTION" | "OPTIONS" | "ORDINALITY" | "OTHERS" | "OUT" | "OVERLAY"
        | "OVERRIDING" | "OWNED" | "OWNER" | "PARALLEL" | "PARAMETER" | "PARSER" | "PARTIAL"
        | "PARTITION" | "PASSING" | "PASSWORD" | "PATH" | "PLAN" | "PLANS" | "POLICY"
        | "POSITION" | "PRECEDING" | "PREPARE" | "PREPARED" | "PRESERVE" | "PRIOR"
        | "PRIVILEGES" | "PROCEDURAL" | "PROCEDURE" | "PROCEDURES" | "PROGRAM" | "PUBLICATION"
        | "QUOTE" | "QUOTES" | "RANGE" | "READ" | "REAL" | "REASSIGN" | "RECHECK" | "RECURSIVE"
        | "REF" | "REFERENCING" | "REFRESH" | "REINDEX" | "RELATIVE" | "RELEASE" | "RENAME"
        | "REPEATABLE" | "REPLACE" | "REPLICA" | "RESET" | "RESTART" | "RESTRICT" | "RETURN"
        | "RETURNS" | "REVOKE" | "ROLE" | "ROLLBACK" | "ROLLUP" | "ROUTINE" | "ROUTINES"
        | "ROW" | "ROWS" | "RULE" | "SAVEPOINT" | "SCALAR" | "SCHEMA" | "SCHEMAS" | "SCROLL"
        | "SEARCH" | "SECURITY" | "SEQUENCE" | "SEQUENCES" | "SERIALIZABLE" | "SERVER"
        | "SESSION" | "SET" | "SETOF" | "SETS" | "SHARE" | "SHOW" | "SIMPLE" | "SKIP"
        | "SMALLINT" | "SNAPSHOT" | "SOURCE" | "SQL" | "STABLE" | "STANDALONE" | "START"
        | "STATEMENT" | "STATISTICS" | "STDIN" | "STDOUT" | "STORAGE" | "STORED" | "STRICT"
        | "STRING" | "STRIP" | "SUBSCRIPTION" | "SUBSTRING" | "SUPPORT" | "SYSID" | "SYSTEM"
        | "TABLES" | "TABLESPACE" | "TARGET" | "TEMP" | "TEMPLATE" | "TEMPORARY" | "TEXT"
        | "TIES" | "TIME" | "TIMESTAMP" | "TRANSACTION" | "TRANSFORM" | "TREAT" | "TRIGGER"
        | "TRIM" | "TRUNCATE" | "TRUSTED" | "TYPE" | "TYPES" | "UESCAPE" | "UNBOUNDED"
        | "UNCOMMITTED" | "UNCONDITIONAL" | "UNENCRYPTED" | "UNKNOWN" | "UNLISTEN" | "UNLOGGED"
        | "UNTIL" | "UPDATE" | "VACUUM" | "VALID" | "VALIDATE" | "VALIDATOR" | "VALUE"
        | "VALUES" | "VARCHAR" | "VERSION" | "VIEW" | "VIEWS" | "VOLATILE" | "WHITESPACE"
        | "WORK" | "WRAPPER" | "WRITE" | "XML" | "XMLATTRIBUTES" | "XMLCONCAT" | "XMLELEMENT"
        | "XMLEXISTS" | "XMLFOREST" | "XMLNAMESPACES" | "XMLPARSE" | "XMLPI" | "XMLROOT"
        | "XMLSERIALIZE" | "XMLTABLE" | "YES" | "ZONE" => KeywordClass::Unreserved,
        _ => return None,
    })
}

/// Amazon Redshift's "Reserved words"
/// (docs.aws.amazon.com/redshift/latest/dg/r_pg_keywords.html).
/// The unreserved words are the others the grammar reads as keywords. A
/// reserved word labels a select item after `AS`, as in the PostgreSQL
/// grammar Redshift's is: AWS's own admin views write `AS TABLE` and
/// `AS USER`.
fn redshift_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "AES128" | "AES256" | "ALL" | "ALLOWOVERWRITE" | "ANALYSE" | "ANALYZE" | "AND" | "ANY"
        | "ARRAY" | "AS" | "ASC" | "AUTHORIZATION" | "AZ64" | "BACKUP" | "BETWEEN" | "BINARY"
        | "BLANKSASNULL" | "BOTH" | "BYTEDICT" | "BZIP2" | "CASE" | "CAST" | "CHECK"
        | "COLLATE" | "COLUMN" | "CONSTRAINT" | "CREATE" | "CREDENTIALS" | "CROSS"
        | "CURRENT_DATE" | "CURRENT_TIME" | "CURRENT_TIMESTAMP" | "CURRENT_USER"
        | "CURRENT_USER_ID" | "DEFAULT" | "DEFERRABLE" | "DEFLATE" | "DEFRAG" | "DELTA"
        | "DELTA32K" | "DESC" | "DISABLE" | "DISTINCT" | "DO" | "ELSE" | "EMPTYASNULL"
        | "ENABLE" | "ENCODE" | "ENCRYPT" | "ENCRYPTION" | "END" | "EXCEPT" | "EXPLICIT"
        | "FALSE" | "FOR" | "FOREIGN" | "FREEZE" | "FROM" | "FULL" | "GLOBALDICT256"
        | "GLOBALDICT64K" | "GRANT" | "GROUP" | "GZIP" | "HAVING" | "IDENTITY" | "IGNORE"
        | "ILIKE" | "IN" | "INITIALLY" | "INNER" | "INTERSECT" | "INTERVAL" | "INTO" | "IS"
        | "ISNULL" | "JOIN" | "LEADING" | "LEFT" | "LIKE" | "LIMIT" | "LOCALTIME"
        | "LOCALTIMESTAMP" | "LUN" | "LUNS" | "LZO" | "LZOP" | "MINUS" | "MOSTLY16"
        | "MOSTLY32" | "MOSTLY8" | "NATURAL" | "NEW" | "NOT" | "NOTNULL" | "NULL" | "NULLS"
        | "OFF" | "OFFLINE" | "OFFSET" | "OID" | "OLD" | "ON" | "ONLY" | "OPEN" | "OR"
        | "ORDER" | "OUTER" | "OVERLAPS" | "PARALLEL" | "PARTITION" | "PERCENT" | "PERMISSIONS"
        | "PIVOT" | "PLACING" | "PRIMARY" | "RAW" | "READRATIO" | "RECOVER" | "REFERENCES"
        | "REJECTLOG" | "RESORT" | "RESPECT" | "RESTORE" | "RIGHT" | "SELECT" | "SESSION_USER"
        | "SIMILAR" | "SNAPSHOT" | "SOME" | "SYSDATE" | "SYSTEM" | "TABLE" | "TAG" | "TDES"
        | "TEXT255" | "TEXT32K" | "THEN" | "TIMESTAMP" | "TO" | "TOP" | "TRAILING" | "TRUE"
        | "TRUNCATECOLUMNS" | "UNION" | "UNIQUE" | "UNNEST" | "UNPIVOT" | "USER" | "USING"
        | "VERBOSE" | "WALLET" | "WHEN" | "WHERE" | "WITH" | "WITHOUT" => {
            KeywordClass::ReservedLabelAfterAs
        }
        "ABORT" | "ACCEPTINVCHARS" | "ADD" | "ADDQUOTES" | "ALTER" | "AUTO" | "AVRO" | "BEGIN"
        | "BIGINT" | "BINDING" | "BOOL" | "BOOLEAN" | "BPCHAR" | "BZIP" | "CALL" | "CASCADE"
        | "CATALOG" | "CHAR" | "CHARACTER" | "CLOSE" | "COALESCE" | "COMMENT" | "COMMIT"
        | "COMPOUND" | "COMPUPDATE" | "CONFLICT" | "CONNECTION" | "COPY" | "CSV" | "CURRENT"
        | "DATA" | "DATABASE" | "DATASHARE" | "DATE" | "DATEFORMAT" | "DEALLOCATE" | "DECIMAL"
        | "DECLARE" | "DELETE" | "DELIMITER" | "DISTKEY" | "DISTSTYLE" | "DOUBLE" | "DROP"
        | "ENCODING" | "ESCAPE" | "EVEN" | "EXECUTE" | "EXISTS" | "EXPLAIN" | "EXTENSION"
        | "EXTERNAL" | "EXTRACT" | "FETCH" | "FIRST" | "FIXEDWIDTH" | "FLOAT" | "FLOAT4"
        | "FLOAT8" | "FOLLOWING" | "FORMAT" | "FUNCTION" | "GEOGRAPHY" | "GEOMETRY"
        | "GREATEST" | "GROUPS" | "HEADER" | "HIVE" | "HLLSKETCH" | "IAM_ROLE" | "IF"
        | "INPUTFORMAT" | "INSERT" | "INT" | "INT2" | "INT4" | "INT8" | "INTEGER"
        | "INTERLEAVED" | "JSON" | "KEY" | "LANGUAGE" | "LAST" | "LEAST" | "LOCAL" | "LOCATION"
        | "LOCK" | "MANIFEST" | "MATERIALIZED" | "MAXERROR" | "MERGE" | "METASTORE" | "MODEL"
        | "NCHAR" | "NOTHING" | "NULLIF" | "NUMERIC" | "NVARCHAR" | "ORC" | "OUTPUTFORMAT"
        | "OVER" | "OWNER" | "PARQUET" | "POSITION" | "PRECEDING" | "PRECISION" | "PREPARE"
        | "PROCEDURE" | "RANGE" | "REAL" | "RECURSIVE" | "REFRESH" | "REGION" | "REMOVEQUOTES"
        | "RENAME" | "REPLACE" | "RESET" | "RESTRICT" | "RETURNING" | "REVOKE" | "ROLE"
        | "ROLLBACK" | "ROUNDEC" | "ROW" | "ROWS" | "RUNLENGTH" | "SCHEMA" | "SEQUENCE"
        | "SERDE" | "SERDEPROPERTIES" | "SET" | "SHOW" | "SMALLINT" | "SORTKEY" | "START"
        | "STATUPDATE" | "STORED" | "SUBSTRING" | "SUPER" | "TEMP" | "TEMPORARY" | "TEXT"
        | "TIME" | "TIMEFORMAT" | "TIMESTAMPTZ" | "TIMETZ" | "TRANSACTION" | "TRIM"
        | "TRIMBLANKS" | "TRUNCATE" | "UNBOUNDED" | "UNLOAD" | "UPDATE" | "VACUUM" | "VALUES"
        | "VARBINARY" | "VARBYTE" | "VARCHAR" | "VARYING" | "VIEW" | "WINDOW" | "WORK" | "ZSTD" => {
            KeywordClass::Unreserved
        }
        _ => return None,
    })
}

/// MySQL 8.0's keywords marked reserved in "Keywords and Reserved Words"
/// (dev.mysql.com/doc/refman/8.0/en/keywords.html).
/// The unreserved words are the others the grammar reads as keywords.
fn mysql_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "ACCESSIBLE"
        | "ADD"
        | "ALL"
        | "ALTER"
        | "ANALYZE"
        | "AND"
        | "AS"
        | "ASC"
        | "ASENSITIVE"
        | "BEFORE"
        | "BETWEEN"
        | "BIGINT"
        | "BINARY"
        | "BLOB"
        | "BOTH"
        | "BY"
        | "CALL"
        | "CASCADE"
        | "CASE"
        | "CHANGE"
        | "CHAR"
        | "CHARACTER"
        | "CHECK"
        | "COLLATE"
        | "COLUMN"
        | "CONDITION"
        | "CONSTRAINT"
        | "CONTINUE"
        | "CONVERT"
        | "CREATE"
        | "CROSS"
        | "CUBE"
        | "CUME_DIST"
        | "CURRENT_DATE"
        | "CURRENT_TIME"
        | "CURRENT_TIMESTAMP"
        | "CURRENT_USER"
        | "CURSOR"
        | "DATABASE"
        | "DATABASES"
        | "DAY_HOUR"
        | "DAY_MICROSECOND"
        | "DAY_MINUTE"
        | "DAY_SECOND"
        | "DEC"
        | "DECIMAL"
        | "DECLARE"
        | "DEFAULT"
        | "DELAYED"
        | "DELETE"
        | "DENSE_RANK"
        | "DESC"
        | "DESCRIBE"
        | "DETERMINISTIC"
        | "DISTINCT"
        | "DISTINCTROW"
        | "DIV"
        | "DOUBLE"
        | "DROP"
        | "DUAL"
        | "EACH"
        | "ELSE"
        | "ELSEIF"
        | "EMPTY"
        | "ENCLOSED"
        | "ESCAPED"
        | "EXCEPT"
        | "EXISTS"
        | "EXIT"
        | "EXPLAIN"
        | "FALSE"
        | "FETCH"
        | "FIRST_VALUE"
        | "FLOAT"
        | "FLOAT4"
        | "FLOAT8"
        | "FOR"
        | "FORCE"
        | "FOREIGN"
        | "FROM"
        | "FULLTEXT"
        | "FUNCTION"
        | "GENERATED"
        | "GET"
        | "GRANT"
        | "GROUP"
        | "GROUPING"
        | "GROUPS"
        | "HAVING"
        | "HIGH_PRIORITY"
        | "HOUR_MICROSECOND"
        | "HOUR_MINUTE"
        | "HOUR_SECOND"
        | "IF"
        | "IGNORE"
        | "IN"
        | "INDEX"
        | "INFILE"
        | "INNER"
        | "INOUT"
        | "INSENSITIVE"
        | "INSERT"
        | "INT"
        | "INT1"
        | "INT2"
        | "INT3"
        | "INT4"
        | "INT8"
        | "INTEGER"
        | "INTERSECT"
        | "INTERVAL"
        | "INTO"
        | "IO_AFTER_GTIDS"
        | "IO_BEFORE_GTIDS"
        | "IS"
        | "ITERATE"
        | "JOIN"
        | "JSON_TABLE"
        | "KEY"
        | "KEYS"
        | "KILL"
        | "LAG"
        | "LAST_VALUE"
        | "LATERAL"
        | "LEAD"
        | "LEADING"
        | "LEAVE"
        | "LEFT"
        | "LIKE"
        | "LIMIT"
        | "LINEAR"
        | "LINES"
        | "LOAD"
        | "LOCALTIME"
        | "LOCALTIMESTAMP"
        | "LOCK"
        | "LONG"
        | "LONGBLOB"
        | "LONGTEXT"
        | "LOOP"
        | "LOW_PRIORITY"
        | "MASTER_BIND"
        | "MASTER_SSL_VERIFY_SERVER_CERT"
        | "MATCH"
        | "MAXVALUE"
        | "MEDIUMBLOB"
        | "MEDIUMINT"
        | "MEDIUMTEXT"
        | "MIDDLEINT"
        | "MINUTE_MICROSECOND"
        | "MINUTE_SECOND"
        | "MOD"
        | "MODIFIES"
        | "NATURAL"
        | "NOT"
        | "NO_WRITE_TO_BINLOG"
        | "NTH_VALUE"
        | "NTILE"
        | "NULL"
        | "NUMERIC"
        | "OF"
        | "ON"
        | "OPTIMIZE"
        | "OPTIMIZER_COSTS"
        | "OPTION"
        | "OPTIONALLY"
        | "OR"
        | "ORDER"
        | "OUT"
        | "OUTER"
        | "OUTFILE"
        | "OVER"
        | "PARTITION"
        | "PRECISION"
        | "PRIMARY"
        | "PROCEDURE"
        | "PURGE"
        | "RANGE"
        | "RANK"
        | "READ"
        | "READS"
        | "READ_WRITE"
        | "REAL"
        | "RECURSIVE"
        | "REFERENCES"
        | "REGEXP"
        | "RELEASE"
        | "RENAME"
        | "REPEAT"
        | "REPLACE"
        | "REQUIRE"
        | "RESIGNAL"
        | "RESTRICT"
        | "RETURN"
        | "REVOKE"
        | "RIGHT"
        | "RLIKE"
        | "ROW"
        | "ROWS"
        | "ROW_NUMBER"
        | "SCHEMA"
        | "SCHEMAS"
        | "SECOND_MICROSECOND"
        | "SELECT"
        | "SENSITIVE"
        | "SEPARATOR"
        | "SET"
        | "SHOW"
        | "SIGNAL"
        | "SMALLINT"
        | "SPATIAL"
        | "SPECIFIC"
        | "SQL"
        | "SQLEXCEPTION"
        | "SQLSTATE"
        | "SQLWARNING"
        | "SQL_BIG_RESULT"
        | "SQL_CALC_FOUND_ROWS"
        | "SQL_SMALL_RESULT"
        | "SSL"
        | "STARTING"
        | "STORED"
        | "STRAIGHT_JOIN"
        | "SYSTEM"
        | "TABLE"
        | "TERMINATED"
        | "THEN"
        | "TINYBLOB"
        | "TINYINT"
        | "TINYTEXT"
        | "TO"
        | "TRAILING"
        | "TRIGGER"
        | "TRUE"
        | "UNDO"
        | "UNION"
        | "UNIQUE"
        | "UNLOCK"
        | "UNSIGNED"
        | "UPDATE"
        | "USAGE"
        | "USE"
        | "USING"
        | "UTC_DATE"
        | "UTC_TIME"
        | "UTC_TIMESTAMP"
        | "VALUES"
        | "VARBINARY"
        | "VARCHAR"
        | "VARCHARACTER"
        | "VARYING"
        | "VIRTUAL"
        | "WHEN"
        | "WHERE"
        | "WHILE"
        | "WINDOW"
        | "WITH"
        | "WRITE"
        | "XOR"
        | "YEAR_MONTH"
        | "ZEROFILL" => KeywordClass::Reserved,
        "ACTION" | "ALGORITHM" | "ANY" | "AUTO_INCREMENT" | "BEGIN" | "CHARSET" | "COMMENT"
        | "COMMIT" | "CONTAINS" | "CURRENT" | "DEFINER" | "DIAGNOSTICS" | "DO" | "DUMPFILE"
        | "ELSIF" | "END" | "ENGINE" | "ERRORS" | "FOLLOWING" | "FULL" | "HANDLER" | "INVOKER"
        | "NATIONAL" | "NCHAR" | "NO" | "NVARCHAR" | "OFFSET" | "PRECEDING" | "PROCESSLIST"
        | "ROLLBACK" | "SAVEPOINT" | "SECURITY" | "SOME" | "SQL_BUFFER_RESULT" | "SQL_NO_CACHE"
        | "START" | "STATUS" | "TABLES" | "TEMPORARY" | "TRANSACTION" | "UNBOUNDED" | "UNTIL"
        | "VARIABLES" | "VIEW" | "WARNINGS" => KeywordClass::Unreserved,
        _ => return None,
    })
}

/// Transact-SQL's "Reserved Keywords" (SQL Server 2022).
/// The unreserved words are the others the grammar reads as keywords.
fn mssql_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "ADD"
        | "ALL"
        | "ALTER"
        | "AND"
        | "ANY"
        | "AS"
        | "ASC"
        | "AUTHORIZATION"
        | "BACKUP"
        | "BEGIN"
        | "BETWEEN"
        | "BREAK"
        | "BROWSE"
        | "BULK"
        | "BY"
        | "CASCADE"
        | "CASE"
        | "CHECK"
        | "CHECKPOINT"
        | "CLOSE"
        | "CLUSTERED"
        | "COALESCE"
        | "COLLATE"
        | "COLUMN"
        | "COMMIT"
        | "COMPUTE"
        | "CONSTRAINT"
        | "CONTAINS"
        | "CONTAINSTABLE"
        | "CONTINUE"
        | "CONVERT"
        | "CREATE"
        | "CROSS"
        | "CURRENT"
        | "CURRENT_DATE"
        | "CURRENT_TIME"
        | "CURRENT_TIMESTAMP"
        | "CURRENT_USER"
        | "CURSOR"
        | "DATABASE"
        | "DBCC"
        | "DEALLOCATE"
        | "DECLARE"
        | "DEFAULT"
        | "DELETE"
        | "DENY"
        | "DESC"
        | "DISK"
        | "DISTINCT"
        | "DISTRIBUTED"
        | "DOUBLE"
        | "DROP"
        | "DUMP"
        | "ELSE"
        | "END"
        | "ERRLVL"
        | "ESCAPE"
        | "EXCEPT"
        | "EXEC"
        | "EXECUTE"
        | "EXISTS"
        | "EXIT"
        | "EXTERNAL"
        | "FETCH"
        | "FILE"
        | "FILLFACTOR"
        | "FOR"
        | "FOREIGN"
        | "FREETEXT"
        | "FREETEXTTABLE"
        | "FROM"
        | "FULL"
        | "FUNCTION"
        | "GOTO"
        | "GRANT"
        | "GROUP"
        | "HAVING"
        | "HOLDLOCK"
        | "IDENTITY"
        | "IDENTITYCOL"
        | "IDENTITY_INSERT"
        | "IF"
        | "IN"
        | "INDEX"
        | "INNER"
        | "INSERT"
        | "INTERSECT"
        | "INTO"
        | "IS"
        | "JOIN"
        | "KEY"
        | "KILL"
        | "LEFT"
        | "LIKE"
        | "LINENO"
        | "LOAD"
        | "MERGE"
        | "NATIONAL"
        | "NOCHECK"
        | "NONCLUSTERED"
        | "NOT"
        | "NULL"
        | "NULLIF"
        | "OF"
        | "OFF"
        | "OFFSETS"
        | "ON"
        | "OPEN"
        | "OPENDATASOURCE"
        | "OPENQUERY"
        | "OPENROWSET"
        | "OPENXML"
        | "OPTION"
        | "OR"
        | "ORDER"
        | "OUTER"
        | "OVER"
        | "PERCENT"
        | "PIVOT"
        | "PLAN"
        | "PRECISION"
        | "PRIMARY"
        | "PRINT"
        | "PROC"
        | "PROCEDURE"
        | "PUBLIC"
        | "RAISERROR"
        | "READ"
        | "READTEXT"
        | "RECONFIGURE"
        | "REFERENCES"
        | "REPLICATION"
        | "RESTORE"
        | "RESTRICT"
        | "RETURN"
        | "REVERT"
        | "REVOKE"
        | "RIGHT"
        | "ROLLBACK"
        | "ROWCOUNT"
        | "ROWGUIDCOL"
        | "RULE"
        | "SAVE"
        | "SCHEMA"
        | "SECURITYAUDIT"
        | "SELECT"
        | "SEMANTICKEYPHRASETABLE"
        | "SEMANTICSIMILARITYDETAILSTABLE"
        | "SEMANTICSIMILARITYTABLE"
        | "SESSION_USER"
        | "SET"
        | "SETUSER"
        | "SHUTDOWN"
        | "SOME"
        | "STATISTICS"
        | "SYSTEM_USER"
        | "TABLE"
        | "TABLESAMPLE"
        | "TEXTSIZE"
        | "THEN"
        | "TO"
        | "TOP"
        | "TRAN"
        | "TRANSACTION"
        | "TRIGGER"
        | "TRUNCATE"
        | "TRY_CONVERT"
        | "TSEQUAL"
        | "UNION"
        | "UNIQUE"
        | "UNPIVOT"
        | "UPDATE"
        | "UPDATETEXT"
        | "USE"
        | "USER"
        | "VALUES"
        | "VARYING"
        | "VIEW"
        | "WAITFOR"
        | "WHEN"
        | "WHERE"
        | "WHILE"
        | "WITH"
        | "WITHIN"
        | "WRITETEXT" => KeywordClass::Reserved,
        "ABORT"
        | "ABSOLUTE"
        | "ACTION"
        | "AES"
        | "AFTER"
        | "AGGREGATE"
        | "ANSI_NULLS"
        | "ANSI_PADDING"
        | "APPLY"
        | "AT"
        | "ATOMIC"
        | "BEFORE"
        | "BIGINT"
        | "BINARY"
        | "BIT"
        | "BOOLEAN"
        | "CALLER"
        | "CATCH"
        | "CHAR"
        | "CHARACTER"
        | "CHOOSE"
        | "COMMITTED"
        | "CONCAT_NULL_YIELDS_NULL"
        | "COUNT_BIG"
        | "CURSOR_CLOSE_ON_COMMIT"
        | "DATA"
        | "DATE"
        | "DATEADD"
        | "DATEDIFF"
        | "DATENAME"
        | "DATEPART"
        | "DATETIME"
        | "DATETIME2"
        | "DATETIMEOFFSET"
        | "DEC"
        | "DECIMAL"
        | "DELAYED_DURABILITY"
        | "DESCRIPTION"
        | "ENABLE"
        | "ENCRYPTED"
        | "EOMONTH"
        | "ERROR"
        | "EVENT"
        | "EXPAND"
        | "FAST"
        | "FILEGROUP"
        | "FILENAME"
        | "FIRST"
        | "FLOAT"
        | "FOLLOWING"
        | "FORCE"
        | "FORMAT"
        | "FORWARD_ONLY"
        | "GEOGRAPHY"
        | "GEOMETRY"
        | "GETDATE"
        | "GLOBAL"
        | "GO"
        | "GREATEST"
        | "HASH"
        | "HIERARCHYID"
        | "IGNORE"
        | "IIF"
        | "IMAGE"
        | "IMMEDIATE"
        | "INCLUDE"
        | "INCREMENT"
        | "INSENSITIVE"
        | "INT"
        | "INTEGER"
        | "ISNULL"
        | "ISOLATION"
        | "JSON"
        | "KEEP"
        | "KEEPFIXED"
        | "LANGUAGE"
        | "LAST"
        | "LEAST"
        | "LEVEL"
        | "LOCAL"
        | "LOG"
        | "LOGIN"
        | "MATCHED"
        | "MAX"
        | "MAXDOP"
        | "MAXRECURSION"
        | "MIN"
        | "MINUTE"
        | "MONEY"
        | "MONTH"
        | "NAME"
        | "NCHAR"
        | "NEWID"
        | "NEXT"
        | "NO"
        | "NOEXPAND"
        | "NOLOCK"
        | "NOWAIT"
        | "NTEXT"
        | "NUMERIC"
        | "NVARCHAR"
        | "OBJECT"
        | "OBJECT_ID"
        | "OFFSET"
        | "ONLINE"
        | "OPTIMIZE"
        | "OUTPUT"
        | "PAGLOCK"
        | "PARTITION"
        | "PATH"
        | "PRECEDING"
        | "PRIOR"
        | "RANGE"
        | "RAW"
        | "READCOMMITTED"
        | "READCOMMITTEDLOCK"
        | "READONLY"
        | "READPAST"
        | "READUNCOMMITTED"
        | "REAL"
        | "REBUILD"
        | "RECEIVE"
        | "RECURSIVE"
        | "REORGANIZE"
        | "REPEATABLE"
        | "REPEATABLEREAD"
        | "RESULT"
        | "ROBUST"
        | "ROW"
        | "ROWLOCK"
        | "ROWS"
        | "ROWVERSION"
        | "SCOPE_IDENTITY"
        | "SCROLL"
        | "SECOND"
        | "SELF"
        | "SEND"
        | "SEQUENCE"
        | "SERIALIZABLE"
        | "SERVER"
        | "SESSION"
        | "SETS"
        | "SMALLDATETIME"
        | "SMALLINT"
        | "SMALLMONEY"
        | "SNAPSHOT"
        | "SQL_VARIANT"
        | "STATIC"
        | "STRING_AGG"
        | "STUFF"
        | "SYNONYM"
        | "SYSDATETIME"
        | "SYSUTCDATETIME"
        | "TABLOCK"
        | "TABLOCKX"
        | "TEMP"
        | "TEMPORARY"
        | "TEXT"
        | "THROW"
        | "TIME"
        | "TIMESTAMP"
        | "TINYINT"
        | "TRY"
        | "TYPE"
        | "UNBOUNDED"
        | "UNCOMMITTED"
        | "UNIQUEIDENTIFIER"
        | "UPDLOCK"
        | "VARBINARY"
        | "VARCHAR"
        | "VECTOR"
        | "WINDOW"
        | "WORK"
        | "XLOCK"
        | "XML"
        | "XSINIL"
        | "YEAR"
        | "ZONE" => KeywordClass::Unreserved,
        _ => return None,
    })
}

/// GoogleSQL for BigQuery's reserved keywords ("Lexical structure and syntax").
/// The unreserved words are the others the grammar reads as keywords.
fn bigquery_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "ALL"
        | "AND"
        | "ANY"
        | "ARRAY"
        | "AS"
        | "ASC"
        | "ASSERT_ROWS_MODIFIED"
        | "AT"
        | "BETWEEN"
        | "BY"
        | "CASE"
        | "CAST"
        | "COLLATE"
        | "CONTAINS"
        | "CREATE"
        | "CROSS"
        | "CUBE"
        | "CURRENT"
        | "DEFAULT"
        | "DEFINE"
        | "DESC"
        | "DISTINCT"
        | "ELSE"
        | "END"
        | "ENUM"
        | "ESCAPE"
        | "EXCEPT"
        | "EXCLUDE"
        | "EXISTS"
        | "EXTRACT"
        | "FALSE"
        | "FETCH"
        | "FOLLOWING"
        | "FOR"
        | "FROM"
        | "FULL"
        | "GRAPH_TABLE"
        | "GROUP"
        | "GROUPING"
        | "GROUPS"
        | "HASH"
        | "HAVING"
        | "IF"
        | "IGNORE"
        | "IN"
        | "INNER"
        | "INTERSECT"
        | "INTERVAL"
        | "INTO"
        | "IS"
        | "JOIN"
        | "LATERAL"
        | "LEFT"
        | "LIKE"
        | "LIMIT"
        | "LOOKUP"
        | "MERGE"
        | "NATURAL"
        | "NEW"
        | "NO"
        | "NOT"
        | "NULL"
        | "NULLS"
        | "OF"
        | "ON"
        | "OR"
        | "ORDER"
        | "OUTER"
        | "OVER"
        | "PARTITION"
        | "PRECEDING"
        | "PROTO"
        | "QUALIFY"
        | "RANGE"
        | "RECURSIVE"
        | "RESPECT"
        | "RIGHT"
        | "ROLLUP"
        | "ROWS"
        | "SELECT"
        | "SET"
        | "SOME"
        | "STRUCT"
        | "TABLESAMPLE"
        | "THEN"
        | "TO"
        | "TREAT"
        | "TRUE"
        | "UNBOUNDED"
        | "UNION"
        | "UNNEST"
        | "USING"
        | "WHEN"
        | "WHERE"
        | "WINDOW"
        | "WITH"
        | "WITHIN" => KeywordClass::Reserved,
        "ABORT" | "ACCESS" | "ACTION" | "ADD" | "AGGREGATE" | "ALTER" | "ANALYZE" | "ASSERT"
        | "BATCH" | "BEGIN" | "BREAK" | "CALL" | "CHECK" | "CLUSTER" | "COLUMN" | "COMMIT"
        | "CONNECTION" | "CONSTRAINT" | "CONTINUE" | "CORRESPONDING" | "CYCLE" | "DATA"
        | "DATABASE" | "DECLARE" | "DELETE" | "DESCRIBE" | "DETERMINISTIC" | "DO" | "DROP"
        | "ELSEIF" | "ELSIF" | "ENFORCED" | "ERROR" | "EXCEPTION" | "EXECUTE" | "EXPORT"
        | "EXTERNAL" | "FILES" | "FILTER" | "FOREIGN" | "FORMAT" | "FUNCTION" | "GENERATED"
        | "GRANT" | "IDENTITY" | "IMMEDIATE" | "IMPORT" | "INDEX" | "INOUT" | "INPUT"
        | "INSERT" | "INVOKER" | "ITERATE" | "KEY" | "LANGUAGE" | "LEAVE" | "LET" | "LOAD"
        | "LOG" | "LOOP" | "MATCH" | "MATCHED" | "MATERIALIZED" | "MESSAGE" | "MODEL"
        | "MODULE" | "NOTHING" | "NUMERIC" | "OFFSET" | "OPTIONS" | "ORDINAL" | "OUT"
        | "OUTPUT" | "OVERWRITE" | "PAUSED" | "PERCENT" | "PIVOT" | "POLICIES" | "POLICY"
        | "PRIMARY" | "PRIVATE" | "PRIVILEGE" | "PRIVILEGES" | "PROCEDURE" | "PROJECT"
        | "PUBLIC" | "RAISE" | "READ" | "REFERENCES" | "REMOTE" | "RENAME" | "REPEAT"
        | "REPEATABLE" | "REPLACE" | "REPLICA" | "REPORT" | "RESTRICT" | "RETURN" | "RETURNS"
        | "REVOKE" | "ROLLBACK" | "ROW" | "RUN" | "SAFE_ADD" | "SAFE_CAST" | "SAFE_DIVIDE"
        | "SAFE_MULTIPLY" | "SAFE_NEGATE" | "SAFE_OFFSET" | "SAFE_ORDINAL" | "SAFE_SUBTRACT"
        | "SCHEMA" | "SEARCH" | "SECURITY" | "SEQUENCE" | "SESSION" | "SHOW" | "SNAPSHOT"
        | "SOURCE" | "SQL" | "STORED" | "SYSTEM_TIME" | "TABLE" | "TARGET" | "TEMP"
        | "TEMPORARY" | "TIME" | "TRANSACTION" | "TRANSFORM" | "TRUNCATE" | "TYPE" | "UNDROP"
        | "UNIQUE" | "UNKNOWN" | "UNPIVOT" | "UNTIL" | "UPDATE" | "VALIDATE" | "VALUE"
        | "VALUES" | "VIEW" | "WEEK" | "WHILE" | "WRITE" | "ZONE" => KeywordClass::Unreserved,
        _ => return None,
    })
}

/// Databricks SQL's "Reserved words": identifiers anywhere, a table alias only
/// in backticks (docs.databricks.com/en/sql/language-manual/sql-ref-reserved-words.html).
/// The unreserved words are the others the grammar reads as keywords.
fn databricks_keyword(upper: &str) -> Option<KeywordClass> {
    Some(match upper {
        "ANTI" | "CROSS" | "EXCEPT" | "FULL" | "INNER" | "INTERSECT" | "JOIN" | "LATERAL"
        | "LEFT" | "MASK" | "MINUS" | "NATURAL" | "ON" | "RIGHT" | "SEMI" | "UNION" | "USING" => {
            KeywordClass::NotTableAlias
        }
        "ABORT" | "ACCESS" | "ADD" | "AFTER" | "AGGREGATE" | "ANALYZE" | "ASC"
        | "AUTHORIZATION" | "BEGIN" | "BINARY" | "BUCKET" | "BUCKETS" | "CACHE" | "CASCADE"
        | "CATALOG" | "CHANGE" | "CHECK" | "CLONE" | "CLUSTER" | "CLUSTERED" | "CODEGEN"
        | "COMMENT" | "COMMIT" | "COMPACT" | "COMPACTIONS" | "COMPUTE" | "CONSTRAINT" | "COPY"
        | "COST" | "CTE" | "DATA" | "DATABASE" | "DATABASES" | "DAY" | "DAYS" | "DBPROPERTIES"
        | "DECLARE" | "DEFINED" | "DELIMITED" | "DELTA" | "DFS" | "DIRECTORY" | "DISTRIBUTE"
        | "DIV" | "DO" | "ENABLE" | "EXCHANGE" | "EXECUTE" | "EXPORT" | "EXTENDED" | "EXTERNAL"
        | "FIELDS" | "FILEFORMAT" | "FILES" | "FIRST" | "FORMAT" | "FORMATTED" | "FUNCTION"
        | "FUNCTIONS" | "GENERATED" | "GLOBAL" | "HISTORY" | "HOUR" | "HOURS" | "IDENTITY"
        | "IGNORE" | "IMMEDIATE" | "IMPORT" | "INDEX" | "INDEXES" | "INPUTFORMAT" | "INTERVAL"
        | "KEY" | "KEYS" | "LANGUAGE" | "LAST" | "LAZY" | "LIFECYCLE" | "LIQUID" | "LIST"
        | "LOAD" | "LOCATION" | "LOCK" | "LOCKS" | "LOGICAL" | "LOOP" | "MACRO" | "MAP"
        | "MATCHED" | "MATERIALIZED" | "MINUTE" | "MINUTES" | "MONTH" | "MONTHS" | "MSCK"
        | "NAMESPACE" | "NAMESPACES" | "NULLS" | "OPTIMIZE" | "OPTION" | "OPTIONS" | "OUT"
        | "OUTPUTFORMAT" | "OVER" | "OVERLAY" | "OVERWRITE" | "OWNER" | "PARTITIONED"
        | "PARTITIONS" | "PERCENT" | "PIVOT" | "POSITION" | "PRECEDING" | "PRIVILEGES"
        | "PROCEDURE" | "PURGE" | "RECOVER" | "RECURSIVE" | "REFRESH" | "RENAME" | "REPAIR"
        | "REPEATABLE" | "REPLACE" | "RESET" | "RESPECT" | "RESTORE" | "RESTRICT" | "RETURN"
        | "RETURNS" | "REWRITE" | "ROLLBACK" | "SCHEMA" | "SCHEMAS" | "SECOND" | "SECONDS"
        | "SERDE" | "SERDEPROPERTIES" | "SHOW" | "SKEWED" | "SORT" | "SORTED" | "SOURCE"
        | "SQL" | "START" | "STATISTICS" | "STORED" | "STRATIFY" | "STRUCT" | "SYNC"
        | "TABLESAMPLE" | "TBLPROPERTIES" | "TEMP" | "TEMPORARY" | "TERMINATED" | "TIMESTAMP"
        | "TOUCH" | "TRANSACTION" | "TRANSFORM" | "TYPE" | "UNBOUNDED" | "UNCACHE" | "UNDO"
        | "UNPIVOT" | "UNSET" | "VACUUM" | "VERSION" | "VIEW" | "VOLUME" | "VOLUMES" | "WEEK"
        | "WEEKS" | "WHILE" | "WRITE" | "YEAR" | "YEARS" | "ZONE" | "ZORDER" => {
            KeywordClass::Unreserved
        }
        _ => return None,
    })
}

/// Grammar shape of a `GRANT` statement.
///
/// `GRANT` grammars diverge across dialects on several orthogonal axes
/// (securable-class qualifiers, privilege-level cardinality, IAM-role
/// principals), so the parser dispatches to a dialect-family-specific typed
/// parser keyed on this descriptor rather than branching on the dialect name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantGrammar {
    /// Snowflake-shaped default: privilege list, optional `ON`, role/user grantees.
    Standard,
    /// `<class>::securable` qualifiers plus a trailing `AS <principal>` clause (MSSQL/T-SQL).
    ClassQualifiedSecurable,
    /// `ON [<object_type>] <priv_level>` with an object-type-prefixed privilege level (MySQL).
    ObjectTypePrivilegeLevel,
    /// IAM-role grants: backtick-quoted `roles/...` roles, `ON <resource_type> <name>` (BigQuery).
    IamRole,
}

/// Grammar shape of a procedure / function parameter list.
///
/// Each variant names the parameter syntax shape; the cross-dialect parameter
/// parser dispatches on it instead of on the dialect name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcedureParamGrammar {
    /// `name [IN|INPUT|OUT|OUTPUT] TYPE [DEFAULT expr]` — name, a mode only
    /// after it, then type (Snowflake).
    NameThenType,
    /// `[IN|OUT|INOUT] [name] TYPE` — type required, name optional, a mode
    /// only before a name (BigQuery).
    OptionalNameThenType,
    /// `@name TYPE [= default] [OUTPUT|OUT|READONLY]` — `@`-prefixed name, trailing mode (MSSQL/T-SQL).
    AtPrefixedTrailingMode,
    /// `[IN|OUT|INOUT|VARIADIC] [name] TYPE [DEFAULT expr]` — leading mode, name optional,
    /// or `name mode TYPE` (PostgreSQL, Redshift).
    LeadingModeOptionalName,
    /// `[IN|OUT|INOUT] name TYPE` — leading mode, name required (MySQL,
    /// Databricks).
    LeadingModeRequiredName,
}

/// What `$<digits>` is in a dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DollarNumber {
    /// A column of a FROM item by position (Snowflake `$1`).
    PositionalColumn,
    /// A bind parameter (PostgreSQL `$1`).
    Parameter,
    /// A money literal, with an optional fraction (T-SQL `$100`, `$1.50`).
    Money,
}

/// What `&&` is in a dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoubleAmpersand {
    /// Whether two arrays share an element (PostgreSQL).
    ArrayOverlap,
    /// Logical AND (MySQL).
    LogicalAnd,
}

/// What `^` is in a dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaretOperator {
    /// Bitwise exclusive OR (MySQL, T-SQL, BigQuery, Databricks).
    BitwiseXor,
    /// Exponentiation (PostgreSQL).
    Exponent,
}

/// An operator a dialect writes as a word. Where a dialect does not have
/// the operator, the word is an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordOperator {
    /// Logical exclusive OR: `a XOR b` (MySQL).
    Xor,
    /// Integer division: `a DIV b` (MySQL, Databricks).
    IntegerDivide,
    /// Modulo: `a MOD b` (MySQL).
    Modulo,
    /// Postfix NULL test: `a ISNULL` (PostgreSQL, Redshift).
    IsNull,
    /// Postfix NOT NULL test: `a NOTNULL` (PostgreSQL, Redshift).
    NotNull,
}

impl WordOperator {
    /// The operator it is between two operands; `None` for one written after
    /// its only operand.
    pub(crate) fn between_operands(self) -> Option<crate::ast::BinaryOperator> {
        match self {
            Self::Xor => Some(crate::ast::BinaryOperator::Xor),
            Self::IntegerDivide => Some(crate::ast::BinaryOperator::IntegerDivide),
            Self::Modulo => Some(crate::ast::BinaryOperator::Modulo),
            Self::IsNull | Self::NotNull => None,
        }
    }
}

/// Whether a dialect reads a radix prefix on an integer literal, and in what
/// letter case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadixPrefix {
    /// No such literal: `0x41` is the number `0` and the word `x41`.
    Absent,
    /// The lower-case prefix only (`0x`, `0b`; MySQL).
    LowerCase,
    /// The prefix in either case (`0x` / `0X`).
    AnyCase,
}

/// The spellings of a number literal a dialect reads beyond decimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberLiteralGrammar {
    /// `0x…` hexadecimal digits.
    pub hexadecimal: RadixPrefix,
    /// `0b…` binary digits.
    pub binary: RadixPrefix,
    /// `0o…` octal digits.
    pub octal: RadixPrefix,
    /// `_` between digits (`1_000_000`, `0xFFFF_FFFF`) and after a radix
    /// prefix (`0o_755`).
    pub digit_separators: bool,
    /// A type suffix written against the number: `L`, `S`, `Y` on an
    /// integer, `D`, `F`, `BD` on any number (`10L`, `1.5BD`).
    pub type_suffixes: bool,
    /// `0x` with no digit after it is a value: T-SQL's empty binary string.
    pub empty_hexadecimal: bool,
}

impl NumberLiteralGrammar {
    /// Decimal digits only, with an optional fraction and exponent.
    pub const DECIMAL: Self = Self {
        hexadecimal: RadixPrefix::Absent,
        binary: RadixPrefix::Absent,
        octal: RadixPrefix::Absent,
        digit_separators: false,
        type_suffixes: false,
        empty_hexadecimal: false,
    };
}

/// The currency symbols a T-SQL money constant may start with, before an
/// optional sign and the amount (`$12`, `$-23`, `$.99`, `€5`): "money and
/// smallmoney (Transact-SQL)". Read where `$<digits>` is money
/// ([`DollarNumber::Money`]).
pub(crate) const MONEY_CURRENCY_SYMBOLS: &[char] = &[
    '$', '\u{00A2}', '\u{00A3}', '\u{00A4}', '\u{00A5}', '\u{09F2}', '\u{09F3}', '\u{0E3F}',
    '\u{17DB}', '\u{20A0}', '\u{20A1}', '\u{20A2}', '\u{20A3}', '\u{20A4}', '\u{20A5}', '\u{20A6}',
    '\u{20A7}', '\u{20A8}', '\u{20A9}', '\u{20AA}', '\u{20AB}', '\u{20AC}', '\u{20AD}', '\u{20AE}',
    '\u{20AF}', '\u{20B0}', '\u{20B1}', '\u{FDFC}', '\u{FE69}', '\u{FF04}', '\u{FFE0}', '\u{FFE1}',
    '\u{FFE5}', '\u{FFE6}',
];

/// The order a bare star over `JOIN … USING (…)` lists the merged columns
/// in. They come before the other columns of either side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsingColumnOrder {
    /// In the order the `USING` list is written.
    ListedOrder,
    /// In the order the left side holds them.
    LeftTableOrder,
    /// Not stated: the order is known only where every order agrees.
    NotStated,
}

/// What the column list of `CREATE TABLE t (a INT, …) AS SELECT …` is to
/// the query's columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedCreateAs {
    /// The list names the query's columns: the i-th name is the query's
    /// i-th column.
    NamesByPosition,
    /// Each listed name the query has no column of is a column of its own,
    /// before the query's columns; a listed name the query has a column of
    /// is that column.
    AddsColumns,
    /// Not stated: read as [`TypedCreateAs::NamesByPosition`].
    NotStated,
}

/// What the column list of `CREATE VIEW v (a, …) AS SELECT …` or `CREATE
/// TABLE t (a, …) AS SELECT …` means where it names fewer columns than the
/// query gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShorterColumnList {
    /// It names the query's first columns; the others keep the query's
    /// names.
    NamesTheFirst,
    /// Not stated: read as naming every column of the relation.
    NotStated,
}

/// Which part of a table's name a database is, so which part `USE
/// database` sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseLevel {
    /// The first of three parts, holding schemas: `database.schema.table`.
    AboveSchema,
    /// The schema: a table's name has two parts, `database.table`.
    Schema,
    /// Not stated: read as [`DatabaseLevel::AboveSchema`].
    NotStated,
}

/// The order the triggers one write into one table runs fire in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerOrder {
    /// By the triggers' names (PostgreSQL).
    Name,
    /// In the order they were created, a trigger created to follow or
    /// precede another placed after or before it (MySQL's `FOLLOWS` /
    /// `PRECEDES`).
    Created,
    /// Not stated: each order is taken.
    NotStated,
}

/// What `RESTRICT` on a `DROP SCHEMA` or `DROP DATABASE` refuses to drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropRestricts {
    /// A namespace that holds any object.
    NonEmpty,
    /// A namespace whose tables a foreign key references.
    Referenced,
}

/// Where a table `CREATE TEMPORARY TABLE` makes stands among the tables of
/// its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemporaryTables {
    /// In the schema its name gives, the current one where it gives none,
    /// hiding a table of its name there.
    InSchema,
    /// In a schema of the session's own, which a name written without a
    /// database or schema reaches before any other, and a qualified name
    /// never does, but one qualified by `name`, the schema's name where a
    /// statement may write it (PostgreSQL's `pg_temp`). A table made under
    /// that name is temporary.
    SessionSchema { name: Option<&'static str> },
    /// Not stated: read as [`TemporaryTables::InSchema`].
    NotStated,
}

impl TemporaryTables {
    /// Whether the session has a schema of its own for them.
    pub fn in_a_schema_of_the_session(self) -> bool {
        match self {
            TemporaryTables::SessionSchema { .. } => true,
            TemporaryTables::InSchema | TemporaryTables::NotStated => false,
        }
    }

    /// The name a statement may write for the session's own schema of them.
    pub fn session_schema(self) -> Option<&'static str> {
        match self {
            TemporaryTables::SessionSchema { name } => name,
            TemporaryTables::InSchema | TemporaryTables::NotStated => None,
        }
    }
}

/// The length of the operator `text` starts with in PostgreSQL's grammar
/// ("Operators"): the longest run of operator characters up to a comment,
/// whose last is a `+` or `-` only where one of several and with one of
/// ``~ ! @ # % ^ & | ` ?`` among them. 0 where it starts with none.
pub(crate) fn postgres_operator_len(text: &str) -> usize {
    let mut end = 0;
    for (at, c) in text.char_indices() {
        let comment = text
            .get(at..)
            .is_some_and(|rest| rest.starts_with("--") || rest.starts_with("/*"));
        if comment || !"+-*/<>=~!@#%^&|`?".contains(c) {
            break;
        }
        end = at + c.len_utf8();
    }
    let run = text.get(..end).unwrap_or_default();
    if run.contains(|c| "~!@#%^&|`?".contains(c)) {
        return end;
    }
    let unsigned = run.trim_end_matches(['+', '-']).len();
    unsigned.max(end.min(1))
}

/// The statements a `CREATE SCHEMA` takes as its elements, written after it
/// with no terminator between: each names its objects in the new schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaElements {
    None,
    /// Those that start with one of these word lists.
    StartingWith(&'static [&'static [&'static str]]),
    /// Every statement up to the terminator.
    UpToTerminator,
}

/// The name of the column a `PIVOT` makes for a value of its `IN` list and
/// an aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PivotColumnNames {
    /// A string value in its single quotes, its case kept (`'Q1'`), the
    /// aggregate's alias, folded, appended inside them (`'Q1_TOTAL'`). A
    /// value's alias replaces the value; the aggregate's alias after it is
    /// not stated and is appended after `_`.
    QuotedValue,
    /// The value's alias, else the value; `_` and the aggregate's alias
    /// appended where the pivot has more than one aggregate.
    ValueThenAggregates,
    /// The value's alias, `_` and the aggregate's alias appended; a value
    /// with no alias is the value itself, nothing appended.
    AliasedValueThenAggregate,
    /// The aggregate's alias and `_`, then the value's alias, else a name its
    /// type gives it: `_2020`, `minus_1`, `_1_point_5`, `_2020_01_31`, `TRUE`,
    /// a string's text. A type not among them needs an alias.
    AggregateThenTypedValue,
    /// Not stated: the value's alias, else the value, a string value as a
    /// quoted name; `_` and the aggregate's alias appended.
    NotStated,
}

/// The name of a column of a `VALUES` list that no alias names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValuesColumnNames {
    /// `prefix` and the column's number, the first column's being `first`:
    /// `column1`, `column2`.
    Numbered { prefix: &'static str, first: usize },
    /// Not stated: the column has no name.
    NotStated,
}

impl ValuesColumnNames {
    /// The name of the column at `position`, from 0.
    pub fn at(self, position: usize) -> Option<String> {
        match self {
            Self::Numbered { prefix, first } => Some(format!("{prefix}{}", first + position)),
            Self::NotStated => None,
        }
    }
}

/// What an `UPDATE` or `DELETE` target writes where a CTE in scope has its
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CteWriteTarget {
    /// The CTE: the statement writes the table the CTE's query reads,
    /// through the query's rows.
    WritesThroughCte,
    /// Not stated: read as a table's name.
    NotStated,
}

/// Where a name written without a schema is looked for in a session the
/// script sets no schema in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultSearchPath {
    /// In these schemas, in order; a name created without a schema goes to
    /// the first. PostgreSQL's and Redshift's `"$user", public` is
    /// `public`: the schema named for the connecting role is not one a
    /// script names. T-SQL's is the user's default schema, `dbo`;
    /// Databricks' current schema starts as `default`.
    Schemas(&'static [&'static str]),
    /// In the schema the connection puts the session in, which the script
    /// does not say: Snowflake's current schema, MySQL's current database,
    /// BigQuery's default dataset.
    SessionSchema,
    /// Not stated: read as [`DefaultSearchPath::SessionSchema`].
    NotStated,
}

/// What the current schema becomes where a statement sets the current
/// catalog, the level above a schema (`USE CATALOG`, or `USE DATABASE` where
/// a database is that level); a statement naming both sets both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaAfterCatalogChange {
    /// The schema of this name: Databricks' `USE CATALOG` resets the current
    /// schema to `default`.
    Named(&'static str),
    /// The new catalog's default schema, which the statement does not name:
    /// Snowflake's `USE DATABASE` makes `PUBLIC` the current schema where the
    /// database has one.
    CatalogDefault,
    /// Not stated: read as keeping the current schema.
    NotStated,
}

/// Where a routine's body looks for a name written without a database or
/// schema when the routine runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutineBodyNamespace {
    /// In the database the routine is in: MySQL runs a procedure or a
    /// function with an implicit `USE` of its database, and an event's `DO`
    /// in its schema ("The schema to which an event belongs is the default
    /// schema for table references in the DO clause").
    RoutineDatabase,
    /// In the database and schema a procedure is in where it runs with its
    /// owner's rights, as one with no `EXECUTE AS` does, and a function
    /// always: Snowflake ("The SEARCH_PATH is not used inside views or
    /// UDFs. All unqualified objects in a view or UDF definition will be
    /// resolved in the view's or UDF's schema only"). A procedure with its
    /// caller's rights looks in the caller's session.
    OwnersRightsProcedure,
    /// In the database the routine is in; a query's and a write's names in
    /// the routine's own schema, then in this one, never the caller's; any
    /// other statement's (`EXEC`, `CREATE TABLE`, `DROP`, the table `SELECT
    /// … INTO` makes) in the schema of the session it runs in: SQL Server
    /// runs a module in its own database (from another, `EXEC a.dbo.p` runs
    /// `p` where `DB_NAME()` is `a`; the caller's database is back after
    /// it). Checked on SQL Server 2022, a module's schema, the caller's and
    /// `dbo` each holding the name.
    RoutineSchemaThen(&'static str),
    /// In the session the routine is created in, whatever schema it is in, a
    /// procedure that runs with its definer's rights and a function always;
    /// a procedure with its caller's rights in the caller's session:
    /// Databricks. Checked on a SQL warehouse with a routine made from one
    /// schema, in a second, and called from a third: its queries, the SQL
    /// text it runs, the tables it makes and the procedures it calls.
    CreationSession,
    /// Not stated: read in the session the routine is created in.
    NotStated,
}

/// Where a view's query, or a dynamic table's, looks for a name written
/// without a database or schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewQueryNamespace {
    /// In the session the view is created in.
    Session,
    /// In the view's own database and schema: Snowflake ("Unqualified
    /// references to tables and other database objects are resolved in the
    /// view's schema, not in the session's current schema"). A dynamic
    /// table's does the same, checked on Snowflake: a table of the name in
    /// the session's schema alone is not found.
    ViewSchema,
    /// In the view's own database and schema, then in this schema: SQL
    /// Server's, as a module's query ([`RoutineBodyNamespace::RoutineSchemaThen`]).
    ViewSchemaThen(&'static str),
}

/// Where the object a `RENAME TO` names is, where the new name is written
/// without a schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenamedObjectSchema {
    /// In the renamed object's own schema: the new name is a name alone,
    /// and another statement moves an object to another schema
    /// (PostgreSQL's `SET SCHEMA`; BigQuery takes no path in the new name).
    OwnSchema,
    /// In the current schema, as Databricks qualifies a table's new name;
    /// a volume keeps its schema.
    CurrentExceptVolumes,
    /// Not stated: where a name written without a schema is looked for.
    NotStated,
}

/// Whether an `UPDATE` or `DELETE` names its target by one of its FROM /
/// `USING` sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteTargetSource {
    /// A source that answers to the target's name, or reads the target's
    /// table, is the target's row: `UPDATE e … FROM t e JOIN s …` writes
    /// the rows of `t` the join matches.
    NamedBySource,
    /// The target is a source of its own beside the list; a source of the
    /// target's table is another instance of it (`UPDATE t … FROM t t2 …`
    /// pairs every row of `t` with the list's rows).
    BesideSources,
    /// Not stated: read as [`WriteTargetSource::NamedBySource`].
    NotStated,
}

/// The kinds of objects a dialect documents as created in a schema where
/// another keeps them elsewhere: a name written without one is in the
/// session's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaHolds {
    /// Policies on rows, columns, sessions and passwords, a network policy
    /// left out. PostgreSQL's and BigQuery's row policies are the table's.
    pub policies: bool,
    pub tags: bool,
    /// A Snowflake dataset; BigQuery's is a schema.
    pub datasets: bool,
    /// Extended statistics; SQL Server's are the table's.
    pub statistics: bool,
}

impl SchemaHolds {
    /// None is documented so.
    pub const NONE: Self = Self {
        policies: false,
        tags: false,
        datasets: false,
        statistics: false,
    };
}

/// What a dialect's syntax means where engines read the same statement
/// differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxMeaning {
    /// The order of the columns a `USING` join merges.
    pub using_column_order: UsingColumnOrder,
    /// What a typed column list of `CREATE TABLE … AS` names.
    pub typed_create_as: TypedCreateAs,
    /// What a column list over a query naming fewer columns than the
    /// query gives means.
    pub shorter_column_list: ShorterColumnList,
    /// Which part of a table's name a database is.
    pub database_level: DatabaseLevel,
    /// Where a temporary table stands among the tables of its name.
    pub temporary_tables: TemporaryTables,
    /// What a write's target names where a CTE has its name.
    pub cte_write_target: CteWriteTarget,
    /// Whether a write names its target by a FROM source.
    pub write_target_source: WriteTargetSource,
    /// Where a name written without a schema is looked for when the script
    /// sets no schema.
    pub default_search_path: DefaultSearchPath,
    /// What the current schema becomes where a statement sets the catalog.
    pub schema_after_catalog_change: SchemaAfterCatalogChange,
    /// The names of the columns a `PIVOT` makes.
    pub pivot_column_names: PivotColumnNames,
    /// The names of the columns of a `VALUES` list that no alias names.
    pub values_column_names: ValuesColumnNames,
    /// Where a routine's body looks for a name written without a database
    /// or schema.
    pub routine_body_namespace: RoutineBodyNamespace,
    /// Where a view's query looks for a name written without one.
    pub view_query_namespace: ViewQueryNamespace,
    /// Which objects are created in a schema.
    pub schema_holds: SchemaHolds,
    /// Where the object a `RENAME TO` names without a schema is.
    pub renamed_object_schema: RenamedObjectSchema,
    /// What a `DROP TABLE` does to the objects that depend on the table.
    pub drop_table_dependents: DropTableDependents,
    /// Which columns hold no NULL without `NOT NULL` written.
    pub implied_not_null: ImpliedNotNull,
    /// What a `CLONE` written with neither `SHALLOW` nor `DEEP` copies.
    pub bare_clone: BareClone,
    /// What a bare name in a SQL statement reads where a variable or
    /// parameter of the name is declared around the statement.
    pub bare_variable: BareVariable,
    /// What a cast to a character type with a length does to a longer value.
    pub cast_over_length: CastOverLength,
}

/// What an explicit cast to a character type with a length does to a value
/// longer than it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastOverLength {
    /// It fails (Snowflake, CAST: "If you are casting a value to the VARCHAR
    /// type with a specified length and the value exceeds that length, an
    /// error is returned"), so a value it gives is the one cast.
    Refused,
    /// It cuts the value to the length (PostgreSQL, "Character Types": "an
    /// over-length value will be truncated to n characters without raising an
    /// error"). A type written with no length has none.
    Cut,
    /// As [`CastOverLength::Cut`], and a type written with no length has one
    /// in a cast (T-SQL, "CAST and CONVERT").
    CutWithoutLengthToo,
    /// Not stated: the value may be another.
    NotStated,
}

/// What a bare name in a SQL statement reads where a script variable or
/// routine parameter of the name is declared around the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BareVariable {
    /// Never a script's variable or a procedure's parameter, which a statement
    /// reads marked (Snowflake: "To use a variable in a SQL statement, prefix
    /// the variable name with a colon"). A function's parameter is read bare.
    Marked,
    /// The variable or parameter, before a column of the name (MySQL).
    BeforeColumn,
    /// Not stated: a column a source is known to hold, else the variable.
    NotStated,
}

/// What a `CREATE TABLE … CLONE` written with neither `SHALLOW` nor `DEEP`
/// copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BareClone {
    /// The dialect's own clone, its only kind (Snowflake, BigQuery).
    Standard,
    /// A deep clone: the source's files are copied (Databricks: "When you
    /// specify `DEEP CLONE` (default) Databricks will make a complete,
    /// independent copy of the source table").
    Deep,
    /// The dialect has no `CLONE` of a table, or does not state it.
    NotStated,
}

/// Which columns of a `CREATE TABLE` hold no NULL without `NOT NULL`
/// written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpliedNotNull {
    /// A column of the primary key, and an identity column (PostgreSQL,
    /// Redshift, SQL Server, MySQL).
    KeyAndIdentity,
    /// A column of the primary key (Snowflake, Databricks).
    Key,
    /// None: a key the dialect does not enforce says nothing of NULL
    /// (BigQuery's `PRIMARY KEY … NOT ENFORCED`).
    NoColumn,
    /// The vendor does not state it: only `NOT NULL` written.
    NotStated,
}

/// What a `DROP TABLE` does to the objects that depend on the table (foreign
/// keys that reference it, views over it), by the keyword it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropTableDependents {
    /// `CASCADE` drops them; `RESTRICT`, or neither, refuses while they
    /// exist (PostgreSQL: RESTRICT "is the default"; Redshift: "This action
    /// is the default").
    RestrictedUnlessCascade,
    /// The keyword written says what is done; neither says nothing.
    AsWritten,
    /// They are dropped with the table unless `RESTRICT` is written
    /// (Snowflake: "Default: CASCADE for standard tables"; Databricks: "Any
    /// foreign key constraints referencing the table are also dropped").
    DroppedUnlessRestrict,
    /// `CASCADE` and `RESTRICT` are read and do nothing, on `DROP TABLE` and
    /// `DROP VIEW` alike (MySQL: "The RESTRICT and CASCADE keywords do
    /// nothing. They are permitted to make porting easier from other database
    /// systems.").
    KeywordsIgnored,
    /// The vendor does not state it: read as written.
    NotStated,
}

impl SyntaxMeaning {
    /// Nothing stated.
    pub const NOT_STATED: Self = Self {
        using_column_order: UsingColumnOrder::NotStated,
        typed_create_as: TypedCreateAs::NotStated,
        shorter_column_list: ShorterColumnList::NotStated,
        database_level: DatabaseLevel::NotStated,
        temporary_tables: TemporaryTables::NotStated,
        cte_write_target: CteWriteTarget::NotStated,
        write_target_source: WriteTargetSource::NotStated,
        default_search_path: DefaultSearchPath::NotStated,
        schema_after_catalog_change: SchemaAfterCatalogChange::NotStated,
        pivot_column_names: PivotColumnNames::NotStated,
        values_column_names: ValuesColumnNames::NotStated,
        routine_body_namespace: RoutineBodyNamespace::NotStated,
        view_query_namespace: ViewQueryNamespace::Session,
        schema_holds: SchemaHolds::NONE,
        renamed_object_schema: RenamedObjectSchema::NotStated,
        drop_table_dependents: DropTableDependents::NotStated,
        implied_not_null: ImpliedNotNull::NotStated,
        bare_clone: BareClone::NotStated,
        bare_variable: BareVariable::NotStated,
        cast_over_length: CastOverLength::NotStated,
    };
}

/// What a handler of a block's `EXCEPTION` section finds of the changes the
/// block's statements made before the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionBlockChanges {
    /// They stand: the handler starts where the error left them.
    Kept,
    /// The block's table changes are undone before the handler runs, and
    /// variables keep their values: PostgreSQL.
    RolledBack,
    /// As [`ExceptionBlockChanges::RolledBack`], and the error is raised
    /// again once the handler ends, so nothing after the block runs:
    /// Redshift, in a procedure that is not `NONATOMIC` (one that is keeps
    /// them).
    RolledBackAndRaisedAgain,
    /// Not stated: read as each of [`ExceptionBlockChanges::Kept`] and
    /// [`ExceptionBlockChanges::RolledBack`].
    NotStated,
}

/// When the query a `FOR` loop iterates runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopQueryRuns {
    /// Once, before the first pass: BigQuery, PostgreSQL.
    OnceAtStart,
    /// Once where it reads Delta tables; where it reads another source, as
    /// that source decides: Databricks.
    OnceForDelta,
    /// Not stated: read as running before every pass.
    NotStated,
}

/// What a statement does to the transaction open where it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InTransaction {
    /// It is part of the transaction: a `ROLLBACK` undoes it.
    PartOfIt,
    /// It commits the transaction and runs as its own, so a later
    /// `ROLLBACK` undoes neither.
    CommitsIt,
    /// It neither ends the transaction nor is undone by its rollback: MySQL's
    /// `CREATE` and `DROP TEMPORARY TABLE`.
    OutsideIt,
    /// Not stated: read as possibly committing it.
    NotStated,
}

/// How a routine's body takes part in the transaction of the statement that
/// runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutineTransactions {
    /// It runs in its caller's transaction: its `COMMIT` and `ROLLBACK` end
    /// that transaction (T-SQL).
    Shared,
    /// Its own `BEGIN` starts a transaction apart from its caller's, whose
    /// `COMMIT` an enclosing `ROLLBACK` does not undo; it cannot end its
    /// caller's transaction (Snowflake).
    Scoped,
    /// Run where no transaction is open, it runs in one of its own, and its
    /// `COMMIT` or `ROLLBACK` starts another at once; called by `CALL` from
    /// such a routine, it runs in that one's transaction and ends it as its
    /// caller would; run inside a transaction block, it cannot end it
    /// (PostgreSQL; Redshift, outside a `NONATOMIC` procedure).
    Chained,
    /// Not stated: read as each of the others.
    NotStated,
}

/// What a routine that ends by a raise it does not handle leaves of the
/// transaction it ran in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaisedEnd {
    /// Its own open transaction is rolled back (Snowflake, PostgreSQL).
    OwnRolledBack,
    /// The transaction it ran in is rolled back, its caller's included
    /// (Redshift).
    CurrentRolledBack,
    /// The transaction stays as it was, open where it was open (T-SQL, with
    /// `XACT_ABORT` off; see [`ErrorInTransaction::XactAbort`]).
    Unchanged,
    /// Not stated: read as each of the others.
    NotStated,
}

/// What an error does to the transaction open where it is raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorInTransaction {
    /// By `TRANSACTION_ABORT_ON_ERROR`: with `TRUE`, "The non-autocommit
    /// transaction is aborted"; with `FALSE`, the default, the changes of
    /// the failed statement, a failed `CALL`'s included, are rolled back and
    /// the transaction stays open. The account or the user may set it, so a
    /// script that does not set it runs with either. A procedure runs with
    /// the caller's session's value, an owner's rights one included; only a
    /// caller's rights one may change it, and what it sets may stay after
    /// the call (Snowflake).
    TransactionAbortOnError,
    /// Once no handler catches it, the transaction is aborted: nothing in it
    /// commits (PostgreSQL).
    Aborted,
    /// With `SET XACT_ABORT ON`, the whole transaction is rolled back where
    /// no handler catches it, and a handler finds it uncommittable; with
    /// `OFF`, it stays after a `THROW` or `RAISERROR`, and after a statement
    /// that fails it stays or is rolled back, by the error's severity
    /// (T-SQL).
    XactAbort,
    /// Not stated: read as each of the others.
    NotStated,
}

/// What ending a transaction does in a body run below another statement
/// than `CALL` or `DO`: dynamic SQL, a function a query calls, a trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndBelowCall {
    /// It fails, and so does it in every routine such a body calls
    /// (PostgreSQL).
    Fails,
    /// `COMMIT` and `ROLLBACK` run as dynamic SQL fail; the rest is not
    /// stated (Redshift).
    FailsInDynamicSql,
    /// It ends the transaction, as the caller would (T-SQL).
    Ends,
    /// Not stated: read as possibly failing.
    NotStated,
}

/// Which routines cannot end a transaction, in their own body or in any
/// routine they call, for options they were created with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicRoutines {
    /// A routine with a `SET` option or `SECURITY DEFINER` (PostgreSQL).
    SetOrSecurityDefiner,
    /// A routine with a `SET` option (Redshift).
    SetOptions,
    /// Not stated: read as either such routine possibly failing.
    NotStated,
}

/// What a rollback does to the session's database, schema and search path,
/// and to its session variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRollback {
    /// A rollback undoes them: "If SET (or equivalently SET SESSION) is
    /// issued within a transaction that is later aborted, the effects of the
    /// SET command disappear when the transaction is rolled back", and "The
    /// effects of SET or SET LOCAL are also canceled by rolling back to a
    /// savepoint that is earlier than the command" (PostgreSQL 16's
    /// "SET").
    Undone,
    /// A rollback keeps them: `USE` and a user variable set in a transaction
    /// stay after `ROLLBACK` and `ROLLBACK TO SAVEPOINT` (MySQL 8.0.45),
    /// `USE` after `ROLLBACK` and `ROLLBACK TRANSACTION` to a savepoint
    /// (SQL Server 2022), each run on the engine. Nothing was run of the
    /// role: it is read both ways.
    Kept,
    /// Not stated: read as either.
    NotStated,
}

/// What a trigger's name is unique within.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerNames {
    /// Its table: "This must be distinct from the name of any other trigger
    /// for the same table" (PostgreSQL); a second trigger of a name on
    /// another table of the schema is created (PostgreSQL 16).
    Table,
    /// Its schema: a second trigger of a name on another table of the
    /// schema is refused (MySQL 8.0.45, error 1359 "Trigger already exists";
    /// SQL Server 2022, error 2714).
    Schema,
    /// Not stated: read as its table, so that a name alone ends no trigger.
    NotStated,
}

/// Where the bodies a schedule runs run, by their kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledBodies {
    /// A task's.
    pub tasks: ScheduledSession,
    /// An alert's.
    pub alerts: ScheduledSession,
    /// An event's.
    pub events: ScheduledSession,
}

impl ScheduledBodies {
    /// Nothing stated.
    pub const NOT_STATED: Self = Self {
        tasks: ScheduledSession::NotStated,
        alerts: ScheduledSession::NotStated,
        events: ScheduledSession::NotStated,
    };
}

/// The session a body a schedule runs runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduledSession {
    /// One of its own, not the script's: a Snowflake task sets its
    /// parameters "for the session when the task runs" (Snowflake's
    /// "CREATE TASK"); MySQL's "Events are executed by a special event
    /// scheduler thread" (MySQL 8.0's "Event Scheduler Configuration").
    OwnSession,
    /// Not stated: read as the script's.
    NotStated,
}

/// The function a call naming no schema runs where a routine the script
/// defines has the name of a function the dialect builds in
/// ([`Dialect::builtin_namesake`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinNamesake {
    /// The routine.
    Routine,
    /// Either, by the types of the arguments: the dialect's function hides
    /// a routine of the same argument types, and competes with one of
    /// others.
    ByArgumentTypes,
}

/// Whether a statement may change the database a session is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionDatabase {
    /// It cannot: "When connecting to the database server, a client must
    /// specify the database name in its connection request. It is not
    /// possible to access more than one database per connection."
    /// (PostgreSQL 16's "Overview" of managing databases).
    Fixed,
    /// Not stated: a statement may change it.
    NotStated,
}

/// What a procedure a query reads as a table (`FROM TABLE(p())`) may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableProcedures {
    /// `SELECT`, `SHOW`, `DESCRIBE` and `CALL` alone, and a procedure it
    /// calls the same: "Only stored procedures that perform SELECT, SHOW,
    /// DESCRIBE, or CALL statements can be placed in the FROM clause";
    /// "Stored procedures that make modifications using DDL or DML
    /// operations aren't allowed"; "For stored procedures that issue CALL
    /// statements, these limitations apply to the stored procedures that
    /// are called" (Snowflake's "Selecting from a stored procedure"). A
    /// `SELECT` may still call a function of the dialect's own that changes
    /// an object ([`Dialect::task_resuming_routines`]).
    Queries,
    /// Not stated: read as any statement.
    NotStated,
}

/// What `ROLLBACK TO [SAVEPOINT] name` does where the transaction holds no
/// savepoint of that name, changing nothing; in a dialect without the
/// statement, wherever it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingSavepoint {
    /// It raises. PostgreSQL 16: in a transaction block `savepoint "nosuch"
    /// does not exist`, and the transaction is aborted ("current transaction
    /// is aborted, commands ignored until end of transaction block"); outside
    /// one "ROLLBACK TO SAVEPOINT can only be used in transaction blocks",
    /// and the rest of the request does not run. MySQL 8.0: error 1305,
    /// "SAVEPOINT nosuch does not exist", the transaction kept as it was; in
    /// a routine with no handler for it, the routine ends there. Checked on
    /// both, a released savepoint included. A client that sends the next
    /// statement after it (psql without `ON_ERROR_STOP`, `mysql --force`)
    /// goes on, not the server.
    Raises,
    /// The dialect has no such statement: the server rejects it, a savepoint
    /// of that name held or not, and its batch does not run ("Incorrect
    /// syntax near the keyword 'TO'", Msg 156); a procedure that holds it is
    /// not created. Checked on SQL Server 2022.
    Rejected,
    /// Not stated: it raises, or goes on.
    NotStated,
}

/// What `AND CHAIN` does where no transaction is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainOutside {
    /// It raises: "`COMMIT AND CHAIN` when not inside a transaction is an
    /// error" (PostgreSQL 16's "COMMIT"); "`ROLLBACK AND CHAIN` outside of a
    /// transaction block is an error" (its "ROLLBACK"). `END` is
    /// "equivalent to `COMMIT`", and `ABORT` "identical in behavior to"
    /// `ROLLBACK` (its "END" and "ABORT").
    Raises,
    /// Not stated: it raises, or goes on with a transaction begun or with
    /// none.
    NotStated,
}

/// The transaction a trigger's body runs in, and what its ending it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerTransaction {
    /// The firing statement's: the one open at it, else one the statement
    /// begins for itself, commits a level of at its end and rolls back where
    /// it fails. A trigger that returns with none open raises at the firing
    /// statement: "The transaction ended in the trigger. The batch has been
    /// aborted." (T-SQL).
    Statements,
    /// Not stated: read as the transaction open at the firing statement,
    /// with nothing raised where the trigger ends it.
    NotStated,
}

/// What a `SIGNAL` of a warning's SQLSTATE class (`'01'`) does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaisedWarning {
    /// Execution goes on (MySQL).
    GoesOn,
    /// Not stated: read as either going on or raising.
    NotStated,
}

/// What a `BEGIN` or `START TRANSACTION` does inside an open transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedBegin {
    /// Nothing: the transaction goes on (PostgreSQL, Snowflake).
    Ignored,
    /// It counts one more level: a `COMMIT` below the outermost level only
    /// ends that level, and `ROLLBACK` undoes to the outermost start; a
    /// procedure that returns at another level than it was called at raises
    /// at the call (T-SQL `@@TRANCOUNT`, Msg 266).
    Counted,
    /// It commits the open transaction and starts another (MySQL).
    CommitsPending,
    /// Not stated: read as either of the first and the last.
    NotStated,
}

/// What a `RETURN` inside a top-level statement of a script, outside any
/// routine, ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptReturn {
    /// The rest of the batch (T-SQL) or of the script (BigQuery).
    EndsBatch,
    /// The top-level statement holding it.
    EndsStatement,
    /// Not stated: read as either.
    NotStated,
}

/// Which variables the SQL text a dynamic-SQL statement runs can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicSqlVariables {
    /// None of the script's: only values bound to it (BigQuery, PostgreSQL,
    /// Redshift, T-SQL).
    NoneOfTheScripts,
    /// Session variables, not a routine's or a block's own (MySQL).
    SessionOnly,
    /// Not stated: read as every variable in scope where it runs.
    NotStated,
}

/// Which of the changes a body makes to the session, by its own statements
/// or the routines they run, last past the statement that runs it: SQL
/// text, or a routine's body. Ordered from the fewest kept to every one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionChangesKept {
    /// None: the body runs in another session or on another server.
    Apart,
    /// A change of the session's own user (T-SQL `SETUSER`) alone: the
    /// caller's database, settings and execution context hold again.
    End,
    /// The execution context too (`EXECUTE AS`, `REVERT`).
    ContextLasts,
    /// Every one: the body runs in the caller's session.
    Last,
}

impl SessionChangesKept {
    /// Whether a change of the database, schema or search path lasts.
    pub fn keeps_namespace(self) -> bool {
        match self {
            SessionChangesKept::Last => true,
            SessionChangesKept::ContextLasts
            | SessionChangesKept::End
            | SessionChangesKept::Apart => false,
        }
    }

    /// Whether a change of the execution context (`EXECUTE AS`, `REVERT`)
    /// lasts.
    pub fn keeps_context(self) -> bool {
        match self {
            SessionChangesKept::Last | SessionChangesKept::ContextLasts => true,
            SessionChangesKept::End | SessionChangesKept::Apart => false,
        }
    }

    /// Whether a change of the session's own user (`SETUSER`, `SET ROLE`)
    /// lasts.
    pub fn keeps_session_user(self) -> bool {
        match self {
            SessionChangesKept::Last
            | SessionChangesKept::ContextLasts
            | SessionChangesKept::End => true,
            SessionChangesKept::Apart => false,
        }
    }
}

/// What a body a statement runs leaves of the changes it makes to the
/// session, by what runs it. Session variables, objects, routines and
/// transactions are not among these changes: they stay.
///
/// T-SQL: "Changes in database context last only until the end of the
/// `EXECUTE` statement" (EXECUTE). Checked on SQL Server 2022: after `EXEC
/// (…)`, `EXEC (@s)` and `sp_executesql`, the caller's database, `NOCOUNT`,
/// `XACT_ABORT` and isolation level hold again, as after a nested `EXEC`
/// inside the text, and a `#temp` table the text made is gone; a `##global`
/// temporary table, a permanent table, a transaction the text begins or
/// ends (error 266, the batch going on), `sp_set_session_context` and
/// `CONTEXT_INFO` stay. An `EXECUTE AS` or `REVERT` ends with an `EXEC
/// (…)`, and stays after `sp_executesql` and `sp_prepexec`; `sp_setapprole`
/// fails inside either ("Application roles can only be activated at the ad
/// hoc level"). A routine cannot change its caller's database ("a USE
/// database statement is not allowed in a procedure, function or
/// trigger", Msg 154); an `EXECUTE AS` lasts until "the stored procedure
/// or trigger where the command was executed exits" (EXECUTE AS); "If a
/// SET statement runs in a stored procedure or trigger, the value of the
/// SET option gets restored after the stored procedure or trigger returns
/// control" (SET Statements). Checked on SQL Server 2022: a procedure's
/// and a trigger's `EXECUTE AS` and `SET NOCOUNT` end with them, also where
/// SQL text the procedure runs makes them, and a call after text a
/// variable holds or a table supplies leaves the caller's database; a
/// transaction a procedure begins (error 266) and its session context
/// stay. "SETUSER remains in effect until another SETUSER statement is
/// issued or until the current database is changed with the USE
/// statement" (SETUSER): checked, it stays after a procedure, a trigger,
/// `EXEC (…)` and `sp_executesql` that run it. PostgreSQL: a `search_path`
/// its `EXECUTE` sets holds after it (checked on PostgreSQL 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSession {
    /// SQL text a statement runs itself: T-SQL `EXEC (…)`, `EXECUTE
    /// IMMEDIATE`, PostgreSQL's `EXECUTE`.
    pub statement_text: SessionChangesKept,
    /// SQL text a routine runs from its argument in the caller's session:
    /// T-SQL `sp_executesql`, `sp_prepexec`.
    pub routine_text: SessionChangesKept,
    /// A routine's own body, run by a call or by a trigger's firing.
    pub routine_body: SessionChangesKept,
}

impl RunSession {
    /// Every change lasts, whatever runs the body.
    pub const LASTS: Self = Self {
        statement_text: SessionChangesKept::Last,
        routine_text: SessionChangesKept::Last,
        routine_body: SessionChangesKept::Last,
    };
}

/// What a routine's signature keeps of a parameter type's modifiers
/// ([`Dialect::signature_type_modifiers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureTypeModifiers {
    /// Discarded: types that differ only in them are one.
    Discarded,
    /// Not stated: types that differ only in them may or may not be one
    /// (Snowflake's `VECTOR(INT, 3)` and `VECTOR(FLOAT, 3)` are two).
    NotStated,
}

/// Which of a routine's parameters tell it from another routine of its
/// name ([`Dialect::routine_signature`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutineSignature {
    /// The types of the parameters a call passes a value in: each but an
    /// `OUT` one's.
    InputTypes,
    /// The type of every parameter, an `OUT` one's included.
    EveryType,
    /// None: a routine is named by its name alone.
    NameOnly,
}

impl RoutineSignature {
    /// Whether two routines may have one name, a call's arguments telling
    /// which it runs.
    pub fn has_overloads(self) -> bool {
        match self {
            RoutineSignature::InputTypes | RoutineSignature::EveryType => true,
            RoutineSignature::NameOnly => false,
        }
    }
}

/// Which procedure a `DROP PROCEDURE` names whose argument list writes no
/// mode ([`Dialect::unmarked_procedure_drop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmarkedProcedureDrop {
    /// The one of that signature ([`Dialect::routine_signature`]).
    Signature,
    /// The one of that signature, or the one those are the types of every
    /// argument of, an `OUT` one's included.
    SignatureOrEveryType,
}

/// Which operands of `AND` and `OR`, and which bounds of `BETWEEN`, an
/// expression evaluates ([`Dialect::operand_evaluation`]). A later operand
/// may not be evaluated in every reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandEvaluation {
    /// The vendor states that any of them may not be evaluated, the first
    /// included.
    AnyMaySkip,
    /// Not stated: any of them may not be evaluated.
    NotStated,
}

/// How a routine's parameter of one mode takes a call's argument
/// ([`Dialect::parameter_binding`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParameterBinding {
    /// Its place among the arguments of a call statement (`CALL`, `EXEC`).
    pub statement_place: ArgumentPlace,
    /// Its place among the arguments of a function call.
    pub function_place: ArgumentPlace,
    /// What it holds where the routine's body begins.
    pub entry: EntryValue,
}

impl ParameterBinding {
    /// An `IN` parameter: a place in every call, and the argument's value.
    pub const IN: Self = ParameterBinding {
        statement_place: ArgumentPlace::Taken,
        function_place: ArgumentPlace::Taken,
        entry: EntryValue::Argument,
    };
    /// A mode the vendor does not state.
    pub const NOT_STATED: Self = ParameterBinding {
        statement_place: ArgumentPlace::NotStated,
        function_place: ArgumentPlace::NotStated,
        entry: EntryValue::NotStated,
    };

    /// Its place among the arguments of a call, a statement where
    /// `statement`.
    pub fn place(self, statement: bool) -> ArgumentPlace {
        match statement {
            true => self.statement_place,
            false => self.function_place,
        }
    }
}

/// Whether a parameter takes a place among the arguments a call writes to
/// no name ([`ParameterBinding`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentPlace {
    /// It takes one.
    Taken,
    /// It takes one and each after it: the arguments from its place on are
    /// gathered into its value (PostgreSQL's `VARIADIC`).
    Rest,
    /// It takes none: no argument is written for it.
    NotTaken,
    /// Not stated: the arguments at its place and after it may be bound to
    /// it or to a later parameter.
    NotStated,
}

/// What a parameter holds where its routine's body begins
/// ([`ParameterBinding::entry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryValue {
    /// The value of the argument bound to it.
    Argument,
    /// Something else: NULL, or the arguments gathered.
    Other,
    /// Not stated.
    NotStated,
}

/// What a procedure that runs with its owner's rights may change of its
/// caller's session ([`ScriptFlow::owners_rights_session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnersRightsSession {
    /// None of it, nor may any procedure it calls: "Owner's rights stored
    /// procedures are not permitted to change session state"; one "Cannot
    /// view, set, or unset the caller's session variables"; "Any stored
    /// procedure called directly or indirectly from an owner's rights stored
    /// procedure" behaves as one (Snowflake's "Understanding caller's rights
    /// and owner's rights stored procedures"). Its objects stay. Databricks
    /// refuses a `USE` in a `SQL SECURITY DEFINER` procedure
    /// (`USE_CATALOG_SCHEMA_IN_DEFINER_STORED_PROCEDURE_NOT_SUPPORTED`), which
    /// finds none of its caller's session variables; checked on a SQL
    /// warehouse, as is that an `INVOKER` one it calls runs in its session.
    Unchanged,
    /// Not stated: read as changing it as a caller's rights one does, or
    /// not.
    NotStated,
}

/// Whose rights a procedure runs with where its `CREATE` names none
/// ([`ScriptFlow::unstated_rights`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnstatedRights {
    /// Its owner's: Snowflake ("If `EXECUTE AS ...` isn't specified, the
    /// procedure runs as an owner's rights stored procedure").
    Owners,
    /// Not stated. Databricks creates no such procedure
    /// (`MISSING_CLAUSES_FOR_OPERATION`: "Missing required clause(s) SQL
    /// SECURITY"): what a call of its name runs is not known.
    NotStated,
}

/// Whether SQL text a statement runs may change the database with a `USE`
/// ([`ScriptFlow::text_use`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextUse {
    /// A `USE` in it runs.
    Runs,
    /// The server refuses the text: its run fails and changes nothing.
    /// MySQL runs SQL text only as a prepared statement, and "SQL Syntax
    /// Permitted in Prepared Statements" lists no `USE` ("Other statements
    /// are not supported").
    Refused,
}

/// How control and changes move through a dialect's scripts where engines
/// differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptFlow {
    /// What a block's exception handler finds of the block's changes.
    pub exception_block: ExceptionBlockChanges,
    /// When a `FOR` loop's query runs.
    pub loop_query: LoopQueryRuns,
    /// What a statement that creates, changes or removes an object does to
    /// an open transaction.
    pub definition_in_transaction: InTransaction,
    /// What `TRUNCATE` does to it.
    pub truncate_in_transaction: InTransaction,
    /// What `GRANT`, `REVOKE` and `DENY` do to it.
    pub access_in_transaction: InTransaction,
    /// What creating or dropping a temporary table does to it.
    pub temporary_in_transaction: InTransaction,
    /// How a routine's body takes part in its caller's transaction.
    pub routine_transactions: RoutineTransactions,
    /// What a routine ending by a raise leaves of its transaction.
    pub raised_end: RaisedEnd,
    /// What a `SIGNAL` of a warning's class does.
    pub raised_warning: RaisedWarning,
    /// What a `BEGIN` inside an open transaction does.
    pub nested_begin: NestedBegin,
    /// What a `RETURN` inside a top-level statement ends.
    pub script_return: ScriptReturn,
    /// Which variables dynamic SQL reads.
    pub dynamic_sql_variables: DynamicSqlVariables,
    /// What an error does to the transaction open where it is raised.
    pub error_in_transaction: ErrorInTransaction,
    /// What ending a transaction does in a body run below another
    /// statement than `CALL` or `DO`.
    pub end_below_call: EndBelowCall,
    /// Which routines cannot end a transaction for their options.
    pub atomic_routines: AtomicRoutines,
    /// The transaction a trigger's body runs in.
    pub trigger_transaction: TriggerTransaction,
    /// What a rollback does to the session's settings and variables.
    pub session_rollback: SessionRollback,
    /// What a trigger's name is unique within.
    pub trigger_names: TriggerNames,
    /// Where the bodies a schedule runs run.
    pub scheduled_bodies: ScheduledBodies,
    /// What `AND CHAIN` does where no transaction is open.
    pub chain_outside: ChainOutside,
    /// What a rollback to a savepoint the transaction does not hold does,
    /// and whether the dialect has the statement.
    pub missing_savepoint: MissingSavepoint,
    /// Whether SQL text a statement runs may change the database with a
    /// `USE`.
    pub text_use: TextUse,
    /// What a body a statement runs leaves of its changes to the session.
    pub run_session: RunSession,
    /// What an owner's rights procedure may change of its caller's session.
    pub owners_rights_session: OwnersRightsSession,
    /// Whose rights a procedure runs with where its `CREATE` names none.
    pub unstated_rights: UnstatedRights,
}

impl ScriptFlow {
    /// Nothing stated.
    pub const NOT_STATED: Self = Self {
        exception_block: ExceptionBlockChanges::NotStated,
        loop_query: LoopQueryRuns::NotStated,
        definition_in_transaction: InTransaction::NotStated,
        truncate_in_transaction: InTransaction::NotStated,
        access_in_transaction: InTransaction::NotStated,
        temporary_in_transaction: InTransaction::NotStated,
        routine_transactions: RoutineTransactions::NotStated,
        raised_end: RaisedEnd::NotStated,
        raised_warning: RaisedWarning::NotStated,
        nested_begin: NestedBegin::NotStated,
        script_return: ScriptReturn::NotStated,
        dynamic_sql_variables: DynamicSqlVariables::NotStated,
        error_in_transaction: ErrorInTransaction::NotStated,
        end_below_call: EndBelowCall::NotStated,
        atomic_routines: AtomicRoutines::NotStated,
        trigger_transaction: TriggerTransaction::NotStated,
        session_rollback: SessionRollback::NotStated,
        trigger_names: TriggerNames::NotStated,
        scheduled_bodies: ScheduledBodies::NOT_STATED,
        chain_outside: ChainOutside::NotStated,
        missing_savepoint: MissingSavepoint::NotStated,
        // Read as written.
        text_use: TextUse::Runs,
        // Read as the caller's own changes are.
        run_session: RunSession::LASTS,
        owners_rights_session: OwnersRightsSession::NotStated,
        unstated_rights: UnstatedRights::NotStated,
    };
}

/// How a `FORMAT` placeholder writes its argument ([`Dialect::format_writes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatWrites {
    /// As its text is.
    Text,
    /// As a quoted identifier.
    QuotedName,
    /// As a literal of its type, a text quoted and escaped.
    QuotedLiteral,
    /// As a number: it takes no other argument.
    Number,
}

/// A piece of SQL a function of the server's own writes out of its catalog,
/// each name and string in it quoted where it has to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WrittenClause {
    /// The name of a type or of an object, or the types a routine takes or
    /// gives.
    Name,
    /// An expression: a default, a check, a column of an index.
    Expression,
    /// A constraint, as `ADD CONSTRAINT c` takes it.
    Constraint,
    /// The query of a view.
    Query,
    /// The statement that creates an index.
    Index,
    /// The statement that creates a trigger.
    Trigger,
    /// The statement that creates a function.
    Function,
    /// How a table is partitioned: `RANGE (a)`.
    PartitionKey,
}

/// Trait defining dialect-specific SQL behavior.
///
/// Each SQL dialect (Snowflake, PostgreSQL, MySQL, etc.) has different:
/// - Reserved keywords
/// - Available functions
/// - Supported operators
/// - Identifier quoting rules
/// - Type systems
/// - Statement types
///
/// This trait encapsulates those differences to enable multi-dialect support
/// without code duplication.
pub trait Dialect: Send + Sync + std::fmt::Debug {
    /// Name of the dialect (e.g., "snowflake", "postgresql")
    fn name(&self) -> &'static str;

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    /// The class the dialect's published keyword list gives `word`, compared
    /// without case: whether it is an identifier, a table's alias, a select
    /// item's label. `None` where the list does not hold the word, and for a
    /// dialect that publishes no list (the default), whose keyword methods
    /// then answer.
    fn keyword_class(&self, _word: &str) -> Option<KeywordClass> {
        None
    }

    /// Check if a word is a reserved keyword in this dialect.
    ///
    /// Reserved keywords cannot be used as unquoted identifiers.
    fn is_reserved_keyword(&self, word: &str) -> bool;

    /// Check if a word is a keyword (reserved or unreserved).
    fn is_keyword(&self, word: &str) -> bool;

    /// Whether a keyword token can be used as an unquoted identifier in this dialect.
    ///
    /// Default behavior follows the common SQL rule: non-reserved keywords may
    /// be used as unquoted identifiers, while reserved keywords may not.
    /// Dialects with stricter or more permissive behavior can override.
    fn keyword_can_be_unquoted_identifier(&self, word: &str) -> bool {
        !self.is_reserved_keyword(word)
    }

    /// Whether a keyword token can be used as an unquoted table alias.
    ///
    /// Most dialects follow identifier eligibility, but some dialects have a
    /// smaller alias-restricted subset.
    fn keyword_can_be_unquoted_alias(&self, word: &str) -> bool {
        self.keyword_can_be_unquoted_identifier(word)
    }

    /// Whether a keyword can name a select-list column without `AS` before it
    /// (`SELECT MAX(id) end FROM t`).
    ///
    /// Default: where the keyword can be an unquoted identifier. A dialect that
    /// accepts reserved words as bare column labels says which words still
    /// need `AS`.
    fn keyword_can_be_bare_column_label(&self, word: &str) -> bool {
        self.keyword_can_be_unquoted_identifier(word)
    }

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    /// Character used to quote identifiers (e.g., '"' for Snowflake/PostgreSQL, '`' for MySQL)
    fn identifier_quote_char(&self) -> char;

    /// Maximum length of an identifier (None = unlimited)
    fn max_identifier_length(&self) -> Option<usize>;

    /// Whether identifiers are case-sensitive when unquoted
    fn unquoted_identifiers_case_sensitive(&self) -> bool;

    /// Extra non-alphanumeric characters allowed in unquoted identifiers (beyond `_`).
    ///
    /// Snowflake and T-SQL allow `$` and `#`; PostgreSQL, Redshift and MySQL
    /// allow `$` only, as `#` is an operator or a comment there.
    fn extra_identifier_chars(&self) -> &'static [char] {
        &[] // Conservative default: only alphanumeric + underscore
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    /// Character used to quote string literals (typically '\'')
    fn string_quote_char(&self) -> char;

    /// Whether this dialect supports double-quoted strings (Snowflake: yes, PostgreSQL: no)
    fn supports_double_quoted_strings(&self) -> bool;

    /// Whether string literals support escape sequences like \n, \t
    fn supports_string_escapes(&self) -> bool;

    /// Whether backslash escapes are active inside regular single-quoted strings.
    /// Snowflake: true (always active), MySQL: true (default NO_BACKSLASH_ESCAPES=OFF),
    /// PostgreSQL: false (only E'...' strings have backslash escapes)
    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        false
    }

    /// Whether `R'…'` and `R"…"`, the prefix in either case, are raw strings
    /// that end at their first closing quote: no backslash escapes and no
    /// doubled quote inside (Databricks, as Spark's lexer reads them, where
    /// `r'\'` is a string of one backslash). Where false, `R` is a word.
    fn reads_raw_strings_to_first_quote(&self) -> bool {
        false
    }

    /// Whether three quotes in a row, `'''` or `"""` where `"…"` is a
    /// string, open a string that ends at the next three unescaped quotes of
    /// the same kind, newlines and lone quotes inside it as written
    /// (BigQuery).
    fn supports_triple_quoted_strings(&self) -> bool {
        false
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    /// Whether line comments (-- ...) are supported
    fn supports_line_comments(&self) -> bool {
        true // All modern dialects support this
    }

    /// Whether block comments (/* ... */) are supported
    fn supports_block_comments(&self) -> bool {
        true // All modern dialects support this
    }

    /// Whether nested block comments are supported
    fn supports_nested_block_comments(&self) -> bool {
        false // Most dialects don't support this
    }

    /// Whether `--` line comments require a trailing space/whitespace.
    /// MySQL: true (`--<space>` is required; bare `--` is NOT a comment).
    /// Snowflake/PostgreSQL: false (-- starts a comment regardless).
    fn requires_space_after_double_dash(&self) -> bool {
        false
    }

    /// Whether a `--` comment whose line ends in a backslash runs on past the
    /// line end: Databricks (Spark) reads `-- note \` and the line after as
    /// one comment. Only a backslash followed by a line feed continues it.
    fn dash_comment_continues_after_backslash(&self) -> bool {
        false
    }

    /// Whether ``word.`path` `` may name the files at `path` read in the
    /// data source `word`, not a table. Databricks (Spark) reads
    /// ``delta.`s3://lake/orders` `` so: it looks `word` up as a data
    /// source by short name or class name, and which resolve depends on the
    /// cluster, so any `word` may.
    fn reads_files_at_data_source_paths(&self) -> bool {
        false
    }

    /// Whether `/*!...*/` (and MariaDB `/*M!...*/`) comments hold SQL the
    /// server runs: their markers are trivia and the text between is lexed
    /// as SQL. MySQL: true. Elsewhere every `/* */` is a plain comment.
    fn supports_version_comments(&self) -> bool {
        false
    }

    /// Whether `//` starts a line comment. Snowflake: true. Elsewhere `//`
    /// is two `/` tokens, and `//*` begins a block comment after a `/`.
    fn slash_slash_is_line_comment(&self) -> bool {
        false
    }

    /// Whether it is unknown if the dialect's block comments nest. A block
    /// comment that holds a `/*` is then not read as either: it is lexed as
    /// unreadable text, which strict analysis refuses.
    fn block_comment_nesting_unknown(&self) -> bool {
        false
    }

    // ========================================================================
    // Client Driver Syntax
    // ========================================================================

    /// Whether this dialect's client driver performs `&var` / `&{var}`
    /// variable substitution on SQL text before the server parses it
    /// (Snowflake's SnowSQL CLI). Gates the pre-parse substitution pass.
    /// Other clients use different sigils (psql `:var`, sqlcmd `$(var)`)
    /// and are intentionally out of scope here.
    fn supports_snowsql_substitution(&self) -> bool {
        false
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    /// Whether MERGE statements are supported
    fn supports_merge(&self) -> bool;

    /// Whether CTEs (WITH clause) are supported
    fn supports_cte(&self) -> bool;

    /// Whether LATERAL joins are supported
    fn supports_lateral(&self) -> bool;

    /// Whether window functions are supported
    fn supports_window_functions(&self) -> bool;

    /// Whether named WINDOW clauses are supported in SELECT.
    ///
    /// Example: `SELECT ... WINDOW w AS (PARTITION BY ...)`
    fn supports_named_window_clause(&self) -> bool {
        false
    }

    /// Whether QUALIFY clause is supported (Snowflake-specific)
    fn supports_qualify(&self) -> bool;

    /// Whether SAMPLE/TABLESAMPLE clause is supported (row sampling)
    fn supports_sample(&self) -> bool;

    /// Whether time travel (AT/BEFORE) is supported (Snowflake-specific)
    fn supports_time_travel(&self) -> bool;

    /// Whether PIVOT clause is supported
    fn supports_pivot(&self) -> bool;

    /// Whether UNPIVOT clause is supported
    fn supports_unpivot(&self) -> bool;

    /// Whether FLATTEN table function is supported (semi-structured data)
    fn supports_flatten(&self) -> bool;

    /// Whether VALUES can be used as a table source
    fn supports_values_as_table(&self) -> bool;

    /// Whether the given identifier should be treated as a table-valued function
    /// when appearing in FROM clause followed by `(`.
    /// Examples: UNNEST (BigQuery), GENERATE_SERIES (PostgreSQL)
    fn is_table_valued_function(&self, name: &str) -> bool;

    /// The arguments of a call of `function` that are not values: each
    /// one's position and what is written there (T-SQL's `CONVERT(INT, x)`,
    /// `DATEADD(day, 1, d)`). Empty where every argument is a value.
    fn non_value_arguments(&self, _function: &str) -> &'static [NonValueArgument] {
        &[]
    }

    /// Whether the argument at `position` of the table function `function`
    /// names a table or a stage whose rows it reads, written with no
    /// `TABLE` keyword (Snowflake `ERROR_TABLE(t)`, `DIRECTORY(@stage)`).
    fn names_read_relation(&self, _function: &str, _position: usize) -> bool {
        false
    }

    /// The arguments a keyword introduces in a call of `function`, in this
    /// dialect: each keyword and what follows it (`OVERLAY(s PLACING r FROM
    /// a)`, MySQL's `CONVERT(s USING utf8mb4)`). Empty where commas
    /// separate every argument.
    fn introduced_arguments(&self, _function: &str) -> &'static [IntroducedArgument] {
        &[]
    }

    /// Whether `INTERVAL` takes MySQL's compound units (`HOUR_MINUTE`,
    /// `DAY_SECOND`, …): `INTERVAL '1:30' HOUR_MINUTE`.
    fn compound_interval_units(&self) -> bool {
        false
    }

    /// Whether a SELECT may write MySQL's select options before its list
    /// (`HIGH_PRIORITY`, `STRAIGHT_JOIN`, `SQL_CALC_FOUND_ROWS`, …).
    fn select_options(&self) -> bool {
        false
    }

    /// Whether a `/*+ … */` comment right after `SELECT` gives the query's
    /// optimizer hints (MySQL, Databricks).
    fn reads_optimizer_hints(&self) -> bool {
        false
    }

    /// Whether a script may hold the client's `DELIMITER x` command, which
    /// makes `x` the statement terminator until the next one.
    fn client_delimiter_command(&self) -> bool {
        false
    }

    /// Whether a name of four or more parts names a server first, then a
    /// database, a schema and the object (T-SQL's linked servers). Where
    /// not, the parts before the last two are the database's path
    /// (BigQuery: `project.region-us.INFORMATION_SCHEMA.JOBS`).
    fn four_part_names_name_a_server(&self) -> bool {
        true
    }

    /// Whether a script may hold psql's commands that send the query
    /// written before them (`\g`, `\gexec`), read as its terminator.
    fn psql_meta_commands(&self) -> bool {
        false
    }

    /// Whether string literals written one after another are one string,
    /// their values joined (MySQL `'a' 'b'`, Databricks `"a" "b"`); where
    /// not, the second may be the first's alias (T-SQL). PostgreSQL joins
    /// them where a line break stands between, and reads no others.
    fn adjacent_string_literals_join(&self) -> bool {
        false
    }

    /// The date or time part `word` names in this dialect, as a call's
    /// unit argument or EXTRACT's field writes it: its name or plural
    /// ([`crate::ast::DatePart::from_name`]), or one of the dialect's
    /// abbreviations.
    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        crate::ast::DatePart::from_name(word)
    }

    /// Whether EXCEPT can be used as a star modifier: `SELECT * EXCEPT (col1, col2)`
    /// BigQuery uses EXCEPT; Snowflake/DuckDB use EXCLUDE.
    fn except_is_star_modifier(&self) -> bool;

    /// Whether the dialect supports a projection-level trailing `EXCLUDE (cols)`
    /// clause on the SELECT list, e.g. Redshift `SELECT *, x EXCLUDE (a, b)`.
    /// Distinct from [`Self::except_is_star_modifier`], which gates EXCEPT/EXCLUDE
    /// glued to a single `*`; this gates the clause that trails the whole list.
    /// It is ambiguous with a bare column alias (`SELECT x exclude`), so it must
    /// be dialect-gated rather than parsed permissively.
    fn supports_projection_exclude(&self) -> bool;

    /// Whether DECLARE must be followed by BEGIN...END to form a scripting block.
    /// Snowflake: true  — DECLARE...BEGIN...END is required.
    /// BigQuery:  false — DECLARE, SET, IF, etc. are independent top-level statements.
    fn scripting_requires_begin(&self) -> bool;

    /// Whether the first statement of a batch may call a procedure by its
    /// name alone, with no `EXEC` (T-SQL: "You don't have to specify the
    /// EXECUTE keyword when executing modules if the statement is the first
    /// one in a batch").
    fn calls_procedure_by_name_at_batch_start(&self) -> bool {
        false
    }

    /// Whether a top-level DECLARE keyword starts a multi-statement scripting block
    /// (DECLARE...BEGIN...END).
    /// Snowflake/MySQL: true  — DECLARE opens a block that must end with BEGIN...END.
    /// PostgreSQL/Redshift: false — a top-level DECLARE is the SQL cursor
    /// command; a PL/pgSQL body's DECLARE … BEGIN block is read with the body.
    /// BigQuery/Databricks: false — DECLARE is a standalone statement.
    /// MSSQL: false — DECLARE is standalone; BEGIN...END blocks are separate constructs.
    /// Defaults to `scripting_requires_begin()` which is correct for most dialects.
    fn declare_starts_block(&self) -> bool {
        self.scripting_requires_begin()
    }

    /// Whether `CREATE <class> <name> ( … )` makes an instance of a class,
    /// and `DROP <class> <name>` drops one.
    fn has_class_instances(&self) -> bool {
        false
    }

    /// Whether a `DECLARE` inside a block's body opens the declarations of a
    /// block nested there (`DECLARE a INT; b INT; BEGIN … END`), as at the
    /// start of a body, and is no statement of its own.
    fn declare_in_body_starts_block(&self) -> bool {
        false
    }

    /// Whether `DECLARE [OR REPLACE]` may be followed by the keyword
    /// `VARIABLE` (or `VAR`) before the variable's name (Databricks: `DECLARE
    /// VARIABLE x INT`). Where false, `VARIABLE` after `DECLARE` is a name.
    fn declare_has_variable_keyword(&self) -> bool {
        false
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    /// Whether the || operator is string concatenation (true) or logical OR (false)
    fn pipe_pipe_is_concat(&self) -> bool;

    /// Whether the dialect supports the -> and ->> operators (JSON access)
    fn supports_json_operators(&self) -> bool;

    /// Whether `~~`, `~~*`, `!~~` and `!~~*` are LIKE, ILIKE, NOT LIKE and
    /// NOT ILIKE.
    fn supports_tilde_like_operators(&self) -> bool {
        false
    }

    /// Whether `column(+)` in a WHERE marks its table as the inner table
    /// of an outer join.
    fn supports_outer_join_marker(&self) -> bool {
        false
    }

    /// Whether `FROM SEMANTIC_VIEW( … )` queries a semantic view.
    fn supports_semantic_view(&self) -> bool {
        false
    }

    /// The statements a `CREATE SCHEMA` takes as its elements.
    fn schema_elements(&self) -> SchemaElements {
        SchemaElements::None
    }

    /// Whether the grammar drops the parentheses around a key of `GROUP BY`
    /// or `ORDER BY`: `(1)` is a position, as `1` is, and a `GROUP BY` list
    /// `(a, b)` is each of its elements, read as one written alone is.
    fn drops_key_parentheses(&self) -> bool {
        false
    }

    /// Whether `GROUP BY ALL <columns>` keeps every group, those no row of
    /// the WHERE reaches included; elsewhere `ALL` is the default.
    fn group_by_all_keeps_every_group(&self) -> bool {
        false
    }

    /// Whether `CONTAINS ( … )` and `FREETEXT ( … )` in an expression are
    /// full-text search predicates (SQL Server).
    fn supports_full_text_predicates(&self) -> bool {
        false
    }

    /// Whether a `TABLESAMPLE` that writes no method samples by `SYSTEM`,
    /// the dialect's only method.
    fn samples_by_system_by_default(&self) -> bool {
        false
    }

    /// Whether the dialect supports the => operator (named arguments)
    fn supports_named_args_operator(&self) -> bool;

    /// Whether the dialect supports the :: type cast operator (PostgreSQL style)
    fn supports_type_cast_operator(&self) -> bool;

    /// Whether `[]`, `[n]` or `ARRAY` after a type makes it an array
    /// (PostgreSQL). Elsewhere `[n]` after a cast is a subscript.
    fn types_take_array_bounds(&self) -> bool {
        false
    }

    /// Whether `type::Method(args)` after a name calls a static method of
    /// that type (T-SQL `geography::Point(1, 2, 4326)`), and `::fn(args)` in
    /// a FROM list is the older spelling of a system table function
    /// (`FROM ::fn_helpcollations()`).
    fn static_method_calls(&self) -> bool {
        false
    }

    /// Whether a two-character comparison operator may be written with
    /// whitespace or comments between its characters (`> =`, `! <`,
    /// `< /* … */ >`), which SQL Server's tokenizer reads as one operator.
    fn spaced_comparison_operators(&self) -> bool {
        false
    }

    /// Whether a subscript may be a slice, `a[lower:upper]` with either
    /// bound optional (PostgreSQL arrays). Where it may, a `:` after an
    /// operand is a slice's, never a field lookup.
    fn subscripts_take_slices(&self) -> bool {
        false
    }

    /// The data types the dialect writes with their parameters in angle
    /// brackets (BigQuery `ARRAY<INT64>`, Databricks `MAP<STRING, INT>`),
    /// in upper case. A `<` after any other type is a comparison.
    fn angle_bracket_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether `name`, as written, names one of
    /// [`Self::angle_bracket_types`].
    fn takes_angle_brackets(&self, name: &str) -> bool {
        self.angle_bracket_types()
            .iter()
            .any(|ty| ty.eq_ignore_ascii_case(name))
    }

    /// The types of [`Self::angle_bracket_types`] whose name and angle
    /// brackets also make a value (BigQuery `STRUCT<a INT64>(1)`,
    /// `ARRAY<INT64>[1, 2]`), in upper case. In an expression, a `<` after
    /// any other word compares.
    fn angle_bracket_constructors(&self) -> &'static [&'static str] {
        &[]
    }

    /// The data types whose parentheses hold other types (Snowflake
    /// `ARRAY(NUMBER)`, `OBJECT(city VARCHAR)`, `MAP(VARCHAR, NUMBER)`,
    /// `VECTOR(FLOAT, 256)`), in upper case: each item a type, its key's
    /// name before it and `NOT NULL` after it where written, or a number.
    fn structured_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether the relation `name` of `schema` and `database`, where the
    /// reference or its session gives them, is the system's own, which a list
    /// of a database's tables does not hold (`INFORMATION_SCHEMA.TABLES`,
    /// `sys.objects`, `pg_class`).
    fn is_system_relation(&self, database: Option<&str>, schema: Option<&str>, name: &str) -> bool {
        let _ = (database, name);
        is_one_of(schema, &["INFORMATION_SCHEMA"])
    }

    /// The schema of the system's own relation `name`, in any case, where a
    /// name written with no schema is that relation before any other of the
    /// name (`pg_class`).
    fn schema_of_system_relation(&self, _name: &str) -> Option<&'static str> {
        None
    }

    /// Whether a name of a relation of the system's is that relation in the
    /// schema `schema` too, where no other can have it.
    fn default_schema_holds_system_names(&self, _schema: &str) -> bool {
        false
    }

    /// Whether a type's parentheses may hold simple constants and names as
    /// its modifiers, as many as written (PostgreSQL `geometry(Point,
    /// 4326)`), where they are no precision and scale.
    fn type_modifiers_take_names(&self) -> bool {
        false
    }

    /// The data types whose parentheses name the schema collection that
    /// types them, after `CONTENT` or `DOCUMENT` where written (T-SQL
    /// `xml(CONTENT dbo.schemas)`), in upper case.
    fn schema_collection_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// The data types a collation follows where written (Databricks
    /// `STRING COLLATE UTF8_BINARY`), in upper case.
    fn collated_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether `GLOBAL TEMPORARY` makes a view every session sees
    /// (Databricks' `global_temp` schema); elsewhere `GLOBAL` is accepted
    /// and changes nothing (PostgreSQL, Snowflake).
    fn global_temporary_is_shared(&self) -> bool {
        false
    }

    /// Whether `ANY`, `SOME` and `ALL` after a comparison operator take an
    /// array as well as a query (PostgreSQL `id = ANY (ids)`).
    fn compares_array_elements(&self) -> bool {
        false
    }

    /// Whether `CREATE TABLE` takes the table's query without an `AS` before
    /// it (MySQL `CREATE TABLE t (id INT) SELECT …`). Elsewhere a query there
    /// is the next statement.
    fn takes_table_query_without_as(&self) -> bool {
        false
    }

    /// Whether a view may be defined by YAML between two `$$`, each written
    /// alone (Databricks `ALTER VIEW v AS $$ … $$`).
    fn takes_yaml_view_definition(&self) -> bool {
        false
    }

    /// Whether the dialect supports DISTINCT ON (expr_list) syntax (PostgreSQL)
    fn supports_distinct_on(&self) -> bool;

    /// Whether the dialect supports RETURNING clause (PostgreSQL)
    fn supports_returning(&self) -> bool;

    /// Whether the dialect supports FOR UPDATE clause
    /// Snowflake: Only for hybrid tables
    /// PostgreSQL/Oracle: Standard feature
    fn supports_for_update(&self) -> bool;

    /// Whether the dialect supports FOR UPDATE NOWAIT
    fn supports_for_update_nowait(&self) -> bool;

    /// Whether the dialect supports FOR UPDATE WAIT n
    /// Snowflake and Oracle support this; PostgreSQL and MySQL do not
    fn supports_for_update_wait(&self) -> bool;

    // ========================================================================
    // Clause Boundary Rules
    // ========================================================================

    /// Whether a keyword acts as a clause boundary in this dialect.
    ///
    /// Clause boundary keywords terminate alias parsing and FROM clause scanning.
    /// This method handles dialect-specific keywords that are NOT universal boundaries:
    ///
    /// - `RETURNING`: clause boundary in PostgreSQL (terminates SELECT in INSERT...SELECT),
    ///   but a valid identifier/alias in Snowflake.
    /// - Future: BigQuery may need `QUALIFY` gated differently, etc.
    ///
    /// Universal clause boundaries (WHERE, GROUP, ORDER, LIMIT, JOIN keywords, etc.)
    /// are handled by the static `is_clause_keyword_lexeme` / `is_table_clause_keyword`
    /// functions and do NOT need to appear here.
    fn is_clause_boundary_keyword(&self, _word: &str) -> bool {
        false
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    /// Whether `#` starts a line comment (MySQL) or is an operator (Snowflake/PostgreSQL).
    fn hash_is_line_comment(&self) -> bool {
        false // Only MySQL treats # as a comment delimiter
    }

    /// Whether the dialect supports E'...' escape string literals (PostgreSQL).
    fn supports_escape_string_literals(&self) -> bool {
        false
    }

    /// Whether the dialect supports $$...$$ or $tag$...$tag$ dollar-quoted strings (PostgreSQL).
    fn supports_dollar_quoted_strings(&self) -> bool {
        false
    }

    /// Whether `$$…$$` is a string the lexer gives as words between two `$$`
    /// delimiters (`$$abc$$`, `$$ a b$$`; Snowflake). Where false, a word
    /// starting with `$$` is a name.
    fn dollar_strings_written_as_words(&self) -> bool {
        false
    }

    /// Whether a table reference in `FROM` may be written `STREAM table` or
    /// `STREAM ( table )`, a streaming read of that table (Databricks).
    /// Where false, `STREAM` is a name.
    fn stream_reads_a_table(&self) -> bool {
        false
    }

    /// Whether `DATABASE` in `CREATE`, `ALTER` and `DROP DATABASE` is
    /// another word for `SCHEMA`, the statement read as the schema
    /// statement it names (Databricks).
    fn database_is_schema(&self) -> bool {
        false
    }

    /// Whether a `SHOW` statement's pattern may be written without `LIKE`,
    /// as a string after the class listed (`SHOW USERS 'a*'`, Databricks).
    /// Where false, a string there is part of the object phrase (MySQL's
    /// `SHOW GRANTS FOR 'u'@'h'`).
    fn show_pattern_may_omit_like(&self) -> bool {
        false
    }

    /// Whether a select item's alias may be a string literal, after `AS`
    /// or bare (`SELECT c AS 'x'`, `SELECT c 'x'`; T-SQL, MySQL). A string
    /// after a string literal or a type name is never such an alias.
    fn string_column_alias(&self) -> bool {
        false
    }

    /// What `$<digits>` is: a column by position unless the dialect says
    /// otherwise.
    fn dollar_number(&self) -> DollarNumber {
        DollarNumber::PositionalColumn
    }

    /// Whether `$name` in an expression references a session variable
    /// (Snowflake's `SET v = …; SELECT $v`). Where false, such a word is a
    /// name.
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    /// Whether a column may hold fields a dotted name reads or writes
    /// (`address.city`). Where none does, the name before a column's is its
    /// table's.
    fn columns_hold_fields(&self) -> bool {
        true
    }

    /// Whether a FROM item's name, used as a value where no column has that
    /// name, is the item's whole row: `to_jsonb(c)` over `customers c`.
    fn relation_name_is_its_row(&self) -> bool {
        false
    }

    /// Whether a variable a query of no row would assign (`SELECT @v = c FROM
    /// t`, `SELECT c INTO @v FROM t`) keeps the value it held.
    fn no_row_keeps_variable(&self) -> bool {
        false
    }

    /// Whether a variable may hold the rows of the query assigned to it.
    fn variable_holds_rows(&self) -> bool {
        false
    }

    /// What `&&` is: array overlap unless the dialect says otherwise.
    fn double_ampersand(&self) -> DoubleAmpersand {
        DoubleAmpersand::ArrayOverlap
    }

    /// What `^` is: bitwise exclusive OR unless the dialect says otherwise.
    fn caret(&self) -> CaretOperator {
        CaretOperator::BitwiseXor
    }

    /// Whether `@`, `^@`, `|/` and `?` followed by `|` or `&` are
    /// PostgreSQL's operators: `@@`, `@?`, a bare `@`, `^@`, `|/`, `?|` and
    /// `?&`. Where false, the default, a bare `@` is left unread (a
    /// Snowflake stage reference reads it) and a `?` is a placeholder
    /// whatever follows it.
    fn supports_postgres_operator_symbols(&self) -> bool {
        false
    }

    /// Whether the operators `left` and `right`, written against each other,
    /// read as something else than the two of them: a comment, or where
    /// operators are PostgreSQL's one longer operator (`@-`).
    fn operators_read_as_one(&self, left: &str, right: &str) -> bool {
        if left.ends_with('-') && right.starts_with('-')
            || left.ends_with('/') && right.starts_with('*')
        {
            return true;
        }
        self.supports_postgres_operator_symbols()
            && postgres_operator_len(&format!("{left}{right}")) > left.len()
    }

    /// The operator the bare word `word` is in this dialect. `None`, the
    /// default, leaves it an identifier.
    fn word_operator(&self, _word: &str) -> Option<WordOperator> {
        None
    }

    /// The number literals the dialect reads: decimal only unless it says
    /// otherwise.
    fn number_literal_grammar(&self) -> NumberLiteralGrammar {
        NumberLiteralGrammar::DECIMAL
    }

    /// What the dialect's syntax means where engines differ: nothing
    /// stated unless the dialect says otherwise.
    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning::NOT_STATED
    }

    /// How control and changes move through the dialect's scripts where
    /// engines differ: nothing stated unless the dialect says otherwise.
    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow::NOT_STATED
    }

    /// Whether the dialect supports national string literals prefixed with `N`,
    /// e.g. `N'text'` (MSSQL/T-SQL).
    fn supports_national_string_literals(&self) -> bool {
        false
    }

    /// Whether `MATCH (…)` in an expression is a graph predicate over node
    /// and edge tables (SQL Server).
    fn supports_graph_match(&self) -> bool {
        false
    }

    /// Whether `SET <name> …` after `ALTER FUNCTION`, `PROCEDURE` or
    /// `ROUTINE` sets a setting the routine runs with (PostgreSQL's `SET
    /// work_mem = '64MB'`), not a property of the routine (Snowflake's `SET
    /// COMMENT = 'x'`).
    fn alter_routine_sets_settings(&self) -> bool {
        false
    }

    /// Whether the dialect supports `[...]` bracket-delimited identifiers (MSSQL/T-SQL).
    /// When true, the lexer treats `[identifier]` as a quoted identifier instead of
    /// punctuation brackets.
    fn supports_bracket_identifiers(&self) -> bool {
        false
    }

    /// Whether `@` and `@@` are identifier prefixes (MSSQL/T-SQL).
    /// When true, `@name` and `@@VERSION` are lexed as single `AtVariable` identifier tokens.
    fn supports_at_sign_identifiers(&self) -> bool {
        false
    }

    /// Whether bare `@` should be lexed as the `Operator::At` token.
    /// Databricks uses `@` as a time travel separator: `events@v123`, `events@20190101`.
    /// When true, `@` produces `Operator::At` instead of `TokenKind::Unknown`.
    fn at_is_operator(&self) -> bool {
        false
    }

    /// Whether `#` and `##` are identifier prefixes for temp tables (T-SQL,
    /// Redshift). When true, `#temp` and `##global_temp` are lexed as single
    /// `TempTable` identifier tokens; a `#` before no name stays an operator.
    /// Mutually exclusive with `hash_is_line_comment()` — if `#` is a comment, it can't be an identifier.
    fn hash_is_identifier_prefix(&self) -> bool {
        false
    }

    // ========================================================================
    // Statement Grammar Shape
    //
    // These predicates gate genuine grammar-shape divergences that the
    // permissive parser cannot disambiguate from tokens alone. They describe
    // the SQL construct, not the dialect — dialect names appear only in docs.
    // ========================================================================

    /// Whether a variable a block declares ends with the block, hiding one
    /// of its name declared around it. `false` where every variable lives to
    /// the end of its batch or routine, wherever it is declared (T-SQL).
    fn variables_end_with_their_block(&self) -> bool {
        true
    }

    /// Whether `GO` is a batch separator statement (MSSQL/T-SQL).
    fn supports_go_batch_separator(&self) -> bool {
        false
    }

    /// Whether a procedure's `AS` may be the last text of its batch, its body
    /// having no statement (T-SQL: `CREATE PROCEDURE p AS`, the stub an
    /// installer creates before it runs `ALTER PROCEDURE p`).
    fn procedure_body_may_be_empty(&self) -> bool {
        false
    }

    /// Whether IF/WHILE take a bare statement or `BEGIN...END` block with no
    /// `THEN`/`DO` and no `END IF`/`END WHILE` terminator (MSSQL/T-SQL), rather
    /// than the `IF...THEN...END IF` / `WHILE...DO...END WHILE` block grammar.
    fn uses_block_scoped_control_flow(&self) -> bool {
        false
    }

    /// Whether `EXEC[UTE]` invokes a stored procedure (MSSQL/T-SQL
    /// `EXEC proc @p = val`), as opposed to `EXECUTE IMMEDIATE` dynamic SQL.
    fn supports_exec_procedure_call(&self) -> bool {
        false
    }

    /// Whether `PRINT <expr>` diagnostic output is a statement (MSSQL/T-SQL).
    fn supports_print_statement(&self) -> bool {
        false
    }

    /// Whether `RECONFIGURE [WITH OVERRIDE]` is a statement (MSSQL/T-SQL).
    fn supports_reconfigure_statement(&self) -> bool {
        false
    }

    /// Whether `REVERT [WITH COOKIE = @var]` is a statement (MSSQL/T-SQL,
    /// ends an `EXECUTE AS` context switch).
    fn supports_revert_statement(&self) -> bool {
        false
    }

    /// Whether a bare `CREATE / ALTER / DROP CREDENTIAL` uses the
    /// T-SQL `WITH IDENTITY = …, SECRET = …` grammar (vs the Databricks
    /// storage-credential grammar).
    fn bare_credential_is_identity_secret(&self) -> bool {
        false
    }

    /// Whether `THROW` is an exception-raising statement (MSSQL/T-SQL).
    fn supports_throw_statement(&self) -> bool {
        false
    }

    /// Whether `RAISERROR(...)` is an error-reporting statement (MSSQL/T-SQL).
    fn supports_raiserror_statement(&self) -> bool {
        false
    }

    /// Whether `WAITFOR` is a delay/wait statement (MSSQL/T-SQL).
    fn supports_waitfor_statement(&self) -> bool {
        false
    }

    /// Whether `GOTO label` unconditional jump is a statement (MSSQL/T-SQL).
    fn supports_goto_statement(&self) -> bool {
        false
    }

    /// Whether `BULK INSERT` bulk data import is a statement (MSSQL/T-SQL).
    fn supports_bulk_insert_statement(&self) -> bool {
        false
    }

    /// Whether `label:` statement labels (jump targets) are recognized at
    /// statement level (MSSQL/T-SQL).
    fn supports_statement_labels(&self) -> bool {
        false
    }

    /// Whether `SET` requires lookahead to distinguish a session-option form
    /// (`SET NOCOUNT ON`) from a variable assignment (`SET @v = expr`)
    /// (MSSQL/T-SQL).
    fn set_distinguishes_options(&self) -> bool {
        false
    }

    /// Whether `SET name = value` configures a runtime/session parameter
    /// (PostgreSQL `SET search_path = ...`).
    fn supports_session_config_set(&self) -> bool {
        false
    }

    /// Whether `SET name = …` inside a compound statement assigns a variable
    /// even where `SET` outside one sets a configuration parameter
    /// (Databricks, where `VAR` is not written inside a compound statement).
    fn compound_set_assigns_variables(&self) -> bool {
        false
    }

    /// What `SET name = value`, written without `VAR` and read as an
    /// assignment, gives its value to.
    fn set_assigns(&self) -> SetAssigns {
        SetAssigns::ScriptVariable
    }

    /// Whether `EXECUTE name [(args)]` runs a prepared statement (PostgreSQL).
    fn supports_prepared_statement_execution(&self) -> bool {
        false
    }

    /// Whether a bare `EXECUTE <command-string-expr>` (no `IMMEDIATE`
    /// keyword) inside a routine body is PL/pgSQL dynamic SQL —
    /// `EXECUTE <expr> [INTO [STRICT] tgt [, …]] [USING expr [, …]]`
    /// (PostgreSQL / Redshift). This is the one genuine grammar
    /// ambiguity for `EXECUTE`: in PL/pgSQL the keyword introduces
    /// dynamic SQL, whereas elsewhere a bare `EXECUTE x` would be a
    /// prepared-statement / task surface. Dialects returning `true`
    /// let the shared EXECUTE-IMMEDIATE parser accept the missing
    /// `IMMEDIATE` keyword and the `INTO STRICT` modifier.
    fn supports_plpgsql_dynamic_execute(&self) -> bool {
        false
    }

    /// Whether a statistics object belongs to its table and is named with
    /// it: `CREATE STATISTICS name ON table ( column [, …] ) [ WHERE filter
    /// ] [ WITH option [, …] ]` and `DROP STATISTICS table.statistics_name
    /// [, …]` (SQL Server). Otherwise it is a schema object of its own:
    /// `CREATE STATISTICS [ [ IF NOT EXISTS ] name ] [ ( kind [, …] ) ] ON {
    /// column | ( expression ) | call } [, …] FROM table` and `DROP STATISTICS
    /// [ IF EXISTS ] name [, …] [ CASCADE | RESTRICT ]` (PostgreSQL).
    fn statistics_named_by_table(&self) -> bool {
        false
    }

    /// Whether `RETURN NEXT` and `RETURN QUERY` add rows to a set-returning
    /// function's result and execution goes on (PL/pgSQL), so `NEXT` and
    /// `QUERY` after `RETURN` are words of the statement, not a value.
    fn return_adds_rows(&self) -> bool {
        false
    }

    /// Whether `ASYNC` before a parenthesised query or `CALL` runs it as an
    /// asynchronous child job: Snowflake's "an asynchronous child job is a
    /// query that runs in the background while code in a block continues to
    /// run" (Working with asynchronous child jobs). Elsewhere the word is a
    /// name.
    fn async_child_jobs(&self) -> bool {
        false
    }

    /// Whether an expression a routine's statement evaluates runs as the
    /// query `SELECT <expression>`, so it may carry that query's clauses
    /// after it (`x := count(*) FROM t WHERE …`). PL/pgSQL: "Since an
    /// expression is converted to a SELECT command, it can contain the same
    /// clauses that an ordinary SELECT would, except that it cannot include
    /// a top-level UNION, INTERSECT, or EXCEPT clause."
    fn expressions_run_as_queries(&self) -> bool {
        false
    }

    /// Which operands of `AND` and `OR`, and which bounds of `BETWEEN`, an
    /// expression evaluates.
    fn operand_evaluation(&self) -> OperandEvaluation {
        OperandEvaluation::NotStated
    }

    /// How a routine's parameter of `mode` takes a call's argument. An `IN`
    /// one takes a place in every call and the argument's value; the other
    /// modes are the dialect's to state.
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            crate::ast::ProcedureParamMode::Out
            | crate::ast::ProcedureParamMode::InOut
            | crate::ast::ProcedureParamMode::Variadic => ParameterBinding::NOT_STATED,
        }
    }

    /// What a routine's signature keeps of the modifiers written in
    /// parentheses after a parameter's type (`varchar(10)`, `numeric(10,
    /// 2)`): which routine a `DROP`, `ALTER` or a second `CREATE` written
    /// with them names.
    fn signature_type_modifiers(&self) -> SignatureTypeModifiers {
        SignatureTypeModifiers::NotStated
    }

    /// Which of a routine's parameters tell it from another routine of its
    /// name: which routine a `DROP`, `ALTER` or a second `CREATE` names.
    fn routine_signature(&self) -> RoutineSignature;

    /// Which procedure a `DROP PROCEDURE` names whose argument list writes
    /// no mode.
    fn unmarked_procedure_drop(&self) -> UnmarkedProcedureDrop {
        UnmarkedProcedureDrop::Signature
    }

    /// Whether a loop's or block's label may be a word the dialect reserves
    /// elsewhere, as PL/pgSQL's `<<outer>> LOOP … EXIT outer;` does.
    fn keyword_labels(&self) -> bool {
        false
    }

    /// Severity-level keywords that may directly follow `RAISE` in this
    /// dialect's PL/pgSQL-style grammar — `RAISE NOTICE 'fmt' [, arg …]
    /// [USING option = expr …]`. Non-empty only for PostgreSQL-family
    /// dialects. The parser uses it to recognize the optional leading
    /// level so the message / argument / USING tail is parsed
    /// structurally rather than left as an unparsed fragment. Empty here
    /// keeps the Snowflake (`RAISE exc_name`) / BigQuery (`RAISE USING
    /// MESSAGE = expr`) grammar on its own path.
    fn raise_severity_levels(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether a function literally named `FORMAT(...)` builds a SQL
    /// string by template interpolation in this dialect — PostgreSQL /
    /// Redshift (`%I` / `%L` / `%s`) and BigQuery (printf-style). False
    /// where `FORMAT` is a value/number formatter (MySQL `FORMAT(n, d)`,
    /// T-SQL `FORMAT(val, fmt)`), so a `FORMAT` call in an EXECUTE
    /// argument is NOT a dynamic-SQL construction surface. Consumers use
    /// it to classify the argument shape; whether a shape is acceptable
    /// is their decision.
    fn format_function_builds_sql(&self) -> bool {
        false
    }

    /// How `FORMAT` writes the argument of the conversion the letter
    /// `conversion` names, where it builds SQL
    /// ([`Self::format_function_builds_sql`]).
    fn format_writes(&self, conversion: u8) -> FormatWrites {
        match conversion {
            b'I' => FormatWrites::QuotedName,
            b'L' => FormatWrites::QuotedLiteral,
            _ => FormatWrites::Text,
        }
    }

    /// The flags a `FORMAT` placeholder may write before its conversion that
    /// are not flags in every dialect.
    fn format_flags(&self) -> &'static [u8] {
        &[]
    }

    /// SQL **identifier**-quoting builtins in this dialect — functions that
    /// escape a runtime value into a quoted identifier slot it cannot break
    /// out of (PostgreSQL/Redshift `quote_ident`, T-SQL `QUOTENAME`). Lets
    /// consumers recognize an injection-clean concatenation; whether that is
    /// acceptable is their decision. Matched case-insensitively. Empty by
    /// default.
    fn dynamic_sql_identifier_quoting_functions(&self) -> &'static [&'static str] {
        &[]
    }

    /// SQL **literal**-quoting builtins in this dialect — functions that
    /// escape a runtime value into a quoted string-literal slot
    /// (PostgreSQL/Redshift `quote_literal`/`quote_nullable`, MySQL `QUOTE`).
    /// Companion to [`Self::dynamic_sql_identifier_quoting_functions`];
    /// recognition only; the verdict is the consumer's. Empty by default.
    fn dynamic_sql_literal_quoting_functions(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether writing each `'` of a text twice is all it takes to hold it
    /// in a `'…'` string: the string reads no other escape, and none is the
    /// body of a routine. `false` where a backslash escapes a quote in one or
    /// may (whether it does is not established), and where a body can be
    /// quoted (`DO '…'`, `AS '…'`): run as code, its text is no text.
    fn quote_doubling_escapes_strings(&self) -> bool {
        false
    }

    /// The variables the dialect's scripting language sets itself, named
    /// without a mark: the status of the statement or the trigger run.
    fn status_variables(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether the engine, not a script, sets the variable written `written`:
    /// one of [`Self::status_variables`], or a system variable (`@@name`).
    fn engine_sets_variable(&self, written: &str) -> bool {
        let name = written.strip_prefix(':').unwrap_or(written);
        name.starts_with("@@")
            || self
                .status_variables()
                .iter()
                .any(|status| status.eq_ignore_ascii_case(name))
    }

    /// The routines the dialect defines whose arguments the engine reads,
    /// with what each does with them: which it runs as SQL text, here or on
    /// another server, which it takes a password, a command or a connection
    /// in. Recognition only; the verdict is the rules'.
    fn system_routines(&self) -> &'static [SystemRoutine] {
        &[]
    }

    /// The routine of [`Self::system_routines`] that renames a table or a
    /// column (T-SQL `sp_rename`); `None` where the dialect has none.
    fn rename_routine(&self) -> Option<RenameRoutine> {
        None
    }

    /// The functions the dialect builds in whose arguments the engine
    /// reads, each named as a call writes it: which take a key or a
    /// passphrase. A call names one by that name alone, in any case.
    /// Recognition only; the verdict is the rules'.
    fn builtin_routines(&self) -> &'static [SystemRoutine] {
        &[]
    }

    /// The settings whose value the dialect's documentation gives as a
    /// name, a format, a number, a switch or a public key, never a
    /// credential, though the setting's name has a secret's words
    /// (`PASSWORD_MIN_LENGTH`, `RSA_PUBLIC_KEY`): the
    /// value a `SET`, an `ALTER … SET` or a routine's `SET` clause gives one
    /// is no secret. Recognition only.
    fn shown_settings(&self) -> &'static [ShownSetting] {
        &[]
    }

    /// The data types the dialect's documentation gives other names, each
    /// with those names: a type written by any of them is the one type
    /// (PostgreSQL `int4`, `integer`). Recognition only.
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        &[]
    }

    /// Whether `name` is a column tables have that no definition lists and no
    /// catalog records (PostgreSQL's `ctid`), in any letter case.
    fn is_system_column(&self, name: &str) -> bool {
        let _ = name;
        false
    }

    /// The column every external table has before those its definition lists:
    /// Snowflake's `VALUE`, a `VARIANT` holding the file's row.
    fn external_table_row_column(&self) -> Option<&'static str> {
        None
    }

    /// The types whose every value is a number, by each name, in lower case
    /// one space apart, without a precision: the text of one holds no quote
    /// and no word but a number's, however it is written into another text.
    /// Recognition only.
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "int",
            "integer",
            "bigint",
            "smallint",
            "tinyint",
            "decimal",
            "dec",
            "numeric",
            "float",
            "real",
            "double",
            "double precision",
        ]
    }

    /// The length of the token `text` starts with that the engine replaces with a
    /// name, quoted where it has to be, before it reads the script: it stands
    /// where a name does.
    fn substituted_name(&self, _text: &str) -> Option<usize> {
        None
    }

    /// The types whose every value names an object and is written, as text, as
    /// that name, quoted where it has to be, by each name in lower case.
    /// Recognition only.
    fn quoted_name_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether a variable declared with the type written as `name` holds a row,
    /// each column of it by its name. Recognition only.
    fn type_holds_a_row(&self, _name: &str) -> bool {
        false
    }

    /// What names the column of a select item written with no alias.
    fn item_naming(&self) -> ItemNaming {
        ItemNaming::Column
    }

    /// The characters that open and close a quoted name where writing the closing
    /// one twice in it is all it takes to hold any text.
    fn doubled_name_quotes(&self) -> &'static [(char, char)] {
        &[('"', '"')]
    }

    /// The types whose every value is binary, by each name in lower case
    /// without a length.
    fn binary_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// The character types, by each name in lower case without a length, that
    /// hold the characters of one code page and write any other as the one of
    /// those most like it: here, none.
    fn code_page_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// The types, named so, that hold any character as it is, where
    /// [`Self::code_page_types`] do not.
    fn unicode_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// The functions whose every value is binary.
    fn binary_value_functions(&self) -> &'static [&'static str] {
        &[]
    }

    /// The styles with which `CONVERT` writes a binary value as its
    /// hexadecimal digits.
    fn binary_digit_styles(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether a value converted to a character type written with no length
    /// is cut to a length the type implies: here, it is kept whole.
    fn conversion_cuts_text_of_no_length(&self) -> bool {
        false
    }

    /// The functions of its own whose every value is a number, a date, a time,
    /// an id, the digits of a hash or a word of the server's own, whatever they
    /// are given: its text holds no quote.
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[]
    }

    /// The function of its own whose value, given the text of one argument, is
    /// a number, a version or a word: its name and each such text.
    fn plain_properties(&self) -> Option<(&'static str, &'static [&'static str])> {
        None
    }

    /// The piece of SQL its own function `name`, given so many arguments,
    /// writes ([`WrittenClause`]).
    fn written_clause(&self, _name: &str, _arguments: usize) -> Option<WrittenClause> {
        None
    }

    /// The types beside numbers, dates and times whose every value's text
    /// holds no quote, by each name, in lower case. Recognition only.
    fn plain_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// The system variables whose every value is a number.
    fn plain_system_variables(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether `a - b` always gives a number, a date or an interval: not where
    /// it also takes a key from a JSON value.
    fn minus_gives_a_plain_value(&self) -> bool {
        true
    }

    /// Whether a text assigned to a variable whose type is too short for it is
    /// cut to that length, with no error.
    fn assignment_cuts_text(&self) -> bool {
        false
    }

    /// The functions whose value has the type of their first argument, any
    /// other they give converted to it.
    fn first_argument_typed_functions(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether `LIKE` reads `[a-z]` as any one of the characters, and `[^a-z]`
    /// as any other.
    fn like_reads_character_classes(&self) -> bool {
        false
    }

    /// Whether `LEN` leaves out the blanks at a text's end.
    fn len_leaves_out_end_blanks(&self) -> bool {
        false
    }

    /// Whether `SUBSTRING(text, 0, n)` counts the place before the first
    /// character among the `n`, and so gives one character less.
    fn substring_counts_before_the_first(&self) -> bool {
        false
    }

    /// The routines of its own the dialect's documentation gives other
    /// names: none here.
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        &[]
    }

    /// The name [`Self::routine_synonyms`] gives the routine a call of
    /// `name` with `args` arguments calls, `name` in upper case; `None`
    /// where it is not a name of one of them at that arity.
    fn routine_name(&self, name: &str, args: usize) -> Option<&'static str> {
        self.routine_synonyms()
            .iter()
            .find(|synonyms| {
                synonyms.name == name
                    || (synonyms.others.contains(&name)
                        && synonyms.arity.is_none_or(|arity| arity == args))
            })
            .map(|synonyms| synonyms.name)
    }

    /// The name [`Self::type_synonyms`] gives the type `words` names,
    /// `words` in lower case one space apart; `None` where it is not a name
    /// of one of them.
    fn type_name(&self, words: &str) -> Option<&'static str> {
        self.type_synonym(words).map(|synonyms| synonyms.name)
    }

    /// The one of [`Self::type_synonyms`] `words` names, in lower case one
    /// space apart: the one listing it as another name, else the first
    /// one it heads; `None` where it names none of them.
    fn type_synonym(&self, words: &str) -> Option<&'static TypeSynonyms> {
        let synonyms = self.type_synonyms();
        synonyms
            .iter()
            .find(|synonyms| synonyms.aliases.contains(&words))
            .or_else(|| synonyms.iter().find(|synonyms| synonyms.name == words))
    }

    /// Whether a select item may write its alias before the expression,
    /// with an `=` between them (T-SQL `SELECT column_alias = expression`).
    fn select_alias_first(&self) -> bool {
        false
    }

    /// Whether `qualifier`, the parts a call writes before a routine's own
    /// name, each as the dialect compares such a part
    /// ([`normalize_routine_name`]), names the place the dialect's own
    /// routines are: here, none written.
    fn names_system_routines(&self, qualifier: &[&str]) -> bool {
        qualifier.is_empty()
    }

    /// The routine a call naming the parts `name` calls: one of
    /// [`Self::builtin_routines`] by its name, else one of
    /// [`Self::system_routines`], each part as the dialect compares a part
    /// of a routine's name ([`normalize_routine_name`]), named bare or in
    /// the place the dialect's own routines are
    /// ([`Self::names_system_routines`]); `None` for any other name, which
    /// names a routine of the user's.
    fn system_routine(&self, name: &[&str]) -> Option<&'static SystemRoutine> {
        let builtin = self.builtin_routines().iter().find(|known| {
            let mut parts = known.name.split('.');
            name.iter().all(|part| {
                parts
                    .next()
                    .is_some_and(|own| own.eq_ignore_ascii_case(part))
            }) && parts.next().is_none()
        });
        if builtin.is_some() {
            return builtin;
        }
        let (routine, qualifier) = name.split_last()?;
        if !self.names_system_routines(qualifier) {
            return None;
        }
        let config = NormalizationConfig::from_dialect(self.name()).with_env_overrides();
        // Folding changes the case of a name written bare, and nothing else.
        let near = self.system_routines().iter();
        let mut near = near.filter(|known| known.name.eq_ignore_ascii_case(routine));
        near.find(|known| {
            config
                .routine_parts(&[known.name])
                .last()
                .map(String::as_str)
                == Some(*routine)
        })
    }

    /// Whether a function a user defines can run SQL text it is passed
    /// (PostgreSQL: a PL/pgSQL function's `EXECUTE`).
    fn user_functions_run_sql_text(&self) -> bool {
        false
    }

    /// Whether a function a user defines, called in a query, may write
    /// rows into a table (PostgreSQL, MySQL). A dialect that does not say
    /// is read as one where it may.
    fn user_functions_write(&self) -> bool {
        true
    }

    /// Whether a function a user defines may run a statement other than a
    /// query: set a variable or a setting, change the namespace, write, or
    /// create, change or drop an object. A dialect that does not say is
    /// read as one where it may.
    fn user_functions_run_statements(&self) -> bool {
        true
    }

    /// Whether an index or unique key declared without a name takes the
    /// name of its first column, `_2`, `_3`, â¦ added where the table has an
    /// index of that name (MySQL). A dialect that does not say names it
    /// otherwise.
    fn unnamed_index_takes_column_name(&self) -> bool {
        false
    }

    /// Which argument of the dialect's function `name`, counted from 0, is a
    /// query it has another database run, written in that database's SQL
    /// (BigQuery's `EXTERNAL_QUERY`); `None` where it takes none.
    fn foreign_query_argument(&self, _name: &str) -> Option<usize> {
        None
    }

    /// Whether a routine whose `LANGUAGE` clause names `name` (unquoted,
    /// as the dialect folds it) is written in the dialect's SQL and its
    /// procedural form.
    fn routine_language_is_sql(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("SQL")
    }

    /// Whether a function call a `FROM` reads as a table may call a
    /// procedure, which can run SQL text it is passed (Snowflake: `SELECT …
    /// FROM TABLE(proc(…))`).
    fn table_calls_may_run_procedures(&self) -> bool {
        false
    }

    /// What a procedure a query reads as a table may run, where
    /// [`Self::table_calls_may_run_procedures`] says one may be called so.
    fn table_procedures(&self) -> TableProcedures {
        TableProcedures::NotStated
    }

    /// The routines of the dialect's own, in upper case, that resume the
    /// task an argument names and every task that depends on it.
    fn task_resuming_routines(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether a statement may change the database a session is in.
    fn session_database(&self) -> SessionDatabase {
        SessionDatabase::NotStated
    }

    /// The word a call may write before a function's name, with a dot, that
    /// says how it fails and names no schema (BigQuery `SAFE.SUBSTR(…)`).
    fn call_prefix(&self) -> Option<&'static str> {
        None
    }

    /// The schema every built-in function of the dialect is in, where a
    /// call may name it (PostgreSQL's `pg_catalog`).
    fn builtin_function_schema(&self) -> Option<&'static str> {
        None
    }

    /// The function a call naming no schema runs where a routine the script
    /// defines has the name of one the dialect builds in.
    fn builtin_namesake(&self) -> BuiltinNamesake {
        BuiltinNamesake::Routine
    }

    /// The schema the dialect's own types are in, where a type's name may
    /// write it (T-SQL `sys.int`, PostgreSQL `pg_catalog.int4`).
    fn builtin_type_schema(&self) -> Option<&'static str> {
        None
    }

    /// Whether a part of a type's name written in quotes as `name` names what
    /// `name` written bare does (T-SQL `[int]`): here, a quoted name is
    /// another type's.
    fn quoted_type_reads_bare(&self, _name: &str) -> bool {
        false
    }

    /// The types whose values the server makes from a counter of the
    /// database's changes and that hold no date, whatever they are named
    /// (T-SQL `timestamp`), in lower case.
    fn row_version_types(&self) -> &'static [&'static str] {
        &[]
    }

    /// The database and schema a temporary table named with the dialect's
    /// temporary prefix is kept in, whatever database or schema is in force
    /// or written on its name: SQL Server's `tempdb.dbo` for `#t` and `##t`.
    fn temporary_tables_namespace(&self) -> Option<(&'static str, &'static str)> {
        None
    }

    /// Whether the table `name` of `schema` and `database` is a temporary one
    /// kept apart from the schemas of a database: in the namespace
    /// [`Self::temporary_tables_namespace`] gives, or in the session's own
    /// schema of them ([`TemporaryTables::SessionSchema`]).
    fn keeps_apart(&self, database: Option<&str>, schema: Option<&str>, name: &str) -> bool {
        let in_namespace = self
            .temporary_tables_namespace()
            .is_some_and(|(own, _)| is_one_of(database, &[own]));
        in_namespace && starts_with_one_of(name, &["#"])
            || self
                .syntax_meaning()
                .temporary_tables
                .session_schema()
                .is_some_and(|own| is_one_of(schema, &[own]))
    }

    /// Whether `COPY table FROM/TO 'file'` performs server-side bulk transfer
    /// (PostgreSQL), as opposed to Snowflake `COPY INTO`.
    fn supports_copy_to_from_table(&self) -> bool {
        false
    }

    /// Whether `COPY table FROM 's3://…'` carries an inline cloud authorization
    /// clause (`IAM_ROLE`, `CREDENTIALS '…'`, `ACCESS_KEY_ID`/`SECRET_ACCESS_KEY`)
    /// that must be captured as typed fields rather than swallowed into an
    /// opaque span (Amazon Redshift). A dialect that returns `true` is parsed
    /// by the Redshift COPY parser instead of the bare PostgreSQL `COPY` parser
    /// (see the credential-bearing-COPY invariant in `pg_copy.rs`).
    fn copy_has_inline_credentials(&self) -> bool {
        false
    }

    /// Whether `CLUSTER [table [USING index]]` is a statement (PostgreSQL).
    fn supports_cluster_statement(&self) -> bool {
        false
    }

    /// Whether `CREATE TRIGGER` lists the target table (`ON table`) before the
    /// timing clause (`AFTER`/`FOR`) (MSSQL/T-SQL), rather than the
    /// `BEFORE/AFTER ... ON table` ordering (PostgreSQL).
    fn trigger_lists_table_before_timing(&self) -> bool {
        false
    }

    /// Whether `CREATE TRIGGER` carries an inline statement body
    /// (`FOR EACH ROW <stmt>` / `BEGIN … END`, MySQL/MariaDB) rather than
    /// delegating to a routine (`EXECUTE { FUNCTION | PROCEDURE } fn()`,
    /// PostgreSQL). The two share the `BEFORE/AFTER … ON table` header and
    /// diverge only at the body, so — like `trigger_lists_table_before_timing`
    /// — this is a justified dialect gate (token disambiguation would need
    /// unbounded lookahead past the shared header).
    fn trigger_has_inline_body(&self) -> bool {
        false
    }

    /// Whether a procedure's body follows its characteristics (`READS SQL
    /// DATA`, `COMMENT '…'`) directly, with no `AS`, and may be one
    /// statement with no block around it (MySQL). Elsewhere the words before
    /// a body are options that may start as a statement does (`SET x = y`).
    fn procedure_body_follows_characteristics(&self) -> bool {
        false
    }

    /// Whether `DESCRIBE` names a column after its table (`DESCRIBE t c`).
    fn describe_takes_column(&self) -> bool {
        false
    }

    /// Whether `; <number>` after a procedure's name says which procedure of
    /// the group sharing that name it is (T-SQL): that `;` ends no statement.
    fn supports_procedure_numbers(&self) -> bool {
        false
    }

    /// Whether `CREATE VECTOR INDEX` uses a `WITH (options)` clause (MSSQL/T-SQL),
    /// rather than a trailing `OPTIONS(...)` clause (BigQuery).
    fn vector_index_uses_with_options_clause(&self) -> bool {
        false
    }

    /// Whether `CREATE/ALTER LOGIN` carries a `FROM`/`FOR` principal-source
    /// clause that must be classified before the options body (MSSQL/T-SQL).
    fn login_has_source_clause(&self) -> bool {
        false
    }

    /// Whether `DECLARE` spells a variable initializer with a bare `=`
    /// (`DECLARE @x INT = 5`) (MSSQL/T-SQL), rather than `DEFAULT`/`:=`.
    fn declare_uses_equals_initializer(&self) -> bool {
        false
    }

    /// Whether `WITH (<hint>, ...)` table hints are supported in FROM clauses
    /// (MSSQL/T-SQL).
    fn supports_table_hints(&self) -> bool {
        false
    }

    /// Whether a query may be followed by pipe operators, `FROM t |> WHERE
    /// … |> SELECT …` (Databricks, BigQuery).
    fn supports_pipe_syntax(&self) -> bool {
        false
    }

    /// Whether `|` before a pipe operator stands for `|>`: Databricks
    /// Runtime 18 `FROM t | WHERE x > 1`. Within an expression `|` is
    /// still bitwise OR wherever an operand can follow it.
    fn bare_pipe_arrow(&self) -> bool {
        false
    }

    /// Whether a pipe `SET`'s assignments run in order, each reading the
    /// columns the ones before it set (Databricks); otherwise each reads
    /// the input's columns, as a star's `REPLACE` does.
    fn pipe_set_sees_earlier_assignments(&self) -> bool {
        false
    }

    /// Whether a select item may be aliased by a column list, `expr AS (a,
    /// b)`: Databricks names the columns a generator yields so.
    fn select_item_alias_lists(&self) -> bool {
        false
    }

    /// How a select item calling a function that yields rows runs it.
    fn select_list_generators(&self) -> SelectListGenerators {
        SelectListGenerators::Computed
    }

    /// Whether a CTE may name itself in its body only under `WITH
    /// RECURSIVE`. Where it need not, a CTE whose body is a `UNION` reads
    /// itself wherever its second branch names it.
    fn cte_recursion_needs_keyword(&self) -> bool {
        true
    }

    /// What a set operation's `BY NAME`, with no mode written, keeps.
    fn set_by_name_mode(&self) -> SetByNameMode {
        SetByNameMode::Every
    }

    /// Whether `END [WORK | TRANSACTION]` written as a statement commits the
    /// transaction, as `COMMIT` does (PostgreSQL's synonym), rather than
    /// closing a block.
    fn end_commits_transaction(&self) -> bool {
        false
    }

    /// Whether `ABORT [WORK | TRANSACTION]` written as a statement rolls
    /// the transaction back, as `ROLLBACK` does: "This command is identical
    /// in behavior to the standard SQL command ROLLBACK" (PostgreSQL 16's
    /// "ABORT"); Redshift's "performs the same function as the ROLLBACK
    /// command" (its "ABORT").
    fn abort_rolls_back(&self) -> bool {
        false
    }

    /// Whether a `COPY INTO <table>` that states no column matching matches
    /// the columns it reads to the target's by name rather than position.
    fn load_matches_columns_by_name(&self) -> bool {
        false
    }

    /// Whether a `VALUES` row may be one expression written without
    /// parentheses: Databricks `VALUES 1, 2, 3` is three rows of one
    /// column.
    fn values_rows_without_parentheses(&self) -> bool {
        false
    }

    /// Whether a table reference takes `WITH ( <key> [=] <value>, … )`
    /// options after its name (Databricks: `WITH (CREDENTIAL c)`, a JDBC
    /// table's `WITH (fetchSize = 0)`).
    fn supports_table_options(&self) -> bool {
        false
    }

    /// Whether an alias of a named source may be followed by a list of the
    /// source's column names, by position: `FROM t AS s(a, b)`.
    fn table_alias_lists_columns(&self) -> bool {
        true
    }

    /// What a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` written directly after
    /// a join's right side (a table or a parenthesized group), with no join
    /// condition after it, applies to: that side, unless the dialect reads
    /// it as extending the join. A wrapper written after a join's condition
    /// applies to the join in every dialect.
    fn wrapper_after_right_table(&self) -> WrapperTarget {
        WrapperTarget::Table
    }

    /// Whether a trailing `OPTION (<query_hint>, ...)` clause is supported
    /// (MSSQL/T-SQL).
    fn supports_query_option_clause(&self) -> bool {
        false
    }

    /// Whether pre-`LIMIT` `DISTRIBUTE BY` / `SORT BY` / `CLUSTER BY` clauses
    /// are supported in SELECT (Databricks).
    fn supports_distribute_sort_clauses(&self) -> bool {
        false
    }

    /// Whether `SELECT @v = expr` assignment-projection is supported
    /// (MSSQL/T-SQL).
    fn supports_select_variable_assignment(&self) -> bool {
        false
    }

    /// Whether statement terminators (semicolons) are optional, so open-ended
    /// scanners must stop at the next statement-start/batch-separator token
    /// (MSSQL/T-SQL).
    ///
    /// It also selects T-SQL's clause grammar for the statements whose
    /// clauses the parser reads up to where that grammar ends: `DROP`,
    /// `TRUNCATE`, a scalar `DECLARE`, `ALTER TABLE` actions, the user,
    /// login and role statements, `CREATE SCHEMA … AUTHORIZATION`, `ALTER
    /// SCHEMA … TRANSFER`, `ALTER DATABASE`, `BACKUP`, `RESTORE`, `DBCC`,
    /// the key, certificate and credential statements and `SETUSER`. Under
    /// a dialect that answers `true`, each of these ends where T-SQL's
    /// grammar for it does; under any other it runs to its terminator.
    fn uses_optional_statement_terminators(&self) -> bool {
        false
    }

    /// Whether `SELECT ... INTO new_table` creates a table (MSSQL/T-SQL and
    /// PostgreSQL), rather than assigning into scripting variables (Snowflake).
    fn select_into_creates_table(&self) -> bool {
        false
    }

    /// Whether `DROP SCHEMA` written without `CASCADE` or `RESTRICT` drops
    /// the objects the schema holds (Snowflake; MySQL, where a schema is a
    /// database), rather than being refused while it holds any.
    fn drop_schema_drops_contents(&self) -> bool {
        false
    }

    /// Whether `DROP DATABASE` or `DROP CATALOG`, of a namespace that holds
    /// schemas, written without `CASCADE` or `RESTRICT` drops the objects it
    /// holds, rather than being refused while it holds any (Databricks
    /// `DROP CATALOG`: "RESTRICT … restricts dropping a non-empty catalog.
    /// Enabled by default").
    fn drop_database_drops_contents(&self) -> bool {
        true
    }

    /// What `RESTRICT` on `DROP SCHEMA` or `DROP DATABASE` refuses to drop.
    fn drop_restricts(&self) -> DropRestricts {
        DropRestricts::NonEmpty
    }

    /// The order the triggers one write into one table runs fire in.
    fn trigger_order(&self) -> TriggerOrder {
        TriggerOrder::NotStated
    }

    /// Whether a write a trigger's own body makes into the table it is on
    /// runs that trigger again.
    fn trigger_runs_at_its_own_writes(&self) -> bool {
        true
    }

    /// Whether a procedure created without `EXECUTE AS` runs with its
    /// owner's rights (Snowflake).
    fn procedure_runs_as_owner_by_default(&self) -> bool {
        false
    }

    /// Whether `SELECT ... INTO [TEMP|TEMPORARY|UNLOGGED] table` accepts a
    /// leading temp-ness qualifier keyword (PostgreSQL). MSSQL instead encodes
    /// temp-ness via the `#`/`##` identifier prefix (see `hash_is_identifier_prefix`).
    fn select_into_uses_temp_keyword(&self) -> bool {
        false
    }

    /// Whether `SELECT ... INTO table ON [PRIMARY] filegroup` accepts a
    /// trailing filegroup clause (MSSQL/T-SQL).
    fn select_into_supports_filegroup(&self) -> bool {
        false
    }

    /// Whether INSERT/REPLACE accept `LOW_PRIORITY`/`HIGH_PRIORITY`/`IGNORE`
    /// modifiers between the verb and the target (MySQL). These lex as
    /// identifiers; they are MySQL reserved words, so unquoted-lexeme
    /// matching cannot collide with a table name.
    fn supports_insert_modifiers(&self) -> bool {
        false
    }

    /// Whether one `CREATE` or `ALTER` may name several users or roles.
    fn lists_created_principals(&self) -> bool {
        false
    }

    /// Whether a `SELECT` takes a `TOP` clause. Elsewhere `SELECT top(a)`
    /// calls a function named `top`.
    fn select_takes_top(&self) -> bool {
        false
    }

    /// Whether `INSERT` takes a `TOP (n) [PERCENT]` cap before its target
    /// (T-SQL). Elsewhere `INSERT top (a) VALUES …` names a table `top`.
    fn insert_takes_top(&self) -> bool {
        false
    }

    /// Whether `INSERT BULK name (column definitions)` is the bulk-load
    /// form a client sends before its rows (T-SQL, where `BULK` is
    /// reserved). Elsewhere `INSERT bulk …` names a table `bulk`.
    fn insert_takes_bulk(&self) -> bool {
        false
    }

    /// Whether the `INTO` keyword is optional in INSERT/REPLACE
    /// (`INSERT t (a) VALUES (1)`) (MySQL, BigQuery, T-SQL).
    fn supports_insert_optional_into(&self) -> bool {
        false
    }

    /// Whether the `INSERT ... SET col = expr, ...` assignment form is
    /// supported (MySQL).
    fn supports_insert_set_form(&self) -> bool {
        false
    }

    /// Whether `INSERT INTO t PARTITION (p, ...)` partition selection is
    /// supported between the target table and the column list (MySQL;
    /// Databricks' partition spec, `PARTITION (k = v, …)`).
    fn supports_insert_partition_clause(&self) -> bool {
        false
    }

    /// Whether an item of that `PARTITION ( … )` clause names a partition
    /// column, with the value the inserted rows take there where `= value`
    /// is written (Databricks), rather than a partition (MySQL).
    fn insert_partition_names_columns(&self) -> bool {
        false
    }

    /// Whether `INSERT INTO` / `INSERT OVERWRITE` may write `TABLE` before
    /// the target, and `INSERT OVERWRITE` names its target without `INTO`
    /// (Databricks: `INSERT OVERWRITE [TABLE] t …`).
    fn supports_insert_table_keyword(&self) -> bool {
        false
    }

    /// Whether `VALUE` is accepted as a synonym for `VALUES` in
    /// INSERT/REPLACE (MySQL). `VALUE` lexes as an identifier, so target
    /// capture must stop at it only when this is set.
    fn supports_insert_value_synonym(&self) -> bool {
        false
    }

    /// Table-ref index hints: `USE|FORCE|IGNORE INDEX|KEY [FOR JOIN|ORDER BY|
    /// GROUP BY] (idx, ...)` after a table reference (MySQL). FORCE/IGNORE lex
    /// as identifiers, so alias capture must stop at them only when this is set.
    fn supports_index_hints(&self) -> bool {
        false
    }

    /// Table-ref partition selection: `tbl PARTITION (p0, p1)` between the
    /// table name and the alias (MySQL). Disambiguated from window/DDL
    /// `PARTITION BY` by the immediately-following `(`.
    fn supports_table_partition_selection(&self) -> bool {
        false
    }

    /// Comma-offset LIMIT form: `LIMIT offset, count` (MySQL).
    fn supports_limit_comma_offset(&self) -> bool {
        false
    }

    /// `INTO OUTFILE 'file' [export options]` / `INTO DUMPFILE 'file'`
    /// targets on SELECT (MySQL). OUTFILE/DUMPFILE lex as identifiers.
    fn supports_select_into_outfile(&self) -> bool {
        false
    }

    /// Whether `SELECT ... FROM ... INTO target` (trailing INTO position,
    /// after FROM/WHERE/LIMIT) is accepted in addition to the standard
    /// post-projection position (MySQL, PL/pgSQL).
    fn supports_trailing_select_into(&self) -> bool {
        false
    }

    /// `LOCK IN SHARE MODE` locking-read clause on SELECT (MySQL 5.x
    /// synonym of `FOR SHARE`). All four words lex as identifiers/keywords
    /// that otherwise start a new statement.
    fn supports_lock_in_share_mode(&self) -> bool {
        false
    }

    /// `SEPARATOR 'str'` tail inside aggregate call arguments:
    /// `GROUP_CONCAT(x ORDER BY y SEPARATOR ', ')` (MySQL).
    fn supports_group_concat_separator(&self) -> bool {
        false
    }

    /// MySQL's and PostgreSQL's `TABLE tbl [ORDER BY col] [LIMIT n [OFFSET
    /// m]]` statement — a query-bearing shorthand for `SELECT * FROM tbl ...`. Routes a leading
    /// `TABLE` keyword to the query parser (standalone, set-op operand,
    /// subquery, INSERT source, CTAS body).
    fn supports_table_query_statement(&self) -> bool {
        false
    }

    /// Whether `CREATE EXTERNAL TABLE` is the dialect's `CREATE TABLE`
    /// (Databricks: a table whose files it does not own, in any of the
    /// statement's forms) rather than a statement of its own.
    fn external_table_is_create_table(&self) -> bool {
        false
    }

    /// What a grantee written with no keyword (`TO bob`) names.
    fn unqualified_grantee(&self) -> UnqualifiedGrantee {
        UnqualifiedGrantee::Role
    }

    /// Whether a principal (a user, role, group or other grantee, owner or
    /// member) may be named by a string (`TO 'bob'`, MySQL's `'bob'@'%'`).
    /// Where it may not, a string naming one is no statement of the dialect.
    fn principal_as_string(&self) -> bool {
        false
    }

    /// The principals every database or server holds without a statement
    /// creating them.
    fn builtin_principals(&self) -> &'static [BuiltinPrincipal] {
        &[]
    }

    /// MySQL `SET` grammar: user/system variable assignment (`=` / `:=`,
    /// multi-assign, `GLOBAL`/`SESSION`/`LOCAL` scope, `@@scope.var`) plus
    /// the keyword-led forms (NAMES, CHARACTER SET/CHARSET, PASSWORD, ROLE,
    /// DEFAULT ROLE, TRANSACTION). Routes `SET` to the MySQL set parser.
    fn supports_mysql_set_grammar(&self) -> bool {
        false
    }

    /// What a word right after `ALTER TABLE … DROP [IF EXISTS]` names,
    /// where it is not `COLUMN`.
    fn table_drop_name(&self) -> TableDropName {
        TableDropName::NoColumn
    }

    /// Whether an `ALTER TABLE … ADD [COLUMN]` with no parentheses adds one
    /// column: a comma after it starts another action, never another column.
    fn adds_one_column(&self) -> bool {
        false
    }

    /// `LOW_PRIORITY` / `IGNORE` (UPDATE) and `LOW_PRIORITY` / `QUICK` /
    /// `IGNORE` (DELETE) modifiers after the statement keyword (MySQL).
    /// All lex as identifiers, so target capture must stop at them only
    /// when this is set.
    fn supports_dml_modifiers(&self) -> bool {
        false
    }

    /// Multi-table UPDATE: `UPDATE t1 JOIN t2 ON ... SET ...` and the
    /// comma form `UPDATE t1, t2 SET ...` (MySQL). The target is a full
    /// table-reference list (joins + commas) rather than a single table.
    fn supports_multi_table_update(&self) -> bool {
        false
    }

    /// Multi-table DELETE: `DELETE t1, t2 FROM ...` and `DELETE t1.* FROM
    /// ...` target lists before the FROM clause (MySQL).
    fn supports_multi_table_delete(&self) -> bool {
        false
    }

    /// Whether `DELETE t …` may leave out `FROM` (SQL Server, BigQuery,
    /// Redshift).
    fn delete_from_optional(&self) -> bool {
        false
    }

    /// Single-table `UPDATE`/`DELETE` accept a trailing `ORDER BY ... LIMIT
    /// n` tail (MySQL / MariaDB).
    fn supports_update_delete_order_limit(&self) -> bool {
        false
    }

    /// The `GRANT` grammar shape this dialect uses. Defaults to the
    /// Snowflake-shaped `Standard` grammar.
    fn grant_grammar(&self) -> GrantGrammar {
        GrantGrammar::Standard
    }

    /// The procedure / function parameter grammar shape this dialect uses.
    /// Defaults to `name TYPE` (`NameThenType`).
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        ProcedureParamGrammar::NameThenType
    }
}

// ============================================================================
// Snowflake Dialect Implementation
// ============================================================================

/// Snowflake SQL dialect.
///
/// This is the primary (and currently only) dialect implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SnowflakeDialect;

impl Dialect for SnowflakeDialect {
    // "SELECT": `SELECT [ { ALL | DISTINCT } ] [ TOP <n> ]`.
    fn select_takes_top(&self) -> bool {
        true
    }

    // "Metadata columns": of the files a stage or an external table reads
    // (`METADATA$FILENAME`), and of a stream (`METADATA$ACTION`).
    fn is_system_column(&self, name: &str) -> bool {
        name.get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("METADATA$"))
    }

    // "SNOWFLAKE Database": the account's own usage, shared by Snowflake.
    fn is_system_relation(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        _name: &str,
    ) -> bool {
        is_one_of(database, &["SNOWFLAKE"]) || is_one_of(schema, &["INFORMATION_SCHEMA"])
    }

    // A Snowflake Scripting block may open with a `DECLARE` section, a block
    // nested in another's body too.
    fn status_variables(&self) -> &'static [&'static str] {
        // Snowflake Scripting Developer Guide: "Determining the number of
        // rows affected by DML commands", "Getting the query ID of the last
        // query", "Handling exceptions".
        &[
            "SQLROWCOUNT",
            "SQLFOUND",
            "SQLNOTFOUND",
            "SQLID",
            "SQLCODE",
            "SQLERRM",
            "SQLSTATE",
        ]
    }
    /// "A RESULTSET is a SQL data type that points to the result set of a
    /// query."
    fn variable_holds_rows(&self) -> bool {
        true
    }
    fn has_class_instances(&self) -> bool {
        true
    }
    fn declare_in_body_starts_block(&self) -> bool {
        true
    }
    // `ERROR_TABLE( <base_table_name> )`, `DYNAMIC_TABLE_REFRESH_BOUNDARY(
    // <object_name> )`, `DIRECTORY( @<stage_name> )`.
    fn names_read_relation(&self, function: &str, position: usize) -> bool {
        position == 0
            && matches!(
                AsciiUpper::new(function.trim()).as_str(),
                "ERROR_TABLE" | "DYNAMIC_TABLE_REFRESH_BOUNDARY" | "DIRECTORY"
            )
    }
    fn slash_slash_is_line_comment(&self) -> bool {
        true
    }
    // "WITH [ RECURSIVE ] <cte_name> ( <cte_column_list> ) AS ( anchorClause
    // UNION ALL recursiveClause )".
    fn cte_recursion_needs_keyword(&self) -> bool {
        false
    }
    fn routine_signature(&self) -> RoutineSignature {
        // DROP PROCEDURE: "For each argument defined for the procedure, the
        // data type for the argument must be specified." Snowflake
        // Scripting: "A stored procedure can't be overloaded by specifying
        // different argument types in the signature", where the argument
        // type is its mode: the page's `(a OUT NUMBER)` after
        // `(a IN NUMBER)` fails, the procedure already existing. Procedures
        // of one name and other data types are overloads.
        RoutineSignature::EveryType
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            // Snowflake Scripting: an output argument "is initialized with
            // the supplied value"; "The stored procedure takes an initial
            // value for the output argument". No function takes one.
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                function_place: ArgumentPlace::NotStated,
                ..ParameterBinding::IN
            },
            crate::ast::ProcedureParamMode::InOut | crate::ast::ProcedureParamMode::Variadic => {
                ParameterBinding::NOT_STATED
            }
        }
    }
    // "ARRAY( <element_type> [ NOT NULL ] )", "OBJECT( [ <key> <value_type> [
    // NOT NULL ] [ , <key> <value_type> [ NOT NULL ] ] [ , ... ] ] )", "MAP(
    // <key_type> , <value_type> [ NOT NULL ] )", "VECTOR( <type>, <dimension>
    // )".
    fn structured_types(&self) -> &'static [&'static str] {
        &["ARRAY", "OBJECT", "MAP", "VECTOR"]
    }
    // "DROP [ COLUMN ] [ IF EXISTS ] <col1_name> [, <col2_name> ... ]".
    fn table_drop_name(&self) -> TableDropName {
        TableDropName::Column
    }
    // "UNION [ ALL ] BY NAME": the inputs need not have the same columns; a
    // column one lacks is filled with NULL.
    fn set_by_name_mode(&self) -> SetByNameMode {
        SetByNameMode::Full
    }

    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        SNOWFLAKE_TYPE_SYNONYMS
    }
    // "VALUE: A VARIANT type column that represents a single row in the
    // external file" (Introduction to external tables).
    fn external_table_row_column(&self) -> Option<&'static str> {
        Some("VALUE")
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "DATE_FROM_PARTS",
            "DATE_TRUNC",
            "DAYOFMONTH",
            "DAYOFWEEK",
            "DAYOFYEAR",
            "LAST_DAY",
            "MD5",
            "MONTHS_BETWEEN",
            "SHA1",
            "SHA2",
            "SYSTIMESTAMP",
            "TIMEDIFF",
            "TIMESTAMPADD",
            "TIMESTAMPDIFF",
            "TO_DATE",
            "TO_DECIMAL",
            "TO_DOUBLE",
            "TO_NUMBER",
            "TO_NUMERIC",
            "TO_TIME",
            "TO_TIMESTAMP",
            "TO_TIMESTAMP_LTZ",
            "TO_TIMESTAMP_NTZ",
            "TO_TIMESTAMP_TZ",
            "TRY_TO_DATE",
            "TRY_TO_DECIMAL",
            "TRY_TO_DOUBLE",
            "TRY_TO_NUMBER",
            "TRY_TO_NUMERIC",
            "TRY_TO_TIME",
            "TRY_TO_TIMESTAMP",
            "UUID_STRING",
            "WEEK",
        ]
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "number",
            "decimal",
            "dec",
            "numeric",
            "int",
            "integer",
            "bigint",
            "smallint",
            "tinyint",
            "byteint",
            "float",
            "float4",
            "float8",
            "double",
            "double precision",
            "real",
        ]
    }
    fn drop_schema_drops_contents(&self) -> bool {
        true
    }
    /// `DROP SCHEMA` and `DROP DATABASE`: "RESTRICT returns a warning about
    /// existing foreign key references and does not drop the schema", of
    /// "foreign keys … that reference any tables in the schema".
    fn drop_restricts(&self) -> DropRestricts {
        DropRestricts::Referenced
    }
    fn procedure_runs_as_owner_by_default(&self) -> bool {
        true
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        SNOWFLAKE_ROUTINE_SYNONYMS
    }
    fn set_assigns(&self) -> SetAssigns {
        SetAssigns::SessionVariable
    }
    fn builtin_routines(&self) -> &'static [SystemRoutine] {
        SNOWFLAKE_BUILTIN_ROUTINES
    }
    fn user_functions_write(&self) -> bool {
        false // a UDF runs no DML; a procedure is called
    }
    /// "In a UDF, you can use SQL to execute queries only (not DML or DDL
    /// statements)." (Snowflake's "Choosing whether to write a stored
    /// procedure or a user-defined function").
    fn user_functions_run_statements(&self) -> bool {
        false
    }
    fn shown_settings(&self) -> &'static [ShownSetting] {
        SNOWFLAKE_SHOWN_SETTINGS
    }
    fn table_calls_may_run_procedures(&self) -> bool {
        true // `SELECT … FROM TABLE(proc(…))` selects from a stored procedure
    }
    fn table_procedures(&self) -> TableProcedures {
        TableProcedures::Queries
    }
    fn async_child_jobs(&self) -> bool {
        true // `ASYNC ( <query> )`, `ASYNC ( CALL … )`
    }
    /// "Recursively resumes a specified task and all its dependent tasks."
    /// (Snowflake's "SYSTEM$TASK_DEPENDENTS_ENABLE").
    fn task_resuming_routines(&self) -> &'static [&'static str] {
        &["SYSTEM$TASK_DEPENDENTS_ENABLE"]
    }
    fn builtin_function_schema(&self) -> Option<&'static str> {
        Some("INFORMATION_SCHEMA")
    }
    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::ListedOrder,
            typed_create_as: TypedCreateAs::NamesByPosition,
            shorter_column_list: ShorterColumnList::NotStated,
            database_level: DatabaseLevel::AboveSchema,
            temporary_tables: TemporaryTables::InSchema,
            cte_write_target: CteWriteTarget::NotStated,
            write_target_source: WriteTargetSource::BesideSources,
            default_search_path: DefaultSearchPath::SessionSchema,
            schema_after_catalog_change: SchemaAfterCatalogChange::CatalogDefault,
            pivot_column_names: PivotColumnNames::QuotedValue,
            values_column_names: ValuesColumnNames::Numbered {
                prefix: "column",
                first: 1,
            },
            routine_body_namespace: RoutineBodyNamespace::OwnersRightsProcedure,
            view_query_namespace: ViewQueryNamespace::ViewSchema,
            schema_holds: SchemaHolds {
                policies: true,
                tags: true,
                datasets: true,
                statistics: false,
            },
            renamed_object_schema: RenamedObjectSchema::NotStated,
            drop_table_dependents: DropTableDependents::DroppedUnlessRestrict,
            implied_not_null: ImpliedNotNull::Key,
            bare_clone: BareClone::Standard,
            bare_variable: BareVariable::Marked,
            cast_over_length: CastOverLength::Refused,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::Kept,
            loop_query: LoopQueryRuns::NotStated,
            definition_in_transaction: InTransaction::CommitsIt,
            truncate_in_transaction: InTransaction::PartOfIt,
            access_in_transaction: InTransaction::NotStated,
            temporary_in_transaction: InTransaction::NotStated,
            routine_transactions: RoutineTransactions::Scoped,
            raised_end: RaisedEnd::OwnRolledBack,
            raised_warning: RaisedWarning::NotStated,
            nested_begin: NestedBegin::Ignored,
            script_return: ScriptReturn::NotStated,
            dynamic_sql_variables: DynamicSqlVariables::NotStated,
            error_in_transaction: ErrorInTransaction::TransactionAbortOnError,
            end_below_call: EndBelowCall::NotStated,
            atomic_routines: AtomicRoutines::NotStated,
            trigger_transaction: TriggerTransaction::NotStated,
            session_rollback: SessionRollback::NotStated,
            trigger_names: TriggerNames::NotStated,
            // An alert's session is not stated: "The alerts are run by the
            // system service" (Snowflake's "Setting up alerts based on data
            // in Snowflake").
            scheduled_bodies: ScheduledBodies {
                tasks: ScheduledSession::OwnSession,
                ..ScheduledBodies::NOT_STATED
            },
            chain_outside: ChainOutside::NotStated,
            missing_savepoint: MissingSavepoint::NotStated,
            text_use: TextUse::Runs,
            run_session: RunSession::LASTS,
            owners_rights_session: OwnersRightsSession::Unchanged,
            unstated_rights: UnstatedRights::Owners,
        }
    }

    fn name(&self) -> &'static str {
        "snowflake"
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(snowflake_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        '"'
    }

    fn max_identifier_length(&self) -> Option<usize> {
        Some(255) // Snowflake limit
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        false // Snowflake converts unquoted identifiers to uppercase
    }

    fn extra_identifier_chars(&self) -> &'static [char] {
        &['$', '#'] // Snowflake allows $ and # in unquoted identifiers
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        false // Snowflake lexes "..." as quoted identifiers, not string literals.
              // Context-dependent string interpretation happens at execution, not tokenization.
    }

    fn supports_string_escapes(&self) -> bool {
        true // Snowflake supports \n, \t, \\, etc.
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        true // Snowflake: backslash escapes are always active in '...' strings
    }

    // ========================================================================
    // Client Driver Syntax
    // ========================================================================

    fn supports_snowsql_substitution(&self) -> bool {
        true // SnowSQL CLI substitutes &var / &{var} before execution
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        true
    }

    fn supports_cte(&self) -> bool {
        true
    }

    fn supports_lateral(&self) -> bool {
        true
    }

    fn supports_window_functions(&self) -> bool {
        true
    }

    fn supports_qualify(&self) -> bool {
        true // QUALIFY is Snowflake-specific
    }

    fn supports_sample(&self) -> bool {
        true // SAMPLE clause is Snowflake-specific
    }

    fn supports_time_travel(&self) -> bool {
        true // Time travel (AT/BEFORE) is Snowflake-specific
    }

    fn supports_pivot(&self) -> bool {
        true // PIVOT is supported
    }

    fn supports_unpivot(&self) -> bool {
        true // UNPIVOT is supported
    }

    fn supports_flatten(&self) -> bool {
        true // FLATTEN table function is Snowflake-specific
    }

    fn supports_values_as_table(&self) -> bool {
        true
    }

    fn is_table_valued_function(&self, _name: &str) -> bool {
        false // Snowflake uses TABLE(func()) or LATERAL FLATTEN()
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            "DATEADD" | "TIMEADD" | "TIMESTAMPADD" | "DATEDIFF" | "TIMEDIFF" | "TIMESTAMPDIFF"
            | "DATE_TRUNC" | "DATE_PART" => PART_FIRST,
            "LAST_DAY" => PART_SECOND,
            "TRUNC" => PART_SECOND_OF_TWO,
            _ => &[],
        }
    }

    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        use crate::ast::DatePart;
        Some(match AsciiUpper::new(word).as_str() {
            "Y" | "YY" | "YYY" | "YYYY" | "YR" | "YRS" => DatePart::Year,
            "MM" | "MON" | "MONS" => DatePart::Month,
            "D" | "DD" | "DAYOFMONTH" => DatePart::Day,
            "DOW" | "DW" => DatePart::DayOfWeek,
            "WEEKDAY_ISO" | "DOW_ISO" | "DW_ISO" => DatePart::DayOfWeekIso,
            "YEARDAY" | "DOY" | "DY" => DatePart::DayOfYear,
            "W" | "WK" | "WEEKOFYEAR" | "WOY" | "WY" => DatePart::Week,
            "WEEK_ISO" | "WEEKOFYEARISO" | "WEEKOFYEAR_ISO" => DatePart::IsoWeek,
            "Q" | "QTR" | "QTRS" => DatePart::Quarter,
            "H" | "HH" | "HR" | "HRS" => DatePart::Hour,
            "M" | "MI" | "MIN" | "MINS" => DatePart::Minute,
            "S" | "SEC" | "SECS" => DatePart::Second,
            "MS" | "MSEC" => DatePart::Millisecond,
            "US" | "USEC" => DatePart::Microsecond,
            "NS" | "NSEC" | "NANOSEC" | "NSECOND" | "NANOSECS" | "NSECONDS" => DatePart::Nanosecond,
            "TZH" => DatePart::TimezoneHour,
            "TZM" => DatePart::TimezoneMinute,
            _ => return DatePart::from_name(word),
        })
    }

    fn except_is_star_modifier(&self) -> bool {
        false // Snowflake uses EXCLUDE, not EXCEPT
    }

    fn supports_projection_exclude(&self) -> bool {
        false // Snowflake EXCLUDE is star-attached, not a trailing list clause
    }

    fn scripting_requires_begin(&self) -> bool {
        true // Snowflake: DECLARE...BEGIN...END is a single block
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        true // In Snowflake, || is string concatenation
    }

    fn supports_json_operators(&self) -> bool {
        false // Snowflake uses : for JSON access, not -> or ->>
    }

    fn supports_named_args_operator(&self) -> bool {
        true // Snowflake supports => for named arguments
    }

    fn supports_type_cast_operator(&self) -> bool {
        true // Snowflake also supports :: for type casting
    }

    fn supports_distinct_on(&self) -> bool {
        false // DISTINCT ON is PostgreSQL-specific
    }

    fn supports_returning(&self) -> bool {
        false // RETURNING is PostgreSQL-specific
    }

    fn supports_for_update(&self) -> bool {
        true // Snowflake supports FOR UPDATE for hybrid tables
    }
    // "Outer joins can be specified by using either the (+) syntax in the
    // WHERE clause or the OUTER JOIN keywords".
    fn supports_outer_join_marker(&self) -> bool {
        true
    }
    // "SEMANTIC_VIEW( [<namespace>.]<semantic_view_name> … )".
    fn supports_semantic_view(&self) -> bool {
        true
    }

    fn supports_for_update_nowait(&self) -> bool {
        true // Parse permissively - let Snowflake reject at execution if invalid
    }

    fn supports_for_update_wait(&self) -> bool {
        true // Parse permissively - let Snowflake reject at execution if invalid
    }

    // "String & binary data types", dollar-quoted string constants: `$$…$$`,
    // untagged; the lexer gives it as words.
    fn dollar_strings_written_as_words(&self) -> bool {
        true
    }

    // "Variables" (SET): a session variable is referenced as `$name`.
    fn dollar_name_is_session_variable(&self) -> bool {
        true
    }
}

// ============================================================================
// Type-erased Dialect for runtime polymorphism
// ============================================================================

/// Type-erased dialect reference.
///
/// This allows passing dialects around without generic parameters.
pub type DialectRef = Arc<dyn Dialect>;

/// What a grantee written with no keyword names in a dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnqualifiedGrantee {
    /// A role (PostgreSQL, Snowflake, …).
    Role,
    /// A user (Redshift).
    User,
    /// A user, a group or a service principal, told apart by how the name
    /// is written (Databricks, whose grants have no roles).
    Principal,
    /// A principal of a kind the statement does not say (SQL Server, whose
    /// users, roles and application roles are written alike and share one
    /// namespace).
    Unstated,
    /// An account, a user or a role, of a kind the statement does not say
    /// (MySQL, whose users and roles are accounts of one namespace, each
    /// written `'name'@'host'` or by its name).
    Account,
}

/// What a principal every database or server of a dialect holds is
/// ([`Dialect::builtin_principals`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinPrincipalKind {
    /// A database user.
    User,
    /// A database role.
    DatabaseRole,
    /// A server role.
    ServerRole,
}

/// A principal the dialect's documentation gives every database or server,
/// which no statement creates ([`Dialect::builtin_principals`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinPrincipal {
    /// Its name, as the documentation writes it; compared as the dialect
    /// compares a principal's name.
    pub name: &'static str,
    pub kind: BuiltinPrincipalKind,
}

const fn builtin(name: &'static str, kind: BuiltinPrincipalKind) -> BuiltinPrincipal {
    BuiltinPrincipal { name, kind }
}

/// SQL Server's built-in principals, as its documentation gives them:
/// "Principals (Database Engine)" (the `public` server role and database
/// role, the `dbo` and `guest` users, and `INFORMATION_SCHEMA` and `sys`,
/// which appear as users in catalog views), "Database-level roles" (the
/// fixed database roles) and "Server-level roles" (the fixed server roles).
const MSSQL_BUILTIN_PRINCIPALS: &[BuiltinPrincipal] = &[
    builtin("public", BuiltinPrincipalKind::DatabaseRole),
    builtin("public", BuiltinPrincipalKind::ServerRole),
    builtin("dbo", BuiltinPrincipalKind::User),
    builtin("guest", BuiltinPrincipalKind::User),
    builtin("INFORMATION_SCHEMA", BuiltinPrincipalKind::User),
    builtin("sys", BuiltinPrincipalKind::User),
    builtin("db_owner", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_securityadmin", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_accessadmin", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_backupoperator", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_ddladmin", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_datawriter", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_datareader", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_denydatawriter", BuiltinPrincipalKind::DatabaseRole),
    builtin("db_denydatareader", BuiltinPrincipalKind::DatabaseRole),
    builtin("sysadmin", BuiltinPrincipalKind::ServerRole),
    builtin("serveradmin", BuiltinPrincipalKind::ServerRole),
    builtin("securityadmin", BuiltinPrincipalKind::ServerRole),
    builtin("processadmin", BuiltinPrincipalKind::ServerRole),
    builtin("setupadmin", BuiltinPrincipalKind::ServerRole),
    builtin("bulkadmin", BuiltinPrincipalKind::ServerRole),
    builtin("diskadmin", BuiltinPrincipalKind::ServerRole),
    builtin("dbcreator", BuiltinPrincipalKind::ServerRole),
];

/// Resolve a dialect name string to a DialectRef.
///
/// Accepts: "snowflake" (default), "postgresql"/"postgres"/"pg",
/// "mysql", "bigquery"/"bq", "mssql"/"tsql"/"sqlserver".
///
/// Returns `None` for unrecognized values.
pub fn dialect_from_name(name: &str) -> Option<DialectRef> {
    match name.to_ascii_lowercase().as_str() {
        "snowflake" | "sf" => Some(snowflake()),
        "postgresql" | "postgres" | "pg" => Some(postgres()),
        "mysql" => Some(mysql()),
        "bigquery" | "bq" => Some(bigquery()),
        "databricks" | "dbx" | "spark" | "sparksql" => Some(databricks()),
        "mssql" | "tsql" | "sqlserver" => Some(mssql()),
        "redshift" | "rs" => Some(redshift()),
        _ => None,
    }
}

/// Create a Snowflake dialect reference.
pub fn snowflake() -> DialectRef {
    Arc::new(SnowflakeDialect)
}

// ============================================================================
// Identifier normalization
// ============================================================================
//
// Each dialect's case-sensitivity rules:
//
// | Dialect     | Unquoted identifiers         | Quoted identifiers        | Quote char        |
// |-------------|------------------------------|---------------------------|-------------------|
// | Snowflake   | Case-insensitive → UPPERCASE | Case-sensitive (preserve) | `"..."`           |
// | PostgreSQL  | Case-insensitive → lowercase | Case-sensitive (preserve) | `"..."`           |
// | Redshift    | Case-insensitive → lowercase | Case-sensitive (preserve) | `"..."`           |
// | MySQL       | Case-insensitive → UPPERCASE | Case-sensitive (preserve) | `` `...` ``       |
// | BigQuery    | Case-insensitive → UPPERCASE | Case-sensitive (preserve) | `` `...` ``       |
// | Databricks  | Case-insensitive → lowercase | Case-insensitive (fold)   | `` `...` ``       |
// | MSSQL       | Case-insensitive → UPPERCASE | Case-insensitive (fold)   | `"..."` / `[...]` |
//
// A quoted column name folds in MySQL and BigQuery too: quoting makes the
// case of a table's name significant there, never a column's.
//
// `LEXEGA_IDENTIFIER_CASE=ignore_quoted` folds quoted identifiers as well.

/// What a name names: whether quoting makes its case significant can
/// depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    /// A column, or a select item's alias.
    Column,
    /// An element of a column's value: `status` of `v:status`, a struct's
    /// field.
    Element,
    /// A part of a relation's name: server, database, schema, table.
    Relation,
    /// A name a query gives a relation: a table's alias, the name a
    /// reference is known by in its query (its own name where it has no
    /// alias), a CTE's name, a derived table's alias.
    TableAlias,
    /// A role, user or login.
    Principal,
    /// A part of a procedure's or a function's name.
    Routine,
    /// The name of an object that is no relation, routine or principal: an
    /// index, an event, a stage, a warehouse, a policy, an integration.
    Object,
}

/// How unquoted identifiers are case-folded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseFold {
    /// Fold to UPPERCASE (Snowflake, BigQuery, MySQL, MSSQL)
    Upper,
    /// Fold to lowercase (PostgreSQL, Databricks)
    Lower,
}

/// Whether quoted identifiers should be treated as case-insensitive.
/// Corresponds to Snowflake's QUOTED_IDENTIFIERS_IGNORE_CASE session parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotedHandling {
    /// Quoted identifiers are case-sensitive (default for all dialects)
    CaseSensitive,
    /// Quoted identifiers are case-insensitive (e.g., QUOTED_IDENTIFIERS_IGNORE_CASE=TRUE)
    CaseInsensitive,
}

/// Full normalization configuration derived from dialect + env overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizationConfig {
    /// How to fold unquoted identifiers
    pub fold: CaseFold,
    /// Whether a quoted relation or object name preserves case or is folded
    pub quoted: QuotedHandling,
    /// Whether a quoted principal name (a user, role or group) preserves
    /// case or is folded
    pub quoted_principals: QuotedHandling,
    /// Whether a quoted column name preserves case or is folded
    pub quoted_columns: QuotedHandling,
    /// Whether a quoted name a query gives a relation preserves case or is
    /// folded ([`NameKind::TableAlias`])
    pub quoted_aliases: QuotedHandling,
    /// Whether an unquoted relation name compares as written: MySQL, whose
    /// table and database names compare as written where
    /// `lower_case_table_names` is 0 (its Unix default), and BigQuery
    /// ("Dataset and table names are case-sensitive")
    pub relation_names_keep_case: bool,
    /// Whether an unquoted name a query gives a relation compares as
    /// written: MySQL ("table aliases are case-sensitive on Unix", a CTE's
    /// name and a derived table's alias alike)
    pub table_aliases_keep_case: bool,
    /// Whether an unquoted name of an element of a column's value compares as
    /// written: Snowflake ("the column name is case-insensitive but element
    /// names are case-sensitive"). BigQuery and Databricks compare a struct's
    /// without case, and a `JSON` or `VARIANT` value's as written: folded.
    pub element_names_keep_case: bool,
    /// Whether a quoted part of a routine's name preserves case or is folded
    pub quoted_routines: QuotedHandling,
    /// Whether a quoted routine name holding dots writes a qualified name
    /// (BigQuery's `` `dataset.routine` ``)
    pub quoted_name_is_path: bool,
    /// Whether every part of a routine's reference compares as written,
    /// quoted or bare (BigQuery); otherwise its qualifier compares as a
    /// relation's parts do and its own name by `quoted_routines`
    pub routine_names_keep_case: bool,
    /// Whether `"..."` is an identifier quote (Snowflake, PostgreSQL, MSSQL)
    pub double_quote_is_identifier: bool,
    /// Whether `` `...` `` is an identifier quote (BigQuery, MySQL, Databricks)
    pub backtick_is_identifier: bool,
    /// Whether `[...]` is an identifier quote (MSSQL)
    pub bracket_is_identifier: bool,
    /// Whether a select item's alias may be written as a string literal
    /// (`AS 'x'`; MSSQL, MySQL): [`normalize_string_name`] reads such a
    /// string, `'…'` or a `"…"` that is no identifier quote, as a quoted
    /// name of its value. [`normalize_identifier`] never strips a string's
    /// quotes.
    pub string_is_identifier: bool,
}

impl Default for NormalizationConfig {
    fn default() -> Self {
        // Snowflake defaults
        Self {
            fold: CaseFold::Upper,
            quoted: QuotedHandling::CaseSensitive,
            quoted_principals: QuotedHandling::CaseSensitive,
            quoted_columns: QuotedHandling::CaseSensitive,
            quoted_aliases: QuotedHandling::CaseSensitive,
            relation_names_keep_case: false,
            table_aliases_keep_case: false,
            element_names_keep_case: true,
            quoted_routines: QuotedHandling::CaseSensitive,
            quoted_name_is_path: false,
            routine_names_keep_case: false,
            double_quote_is_identifier: true,
            backtick_is_identifier: false,
            bracket_is_identifier: false,
            string_is_identifier: false,
        }
    }
}

impl NormalizationConfig {
    /// Create a normalization config for a given dialect name.
    pub fn from_dialect(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "postgresql" | "postgres" | "pg" => Self {
                fold: CaseFold::Lower,
                quoted: QuotedHandling::CaseSensitive,
                quoted_principals: QuotedHandling::CaseSensitive,
                quoted_columns: QuotedHandling::CaseSensitive,
                quoted_aliases: QuotedHandling::CaseSensitive,
                relation_names_keep_case: false,
                table_aliases_keep_case: false,
                element_names_keep_case: false,
                quoted_routines: QuotedHandling::CaseSensitive,
                quoted_name_is_path: false,
                routine_names_keep_case: false,
                double_quote_is_identifier: true,
                backtick_is_identifier: false,
                bracket_is_identifier: false,
                string_is_identifier: false,
            },
            // Redshift folds a name to lower case, quoted or not, while
            // `enable_case_sensitive_identifier` is off (the default): "ASCII
            // letters in delimited identifiers are case-insensitive and are
            // folded to lowercase". `"..."` is a quote.
            // Ref: https://docs.aws.amazon.com/redshift/latest/dg/r_names.html
            "redshift" | "rs" => Self {
                fold: CaseFold::Lower,
                quoted: QuotedHandling::CaseInsensitive,
                // A quoted user name keeps its case whatever the setting: "The
                // case of a username enclosed in double quotation marks is always
                // preserved".
                // Ref: https://docs.aws.amazon.com/redshift/latest/dg/r_enable_case_sensitive_identifier.html
                quoted_principals: QuotedHandling::CaseSensitive,
                quoted_columns: QuotedHandling::CaseInsensitive,
                quoted_aliases: QuotedHandling::CaseInsensitive,
                relation_names_keep_case: false,
                table_aliases_keep_case: false,
                element_names_keep_case: false,
                quoted_routines: QuotedHandling::CaseInsensitive,
                quoted_name_is_path: false,
                routine_names_keep_case: false,
                double_quote_is_identifier: true,
                backtick_is_identifier: false,
                bracket_is_identifier: false,
                string_is_identifier: false,
            },
            "mysql" => Self {
                fold: CaseFold::Upper,
                // MySQL: case sensitivity depends on lower_case_table_names server
                // variable and OS. Backticks don't control case. CaseSensitive
                // is the safer default (preserves case for backtick-quoted names).
                // Column names are case-insensitive whatever their quoting.
                quoted: QuotedHandling::CaseSensitive,
                quoted_principals: QuotedHandling::CaseSensitive,
                quoted_columns: QuotedHandling::CaseInsensitive,
                quoted_aliases: QuotedHandling::CaseSensitive,
                relation_names_keep_case: true,
                table_aliases_keep_case: true,
                element_names_keep_case: false,
                // Stored routine names are case-insensitive whatever their
                // quoting.
                quoted_routines: QuotedHandling::CaseInsensitive,
                quoted_name_is_path: false,
                routine_names_keep_case: false,
                double_quote_is_identifier: false, // MySQL "..." is a string literal
                backtick_is_identifier: true,
                bracket_is_identifier: false,
                string_is_identifier: true,
            },
            "bigquery" | "bq" => Self {
                fold: CaseFold::Upper,
                // BigQuery: column/alias names are case-insensitive, but table names
                // are case-sensitive by default (unless is_case_insensitive=TRUE).
                // Backticks don't control case — they're for reserved words/special chars.
                // We use CaseSensitive here so backtick-quoted table names preserve case
                // for catalog matching, which is the safer default.
                // Ref: https://cloud.google.com/bigquery/docs/reference/standard-sql/lexical#case_sensitivity
                quoted: QuotedHandling::CaseSensitive,
                quoted_principals: QuotedHandling::CaseSensitive,
                quoted_columns: QuotedHandling::CaseInsensitive,
                quoted_aliases: QuotedHandling::CaseInsensitive,
                relation_names_keep_case: true,
                table_aliases_keep_case: false,
                element_names_keep_case: false,
                // A routine's reference compares as written, quoted or bare
                // ("User-Defined Function names" are case-sensitive, and a
                // dataset's `isCaseInsensitive` "does not affect routine
                // references"), and a backtick-quoted path names its parts.
                // Ref: https://cloud.google.com/bigquery/docs/reference/rest/v2/datasets
                quoted_routines: QuotedHandling::CaseSensitive,
                quoted_name_is_path: true,
                routine_names_keep_case: true,
                double_quote_is_identifier: false, // BigQuery "..." is a string literal
                backtick_is_identifier: true,
                bracket_is_identifier: false,
                string_is_identifier: false,
            },
            "databricks" | "spark" => Self {
                fold: CaseFold::Lower,
                // Databricks: "Identifiers are case-insensitive when referenced"
                // Backticks are for special chars/reserved words, not case control.
                // Unity Catalog stores all object names as lowercase.
                // Ref: https://docs.databricks.com/en/sql/language-manual/sql-ref-identifiers.html
                quoted: QuotedHandling::CaseInsensitive,
                quoted_principals: QuotedHandling::CaseInsensitive,
                quoted_columns: QuotedHandling::CaseInsensitive,
                quoted_aliases: QuotedHandling::CaseInsensitive,
                relation_names_keep_case: false,
                table_aliases_keep_case: false,
                element_names_keep_case: false,
                quoted_routines: QuotedHandling::CaseInsensitive,
                quoted_name_is_path: false,
                routine_names_keep_case: false,
                double_quote_is_identifier: false, // Databricks "..." is a string literal
                backtick_is_identifier: true,
                bracket_is_identifier: false,
                string_is_identifier: false,
            },
            "mssql" | "tsql" | "sqlserver" => Self {
                fold: CaseFold::Upper,
                // MSSQL: case sensitivity is collation-dependent, not quote-dependent.
                // [brackets] and "double quotes" are for reserved words, not case control.
                // Every name compares as the default, case-insensitive collation does.
                quoted: QuotedHandling::CaseInsensitive,
                quoted_principals: QuotedHandling::CaseInsensitive,
                quoted_columns: QuotedHandling::CaseInsensitive,
                quoted_aliases: QuotedHandling::CaseInsensitive,
                relation_names_keep_case: false,
                table_aliases_keep_case: false,
                element_names_keep_case: false,
                quoted_routines: QuotedHandling::CaseInsensitive,
                quoted_name_is_path: false,
                routine_names_keep_case: false,
                double_quote_is_identifier: true,
                backtick_is_identifier: false,
                bracket_is_identifier: true,
                string_is_identifier: true,
            },
            // Snowflake is the default
            _ => Self::default(),
        }
    }

    /// Apply environment variable overrides (e.g., QUOTED_IDENTIFIERS_IGNORE_CASE).
    fn with_env_overrides(mut self) -> Self {
        if let Ok(raw) = std::env::var("LEXEGA_IDENTIFIER_CASE") {
            match raw.trim().to_ascii_lowercase().as_str() {
                "ignore_quoted" | "quoted_ignore_case" | "ignore-quoted" => {
                    self.quoted = QuotedHandling::CaseInsensitive;
                    self.quoted_principals = QuotedHandling::CaseInsensitive;
                    self.quoted_columns = QuotedHandling::CaseInsensitive;
                    self.quoted_aliases = QuotedHandling::CaseInsensitive;
                    self.quoted_routines = QuotedHandling::CaseInsensitive;
                }
                _ => {}
            }
        }
        self
    }

    /// `name`, a name of `kind`, as this configuration compares it: quotes
    /// stripped, folded unless quoted and case-sensitive for its kind.
    fn normalize(&self, name: &str, kind: NameKind) -> String {
        match (self.quoted_inner(name), self.keeps_case(kind)) {
            (Some(inner), _) => self.fold_quoted(&inner, kind),
            (None, true) => name.to_string(),
            (None, false) => self.fold_unquoted(name),
        }
    }

    /// The marks the dialect's identifier quoters write a name between:
    /// brackets in T-SQL.
    pub fn identifier_marks(&self) -> (char, char) {
        if self.bracket_is_identifier {
            ('[', ']')
        } else if self.double_quote_is_identifier {
            ('"', '"')
        } else {
            ('`', '`')
        }
    }

    /// `name` written as a quoted identifier, each closing mark in it doubled.
    pub fn quoted(&self, name: &str) -> String {
        let (open, close) = self.identifier_marks();
        let doubled = name.replace(close, &format!("{close}{close}"));
        format!("{open}{doubled}{close}")
    }

    /// Whether `name`, a name of `kind`, is compared alike written bare and
    /// in quotes.
    pub fn reads_bare_as_quoted(&self, name: &str, kind: NameKind) -> bool {
        self.normalize(name, kind) == self.fold_quoted(name, kind)
    }

    /// Whether a name of `kind` written bare is compared as written.
    fn keeps_case(&self, kind: NameKind) -> bool {
        match kind {
            NameKind::Relation => self.relation_names_keep_case,
            NameKind::TableAlias => self.table_aliases_keep_case,
            NameKind::Element => self.element_names_keep_case,
            NameKind::Column | NameKind::Principal | NameKind::Routine | NameKind::Object => false,
        }
    }

    /// The text inside `name`'s identifier quotes, where it is quoted.
    fn quoted_inner<'a>(&self, name: &'a str) -> Option<std::borrow::Cow<'a, str>> {
        quoted_name_text(name).filter(|_| match name.as_bytes().first() {
            Some(b'"') => self.double_quote_is_identifier,
            Some(b'`') => self.backtick_is_identifier,
            Some(_) | None => self.bracket_is_identifier,
        })
    }

    /// The parts the written parts `written` of a routine's name name
    /// ([`Self::qualified_parts`] with a routine's own name).
    fn routine_parts(&self, written: &[&str]) -> Vec<String> {
        self.qualified_parts(written, NameKind::Routine)
    }

    /// The parts the written parts `written` of the name of an object whose
    /// own name is of `own`, each as this configuration compares it: each
    /// part of a quoted path where the dialect reads a quoted name holding
    /// dots as one ([`Self::quoted_name_is_path`]); every part but the last,
    /// a schema or a database, as a relation's part is compared, the last as
    /// a name of `own`; each part of a routine's reference as written where
    /// the dialect compares one so ([`Self::routine_names_keep_case`]). A
    /// part written empty (`db..p`) is kept, empty.
    fn qualified_parts(&self, written: &[&str], own: NameKind) -> Vec<String> {
        let pieces = self.name_pieces(written);
        let last = pieces.len().saturating_sub(1);
        let routine = matches!(own, NameKind::Routine) && self.routine_names_keep_case;
        pieces
            .iter()
            .enumerate()
            .map(|(at, &(piece, in_path))| {
                let kind = match at == last {
                    true => own,
                    false => NameKind::Relation,
                };
                let quoted = match in_path {
                    true => Some(std::borrow::Cow::Borrowed(piece)),
                    false => self.quoted_inner(piece),
                };
                let as_written = routine || self.keeps_case(kind);
                match (quoted, as_written) {
                    (Some(inner), true) => inner.into_owned(),
                    (Some(inner), false) => self.fold_quoted(&inner, kind),
                    (None, true) => piece.to_string(),
                    (None, false) => self.fold_unquoted(piece),
                }
            })
            .collect()
    }

    /// Each piece of the written parts `written` of a name, and whether it
    /// is a piece of a quoted path: a quoted part holding dots is one piece
    /// per part where the dialect reads it as a path
    /// ([`Self::quoted_name_is_path`]).
    fn name_pieces<'a>(&self, written: &[&'a str]) -> Vec<(&'a str, bool)> {
        let mut pieces: Vec<(&str, bool)> = Vec::with_capacity(written.len());
        for part in written {
            let path = self.quoted_name_is_path
                && self.backtick_is_identifier
                && part.len() >= 2
                && part.starts_with('`')
                && part.ends_with('`');
            match part.get(1..part.len().saturating_sub(1)) {
                Some(inner) if path && inner.contains('.') => {
                    pieces.extend(inner.split('.').map(|piece| (piece, true)))
                }
                Some(_) | None => pieces.push((part, false)),
            }
        }
        pieces
    }

    /// The written parts `written` of a relation's name, a quoted path
    /// written as one part per piece, each quoted as the path was
    /// (BigQuery's `` `prod.core.orders` `` is `` `prod` ``, `` `core` ``,
    /// `` `orders` ``): the parts [`Self::relation_parts`] folds.
    fn relation_written_parts(&self, written: &[&str]) -> Vec<String> {
        self.name_pieces(written)
            .into_iter()
            .map(|(piece, in_path)| match in_path {
                true => format!("`{piece}`"),
                false => piece.to_string(),
            })
            .collect()
    }

    /// The parts the written parts `written` of a relation's name name,
    /// each as this configuration compares a relation's part: a quoted
    /// path read as its parts ([`Self::name_pieces`]).
    fn relation_parts(&self, written: &[&str]) -> Vec<String> {
        self.name_pieces(written)
            .into_iter()
            .map(|(piece, in_path)| match in_path {
                true => self.fold_quoted(piece, NameKind::Relation),
                false => self.normalize(piece, NameKind::Relation),
            })
            .collect()
    }

    /// The select item alias `name`, where it may be written as a string:
    /// a string, read by [`crate::lexer::decode_string_literal`] as
    /// `dialect` writes it, is a quoted name of its value where
    /// `string_is_identifier` holds; any other name as [`Self::normalize`]
    /// reads a column's.
    fn normalize_string(&self, name: &str, dialect: &dyn Dialect) -> String {
        let identifier_quoted = (self.double_quote_is_identifier && name.starts_with('"'))
            || (self.backtick_is_identifier && name.starts_with('`'))
            || (self.bracket_is_identifier && name.starts_with('['));
        if !self.string_is_identifier || identifier_quoted {
            return self.normalize(name, NameKind::Column);
        }
        match crate::lexer::decode_string_literal(name, dialect) {
            Some(string) if string.closed => self.fold_quoted(&string.value, NameKind::Column),
            Some(_) | None => self.normalize(name, NameKind::Column),
        }
    }

    /// A quoted name's text, kept where quoted names of `kind` are
    /// case-sensitive.
    fn fold_quoted(&self, inner: &str, kind: NameKind) -> String {
        let handling = match kind {
            NameKind::Column | NameKind::Element => self.quoted_columns,
            NameKind::Relation | NameKind::Object => self.quoted,
            NameKind::Principal => self.quoted_principals,
            NameKind::TableAlias => self.quoted_aliases,
            NameKind::Routine => self.quoted_routines,
        };
        match handling {
            QuotedHandling::CaseSensitive => inner.to_string(),
            QuotedHandling::CaseInsensitive => self.fold_unquoted(inner),
        }
    }

    /// A name folded as the dialect folds unquoted names.
    fn fold_unquoted(&self, name: &str) -> String {
        match self.fold {
            CaseFold::Upper => name.to_ascii_uppercase(),
            CaseFold::Lower => name.to_ascii_lowercase(),
        }
    }
}

// Per-thread normalization config.
//
// Ambient rather than a parameter because `normalize_identifier()` is called
// from `Hash`/`Eq`/`PartialEq` impls whose signatures cannot carry a config.
// Each thread has its own, so an analysis never reads the dialect of one
// running on another thread.
thread_local! {
    static NORM_CONFIG: std::cell::Cell<Option<ThreadNormalization>> =
        const { std::cell::Cell::new(None) };
}

/// A thread's folding: its dialect's own configuration, the one in force,
/// which is that with the environment's overrides applied, and whether a
/// dialect scope set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadNormalization {
    dialect: NormalizationConfig,
    in_force: NormalizationConfig,
    scoped: bool,
}

impl ThreadNormalization {
    /// The folding a dialect scope sets for `dialect`.
    pub fn scoped(dialect: NormalizationConfig) -> Self {
        Self {
            dialect,
            in_force: dialect.with_env_overrides(),
            scoped: true,
        }
    }

    /// The dialect's own configuration.
    pub fn dialect(&self) -> NormalizationConfig {
        self.dialect
    }

    /// The configuration names are folded under.
    pub fn in_force(&self) -> NormalizationConfig {
        self.in_force
    }
}

/// The current thread's folding; `None` where nothing has set it.
pub fn thread_normalization() -> Option<ThreadNormalization> {
    NORM_CONFIG.get()
}

/// Set the current thread's folding and return the one it replaces.
/// [`normalize_identifier`] folds names under it.
pub fn replace_thread_normalization(
    folding: Option<ThreadNormalization>,
) -> Option<ThreadNormalization> {
    NORM_CONFIG.replace(folding)
}

fn read_normalization_config() -> NormalizationConfig {
    // A name folded outside every scope is folded under no stated dialect.
    // A thread already unwinding is not made to panic again.
    debug_assert!(
        NORM_CONFIG.get().is_some_and(|folding| folding.scoped) || std::thread::panicking(),
        "a name was folded with no dialect scope open"
    );
    if let Some(folding) = NORM_CONFIG.get() {
        return folding.in_force;
    }

    // Nothing set the thread's folding: the default dialect's, with the
    // environment's overrides, kept for the thread.
    let dialect = NormalizationConfig::default();
    let folding = ThreadNormalization {
        dialect,
        in_force: dialect.with_env_overrides(),
        scoped: false,
    };
    NORM_CONFIG.set(Some(folding));
    folding.in_force
}

/// Check whether the thread's folding case-folds quoted identifiers of a
/// relation or a principal: the `LEXEGA_IDENTIFIER_CASE=ignore_quoted`
/// override is set, or the dialect's own folding does so (Databricks,
/// MSSQL). Then [`normalize_identifier`] case-folds quoted identifiers too,
/// and a caller folding names by its own rules reads this to agree with it.
pub fn is_ignore_quoted_active() -> bool {
    let config = read_normalization_config();
    config.quoted == QuotedHandling::CaseInsensitive
}

/// Normalize an identifier for case-insensitive comparison, as a part of a
/// relation's name or a principal's name is compared
/// ([`normalize_identifier_as`]).
///
/// Dialect-aware: recognizes double-quote, backtick, and bracket quoting
/// styles and folds unquoted identifiers according to the active dialect
/// (UPPERCASE for Snowflake/BigQuery/MySQL/MSSQL, lowercase for PostgreSQL/Databricks).
///
/// Quoted identifiers preserve case where the dialect says so. Set
/// `LEXEGA_IDENTIFIER_CASE=ignore_quoted` to fold them as well (mirrors
/// Snowflake's QUOTED_IDENTIFIERS_IGNORE_CASE).
///
/// Returns the normalized identifier (quotes stripped if present).
#[inline]
pub fn normalize_identifier(name: &str) -> String {
    read_normalization_config().normalize(name, NameKind::Relation)
}

/// `name`, a name of `kind`, as the thread's folding compares it: quotes
/// stripped, and folded as the dialect folds an unquoted name unless it is
/// quoted where quoting makes the case of such a name significant.
#[inline]
pub fn normalize_identifier_as(name: &str, kind: NameKind) -> String {
    read_normalization_config().normalize(name, kind)
}

/// The parts the written parts `written` of a routine's name name, each as
/// the thread's folding compares it (`NormalizationConfig::routine_parts`).
pub fn normalize_routine_name(written: &[&str]) -> Vec<String> {
    read_normalization_config().routine_parts(written)
}

/// The parts the written parts `written` of the name of an object whose
/// own name is of `own` name, each as the thread's folding compares it
/// (`NormalizationConfig::qualified_parts`).
pub fn normalize_qualified_name(written: &[&str], own: NameKind) -> Vec<String> {
    read_normalization_config().qualified_parts(written, own)
}

/// The text of `name`, written in double quotes, backticks or brackets: a
/// closing quote written twice is one of the name's (`"a""b"` is `a"b`).
/// `None` where it is written in none.
pub fn quoted_name_text(name: &str) -> Option<std::borrow::Cow<'_, str>> {
    let (close, twice) = match name.as_bytes() {
        [b'"', .., b'"'] => ("\"", "\"\""),
        [b'`', .., b'`'] => ("`", "``"),
        [b'[', .., b']'] => ("]", "]]"),
        _ => return None,
    };
    let inner = &name[1..name.len() - 1];
    Some(match inner.contains(twice) {
        true => std::borrow::Cow::Owned(inner.replace(twice, close)),
        false => std::borrow::Cow::Borrowed(inner),
    })
}

/// The text inside `name`'s identifier quotes, where the thread's dialect
/// reads `name` as a quoted identifier (`"x"`, `` `x` ``, `[x]`).
pub fn identifier_quoted_inner(name: &str) -> Option<std::borrow::Cow<'_, str>> {
    read_normalization_config().quoted_inner(name)
}

/// The written parts `written` of a relation's name, a quoted path written
/// as one quoted part per piece under the thread's dialect
/// (`NormalizationConfig::relation_written_parts`).
pub fn relation_written_parts(written: &[&str]) -> Vec<String> {
    read_normalization_config().relation_written_parts(written)
}

/// The parts the written parts `written` of a relation's name name, each
/// as the thread's folding compares it: BigQuery's `` `project.dataset.table` ``
/// is three parts (`NormalizationConfig::relation_parts`).
pub fn normalize_relation_name(written: &[&str]) -> Vec<String> {
    read_normalization_config().relation_parts(written)
}

/// [`normalize_routine_name`] as `dialect` compares the parts, whatever the
/// thread's folding: the parser runs outside any scope.
pub(crate) fn normalize_routine_name_in(dialect: &dyn Dialect, written: &[&str]) -> Vec<String> {
    NormalizationConfig::from_dialect(dialect.name())
        .with_env_overrides()
        .routine_parts(written)
}

/// The tables and views of PostgreSQL 16's `pg_catalog`.
const POSTGRESQL_SYSTEM_RELATIONS: &[&str] = &[
    "pg_aggregate",
    "pg_am",
    "pg_amop",
    "pg_amproc",
    "pg_attrdef",
    "pg_attribute",
    "pg_auth_members",
    "pg_authid",
    "pg_available_extension_versions",
    "pg_available_extensions",
    "pg_backend_memory_contexts",
    "pg_cast",
    "pg_class",
    "pg_collation",
    "pg_config",
    "pg_constraint",
    "pg_conversion",
    "pg_cursors",
    "pg_database",
    "pg_db_role_setting",
    "pg_default_acl",
    "pg_depend",
    "pg_description",
    "pg_enum",
    "pg_event_trigger",
    "pg_extension",
    "pg_file_settings",
    "pg_foreign_data_wrapper",
    "pg_foreign_server",
    "pg_foreign_table",
    "pg_group",
    "pg_hba_file_rules",
    "pg_ident_file_mappings",
    "pg_index",
    "pg_indexes",
    "pg_inherits",
    "pg_init_privs",
    "pg_language",
    "pg_largeobject",
    "pg_largeobject_metadata",
    "pg_locks",
    "pg_matviews",
    "pg_namespace",
    "pg_opclass",
    "pg_operator",
    "pg_opfamily",
    "pg_parameter_acl",
    "pg_partitioned_table",
    "pg_policies",
    "pg_policy",
    "pg_prepared_statements",
    "pg_prepared_xacts",
    "pg_proc",
    "pg_publication",
    "pg_publication_namespace",
    "pg_publication_rel",
    "pg_publication_tables",
    "pg_range",
    "pg_replication_origin",
    "pg_replication_origin_status",
    "pg_replication_slots",
    "pg_rewrite",
    "pg_roles",
    "pg_rules",
    "pg_seclabel",
    "pg_seclabels",
    "pg_sequence",
    "pg_sequences",
    "pg_settings",
    "pg_shadow",
    "pg_shdepend",
    "pg_shdescription",
    "pg_shmem_allocations",
    "pg_shseclabel",
    "pg_stat_activity",
    "pg_stat_all_indexes",
    "pg_stat_all_tables",
    "pg_stat_archiver",
    "pg_stat_bgwriter",
    "pg_stat_database",
    "pg_stat_database_conflicts",
    "pg_stat_gssapi",
    "pg_stat_io",
    "pg_stat_progress_analyze",
    "pg_stat_progress_basebackup",
    "pg_stat_progress_cluster",
    "pg_stat_progress_copy",
    "pg_stat_progress_create_index",
    "pg_stat_progress_vacuum",
    "pg_stat_recovery_prefetch",
    "pg_stat_replication",
    "pg_stat_replication_slots",
    "pg_stat_slru",
    "pg_stat_ssl",
    "pg_stat_subscription",
    "pg_stat_subscription_stats",
    "pg_stat_sys_indexes",
    "pg_stat_sys_tables",
    "pg_stat_user_functions",
    "pg_stat_user_indexes",
    "pg_stat_user_tables",
    "pg_stat_wal",
    "pg_stat_wal_receiver",
    "pg_stat_xact_all_tables",
    "pg_stat_xact_sys_tables",
    "pg_stat_xact_user_functions",
    "pg_stat_xact_user_tables",
    "pg_statio_all_indexes",
    "pg_statio_all_sequences",
    "pg_statio_all_tables",
    "pg_statio_sys_indexes",
    "pg_statio_sys_sequences",
    "pg_statio_sys_tables",
    "pg_statio_user_indexes",
    "pg_statio_user_sequences",
    "pg_statio_user_tables",
    "pg_statistic",
    "pg_statistic_ext",
    "pg_statistic_ext_data",
    "pg_stats",
    "pg_stats_ext",
    "pg_stats_ext_exprs",
    "pg_subscription",
    "pg_subscription_rel",
    "pg_tables",
    "pg_tablespace",
    "pg_timezone_abbrevs",
    "pg_timezone_names",
    "pg_transform",
    "pg_trigger",
    "pg_ts_config",
    "pg_ts_config_map",
    "pg_ts_dict",
    "pg_ts_parser",
    "pg_ts_template",
    "pg_type",
    "pg_user",
    "pg_user_mapping",
    "pg_user_mappings",
    "pg_views",
];

/// Tables and views Redshift adds to `pg_catalog` ("System tables and views").
const REDSHIFT_SYSTEM_RELATIONS: &[&str] = &[
    "stl_query",
    "stv_inflight",
    "stv_recents",
    "stv_sessions",
    "svv_table_info",
];

/// "System Compatibility Views": found from every schema.
const MSSQL_COMPATIBILITY_VIEWS: &[&str] = &[
    "sysaltfiles",
    "syscacheobjects",
    "syscharsets",
    "syscolumns",
    "syscomments",
    "sysconfigures",
    "sysconstraints",
    "syscscontainers",
    "syscurconfigs",
    "syscursorcolumns",
    "syscursorrefs",
    "syscursors",
    "syscursortables",
    "sysdatabases",
    "sysdepends",
    "sysdevices",
    "sysfilegroups",
    "sysfiles",
    "sysforeignkeys",
    "sysfulltextcatalogs",
    "sysindexes",
    "sysindexkeys",
    "syslanguages",
    "syslockinfo",
    "syslogins",
    "sysmembers",
    "sysmessages",
    "sysobjects",
    "sysoledbusers",
    "sysopentapes",
    "sysperfinfo",
    "syspermissions",
    "sysprocesses",
    "sysprotects",
    "sysreferences",
    "sysremotelogins",
    "sysservers",
    "systypes",
    "sysusers",
];

/// Whether `written` is one of `names`, in any case.
fn is_one_of(written: Option<&str>, names: &[&str]) -> bool {
    written.is_some_and(|written| names.iter().any(|name| name.eq_ignore_ascii_case(written)))
}

/// Whether `name` starts with one of `prefixes`, in any case.
fn starts_with_one_of(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    })
}

/// Whether `name` is letters, digits and `_` alone, no digit first: a name
/// that needs no quotes.
fn is_plain_word(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Whether `written`, a part of a routine's qualifier as `dialect` compares
/// one ([`normalize_routine_name`]), names `system`, written bare.
fn names_qualifier(dialect: &dyn Dialect, written: &str, system: &str) -> bool {
    // Folding changes the case of a name written bare, and nothing else.
    written.eq_ignore_ascii_case(system)
        && normalize_routine_name_in(dialect, &[system, "_"])
            .first()
            .is_some_and(|folded| folded == written)
}

/// A select item's alias `name` as the thread's folding compares it, where
/// the alias may be written as a string (`'x'`, `N'x'`, MySQL's `"x"`;
/// [`NormalizationConfig::string_is_identifier`]): the string is read by
/// [`crate::lexer::decode_string_literal`] as `dialect` writes it, and its
/// value folded as a quoted column name's. Any other name as
/// [`normalize_identifier_as`] folds a column's.
pub fn normalize_string_name(name: &str, dialect: &dyn Dialect) -> String {
    read_normalization_config().normalize_string(name, dialect)
}

/// `name`, a name of `kind`, normalized as [`normalize_identifier_as`]
/// does inside a scope of `dialect`, whatever the thread's folding: the
/// parser runs outside any scope and reads a name by its own dialect.
pub(crate) fn normalize_identifier_in(dialect: &dyn Dialect, name: &str, kind: NameKind) -> String {
    NormalizationConfig::from_dialect(dialect.name())
        .with_env_overrides()
        .normalize(name, kind)
}

/// `name`, a name of `kind` as written, folded as the dialect called
/// `dialect_name` compares names, whatever the thread's folding.
pub fn normalize_name_as_dialect(dialect_name: &str, name: &str, kind: NameKind) -> String {
    NormalizationConfig::from_dialect(dialect_name)
        .with_env_overrides()
        .normalize(name, kind)
}

// ============================================================================
// PostgreSQL Dialect
// ============================================================================

/// PostgreSQL dialect implementation
#[derive(Debug, Clone, Copy)]
pub struct PostgresDialect;

/// Whether PL/pgSQL's type `name` is a row's: `record`, or the row type of a
/// table or a cursor.
fn plpgsql_row_type(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    name == "record" || name.ends_with("%rowtype")
}

const POSTGRES_SYSTEM_COLUMNS: [&str; 6] = ["tableoid", "xmin", "cmin", "xmax", "cmax", "ctid"];

impl Dialect for PostgresDialect {
    fn drops_key_parentheses(&self) -> bool {
        true
    }
    fn schema_elements(&self) -> SchemaElements {
        SchemaElements::UpToTerminator
    }
    // "String Constants": two that are only apart by white space with a line
    // break "are concatenated and effectively treated as if the string had been
    // written as one constant".
    fn adjacent_string_literals_join(&self) -> bool {
        true
    }

    // "System Columns".
    fn is_system_column(&self, name: &str) -> bool {
        POSTGRES_SYSTEM_COLUMNS
            .iter()
            .any(|column| name.eq_ignore_ascii_case(column))
    }

    // "Data Types": network addresses, bits, points and shapes, ranges of
    // numbers and days. Not `money`, which writes the locale's marks.
    fn plain_types(&self) -> &'static [&'static str] {
        &[
            "interval",
            "inet",
            "cidr",
            "macaddr",
            "macaddr8",
            "bit",
            "bit varying",
            "varbit",
            "point",
            "line",
            "lseg",
            "box",
            "path",
            "polygon",
            "circle",
            "int4range",
            "int8range",
            "numrange",
            "daterange",
            "pg_lsn",
        ]
    }

    // jsonb - text → jsonb.
    fn minus_gives_a_plain_value(&self) -> bool {
        false
    }

    // "System Catalogs": in `pg_catalog`, searched before the path's schemas;
    // "their names begin with pg_".
    fn is_system_relation(
        &self,
        _database: Option<&str>,
        schema: Option<&str>,
        name: &str,
    ) -> bool {
        is_one_of(schema, &["pg_catalog", "information_schema", "pg_toast"])
            || starts_with_one_of(name, &["pg_"])
    }
    fn schema_of_system_relation(&self, name: &str) -> Option<&'static str> {
        is_one_of(Some(name), POSTGRESQL_SYSTEM_RELATIONS).then_some("pg_catalog")
    }

    // PL/pgSQL has no `DECLARE` statement: it opens a block, a subblock too.
    fn status_variables(&self) -> &'static [&'static str] {
        // PostgreSQL documentation, PL/pgSQL: "Obtaining the Result Status",
        // "Obtaining Information about an Error", "Trigger Functions".
        &[
            "FOUND",
            "SQLSTATE",
            "SQLERRM",
            "TG_NAME",
            "TG_WHEN",
            "TG_LEVEL",
            "TG_OP",
            "TG_RELID",
            "TG_RELNAME",
            "TG_TABLE_NAME",
            "TG_TABLE_SCHEMA",
            "TG_NARGS",
            "TG_ARGV",
            "TG_EVENT",
            "TG_TAG",
        ]
    }
    fn declare_in_body_starts_block(&self) -> bool {
        true
    }
    /// "pg_catalog is always effectively part of the search path. If it is
    /// not named explicitly in the path then it is implicitly searched
    /// before searching the path's schemas"; "If the search path finds
    /// multiple functions of identical argument types, only the one
    /// appearing earliest in the path is considered. Functions of different
    /// argument types are considered on an equal footing regardless of
    /// search path position."
    fn builtin_namesake(&self) -> BuiltinNamesake {
        BuiltinNamesake::ByArgumentTypes
    }
    fn declare_starts_block(&self) -> bool {
        false // a top-level DECLARE is the SQL cursor command
    }
    // "The operator ~~ is equivalent to LIKE, and ~~* corresponds to ILIKE.
    // There are also !~~ and !~~* operators".
    fn supports_tilde_like_operators(&self) -> bool {
        true
    }
    // "PostgreSQL allows user-defined types to take one or more simple
    // constants or identifiers as modifiers."
    fn type_modifiers_take_names(&self) -> bool {
        true
    }
    // "ADD [ COLUMN ] [ IF NOT EXISTS ] column_name data_type …", in "action
    // [, ... ]".
    fn adds_one_column(&self) -> bool {
        true
    }
    // "DROP [ COLUMN ] [ IF EXISTS ] column_name [ RESTRICT | CASCADE ]".
    fn table_drop_name(&self) -> TableDropName {
        TableDropName::Column
    }
    fn end_commits_transaction(&self) -> bool {
        true
    }
    fn abort_rolls_back(&self) -> bool {
        true
    }
    fn session_database(&self) -> SessionDatabase {
        SessionDatabase::Fixed
    }
    // Select-list set-returning functions run in lockstep.
    fn select_list_generators(&self) -> SelectListGenerators {
        SelectListGenerators::RowsFrom
    }
    fn shown_settings(&self) -> &'static [ShownSetting] {
        POSTGRES_SHOWN_SETTINGS
    }
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        POSTGRES_TYPE_SYNONYMS
    }
    fn builtin_type_schema(&self) -> Option<&'static str> {
        Some("pg_catalog")
    }
    // "Quoting an identifier also makes it case-sensitive, whereas unquoted
    // names are always folded to lower case"; "The type "char" (note the
    // quotes) is different from char(1)" (Lexical Structure, Character Types).
    fn quoted_type_reads_bare(&self, name: &str) -> bool {
        is_plain_word(name) && !name.contains(|c: char| c.is_ascii_uppercase()) && name != "char"
    }
    // SELECT, "SELECT List": "If the item's expression is a simple column
    // reference then the chosen name is the same as that column's name. In
    // more complex cases a function or type name may be used". Read on
    // PostgreSQL 16: `x.c::regclass` is `c`, `format(…)` is `format`; its
    // `FigureColname` (parse_target.c) states the rule in full.
    fn item_naming(&self) -> ItemNaming {
        ItemNaming::WhatItHolds {
            extract: "extract",
            type_names: POSTGRES_CATALOG_TYPE_NAMES,
        }
    }
    // "Record variables": `name RECORD`; "Row Types": `name table%ROWTYPE`.
    fn type_holds_a_row(&self, name: &str) -> bool {
        plpgsql_row_type(name)
    }
    // "Object Identifier Types": "the output functions will use double quotes if
    // needed to make the output be a valid SQL identifier". An operator's name
    // is no identifier.
    fn quoted_name_types(&self) -> &'static [&'static str] {
        &[
            "regclass",
            "regcollation",
            "regconfig",
            "regdatabase",
            "regdictionary",
            "regnamespace",
            "regproc",
            "regprocedure",
            "regrole",
            "regtype",
        ]
    }
    // "System Catalog Information Functions": each reconstructs a command or a
    // part of one. Read on PostgreSQL 16 of objects whose names and strings
    // hold quotes: each was written quoted.
    fn written_clause(&self, name: &str, arguments: usize) -> Option<WrittenClause> {
        let written = match (name.to_ascii_lowercase().as_str(), arguments) {
            ("format_type" | "pg_get_serial_sequence", 2) => WrittenClause::Name,
            ("pg_get_function_identity_arguments" | "pg_get_function_result", 1) => {
                WrittenClause::Name
            }
            ("pg_get_function_arguments", 1) => WrittenClause::Name,
            ("pg_get_expr", 2 | 3) | ("pg_get_indexdef", 3) => WrittenClause::Expression,
            ("pg_get_constraintdef", 1 | 2) => WrittenClause::Constraint,
            ("pg_get_viewdef", 1 | 2) => WrittenClause::Query,
            ("pg_get_indexdef", 1) => WrittenClause::Index,
            ("pg_get_triggerdef", 1 | 2) => WrittenClause::Trigger,
            ("pg_get_functiondef", 1) => WrittenClause::Function,
            ("pg_get_partkeydef", 1) => WrittenClause::PartitionKey,
            (_, _) => return None,
        };
        Some(written)
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "AGE",
            "ARRAY_LENGTH",
            "CARDINALITY",
            "CLOCK_TIMESTAMP",
            "CURRVAL",
            "DATE_TRUNC",
            "GEN_RANDOM_UUID",
            "HASHTEXT",
            "LASTVAL",
            "MAKE_DATE",
            "MAKE_TIMESTAMP",
            "MD5",
            "NEXTVAL",
            "PG_BACKEND_PID",
            "STATEMENT_TIMESTAMP",
            "STRPOS",
            "TO_DATE",
            "TO_NUMBER",
            "TO_TIMESTAMP",
            "TRANSACTION_TIMESTAMP",
            "TXID_CURRENT",
        ]
    }
    // "Packaging Related Objects into an Extension": `@extschema@` and
    // `@extschema:name@` are "replaced by the actual target schema's name
    // (double-quoted if necessary) before the script is executed", `@extowner@`
    // by "the (suitably quoted) name of the user".
    fn substituted_name(&self, text: &str) -> Option<usize> {
        let word = text.strip_prefix('@')?;
        let end = word.find('@')?;
        let word = &word[..end];
        let named = word.strip_prefix("extschema:").is_some_and(|extension| {
            !extension.is_empty()
                && extension
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        });
        (named || word == "extschema" || word == "extowner").then_some(end + 2)
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "smallint",
            "int2",
            "integer",
            "int",
            "int4",
            "bigint",
            "int8",
            "numeric",
            "decimal",
            "real",
            "float4",
            "float",
            "double precision",
            "float8",
            "smallserial",
            "serial2",
            "serial",
            "serial4",
            "bigserial",
            "serial8",
            // "Object Identifier Types": "implemented as an unsigned
            // four-byte integer"; "tid" and the aliases are not numbers.
            "oid",
            "xid",
            "xid8",
            "cid",
        ]
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        POSTGRES_ROUTINE_SYNONYMS
    }
    fn supports_trailing_select_into(&self) -> bool {
        true
    }

    fn psql_meta_commands(&self) -> bool {
        true
    }

    fn supports_table_query_statement(&self) -> bool {
        true
    }

    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::ListedOrder,
            typed_create_as: TypedCreateAs::NamesByPosition,
            shorter_column_list: ShorterColumnList::NamesTheFirst,
            database_level: DatabaseLevel::NotStated,
            temporary_tables: TemporaryTables::SessionSchema {
                name: Some("pg_temp"),
            },
            cte_write_target: CteWriteTarget::NotStated,
            write_target_source: WriteTargetSource::BesideSources,
            default_search_path: DefaultSearchPath::Schemas(&["public"]),
            schema_after_catalog_change: SchemaAfterCatalogChange::NotStated,
            pivot_column_names: PivotColumnNames::NotStated,
            values_column_names: ValuesColumnNames::Numbered {
                prefix: "column",
                first: 1,
            },
            routine_body_namespace: RoutineBodyNamespace::NotStated,
            view_query_namespace: ViewQueryNamespace::Session,
            schema_holds: SchemaHolds {
                statistics: true,
                ..SchemaHolds::NONE
            },
            renamed_object_schema: RenamedObjectSchema::OwnSchema,
            drop_table_dependents: DropTableDependents::RestrictedUnlessCascade,
            implied_not_null: ImpliedNotNull::KeyAndIdentity,
            bare_clone: BareClone::NotStated,
            bare_variable: BareVariable::NotStated,
            cast_over_length: CastOverLength::Cut,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::RolledBack,
            // A `FOR … IN query LOOP` runs its query once (checked on
            // PostgreSQL 16: a loop inserting into the table it reads passes
            // once per row the query found, and one dropping it fails).
            loop_query: LoopQueryRuns::OnceAtStart,
            definition_in_transaction: InTransaction::PartOfIt,
            truncate_in_transaction: InTransaction::PartOfIt,
            access_in_transaction: InTransaction::PartOfIt,
            temporary_in_transaction: InTransaction::PartOfIt,
            routine_transactions: RoutineTransactions::Chained,
            raised_end: RaisedEnd::OwnRolledBack,
            raised_warning: RaisedWarning::NotStated,
            nested_begin: NestedBegin::Ignored,
            script_return: ScriptReturn::NotStated,
            dynamic_sql_variables: DynamicSqlVariables::NoneOfTheScripts,
            error_in_transaction: ErrorInTransaction::Aborted,
            end_below_call: EndBelowCall::Fails,
            atomic_routines: AtomicRoutines::SetOrSecurityDefiner,
            trigger_transaction: TriggerTransaction::NotStated,
            session_rollback: SessionRollback::Undone,
            trigger_names: TriggerNames::Table,
            scheduled_bodies: ScheduledBodies::NOT_STATED,
            chain_outside: ChainOutside::Raises,
            missing_savepoint: MissingSavepoint::Raises,
            text_use: TextUse::Runs,
            run_session: RunSession::LASTS,
            owners_rights_session: OwnersRightsSession::NotStated,
            unstated_rights: UnstatedRights::NotStated,
        }
    }

    // ---- Statement grammar shape (see trait docs) ----
    fn supports_session_config_set(&self) -> bool {
        true
    }
    fn supports_prepared_statement_execution(&self) -> bool {
        true
    }
    fn supports_plpgsql_dynamic_execute(&self) -> bool {
        true // EXECUTE <expr> [INTO [STRICT] tgt] [USING …] (PL/pgSQL)
    }
    fn return_adds_rows(&self) -> bool {
        true
    }
    fn expressions_run_as_queries(&self) -> bool {
        true // PL/pgSQL: "an expression is converted to a SELECT command"
    }
    fn routine_signature(&self) -> RoutineSignature {
        // Checked on PostgreSQL 16: `p(a int, OUT r text)` after `p(a int,
        // OUT r int)` fails ("already exists with same argument types"),
        // for a procedure and a function, and `DROP PROCEDURE p(int)` drops
        // the first.
        RoutineSignature::InputTypes
    }
    fn unmarked_procedure_drop(&self) -> UnmarkedProcedureDrop {
        // DROP PROCEDURE: "it is also allowed to write all the argument
        // data types (including those of OUT arguments) without any argmode
        // markers"; "The DROP command will attempt the lookup both ways".
        // Checked on PostgreSQL 16: `DROP PROCEDURE p(text, text)` drops
        // `p(s OUT text, t text)`, and `p(IN text, IN text)` drops nothing;
        // `DROP FUNCTION` looks a function up by its input types alone.
        UnmarkedProcedureDrop::SignatureOrEveryType
    }
    /// "If more than one trigger is defined for the same event on the same
    /// relation, the triggers will be fired in alphabetical order by trigger
    /// name" ("Overview of Trigger Behavior").
    fn trigger_order(&self) -> TriggerOrder {
        TriggerOrder::Name
    }
    fn signature_type_modifiers(&self) -> SignatureTypeModifiers {
        // CREATE FUNCTION, Notes: "parenthesized type modifiers (e.g., the
        // precision field for type numeric) are discarded by CREATE
        // FUNCTION. Thus for example CREATE FUNCTION foo (varchar(10)) ...
        // is exactly the same as CREATE FUNCTION foo (varchar) ..."
        SignatureTypeModifiers::Discarded
    }
    fn operand_evaluation(&self) -> OperandEvaluation {
        // 4.2.14: "The order of evaluation of subexpressions is not
        // defined. ... SELECT true OR somefunc(); then somefunc() would
        // (probably) not be called at all. The same would be the case if
        // one wrote: SELECT somefunc() OR true;"
        OperandEvaluation::AnyMaySkip
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            // 38.5: "output parameters are not included in the calling
            // argument list when invoking such a function"; CALL: "Arguments
            // must be supplied for all procedure parameters that lack
            // defaults, including OUT parameters. However, arguments matching
            // OUT parameters are not evaluated".
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                statement_place: ArgumentPlace::Taken,
                function_place: ArgumentPlace::NotTaken,
                entry: EntryValue::Other,
            },
            crate::ast::ProcedureParamMode::InOut => ParameterBinding::IN,
            // CREATE FUNCTION: "all the actual arguments at or beyond the
            // VARIADIC position are gathered up into a one-dimensional array".
            crate::ast::ProcedureParamMode::Variadic => ParameterBinding {
                statement_place: ArgumentPlace::Rest,
                function_place: ArgumentPlace::Rest,
                entry: EntryValue::Other,
            },
        }
    }
    fn keyword_labels(&self) -> bool {
        true
    }
    fn raise_severity_levels(&self) -> &'static [&'static str] {
        &["DEBUG", "LOG", "INFO", "NOTICE", "WARNING", "EXCEPTION"]
    }
    fn format_function_builds_sql(&self) -> bool {
        true // format('… %I/%L/%s …', args) — canonical PL/pgSQL SQL-template builder
    }
    fn dynamic_sql_identifier_quoting_functions(&self) -> &'static [&'static str] {
        &["quote_ident"]
    }
    fn dynamic_sql_literal_quoting_functions(&self) -> &'static [&'static str] {
        &["quote_literal", "quote_nullable"]
    }
    fn user_functions_run_sql_text(&self) -> bool {
        true // a PL/pgSQL function's `EXECUTE` runs text it is passed
    }
    fn routine_language_is_sql(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("SQL") || name.eq_ignore_ascii_case("PLPGSQL")
    }
    fn builtin_function_schema(&self) -> Option<&'static str> {
        Some("pg_catalog")
    }
    fn system_routines(&self) -> &'static [SystemRoutine] {
        POSTGRES_SYSTEM_ROUTINES
    }
    fn builtin_routines(&self) -> &'static [SystemRoutine] {
        POSTGRES_BUILTIN_ROUTINES
    }
    fn names_system_routines(&self, qualifier: &[&str]) -> bool {
        match qualifier {
            [] => true,
            [schema] => names_qualifier(self, schema, "pg_catalog"),
            [_, _, ..] => false,
        }
    }
    fn supports_copy_to_from_table(&self) -> bool {
        true
    }
    fn supports_cluster_statement(&self) -> bool {
        true
    }
    fn select_into_creates_table(&self) -> bool {
        true
    }
    fn select_into_uses_temp_keyword(&self) -> bool {
        true
    }
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        ProcedureParamGrammar::LeadingModeOptionalName
    }

    // ========================================================================
    // Core Identity
    // ========================================================================

    fn name(&self) -> &'static str {
        "postgresql"
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(postgres_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        '"'
    }

    fn max_identifier_length(&self) -> Option<usize> {
        // PostgreSQL NAMEDATALEN - 1 (default is 64 - 1 = 63)
        Some(63)
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        // PostgreSQL folds unquoted identifiers to LOWERCASE
        // This differs from Snowflake which folds to UPPERCASE
        // The lexer/parser must handle case folding appropriately
        false
    }

    fn extra_identifier_chars(&self) -> &'static [char] {
        &['$'] // "Identifiers and Key Words"
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        // PostgreSQL uses double quotes ONLY for identifiers, not strings
        false
    }

    fn supports_string_escapes(&self) -> bool {
        // PostgreSQL supports backslash escapes in E'...' strings
        true
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        // PostgreSQL: backslash escapes only in E'...' strings, NOT in regular '...'
        // (standard_conforming_strings = on is the default since PG 9.1)
        false
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    fn supports_nested_block_comments(&self) -> bool {
        // PostgreSQL supports nested /* */ comments
        true
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        // PostgreSQL 15+ supports MERGE
        true
    }

    fn supports_cte(&self) -> bool {
        // PostgreSQL has excellent CTE support including RECURSIVE
        true
    }

    fn supports_lateral(&self) -> bool {
        // PostgreSQL supports LATERAL joins
        true
    }

    fn supports_window_functions(&self) -> bool {
        // PostgreSQL has comprehensive window function support
        true
    }

    fn supports_named_window_clause(&self) -> bool {
        true
    }

    fn supports_qualify(&self) -> bool {
        // QUALIFY is Snowflake-specific; PostgreSQL uses subqueries or CTEs
        false
    }

    fn supports_sample(&self) -> bool {
        // Snowflake SAMPLE syntax not supported
        // PostgreSQL has TABLESAMPLE instead
        false
    }

    fn supports_time_travel(&self) -> bool {
        // AT/BEFORE time travel is Snowflake-specific
        false
    }

    fn supports_pivot(&self) -> bool {
        // PostgreSQL doesn't have native PIVOT (use crosstab extension)
        false
    }

    fn supports_unpivot(&self) -> bool {
        // PostgreSQL doesn't have native UNPIVOT
        false
    }

    fn supports_flatten(&self) -> bool {
        // FLATTEN is Snowflake-specific
        false
    }

    fn supports_values_as_table(&self) -> bool {
        // PostgreSQL supports VALUES as a standalone table expression
        true
    }

    fn is_table_valued_function(&self, name: &str) -> bool {
        matches!(
            name.to_ascii_uppercase().as_str(),
            "UNNEST" | "GENERATE_SERIES" | "GENERATE_SUBSCRIPTS" | "REGEXP_MATCHES"
        )
    }

    fn introduced_arguments(&self, function: &str) -> &'static [IntroducedArgument] {
        match AsciiUpper::new(function).as_str() {
            "OVERLAY" => OVERLAY_ARGUMENTS,
            "XMLELEMENT" => XML_NAME_ARGUMENT,
            _ => &[],
        }
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            "NORMALIZE" => FORM_SECOND,
            _ => &[],
        }
    }

    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        use crate::ast::DatePart;
        match AsciiUpper::new(word).as_str() {
            "DOW" => Some(DatePart::DayOfWeek),
            "DOY" => Some(DatePart::DayOfYear),
            _ => DatePart::from_name(word),
        }
    }

    fn except_is_star_modifier(&self) -> bool {
        false // PostgreSQL uses standard EXCEPT for set operations
    }

    fn supports_projection_exclude(&self) -> bool {
        false // PostgreSQL has no EXCLUDE projection clause
    }

    fn scripting_requires_begin(&self) -> bool {
        true // PL/pgSQL uses DECLARE...BEGIN...END blocks
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        // PostgreSQL uses || for string concatenation
        true
    }

    fn supports_json_operators(&self) -> bool {
        // PostgreSQL supports -> and ->> for JSON/JSONB access
        true
    }

    fn supports_named_args_operator(&self) -> bool {
        // PostgreSQL supports named arguments with => operator
        true
    }

    fn supports_type_cast_operator(&self) -> bool {
        // PostgreSQL natively supports :: for type casting
        true
    }

    fn types_take_array_bounds(&self) -> bool {
        true
    }

    fn subscripts_take_slices(&self) -> bool {
        true
    }

    fn compares_array_elements(&self) -> bool {
        true
    }

    fn alter_routine_sets_settings(&self) -> bool {
        true
    }

    fn supports_distinct_on(&self) -> bool {
        // PostgreSQL supports DISTINCT ON (expr_list)
        true
    }

    fn supports_returning(&self) -> bool {
        // PostgreSQL supports RETURNING clause in INSERT/UPDATE/DELETE
        true
    }

    fn supports_for_update(&self) -> bool {
        // PostgreSQL has full FOR UPDATE support
        true
    }

    fn supports_for_update_nowait(&self) -> bool {
        // PostgreSQL supports FOR UPDATE NOWAIT
        true
    }

    fn supports_for_update_wait(&self) -> bool {
        // PostgreSQL doesn't support FOR UPDATE WAIT n (Snowflake/Oracle do)
        false
    }

    fn is_clause_boundary_keyword(&self, word: &str) -> bool {
        // RETURNING terminates SELECT subqueries inside INSERT/UPDATE/DELETE.
        // It must not be consumed as a table alias.
        // WINDOW introduces named window definitions (WINDOW w AS (...)).
        // It's an Identifier in the lexer, so the Identifier alias branch must check it.
        word.eq_ignore_ascii_case("RETURNING") || word.eq_ignore_ascii_case("WINDOW")
    }

    fn supports_escape_string_literals(&self) -> bool {
        true // PostgreSQL supports E'...' escape string literals
    }

    fn supports_dollar_quoted_strings(&self) -> bool {
        true // PostgreSQL supports $$...$$ and $tag$...$tag$ dollar-quoted strings
    }

    fn dollar_number(&self) -> DollarNumber {
        DollarNumber::Parameter // `$1` in PREPARE and in SQL function bodies
    }

    // "Mathematical Operators": `^` is exponentiation, `#` bitwise XOR.
    fn caret(&self) -> CaretOperator {
        CaretOperator::Exponent
    }

    // "Text Search Operators", "JSON Functions and Operators", "String
    // Functions and Operators", "Mathematical Operators".
    fn supports_postgres_operator_symbols(&self) -> bool {
        true
    }

    // "Composite Types", "Using Composite Types in Queries": a table's
    // name or alias is a value of its row type where no column has the name.
    fn relation_name_is_its_row(&self) -> bool {
        true
    }

    // "Lexical Structure": `$` opens a positional parameter or a
    // dollar-quoted string; a session setting is read with
    // `current_setting(name)`, not `$name`.
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    fn number_literal_grammar(&self) -> NumberLiteralGrammar {
        // "Lexical Structure: Numeric Constants" (PostgreSQL 16): `0x` / `0o`
        // / `0b` in either case, and `_` between digits or after the prefix.
        NumberLiteralGrammar {
            hexadecimal: RadixPrefix::AnyCase,
            binary: RadixPrefix::AnyCase,
            octal: RadixPrefix::AnyCase,
            digit_separators: true,
            type_suffixes: false,
            empty_hexadecimal: false,
        }
    }

    fn word_operator(&self, word: &str) -> Option<WordOperator> {
        match AsciiUpper::new(word).as_str() {
            "ISNULL" => Some(WordOperator::IsNull),
            "NOTNULL" => Some(WordOperator::NotNull),
            _ => None,
        }
    }
}

/// Create a PostgreSQL dialect instance
pub fn postgres() -> DialectRef {
    Arc::new(PostgresDialect)
}

// ============================================================================
// MySQL Dialect
// ============================================================================

/// MySQL dialect implementation.
///
/// MySQL has several critical tokenization differences from Snowflake/PostgreSQL:
/// - `"..."` is a string literal (not an identifier) by default (ANSI_QUOTES mode off)
/// - `` `...` `` is used for identifier quoting
/// - `#` starts a line comment
/// - `||` is logical OR (not string concatenation) unless PIPES_AS_CONCAT is set
#[derive(Debug, Clone, Copy)]
pub struct MySqlDialect;

impl Dialect for MySqlDialect {
    // "CREATE USER [IF NOT EXISTS] user [auth_option] [, user [auth_option]] ...",
    // "CREATE ROLE [IF NOT EXISTS] role [, role ] ...".
    fn lists_created_principals(&self) -> bool {
        true
    }

    // "_rowid ... refer to the indexed column in SELECT statements" (CREATE
    // INDEX, Unique Indexes).
    fn is_system_column(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("_rowid")
    }

    // "The mysql System Schema", "INFORMATION_SCHEMA Tables", "MySQL
    // Performance Schema", "MySQL sys Schema".
    fn is_system_relation(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        _name: &str,
    ) -> bool {
        const OWN: &[&str] = &["information_schema", "mysql", "performance_schema", "sys"];
        is_one_of(schema, OWN) || is_one_of(database, OWN)
    }

    // "If the query returns no rows, a warning with error code 1329 occurs
    // (No data), and the variable values remain unchanged."
    fn no_row_keeps_variable(&self) -> bool {
        true
    }
    fn reads_optimizer_hints(&self) -> bool {
        true
    }
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        MYSQL_TYPE_SYNONYMS
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "CONNECTION_ID",
            "CRC32",
            "CURDATE",
            "CURTIME",
            "DATE_ADD",
            "DATE_SUB",
            "FROM_DAYS",
            "INSTR",
            "LAST_INSERT_ID",
            "LOCATE",
            "MD5",
            "ROW_COUNT",
            "SHA1",
            "SHA2",
            "TO_DAYS",
            "UNIX_TIMESTAMP",
            "UTC_DATE",
            "UTC_TIMESTAMP",
            "UUID",
        ]
    }
    fn doubled_name_quotes(&self) -> &'static [(char, char)] {
        &[('`', '`')]
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "tinyint",
            "smallint",
            "mediumint",
            "int",
            "integer",
            "bigint",
            "decimal",
            "dec",
            "numeric",
            "fixed",
            "float",
            "double",
            "double precision",
            "real",
            "tinyint unsigned",
            "smallint unsigned",
            "mediumint unsigned",
            "int unsigned",
            "integer unsigned",
            "bigint unsigned",
            "signed",
            "signed integer",
            "unsigned",
            "unsigned integer",
        ]
    }
    // "Identifier Qualifiers": `col_name`, `tbl_name.col_name`,
    // `db_name.tbl_name.col_name`.
    fn columns_hold_fields(&self) -> bool {
        false
    }
    // "ADD [COLUMN] col_name column_definition [FIRST | AFTER col_name]", in
    // "alter_option [, alter_option] ...".
    fn adds_one_column(&self) -> bool {
        true
    }
    // "DROP [COLUMN] col_name".
    fn table_drop_name(&self) -> TableDropName {
        TableDropName::Column
    }
    fn unqualified_grantee(&self) -> UnqualifiedGrantee {
        UnqualifiedGrantee::Account // GRANT … TO 'name'@'host': a user or a role
    }
    fn principal_as_string(&self) -> bool {
        true
    }
    fn drop_schema_drops_contents(&self) -> bool {
        true
    }
    /// CREATE TRIGGER: "By default, triggers that have the same trigger
    /// event and action time activate in the order they were created. …
    /// With `FOLLOWS`, the new trigger activates after the existing trigger.
    /// With `PRECEDES`, the new trigger activates before the existing
    /// trigger."
    fn trigger_order(&self) -> TriggerOrder {
        TriggerOrder::Created
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        MYSQL_ROUTINE_SYNONYMS
    }
    fn builtin_routines(&self) -> &'static [SystemRoutine] {
        MYSQL_BUILTIN_ROUTINES
    }
    fn unnamed_index_takes_column_name(&self) -> bool {
        true
    }
    fn takes_table_query_without_as(&self) -> bool {
        true
    }
    fn shown_settings(&self) -> &'static [ShownSetting] {
        MYSQL_SHOWN_SETTINGS
    }
    fn select_options(&self) -> bool {
        true
    }

    fn system_routines(&self) -> &'static [SystemRoutine] {
        MYSQL_SYSTEM_ROUTINES
    }

    fn names_system_routines(&self, qualifier: &[&str]) -> bool {
        // MySQL's own procedures are in the `sys` schema; one named bare is
        // the current database's.
        match qualifier {
            [schema] => names_qualifier(self, schema, "sys"),
            [] | [_, _, ..] => false,
        }
    }

    fn client_delimiter_command(&self) -> bool {
        true
    }

    fn adjacent_string_literals_join(&self) -> bool {
        true
    }

    // "JOIN Clause": the coalesced common columns come first, in the order
    // they occur in the first table. "CREATE TABLE ... SELECT": columns
    // named only in the CREATE TABLE part come first, then those named in
    // both parts or only in the SELECT. A table is `db_name.tbl_name`:
    // a database is the schema.
    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::LeftTableOrder,
            typed_create_as: TypedCreateAs::AddsColumns,
            shorter_column_list: ShorterColumnList::NotStated,
            database_level: DatabaseLevel::Schema,
            temporary_tables: TemporaryTables::InSchema,
            cte_write_target: CteWriteTarget::NotStated,
            write_target_source: WriteTargetSource::NamedBySource,
            default_search_path: DefaultSearchPath::SessionSchema,
            schema_after_catalog_change: SchemaAfterCatalogChange::NotStated,
            pivot_column_names: PivotColumnNames::NotStated,
            values_column_names: ValuesColumnNames::Numbered {
                prefix: "column_",
                first: 0,
            },
            routine_body_namespace: RoutineBodyNamespace::RoutineDatabase,
            view_query_namespace: ViewQueryNamespace::Session,
            schema_holds: SchemaHolds::NONE,
            renamed_object_schema: RenamedObjectSchema::NotStated,
            drop_table_dependents: DropTableDependents::KeywordsIgnored,
            implied_not_null: ImpliedNotNull::KeyAndIdentity,
            bare_clone: BareClone::NotStated,
            bare_variable: BareVariable::BeforeColumn,
            cast_over_length: CastOverLength::NotStated,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::Kept,
            loop_query: LoopQueryRuns::NotStated,
            definition_in_transaction: InTransaction::CommitsIt,
            truncate_in_transaction: InTransaction::CommitsIt,
            access_in_transaction: InTransaction::CommitsIt,
            temporary_in_transaction: InTransaction::OutsideIt,
            routine_transactions: RoutineTransactions::NotStated,
            raised_end: RaisedEnd::NotStated,
            raised_warning: RaisedWarning::GoesOn,
            nested_begin: NestedBegin::CommitsPending,
            script_return: ScriptReturn::NotStated,
            dynamic_sql_variables: DynamicSqlVariables::SessionOnly,
            error_in_transaction: ErrorInTransaction::NotStated,
            end_below_call: EndBelowCall::NotStated,
            atomic_routines: AtomicRoutines::NotStated,
            trigger_transaction: TriggerTransaction::NotStated,
            session_rollback: SessionRollback::Kept,
            trigger_names: TriggerNames::Schema,
            scheduled_bodies: ScheduledBodies {
                events: ScheduledSession::OwnSession,
                ..ScheduledBodies::NOT_STATED
            },
            chain_outside: ChainOutside::NotStated,
            missing_savepoint: MissingSavepoint::Raises,
            // MySQL runs SQL text only as a prepared statement, which may
            // hold only what "SQL Syntax Permitted in Prepared Statements"
            // lists ("Other statements are not supported"): no `USE`.
            text_use: TextUse::Refused,
            run_session: RunSession::LASTS,
            owners_rights_session: OwnersRightsSession::NotStated,
            unstated_rights: UnstatedRights::NotStated,
        }
    }

    // ---- Statement grammar shape (see trait docs) ----
    fn grant_grammar(&self) -> GrantGrammar {
        GrantGrammar::ObjectTypePrivilegeLevel
    }
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        ProcedureParamGrammar::LeadingModeRequiredName
    }
    fn routine_signature(&self) -> RoutineSignature {
        // CREATE PROCEDURE: "IF NOT EXISTS prevents an error from occurring
        // if there already exists a routine with the same name"; "DROP
        // {PROCEDURE | FUNCTION} [IF EXISTS] sp_name".
        RoutineSignature::NameOnly
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        // CREATE PROCEDURE: "For a FUNCTION, parameters are always regarded
        // as IN parameters"; "An OUT parameter ... Its initial value is NULL
        // within the procedure"; "An INOUT parameter is initialized by the
        // caller"; "For each OUT or INOUT parameter, pass a user-defined
        // variable in the CALL statement".
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            crate::ast::ProcedureParamMode::InOut => ParameterBinding {
                function_place: ArgumentPlace::NotStated,
                ..ParameterBinding::IN
            },
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                statement_place: ArgumentPlace::Taken,
                function_place: ArgumentPlace::NotStated,
                entry: EntryValue::Other,
            },
            crate::ast::ProcedureParamMode::Variadic => ParameterBinding::NOT_STATED,
        }
    }
    fn supports_insert_modifiers(&self) -> bool {
        true
    }
    fn trigger_has_inline_body(&self) -> bool {
        true
    }
    fn procedure_body_follows_characteristics(&self) -> bool {
        true
    }
    fn describe_takes_column(&self) -> bool {
        true
    }
    fn supports_insert_optional_into(&self) -> bool {
        true
    }
    fn supports_insert_set_form(&self) -> bool {
        true
    }
    fn supports_insert_partition_clause(&self) -> bool {
        true
    }
    fn supports_insert_value_synonym(&self) -> bool {
        true
    }
    fn supports_index_hints(&self) -> bool {
        true
    }
    fn supports_table_partition_selection(&self) -> bool {
        true
    }
    fn supports_limit_comma_offset(&self) -> bool {
        true
    }
    fn supports_select_into_outfile(&self) -> bool {
        true
    }
    fn supports_trailing_select_into(&self) -> bool {
        true
    }
    fn supports_lock_in_share_mode(&self) -> bool {
        true
    }
    fn supports_group_concat_separator(&self) -> bool {
        true
    }
    fn supports_dml_modifiers(&self) -> bool {
        true
    }
    fn supports_multi_table_update(&self) -> bool {
        true
    }
    fn supports_multi_table_delete(&self) -> bool {
        true
    }
    fn supports_update_delete_order_limit(&self) -> bool {
        true
    }
    fn supports_mysql_set_grammar(&self) -> bool {
        true
    }
    fn supports_table_query_statement(&self) -> bool {
        true
    }
    fn supports_prepared_statement_execution(&self) -> bool {
        // MySQL: EXECUTE stmt_name [USING @var, ...] and the DROP PREPARE
        // synonym route through the shared prepared-statement parser
        // (PREPARE/DEALLOCATE already do). See the EXECUTE dispatch in
        // parser/core.rs.
        true
    }
    fn supports_named_window_clause(&self) -> bool {
        true // MySQL 8.0: SELECT ... WINDOW w AS (...) and OVER w
    }
    fn is_clause_boundary_keyword(&self, word: &str) -> bool {
        // All four are reserved words in MySQL 8.0 (never unquoted aliases).
        // WINDOW heads the named-window clause; FORCE/IGNORE head index
        // hints; LOCK heads LOCK IN SHARE MODE. All lex as identifiers, so
        // alias scanning must stop at them explicitly.
        word.eq_ignore_ascii_case("WINDOW")
            || word.eq_ignore_ascii_case("FORCE")
            || word.eq_ignore_ascii_case("IGNORE")
            || word.eq_ignore_ascii_case("LOCK")
    }
    fn dynamic_sql_literal_quoting_functions(&self) -> &'static [&'static str] {
        &["quote"] // QUOTE(str) — literal-escapes a value for safe interpolation
    }

    // ========================================================================
    // Core Identity
    // ========================================================================

    fn name(&self) -> &'static str {
        "mysql"
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    /// MySQL uses `@var` for session/user variables (e.g.
    /// `SET @sql = ...; PREPARE stmt FROM @sql;`) and `@@var` for
    /// system variables. Both lex as a single `AtVariable` identifier
    /// token so the expression parser can read them as references.
    fn supports_at_sign_identifiers(&self) -> bool {
        true
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(mysql_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        '`' // MySQL uses backticks for identifier quoting
    }

    fn max_identifier_length(&self) -> Option<usize> {
        Some(64) // MySQL identifier length limit
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        // MySQL identifier case sensitivity depends on OS filesystem for table names
        // but is case-insensitive for column names. We treat as case-insensitive.
        false
    }

    fn extra_identifier_chars(&self) -> &'static [char] {
        &['$'] // "Schema Object Names"
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        // MySQL treats "..." as string literals by default (ANSI_QUOTES mode off).
        // With ANSI_QUOTES, "..." becomes identifier quoting.
        // We default to standard MySQL behavior: double quotes = strings.
        true
    }

    // "Schema Object Names": in a select list a column alias may be quoted
    // with identifier or string quoting characters, `AS` optional.
    fn string_column_alias(&self) -> bool {
        true
    }

    fn supports_string_escapes(&self) -> bool {
        true // MySQL supports \n, \t, \\, \', etc.
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        true // MySQL: backslash escapes always active (default NO_BACKSLASH_ESCAPES=OFF)
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    fn supports_nested_block_comments(&self) -> bool {
        false // MySQL does not support nested block comments
    }

    fn requires_space_after_double_dash(&self) -> bool {
        true // MySQL requires '-- ' (with space), bare '--' is NOT a comment
    }

    fn supports_version_comments(&self) -> bool {
        true // MySQL /*!50100 ... */ version comments contain executable SQL
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        false // MySQL uses INSERT ... ON DUPLICATE KEY UPDATE instead
    }

    fn supports_cte(&self) -> bool {
        true // MySQL 8.0+ supports CTEs including RECURSIVE
    }

    fn supports_lateral(&self) -> bool {
        true // MySQL 8.0.14+ supports LATERAL derived tables
    }

    fn supports_window_functions(&self) -> bool {
        true // MySQL 8.0+ supports window functions
    }

    fn supports_qualify(&self) -> bool {
        false // QUALIFY is Snowflake-specific
    }

    fn supports_sample(&self) -> bool {
        false // MySQL doesn't support SAMPLE/TABLESAMPLE
    }

    fn supports_time_travel(&self) -> bool {
        false // Time travel is Snowflake-specific
    }

    fn supports_pivot(&self) -> bool {
        false // MySQL doesn't have native PIVOT
    }

    fn supports_unpivot(&self) -> bool {
        false // MySQL doesn't have native UNPIVOT
    }

    fn supports_flatten(&self) -> bool {
        false // FLATTEN is Snowflake-specific
    }

    fn supports_values_as_table(&self) -> bool {
        true // MySQL 8.0.19+ supports VALUES as standalone table expression
    }

    fn is_table_valued_function(&self, _name: &str) -> bool {
        false // MySQL doesn't have standard table-valued functions in FROM
    }

    fn introduced_arguments(&self, function: &str) -> &'static [IntroducedArgument] {
        match AsciiUpper::new(function).as_str() {
            "CONVERT" | "CHAR" => CHARSET_ARGUMENT,
            "WEIGHT_STRING" => AS_TYPE_ARGUMENT,
            _ => &[],
        }
    }

    fn compound_interval_units(&self) -> bool {
        true
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            // `CONVERT(expr, type)`
            "CONVERT" => TYPE_SECOND,
            "GET_FORMAT" => TYPE_FIRST,
            "TIMESTAMPADD" | "TIMESTAMPDIFF" => PART_FIRST,
            _ => &[],
        }
    }

    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        use crate::ast::DatePart;
        // `TIMESTAMPADD(SQL_TSI_DAY, …)` names a unit with the ODBC prefix.
        DatePart::from_name(word).or_else(|| {
            let upper = AsciiUpper::new(word);
            match upper.as_str().strip_prefix("SQL_TSI_")? {
                unit @ ("MICROSECOND" | "SECOND" | "MINUTE" | "HOUR" | "DAY" | "WEEK" | "MONTH"
                | "QUARTER" | "YEAR") => DatePart::from_name(unit),
                _ => None,
            }
        })
    }

    fn except_is_star_modifier(&self) -> bool {
        false
    }

    fn supports_projection_exclude(&self) -> bool {
        false
    }

    fn scripting_requires_begin(&self) -> bool {
        true // MySQL stored procedures use BEGIN...END blocks
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        false // In MySQL, || is logical OR by default (unless PIPES_AS_CONCAT is set)
    }

    fn supports_json_operators(&self) -> bool {
        true // MySQL supports -> and ->> for JSON column path extraction
    }

    fn supports_named_args_operator(&self) -> bool {
        false // MySQL doesn't support => for named arguments
    }

    fn supports_type_cast_operator(&self) -> bool {
        false // MySQL uses CAST() function, not :: operator
    }

    fn supports_distinct_on(&self) -> bool {
        false // DISTINCT ON is PostgreSQL-specific
    }

    fn supports_returning(&self) -> bool {
        false // MySQL doesn't support RETURNING (use LAST_INSERT_ID())
    }

    fn supports_for_update(&self) -> bool {
        true // MySQL supports FOR UPDATE (InnoDB)
    }

    fn supports_for_update_nowait(&self) -> bool {
        true // MySQL 8.0+ supports FOR UPDATE NOWAIT
    }

    fn supports_for_update_wait(&self) -> bool {
        false // MySQL doesn't support FOR UPDATE WAIT n
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    fn hash_is_line_comment(&self) -> bool {
        true // MySQL uses # for line comments
    }

    fn supports_escape_string_literals(&self) -> bool {
        false // MySQL doesn't have E'...' syntax
    }

    fn supports_dollar_quoted_strings(&self) -> bool {
        false // MySQL doesn't support $$...$$ dollar-quoted strings
    }

    // "Schema Object Names": `$` is a name character; a user variable is
    // `@name` ("User-Defined Variables").
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    fn double_ampersand(&self) -> DoubleAmpersand {
        DoubleAmpersand::LogicalAnd // `a && b` is `a AND b`
    }

    fn number_literal_grammar(&self) -> NumberLiteralGrammar {
        // "Hexadecimal Literals" and "Bit-Value Literals" (MySQL 8.0): `0x…`
        // and `0b…`, the prefix in lower case only (`0X…` is not one).
        NumberLiteralGrammar {
            hexadecimal: RadixPrefix::LowerCase,
            binary: RadixPrefix::LowerCase,
            ..NumberLiteralGrammar::DECIMAL
        }
    }

    fn word_operator(&self, word: &str) -> Option<WordOperator> {
        match AsciiUpper::new(word).as_str() {
            "XOR" => Some(WordOperator::Xor),
            "DIV" => Some(WordOperator::IntegerDivide),
            "MOD" => Some(WordOperator::Modulo),
            _ => None,
        }
    }
}

/// Create a MySQL dialect instance
pub fn mysql() -> DialectRef {
    Arc::new(MySqlDialect)
}

// ============================================================================
// BigQuery Dialect
// ============================================================================

/// BigQuery (GoogleSQL) dialect implementation.
///
/// BigQuery shares some characteristics with MySQL and some with Snowflake/PG:
/// - `` `...` `` backtick identifier quoting (like MySQL)
/// - `"..."` is a string literal (like MySQL, unlike Snowflake/PG)
/// - `#` starts a line comment (like MySQL)
/// - `||` is string/bytes/array concatenation (like Snowflake/PG, unlike MySQL)
/// - No `::` cast operator — uses CAST()/SAFE_CAST()
/// - No JSON arrow operators — uses subscript `['key']` and dot `.field` syntax
/// - QUALIFY and TABLESAMPLE supported (like Snowflake)
/// - Nested block comments NOT supported
/// - No dollar-quoted strings, no E'...' escape string literals
#[derive(Debug, Clone, Copy)]
pub struct BigQueryDialect;

impl Dialect for BigQueryDialect {
    // "Quoted literals": a string "can be broken into chunks", apart by white
    // space or comments, whose value is all of them.
    fn adjacent_string_literals_join(&self) -> bool {
        true
    }

    // "Implicit aliases": "For identifiers, the alias is the identifier", "For
    // path expressions, the alias is the last identifier in the path", "For field
    // access using the "dot" member field access operator, the alias is the field
    // name".
    fn item_naming(&self) -> ItemNaming {
        ItemNaming::Field
    }

    // "Query partitioned tables", "Querying multiple tables using a wildcard
    // table" and "Query external tables".
    fn is_system_column(&self, name: &str) -> bool {
        [
            "_PARTITIONTIME",
            "_PARTITIONDATE",
            "_TABLE_SUFFIX",
            "_FILE_NAME",
        ]
        .iter()
        .any(|column| name.eq_ignore_ascii_case(column))
    }

    // `INFORMATION_SCHEMA` views, and a dataset's `__TABLES__`.
    fn is_system_relation(
        &self,
        _database: Option<&str>,
        schema: Option<&str>,
        name: &str,
    ) -> bool {
        is_one_of(schema, &["INFORMATION_SCHEMA"])
            || starts_with_one_of(name, &["__TABLES", "INFORMATION_SCHEMA."])
    }

    // "SAFE. prefix".
    fn call_prefix(&self) -> Option<&'static str> {
        Some("SAFE")
    }

    // "ADD COLUMN [IF NOT EXISTS] column [, ADD COLUMN …]".
    fn adds_one_column(&self) -> bool {
        true
    }
    fn principal_as_string(&self) -> bool {
        true // GRANT … TO 'user:a@example.com'
    }
    fn routine_signature(&self) -> RoutineSignature {
        // "DROP FUNCTION [IF EXISTS] [[project_name.]dataset_name.]
        // function_name", "DROP PROCEDURE [IF EXISTS] [[project_name.]
        // dataset_name.]procedure_name": a name alone names the routine.
        RoutineSignature::NameOnly
    }
    fn operand_evaluation(&self) -> OperandEvaluation {
        // Operators: "The order of evaluation of operands to AND and OR can
        // vary, and evaluation can be skipped if unnecessary"; "X BETWEEN Y
        // AND Z is equivalent to Y <= X AND X <= Z".
        OperandEvaluation::AnyMaySkip
    }

    // GoogleSQL lexical structure: "triple-quoted with groups of three
    // single (''') or three double (""") quotation marks"; "Embedded
    // newlines and quotes are allowed without escaping".
    fn supports_triple_quoted_strings(&self) -> bool {
        true
    }
    fn delete_from_optional(&self) -> bool {
        true
    }
    // "Pipe query syntax".
    fn supports_pipe_syntax(&self) -> bool {
        true
    }
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        BIGQUERY_TYPE_SYNONYMS
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "CURRENT_DATETIME",
            "DATE_ADD",
            "DATE_DIFF",
            "DATE_SUB",
            "DATE_TRUNC",
            "DATETIME_TRUNC",
            "GENERATE_UUID",
            "PARSE_DATE",
            "PARSE_DATETIME",
            "PARSE_TIMESTAMP",
            "TIMESTAMP_ADD",
            "TIMESTAMP_DIFF",
            "TIMESTAMP_SUB",
            "TIMESTAMP_TRUNC",
            "UNIX_MICROS",
            "UNIX_MILLIS",
            "UNIX_SECONDS",
        ]
    }
    fn doubled_name_quotes(&self) -> &'static [(char, char)] {
        &[] // a backslash escapes in one
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "int64",
            "int",
            "smallint",
            "integer",
            "bigint",
            "tinyint",
            "byteint",
            "numeric",
            "decimal",
            "bignumeric",
            "bigdecimal",
            "float64",
        ]
    }
    // Data types: "ARRAY<T>", "STRUCT<T>", "RANGE<T>", "GRAPH_ELEMENT<T>",
    // "GRAPH_PATH<NODE_TYPE, EDGE_TYPE>".
    fn angle_bracket_types(&self) -> &'static [&'static str] {
        &["ARRAY", "STRUCT", "RANGE", "GRAPH_ELEMENT", "GRAPH_PATH"]
    }
    // "STRUCT<[field_name] field_type, ...>( expr1 [, ... ])" (typed struct
    // syntax), "SELECT ARRAY<FLOAT64>[1, 2, 3] AS floats;".
    fn angle_bracket_constructors(&self) -> &'static [&'static str] {
        &["ARRAY", "STRUCT"]
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        BIGQUERY_ROUTINE_SYNONYMS
    }
    fn builtin_routines(&self) -> &'static [SystemRoutine] {
        BIGQUERY_BUILTIN_ROUTINES
    }
    /// "EXTERNAL_QUERY('connection_id', '''external_database_query'''[,
    /// 'options'])", the query "formatted in the dialect of the external
    /// database".
    fn foreign_query_argument(&self, name: &str) -> Option<usize> {
        name.eq_ignore_ascii_case("EXTERNAL_QUERY").then_some(1)
    }
    fn user_functions_write(&self) -> bool {
        false // a UDF or table function runs no DML
    }
    fn four_part_names_name_a_server(&self) -> bool {
        false
    }

    fn supports_insert_optional_into(&self) -> bool {
        true
    }

    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::NotStated,
            typed_create_as: TypedCreateAs::NamesByPosition,
            shorter_column_list: ShorterColumnList::NotStated,
            database_level: DatabaseLevel::NotStated,
            temporary_tables: TemporaryTables::SessionSchema { name: None },
            cte_write_target: CteWriteTarget::NotStated,
            write_target_source: WriteTargetSource::BesideSources,
            default_search_path: DefaultSearchPath::SessionSchema,
            schema_after_catalog_change: SchemaAfterCatalogChange::NotStated,
            pivot_column_names: PivotColumnNames::AggregateThenTypedValue,
            values_column_names: ValuesColumnNames::NotStated,
            routine_body_namespace: RoutineBodyNamespace::NotStated,
            view_query_namespace: ViewQueryNamespace::Session,
            schema_holds: SchemaHolds::NONE,
            renamed_object_schema: RenamedObjectSchema::OwnSchema,
            drop_table_dependents: DropTableDependents::AsWritten,
            implied_not_null: ImpliedNotNull::NoColumn,
            bare_clone: BareClone::Standard,
            bare_variable: BareVariable::NotStated,
            cast_over_length: CastOverLength::NotStated,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::NotStated,
            loop_query: LoopQueryRuns::OnceAtStart,
            definition_in_transaction: InTransaction::NotStated,
            truncate_in_transaction: InTransaction::NotStated,
            access_in_transaction: InTransaction::NotStated,
            temporary_in_transaction: InTransaction::NotStated,
            routine_transactions: RoutineTransactions::NotStated,
            raised_end: RaisedEnd::NotStated,
            raised_warning: RaisedWarning::NotStated,
            nested_begin: NestedBegin::NotStated,
            script_return: ScriptReturn::EndsBatch,
            dynamic_sql_variables: DynamicSqlVariables::NoneOfTheScripts,
            error_in_transaction: ErrorInTransaction::NotStated,
            end_below_call: EndBelowCall::NotStated,
            atomic_routines: AtomicRoutines::NotStated,
            trigger_transaction: TriggerTransaction::NotStated,
            session_rollback: SessionRollback::NotStated,
            trigger_names: TriggerNames::NotStated,
            scheduled_bodies: ScheduledBodies::NOT_STATED,
            chain_outside: ChainOutside::NotStated,
            missing_savepoint: MissingSavepoint::NotStated,
            text_use: TextUse::Runs,
            run_session: RunSession::LASTS,
            owners_rights_session: OwnersRightsSession::NotStated,
            unstated_rights: UnstatedRights::NotStated,
        }
    }

    // ---- Statement grammar shape (see trait docs) ----
    fn grant_grammar(&self) -> GrantGrammar {
        GrantGrammar::IamRole
    }
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        // CREATE PROCEDURE: "procedure_argument: [procedure_argument_mode]
        // argument_name argument_type", "procedure_argument_mode: IN | OUT
        // | INOUT".
        ProcedureParamGrammar::OptionalNameThenType
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        // CREATE PROCEDURE: "An OUT argument is initialized to NULL when the
        // procedure starts"; an `OUT` or `INOUT` argument is a variable the
        // call passes; "INOUT indicates that the argument is both an input
        // to and an output from the procedure". No function takes either.
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                statement_place: ArgumentPlace::Taken,
                function_place: ArgumentPlace::NotStated,
                entry: EntryValue::Other,
            },
            crate::ast::ProcedureParamMode::InOut => ParameterBinding {
                function_place: ArgumentPlace::NotStated,
                ..ParameterBinding::IN
            },
            crate::ast::ProcedureParamMode::Variadic => ParameterBinding::NOT_STATED,
        }
    }

    fn format_function_builds_sql(&self) -> bool {
        true // FORMAT("… %s/%t …", args) is printf-style and used in EXECUTE IMMEDIATE
    }
    // "Supported format specifiers": `d`, `i`, `o`, `x`, `X` take an INT64, `f`,
    // `F`, `e`, `E`, `g`, `G` a number; `T` "produces a string that's a valid
    // GoogleSQL constant".
    fn format_writes(&self, conversion: u8) -> FormatWrites {
        match conversion {
            b'T' => FormatWrites::QuotedLiteral,
            b'd' | b'i' | b'o' | b'x' | b'X' | b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                FormatWrites::Number
            }
            _ => FormatWrites::Text,
        }
    }
    fn format_flags(&self) -> &'static [u8] {
        b" '"
    }

    // ========================================================================
    // Core Identity
    // ========================================================================

    fn name(&self) -> &'static str {
        "bigquery"
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(bigquery_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        '`' // BigQuery uses backticks for identifier quoting
    }

    fn max_identifier_length(&self) -> Option<usize> {
        Some(1024) // BigQuery allows up to 1024 characters
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        // BigQuery: column names and aliases are case-insensitive
        false
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        // BigQuery allows both single and double quoted string literals
        true
    }

    fn supports_string_escapes(&self) -> bool {
        true // BigQuery supports \n, \t, \\, \', \", \`, \uhhhh, \Uhhhhhhhh, etc.
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        true // BigQuery: backslash escapes are active in both single and double quoted strings
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    fn supports_nested_block_comments(&self) -> bool {
        false // "Nested multiline comments aren't supported" — official docs
    }

    fn requires_space_after_double_dash(&self) -> bool {
        false // BigQuery: -- starts a comment without requiring a space
    }

    fn supports_version_comments(&self) -> bool {
        false // Version comments are MySQL-specific
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        true // MERGE is a reserved keyword in BigQuery
    }

    fn supports_cte(&self) -> bool {
        true // BigQuery supports WITH and RECURSIVE CTEs
    }

    fn supports_lateral(&self) -> bool {
        true // LATERAL is a reserved keyword in BigQuery
    }

    fn supports_window_functions(&self) -> bool {
        true // Full window function support with OVER/PARTITION BY
    }

    fn supports_qualify(&self) -> bool {
        true // QUALIFY is a reserved keyword in BigQuery
    }

    fn supports_named_window_clause(&self) -> bool {
        true // BigQuery: SELECT ... WINDOW window_name AS (...)
    }

    fn is_clause_boundary_keyword(&self, word: &str) -> bool {
        // WINDOW heads the named-window clause and lexes as an identifier, so
        // alias/clause scanning must stop at it explicitly.
        word.eq_ignore_ascii_case("WINDOW")
    }

    fn supports_sample(&self) -> bool {
        true // TABLESAMPLE is a reserved keyword in BigQuery
    }

    fn supports_time_travel(&self) -> bool {
        false // BigQuery uses FOR SYSTEM_TIME AS OF (different from Snowflake AT/BEFORE)
    }

    fn supports_pivot(&self) -> bool {
        true // BigQuery supports PIVOT
    }

    fn supports_unpivot(&self) -> bool {
        true // BigQuery supports UNPIVOT
    }

    fn supports_flatten(&self) -> bool {
        false // BigQuery uses UNNEST() instead of FLATTEN()
    }

    fn supports_values_as_table(&self) -> bool {
        true // BigQuery supports VALUES as table expression
    }

    fn is_table_valued_function(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("UNNEST")
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            "DATE_DIFF" | "DATETIME_DIFF" | "TIMESTAMP_DIFF" | "TIME_DIFF" => PART_THIRD,
            "DATE_TRUNC" | "DATETIME_TRUNC" | "TIMESTAMP_TRUNC" | "TIME_TRUNC" | "LAST_DAY" => {
                PART_SECOND
            }
            "NORMALIZE" | "NORMALIZE_AND_CASEFOLD" => FORM_SECOND,
            _ => &[],
        }
    }

    fn except_is_star_modifier(&self) -> bool {
        true // BigQuery uses EXCEPT for column exclusion: SELECT * EXCEPT (col)
    }

    fn supports_projection_exclude(&self) -> bool {
        false // BigQuery EXCEPT is star-attached, not a trailing list clause
    }

    fn scripting_requires_begin(&self) -> bool {
        false // BigQuery: DECLARE, SET, IF, etc. are independent top-level statements
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        true // In BigQuery, || is concatenation for STRING, BYTES, and ARRAY
    }

    fn supports_json_operators(&self) -> bool {
        false // BigQuery uses subscript ['key'] and dot notation, not -> / ->>
    }

    fn supports_named_args_operator(&self) -> bool {
        false // BigQuery doesn't support => for named arguments
    }

    fn supports_type_cast_operator(&self) -> bool {
        false // BigQuery uses CAST() and SAFE_CAST(), no :: operator
    }

    fn supports_distinct_on(&self) -> bool {
        false // DISTINCT ON is PostgreSQL-specific
    }

    fn supports_returning(&self) -> bool {
        false // BigQuery doesn't support RETURNING clause
    }

    fn supports_for_update(&self) -> bool {
        false // BigQuery doesn't support row-level locking
    }

    fn supports_for_update_nowait(&self) -> bool {
        false
    }

    fn supports_for_update_wait(&self) -> bool {
        false
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    fn hash_is_line_comment(&self) -> bool {
        true // BigQuery uses # for line comments
    }

    fn supports_at_sign_identifiers(&self) -> bool {
        true // BigQuery uses @param for named query parameters
    }

    fn supports_escape_string_literals(&self) -> bool {
        false // BigQuery doesn't have E'...' escape string prefix
    }

    fn supports_dollar_quoted_strings(&self) -> bool {
        false // BigQuery doesn't support $$...$$ dollar-quoted strings
    }

    // "Query syntax", "Range variables": a table's alias is a value of its
    // rows (`TO_JSON_STRING(t)`).
    fn relation_name_is_its_row(&self) -> bool {
        true
    }

    // "Procedural language": a script variable is named bare after
    // `DECLARE`, a query parameter is `@name`, a system variable `@@name`.
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    fn number_literal_grammar(&self) -> NumberLiteralGrammar {
        // "Lexical structure and syntax: Integer literals" (GoogleSQL): a
        // hexadecimal integer is `0x…` or `0X…`.
        NumberLiteralGrammar {
            hexadecimal: RadixPrefix::AnyCase,
            ..NumberLiteralGrammar::DECIMAL
        }
    }
}

/// Create a BigQuery dialect instance
pub fn bigquery() -> DialectRef {
    Arc::new(BigQueryDialect)
}

// ============================================================================
// Databricks SQL Dialect Implementation
// ============================================================================

/// Databricks SQL dialect implementation.
///
/// Databricks SQL is based on Apache Spark SQL with Delta Lake extensions and
/// Unity Catalog. At the lexer level it is close to BigQuery (backtick identifiers,
/// backslash escapes), but differs in several key ways:
///
/// - `"..."` are **identifiers**, not string literals (like Snowflake/PostgreSQL)
/// - `#` is NOT a comment delimiter (unlike BigQuery/MySQL)
/// - `::` type cast operator IS supported (like Snowflake/PostgreSQL)
/// - `EXCEPT` is a set operation, NOT a star modifier (unlike BigQuery)
/// - Time travel uses `VERSION AS OF` / `TIMESTAMP AS OF` syntax
/// - Delta Lake operations: OPTIMIZE, VACUUM, DESCRIBE HISTORY, RESTORE, CLONE
/// - Unity Catalog: CREATE CATALOG, CREATE VOLUME, CREATE FUNCTION (Python/SQL)
/// - Liquid clustering: CLUSTER BY in CREATE TABLE
/// - IDENTIFIER() function for dynamic SQL
#[derive(Debug)]
pub struct DatabricksDialect;

impl Dialect for DatabricksDialect {
    // `ResolveAliases` names a cast of a column as the column. "Query JSON
    // strings": `raw:store.bicycle.price::double` is `price`, `raw:store.fruit[0]`
    // is `fruit`.
    fn item_naming(&self) -> ItemNaming {
        ItemNaming::Converted
    }

    // "File metadata column".
    fn is_system_column(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("_metadata")
    }

    // The `system` catalog, and each catalog's `information_schema`.
    fn is_system_relation(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        _name: &str,
    ) -> bool {
        is_one_of(database, &["system"]) || is_one_of(schema, &["information_schema"])
    }

    fn reads_optimizer_hints(&self) -> bool {
        true
    }
    fn external_table_is_create_table(&self) -> bool {
        true
    }

    fn reads_files_at_data_source_paths(&self) -> bool {
        true
    }
    fn drop_database_drops_contents(&self) -> bool {
        // DROP CATALOG: "RESTRICT … restricts dropping a non-empty catalog.
        // Enabled by default".
        false
    }
    fn routine_signature(&self) -> RoutineSignature {
        // "DROP [ TEMPORARY ] FUNCTION [ IF EXISTS ] function_name": "The
        // name of an existing function".
        RoutineSignature::NameOnly
    }
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        // CREATE PROCEDURE: "[ IN | OUT | INOUT ] parameter_name data_type".
        ProcedureParamGrammar::LeadingModeRequiredName
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        // CREATE PROCEDURE: OUT "Defines an output parameter. The parameter
        // is initialized to NULL."; INOUT "Defines a parameter that accepts
        // an input-output argument"; its `CALL add(1, 2, sum, total)` passes
        // a variable for each. No function takes either.
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                statement_place: ArgumentPlace::Taken,
                function_place: ArgumentPlace::NotStated,
                entry: EntryValue::Other,
            },
            crate::ast::ProcedureParamMode::InOut => ParameterBinding {
                function_place: ArgumentPlace::NotStated,
                ..ParameterBinding::IN
            },
            crate::ast::ProcedureParamMode::Variadic => ParameterBinding::NOT_STATED,
        }
    }
    // "CREATE TABLE words(fr STRING COLLATE FR, de STRING COLLATE DE, en
    // STRING COLLATE EN);"; a cast to "STRING COLLATE UTF8_BINARY".
    fn collated_types(&self) -> &'static [&'static str] {
        &["STRING"]
    }
    // "GLOBAL TEMPORARY views are tied to a system preserved temporary
    // schema global_temp."
    fn global_temporary_is_shared(&self) -> bool {
        true
    }
    // "DROP [COLUMN | COLUMNS] [ IF EXISTS ] ( { {column_identifier |
    // field_name} [, ...] )".
    fn table_drop_name(&self) -> TableDropName {
        TableDropName::Column
    }

    // A load matches by name unless `BY POSITION` or a column list is written.
    fn load_matches_columns_by_name(&self) -> bool {
        true
    }

    fn dash_comment_continues_after_backslash(&self) -> bool {
        true
    }

    fn describe_takes_column(&self) -> bool {
        true
    }
    // "Table reference": `WITH ( { CREDENTIAL credential_name | options } )`.
    fn supports_table_options(&self) -> bool {
        true
    }
    // "VALUES clause": `VALUES expression [, …]` is rows of one column.
    fn values_rows_without_parentheses(&self) -> bool {
        true
    }
    // "SELECT": `named_expression … [ [ AS ] alias | AS ( alias [, …] ) ]`.
    fn select_item_alias_lists(&self) -> bool {
        true
    }
    // "Table reference": `table_reference PIVOT clause`, where `table_reference
    // JOIN clause` is a table reference and a join's right side carries no
    // PIVOT, UNPIVOT or MATCH_RECOGNIZE.
    fn wrapper_after_right_table(&self) -> WrapperTarget {
        WrapperTarget::Join
    }
    // A generator in the select list is a `LATERAL VIEW` over its rows.
    fn select_list_generators(&self) -> SelectListGenerators {
        SelectListGenerators::LateralView
    }
    // "SQL Pipeline Syntax" (Databricks Runtime 16.2 and later).
    fn supports_pipe_syntax(&self) -> bool {
        true
    }
    // Runtime 18 accepts `|` for `|>`.
    fn bare_pipe_arrow(&self) -> bool {
        true
    }
    /// A pipe `SET` runs its assignments in written order.
    fn pipe_set_sees_earlier_assignments(&self) -> bool {
        true
    }
    /// `SET key = value` sets a configuration parameter; a variable is set
    /// with `SET VAR`.
    fn supports_session_config_set(&self) -> bool {
        true
    }
    fn compound_set_assigns_variables(&self) -> bool {
        true
    }
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        DATABRICKS_TYPE_SYNONYMS
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "DATE_ADD",
            "DATE_SUB",
            "DATE_TRUNC",
            "DAYOFMONTH",
            "DAYOFWEEK",
            "DAYOFYEAR",
            "LAST_DAY",
            "MD5",
            "MONOTONICALLY_INCREASING_ID",
            "SHA1",
            "SHA2",
            "TO_DATE",
            "TO_NUMBER",
            "TO_TIMESTAMP",
            "TRY_TO_NUMBER",
            "TRY_TO_TIMESTAMP",
            "UNIX_TIMESTAMP",
            "UUID",
        ]
    }
    fn doubled_name_quotes(&self) -> &'static [(char, char)] {
        &[('`', '`')]
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "tinyint", "byte", "smallint", "short", "int", "integer", "bigint", "long", "float",
            "real", "double", "decimal", "dec", "numeric",
        ]
    }
    // Data types: "ARRAY < elementType >", "MAP < keyType,valueType >",
    // "STRUCT < [fieldName : fieldType [NOT NULL][COMMENT str][, …]] >".
    fn angle_bracket_types(&self) -> &'static [&'static str] {
        &["ARRAY", "MAP", "STRUCT"]
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        DATABRICKS_ROUTINE_SYNONYMS
    }
    fn set_assigns(&self) -> SetAssigns {
        SetAssigns::Configuration
    }
    fn builtin_routines(&self) -> &'static [SystemRoutine] {
        DATABRICKS_BUILTIN_ROUTINES
    }
    fn user_functions_write(&self) -> bool {
        false // a SQL or Python UDF runs no DML
    }
    fn supports_insert_partition_clause(&self) -> bool {
        true // INSERT { INTO | OVERWRITE } [TABLE] t PARTITION (k [= v], …)
    }
    fn insert_partition_names_columns(&self) -> bool {
        true // PARTITION (region = 'emea', dt): partition columns
    }
    fn supports_insert_table_keyword(&self) -> bool {
        true // INSERT { INTO | OVERWRITE } [TABLE] t
    }
    fn shown_settings(&self) -> &'static [ShownSetting] {
        DATABRICKS_SHOWN_SETTINGS
    }
    fn adjacent_string_literals_join(&self) -> bool {
        true
    }

    // "USE DATABASE": `DATABASE` and `SCHEMA` are interchangeable; a table
    // is `catalog.schema.table`.
    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::NotStated,
            typed_create_as: TypedCreateAs::NamesByPosition,
            shorter_column_list: ShorterColumnList::NotStated,
            database_level: DatabaseLevel::Schema,
            temporary_tables: TemporaryTables::SessionSchema { name: None },
            cte_write_target: CteWriteTarget::NotStated,
            write_target_source: WriteTargetSource::BesideSources,
            default_search_path: DefaultSearchPath::Schemas(&["default"]),
            schema_after_catalog_change: SchemaAfterCatalogChange::Named("default"),
            pivot_column_names: PivotColumnNames::ValueThenAggregates,
            values_column_names: ValuesColumnNames::Numbered {
                prefix: "col",
                first: 1,
            },
            routine_body_namespace: RoutineBodyNamespace::CreationSession,
            view_query_namespace: ViewQueryNamespace::Session,
            schema_holds: SchemaHolds::NONE,
            renamed_object_schema: RenamedObjectSchema::CurrentExceptVolumes,
            drop_table_dependents: DropTableDependents::DroppedUnlessRestrict,
            implied_not_null: ImpliedNotNull::Key,
            bare_clone: BareClone::Deep,
            bare_variable: BareVariable::NotStated,
            cast_over_length: CastOverLength::NotStated,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::Kept,
            loop_query: LoopQueryRuns::OnceForDelta,
            definition_in_transaction: InTransaction::NotStated,
            truncate_in_transaction: InTransaction::NotStated,
            access_in_transaction: InTransaction::NotStated,
            temporary_in_transaction: InTransaction::NotStated,
            routine_transactions: RoutineTransactions::NotStated,
            raised_end: RaisedEnd::NotStated,
            raised_warning: RaisedWarning::NotStated,
            nested_begin: NestedBegin::NotStated,
            script_return: ScriptReturn::NotStated,
            dynamic_sql_variables: DynamicSqlVariables::NotStated,
            error_in_transaction: ErrorInTransaction::NotStated,
            end_below_call: EndBelowCall::NotStated,
            atomic_routines: AtomicRoutines::NotStated,
            trigger_transaction: TriggerTransaction::NotStated,
            session_rollback: SessionRollback::NotStated,
            trigger_names: TriggerNames::NotStated,
            scheduled_bodies: ScheduledBodies::NOT_STATED,
            chain_outside: ChainOutside::NotStated,
            missing_savepoint: MissingSavepoint::NotStated,
            text_use: TextUse::Runs,
            run_session: RunSession::LASTS,
            owners_rights_session: OwnersRightsSession::Unchanged,
            unstated_rights: UnstatedRights::NotStated,
        }
    }

    // ---- Statement grammar shape (see trait docs) ----
    fn supports_table_query_statement(&self) -> bool {
        true
    }

    fn unqualified_grantee(&self) -> UnqualifiedGrantee {
        UnqualifiedGrantee::Principal
    }

    fn supports_distribute_sort_clauses(&self) -> bool {
        true
    }

    // "Table reference": `STREAM table_name [ table_alias ] | STREAM (
    // table_name ) [ table_alias ]`.
    fn stream_reads_a_table(&self) -> bool {
        true
    }

    // "CREATE DATABASE", "ALTER DATABASE", "DROP DATABASE": "An alias for
    // CREATE SCHEMA" (ALTER SCHEMA, DROP SCHEMA).
    fn database_is_schema(&self) -> bool {
        true
    }

    // "SHOW USERS": `SHOW USERS [ [ LIKE ] pattern_expression ]`; SHOW
    // GROUPS, SCHEMAS, TABLES, VIEWS and FUNCTIONS write `[ LIKE ]` alike.
    fn show_pattern_may_omit_like(&self) -> bool {
        true
    }

    // "DECLARE VARIABLE": `DECLARE [ OR REPLACE ] [ VARIABLE | VAR ]
    // variable_name [ data_type ] [ { DEFAULT | = } default_expression ]`.
    fn declare_has_variable_keyword(&self) -> bool {
        true
    }

    // ========================================================================
    // Core Identity
    // ========================================================================

    fn name(&self) -> &'static str {
        "databricks"
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(databricks_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        '`' // Databricks uses backticks for identifier quoting
    }

    fn max_identifier_length(&self) -> Option<usize> {
        Some(255) // Databricks allows up to 255 characters for identifiers
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        false // Databricks is case-insensitive for identifiers by default
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        true // Databricks reads "..." (and r"...") as a string; identifiers are backquoted
    }

    fn supports_string_escapes(&self) -> bool {
        true // Databricks supports \n, \t, \\, etc.
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        true // Databricks: backslash escapes are active in '...' strings
    }

    // Spark's STRING_LITERAL: `'R\'' (~'\'')* '\''` and `'R"' (~'"')* '"'`,
    // its lexer case-insensitive; "If the string is prefixed with `r` there is
    // no escape character" (string-type reference).
    fn reads_raw_strings_to_first_quote(&self) -> bool {
        true
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    fn supports_nested_block_comments(&self) -> bool {
        true // Databricks nests bracketed comments
    }

    fn requires_space_after_double_dash(&self) -> bool {
        false // Databricks: -- starts a comment without requiring a space
    }

    fn supports_version_comments(&self) -> bool {
        false // Version comments are MySQL-specific
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        true // MERGE INTO is widely used with Delta Lake
    }

    fn supports_cte(&self) -> bool {
        true // Databricks supports WITH and RECURSIVE CTEs
    }

    fn supports_lateral(&self) -> bool {
        true // LATERAL is supported in Databricks
    }

    fn supports_window_functions(&self) -> bool {
        true // Full window function support
    }

    fn supports_named_window_clause(&self) -> bool {
        true // Databricks supports SELECT ... WINDOW ...
    }

    fn supports_qualify(&self) -> bool {
        true // QUALIFY is supported in Databricks
    }

    fn supports_sample(&self) -> bool {
        true // TABLESAMPLE is supported in Databricks
    }

    fn supports_time_travel(&self) -> bool {
        true // Databricks supports VERSION AS OF / TIMESTAMP AS OF for Delta tables
    }

    fn supports_pivot(&self) -> bool {
        true // PIVOT is supported
    }

    fn supports_unpivot(&self) -> bool {
        true // UNPIVOT is supported
    }

    fn supports_flatten(&self) -> bool {
        false // Databricks uses explode()/posexplode() instead of FLATTEN()
    }

    fn supports_values_as_table(&self) -> bool {
        true // VALUES can be used as a table source
    }

    fn is_table_valued_function(&self, name: &str) -> bool {
        // Databricks supports explode, posexplode, inline, stack as table-generating functions
        matches!(
            AsciiUpper::new(name).as_str(),
            "EXPLODE" | "POSEXPLODE" | "INLINE" | "STACK" | "GENERATOR"
        )
    }

    fn introduced_arguments(&self, function: &str) -> &'static [IntroducedArgument] {
        match AsciiUpper::new(function).as_str() {
            "OVERLAY" => OVERLAY_ARGUMENTS,
            _ => &[],
        }
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            "DATEADD" | "DATE_ADD" | "DATEDIFF" | "DATE_DIFF" => PART_FIRST_OF_THREE,
            "TIMESTAMPADD" | "TIMESTAMPDIFF" => PART_FIRST,
            _ => &[],
        }
    }

    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        use crate::ast::DatePart;
        Some(match AsciiUpper::new(word).as_str() {
            "Y" | "YR" | "YRS" => DatePart::Year,
            "QTR" => DatePart::Quarter,
            "MON" | "MONS" => DatePart::Month,
            "W" => DatePart::Week,
            "D" => DatePart::Day,
            "DOW" => DatePart::DayOfWeek,
            "DOW_ISO" => DatePart::DayOfWeekIso,
            "DOY" => DatePart::DayOfYear,
            "H" | "HR" | "HRS" => DatePart::Hour,
            "M" | "MIN" | "MINS" => DatePart::Minute,
            "S" | "SEC" | "SECS" => DatePart::Second,
            _ => return DatePart::from_name(word),
        })
    }

    fn except_is_star_modifier(&self) -> bool {
        true // Databricks supports SELECT * EXCEPT(...) in star clause
    }

    fn supports_projection_exclude(&self) -> bool {
        false // Databricks EXCEPT is star-attached, not a trailing list clause
    }

    fn scripting_requires_begin(&self) -> bool {
        false // Databricks: DECLARE, SET, IF, etc. are independent top-level statements
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        true // In Databricks, || is string concatenation
    }

    fn supports_json_operators(&self) -> bool {
        false // Databricks uses : (colon) for JSON field access, not -> / ->>
    }

    fn supports_named_args_operator(&self) -> bool {
        true // Databricks supports => for named parameter invocation
    }

    fn supports_type_cast_operator(&self) -> bool {
        true // Databricks supports :: for type casting (e.g., col::INT)
    }

    fn supports_distinct_on(&self) -> bool {
        false // DISTINCT ON is PostgreSQL-specific
    }

    fn supports_returning(&self) -> bool {
        false // Databricks doesn't support RETURNING clause
    }

    fn supports_for_update(&self) -> bool {
        false // Databricks doesn't support row-level locking
    }

    fn supports_for_update_nowait(&self) -> bool {
        false
    }

    fn supports_for_update_wait(&self) -> bool {
        false
    }

    fn is_clause_boundary_keyword(&self, word: &str) -> bool {
        // Databricks query organization clauses are lexed as identifiers and
        // must terminate alias scanning in FROM clause parsing.
        word.eq_ignore_ascii_case("DISTRIBUTE")
            || word.eq_ignore_ascii_case("SORT")
            || word.eq_ignore_ascii_case("CLUSTER")
            || word.eq_ignore_ascii_case("WINDOW")
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    fn hash_is_line_comment(&self) -> bool {
        false // Databricks uses -- for line comments, # is not a comment delimiter
    }

    fn supports_at_sign_identifiers(&self) -> bool {
        false // Databricks does not use @ for parameters
    }

    fn at_is_operator(&self) -> bool {
        true // Databricks uses @ for time travel: events@v123, events@20190101
    }

    fn supports_escape_string_literals(&self) -> bool {
        false // Databricks doesn't have E'...' escape string prefix
    }

    fn supports_dollar_quoted_strings(&self) -> bool {
        false // Databricks doesn't support $$...$$ dollar-quoted strings
    }

    // "ALTER VIEW": a metric view's `AS $$ yaml_string $$`.
    fn takes_yaml_view_definition(&self) -> bool {
        true
    }

    // "Variables" (DECLARE VARIABLE): a session variable is named bare or
    // as `session.name` / `system.session.name`.
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    fn number_literal_grammar(&self) -> NumberLiteralGrammar {
        // "Integral numeric literals" and "Fractional numeric literals"
        // (Databricks SQL): decimal digits with an optional `L` / `S` / `Y`
        // or `D` / `F` / `BD` type suffix.
        NumberLiteralGrammar {
            type_suffixes: true,
            ..NumberLiteralGrammar::DECIMAL
        }
    }

    fn word_operator(&self, word: &str) -> Option<WordOperator> {
        match AsciiUpper::new(word).as_str() {
            "DIV" => Some(WordOperator::IntegerDivide), // `mod` is a function only
            _ => None,
        }
    }
}

/// Create a Databricks dialect instance
pub fn databricks() -> DialectRef {
    Arc::new(DatabricksDialect)
}

// ============================================================================
// Microsoft SQL Server (T-SQL) Dialect Implementation
// ============================================================================

/// Microsoft SQL Server (T-SQL) dialect implementation.
///
/// MSSQL has several unique characteristics among the five supported dialects:
/// - `[...]` bracket-delimited identifiers (MSSQL-specific, no other dialect)
/// - `"..."` is also an identifier (with QUOTED_IDENTIFIER ON, the default since SQL Server 2000)
/// - `+` is the traditional string concatenation operator (not `||`)
/// - `||` was added as ANSI string concatenation in SQL Server 2022+
/// - `#` is NOT a comment — it denotes temp tables (`#temp`, `##global_temp`)
/// - Nested block comments `/* ... /* ... */ ... */` are supported
/// - No `::` type cast operator — uses CAST()/CONVERT()/TRY_CONVERT()
/// - No QUALIFY clause
/// - No RETURNING clause — uses OUTPUT clause instead
/// - No FOR UPDATE — uses locking hints WITH (UPDLOCK, HOLDLOCK)
/// - MERGE, PIVOT, UNPIVOT, TABLESAMPLE all supported
/// - Rich type system: MONEY, SMALLMONEY, UNIQUEIDENTIFIER, XML, HIERARCHYID,
///   GEOGRAPHY, GEOMETRY, NCHAR, NVARCHAR, DATETIME2, DATETIMEOFFSET, SQL_VARIANT
#[derive(Debug, Clone, Copy)]
pub struct MsSqlDialect;

const fn reads(name: &'static str, reads: ArgumentUse) -> SystemParameter {
    SystemParameter {
        name,
        reads,
        chosen: None,
    }
}

/// A parameter whose use `chosen` chooses, `reads` where it does not.
const fn chosen_by(name: &'static str, reads: ArgumentUse, chosen: ChosenUse) -> SystemParameter {
    SystemParameter {
        name,
        reads,
        chosen: Some(chosen),
    }
}

/// A SQL Server Agent job step's command: T-SQL the job runs where the
/// step's subsystem is `TSQL`, `sp_add_jobstep`'s default; an
/// operating-system command, a script or a package where a string names
/// another subsystem. `sp_update_jobstep` given no subsystem keeps one the
/// call does not show, so the command it sets may be T-SQL.
const JOB_STEP_COMMAND: SystemParameter = chosen_by(
    "command",
    ArgumentUse::Command,
    ChosenUse {
        by: "subsystem",
        text: "TSQL",
        reads: ArgumentUse::RunsSqlInJob,
    },
);

const fn value(name: &'static str) -> SystemParameter {
    reads(name, ArgumentUse::Value)
}

const fn flag(name: &'static str) -> SystemParameter {
    reads(name, ArgumentUse::Flag)
}

const fn name(name: &'static str) -> SystemParameter {
    reads(name, ArgumentUse::Name)
}

/// A procedure's one form: any of its parameters may be left out.
const fn procedure(
    parameters: &'static [SystemParameter],
    rest: Option<ArgumentUse>,
) -> SystemForm {
    SystemForm {
        parameters,
        required: 0,
        rest,
    }
}

/// A form taking exactly `parameters`.
const fn exactly(parameters: &'static [SystemParameter]) -> SystemForm {
    SystemForm {
        parameters,
        required: parameters.len(),
        rest: None,
    }
}

/// The T-SQL system procedures and rowset functions the engine reads, with
/// what each does with each argument (Transact-SQL reference, "System
/// stored procedures", "Rowset functions"). A procedure whose later
/// parameters are not listed takes no argument past those listed that is
/// read as shown.
const MSSQL_SYSTEM_ROUTINES: &[SystemRoutine] = &[
    // Cryptographic functions that take a passphrase or a password.
    SystemRoutine {
        name: "encryptbypassphrase",
        forms: &[taking(MSSQL_PASSPHRASE, 2)],
    },
    SystemRoutine {
        name: "decryptbypassphrase",
        forms: &[taking(MSSQL_PASSPHRASE, 2)],
    },
    SystemRoutine {
        name: "decryptbykeyautoasymkey",
        forms: &[taking(MSSQL_KEY_PASSWORD_SECOND, 3)],
    },
    SystemRoutine {
        name: "decryptbykeyautocert",
        forms: &[taking(MSSQL_KEY_PASSWORD_SECOND, 3)],
    },
    SystemRoutine {
        name: "decryptbyasymkey",
        forms: &[taking(MSSQL_KEY_PASSWORD_THIRD, 2)],
    },
    SystemRoutine {
        name: "decryptbycert",
        forms: &[taking(MSSQL_KEY_PASSWORD_THIRD, 2)],
    },
    SystemRoutine {
        name: "signbyasymkey",
        forms: &[taking(MSSQL_KEY_PASSWORD_THIRD, 2)],
    },
    SystemRoutine {
        name: "signbycert",
        forms: &[taking(MSSQL_KEY_PASSWORD_THIRD, 2)],
    },
    SystemRoutine {
        name: "pwdencrypt",
        forms: &[taking(&[credential("password")], 1)],
    },
    SystemRoutine {
        name: "pwdcompare",
        forms: &[taking(
            &[
                credential("clear_text_password"),
                value("password_hash"),
                value("version"),
            ],
            2,
        )],
    },
    SystemRoutine {
        name: "openquery",
        forms: &[exactly(&[
            reads("linked_server", ArgumentUse::Server),
            reads("query", ArgumentUse::RunsSqlRemotely),
        ])],
    },
    SystemRoutine {
        name: "openrowset",
        forms: &[exactly(&[
            value("provider_name"),
            reads("datasource", ArgumentUse::ConnectionString),
            reads("query", ArgumentUse::RunsSqlRemotely),
        ])],
    },
    SystemRoutine {
        name: "opendatasource",
        forms: &[exactly(&[
            value("provider_name"),
            reads("init_string", ArgumentUse::ConnectionString),
        ])],
    },
    SystemRoutine {
        name: "sp_prepare",
        forms: &[procedure(
            &[
                value("handle"),
                value("params"),
                reads("stmt", ArgumentUse::RunsSql),
                value("options"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_prepexec",
        forms: &[procedure(
            &[
                value("handle"),
                value("params"),
                reads("stmt", ArgumentUse::RunsSql),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_cursorprepare",
        forms: &[procedure(
            &[
                value("prepared_handle"),
                value("params"),
                reads("stmt", ArgumentUse::RunsSql),
                value("options"),
                value("scrollopt"),
                value("ccopt"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_cursoropen",
        forms: &[procedure(
            &[
                value("cursor"),
                reads("stmt", ArgumentUse::RunsSql),
                value("scrollopt"),
                value("ccopt"),
                value("rowcount"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_cursorprepexec",
        forms: &[procedure(
            &[
                value("prepared_handle"),
                value("cursor"),
                value("params"),
                reads("statement", ArgumentUse::RunsSql),
                value("options"),
                value("scrollopt"),
                value("ccopt"),
                value("rowcount"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_execute_external_script",
        forms: &[procedure(
            &[
                value("language"),
                reads("script", ArgumentUse::Command),
                reads("input_data_1", ArgumentUse::RunsSql),
                value("input_data_1_name"),
                value("output_data_1_name"),
                value("parallel"),
                value("params"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_executesql",
        forms: &[procedure(
            &[reads("stmt", ArgumentUse::RunsSql), value("params")],
            Some(ArgumentUse::Value),
        )],
    },
    // Azure SQL Database ("sp_execute_remote"): the database the data source
    // names runs the statement.
    SystemRoutine {
        name: "sp_execute_remote",
        forms: &[procedure(
            &[
                reads("data_source_name", ArgumentUse::Server),
                reads("stmt", ArgumentUse::RunsSqlRemotely),
                value("params"),
            ],
            Some(ArgumentUse::Value),
        )],
    },
    // Not in the reference: the parameters are those of `sys.all_parameters`
    // on SQL Server 2022, where each command ran.
    SystemRoutine {
        name: "sp_sqlexec",
        forms: &[procedure(&[reads("p1", ArgumentUse::RunsSql)], None)],
    },
    SystemRoutine {
        name: "sp_MSforeachdb",
        forms: &[procedure(
            &[
                reads("command1", ArgumentUse::RunsSql),
                value("replacechar"),
                reads("command2", ArgumentUse::RunsSql),
                reads("command3", ArgumentUse::RunsSql),
                reads("precommand", ArgumentUse::RunsSql),
                reads("postcommand", ArgumentUse::RunsSql),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_MSforeachtable",
        forms: &[procedure(
            &[
                reads("command1", ArgumentUse::RunsSql),
                value("replacechar"),
                reads("command2", ArgumentUse::RunsSql),
                reads("command3", ArgumentUse::RunsSql),
                reads("whereand", ArgumentUse::WritesIntoSql),
                reads("precommand", ArgumentUse::RunsSql),
                reads("postcommand", ArgumentUse::RunsSql),
            ],
            None,
        )],
    },
    // Database Mail: `@query` runs in a session of its own, in the database
    // `@execute_query_database` names; `@file_attachments` names server
    // files it attaches ("sp_send_dbmail").
    SystemRoutine {
        name: "sp_send_dbmail",
        forms: &[procedure(
            &[
                value("profile_name"),
                value("recipients"),
                value("copy_recipients"),
                value("blind_copy_recipients"),
                value("subject"),
                value("body"),
                value("body_format"),
                value("importance"),
                value("sensitivity"),
                name("file_attachments"),
                reads("query", ArgumentUse::RunsSqlInOwnSession),
                name("execute_query_database"),
                flag("attach_query_result_as_file"),
                value("query_attachment_filename"),
                flag("query_result_header"),
                value("query_result_width"),
                value("query_result_separator"),
                flag("exclude_query_output"),
                flag("append_query_error"),
                flag("query_no_truncate"),
                flag("query_result_no_padding"),
                value("mailitem_id"),
                value("from_address"),
                value("reply_to"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "xp_cmdshell",
        forms: &[procedure(
            &[
                reads("command_string", ArgumentUse::Command),
                value("no_output"),
            ],
            None,
        )],
    },
    // `sp_configure`: a configuration option's name, and its value, an
    // `int` (SQL Server documentation, "sp_configure").
    SystemRoutine {
        name: "sp_configure",
        forms: &[procedure(&[name("configname"), name("configvalue")], None)],
    },
    // A database role's name and a user's, a login's or a role's
    // ("sp_addrolemember", "sp_droprolemember").
    SystemRoutine {
        name: "sp_addrolemember",
        forms: &[procedure(&[name("rolename"), name("membername")], None)],
    },
    SystemRoutine {
        name: "sp_droprolemember",
        forms: &[procedure(&[name("rolename"), name("membername")], None)],
    },
    // A login's name and a fixed server role's ("sp_addsrvrolemember",
    // "sp_dropsrvrolemember").
    SystemRoutine {
        name: "sp_addsrvrolemember",
        forms: &[procedure(&[name("loginame"), name("rolename")], None)],
    },
    SystemRoutine {
        name: "sp_dropsrvrolemember",
        forms: &[procedure(&[name("loginame"), name("rolename")], None)],
    },
    // An object's current name, its new name and its type ("sp_rename").
    SystemRoutine {
        name: "sp_rename",
        forms: &[procedure(
            &[name("objname"), name("newname"), name("objtype")],
            None,
        )],
    },
    // The linked server's name, the product, the OLE DB provider's name,
    // the data source (a server's network name, or a provider's data
    // source, whose password a report masks wherever it is written as a
    // connection string's), the location and the catalog; the provider
    // string may hold a password ("sp_addlinkedserver").
    SystemRoutine {
        name: "sp_addlinkedserver",
        forms: &[procedure(
            &[
                name("server"),
                name("srvproduct"),
                name("provider"),
                name("datasrc"),
                name("location"),
                reads("provstr", ArgumentUse::ConnectionString),
                name("catalog"),
                value("linkedstyle"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_addlinkedsrvlogin",
        forms: &[procedure(
            &[
                value("rmtsrvname"),
                value("useself"),
                value("locallogin"),
                value("rmtuser"),
                reads("rmtpassword", ArgumentUse::Credential),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_add_jobstep",
        forms: &[procedure(
            &[
                value("job_id"),
                value("job_name"),
                value("step_id"),
                value("step_name"),
                value("subsystem"),
                JOB_STEP_COMMAND,
                reads("additional_parameters", ArgumentUse::Command),
                value("cmdexec_success_code"),
                value("on_success_action"),
                value("on_success_step_id"),
                value("on_fail_action"),
                value("on_fail_step_id"),
                value("server"),
                value("database_name"),
                value("database_user_name"),
                value("retry_attempts"),
                value("retry_interval"),
                value("os_run_priority"),
                value("output_file_name"),
                value("flags"),
                value("proxy_id"),
                value("proxy_name"),
                value("step_uid"),
            ],
            None,
        )],
    },
    // sp_add_jobstep's parameters, in the same order, but `@step_uid`
    // ("sp_update_jobstep").
    SystemRoutine {
        name: "sp_update_jobstep",
        forms: &[procedure(
            &[
                value("job_id"),
                value("job_name"),
                value("step_id"),
                value("step_name"),
                value("subsystem"),
                JOB_STEP_COMMAND,
                reads("additional_parameters", ArgumentUse::Command),
                value("cmdexec_success_code"),
                value("on_success_action"),
                value("on_success_step_id"),
                value("on_fail_action"),
                value("on_fail_step_id"),
                value("server"),
                value("database_name"),
                value("database_user_name"),
                value("retry_attempts"),
                value("retry_interval"),
                value("os_run_priority"),
                value("output_file_name"),
                value("flags"),
                value("proxy_id"),
                value("proxy_name"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_setapprole",
        forms: &[procedure(
            &[
                value("rolename"),
                reads("password", ArgumentUse::Credential),
                value("encrypt"),
                value("fCreateCookie"),
                value("cookie"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_addapprole",
        forms: &[procedure(
            &[
                value("rolename"),
                reads("password", ArgumentUse::Credential),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_approlepassword",
        forms: &[procedure(
            &[value("rolename"), reads("newpwd", ArgumentUse::Credential)],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_addlogin",
        forms: &[procedure(
            &[
                value("loginame"),
                reads("passwd", ArgumentUse::Credential),
                value("defdb"),
                value("deflanguage"),
                value("sid"),
                value("encryptopt"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_password",
        forms: &[procedure(
            &[
                reads("old", ArgumentUse::Credential),
                reads("new", ArgumentUse::Credential),
                value("loginame"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_change_users_login",
        forms: &[procedure(
            &[
                value("Action"),
                value("UserNamePattern"),
                value("LoginName"),
                reads("Password", ArgumentUse::Credential),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_control_dbmasterkey_password",
        forms: &[procedure(
            &[
                value("db_name"),
                reads("password", ArgumentUse::Credential),
                value("action"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_adddistributor",
        forms: &[procedure(
            &[
                value("distributor"),
                value("heartbeat_interval"),
                reads("password", ArgumentUse::Credential),
                value("from_scripting"),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_changedistributor_password",
        forms: &[procedure(
            &[reads("password", ArgumentUse::Credential)],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_addsubscriber",
        forms: &[procedure(
            &[
                value("subscriber"),
                value("type"),
                value("login"),
                reads("password", ArgumentUse::Credential),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_changesubscriber",
        forms: &[procedure(
            &[
                value("subscriber"),
                value("type"),
                value("login"),
                reads("password", ArgumentUse::Credential),
            ],
            None,
        )],
    },
    SystemRoutine {
        name: "sp_adddistpublisher",
        forms: &[procedure(
            &[
                value("publisher"),
                value("distribution_db"),
                value("security_mode"),
                value("login"),
                reads("password", ArgumentUse::Credential),
            ],
            None,
        )],
    },
];

/// dblink's SQL argument, run on the server its connection reaches.
const REMOTE_SQL: SystemParameter = reads("sql", ArgumentUse::RunsSqlRemotely);
/// dblink's connection: a connection's name or a connection string.
const CONNECTION: SystemParameter = reads("connname", ArgumentUse::ConnectionString);
const FAIL_ON_ERROR: SystemParameter = flag("fail_on_error");

/// pg_cron's job SQL: the command a job runs on its schedule, in a
/// connection of its own, in the database it names or the one it was
/// scheduled from.
const CRON_COMMAND: SystemParameter = reads("command", ArgumentUse::RunsSqlInJob);

/// The functions of the pg_cron extension that schedule SQL, each named with
/// its `cron` schema, as a call writes it (pg_cron's `pg_cron.sql` and
/// README): `schedule`'s two forms, and the two that take a job's database,
/// user and switch, which `alter_job` may each leave out.
const POSTGRES_BUILTIN_ROUTINES: &[SystemRoutine] = &[
    SystemRoutine {
        name: "cron.schedule",
        forms: &[
            exactly(&[value("schedule"), CRON_COMMAND]),
            exactly(&[name("job_name"), value("schedule"), CRON_COMMAND]),
        ],
    },
    SystemRoutine {
        name: "cron.schedule_in_database",
        forms: &[taking(
            &[
                name("job_name"),
                value("schedule"),
                CRON_COMMAND,
                name("database"),
                name("username"),
                flag("active"),
            ],
            4,
        )],
    },
    SystemRoutine {
        name: "cron.alter_job",
        forms: &[taking(
            &[
                value("job_id"),
                value("schedule"),
                CRON_COMMAND,
                name("database"),
                name("username"),
                flag("active"),
            ],
            1,
        )],
    },
    // The aws_s3 extension of Amazon RDS and Aurora ("Exporting data from an
    // RDS for PostgreSQL DB instance to Amazon S3").
    SystemRoutine {
        name: "aws_s3.query_export_to_s3",
        forms: &[
            taking(
                &[
                    reads("query", ArgumentUse::RunsSql),
                    value("s3_info"),
                    value("options"),
                    value("kms_key"),
                ],
                2,
            ),
            taking(
                &[
                    reads("query", ArgumentUse::RunsSql),
                    name("bucket"),
                    name("file_path"),
                    name("region"),
                    value("options"),
                    value("kms_key"),
                ],
                3,
            ),
        ],
    },
    // pglogical's README: "Execute locally and then send the specified command
    // to the replication queue".
    SystemRoutine {
        name: "pglogical.replicate_ddl_command",
        forms: &[taking(
            &[
                reads("command", ArgumentUse::RunsSql),
                value("replication_sets"),
            ],
            1,
        )],
    },
];

/// Citus's: SQL the cluster's own nodes run, each in a session of its own.
const NODE_COMMAND: SystemParameter = reads("command", ArgumentUse::RunsSqlInOwnSession);
/// tablefunc's source SQL.
const SOURCE_SQL: SystemParameter = reads("source_sql", ArgumentUse::RunsSql);
/// tablefunc's `connectby`: each name as given, in the query it builds.
const RELATION: SystemParameter = reads("relname", ArgumentUse::WritesIntoSql);
const KEY_FIELD: SystemParameter = reads("keyid_fld", ArgumentUse::WritesIntoSql);
const PARENT_FIELD: SystemParameter = reads("parent_keyid_fld", ArgumentUse::WritesIntoSql);
const ORDER_FIELD: SystemParameter = reads("orderby_fld", ArgumentUse::WritesIntoSql);

/// The functions of PostgreSQL and of its dblink extension that the engine
/// reads, with what each does with each argument (PostgreSQL documentation,
/// "dblink", "XML Functions", "Text Search Functions"). A dblink function
/// whose arguments are names and options only reads values.
const POSTGRES_SYSTEM_ROUTINES: &[SystemRoutine] = &[
    SystemRoutine {
        name: "dblink",
        forms: &[
            exactly(&[REMOTE_SQL]),
            exactly(&[REMOTE_SQL, FAIL_ON_ERROR]),
            exactly(&[CONNECTION, REMOTE_SQL]),
            exactly(&[CONNECTION, REMOTE_SQL, FAIL_ON_ERROR]),
        ],
    },
    SystemRoutine {
        name: "dblink_exec",
        forms: &[
            exactly(&[REMOTE_SQL]),
            exactly(&[REMOTE_SQL, FAIL_ON_ERROR]),
            exactly(&[CONNECTION, REMOTE_SQL]),
            exactly(&[CONNECTION, REMOTE_SQL, FAIL_ON_ERROR]),
        ],
    },
    SystemRoutine {
        name: "dblink_send_query",
        forms: &[exactly(&[CONNECTION, REMOTE_SQL])],
    },
    SystemRoutine {
        name: "dblink_open",
        forms: &[
            exactly(&[value("cursorname"), REMOTE_SQL]),
            exactly(&[value("cursorname"), REMOTE_SQL, FAIL_ON_ERROR]),
            exactly(&[CONNECTION, value("cursorname"), REMOTE_SQL]),
            exactly(&[CONNECTION, value("cursorname"), REMOTE_SQL, FAIL_ON_ERROR]),
        ],
    },
    SystemRoutine {
        name: "dblink_connect",
        forms: &[
            exactly(&[reads("connstr", ArgumentUse::ConnectionString)]),
            exactly(&[
                value("connname"),
                reads("connstr", ArgumentUse::ConnectionString),
            ]),
        ],
    },
    SystemRoutine {
        name: "dblink_connect_u",
        forms: &[
            exactly(&[reads("connstr", ArgumentUse::ConnectionString)]),
            exactly(&[
                value("connname"),
                reads("connstr", ArgumentUse::ConnectionString),
            ]),
        ],
    },
    SystemRoutine {
        name: "dblink_disconnect",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_fetch",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_close",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_get_result",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_is_busy",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_cancel_query",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_error_message",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_get_connections",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_get_notify",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_get_pkey",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_build_sql_insert",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_build_sql_delete",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    SystemRoutine {
        name: "dblink_build_sql_update",
        forms: &[procedure(&[], Some(ArgumentUse::Value))],
    },
    // tablefunc ("crosstab(text)", "crosstabN(text)", "crosstab(text, text)",
    // "connectby").
    SystemRoutine {
        name: "crosstab",
        forms: &[
            exactly(&[SOURCE_SQL]),
            exactly(&[SOURCE_SQL, reads("category_sql", ArgumentUse::RunsSql)]),
        ],
    },
    SystemRoutine {
        name: "crosstab2",
        forms: &[exactly(&[SOURCE_SQL])],
    },
    SystemRoutine {
        name: "crosstab3",
        forms: &[exactly(&[SOURCE_SQL])],
    },
    SystemRoutine {
        name: "crosstab4",
        forms: &[exactly(&[SOURCE_SQL])],
    },
    SystemRoutine {
        name: "connectby",
        forms: &[
            taking(
                &[
                    RELATION,
                    KEY_FIELD,
                    PARENT_FIELD,
                    value("start_with"),
                    value("max_depth"),
                    value("branch_delim"),
                ],
                5,
            ),
            taking(
                &[
                    RELATION,
                    KEY_FIELD,
                    PARENT_FIELD,
                    ORDER_FIELD,
                    value("start_with"),
                    value("max_depth"),
                    value("branch_delim"),
                ],
                6,
            ),
        ],
    },
    // xml2 ("xpath_table"): "It is inserted into the query".
    SystemRoutine {
        name: "xpath_table",
        forms: &[exactly(&[
            reads("key", ArgumentUse::WritesIntoSql),
            reads("document", ArgumentUse::WritesIntoSql),
            reads("relation", ArgumentUse::WritesIntoSql),
            value("xpaths"),
            reads("criteria", ArgumentUse::WritesIntoSql),
        ])],
    },
    // Citus ("Citus Utility Functions").
    SystemRoutine {
        name: "run_command_on_workers",
        forms: &[taking(&[NODE_COMMAND, flag("parallel")], 1)],
    },
    SystemRoutine {
        name: "run_command_on_coordinator",
        forms: &[taking(
            &[NODE_COMMAND, flag("give_warning_for_connection_errors")],
            1,
        )],
    },
    SystemRoutine {
        name: "run_command_on_all_nodes",
        forms: &[taking(
            &[
                NODE_COMMAND,
                flag("parallel"),
                flag("give_warning_for_connection_errors"),
            ],
            1,
        )],
    },
    SystemRoutine {
        name: "run_command_on_shards",
        forms: &[taking(
            &[name("table_name"), NODE_COMMAND, flag("parallel")],
            2,
        )],
    },
    SystemRoutine {
        name: "run_command_on_placements",
        forms: &[taking(
            &[name("table_name"), NODE_COMMAND, flag("parallel")],
            2,
        )],
    },
    SystemRoutine {
        name: "run_command_on_colocated_placements",
        forms: &[taking(
            &[
                name("table_name1"),
                name("table_name2"),
                NODE_COMMAND,
                flag("parallel"),
            ],
            3,
        )],
    },
    SystemRoutine {
        name: "master_run_on_worker",
        forms: &[exactly(&[
            value("worker_name"),
            value("port"),
            NODE_COMMAND,
            flag("parallel"),
        ])],
    },
    // pg_background's README: SQL a worker process runs in a transaction of
    // its own.
    SystemRoutine {
        name: "pg_background_launch",
        forms: &[taking(
            &[
                reads("sql", ArgumentUse::RunsSqlInOwnSession),
                value("queue_size"),
                value("label"),
            ],
            1,
        )],
    },
    SystemRoutine {
        name: "query_to_xml",
        forms: &[exactly(&[
            reads("query", ArgumentUse::RunsSql),
            flag("nulls"),
            flag("tableforest"),
            value("targetns"),
        ])],
    },
    SystemRoutine {
        name: "query_to_xmlschema",
        forms: &[exactly(&[
            reads("query", ArgumentUse::RunsSql),
            flag("nulls"),
            flag("tableforest"),
            value("targetns"),
        ])],
    },
    SystemRoutine {
        name: "query_to_xml_and_xmlschema",
        forms: &[exactly(&[
            reads("query", ArgumentUse::RunsSql),
            flag("nulls"),
            flag("tableforest"),
            value("targetns"),
        ])],
    },
    SystemRoutine {
        name: "ts_stat",
        forms: &[
            exactly(&[reads("sqlquery", ArgumentUse::RunsSql)]),
            exactly(&[reads("sqlquery", ArgumentUse::RunsSql), value("weights")]),
        ],
    },
    SystemRoutine {
        name: "ts_rewrite",
        forms: &[
            exactly(&[value("query"), reads("select", ArgumentUse::RunsSql)]),
            exactly(&[value("query"), value("target"), value("substitute")]),
        ],
    },
    // pgcrypto ("pgcrypto — cryptographic functions").
    SystemRoutine {
        name: "pgp_sym_encrypt",
        forms: &[taking(PG_SYMMETRIC, 2)],
    },
    SystemRoutine {
        name: "pgp_sym_encrypt_bytea",
        forms: &[taking(PG_SYMMETRIC, 2)],
    },
    SystemRoutine {
        name: "pgp_sym_decrypt",
        forms: &[taking(PG_SYMMETRIC, 2)],
    },
    SystemRoutine {
        name: "pgp_sym_decrypt_bytea",
        forms: &[taking(PG_SYMMETRIC, 2)],
    },
    SystemRoutine {
        name: "pgp_pub_decrypt",
        forms: &[taking(PG_SECRET_KEY, 2)],
    },
    SystemRoutine {
        name: "pgp_pub_decrypt_bytea",
        forms: &[taking(PG_SECRET_KEY, 2)],
    },
    SystemRoutine {
        name: "crypt",
        forms: &[taking(&[credential("password"), value("salt")], 2)],
    },
    SystemRoutine {
        name: "hmac",
        forms: &[taking(PG_KEYED, 3)],
    },
    SystemRoutine {
        name: "encrypt",
        forms: &[taking(PG_KEYED, 3)],
    },
    SystemRoutine {
        name: "decrypt",
        forms: &[taking(PG_KEYED, 3)],
    },
    SystemRoutine {
        name: "encrypt_iv",
        forms: &[taking(PG_KEYED_IV, 4)],
    },
    SystemRoutine {
        name: "decrypt_iv",
        forms: &[taking(PG_KEYED_IV, 4)],
    },
    // A large object's OID and the server file it is written to or read
    // from (PostgreSQL documentation, "Server-Side Functions" of large
    // objects).
    SystemRoutine {
        name: "lo_export",
        forms: &[exactly(&[value("loid"), name("filename")])],
    },
    SystemRoutine {
        name: "lo_import",
        forms: &[
            exactly(&[name("filename")]),
            exactly(&[name("filename"), value("loid")]),
        ],
    },
];

const PG_SYMMETRIC: &[SystemParameter] = &[value("data"), credential("psw"), value("options")];
const PG_SECRET_KEY: &[SystemParameter] = &[
    value("msg"),
    credential("key"),
    credential("psw"),
    value("options"),
];
const PG_KEYED: &[SystemParameter] = &[value("data"), credential("key"), value("type")];
const PG_KEYED_IV: &[SystemParameter] =
    &[value("data"), credential("key"), value("iv"), value("type")];

const MSSQL_PASSPHRASE: &[SystemParameter] = &[
    credential("passphrase"),
    value("text"),
    value("add_authenticator"),
    value("authenticator"),
];
const MSSQL_KEY_PASSWORD_SECOND: &[SystemParameter] = &[
    value("key_id"),
    credential("password"),
    value("ciphertext"),
    value("add_authenticator"),
    value("authenticator"),
];
const MSSQL_KEY_PASSWORD_THIRD: &[SystemParameter] =
    &[value("key_id"), value("text"), credential("password")];

/// The procedures of MySQL's `sys` schema that the engine reads (MySQL
/// reference, "The sys Schema").
const MYSQL_SYSTEM_ROUTINES: &[SystemRoutine] = &[SystemRoutine {
    name: "execute_prepared_stmt",
    forms: &[exactly(&[reads("in_query", ArgumentUse::RunsSql)])],
}];

const fn credential(name: &'static str) -> SystemParameter {
    reads(name, ArgumentUse::Credential)
}

/// A form taking `parameters`, the first `required` of them in every call.
const fn taking(parameters: &'static [SystemParameter], required: usize) -> SystemForm {
    SystemForm {
        parameters,
        required,
        rest: None,
    }
}

const SNOWFLAKE_PASSPHRASE: &[SystemParameter] = &[
    value("value"),
    credential("passphrase"),
    value("additional_authenticated_data"),
    value("encryption_method"),
];
const SNOWFLAKE_RAW_KEY: &[SystemParameter] = &[
    value("value"),
    credential("key"),
    value("iv"),
    value("additional_authenticated_data"),
    value("encryption_method"),
    value("aead_tag"),
];

/// The Snowflake functions that take a passphrase or a key (Snowflake SQL
/// reference, "Encryption functions").
const SNOWFLAKE_BUILTIN_ROUTINES: &[SystemRoutine] = &[
    SystemRoutine {
        name: "encrypt",
        forms: &[taking(SNOWFLAKE_PASSPHRASE, 2)],
    },
    SystemRoutine {
        name: "decrypt",
        forms: &[taking(SNOWFLAKE_PASSPHRASE, 2)],
    },
    SystemRoutine {
        name: "try_decrypt",
        forms: &[taking(SNOWFLAKE_PASSPHRASE, 2)],
    },
    SystemRoutine {
        name: "encrypt_raw",
        forms: &[taking(SNOWFLAKE_RAW_KEY, 3)],
    },
    SystemRoutine {
        name: "decrypt_raw",
        forms: &[taking(SNOWFLAKE_RAW_KEY, 3)],
    },
    SystemRoutine {
        name: "try_decrypt_raw",
        forms: &[taking(SNOWFLAKE_RAW_KEY, 3)],
    },
];

const MYSQL_AES: &[SystemParameter] = &[
    value("str"),
    credential("key_str"),
    value("init_vector"),
    value("kdf_name"),
    value("salt"),
    value("info"),
];
const MYSQL_KEYED: &[SystemParameter] = &[value("str"), credential("key_str")];
const MYSQL_PASSWORD: &[SystemParameter] = &[credential("str"), value("salt")];

/// The MySQL functions that take a key or a password (MySQL reference,
/// "Encryption and Compression Functions"; `ENCODE`, `DECODE`,
/// `DES_ENCRYPT`, `DES_DECRYPT`, `ENCRYPT` and `PASSWORD` in 5.7). A
/// built-in function's name is the built-in's, not a stored function's.
const MYSQL_BUILTIN_ROUTINES: &[SystemRoutine] = &[
    SystemRoutine {
        name: "aes_encrypt",
        forms: &[taking(MYSQL_AES, 2)],
    },
    SystemRoutine {
        name: "aes_decrypt",
        forms: &[taking(MYSQL_AES, 2)],
    },
    SystemRoutine {
        name: "des_encrypt",
        forms: &[taking(MYSQL_KEYED, 1)],
    },
    SystemRoutine {
        name: "des_decrypt",
        forms: &[taking(MYSQL_KEYED, 1)],
    },
    SystemRoutine {
        name: "encode",
        forms: &[taking(MYSQL_KEYED, 2)],
    },
    SystemRoutine {
        name: "decode",
        forms: &[taking(MYSQL_KEYED, 2)],
    },
    SystemRoutine {
        name: "encrypt",
        forms: &[taking(MYSQL_PASSWORD, 1)],
    },
    SystemRoutine {
        name: "password",
        forms: &[taking(MYSQL_PASSWORD, 1)],
    },
    SystemRoutine {
        name: "validate_password_strength",
        forms: &[taking(MYSQL_PASSWORD, 1)],
    },
];

const BIGQUERY_KEYSET: &[SystemParameter] = &[
    credential("keyset"),
    value("text"),
    value("additional_data"),
];

/// The BigQuery functions that take a keyset (GoogleSQL reference, "AEAD
/// encryption functions").
const BIGQUERY_BUILTIN_ROUTINES: &[SystemRoutine] = &[
    SystemRoutine {
        name: "aead.encrypt",
        forms: &[taking(BIGQUERY_KEYSET, 3)],
    },
    SystemRoutine {
        name: "aead.decrypt_bytes",
        forms: &[taking(BIGQUERY_KEYSET, 3)],
    },
    SystemRoutine {
        name: "aead.decrypt_string",
        forms: &[taking(BIGQUERY_KEYSET, 3)],
    },
    SystemRoutine {
        name: "deterministic_encrypt",
        forms: &[taking(BIGQUERY_KEYSET, 3)],
    },
    SystemRoutine {
        name: "deterministic_decrypt_bytes",
        forms: &[taking(BIGQUERY_KEYSET, 3)],
    },
    SystemRoutine {
        name: "deterministic_decrypt_string",
        forms: &[taking(BIGQUERY_KEYSET, 3)],
    },
    SystemRoutine {
        name: "keys.keyset_chain",
        forms: &[taking(
            &[value("kms_resource_name"), credential("first_level_keyset")],
            2,
        )],
    },
];

const DATABRICKS_AES: &[SystemParameter] = &[
    value("expr"),
    credential("key"),
    value("mode"),
    value("padding"),
    value("iv"),
    value("aad"),
];

/// The Databricks functions that take a key (Databricks SQL reference,
/// `aes_encrypt`, `aes_decrypt`, `try_aes_decrypt`).
const DATABRICKS_BUILTIN_ROUTINES: &[SystemRoutine] = &[
    SystemRoutine {
        name: "aes_encrypt",
        forms: &[taking(DATABRICKS_AES, 2)],
    },
    SystemRoutine {
        name: "aes_decrypt",
        forms: &[taking(DATABRICKS_AES, 2)],
    },
    SystemRoutine {
        name: "try_aes_decrypt",
        forms: &[taking(DATABRICKS_AES, 2)],
    },
];

/// Snowflake documentation, "String & binary functions": `LENGTH, LEN`,
/// `SUBSTR, SUBSTRING`; "Conditional expression functions": `IFNULL` and
/// its alias `NVL` take two arguments, as `COALESCE(expr1, expr2)`.
const SNOWFLAKE_ROUTINE_SYNONYMS: &[RoutineSynonyms] = &[
    routine_synonyms("LENGTH", &["LEN"]),
    routine_synonyms("SUBSTRING", &["SUBSTR"]),
    routine_synonyms_at("COALESCE", 2, &["IFNULL", "NVL"]),
];

/// PostgreSQL documentation, "String Functions and Operators".
const POSTGRES_ROUTINE_SYNONYMS: &[RoutineSynonyms] =
    &[routine_synonyms("CHAR_LENGTH", &["CHARACTER_LENGTH"])];

/// MySQL Reference Manual, "String Functions and Operators": `LENGTH`
/// counts bytes, so it is no synonym of `CHAR_LENGTH`; "Flow Control
/// Functions": `IFNULL(expr1, expr2)`.
const MYSQL_ROUTINE_SYNONYMS: &[RoutineSynonyms] = &[
    routine_synonyms("CHAR_LENGTH", &["CHARACTER_LENGTH"]),
    routine_synonyms("SUBSTRING", &["SUBSTR", "MID"]),
    routine_synonyms_at("COALESCE", 2, &["IFNULL"]),
];

/// BigQuery documentation, "String functions"; "Conditional expressions":
/// `IFNULL(expr, null_result)`.
const BIGQUERY_ROUTINE_SYNONYMS: &[RoutineSynonyms] = &[
    routine_synonyms("CHAR_LENGTH", &["CHARACTER_LENGTH"]),
    routine_synonyms("SUBSTR", &["SUBSTRING"]),
    routine_synonyms_at("COALESCE", 2, &["IFNULL"]),
];

/// Databricks SQL reference, "Built-in functions": `len`, `char_length`
/// and `character_length` are `length`; `substr` is `substring`; `ifnull`
/// and `nvl` are `coalesce(expr1, expr2)`.
const DATABRICKS_ROUTINE_SYNONYMS: &[RoutineSynonyms] = &[
    routine_synonyms("LENGTH", &["LEN", "CHAR_LENGTH", "CHARACTER_LENGTH"]),
    routine_synonyms("SUBSTRING", &["SUBSTR"]),
    routine_synonyms_at("COALESCE", 2, &["IFNULL", "NVL"]),
];

/// Microsoft SQL Server documentation, "String functions": none. `ISNULL`
/// is no `COALESCE`: its result takes the first argument's type.
const MSSQL_ROUTINE_SYNONYMS: &[RoutineSynonyms] = &[];

/// Amazon Redshift Database Developer Guide, "LEN function": `LENGTH`,
/// `CHAR_LENGTH`, `CHARACTER_LENGTH` and `TEXTLEN` are `LEN`; "NVL and
/// COALESCE functions": `NVL` is `COALESCE`, with any number of arguments.
const REDSHIFT_ROUTINE_SYNONYMS: &[RoutineSynonyms] = &[
    routine_synonyms(
        "LEN",
        &["LENGTH", "CHAR_LENGTH", "CHARACTER_LENGTH", "TEXTLEN"],
    ),
    routine_synonyms("COALESCE", &["NVL"]),
];

/// PostgreSQL documentation, chapter "Data Types", table "Data Types": each
/// type with an alias, and `time` / `timestamp` written `without time
/// zone`, which is what either names alone; `numeric(p)` is
/// `numeric(p,0)`. The server also takes standard SQL's `char varying`,
/// `nchar varying` and `national` names (`pg_typeof` gives their types).
/// The name `pg_type` gives a type, by the one the documentation gives it, where
/// they differ.
const POSTGRES_CATALOG_TYPE_NAMES: &[(&str, &str)] = &[
    ("bigint", "int8"),
    ("bit varying", "varbit"),
    ("boolean", "bool"),
    ("character", "bpchar"),
    ("character varying", "varchar"),
    ("double precision", "float8"),
    ("integer", "int4"),
    ("real", "float4"),
    ("smallint", "int2"),
    ("time with time zone", "timetz"),
    ("timestamp with time zone", "timestamptz"),
];

const POSTGRES_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    synonyms("bigint", &["int8"]),
    synonyms("bigserial", &["serial8"]),
    synonyms("bit varying", &["varbit"]),
    synonyms("boolean", &["bool"]),
    synonyms_of(
        "character",
        "(1)",
        &["char", "national character", "national char"],
    ),
    synonyms(
        "character varying",
        &[
            "varchar",
            "char varying",
            "nchar varying",
            "national character varying",
            "national char varying",
        ],
    ),
    synonyms("double precision", &["float8"]),
    synonyms("integer", &["int", "int4"]),
    decimals("numeric", "", &["decimal"]),
    synonyms("real", &["float4"]),
    synonyms("smallint", &["int2"]),
    synonyms("smallserial", &["serial2"]),
    synonyms("serial", &["serial4"]),
    synonyms("time", &["time without time zone"]),
    synonyms("time with time zone", &["timetz"]),
    synonyms("timestamp", &["timestamp without time zone"]),
    synonyms("timestamp with time zone", &["timestamptz"]),
];

/// Snowflake documentation, "Summary of data types" and each type's page:
/// the names each type is also written by, and what each means where no
/// length or precision is written: `NUMBER` is `NUMBER(38,0)`, and so is
/// each integer name, which takes none, and `NUMBER(p)` is `NUMBER(p,0)`; `VARCHAR` is `VARCHAR(16777216)`;
/// `CHAR` is `VARCHAR(1)`; a timestamp's precision is 9. `TIMESTAMP` alone
/// names the type `TIMESTAMP_TYPE_MAPPING` sets, so it is no synonym of any.
/// The server also takes `CHARACTER VARYING` and `BINARY VARYING`
/// (`SYSTEM$TYPEOF` gives their types).
const SNOWFLAKE_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    decimals(
        "number",
        "(38,0)",
        &[
            "decimal", "dec", "numeric", "int", "integer", "bigint", "smallint", "tinyint",
            "byteint",
        ],
    ),
    synonyms(
        "float",
        &["float4", "float8", "double", "double precision", "real"],
    ),
    synonyms_of(
        "varchar",
        "(16777216)",
        &[
            "string",
            "text",
            "nvarchar",
            "nvarchar2",
            "char varying",
            "character varying",
            "nchar varying",
        ],
    ),
    synonyms_of("varchar", "(1)", &["char", "character", "nchar"]),
    synonyms("binary", &["varbinary", "binary varying"]),
    synonyms_of(
        "timestamp_ntz",
        "(9)",
        &["datetime", "timestamp without time zone"],
    ),
    synonyms_of("timestamp_ltz", "(9)", &["timestamp with local time zone"]),
    synonyms_of("timestamp_tz", "(9)", &["timestamp with time zone"]),
];

/// BigQuery documentation, "Data types": the parameterized and aliased
/// names of each type; a `NUMERIC(P)` or `BIGNUMERIC(P)` has scale 0.
const BIGQUERY_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    synonyms(
        "int64",
        &["int", "smallint", "integer", "bigint", "tinyint", "byteint"],
    ),
    decimals("numeric", "", &["decimal"]),
    decimals("bignumeric", "", &["bigdecimal"]),
    synonyms("bool", &["boolean"]),
];

/// MySQL Reference Manual, "Data Types" (numeric, string and Boolean
/// type overviews): the names each type is also written by, `DECIMAL`
/// being `DECIMAL(10,0)` where no precision is written and `DECIMAL(M)`
/// `DECIMAL(M,0)`. `CHAR` is `CHAR(1)` in a column but has no length cap
/// in `CAST`, so no length is implied. `REAL` is `DOUBLE` unless the `REAL_AS_FLOAT` SQL mode is set, so it is
/// no synonym; `FLOAT` is single precision.
const MYSQL_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    synonyms("int", &["integer"]),
    decimals("decimal", "(10,0)", &["dec", "numeric", "fixed"]),
    synonyms("double", &["double precision"]),
    synonyms("tinyint", &["bool", "boolean"]),
    synonyms("char", &["character"]),
    synonyms("varchar", &["character varying"]),
    synonyms("nchar", &["national char", "national character"]),
    synonyms(
        "nvarchar",
        &[
            "national varchar",
            "national char varying",
            "national character varying",
        ],
    ),
];

/// Microsoft SQL Server documentation, "Data type synonyms": each
/// synonym and the system type it names; `numeric` is `decimal`, both
/// `decimal(18,0)` where no precision is written, `decimal(p,0)` where no
/// scale is. A string type's length
/// where none is written depends on where it is written (30 in `CAST`).
const MSSQL_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    synonyms("varbinary", &["binary varying"]),
    synonyms("varchar", &["char varying", "character varying"]),
    synonyms("char", &["character"]),
    decimals("decimal", "(18,0)", &["dec", "numeric"]),
    synonyms("float", &["double precision"]),
    synonyms("int", &["integer"]),
    synonyms("nchar", &["national character", "national char"]),
    synonyms(
        "nvarchar",
        &["national character varying", "national char varying"],
    ),
    synonyms("ntext", &["national text"]),
    synonyms("timestamp", &["rowversion"]),
];

/// Databricks SQL reference, "Data types": each type's other names,
/// `DECIMAL` being `DECIMAL(10,0)` where no precision is written and
/// `DECIMAL(p,0)` where no scale is.
const DATABRICKS_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    synonyms("bigint", &["long"]),
    synonyms("int", &["integer"]),
    synonyms("smallint", &["short"]),
    synonyms("tinyint", &["byte"]),
    synonyms("float", &["real"]),
    decimals("decimal", "(10,0)", &["dec", "numeric"]),
];

/// Amazon Redshift Database Developer Guide, "Data types", table of types
/// and their aliases, and "Character types": `CHAR` is `CHAR(1)` and
/// `BPCHAR` `CHAR(256)`; `VARCHAR` is `VARCHAR(256)`, as `TEXT` is;
/// `DECIMAL` is `DECIMAL(18,0)` where no precision is written and
/// `DECIMAL(p,0)` where no scale is.
const REDSHIFT_TYPE_SYNONYMS: &[TypeSynonyms] = &[
    synonyms("smallint", &["int2"]),
    synonyms("integer", &["int", "int4"]),
    synonyms("bigint", &["int8"]),
    decimals("decimal", "(18,0)", &["numeric"]),
    synonyms("real", &["float4"]),
    synonyms("double precision", &["float8", "float"]),
    synonyms("boolean", &["bool"]),
    synonyms_of("char", "(1)", &["character", "nchar"]),
    synonyms_of("char", "(256)", &["bpchar"]),
    synonyms_of(
        "varchar",
        "(256)",
        &["character varying", "nvarchar", "text"],
    ),
    synonyms("timestamp", &["timestamp without time zone"]),
    synonyms("timestamptz", &["timestamp with time zone"]),
    synonyms("timetz", &["time with time zone"]),
    synonyms("time", &["time without time zone"]),
    synonyms("varbyte", &["varbinary", "binary varying"]),
];

/// PostgreSQL documentation, chapter "Server Configuration": the settings
/// whose value is a schema list, a time zone, a duration, a size, a name,
/// a format, a level or a switch.
const POSTGRES_SHOWN_SETTINGS: &[ShownSetting] = &[
    setting("search_path", "runtime-config-client: Statement Behavior"),
    setting("timezone", "runtime-config-client: Locale and Formatting"),
    setting("datestyle", "runtime-config-client: Locale and Formatting"),
    setting(
        "intervalstyle",
        "runtime-config-client: Locale and Formatting",
    ),
    setting(
        "extra_float_digits",
        "runtime-config-client: Locale and Formatting",
    ),
    setting(
        "client_encoding",
        "runtime-config-client: Locale and Formatting",
    ),
    setting(
        "lc_messages",
        "runtime-config-client: Locale and Formatting",
    ),
    setting(
        "lc_monetary",
        "runtime-config-client: Locale and Formatting",
    ),
    setting("lc_numeric", "runtime-config-client: Locale and Formatting"),
    setting("lc_time", "runtime-config-client: Locale and Formatting"),
    setting(
        "statement_timeout",
        "runtime-config-client: Statement Behavior",
    ),
    setting("lock_timeout", "runtime-config-client: Statement Behavior"),
    setting(
        "idle_in_transaction_session_timeout",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "default_transaction_isolation",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "default_transaction_read_only",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "default_tablespace",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "temp_tablespaces",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "check_function_bodies",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "session_replication_role",
        "runtime-config-client: Statement Behavior",
    ),
    setting("row_security", "runtime-config-client: Statement Behavior"),
    setting("bytea_output", "runtime-config-client: Statement Behavior"),
    setting("xmloption", "runtime-config-client: Statement Behavior"),
    setting(
        "client_min_messages",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "transaction_isolation",
        "runtime-config-preset / SET TRANSACTION",
    ),
    setting("work_mem", "runtime-config-resource: Memory"),
    setting(
        "max_connections",
        "runtime-config-connection: Connection Settings",
    ),
    setting("maintenance_work_mem", "runtime-config-resource: Memory"),
    setting("temp_buffers", "runtime-config-resource: Memory"),
    setting("application_name", "runtime-config-logging: What to Log"),
    setting("log_statement", "runtime-config-logging: What to Log"),
    setting("log_min_messages", "runtime-config-logging: When to Log"),
    setting(
        "log_min_duration_statement",
        "runtime-config-logging: When to Log",
    ),
    setting("synchronous_commit", "runtime-config-wal: Settings"),
    setting("standard_conforming_strings", "runtime-config-compatible"),
    setting("jit", "runtime-config-query: Other Planner Options"),
    setting(
        "random_page_cost",
        "runtime-config-query: Planner Cost Constants",
    ),
    setting(
        "effective_cache_size",
        "runtime-config-query: Planner Cost Constants",
    ),
    setting(
        "max_parallel_workers_per_gather",
        "runtime-config-resource: Asynchronous Behavior",
    ),
    setting(
        "enable_seqscan",
        "runtime-config-query: Planner Method Configuration",
    ),
    setting(
        "enable_indexscan",
        "runtime-config-query: Planner Method Configuration",
    ),
    setting(
        "enable_nestloop",
        "runtime-config-query: Planner Method Configuration",
    ),
    setting(
        "plan_cache_mode",
        "runtime-config-query: Other Planner Options",
    ),
    setting("ssl", "runtime-config-connection: SSL"),
    setting(
        "password_encryption",
        "runtime-config-connection: Authentication",
    ),
    setting(
        "listen_addresses",
        "runtime-config-connection: Connection Settings",
    ),
    setting("fsync", "runtime-config-wal: Settings"),
    setting("full_page_writes", "runtime-config-wal: Settings"),
    setting("wal_level", "runtime-config-wal: Settings"),
    setting("log_connections", "runtime-config-logging: What to Log"),
    setting("log_disconnections", "runtime-config-logging: What to Log"),
    setting(
        "log_min_error_statement",
        "runtime-config-logging: When to Log",
    ),
    setting(
        "idle_session_timeout",
        "runtime-config-client: Statement Behavior",
    ),
    setting(
        "shared_preload_libraries",
        "runtime-config-client: Shared Library Preloading",
    ),
    setting("pgaudit.log", "pgAudit: pgaudit.log"),
    setting("pgaudit.log_level", "pgAudit: pgaudit.log_level"),
];

/// Amazon Redshift Database Developer Guide, "Configuration reference":
/// the settings whose value is a schema list, a time zone, a format, a
/// name, a count or a switch.
const REDSHIFT_SHOWN_SETTINGS: &[ShownSetting] = &[
    setting("search_path", "Configuration reference: search_path"),
    setting("timezone", "Configuration reference: timezone"),
    setting("datestyle", "Configuration reference: datestyle"),
    setting(
        "statement_timeout",
        "Configuration reference: statement_timeout",
    ),
    setting("query_group", "Configuration reference: query_group"),
    setting(
        "wlm_query_slot_count",
        "Configuration reference: wlm_query_slot_count",
    ),
    setting(
        "enable_result_cache_for_session",
        "Configuration reference: enable_result_cache_for_session",
    ),
    setting(
        "extra_float_digits",
        "Configuration reference: extra_float_digits",
    ),
    setting(
        "max_concurrency_scaling_clusters",
        "Configuration reference: max_concurrency_scaling_clusters",
    ),
    setting(
        "analyze_threshold_percent",
        "Configuration reference: analyze_threshold_percent",
    ),
    setting(
        "describe_field_name_in_uppercase",
        "Configuration reference: describe_field_name_in_uppercase",
    ),
    setting(
        "enable_case_sensitive_identifier",
        "Configuration reference: enable_case_sensitive_identifier",
    ),
    setting(
        "json_parse_truncate_strings",
        "Configuration reference: json_parse_truncate_strings",
    ),
    setting(
        "application_name",
        "Configuration reference: application_name",
    ),
    setting("auto_mv", "Configuration reference: auto_mv"),
];

/// Snowflake SQL reference, "Parameters": the session parameters whose
/// value is a tag, a time zone, a format, a duration, a count or a switch,
/// a user's switches and counts ("CREATE USER"), and the public keys of key
/// pair authentication.
const SNOWFLAKE_SHOWN_SETTINGS: &[ShownSetting] = &[
    setting(
        "PASSWORD_MIN_LENGTH",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_LENGTH",
    ),
    setting(
        "PASSWORD_MAX_LENGTH",
        "CREATE PASSWORD POLICY: PASSWORD_MAX_LENGTH",
    ),
    setting(
        "PASSWORD_MIN_UPPER_CASE_CHARS",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_UPPER_CASE_CHARS",
    ),
    setting(
        "PASSWORD_MIN_LOWER_CASE_CHARS",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_LOWER_CASE_CHARS",
    ),
    setting(
        "PASSWORD_MIN_NUMERIC_CHARS",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_NUMERIC_CHARS",
    ),
    setting(
        "PASSWORD_MIN_SPECIAL_CHARS",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_SPECIAL_CHARS",
    ),
    setting(
        "PASSWORD_MIN_AGE_DAYS",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_AGE_DAYS",
    ),
    setting(
        "PASSWORD_MAX_AGE_DAYS",
        "CREATE PASSWORD POLICY: PASSWORD_MAX_AGE_DAYS",
    ),
    setting(
        "PASSWORD_MAX_RETRIES",
        "CREATE PASSWORD POLICY: PASSWORD_MAX_RETRIES",
    ),
    setting(
        "PASSWORD_LOCKOUT_TIME_MINS",
        "CREATE PASSWORD POLICY: PASSWORD_LOCKOUT_TIME_MINS",
    ),
    setting(
        "PASSWORD_HISTORY",
        "CREATE PASSWORD POLICY: PASSWORD_HISTORY",
    ),
    setting("QUERY_TAG", "Parameters: QUERY_TAG"),
    setting("TIMEZONE", "Parameters: TIMEZONE"),
    setting("DATE_INPUT_FORMAT", "Parameters: DATE_INPUT_FORMAT"),
    setting("DATE_OUTPUT_FORMAT", "Parameters: DATE_OUTPUT_FORMAT"),
    setting("TIME_INPUT_FORMAT", "Parameters: TIME_INPUT_FORMAT"),
    setting("TIME_OUTPUT_FORMAT", "Parameters: TIME_OUTPUT_FORMAT"),
    setting(
        "TIMESTAMP_INPUT_FORMAT",
        "Parameters: TIMESTAMP_INPUT_FORMAT",
    ),
    setting(
        "TIMESTAMP_OUTPUT_FORMAT",
        "Parameters: TIMESTAMP_OUTPUT_FORMAT",
    ),
    setting(
        "TIMESTAMP_LTZ_OUTPUT_FORMAT",
        "Parameters: TIMESTAMP_LTZ_OUTPUT_FORMAT",
    ),
    setting(
        "TIMESTAMP_NTZ_OUTPUT_FORMAT",
        "Parameters: TIMESTAMP_NTZ_OUTPUT_FORMAT",
    ),
    setting(
        "TIMESTAMP_TZ_OUTPUT_FORMAT",
        "Parameters: TIMESTAMP_TZ_OUTPUT_FORMAT",
    ),
    setting(
        "TIMESTAMP_TYPE_MAPPING",
        "Parameters: TIMESTAMP_TYPE_MAPPING",
    ),
    setting(
        "TIMESTAMP_DAY_IS_ALWAYS_24H",
        "Parameters: TIMESTAMP_DAY_IS_ALWAYS_24H",
    ),
    setting(
        "CLIENT_TIMESTAMP_TYPE_MAPPING",
        "Parameters: CLIENT_TIMESTAMP_TYPE_MAPPING",
    ),
    setting("BINARY_INPUT_FORMAT", "Parameters: BINARY_INPUT_FORMAT"),
    setting("BINARY_OUTPUT_FORMAT", "Parameters: BINARY_OUTPUT_FORMAT"),
    setting(
        "GEOGRAPHY_OUTPUT_FORMAT",
        "Parameters: GEOGRAPHY_OUTPUT_FORMAT",
    ),
    setting("WEEK_START", "Parameters: WEEK_START"),
    setting("WEEK_OF_YEAR_POLICY", "Parameters: WEEK_OF_YEAR_POLICY"),
    setting(
        "TWO_DIGIT_CENTURY_START",
        "Parameters: TWO_DIGIT_CENTURY_START",
    ),
    setting(
        "STATEMENT_TIMEOUT_IN_SECONDS",
        "Parameters: STATEMENT_TIMEOUT_IN_SECONDS",
    ),
    setting(
        "STATEMENT_QUEUED_TIMEOUT_IN_SECONDS",
        "Parameters: STATEMENT_QUEUED_TIMEOUT_IN_SECONDS",
    ),
    setting("LOCK_TIMEOUT", "Parameters: LOCK_TIMEOUT"),
    setting("AUTOCOMMIT", "Parameters: AUTOCOMMIT"),
    setting("ABORT_DETACHED_QUERY", "Parameters: ABORT_DETACHED_QUERY"),
    setting(
        "QUOTED_IDENTIFIERS_IGNORE_CASE",
        "Parameters: QUOTED_IDENTIFIERS_IGNORE_CASE",
    ),
    setting("USE_CACHED_RESULT", "Parameters: USE_CACHED_RESULT"),
    setting("ROWS_PER_RESULTSET", "Parameters: ROWS_PER_RESULTSET"),
    setting("SEARCH_PATH", "Parameters: SEARCH_PATH"),
    setting(
        "TRANSACTION_DEFAULT_ISOLATION_LEVEL",
        "Parameters: TRANSACTION_DEFAULT_ISOLATION_LEVEL",
    ),
    setting(
        "ERROR_ON_NONDETERMINISTIC_MERGE",
        "Parameters: ERROR_ON_NONDETERMINISTIC_MERGE",
    ),
    setting(
        "ERROR_ON_NONDETERMINISTIC_UPDATE",
        "Parameters: ERROR_ON_NONDETERMINISTIC_UPDATE",
    ),
    setting("JSON_INDENT", "Parameters: JSON_INDENT"),
    setting("STRICT_JSON_OUTPUT", "Parameters: STRICT_JSON_OUTPUT"),
    setting("MULTI_STATEMENT_COUNT", "Parameters: MULTI_STATEMENT_COUNT"),
    // A user's switches and counts ("CREATE USER", "Object properties").
    setting("DISABLED", "CREATE USER: DISABLED"),
    setting("MUST_CHANGE_PASSWORD", "CREATE USER: MUST_CHANGE_PASSWORD"),
    setting("DAYS_TO_EXPIRY", "CREATE USER: DAYS_TO_EXPIRY"),
    setting("MINS_TO_UNLOCK", "CREATE USER: MINS_TO_UNLOCK"),
    setting("MINS_TO_BYPASS_MFA", "CREATE USER: MINS_TO_BYPASS_MFA"),
    setting("TYPE", "CREATE USER: TYPE"),
    // The names a user's or the account's session starts with, written
    // bare as well as quoted ("CREATE USER", "Parameters: NETWORK_POLICY").
    setting("DEFAULT_ROLE", "CREATE USER: DEFAULT_ROLE"),
    setting("DEFAULT_WAREHOUSE", "CREATE USER: DEFAULT_WAREHOUSE"),
    setting("DEFAULT_NAMESPACE", "CREATE USER: DEFAULT_NAMESPACE"),
    setting(
        "DEFAULT_SECONDARY_ROLES",
        "CREATE USER: DEFAULT_SECONDARY_ROLES",
    ),
    setting("NETWORK_POLICY", "Parameters: NETWORK_POLICY"),
    // The public half of a key pair: a user's keys, an account
    // administrator's, an external OAuth server's and an OAuth client's
    // ("CREATE USER", "CREATE ACCOUNT", "CREATE SECURITY INTEGRATION").
    setting("RSA_PUBLIC_KEY", "CREATE USER: RSA_PUBLIC_KEY"),
    setting("RSA_PUBLIC_KEY_2", "CREATE USER: RSA_PUBLIC_KEY_2"),
    setting(
        "ADMIN_RSA_PUBLIC_KEY",
        "CREATE ACCOUNT: ADMIN_RSA_PUBLIC_KEY",
    ),
    setting(
        "EXTERNAL_OAUTH_RSA_PUBLIC_KEY",
        "CREATE SECURITY INTEGRATION (External OAuth): EXTERNAL_OAUTH_RSA_PUBLIC_KEY",
    ),
    setting(
        "EXTERNAL_OAUTH_RSA_PUBLIC_KEY_2",
        "CREATE SECURITY INTEGRATION (External OAuth): EXTERNAL_OAUTH_RSA_PUBLIC_KEY_2",
    ),
    setting(
        "OAUTH_CLIENT_RSA_PUBLIC_KEY",
        "CREATE SECURITY INTEGRATION (Snowflake OAuth): OAUTH_CLIENT_RSA_PUBLIC_KEY",
    ),
    setting(
        "OAUTH_CLIENT_RSA_PUBLIC_KEY_2",
        "CREATE SECURITY INTEGRATION (Snowflake OAuth): OAUTH_CLIENT_RSA_PUBLIC_KEY_2",
    ),
    // The object parameters the built-in rules read, and those documented
    // beside them ("Parameters": account, object and session parameters).
    setting(
        "DATA_RETENTION_TIME_IN_DAYS",
        "Parameters: DATA_RETENTION_TIME_IN_DAYS",
    ),
    setting(
        "MAX_DATA_EXTENSION_TIME_IN_DAYS",
        "Parameters: MAX_DATA_EXTENSION_TIME_IN_DAYS",
    ),
    setting(
        "MIN_DATA_RETENTION_TIME_IN_DAYS",
        "Parameters: MIN_DATA_RETENTION_TIME_IN_DAYS",
    ),
    setting(
        "CLIENT_SESSION_KEEP_ALIVE",
        "Parameters: CLIENT_SESSION_KEEP_ALIVE",
    ),
    setting(
        "CLIENT_SESSION_KEEP_ALIVE_HEARTBEAT_FREQUENCY",
        "Parameters: CLIENT_SESSION_KEEP_ALIVE_HEARTBEAT_FREQUENCY",
    ),
    setting(
        "PREVENT_UNLOAD_TO_INLINE_URL",
        "Parameters: PREVENT_UNLOAD_TO_INLINE_URL",
    ),
    setting(
        "REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION",
        "Parameters: REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION",
    ),
    setting(
        "REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION",
        "Parameters: REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION",
    ),
    setting(
        "PERIODIC_DATA_REKEYING",
        "Parameters: PERIODIC_DATA_REKEYING",
    ),
    // What an organization administrator sets on another account: a
    // switch, an edition, a tenant type, domain names ("ALTER ACCOUNT").
    setting("IS_ORG_ADMIN", "ALTER ACCOUNT: IS_ORG_ADMIN"),
    setting("EDITION", "ALTER ACCOUNT: EDITION"),
    setting("TENANT_TYPE", "ALTER ACCOUNT: TENANT_TYPE"),
    setting("DOMAIN_NAMES", "ALTER ACCOUNT: DOMAIN_NAMES"),
    setting(
        "ENABLE_UNREDACTED_QUERY_SYNTAX_ERROR",
        "Parameters: ENABLE_UNREDACTED_QUERY_SYNTAX_ERROR",
    ),
    setting("PIPE_EXECUTION_PAUSED", "Parameters: PIPE_EXECUTION_PAUSED"),
    setting("LOG_LEVEL", "Parameters: LOG_LEVEL"),
    setting("TRACE_LEVEL", "Parameters: TRACE_LEVEL"),
    setting("DEFAULT_DDL_COLLATION", "Parameters: DEFAULT_DDL_COLLATION"),
    setting(
        "SUSPEND_TASK_AFTER_NUM_FAILURES",
        "Parameters: SUSPEND_TASK_AFTER_NUM_FAILURES",
    ),
    setting("USER_TASK_TIMEOUT_MS", "Parameters: USER_TASK_TIMEOUT_MS"),
    setting("MAX_CONCURRENCY_LEVEL", "Parameters: MAX_CONCURRENCY_LEVEL"),
    setting(
        "ENABLE_SCHEMA_EVOLUTION",
        "CREATE TABLE: ENABLE_SCHEMA_EVOLUTION",
    ),
    setting("CHANGE_TRACKING", "CREATE TABLE: CHANGE_TRACKING"),
    // A warehouse's sizes, counts and switches ("CREATE WAREHOUSE").
    setting("AUTO_SUSPEND", "CREATE WAREHOUSE: AUTO_SUSPEND"),
    setting("AUTO_RESUME", "CREATE WAREHOUSE: AUTO_RESUME"),
    setting(
        "INITIALLY_SUSPENDED",
        "CREATE WAREHOUSE: INITIALLY_SUSPENDED",
    ),
    setting("MIN_CLUSTER_COUNT", "CREATE WAREHOUSE: MIN_CLUSTER_COUNT"),
    setting("MAX_CLUSTER_COUNT", "CREATE WAREHOUSE: MAX_CLUSTER_COUNT"),
    setting("SCALING_POLICY", "CREATE WAREHOUSE: SCALING_POLICY"),
    // A warehouse's size, type and memory option, read by the warehouse
    // rules, quoted or bare ("CREATE WAREHOUSE: Object properties").
    setting("WAREHOUSE_SIZE", "CREATE WAREHOUSE: WAREHOUSE_SIZE"),
    setting("WAREHOUSE_TYPE", "CREATE WAREHOUSE: WAREHOUSE_TYPE"),
    setting(
        "RESOURCE_CONSTRAINT",
        "CREATE WAREHOUSE: RESOURCE_CONSTRAINT",
    ),
    // The external volume a schema's or database's Iceberg tables use, by
    // name ("Parameters: EXTERNAL_VOLUME"), and a table's row timestamps
    // ("ALTER TABLE: ROW_TIMESTAMP").
    setting("EXTERNAL_VOLUME", "Parameters: EXTERNAL_VOLUME"),
    setting("ROW_TIMESTAMP", "ALTER TABLE: ROW_TIMESTAMP"),
    // Account switches and counts `INFO-SNW-ACCT-PARAM-CHG` quotes
    // ("Parameters").
    setting("ALLOW_ID_TOKEN", "Parameters: ALLOW_ID_TOKEN"),
    setting("SSO_LOGIN_PAGE", "Parameters: SSO_LOGIN_PAGE"),
    setting(
        "ENABLE_IDENTIFIER_FIRST_LOGIN",
        "Parameters: ENABLE_IDENTIFIER_FIRST_LOGIN",
    ),
    setting(
        "ALLOW_CLIENT_MFA_CACHING",
        "Parameters: ALLOW_CLIENT_MFA_CACHING",
    ),
    setting(
        "PREVENT_UNLOAD_TO_INTERNAL_STAGES",
        "Parameters: PREVENT_UNLOAD_TO_INTERNAL_STAGES",
    ),
    setting(
        "OAUTH_ADD_PRIVILEGED_ROLES_TO_BLOCKED_LIST",
        "Parameters: OAUTH_ADD_PRIVILEGED_ROLES_TO_BLOCKED_LIST",
    ),
    setting(
        "INITIAL_REPLICATION_SIZE_LIMIT_IN_TB",
        "Parameters: INITIAL_REPLICATION_SIZE_LIMIT_IN_TB",
    ),
    setting(
        "ENABLE_TRI_SECRET_AND_REKEY_OPT_OUT_FOR_IMAGE_REPOSITORY",
        "Parameters: ENABLE_TRI_SECRET_AND_REKEY_OPT_OUT_FOR_IMAGE_REPOSITORY",
    ),
    // Whether a user signs in with Duo ("CREATE USER: EXT_AUTHN_DUO").
    setting("EXT_AUTHN_DUO", "CREATE USER: EXT_AUTHN_DUO"),
    setting(
        "ENABLE_QUERY_ACCELERATION",
        "CREATE WAREHOUSE: ENABLE_QUERY_ACCELERATION",
    ),
    setting(
        "QUERY_ACCELERATION_MAX_SCALE_FACTOR",
        "CREATE WAREHOUSE: QUERY_ACCELERATION_MAX_SCALE_FACTOR",
    ),
    setting("RESOURCE_MONITOR", "CREATE WAREHOUSE: RESOURCE_MONITOR"),
    // A task's overlap switch ("CREATE TASK"), an integration's switch
    // ("CREATE … INTEGRATION": ENABLED).
    setting(
        "ALLOW_OVERLAPPING_EXECUTION",
        "CREATE TASK: ALLOW_OVERLAPPING_EXECUTION",
    ),
    setting("ENABLED", "CREATE INTEGRATION: ENABLED"),
    // A security integration's switches and role ("CREATE SECURITY
    // INTEGRATION").
    setting(
        "OAUTH_ALLOW_NON_TLS_REDIRECT_URI",
        "CREATE SECURITY INTEGRATION: OAUTH_ALLOW_NON_TLS_REDIRECT_URI",
    ),
    setting(
        "EXTERNAL_OAUTH_ANY_ROLE_MODE",
        "CREATE SECURITY INTEGRATION: EXTERNAL_OAUTH_ANY_ROLE_MODE",
    ),
    setting("RUN_AS_ROLE", "CREATE SECURITY INTEGRATION: RUN_AS_ROLE"),
    setting(
        "SAML2_SIGN_REQUEST",
        "CREATE SECURITY INTEGRATION: SAML2_SIGN_REQUEST",
    ),
    setting(
        "SYNC_PASSWORD",
        "CREATE SECURITY INTEGRATION: SYNC_PASSWORD",
    ),
    // A session policy's and a password policy's durations and counts
    // ("CREATE SESSION POLICY", "CREATE PASSWORD POLICY").
    setting(
        "SESSION_IDLE_TIMEOUT_MINS",
        "CREATE SESSION POLICY: SESSION_IDLE_TIMEOUT_MINS",
    ),
    setting(
        "SESSION_UI_IDLE_TIMEOUT_MINS",
        "CREATE SESSION POLICY: SESSION_UI_IDLE_TIMEOUT_MINS",
    ),
    setting(
        "SESSION_MAX_LIFESPAN_MINS",
        "CREATE SESSION POLICY: SESSION_MAX_LIFESPAN_MINS",
    ),
    setting(
        "SESSION_UI_MAX_LIFESPAN_MINS",
        "CREATE SESSION POLICY: SESSION_UI_MAX_LIFESPAN_MINS",
    ),
    setting(
        "PASSWORD_MIN_LENGTH",
        "CREATE PASSWORD POLICY: PASSWORD_MIN_LENGTH",
    ),
    setting(
        "PASSWORD_MAX_AGE_DAYS",
        "CREATE PASSWORD POLICY: PASSWORD_MAX_AGE_DAYS",
    ),
    setting(
        "PASSWORD_HISTORY",
        "CREATE PASSWORD POLICY: PASSWORD_HISTORY",
    ),
    setting(
        "PASSWORD_MAX_RETRIES",
        "CREATE PASSWORD POLICY: PASSWORD_MAX_RETRIES",
    ),
    setting(
        "PASSWORD_LOCKOUT_TIME_MINS",
        "CREATE PASSWORD POLICY: PASSWORD_LOCKOUT_TIME_MINS",
    ),
];

/// MySQL Reference Manual, "Server System Variables": the variables whose
/// value is a mode, a time zone, a character set, a level, a duration, a
/// size, a switch or a server file's path.
const MYSQL_SHOWN_SETTINGS: &[ShownSetting] = &[
    setting("sql_mode", "Server System Variables: sql_mode"),
    setting("time_zone", "Server System Variables: time_zone"),
    setting("autocommit", "Server System Variables: autocommit"),
    setting(
        "character_set_client",
        "Server System Variables: character_set_client",
    ),
    setting(
        "character_set_connection",
        "Server System Variables: character_set_connection",
    ),
    setting(
        "character_set_results",
        "Server System Variables: character_set_results",
    ),
    setting(
        "collation_connection",
        "Server System Variables: collation_connection",
    ),
    setting(
        "transaction_isolation",
        "Server System Variables: transaction_isolation",
    ),
    setting("tx_isolation", "Server System Variables: tx_isolation"),
    setting(
        "foreign_key_checks",
        "Server System Variables: foreign_key_checks",
    ),
    setting("unique_checks", "Server System Variables: unique_checks"),
    setting(
        "sql_safe_updates",
        "Server System Variables: sql_safe_updates",
    ),
    setting("sql_log_bin", "Server System Variables: sql_log_bin"),
    setting(
        "max_execution_time",
        "Server System Variables: max_execution_time",
    ),
    setting("wait_timeout", "Server System Variables: wait_timeout"),
    setting(
        "interactive_timeout",
        "Server System Variables: interactive_timeout",
    ),
    setting(
        "innodb_lock_wait_timeout",
        "InnoDB Startup Options and System Variables",
    ),
    setting(
        "group_concat_max_len",
        "Server System Variables: group_concat_max_len",
    ),
    setting(
        "max_allowed_packet",
        "Server System Variables: max_allowed_packet",
    ),
    setting(
        "net_read_timeout",
        "Server System Variables: net_read_timeout",
    ),
    setting(
        "net_write_timeout",
        "Server System Variables: net_write_timeout",
    ),
    setting(
        "sort_buffer_size",
        "Server System Variables: sort_buffer_size",
    ),
    setting("tmp_table_size", "Server System Variables: tmp_table_size"),
    setting(
        "max_heap_table_size",
        "Server System Variables: max_heap_table_size",
    ),
    setting(
        "default_storage_engine",
        "Server System Variables: default_storage_engine",
    ),
    setting("lc_time_names", "Server System Variables: lc_time_names"),
    setting(
        "div_precision_increment",
        "Server System Variables: div_precision_increment",
    ),
    setting(
        "explicit_defaults_for_timestamp",
        "Server System Variables: explicit_defaults_for_timestamp",
    ),
    setting(
        "sql_require_primary_key",
        "Server System Variables: sql_require_primary_key",
    ),
    setting(
        "event_scheduler",
        "Server System Variables: event_scheduler",
    ),
    setting("local_infile", "Server System Variables: local_infile"),
    setting(
        "log_bin_trust_function_creators",
        "Binary Logging Options and Variables",
    ),
    setting("general_log", "Server System Variables: general_log"),
    setting(
        "general_log_file",
        "Server System Variables: general_log_file",
    ),
    setting("slow_query_log", "Server System Variables: slow_query_log"),
    setting(
        "slow_query_log_file",
        "Server System Variables: slow_query_log_file",
    ),
    setting(
        "long_query_time",
        "Server System Variables: long_query_time",
    ),
    setting(
        "max_connections",
        "Server System Variables: max_connections",
    ),
    setting(
        "require_secure_transport",
        "Server System Variables: require_secure_transport",
    ),
    setting(
        "default_password_lifetime",
        "Server System Variables: default_password_lifetime",
    ),
    setting(
        "password_history",
        "Server System Variables: password_history",
    ),
    setting(
        "password_reuse_interval",
        "Server System Variables: password_reuse_interval",
    ),
    setting(
        "validate_password.policy",
        "Password Validation Options and Variables: validate_password.policy",
    ),
    setting(
        "validate_password.length",
        "Password Validation Options and Variables: validate_password.length",
    ),
];

/// Databricks SQL reference, "Configuration parameters", and the Spark SQL
/// configuration properties a session sets: those whose value is a time
/// zone, a duration, a size, a count, a policy or a switch.
const DATABRICKS_SHOWN_SETTINGS: &[ShownSetting] = &[
    setting("ANSI_MODE", "Configuration parameters: ANSI_MODE"),
    setting("TIMEZONE", "Configuration parameters: TIMEZONE"),
    setting(
        "STATEMENT_TIMEOUT",
        "Configuration parameters: STATEMENT_TIMEOUT",
    ),
    setting(
        "LEGACY_TIME_PARSER_POLICY",
        "Configuration parameters: LEGACY_TIME_PARSER_POLICY",
    ),
    setting(
        "MAX_FILE_PARTITION_BYTES",
        "Configuration parameters: MAX_FILE_PARTITION_BYTES",
    ),
    setting(
        "USE_CACHED_RESULT",
        "Configuration parameters: USE_CACHED_RESULT",
    ),
    setting(
        "spark.sql.session.timeZone",
        "Spark SQL configuration: spark.sql.session.timeZone",
    ),
    setting(
        "spark.sql.shuffle.partitions",
        "Spark SQL configuration: spark.sql.shuffle.partitions",
    ),
    setting(
        "spark.sql.ansi.enabled",
        "Spark SQL configuration: spark.sql.ansi.enabled",
    ),
    setting(
        "spark.sql.adaptive.enabled",
        "Spark SQL configuration: spark.sql.adaptive.enabled",
    ),
    setting(
        "spark.databricks.delta.retentionDurationCheck.enabled",
        "Delta Lake: VACUUM retention check",
    ),
    setting(
        "spark.databricks.io.cache.enabled",
        "Optimize performance with caching: spark.databricks.io.cache.enabled",
    ),
];

/// SQL Server documentation, "ALTER DATABASE SCOPED CONFIGURATION": the
/// configurations whose value is a count or a switch.
const MSSQL_SHOWN_SETTINGS: &[ShownSetting] = &[
    setting("MAXDOP", "ALTER DATABASE SCOPED CONFIGURATION: MAXDOP"),
    setting(
        "LEGACY_CARDINALITY_ESTIMATION",
        "ALTER DATABASE SCOPED CONFIGURATION: LEGACY_CARDINALITY_ESTIMATION",
    ),
    setting(
        "PARAMETER_SNIFFING",
        "ALTER DATABASE SCOPED CONFIGURATION: PARAMETER_SNIFFING",
    ),
    setting(
        "QUERY_OPTIMIZER_HOTFIXES",
        "ALTER DATABASE SCOPED CONFIGURATION: QUERY_OPTIMIZER_HOTFIXES",
    ),
];

impl Dialect for MsSqlDialect {
    fn schema_elements(&self) -> SchemaElements {
        SchemaElements::StartingWith(&[
            &["CREATE", "TABLE"],
            &["CREATE", "VIEW"],
            &["GRANT"],
            &["REVOKE"],
            &["DENY"],
        ])
    }

    // "TOP (Transact-SQL)": `[ TOP (expression) [ PERCENT ] [ WITH TIES ] ]`.
    fn select_takes_top(&self) -> bool {
        true
    }

    // `$IDENTITY` and `$ROWGUID` (SELECT clause), and the columns of a graph
    // table ("SQL Graph Architecture").
    fn is_system_column(&self, name: &str) -> bool {
        [
            "$identity",
            "$rowguid",
            "$node_id",
            "$edge_id",
            "$from_id",
            "$to_id",
        ]
        .iter()
        .any(|column| name.eq_ignore_ascii_case(column))
    }

    // "System Catalog Views" and "System Dynamic Management Views" are in
    // `sys`; "System Databases" lists the four.
    fn is_system_relation(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        _name: &str,
    ) -> bool {
        is_one_of(schema, &["sys", "INFORMATION_SCHEMA"])
            || is_one_of(database, &["master", "msdb", "model", "tempdb"])
    }
    fn schema_of_system_relation(&self, name: &str) -> Option<&'static str> {
        is_one_of(Some(name), MSSQL_COMPATIBILITY_VIEWS).then_some("sys")
    }
    // Checked on SQL Server 2022: `dbo.sysprocesses` is `sys.sysprocesses`, a
    // write to it refused as one to a system catalog.
    fn default_schema_holds_system_names(&self, schema: &str) -> bool {
        schema.eq_ignore_ascii_case("dbo")
    }
    // `VECTOR(1536, float16)`: the type of its elements after their number.
    fn type_modifiers_take_names(&self) -> bool {
        true
    }

    // CREATE TRIGGER, "Recursive triggers": an `AFTER` trigger does not run
    // itself again unless the database sets RECURSIVE_TRIGGERS, off by
    // default, and an `INSTEAD OF` trigger never does. Checked on SQL Server
    // 2022: each body's insert into its own table ran once, and two triggers
    // that write each other's tables ran each other.
    fn trigger_runs_at_its_own_writes(&self) -> bool {
        false
    }

    /// "If the SELECT statement returns no rows, the variable retains its
    /// present value."
    fn no_row_keeps_variable(&self) -> bool {
        true
    }
    /// "Local temporary tables ... are stored in tempdb"; a database or
    /// schema written on the name is ignored ("Database name 'master'
    /// ignored, referencing object in tempdb"), and the table is in `dbo`.
    fn temporary_tables_namespace(&self) -> Option<(&'static str, &'static str)> {
        Some(("tempdb", "dbo"))
    }
    // "Specifies whether to include all groups in the results, regardless
    // of whether they meet the search criteria in the WHERE clause."
    fn group_by_all_keeps_every_group(&self) -> bool {
        true
    }
    fn supports_full_text_predicates(&self) -> bool {
        true
    }
    // "SYSTEM … is the only sampling method available and is applied by
    // default."
    fn samples_by_system_by_default(&self) -> bool {
        true
    }
    fn calls_procedure_by_name_at_batch_start(&self) -> bool {
        true
    }
    // A recursive CTE is written without a keyword: anchor members, UNION
    // ALL, then members that name the CTE.
    fn cte_recursion_needs_keyword(&self) -> bool {
        false
    }
    // "xml [ ( [ CONTENT | DOCUMENT ] xml_schema_collection ) ]".
    fn schema_collection_types(&self) -> &'static [&'static str] {
        &["XML"]
    }

    fn delete_from_optional(&self) -> bool {
        true
    }
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        MSSQL_TYPE_SYNONYMS
    }
    fn builtin_type_schema(&self) -> Option<&'static str> {
        Some("sys")
    }
    // A quoted name is compared as a bare one, by the database's collation.
    fn quoted_type_reads_bare(&self, name: &str) -> bool {
        is_plain_word(name)
    }
    // "rowversion": "a data type that exposes automatically generated, unique
    // binary numbers within a database"; "timestamp is the synonym".
    fn row_version_types(&self) -> &'static [&'static str] {
        &["timestamp", "rowversion"]
    }
    fn doubled_name_quotes(&self) -> &'static [(char, char)] {
        &[('[', ']'), ('"', '"')]
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "bit",
            "tinyint",
            "smallint",
            "int",
            "integer",
            "bigint",
            "decimal",
            "dec",
            "numeric",
            "money",
            "smallmoney",
            "float",
            "real",
            "double precision",
        ]
    }
    fn conversion_cuts_text_of_no_length(&self) -> bool {
        true // CAST and CONVERT: 30 where no length is written
    }
    /// `COALESCE`, `IIF`, `GREATEST` and `REPLACE` have the type of highest
    /// precedence among theirs (SQL Server 2022).
    fn first_argument_typed_functions(&self) -> &'static [&'static str] {
        &["ISNULL", "LAG", "LEAD", "NULLIF"]
    }
    fn like_reads_character_classes(&self) -> bool {
        true
    }
    fn binary_types(&self) -> &'static [&'static str] {
        &["binary", "varbinary", "image", "rowversion"]
    }
    /// Converted to one, U+02BC is `'` and U+FF3D is `]` (SQL Server 2022,
    /// code page 1252).
    fn code_page_types(&self) -> &'static [&'static str] {
        &["char", "varchar", "text"]
    }
    fn unicode_types(&self) -> &'static [&'static str] {
        &["nchar", "nvarchar", "ntext", "sysname", "xml"]
    }
    fn binary_value_functions(&self) -> &'static [&'static str] {
        &["HASHBYTES"]
    }
    // "CAST and CONVERT", binary styles: 1 and 2 convert each binary character
    // into two hexadecimal characters, 1 with `0x` before them.
    fn binary_digit_styles(&self) -> &'static [&'static str] {
        &["1", "2"]
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "BINARY_CHECKSUM",
            "CHARINDEX",
            "CHECKSUM",
            "COLUMNPROPERTY",
            "COUNT_BIG",
            "DATALENGTH",
            "DATABASEPROPERTY",
            "DATABASEPROPERTYEX",
            "DATEDIFF_BIG",
            "DATEFROMPARTS",
            "DATENAME",
            "DATETIME2FROMPARTS",
            "DATETIMEFROMPARTS",
            "DB_ID",
            "EOMONTH",
            "ERROR_LINE",
            "ERROR_NUMBER",
            "ERROR_SEVERITY",
            "ERROR_STATE",
            "GETUTCDATE",
            "INDEXPROPERTY",
            "ISDATE",
            "ISNUMERIC",
            "NEWID",
            "NEWSEQUENTIALID",
            "OBJECTPROPERTY",
            "OBJECT_ID",
            "PATINDEX",
            "ROWCOUNT_BIG",
            "SCHEMA_ID",
            "SCOPE_IDENTITY",
            "SQUARE",
            "STR",
            "SYSDATETIME",
            "SYSDATETIMEOFFSET",
            "SYSUTCDATETIME",
            "TYPE_ID",
            "UNICODE",
            "USER_ID",
            "XACT_STATE",
        ]
    }
    // SERVERPROPERTY: those the server's build and set-up fix, not a path nor
    // a name someone gives.
    fn plain_properties(&self) -> Option<(&'static str, &'static [&'static str])> {
        const FIXED: &[&str] = &[
            "BuildClrVersion",
            "Collation",
            "CollationID",
            "ComparisonStyle",
            "Edition",
            "EditionID",
            "EngineEdition",
            "HadrManagerStatus",
            "IsAdvancedAnalyticsInstalled",
            "IsBigDataCluster",
            "IsClustered",
            "IsExternalAuthenticationOnly",
            "IsFullTextInstalled",
            "IsHadrEnabled",
            "IsIntegratedSecurityOnly",
            "IsLocalDB",
            "IsPolyBaseInstalled",
            "IsSingleUser",
            "IsXTPSupported",
            "LCID",
            "ProcessID",
            "ProductBuild",
            "ProductBuildType",
            "ProductLevel",
            "ProductMajorVersion",
            "ProductMinorVersion",
            "ProductUpdateLevel",
            "ProductVersion",
            "ResourceLastUpdateDateTime",
            "ResourceVersion",
            "SqlCharSet",
            "SqlCharSetName",
            "SqlSortOrder",
            "SqlSortOrderName",
        ];
        Some(("SERVERPROPERTY", FIXED))
    }
    fn plain_system_variables(&self) -> &'static [&'static str] {
        &[
            "@@CONNECTIONS",
            "@@CPU_BUSY",
            "@@CURSOR_ROWS",
            "@@DATEFIRST",
            "@@ERROR",
            "@@FETCH_STATUS",
            "@@IDENTITY",
            "@@IDLE",
            "@@IO_BUSY",
            "@@LOCK_TIMEOUT",
            "@@MAX_CONNECTIONS",
            "@@MAX_PRECISION",
            "@@NESTLEVEL",
            "@@OPTIONS",
            "@@PROCID",
            "@@ROWCOUNT",
            "@@SPID",
            "@@TEXTSIZE",
            "@@TIMETICKS",
            "@@TRANCOUNT",
        ]
    }
    // "SET ANSI_WARNINGS … isn't honored when passing parameters in a
    // stored procedure, user-defined function, or when declaring and setting
    // variables in a batch statement … the data is truncated to the defined
    // size".
    fn assignment_cuts_text(&self) -> bool {
        true
    }
    /// "Returns the number of characters of the specified string expression,
    /// excluding trailing spaces."
    fn len_leaves_out_end_blanks(&self) -> bool {
        true
    }
    /// "If start is less than 1 … the number of characters that are returned
    /// is the largest value of either the sum of start + length - 1 or 0."
    fn substring_counts_before_the_first(&self) -> bool {
        true
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        MSSQL_ROUTINE_SYNONYMS
    }
    fn user_functions_write(&self) -> bool {
        false // a T-SQL function cannot change database state
    }
    fn unqualified_grantee(&self) -> UnqualifiedGrantee {
        UnqualifiedGrantee::Unstated // GRANT … TO { user | role | application role }
    }
    fn builtin_principals(&self) -> &'static [BuiltinPrincipal] {
        MSSQL_BUILTIN_PRINCIPALS
    }
    fn shown_settings(&self) -> &'static [ShownSetting] {
        MSSQL_SHOWN_SETTINGS
    }
    fn select_alias_first(&self) -> bool {
        true // "SELECT Clause (Transact-SQL)": `column_alias = expression`
    }
    fn supports_insert_optional_into(&self) -> bool {
        true
    }
    fn system_routines(&self) -> &'static [SystemRoutine] {
        MSSQL_SYSTEM_ROUTINES
    }

    // "sp_rename": `objname`, `newname`, `objtype` (`COLUMN` for a column).
    fn rename_routine(&self) -> Option<RenameRoutine> {
        Some(RenameRoutine {
            name: "sp_rename",
            object: "objname",
            new_name: "newname",
            kind: "objtype",
            column_kind: "COLUMN",
        })
    }
    fn names_system_routines(&self, qualifier: &[&str]) -> bool {
        // The schema `sys` or `dbo`, or none written after a database
        // (`db..p`): the system procedures are found from every database
        // and run in the one named. A server may be named first.
        let system_schema = |schema: &str| {
            ["sys", "dbo"]
                .iter()
                .any(|system| names_qualifier(self, schema, system))
        };
        match qualifier {
            [] => true,
            [schema] => system_schema(schema),
            [database, schema] | [_, database, schema] => {
                (schema.is_empty() && !database.is_empty()) || system_schema(schema)
            }
            [_, _, _, _, ..] => false,
        }
    }
    fn routine_language_is_sql(&self, _name: &str) -> bool {
        false // a T-SQL routine names no language
    }
    fn operand_evaluation(&self) -> OperandEvaluation {
        // AND says only "When more than one logical operator is used in a
        // statement, the AND operators are evaluated first"; Expressions,
        // "The sequence in which the expressions are combined is defined
        // by the precedence of the operators": an order of combining, none
        // of evaluating. Neither, nor OR's or Logical Operators, says an
        // operand is or is not evaluated.
        OperandEvaluation::NotStated
    }
    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::NotStated,
            typed_create_as: TypedCreateAs::NamesByPosition,
            shorter_column_list: ShorterColumnList::NotStated,
            database_level: DatabaseLevel::AboveSchema,
            temporary_tables: TemporaryTables::NotStated,
            cte_write_target: CteWriteTarget::WritesThroughCte,
            write_target_source: WriteTargetSource::NamedBySource,
            default_search_path: DefaultSearchPath::Schemas(&["dbo"]),
            schema_after_catalog_change: SchemaAfterCatalogChange::NotStated,
            pivot_column_names: PivotColumnNames::ValueThenAggregates,
            values_column_names: ValuesColumnNames::NotStated,
            routine_body_namespace: RoutineBodyNamespace::RoutineSchemaThen("dbo"),
            view_query_namespace: ViewQueryNamespace::ViewSchemaThen("dbo"),
            schema_holds: SchemaHolds::NONE,
            renamed_object_schema: RenamedObjectSchema::NotStated,
            drop_table_dependents: DropTableDependents::AsWritten,
            implied_not_null: ImpliedNotNull::KeyAndIdentity,
            bare_clone: BareClone::NotStated,
            bare_variable: BareVariable::NotStated,
            cast_over_length: CastOverLength::CutWithoutLengthToo,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::NotStated,
            loop_query: LoopQueryRuns::NotStated,
            definition_in_transaction: InTransaction::PartOfIt,
            truncate_in_transaction: InTransaction::PartOfIt,
            access_in_transaction: InTransaction::PartOfIt,
            temporary_in_transaction: InTransaction::PartOfIt,
            routine_transactions: RoutineTransactions::Shared,
            raised_end: RaisedEnd::Unchanged,
            raised_warning: RaisedWarning::NotStated,
            nested_begin: NestedBegin::Counted,
            script_return: ScriptReturn::EndsBatch,
            dynamic_sql_variables: DynamicSqlVariables::NoneOfTheScripts,
            error_in_transaction: ErrorInTransaction::XactAbort,
            end_below_call: EndBelowCall::Ends,
            atomic_routines: AtomicRoutines::NotStated,
            trigger_transaction: TriggerTransaction::Statements,
            session_rollback: SessionRollback::Kept,
            trigger_names: TriggerNames::Schema,
            scheduled_bodies: ScheduledBodies::NOT_STATED,
            chain_outside: ChainOutside::NotStated,
            missing_savepoint: MissingSavepoint::Rejected,
            text_use: TextUse::Runs,
            run_session: RunSession {
                statement_text: SessionChangesKept::End,
                routine_text: SessionChangesKept::ContextLasts,
                routine_body: SessionChangesKept::End,
            },
            owners_rights_session: OwnersRightsSession::NotStated,
            unstated_rights: UnstatedRights::NotStated,
        }
    }

    // ---- Statement grammar shape (see trait docs) ----
    fn dynamic_sql_identifier_quoting_functions(&self) -> &'static [&'static str] {
        &["quotename"] // QUOTENAME(@id) — bracket/quote-escapes an identifier
    }
    fn variables_end_with_their_block(&self) -> bool {
        false
    }
    fn supports_go_batch_separator(&self) -> bool {
        true
    }
    fn supports_procedure_numbers(&self) -> bool {
        true
    }
    fn procedure_body_may_be_empty(&self) -> bool {
        true
    }
    fn uses_block_scoped_control_flow(&self) -> bool {
        true
    }
    fn supports_exec_procedure_call(&self) -> bool {
        true
    }
    fn supports_print_statement(&self) -> bool {
        true
    }
    fn supports_reconfigure_statement(&self) -> bool {
        true
    }
    fn supports_revert_statement(&self) -> bool {
        true
    }
    fn bare_credential_is_identity_secret(&self) -> bool {
        true
    }
    fn supports_throw_statement(&self) -> bool {
        true
    }
    fn supports_raiserror_statement(&self) -> bool {
        true
    }
    fn supports_waitfor_statement(&self) -> bool {
        true
    }
    fn supports_goto_statement(&self) -> bool {
        true
    }
    fn supports_bulk_insert_statement(&self) -> bool {
        true
    }
    fn supports_statement_labels(&self) -> bool {
        true
    }
    fn set_distinguishes_options(&self) -> bool {
        true
    }
    fn trigger_lists_table_before_timing(&self) -> bool {
        true
    }
    fn statistics_named_by_table(&self) -> bool {
        // "CREATE STATISTICS statistics_name ON { table_or_indexed_view_name } ( column [ ,...n ] )",
        // "DROP STATISTICS table.statistics_name | view.statistics_name [ ,...n ]"
        true
    }
    fn vector_index_uses_with_options_clause(&self) -> bool {
        true
    }
    fn login_has_source_clause(&self) -> bool {
        true
    }
    fn declare_uses_equals_initializer(&self) -> bool {
        true
    }
    fn supports_table_hints(&self) -> bool {
        true
    }
    // `FROM t s (NOLOCK)` is a table hint.
    fn table_alias_lists_columns(&self) -> bool {
        false
    }
    fn supports_query_option_clause(&self) -> bool {
        true
    }
    fn supports_select_variable_assignment(&self) -> bool {
        true
    }
    fn uses_optional_statement_terminators(&self) -> bool {
        true
    }
    fn select_into_creates_table(&self) -> bool {
        true
    }
    fn insert_takes_top(&self) -> bool {
        true // INSERT TOP (n) [PERCENT] [INTO] t
    }
    fn insert_takes_bulk(&self) -> bool {
        true
    }
    fn select_into_supports_filegroup(&self) -> bool {
        true
    }
    fn grant_grammar(&self) -> GrantGrammar {
        GrantGrammar::ClassQualifiedSecurable
    }
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        ProcedureParamGrammar::AtPrefixedTrailingMode
    }
    fn routine_signature(&self) -> RoutineSignature {
        // CREATE PROCEDURE: "Procedure names must comply with the rules for
        // identifiers and must be unique within the schema."
        RoutineSignature::NameOnly
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            // "Return data from a stored procedure": "Input values can also
            // be specified for output parameters when the procedure is
            // executed"; the call passes the variable's value into it. No
            // function takes one.
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                function_place: ArgumentPlace::NotStated,
                ..ParameterBinding::IN
            },
            crate::ast::ProcedureParamMode::InOut | crate::ast::ProcedureParamMode::Variadic => {
                ParameterBinding::NOT_STATED
            }
        }
    }

    // ========================================================================
    // Core Identity
    // ========================================================================

    fn name(&self) -> &'static str {
        "mssql"
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(mssql_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        // MSSQL supports both [...] brackets and "..." (with QUOTED_IDENTIFIER ON).
        // We use '"' as the primary identifier quote char since the existing lexer
        // already handles double-quoted identifiers. Bracket identifiers are handled
        // by the separate supports_bracket_identifiers() gate.
        '"'
    }

    fn max_identifier_length(&self) -> Option<usize> {
        Some(128) // 128 chars (116 for local temp tables)
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        // MSSQL is case-insensitive by default (depends on collation, but
        // the default server collation SQL_Latin1_General_CP1_CI_AS is CI)
        false
    }

    fn extra_identifier_chars(&self) -> &'static [char] {
        &['$', '#', '@'] // MSSQL allows $, #, and @ in unquoted identifiers
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        // In MSSQL with QUOTED_IDENTIFIER ON (default since SQL Server 2000),
        // "..." is an identifier, not a string literal.
        false
    }

    // "SELECT Clause": `expression [ [ AS ] column_alias ]`, the alias
    // written also as a string literal (`c AS 'x'`, `c 'x'`).
    fn string_column_alias(&self) -> bool {
        true
    }

    fn supports_string_escapes(&self) -> bool {
        // MSSQL does not support C-style backslash escapes in strings.
        // Use '' for a literal single quote within a string.
        false
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        false // MSSQL: backslash has no special meaning in strings
    }

    fn quote_doubling_escapes_strings(&self) -> bool {
        true // '' is the one escape of a '…' string
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    fn supports_nested_block_comments(&self) -> bool {
        true // T-SQL supports nested /* ... /* ... */ ... */ block comments
    }

    fn requires_space_after_double_dash(&self) -> bool {
        false // MSSQL: -- starts a comment without requiring a trailing space
    }

    fn supports_version_comments(&self) -> bool {
        false // Version comments are MySQL-specific
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        true // MERGE is a reserved keyword in T-SQL
    }

    fn supports_cte(&self) -> bool {
        true // CTEs supported since SQL Server 2005
    }

    fn supports_lateral(&self) -> bool {
        // MSSQL uses CROSS APPLY / OUTER APPLY instead of LATERAL
        false
    }

    fn supports_window_functions(&self) -> bool {
        true // Full window function support with OVER/PARTITION BY
    }

    fn supports_qualify(&self) -> bool {
        false // MSSQL does not support QUALIFY — use subquery with ROW_NUMBER() instead
    }

    fn supports_sample(&self) -> bool {
        true // TABLESAMPLE is a reserved keyword in T-SQL
    }

    fn supports_time_travel(&self) -> bool {
        // MSSQL uses temporal tables (FOR SYSTEM_TIME) but not Snowflake-style AT/BEFORE
        false
    }

    fn supports_pivot(&self) -> bool {
        true // PIVOT is a reserved keyword in T-SQL
    }

    fn supports_unpivot(&self) -> bool {
        true // UNPIVOT is a reserved keyword in T-SQL
    }

    fn supports_flatten(&self) -> bool {
        false // MSSQL uses CROSS APPLY with OPENJSON/STRING_SPLIT instead
    }

    fn supports_values_as_table(&self) -> bool {
        true // VALUES can be used as a table source in T-SQL
    }

    fn is_table_valued_function(&self, name: &str) -> bool {
        matches!(
            name.to_ascii_uppercase().as_str(),
            "OPENJSON"
                | "OPENXML"
                | "OPENROWSET"
                | "OPENQUERY"
                | "OPENDATASOURCE"
                | "STRING_SPLIT"
                | "GENERATE_SERIES"
                | "VECTOR_SEARCH"
                | "REGEXP_MATCHES"
        )
    }

    fn introduced_arguments(&self, function: &str) -> &'static [IntroducedArgument] {
        match AsciiUpper::new(function).as_str() {
            "PARSE" | "TRY_PARSE" => PARSE_ARGUMENTS,
            _ => &[],
        }
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            // `CONVERT(type, expr [, style])`, `TRY_CONVERT` alike.
            "CONVERT" | "TRY_CONVERT" | "IDENTITY" => TYPE_FIRST,
            "DATEADD" | "DATEDIFF" | "DATEDIFF_BIG" | "DATEPART" | "DATENAME" | "DATETRUNC"
            | "DATE_BUCKET" => PART_FIRST,
            _ => &[],
        }
    }

    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        use crate::ast::DatePart;
        Some(match AsciiUpper::new(word).as_str() {
            "YY" | "YYYY" => DatePart::Year,
            "QQ" | "Q" => DatePart::Quarter,
            "MM" | "M" => DatePart::Month,
            "DY" | "Y" => DatePart::DayOfYear,
            "DD" | "D" => DatePart::Day,
            "WK" | "WW" => DatePart::Week,
            "DW" | "W" => DatePart::DayOfWeek,
            "HH" => DatePart::Hour,
            "MI" | "N" => DatePart::Minute,
            "SS" | "S" => DatePart::Second,
            "MS" => DatePart::Millisecond,
            "MCS" => DatePart::Microsecond,
            "NS" => DatePart::Nanosecond,
            "TZOFFSET" | "TZ" => DatePart::Timezone,
            "ISOWK" | "ISOWW" => DatePart::IsoWeek,
            _ => return DatePart::from_name(word),
        })
    }

    fn except_is_star_modifier(&self) -> bool {
        false
    }

    fn supports_projection_exclude(&self) -> bool {
        false
    }

    fn scripting_requires_begin(&self) -> bool {
        true // T-SQL uses BEGIN...END blocks for scripting
    }

    fn declare_starts_block(&self) -> bool {
        false // T-SQL: DECLARE is always a standalone statement, not a block opener
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        // SQL Server 2022+ added || as ANSI string concatenation.
        // Traditional MSSQL uses + for concat, but || is always concat (never logical OR).
        true
    }

    fn supports_json_operators(&self) -> bool {
        // MSSQL uses JSON_VALUE()/JSON_QUERY()/OPENJSON() functions.
        // Recent versions added some shorthand but we report false for -> / ->> operators.
        false
    }

    fn supports_named_args_operator(&self) -> bool {
        false // MSSQL doesn't support => for named arguments
    }

    fn supports_type_cast_operator(&self) -> bool {
        // MSSQL uses CAST()/CONVERT()/TRY_CONVERT()/TRY_CAST(), no :: operator.
        // Note: :: is the scope resolution operator in T-SQL (e.g., hierarchyid::Parse())
        false
    }

    fn supports_distinct_on(&self) -> bool {
        false // DISTINCT ON is PostgreSQL-specific
    }

    fn supports_returning(&self) -> bool {
        false // MSSQL uses OUTPUT clause instead of RETURNING
    }

    fn supports_for_update(&self) -> bool {
        false // MSSQL uses locking hints: WITH (UPDLOCK, HOLDLOCK, ROWLOCK, etc.)
    }

    fn supports_for_update_nowait(&self) -> bool {
        false // MSSQL uses NOWAIT as a locking hint, not FOR UPDATE NOWAIT
    }

    fn supports_for_update_wait(&self) -> bool {
        false
    }

    fn is_clause_boundary_keyword(&self, word: &str) -> bool {
        // OPTION(...) query hints are currently lexed as identifiers.
        // Treat OPTION as a clause boundary so it isn't consumed as a table alias.
        // WINDOW heads the named-window clause (SQL Server 2022+); it lexes as
        // an identifier, so alias/clause scanning must stop at it explicitly.
        word.eq_ignore_ascii_case("OPTION") || word.eq_ignore_ascii_case("WINDOW")
    }

    fn supports_named_window_clause(&self) -> bool {
        true // SQL Server 2022 (compat level 160+): SELECT ... WINDOW w AS (...)
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    fn hash_is_line_comment(&self) -> bool {
        false // # denotes temp tables in MSSQL (#temp, ##global_temp), NOT a comment
    }

    fn supports_escape_string_literals(&self) -> bool {
        false // MSSQL doesn't have E'...' escape string prefix
    }

    fn supports_dollar_quoted_strings(&self) -> bool {
        false // MSSQL doesn't support $$...$$ dollar-quoted strings
    }

    fn dollar_number(&self) -> DollarNumber {
        DollarNumber::Money // `$100` is a money constant
    }

    // "Variables (Transact-SQL)": a variable is `@name`; `$action`,
    // `$identity` and `$rowguid` are pseudo-columns.
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    fn number_literal_grammar(&self) -> NumberLiteralGrammar {
        // "Constants (Transact-SQL)": a binary constant is `0x` and
        // hexadecimal digits, `0x` alone the empty binary string.
        NumberLiteralGrammar {
            hexadecimal: RadixPrefix::AnyCase,
            empty_hexadecimal: true,
            ..NumberLiteralGrammar::DECIMAL
        }
    }

    fn spaced_comparison_operators(&self) -> bool {
        true
    }

    fn static_method_calls(&self) -> bool {
        true
    }

    fn supports_national_string_literals(&self) -> bool {
        true // MSSQL supports N'...' Unicode string literals
    }

    fn supports_bracket_identifiers(&self) -> bool {
        true // MSSQL uses [...] for delimited identifiers
    }

    fn supports_graph_match(&self) -> bool {
        true
    }

    fn supports_at_sign_identifiers(&self) -> bool {
        true // MSSQL uses @var for local variables and @@var for system variables
    }

    fn hash_is_identifier_prefix(&self) -> bool {
        true // MSSQL uses #temp for local temp tables and ##temp for global temp tables
    }
}

/// Create an MSSQL (T-SQL) dialect instance
pub fn mssql() -> DialectRef {
    Arc::new(MsSqlDialect)
}

// ============================================================================
// Amazon Redshift Dialect Implementation
// ============================================================================

/// Amazon Redshift dialect implementation.
///
/// Redshift's SQL is forked from PostgreSQL 8.0.2, so it shares PostgreSQL's
/// lexical core (double-quoted identifiers, lowercase folding, `::` casts,
/// `||` concat, `$$`-quoted procedure bodies) but diverges on the dialect
/// surface in ways that matter:
///
/// - 127-byte identifier limit (vs PostgreSQL's 63); `$` allowed in identifiers
/// - Redshift's own reserved-word list (encoding/COPY/UNLOAD vocabulary:
///   `ENCODE`, `IDENTITY`, `CREDENTIALS`, `ALLOWOVERWRITE`, `AES256`, ...)
/// - No `LATERAL`, no `DISTINCT ON`, no `RETURNING`, no `QUALIFY`,
///   no `TABLESAMPLE`, no row-level `FOR UPDATE` locking
/// - `MERGE`, `PIVOT`, `UNPIVOT`, materialized views ARE supported
/// - SUPER semi-structured access uses dot/subscript, NOT `->`/`->>` operators
/// - No `E'...'` escape strings and no backslash escapes in `'...'` (like PG)
/// - Bulk I/O via `COPY ... FROM 's3://...'` and `UNLOAD (...) TO 's3://...'`
/// - PL/pgSQL stored procedures (`CREATE PROCEDURE ... AS $$ ... $$`)
#[derive(Debug, Clone, Copy, Default)]
pub struct RedshiftDialect;

impl Dialect for RedshiftDialect {
    fn schema_elements(&self) -> SchemaElements {
        SchemaElements::UpToTerminator
    }

    // "SELECT list": `SELECT [ TOP number | [ ALL | DISTINCT ] … ]`.
    fn select_takes_top(&self) -> bool {
        true
    }

    // PostgreSQL's.
    fn adjacent_string_literals_join(&self) -> bool {
        true
    }

    // As PostgreSQL, whose `EXTRACT` called `date_part` when Redshift took it.
    fn item_naming(&self) -> ItemNaming {
        ItemNaming::WhatItHolds {
            extract: "date_part",
            type_names: POSTGRES_CATALOG_TYPE_NAMES,
        }
    }

    // "System column names", and the pseudocolumns of an external table
    // ("Pseudocolumns", CREATE EXTERNAL TABLE).
    fn is_system_column(&self, name: &str) -> bool {
        POSTGRES_SYSTEM_COLUMNS
            .iter()
            .chain(&["oid", "$path", "$size", "$spectrum_oid"])
            .any(|column| name.eq_ignore_ascii_case(column))
    }

    // PostgreSQL's operators.
    fn minus_gives_a_plain_value(&self) -> bool {
        false
    }

    // PostgreSQL's, and "System tables and views": each family has a prefix of
    // its own.
    fn is_system_relation(
        &self,
        _database: Option<&str>,
        schema: Option<&str>,
        name: &str,
    ) -> bool {
        is_one_of(schema, &["pg_catalog", "information_schema", "pg_internal"])
            || starts_with_one_of(
                name,
                &[
                    "pg_",
                    "stl_",
                    "stv_",
                    "svl_",
                    "svv_",
                    "svcs_",
                    "sys_query_",
                    "sys_load_",
                    "sys_unload_",
                    "sys_external_",
                    "sys_serverless_",
                    "sys_connection_",
                    "sys_session_",
                ],
            )
    }
    fn schema_of_system_relation(&self, name: &str) -> Option<&'static str> {
        is_one_of(Some(name), REDSHIFT_SYSTEM_RELATIONS).then_some("pg_catalog")
    }

    // PL/pgSQL has no `DECLARE` statement: it opens a block, a subblock too.
    fn status_variables(&self) -> &'static [&'static str] {
        // Amazon Redshift Database Developer Guide: "Supported PL/pgSQL
        // statements" (`FOUND`), "Trapping errors".
        &["FOUND", "SQLSTATE", "SQLERRM"]
    }
    fn declare_in_body_starts_block(&self) -> bool {
        true
    }
    fn declare_starts_block(&self) -> bool {
        false // a top-level DECLARE is the SQL cursor command
    }
    // "The ~~ operator is equivalent to LIKE, and ~~* is equivalent to ILIKE.
    // Also the !~~ and !~~* operators are equivalent to NOT LIKE and NOT ILIKE."
    fn supports_tilde_like_operators(&self) -> bool {
        true
    }
    // "[ table1.column1 = table2.column1(+) ]".
    fn supports_outer_join_marker(&self) -> bool {
        true
    }
    // "ADD [ COLUMN ] column_name column_type …".
    fn adds_one_column(&self) -> bool {
        true
    }
    // "DROP [ COLUMN ] column_name [ RESTRICT | CASCADE ]".
    fn table_drop_name(&self) -> TableDropName {
        TableDropName::Column
    }
    fn end_commits_transaction(&self) -> bool {
        true
    }
    fn abort_rolls_back(&self) -> bool {
        true
    }
    fn delete_from_optional(&self) -> bool {
        true
    }
    fn type_synonyms(&self) -> &'static [TypeSynonyms] {
        REDSHIFT_TYPE_SYNONYMS
    }
    fn builtin_type_schema(&self) -> Option<&'static str> {
        Some("pg_catalog")
    }
    // "Quoting an identifier also makes it case-sensitive, whereas unquoted
    // names are always folded to lower case"; "The type "char" (note the
    // quotes) is different from char(1)" (Lexical Structure, Character Types).
    fn quoted_type_reads_bare(&self, name: &str) -> bool {
        is_plain_word(name) && !name.contains(|c: char| c.is_ascii_uppercase()) && name != "char"
    }
    fn quoted_name_types(&self) -> &'static [&'static str] {
        &["regclass", "regproc", "regprocedure", "regtype"]
    }
    // "Record variables": `name RECORD`; "Row Types": `name table%ROWTYPE`.
    fn type_holds_a_row(&self, name: &str) -> bool {
        plpgsql_row_type(name)
    }
    fn plain_value_functions(&self) -> &'static [&'static str] {
        &[
            "DATE_TRUNC",
            "MD5",
            "PG_BACKEND_PID",
            "PG_LAST_QUERY_ID",
            "SHA1",
            "SHA2",
            "STRPOS",
            "TO_DATE",
            "TO_NUMBER",
            "TO_TIMESTAMP",
        ]
    }
    // "SYSDATE function": it takes no parentheses.
    fn plain_system_variables(&self) -> &'static [&'static str] {
        &["SYSDATE"]
    }
    fn numeric_types(&self) -> &'static [&'static str] {
        &[
            "smallint",
            "int2",
            "integer",
            "int",
            "int4",
            "bigint",
            "int8",
            "decimal",
            "numeric",
            "real",
            "float4",
            "double precision",
            "float8",
            "float",
        ]
    }
    fn routine_synonyms(&self) -> &'static [RoutineSynonyms] {
        REDSHIFT_ROUTINE_SYNONYMS
    }
    fn user_functions_write(&self) -> bool {
        false // a SQL, Python or Lambda UDF runs no DML
    }
    fn shown_settings(&self) -> &'static [ShownSetting] {
        REDSHIFT_SHOWN_SETTINGS
    }
    fn syntax_meaning(&self) -> SyntaxMeaning {
        SyntaxMeaning {
            using_column_order: UsingColumnOrder::NotStated,
            typed_create_as: TypedCreateAs::NamesByPosition,
            shorter_column_list: ShorterColumnList::NamesTheFirst,
            database_level: DatabaseLevel::NotStated,
            temporary_tables: TemporaryTables::SessionSchema { name: None },
            cte_write_target: CteWriteTarget::NotStated,
            write_target_source: WriteTargetSource::BesideSources,
            default_search_path: DefaultSearchPath::Schemas(&["public"]),
            schema_after_catalog_change: SchemaAfterCatalogChange::NotStated,
            pivot_column_names: PivotColumnNames::AliasedValueThenAggregate,
            values_column_names: ValuesColumnNames::NotStated,
            routine_body_namespace: RoutineBodyNamespace::NotStated,
            view_query_namespace: ViewQueryNamespace::Session,
            schema_holds: SchemaHolds::NONE,
            renamed_object_schema: RenamedObjectSchema::NotStated,
            drop_table_dependents: DropTableDependents::RestrictedUnlessCascade,
            implied_not_null: ImpliedNotNull::KeyAndIdentity,
            bare_clone: BareClone::NotStated,
            bare_variable: BareVariable::NotStated,
            cast_over_length: CastOverLength::NotStated,
        }
    }

    fn script_flow(&self) -> ScriptFlow {
        ScriptFlow {
            exception_block: ExceptionBlockChanges::RolledBackAndRaisedAgain,
            loop_query: LoopQueryRuns::NotStated,
            definition_in_transaction: InTransaction::NotStated,
            truncate_in_transaction: InTransaction::CommitsIt,
            access_in_transaction: InTransaction::NotStated,
            temporary_in_transaction: InTransaction::NotStated,
            routine_transactions: RoutineTransactions::Chained,
            raised_end: RaisedEnd::CurrentRolledBack,
            raised_warning: RaisedWarning::NotStated,
            nested_begin: NestedBegin::NotStated,
            script_return: ScriptReturn::NotStated,
            dynamic_sql_variables: DynamicSqlVariables::NoneOfTheScripts,
            error_in_transaction: ErrorInTransaction::NotStated,
            end_below_call: EndBelowCall::FailsInDynamicSql,
            atomic_routines: AtomicRoutines::SetOptions,
            trigger_transaction: TriggerTransaction::NotStated,
            session_rollback: SessionRollback::NotStated,
            trigger_names: TriggerNames::NotStated,
            scheduled_bodies: ScheduledBodies::NOT_STATED,
            chain_outside: ChainOutside::NotStated,
            missing_savepoint: MissingSavepoint::NotStated,
            text_use: TextUse::Runs,
            run_session: RunSession::LASTS,
            owners_rights_session: OwnersRightsSession::NotStated,
            unstated_rights: UnstatedRights::NotStated,
        }
    }

    // ---- Statement grammar shape (see trait docs) ----
    // Redshift inherits PostgreSQL's utility-statement grammar shapes.
    fn supports_session_config_set(&self) -> bool {
        true // SET search_path TO ..., SET query_group TO ...
    }
    fn supports_prepared_statement_execution(&self) -> bool {
        true // PREPARE / EXECUTE / DEALLOCATE
    }
    fn supports_plpgsql_dynamic_execute(&self) -> bool {
        true // Stored procedures use PL/pgSQL: EXECUTE <expr> [INTO [STRICT] tgt] [USING …]
    }
    fn expressions_run_as_queries(&self) -> bool {
        // Not stated by Redshift, and not checked: its "Supported PL/pgSQL
        // statements" gives only `identifier := expression;` ("The
        // expression must return a single value"). Its procedures are
        // `LANGUAGE plpgsql`, which runs an expression as a SELECT; read so,
        // a value written with clauses is read, not a gap.
        true
    }
    fn keyword_labels(&self) -> bool {
        true // PL/pgSQL: `EXIT [ label ]`, `END LOOP [ label ]` take any word
    }
    fn raise_severity_levels(&self) -> &'static [&'static str] {
        &["DEBUG", "LOG", "INFO", "NOTICE", "WARNING", "EXCEPTION"] // inherits PG PL/pgSQL RAISE
    }
    fn format_function_builds_sql(&self) -> bool {
        true // inherits PG format('… %I/%L …', args) SQL-template builder
    }
    fn dynamic_sql_identifier_quoting_functions(&self) -> &'static [&'static str] {
        &["quote_ident"] // inherits PG quoting builtins
    }
    fn dynamic_sql_literal_quoting_functions(&self) -> &'static [&'static str] {
        &["quote_literal", "quote_nullable"]
    }
    fn routine_language_is_sql(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("SQL") || name.eq_ignore_ascii_case("PLPGSQL")
    }
    fn supports_copy_to_from_table(&self) -> bool {
        true // COPY <table> FROM 's3://...' (PostgreSQL-shaped leading clause)
    }
    fn copy_has_inline_credentials(&self) -> bool {
        true // COPY ... FROM 's3://...' IAM_ROLE / CREDENTIALS / ACCESS_KEY_ID …
    }
    fn unqualified_grantee(&self) -> UnqualifiedGrantee {
        UnqualifiedGrantee::User // GRANT … TO { username | ROLE r | GROUP g }
    }
    fn select_into_creates_table(&self) -> bool {
        true // SELECT ... INTO new_table
    }
    fn select_into_uses_temp_keyword(&self) -> bool {
        true // SELECT ... INTO TEMP|TEMPORARY new_table
    }
    fn procedure_param_grammar(&self) -> ProcedureParamGrammar {
        // Redshift PL/pgSQL procedures: the common shape is `name TYPE`, and the
        // optional-leading-mode grammar parses that plus `[IN|OUT|INOUT] name TYPE`.
        ProcedureParamGrammar::LeadingModeOptionalName
    }
    fn routine_signature(&self) -> RoutineSignature {
        // DROP PROCEDURE: "OUT arguments are optional because they aren't
        // used to identify a stored procedure."
        RoutineSignature::InputTypes
    }
    fn unmarked_procedure_drop(&self) -> UnmarkedProcedureDrop {
        // DROP PROCEDURE: "both the procedure name and input argument data
        // types (signature), are required. Optionally, you can include the
        // full argument data types, including OUT arguments."
        UnmarkedProcedureDrop::SignatureOrEveryType
    }
    fn parameter_binding(&self, mode: crate::ast::ProcedureParamMode) -> ParameterBinding {
        // CREATE PROCEDURE: "OUT arguments aren't specified as part of the
        // CALL statement. Specify INOUT arguments in the stored procedure
        // CALL statement." No function takes either.
        match mode {
            crate::ast::ProcedureParamMode::In => ParameterBinding::IN,
            crate::ast::ProcedureParamMode::Out => ParameterBinding {
                statement_place: ArgumentPlace::NotTaken,
                function_place: ArgumentPlace::NotStated,
                entry: EntryValue::Other,
            },
            crate::ast::ProcedureParamMode::InOut => ParameterBinding {
                function_place: ArgumentPlace::NotStated,
                ..ParameterBinding::IN
            },
            crate::ast::ProcedureParamMode::Variadic => ParameterBinding::NOT_STATED,
        }
    }
    // Redshift has no CLUSTER statement (it uses sort keys), so the inherited
    // `supports_cluster_statement()` default of `false` is correct.

    // ========================================================================
    // Core Identity
    // ========================================================================

    fn name(&self) -> &'static str {
        "redshift"
    }

    // ========================================================================
    // Keyword Rules
    // ========================================================================

    keyword_answers!(redshift_keyword);

    // ========================================================================
    // Identifier Rules
    // ========================================================================

    fn identifier_quote_char(&self) -> char {
        '"'
    }

    fn max_identifier_length(&self) -> Option<usize> {
        Some(127) // Redshift identifier limit is 127 bytes
    }

    fn unquoted_identifiers_case_sensitive(&self) -> bool {
        false // Redshift folds unquoted identifiers to lowercase (like PostgreSQL)
    }

    fn extra_identifier_chars(&self) -> &'static [char] {
        &['$'] // Redshift allows `$` (but not `#`) in standard identifiers
    }

    // ========================================================================
    // String Literal Rules
    // ========================================================================

    fn string_quote_char(&self) -> char {
        '\''
    }

    fn supports_double_quoted_strings(&self) -> bool {
        false // Redshift lexes "..." as a quoted identifier, not a string literal
    }

    fn supports_string_escapes(&self) -> bool {
        false // Redshift uses '' doubling, not C-style escapes, in standard strings
    }

    fn backslash_escapes_in_single_quoted_strings(&self) -> bool {
        false // Standard '...' literals treat backslash as an ordinary character
    }

    // ========================================================================
    // Comment Rules
    // ========================================================================

    fn supports_nested_block_comments(&self) -> bool {
        false
    }

    fn block_comment_nesting_unknown(&self) -> bool {
        true
    }

    // ========================================================================
    // Statement Support
    // ========================================================================

    fn supports_merge(&self) -> bool {
        true // Redshift added MERGE INTO
    }

    fn supports_cte(&self) -> bool {
        true // WITH ... AS, including RECURSIVE
    }

    fn supports_lateral(&self) -> bool {
        false // Redshift does not support LATERAL joins
    }

    fn supports_window_functions(&self) -> bool {
        true
    }

    fn supports_qualify(&self) -> bool {
        false // No QUALIFY clause
    }

    fn supports_sample(&self) -> bool {
        false // No SAMPLE / TABLESAMPLE
    }

    fn supports_time_travel(&self) -> bool {
        false // No AT/BEFORE time travel
    }

    fn supports_pivot(&self) -> bool {
        true // Redshift supports PIVOT
    }

    fn supports_unpivot(&self) -> bool {
        true // Redshift supports UNPIVOT
    }

    fn supports_flatten(&self) -> bool {
        false // FLATTEN is Snowflake-specific
    }

    fn supports_values_as_table(&self) -> bool {
        true
    }

    fn is_table_valued_function(&self, _name: &str) -> bool {
        false // Redshift has no UNNEST/GENERATE_SERIES table function in FROM
    }

    fn non_value_arguments(&self, function: &str) -> &'static [NonValueArgument] {
        match AsciiUpper::new(function).as_str() {
            // `CONVERT(type, expr)`
            "CONVERT" => TYPE_FIRST,
            "DATEADD" | "DATEDIFF" | "DATE_PART" | "PGDATE_PART" => PART_FIRST,
            _ => &[],
        }
    }

    fn date_part(&self, word: &str) -> Option<crate::ast::DatePart> {
        use crate::ast::DatePart;
        Some(match AsciiUpper::new(word).as_str() {
            "MIL" | "MILS" => DatePart::Millennium,
            "C" | "CENT" | "CENTS" => DatePart::Century,
            "DEC" | "DECS" => DatePart::Decade,
            "Y" | "YR" | "YRS" => DatePart::Year,
            "QTR" | "QTRS" => DatePart::Quarter,
            "MON" | "MONS" => DatePart::Month,
            "W" => DatePart::Week,
            "DOW" | "DW" => DatePart::DayOfWeek,
            "DOY" | "DY" | "YEARDAY" => DatePart::DayOfYear,
            "D" => DatePart::Day,
            "H" | "HR" | "HRS" => DatePart::Hour,
            "M" | "MIN" | "MINS" => DatePart::Minute,
            "S" | "SEC" | "SECS" => DatePart::Second,
            "MS" | "MSEC" | "MSECS" | "MSECOND" | "MSECONDS" | "MILLISEC" | "MILLISECS"
            | "MILLISECON" => DatePart::Millisecond,
            "US" | "USEC" | "USECS" | "MICROSEC" | "MICROSECS" | "USECOND" | "USECONDS" => {
                DatePart::Microsecond
            }
            _ => return DatePart::from_name(word),
        })
    }

    fn except_is_star_modifier(&self) -> bool {
        false // EXCEPT is a set operation, not a star modifier
    }

    fn supports_projection_exclude(&self) -> bool {
        true // Redshift: SELECT <list> EXCLUDE (cols) trailing the projection
    }

    fn scripting_requires_begin(&self) -> bool {
        true // PL/pgSQL stored procedures use DECLARE...BEGIN...END blocks
    }

    // ========================================================================
    // Operator Support
    // ========================================================================

    fn pipe_pipe_is_concat(&self) -> bool {
        true // || is string concatenation
    }

    fn supports_json_operators(&self) -> bool {
        false // SUPER access uses dot/subscript, not -> / ->>
    }

    fn supports_named_args_operator(&self) -> bool {
        false // No => named-argument operator
    }

    fn supports_type_cast_operator(&self) -> bool {
        true // Redshift supports :: type casting
    }

    fn supports_distinct_on(&self) -> bool {
        false // DISTINCT ON is PostgreSQL-specific
    }

    fn supports_returning(&self) -> bool {
        false // Redshift does not support RETURNING
    }

    fn supports_for_update(&self) -> bool {
        false // Redshift does not support SELECT ... FOR UPDATE row locking
    }

    fn supports_for_update_nowait(&self) -> bool {
        false
    }

    fn supports_for_update_wait(&self) -> bool {
        false
    }

    // ========================================================================
    // Lexer-Level Tokenization Rules
    // ========================================================================

    fn hash_is_line_comment(&self) -> bool {
        false // # is not a comment delimiter in Redshift
    }

    fn hash_is_identifier_prefix(&self) -> bool {
        true // `#t` names a temporary table
    }

    fn supports_escape_string_literals(&self) -> bool {
        false // No E'...' escape string prefix
    }

    fn supports_dollar_quoted_strings(&self) -> bool {
        true // $$...$$ procedure bodies are dollar-quoted
    }

    fn dollar_number(&self) -> DollarNumber {
        DollarNumber::Parameter // `$1` in PREPARE and in SQL UDF bodies
    }

    // "PREPARE", "CREATE FUNCTION": `$` opens a positional parameter or a
    // dollar-quoted body; no `$name` variable.
    fn dollar_name_is_session_variable(&self) -> bool {
        false
    }

    fn word_operator(&self, word: &str) -> Option<WordOperator> {
        match AsciiUpper::new(word).as_str() {
            "ISNULL" => Some(WordOperator::IsNull),
            "NOTNULL" => Some(WordOperator::NotNull),
            _ => None,
        }
    }
}

/// Create an Amazon Redshift dialect instance
pub fn redshift() -> DialectRef {
    Arc::new(RedshiftDialect)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snowflake_reserved_keywords() {
        let dialect = SnowflakeDialect;

        assert!(dialect.is_reserved_keyword("SELECT"));
        assert!(dialect.is_reserved_keyword("select"));
        assert!(dialect.is_reserved_keyword("FROM"));
        assert!(dialect.is_reserved_keyword("QUALIFY"));
        assert!(dialect.is_reserved_keyword("WINDOW"));
        // Reserved by ANSI in Snowflake's list.
        assert!(dialect.is_reserved_keyword("ROWS"));
        assert!(!dialect.is_reserved_keyword("my_column"));

        // Unreserved keywords should NOT be reserved
        assert!(!dialect.is_reserved_keyword("OVER"));
        assert!(!dialect.is_reserved_keyword("PARTITION"));
        assert!(!dialect.is_reserved_keyword("FIRST"));
        assert!(!dialect.is_reserved_keyword("LAST"));
        assert!(!dialect.is_reserved_keyword("ASC"));
        assert!(!dialect.is_reserved_keyword("DESC"));
        assert!(!dialect.is_reserved_keyword("LATERAL"));

        // But they SHOULD be keywords
        assert!(dialect.is_keyword("OVER"));
        assert!(dialect.is_keyword("PARTITION"));
        assert!(dialect.is_keyword("ROWS"));
        assert!(dialect.is_keyword("FIRST"));
        assert!(dialect.is_keyword("LAST"));
        assert!(dialect.is_keyword("ASC"));
        assert!(dialect.is_keyword("DESC"));
        assert!(dialect.is_keyword("LATERAL"));
        assert!(dialect.is_keyword("WINDOW"));
        assert!(dialect.is_keyword("QUALIFY"));
        assert!(dialect.is_keyword("FLATTEN"));
        assert!(dialect.is_keyword("PIVOT"));
        assert!(dialect.is_keyword("UNPIVOT"));

        // Case-insensitive
        assert!(dialect.is_keyword("over"));
        assert!(dialect.is_keyword("Partition"));

        // Still not a keyword
        assert!(!dialect.is_keyword("my_column"));
        assert!(!dialect.is_keyword("users"));
    }

    #[test]
    fn a_word_that_cannot_be_a_keyword_matches_none() {
        let d = SnowflakeDialect;
        // 65 bytes with a two-byte character across the buffer's end.
        let straddling = format!("{}é", "a".repeat(63));
        assert_eq!(straddling.len(), 65);
        assert!(!d.is_keyword(&straddling));
        assert!(!d.is_reserved_keyword(&straddling));
        // A keyword followed by enough text to overflow the buffer.
        let long = format!("SELECT{}", "x".repeat(64));
        assert!(!d.is_keyword(&long));
        assert!(!d.is_keyword("sélect"));
        assert!(d.is_keyword("select"));
    }

    #[test]
    fn test_snowflake_identifier_rules() {
        let dialect = SnowflakeDialect;

        assert_eq!(dialect.identifier_quote_char(), '"');
        assert_eq!(dialect.max_identifier_length(), Some(255));
        assert!(!dialect.unquoted_identifiers_case_sensitive());
    }

    #[test]
    fn test_snowflake_features() {
        let dialect = SnowflakeDialect;

        assert!(dialect.supports_cte());
        assert!(dialect.supports_qualify());
        assert!(dialect.supports_window_functions());
        assert!(dialect.pipe_pipe_is_concat());
        assert!(dialect.supports_named_args_operator());
        assert!(!dialect.supports_json_operators());
        assert!(dialect.supports_type_cast_operator());
    }

    #[test]
    fn test_dialect_ref() {
        let dialect = snowflake();

        assert_eq!(dialect.name(), "snowflake");
        assert!(dialect.is_reserved_keyword("SELECT"));
    }

    #[test]
    fn test_postgres_dialect() {
        let dialect = postgres();

        assert_eq!(dialect.name(), "postgresql");
        assert!(dialect.supports_lateral());
        assert!(dialect.supports_window_functions());
        assert!(dialect.pipe_pipe_is_concat());
        assert!(dialect.supports_json_operators());
        assert!(!dialect.supports_qualify());
        assert!(!dialect.supports_time_travel());
        assert!(!dialect.supports_flatten());
        assert!(dialect.supports_type_cast_operator());
    }

    #[test]
    fn test_databricks_dialect() {
        let dialect = databricks();

        assert_eq!(dialect.name(), "databricks");

        // Identifier quoting: backticks (like BigQuery/MySQL)
        assert_eq!(dialect.identifier_quote_char(), '`');

        // Double-quoted text is a string literal, as in BigQuery
        assert!(dialect.supports_double_quoted_strings());

        // Backslash escapes active in single-quoted strings
        assert!(dialect.backslash_escapes_in_single_quoted_strings());

        // # is NOT a comment (unlike BigQuery/MySQL)
        assert!(!dialect.hash_is_line_comment());

        // No @ parameter syntax
        assert!(!dialect.supports_at_sign_identifiers());

        // :: type cast operator IS supported (like Snowflake/PostgreSQL)
        assert!(dialect.supports_type_cast_operator());

        // Databricks supports EXCEPT as star modifier
        assert!(dialect.except_is_star_modifier());

        // Time travel supported (VERSION AS OF / TIMESTAMP AS OF)
        assert!(dialect.supports_time_travel());

        // Core statement support
        assert!(dialect.supports_merge());
        assert!(dialect.supports_cte());
        assert!(dialect.supports_lateral());
        assert!(dialect.supports_qualify());
        assert!(dialect.supports_pivot());
        assert!(dialect.supports_unpivot());
        assert!(dialect.supports_window_functions());
        assert!(dialect.supports_sample());

        // No FLATTEN (uses explode/posexplode instead)
        assert!(!dialect.supports_flatten());

        // || is concat
        assert!(dialect.pipe_pipe_is_concat());

        // Named args supported
        assert!(dialect.supports_named_args_operator());

        // Table-valued functions
        assert!(dialect.is_table_valued_function("explode"));
        assert!(dialect.is_table_valued_function("POSEXPLODE"));
        assert!(!dialect.is_table_valued_function("UNNEST")); // That's BigQuery

        // Alias-restricted words (Databricks reserved-words doc): identifiers,
        // never a table alias.
        assert!(!dialect.is_reserved_keyword("ANTI"));
        assert!(!dialect.is_reserved_keyword("JOIN"));
        assert!(!dialect.keyword_can_be_unquoted_alias("JOIN"));
        assert!(!dialect.is_reserved_keyword("QUALIFY"));

        // Identifier and alias eligibility differ by design.
        assert!(dialect.keyword_can_be_unquoted_identifier("QUALIFY"));
        assert!(dialect.keyword_can_be_unquoted_identifier("WINDOW"));
        assert!(!dialect.keyword_can_be_unquoted_alias("ANTI"));
        assert!(dialect.keyword_can_be_unquoted_alias("QUALIFY"));

        // Non-reserved keywords
        assert!(dialect.is_keyword("OPTIMIZE"));
        assert!(dialect.is_keyword("VACUUM"));
        assert!(dialect.is_keyword("CLONE"));
        assert!(dialect.is_keyword("CATALOG"));
        assert!(dialect.is_keyword("VOLUME"));
        assert!(dialect.is_keyword("VERSION"));
        assert!(dialect.is_keyword("ZORDER"));
    }

    #[test]
    fn test_databricks_dialect_from_name() {
        // All aliases should resolve to Databricks
        assert_eq!(
            dialect_from_name("databricks").unwrap().name(),
            "databricks"
        );
        assert_eq!(dialect_from_name("dbx").unwrap().name(), "databricks");
        assert_eq!(dialect_from_name("spark").unwrap().name(), "databricks");
        assert_eq!(dialect_from_name("sparksql").unwrap().name(), "databricks");
        assert_eq!(
            dialect_from_name("Databricks").unwrap().name(),
            "databricks"
        );
    }

    #[test]
    fn test_redshift_dialect_from_name() {
        assert_eq!(dialect_from_name("redshift").unwrap().name(), "redshift");
        assert_eq!(dialect_from_name("rs").unwrap().name(), "redshift");
        assert_eq!(dialect_from_name("Redshift").unwrap().name(), "redshift");
    }

    #[test]
    fn test_redshift_identifier_and_string_rules() {
        let dialect = redshift();

        // PostgreSQL-derived identifier handling, but Redshift's 127-byte limit.
        assert_eq!(dialect.identifier_quote_char(), '"');
        assert_eq!(dialect.max_identifier_length(), Some(127));
        assert!(!dialect.unquoted_identifiers_case_sensitive());
        assert!(dialect.extra_identifier_chars().contains(&'$'));
        assert!(!dialect.extra_identifier_chars().contains(&'#'));

        // "..." is an identifier, not a string literal.
        assert!(!dialect.supports_double_quoted_strings());
        // '...' uses '' doubling, not backslash escapes.
        assert!(!dialect.backslash_escapes_in_single_quoted_strings());
        // No E'...' escape strings, but $$...$$ procedure bodies are supported.
        assert!(!dialect.supports_escape_string_literals());
        assert!(dialect.supports_dollar_quoted_strings());
    }

    #[test]
    fn test_redshift_reserved_keywords() {
        let dialect = redshift();

        // Core SQL keywords.
        assert!(dialect.is_reserved_keyword("SELECT"));
        assert!(dialect.is_reserved_keyword("from"));

        // Redshift-specific reserved words (encoding / COPY / load vocabulary).
        assert!(dialect.is_reserved_keyword("ENCODE"));
        assert!(dialect.is_reserved_keyword("IDENTITY"));
        assert!(dialect.is_reserved_keyword("CREDENTIALS"));
        assert!(dialect.is_reserved_keyword("ALLOWOVERWRITE"));
        assert!(dialect.is_reserved_keyword("AES256"));
        assert!(dialect.is_reserved_keyword("ANALYZE"));

        // These reserved-in-Redshift words are NOT reserved → cannot be a bare alias.
        assert!(!dialect.keyword_can_be_unquoted_identifier("ENCODE"));

        // Ordinary identifiers are not reserved.
        assert!(!dialect.is_reserved_keyword("my_column"));
    }

    #[test]
    fn test_redshift_feature_flags() {
        let dialect = redshift();

        // Supported.
        assert!(dialect.supports_cte());
        assert!(dialect.supports_window_functions());
        assert!(dialect.supports_merge());
        assert!(dialect.supports_pivot());
        assert!(dialect.supports_unpivot());
        assert!(dialect.pipe_pipe_is_concat());
        assert!(dialect.supports_type_cast_operator());
        assert!(dialect.scripting_requires_begin());

        // Not supported in Redshift (diverges from PostgreSQL).
        assert!(!dialect.supports_lateral());
        assert!(!dialect.supports_distinct_on());
        assert!(!dialect.supports_returning());
        assert!(!dialect.supports_qualify());
        assert!(!dialect.supports_sample());
        assert!(!dialect.supports_time_travel());
        assert!(!dialect.supports_for_update());
        assert!(!dialect.supports_json_operators());
        assert!(!dialect.supports_named_args_operator());
    }
}
