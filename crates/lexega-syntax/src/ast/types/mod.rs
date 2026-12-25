// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Abstract Syntax Tree (AST) definitions.
//!
//! This module defines the complete AST structure representing parsed SQL.
//! One AST serves every dialect; a statement only one dialect has gets its
//! own node type.
//! All AST nodes preserve source location information via `Span` fields.
//!
//! ## Core Structures
//!
//! - **AstScript**: Top-level container for multi-statement scripts
//! - **AstStmt**: Enum of all statement types (SELECT, INSERT, CREATE, etc.)
//! - **AstExpr**: Enum of all expression types (literals, operators, function calls)
//! - **AstSelect**: SELECT query structure with all clauses
//!
//! ## Statement Types
//!
//! ### DML Statements
//! - `AstSelect`: SELECT queries with projections, joins, filters
//! - `AstInsert`: INSERT with VALUES or SELECT source
//! - `AstUpdate`: UPDATE with SET and WHERE clauses
//! - `AstDelete`: DELETE with optional USING
//! - `AstMerge`: MERGE with WHEN MATCHED clauses
//!
//! ### DDL Statements
//! - `AstCreateTable`: CREATE TABLE with various options
//! - `AstCreateFunctionStmt`: CREATE FUNCTION definitions
//! - `AstCreateProcedureStmt`: CREATE PROCEDURE definitions
//! - `AstDrop`: DROP statements
//! - `AstTruncate`: TRUNCATE TABLE
//!
//! ### Scripting Statements
//! - `Block`: BEGIN...END blocks with declarations
//! - `If`: IF/ELSEIF/ELSE control flow
//! - `CaseStmt`: CASE statement (not expression)
//! - `Loop/While/Repeat/For`: Loop constructs
//! - `Return/Break/Continue`: Flow control
//!
//! ## Expression Types
//!
//! - **Literals**: String, Number, Boolean, Null
//! - **Identifiers**: Column references with optional qualifiers
//! - **Operators**: Binary, unary, comparison, logical
//! - **Function calls**: Regular and window functions
//! - **Subqueries**: Scalar and EXISTS subqueries
//! - **Special**: CASE, CAST, array indexing
//!
//! ## Span Information
//!
//! Every AST node includes span information for:
//! - Error reporting with line/column positions
//! - Source code reconstruction
//! - Syntax highlighting
//! - Code formatting
//!
//! ## Design Principles
//!
//! 1. **Complete representation**: No information loss from source
//! 2. **Type safety**: Strong typing for all SQL constructs
//! 3. **Span tracking**: Every node knows its source location
//! 4. **Extensibility**: Easy to add new node types

mod account;
mod alter;
mod clauses;
mod commands;
mod database;
mod dml;
mod expr;
mod external;
mod grant;
mod lakehouse;
mod mssql;
mod mysql;
mod policy;
mod postgres;
mod principal;
mod query;
mod routine;
mod script;
mod select;
mod snowflake;
mod statement;
mod table;
mod trigger;
mod unread;
mod utility;

pub use self::account::*;
pub use self::alter::*;
pub use self::clauses::*;
pub use self::commands::*;
pub use self::database::*;
pub use self::dml::*;
pub use self::expr::*;
pub use self::external::*;
pub use self::grant::*;
pub use self::lakehouse::*;
pub use self::mssql::*;
pub use self::mysql::*;
pub use self::policy::*;
pub use self::postgres::*;
pub use self::principal::*;
pub use self::query::*;
pub use self::routine::*;
pub use self::script::*;
pub use self::select::*;
pub use self::snowflake::*;
pub use self::statement::*;
pub use self::table::*;
pub use self::trigger::*;
pub use self::unread::*;
pub use self::utility::*;
