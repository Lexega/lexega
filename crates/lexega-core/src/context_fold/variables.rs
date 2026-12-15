// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The variables of a script and the names it declares: their scopes and
//! keys.

use crate::{analyzer, ast, facts, ir, lexer, IdentKey};

/// The function the top-level statement `stmt` defines: where the statement
/// starts, the name as written and what one call returns. A function with
/// no `RETURNS` returns one value: its body's (BigQuery, Databricks) or its
/// `OUT` parameters' (PostgreSQL).
pub(super) fn declared_function(
    stmt: &ast::AstStmt,
    sql: &str,
) -> Option<(u32, String, ast::AstFunctionReturns)> {
    let (name_span, returns) = if let ast::AstStmt::CreateFunction(s) = stmt {
        (
            s.name_span,
            s.routine()
                .and_then(|routine| routine.returns)
                .map_or(ast::AstFunctionReturns::Scalar, |clause| clause.kind),
        )
    } else if let ast::AstStmt::CreateTableFunction(s) = stmt {
        (s.name_span, ast::AstFunctionReturns::Table)
    } else {
        return None;
    };
    let name = sql.get(name_span.start as usize..name_span.end as usize)?;
    Some((stmt.span().start, name.trim().to_string(), returns))
}

/// The scopes `stmt` declares names in for the statements it holds: its
/// parameters, for a routine's body; a `FOR` loop's variable, for its
/// body; and what each `DECLARE` and `LET` of a body it holds declares,
/// for the statements after it to the end of `stmt`.
pub(super) fn declared_in(stmt: &ast::AstStmt, sql: &str) -> Vec<DeclaredScope> {
    let span = stmt.span();
    let mut own: Vec<IdentKey> = routine_parameters(stmt)
        .iter()
        .filter_map(|param| declared_name(param.name_span?, sql))
        .collect();
    if let ast::AstStmt::For(f) = stmt {
        own.extend(
            f.loop_var_span
                .iter()
                .chain(&f.more_targets)
                .filter_map(|&span| declared_name(span, sql)),
        );
    }
    let own = (!own.is_empty()).then_some(DeclaredScope {
        from: span.start,
        to: span.end,
        names: own,
    });
    let bodies = stmt.bodies();
    let in_bodies = bodies
        .iter()
        .flat_map(|body| body.stmts)
        .filter_map(|held| {
            let names = declared_variables(held, sql);
            (!names.is_empty()).then(|| DeclaredScope {
                from: held.span().start,
                to: span.end,
                names,
            })
        });
    own.into_iter().chain(in_bodies).collect()
}

/// The parameters a routine `stmt` declares for its body: a procedure's, a
/// function's, a table function's.
fn routine_parameters(stmt: &ast::AstStmt) -> &[ast::AstProcedureParam] {
    if let ast::AstStmt::CreateProcedure(p) = stmt {
        &p.params
    } else if let ast::AstStmt::CreateFunction(f) = stmt {
        f.params()
    } else if let ast::AstStmt::CreateTableFunction(f) = stmt {
        &f.params
    } else {
        &[]
    }
}

/// The names `stmt` declares as variables: each a `DECLARE` declares, a
/// `LET`'s.
pub(super) fn declared_variables(stmt: &ast::AstStmt, sql: &str) -> Vec<IdentKey> {
    if let ast::AstStmt::Declare { variables, .. } = stmt {
        variables
            .iter()
            .filter_map(|variable| declared_name(variable.name.span, sql))
            .collect()
    } else if let ast::AstStmt::Let { name, .. } = stmt {
        declared_name(name.span, sql).into_iter().collect()
    } else {
        Vec::new()
    }
}

/// The name written at `span`, keyed as a column's name is, as lowering
/// looks a bare name up.
fn declared_name(span: lexer::token::Span, sql: &str) -> Option<IdentKey> {
    let written = sql.get(span.start as usize..span.end as usize)?;
    // A name written `IDENTIFIER('r')` (Databricks) is the one its text names.
    let named = ir::utils::identifier_string_name(written);
    Some(IdentKey::new_as(
        named.as_deref().unwrap_or(written),
        ir::normalize::NameKind::Column,
    ))
}

/// The value `parameter` binds, read as the type it is bound as (a string
/// where it names none); `None` for text that is no value of its type.
pub(super) fn bound_value(
    parameter: &analyzer::BoundParameter,
) -> Option<ir::statement_values::BoundValue> {
    use facts::literal::DataTypeKind as K;
    use ir::statement_values::BoundValue;
    let Some(value) = parameter.value.as_ref() else {
        return Some(BoundValue::Null);
    };
    let Some(type_name) = parameter.type_name.as_deref() else {
        return Some(BoundValue::Text(value.clone()));
    };
    let written = value.trim();
    match facts::extract::classify_catalog_data_type(type_name).kind {
        K::Char | K::Varchar | K::Text | K::NChar | K::NVarchar | K::Clob => {
            Some(BoundValue::Text(value.clone()))
        }
        K::Boolean => match written.to_ascii_lowercase().as_str() {
            "true" => Some(BoundValue::Boolean(true)),
            "false" => Some(BoundValue::Boolean(false)),
            _ => None,
        },
        K::TinyInt | K::SmallInt | K::Integer | K::BigInt => written
            .parse::<i128>()
            .ok()
            .map(|_| BoundValue::Integer(written.to_string())),
        K::Real | K::Double | K::Numeric | K::Decimal => written
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite())
            .map(|_| BoundValue::Number(written.to_string())),
        K::Binary
        | K::Varbinary
        | K::Blob
        | K::Bytes
        | K::Date
        | K::Time
        | K::Timestamp
        | K::TimestampTz
        | K::TimestampLtz
        | K::TimestampNtz
        | K::Interval
        | K::Array
        | K::Map
        | K::Object
        | K::Struct
        | K::Variant
        | K::Json
        | K::Jsonb
        | K::Uuid
        | K::Geography
        | K::Geometry
        | K::Vector
        | K::Xml
        | K::Inet
        | K::Cidr
        | K::MacAddr
        | K::Other(_) => Some(BoundValue::Typed {
            type_name: type_name.trim().to_string(),
            value: value.clone(),
        }),
    }
}

/// Names a script declares, for the statements that start in `from..to`.
#[derive(Debug, Clone)]
pub(crate) struct DeclaredScope {
    pub(super) from: u32,
    pub(super) to: u32,
    pub(super) names: Vec<IdentKey>,
}

/// The variable named at `span`, by its key
/// ([`ir::dynamic_sql::variable_key`]).
pub(super) fn variable_key(span: &lexer::token::Span, sql: &str) -> Option<IdentKey> {
    sql.get(span.start as usize..span.end as usize)
        .map(ir::dynamic_sql::variable_key)
}

/// Where the variables a statement names live: the body of the routine
/// (a procedure, function, trigger, event, task or `DO` block) that holds
/// the statement, innermost, by its place among the routines; else the
/// batch of the script it is in (T-SQL's `GO` ends one). A variable's text
/// reaches only the statements of its scope, but a session variable's
/// reaches every statement of the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum VariableScope {
    Session,
    Batch(usize),
    Routine(usize),
}

/// A variable as the script's statements read it: its scope and its key.
pub(super) type FlowVariable = (VariableScope, IdentKey);

/// The variables a script's statements name, read in its source as its
/// dialect scopes them.
#[derive(Clone, Copy)]
pub(super) struct VariableNames<'s> {
    pub(super) sql: &'s str,
    pub(super) session_variables: ir::dynamic_sql::SessionVariables,
}

impl VariableNames<'_> {
    /// The scope of the variable written at `name` in a statement whose
    /// variables live in `statement`, `marked` where the syntax tree says
    /// it is a session variable.
    pub(super) fn scope(
        self,
        statement: VariableScope,
        name: &lexer::token::Span,
        marked: bool,
    ) -> VariableScope {
        let written = self
            .sql
            .get(name.start as usize..name.end as usize)
            .unwrap_or_default();
        if self.session_variables.names_session(written, marked) {
            VariableScope::Session
        } else {
            statement
        }
    }

    /// A variable a statement runs, with its scope in a statement whose
    /// variables live in `statement`.
    pub(super) fn executed(
        self,
        statement: VariableScope,
        variable: ir::dynamic_sql::ExecutedVariable,
    ) -> (VariableScope, ir::dynamic_sql::ExecutedVariable) {
        (
            self.scope(statement, &variable.name, variable.session),
            variable,
        )
    }

    /// The variable written at `name`, as above.
    pub(super) fn variable(
        self,
        statement: VariableScope,
        name: &lexer::token::Span,
        marked: bool,
    ) -> Option<FlowVariable> {
        Some((
            self.scope(statement, name, marked),
            variable_key(name, self.sql)?,
        ))
    }

    /// The variable a reference written whole at `reference` reads, in a
    /// statement whose variables live in `statement`: a session variable
    /// where the dialect writes a reference to one so (`$name`).
    pub(super) fn referenced(
        self,
        statement: VariableScope,
        reference: &lexer::token::Span,
    ) -> Option<FlowVariable> {
        let written = self
            .sql
            .get(reference.start as usize..reference.end as usize)?;
        match self.session_variables.session_reference(written) {
            Some(name) => Some((VariableScope::Session, ir::dynamic_sql::variable_key(name))),
            None => self.variable(statement, reference, false),
        }
    }
}
