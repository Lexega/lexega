// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The variables of a script and the names it declares: their scopes and
//! keys.

use crate::span_order::SpanOrder;
use crate::{analyzer, ast, facts, ir, lexer, IdentKey};

/// The function the top-level statement `stmt` defines: where the statement
/// starts, the name as written and what one call returns. A function with
/// no `RETURNS` returns one value: its body's (BigQuery, Databricks) or its
/// `OUT` parameters' (PostgreSQL).
pub(super) fn declared_function(
    stmt: &ast::AstStmt,
    sql: &str,
) -> Option<(u32, String, ast::AstFunctionReturns)> {
    let routine = stmt.routine()?;
    let name_span = routine.name;
    let returns = match routine.form {
        ast::AstRoutineForm::Function(function) => function
            .routine()
            .and_then(|routine| routine.returns)
            .map_or(ast::AstFunctionReturns::Scalar, |clause| clause.kind),
        ast::AstRoutineForm::TableFunction(_) => ast::AstFunctionReturns::Table,
        // Of an external function the parser reads no `RETURNS`: Snowflake
        // allows it a table too. A library's gives one value.
        ast::AstRoutineForm::LoadableFunction(_) => ast::AstFunctionReturns::Scalar,
        ast::AstRoutineForm::ExternalFunction(_)
        | ast::AstRoutineForm::Procedure(_)
        | ast::AstRoutineForm::MetricFunction(_)
        | ast::AstRoutineForm::MssqlTrigger(_)
        | ast::AstRoutineForm::MysqlTrigger(_) => return None,
    };
    let name = sql.get(name_span.start as usize..name_span.end as usize)?;
    Some((stmt.span().start, name.trim().to_string(), returns))
}

/// The names `stmt` declares for the statements it holds: its parameters,
/// for a routine's body; a `FOR` loop's variable, for its body; and what
/// each `DECLARE` and `LET` of a body it holds declares, for the statements
/// after it to the end of `stmt`.
fn declared_in(stmt: &ast::AstStmt, sql: &str, out: &mut DeclaredScopes) {
    let span = stmt.span();
    let (parameters, function) = routine_parameters(stmt);
    for name in parameters.iter().filter_map(|p| p.name_span) {
        out.add(
            sql,
            name,
            span.start,
            span,
            DeclaredName {
                scope: VariableScope::Routine(span.start),
                of_function: function,
            },
        );
    }
    for name in stmt.loop_variables() {
        out.add(
            sql,
            name,
            span.start,
            span,
            variable_in(VariableScope::Block(span.start)),
        );
    }
    for held in stmt.bodies().iter().flat_map(|body| body.stmts) {
        let declaration = held.span();
        let within = lexer::token::Span {
            start: declaration.start,
            end: span.end,
        };
        for name in declared_variables(held) {
            let declared = variable_in(VariableScope::Block(declaration.start));
            out.add(sql, name, declaration.end, within, declared);
        }
    }
}

/// A variable declared in `scope`.
fn variable_in(scope: VariableScope) -> DeclaredName {
    DeclaredName {
        scope,
        of_function: false,
    }
}

/// Every name the statements of `script`, written in `sql`, declare; a name
/// declared outside any body is its batch's.
pub(super) fn declared_names(script: &ast::AstScript, sql: &str) -> DeclaredScopes {
    let mut out = DeclaredScopes::default();
    let ends = script.stmts.iter().filter_map(|stmt| {
        if let ast::AstStmt::GoBatchSeparator { span, .. } = stmt {
            Some(span.start)
        } else {
            None
        }
    });
    let mut ends = ends.chain([u32::MAX]).peekable();
    let mut batch = 0;
    let mut nested = Vec::new();
    for stmt in &script.stmts {
        let span = stmt.span();
        if ends.peek().is_some_and(|end| *end == span.start) {
            ends.next();
            batch = span.start;
        }
        let within = lexer::token::Span {
            start: span.start,
            end: ends.peek().copied().unwrap_or(u32::MAX),
        };
        for name in declared_variables(stmt) {
            let declared = variable_in(VariableScope::Batch(batch));
            out.add(sql, name, span.end, within, declared);
        }
        nested.clear();
        crate::flatten::flatten_statement_tree(stmt, None, &mut nested);
        for (inner, _) in &nested {
            declared_in(inner, sql, &mut out);
        }
    }
    let names = std::sync::Arc::make_mut(&mut out.0);
    let blocks = names.block_ends.iter();
    names.blocks = SpanOrder::of(
        blocks
            .map(|(start, end)| lexer::token::Span {
                start: *start,
                end: *end,
            })
            .enumerate(),
    );
    out
}

/// The parameters a routine `stmt` declares for its body, and whether the
/// routine is a function.
fn routine_parameters(stmt: &ast::AstStmt) -> (&[ast::AstProcedureParam], bool) {
    let Some(routine) = stmt.routine() else {
        return (&[], false);
    };
    match routine.form {
        ast::AstRoutineForm::Procedure(_) => (routine.params, false),
        ast::AstRoutineForm::Function(_) | ast::AstRoutineForm::TableFunction(_) => {
            (routine.params, true)
        }
        // A metric function's are tables, whose names its body reads as
        // relations; the others write none the parser reads.
        ast::AstRoutineForm::MetricFunction(_)
        | ast::AstRoutineForm::ExternalFunction(_)
        | ast::AstRoutineForm::LoadableFunction(_)
        | ast::AstRoutineForm::MssqlTrigger(_)
        | ast::AstRoutineForm::MysqlTrigger(_) => (&[], false),
    }
}

/// Where `stmt` writes each name it declares as a variable: each a `DECLARE`
/// declares, a `LET`'s.
fn declared_variables(stmt: &ast::AstStmt) -> Vec<lexer::token::Span> {
    match stmt.declaration() {
        Some(ast::AstDeclaration::Variables(variables)) => {
            variables.iter().map(|v| v.name.span).collect()
        }
        Some(ast::AstDeclaration::Let(name)) => vec![name.span],
        // A table variable is read as a table.
        Some(ast::AstDeclaration::Table { .. }) | None => Vec::new(),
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

/// The values `parameters` bind to a text's markers (`:name`), each by its
/// marker's key: a value is read as the type it is bound as; one that is
/// not a value of that type is bound to nothing.
pub fn bound_markers(
    parameters: &[analyzer::BoundParameter],
) -> std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue> {
    parameters
        .iter()
        .filter_map(|parameter| {
            let value = bound_value(parameter)?;
            Some((ir::dynamic_sql::variable_key(&parameter.name), value))
        })
        .collect()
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

/// One declaration of a name.
#[derive(Debug, Clone, Copy)]
struct Declared {
    /// Where the name is written.
    name_at: u32,
    /// Where a reference first reads it: what the declaration itself reads
    /// is an outer variable of the name.
    read_from: u32,
    /// What it is declared for: from the declaration to the end of its block.
    within: lexer::token::Span,
    as_name: DeclaredName,
}

impl Declared {
    /// Whether a reference written at `at` may read it.
    fn is_read_at(&self, at: u32) -> bool {
        self.read_from <= at && at < self.within.end
    }
}

/// The names a script declares, each declaration by where it reaches. A clone
/// shares them.
#[derive(Debug, Clone, Default)]
pub struct DeclaredScopes(std::sync::Arc<DeclaredIn>);

/// The declarations of [`DeclaredScopes`].
#[derive(Debug, Clone, Default)]
struct DeclaredIn {
    by_name: std::collections::BTreeMap<IdentKey, Vec<Declared>>,
    /// The end of each [`VariableScope::Block`], by its start.
    block_ends: std::collections::BTreeMap<u32, u32>,
    /// `block_ends`, looked up by position.
    blocks: SpanOrder,
}

/// The names declared around the statement that starts at `at`.
#[derive(Debug)]
struct DeclaredAround {
    scopes: DeclaredScopes,
    at: u32,
}

impl ir::lower::Declarations for DeclaredAround {
    fn declared(&self, name: &IdentKey) -> Option<DeclaredName> {
        self.scopes
            .0
            .by_name
            .get(name)?
            .iter()
            .filter(|declared| declared.is_read_at(self.at))
            .max_by_key(|declared| declared.within.start)
            .map(|innermost| innermost.as_name)
    }
}

impl DeclaredScopes {
    fn add(
        &mut self,
        sql: &str,
        name: lexer::token::Span,
        read_from: u32,
        within: lexer::token::Span,
        as_name: DeclaredName,
    ) {
        if let Some(key) = declared_name(name, sql) {
            let names = std::sync::Arc::make_mut(&mut self.0);
            if let VariableScope::Block(start) = as_name.scope {
                let end = names.block_ends.entry(start).or_default();
                *end = within.end.max(*end);
            }
            names.by_name.entry(key).or_default().push(Declared {
                name_at: name.start,
                read_from,
                within,
                as_name,
            });
        }
    }

    /// Where the variable a reference to `name` written at `at` reads is
    /// declared: the innermost declaration that reaches it.
    pub(super) fn scope_at(&self, name: &IdentKey, at: u32) -> Option<VariableScope> {
        self.0
            .by_name
            .get(name)?
            .iter()
            .filter(|declared| declared.name_at == at || declared.is_read_at(at))
            .max_by_key(|declared| declared.within.start)
            .map(|declared| declared.as_name.scope)
    }

    /// Each block around `at` that declares a variable.
    pub(super) fn blocks_around(&self, at: u32) -> impl Iterator<Item = VariableScope> + '_ {
        self.0
            .blocks
            .around(at)
            .map(|(block, _)| VariableScope::Block(block.start))
    }

    /// The names declared around the statement that starts at `at`, whose own
    /// scope is `own`, as its lowering reads them.
    pub fn names_at(
        &self,
        at: u32,
        own: VariableScope,
        session: ir::dynamic_sql::SessionVariables,
    ) -> ir::lower::DeclaredNames {
        let around = DeclaredAround {
            scopes: self.clone(),
            at,
        };
        ir::lower::DeclaredNames::new(around, own, session)
    }

    /// Whether `name` is declared for the statement that starts at `at`.
    pub(super) fn declares(&self, name: &IdentKey, at: u32) -> bool {
        self.0
            .by_name
            .get(name)
            .is_some_and(|declared| declared.iter().any(|declared| declared.is_read_at(at)))
    }
}

/// The variable named at `span`, by its key
/// ([`ir::dynamic_sql::variable_key`]).
pub fn variable_key(span: &lexer::token::Span, sql: &str) -> Option<IdentKey> {
    sql.get(span.start as usize..span.end as usize)
        .map(ir::dynamic_sql::variable_key)
}

pub use crate::ir::lower::DeclaredName;
pub use crate::ir::variable::{FlowVariable, VariableScope};

/// The variables a script's statements name, read in its source as its
/// dialect scopes them.
#[derive(Clone, Copy)]
pub struct VariableNames<'s> {
    pub sql: &'s str,
    pub session_variables: ir::dynamic_sql::SessionVariables,
    /// The names the text declares.
    pub declared: &'s DeclaredScopes,
}

impl VariableNames<'_> {
    /// Whether a block or a routine declares the variable written at `name`.
    pub fn declares(self, name: &lexer::token::Span) -> bool {
        variable_key(name, self.sql)
            .is_some_and(|key| self.declared.scope_at(&key, name.start).is_some())
    }

    /// The scope of the variable written at `name` in a statement whose
    /// variables live in `statement`, `marked` where the syntax tree says
    /// it is a session variable: the block that declares it, where one does.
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
        self.session_variables
            .scope(written, marked, statement, || {
                self.declared
                    .scope_at(&variable_key(name, self.sql)?, name.start)
            })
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
    pub fn variable(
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
