// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where each statement of a script runs: the bodies statements hold, by role
//! and holder, those that may not run or may run again ([`UnsettledRange`]),
//! the statements that run in place, and the guards on a table's absence.

use crate::flatten::flatten_statement_tree;
use crate::{ast, driver, facts, ir, lexer, IdentKey};

/// Where a statement [`for_each_statement_run`] hands over runs.
#[derive(Debug, Clone, Copy)]
pub struct StatementRun<'a> {
    /// The 0-indexed position, among the script's top-level statements,
    /// of the statement or of the one holding it.
    pub holder: u32,
    /// The end of the routine whose body holds it: `u32::MAX` for a
    /// statement that runs where it is written, outside any routine's,
    /// trigger's, event's or task's body (a DO block's body runs where it
    /// is written).
    pub until: u32,
    /// The bodies holding it, outermost first, that may not run, or may run
    /// again, where they are written (a branch, an `ELSE`, a loop, a
    /// handler).
    pub unsettled: &'a [UnsettledRange],
    /// The `INSERT` whose rows its result gives (T-SQL `INSERT … EXEC`).
    pub inserted_by: Option<&'a ast::AstStmt>,
}

/// A body that may not run, or may run again, where it is written
/// ([`StatementRun::unsettled`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsettledRange {
    /// From its first statement's start to its last's end.
    pub range: std::ops::Range<u32>,
    /// The statement holding it.
    pub owner: lexer::token::Span,
    /// Where the statement holding it runs exactly one of its bodies (the
    /// branches of an `IF` or a `CASE` and its `ELSE`, written or not):
    /// how many it has.
    pub alternatives: Option<usize>,
    /// The table it runs only where that table is absent
    /// ([`absence_guard`]): a statement in it that makes the table makes
    /// it on every path.
    pub absent: Option<facts::reasoning::TableIdentity>,
}

/// Hands `visit` each statement of `stmts`, and of the bodies they hold at
/// every depth, that holds no body, in source order, with where it runs
/// ([`StatementRun`]), `sql` the script's text. A body nested deeper than
/// the analyzer's walk allows is not read.
pub fn for_each_statement_run<'s>(
    stmts: &'s [ast::AstStmt],
    sql: &str,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>),
) {
    walk_statement_runs(stmts, sql, &mut |stmt, run, reached| match reached {
        Reached::Statement => visit(stmt, run),
        Reached::Holder => {}
    });
}

/// What [`walk_statement_runs`] hands over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reached {
    /// A statement that holds no body.
    Statement,
    /// A statement that holds bodies, before them: what it evaluates
    /// itself (a condition, an operand) runs where it is written.
    Holder,
}

/// [`for_each_statement_run`], handing `visit` each statement holding
/// bodies too, before its bodies, where it runs.
pub(crate) fn walk_statement_runs<'s>(
    stmts: &'s [ast::AstStmt],
    sql: &str,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>, Reached),
) {
    let mut unsettled = Vec::new();
    for (holder, stmt) in stmts.iter().enumerate() {
        let holder = u32::try_from(holder).unwrap_or(u32::MAX);
        visit_statement_run(stmt, sql, holder, u32::MAX, &mut unsettled, None, visit);
    }
}

/// [`walk_statement_runs`] of `stmt`, held by the top-level statement
/// `holder`, `until` the end of the routine whose body holds it, inside
/// the `unsettled` bodies, its result the rows of `inserted_by`.
fn visit_statement_run<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
    holder: u32,
    until: u32,
    unsettled: &mut Vec<UnsettledRange>,
    inserted_by: Option<&'s ast::AstStmt>,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>, Reached),
) {
    let bodies = stmt.bodies();
    let run = StatementRun {
        holder,
        until,
        unsettled,
        inserted_by,
    };
    if bodies.is_empty() {
        visit(stmt, run, Reached::Statement);
        return;
    }
    visit(stmt, run, Reached::Holder);
    let Some(_frame) = ir::lower::enter_nested() else {
        return;
    };
    // A conditional with an `ELSE` body, written or not, runs exactly one.
    let alternative =
        |role: ast::BodyRole| matches!(role, ast::BodyRole::Branch | ast::BodyRole::Else);
    let alternatives = (bodies.iter().all(|body| alternative(body.role))
        && bodies
            .iter()
            .any(|body| matches!(body.role, ast::BodyRole::Else)))
    .then_some(bodies.len());
    let absent = absence_guard(stmt, sql);
    for body in &bodies {
        // A routine's body runs when the routine is called; a DO block
        // runs where it is written.
        let until = if is_routine_body(body.role) && !matches!(stmt, ast::AstStmt::DoBlock(_)) {
            until.min(stmt.span().end)
        } else {
            until
        };
        let range = match (body.stmts.first(), body.stmts.last()) {
            (Some(first), Some(last)) => Some(first.span().start..last.span().end),
            (None, _) | (_, None) => None,
        };
        let held = match (unsettled_body(body.role), range) {
            (Some(false), Some(range)) => {
                unsettled.push(UnsettledRange {
                    range,
                    owner: stmt.span(),
                    alternatives,
                    absent: absent
                        .clone()
                        .filter(|_| matches!(body.role, ast::BodyRole::Branch)),
                });
                true
            }
            (Some(_) | None, _) => false,
        };
        let inserted_by = match body.role {
            ast::BodyRole::InsertExec => Some(stmt),
            ast::BodyRole::Query
            | ast::BodyRole::Routine
            | ast::BodyRole::Declarations
            | ast::BodyRole::Block
            | ast::BodyRole::Pipe
            | ast::BodyRole::Branch
            | ast::BodyRole::Else
            | ast::BodyRole::Loop
            | ast::BodyRole::LoopQuery
            | ast::BodyRole::Catch
            | ast::BodyRole::ExceptionHandler
            | ast::BodyRole::HandlerAction => None,
        };
        for inner in body.stmts {
            visit_statement_run(inner, sql, holder, until, unsettled, inserted_by, visit);
        }
        if held {
            unsettled.pop();
        }
    }
}

/// The table the first branch of `stmt` runs only where it is absent, its
/// parts as written, each normalized: a T-SQL `IF OBJECT_ID('t'[, type]) IS
/// NULL`, or an `IF NOT EXISTS (SELECT … FROM sys.tables | sys.objects |
/// INFORMATION_SCHEMA.TABLES WHERE …)` naming the table by its name, and
/// its schema where one is written, or by `object_id = OBJECT_ID('t')`.
/// `None` for any other statement.
pub fn absence_guard(stmt: &ast::AstStmt, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstStmt::MssqlIf(branch) = stmt else {
        return None;
    };
    absent_table(&branch.condition, sql)
}

/// The table `condition` holds only where it is absent ([`absence_guard`]).
fn absent_table(condition: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    if let ast::AstExpr::Parenthesized { expr, .. } = condition {
        return absent_table(expr, sql);
    }
    if let ast::AstExpr::IsNull {
        expr,
        not_span: None,
        ..
    } = condition
    {
        return object_id_of(expr, sql);
    }
    if let ast::AstExpr::ExistsSubquery {
        subquery,
        negated: true,
        ..
    } = condition
    {
        return listed_table(subquery, sql);
    }
    None
}

/// The table `expr`, an `OBJECT_ID('t'[, type])`, names.
fn object_id_of(expr: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstExpr::FunctionCall {
        func_name, args, ..
    } = expr
    else {
        return None;
    };
    let function = ir::utils::slice_span(sql, func_name.span)?;
    if !crate::dialect::normalize_identifier_as(function, crate::dialect::NameKind::Routine)
        .eq_ignore_ascii_case("object_id")
    {
        return None;
    }
    let ast::AstFunctionArg::Positional(name) = &**args.first()? else {
        return None;
    };
    table_written_in(name, sql)
}

/// The table the string literal `expr` writes the name of, its empty
/// parts not written (`tempdb..#t`).
fn table_written_in(expr: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstExpr::Literal {
        literal: ast::AstLiteral::String { span },
        ..
    } = expr
    else {
        return None;
    };
    let text = ir::span_extract::string_literal_value(ir::utils::slice_span(sql, *span)?)?;
    let parts = ir::lower::split_dotted_name(&text);
    let (name, qualifiers) = parts.split_last()?;
    let mut qualifiers = qualifiers
        .iter()
        .rev()
        .map(|part| Some(part.as_str()).filter(|part| !part.is_empty()));
    let schema = qualifiers.next().flatten();
    let database = qualifiers.next().flatten();
    Some(facts::reasoning::TableIdentity::from_components(
        database, schema, name,
    ))
}

/// The table `query`, a query of one catalog view of tables (`sys.tables`,
/// `sys.objects`, `INFORMATION_SCHEMA.TABLES`), lists where its filter
/// names it: by the view's name column and schema column equal to string
/// literals, or by `object_id = OBJECT_ID('t')`.
fn listed_table(query: &ast::AstStmt, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstStmt::Select(select) = query else {
        return None;
    };
    let [from] = select.from.as_slice() else {
        return None;
    };
    let view = ir::lower_ddl::target_from_name(from.as_table_ref()?.source.named()?, sql)?;
    let is = |part: Option<&str>, name: &str| {
        part.is_some_and(|part| {
            IdentKey::new_as(part, crate::dialect::NameKind::Relation)
                == IdentKey::new_as(name, crate::dialect::NameKind::Relation)
        })
    };
    let (name_column, schema_column) = if is(view.schema.as_deref(), "sys")
        && (is(Some(&view.name), "tables") || is(Some(&view.name), "objects"))
    {
        ("name", None)
    } else if is(view.schema.as_deref(), "information_schema") && is(Some(&view.name), "tables") {
        ("table_name", Some("table_schema"))
    } else {
        return None;
    };
    let condition = &select.where_clause.as_ref()?.expr;
    let conjuncts: Vec<&ast::AstExpr> = if let ast::AstExpr::LogicalChain {
        operator: ast::LogicalChainOperator::And,
        operands,
        ..
    } = condition
    {
        operands.iter().map(|operand| &**operand).collect()
    } else if let ast::AstExpr::BinaryOp {
        operator: ast::BinaryOperator::And,
        left,
        right,
        ..
    } = condition
    {
        vec![&**left, &**right]
    } else {
        vec![condition]
    };
    let mut name = None;
    let mut schema = None;
    for conjunct in conjuncts {
        let ast::AstExpr::BinaryOp {
            operator: ast::BinaryOperator::Equal,
            left,
            right,
            ..
        } = conjunct
        else {
            continue;
        };
        let ast::AstExpr::Ident { column_ref, .. } = &**left else {
            continue;
        };
        let column = ir::utils::slice_span(sql, column_ref.name.span)?;
        if is(Some(column), "object_id") {
            if let Some(table) = object_id_of(right, sql) {
                return Some(table);
            }
        } else if is(Some(column), name_column) {
            name = table_written_in(right, sql).map(|table| table.name);
        } else if schema_column.is_some_and(|schema_column| is(Some(column), schema_column)) {
            schema = table_written_in(right, sql).map(|table| table.name);
        }
    }
    Some(facts::reasoning::TableIdentity {
        database: None,
        schema,
        name: name?,
    })
}

/// Whether a body in this role may not run, or may run again, where it is
/// written: `Some(true)` for a routine's body, `Some(false)` for a branch,
/// a loop or a handler, `None` for a body that runs once in place.
fn unsettled_body(role: ast::BodyRole) -> Option<bool> {
    match role {
        ast::BodyRole::Routine => Some(true),
        ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction => Some(false),
        ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::Query
        | ast::BodyRole::InsertExec => None,
    }
}

/// Whether a body in this role is the body of a routine: its variables are
/// its own ([`VariableScope`]).
pub(crate) fn is_routine_body(role: ast::BodyRole) -> bool {
    match role {
        ast::BodyRole::Routine => true,
        ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction
        | ast::BodyRole::Query
        | ast::BodyRole::InsertExec => false,
    }
}

/// [`flatten_stmts_for_rules`] of `stmt`, less the statements of a
/// routine's body that runs where the routine is called rather than where
/// it is written ([`is_routine_body`], [`routine_context`]): the statements
/// that run where `stmt` runs.
pub(crate) fn statements_run_in_place<'a>(stmt: &'a ast::AstStmt, out: &mut Vec<&'a ast::AstStmt>) {
    let mut tree = Vec::new();
    flatten_statement_tree(stmt, None, &mut tree);
    let mut in_place: Vec<bool> = Vec::with_capacity(tree.len());
    for (held, parent) in &tree {
        let here = match parent.and_then(|parent| Some((tree.get(parent)?.0, parent))) {
            None => parent.is_none(),
            Some((holder, parent)) => {
                let defined = match routine_context(holder) {
                    driver::ContextKind::Definition => holder.bodies().iter().any(|body| {
                        is_routine_body(body.role)
                            && body
                                .stmts
                                .iter()
                                .any(|body_stmt| std::ptr::eq(body_stmt, *held))
                    }),
                    driver::ContextKind::Anonymous
                    | driver::ContextKind::Call
                    | driver::ContextKind::Trigger
                    | driver::ContextKind::Rule
                    | driver::ContextKind::Dynamic
                    | driver::ContextKind::Prepared => false,
                };
                in_place.get(parent).copied().unwrap_or(false) && !defined
            }
        };
        in_place.push(here);
        if here {
            out.push(held);
        }
    }
}

/// The context the routine body of `stmt` opens where it is written: a
/// `DO` block runs there, any other routine's body is its definition.
pub(crate) fn routine_context(stmt: &ast::AstStmt) -> driver::ContextKind {
    use ast::BodyHolder as Held;
    match stmt.body_holder() {
        Some(Held::DoBlock) => driver::ContextKind::Anonymous,
        Some(
            Held::Procedure { .. }
            | Held::Function { .. }
            | Held::Trigger { .. }
            | Held::Event { .. }
            | Held::Task { .. }
            | Held::Pipe { .. }
            | Held::Rule { .. }
            | Held::Block
            | Held::Handler
            | Held::If
            | Held::Case
            | Held::While
            | Held::For
            | Held::Loop
            | Held::Repeat
            | Held::TryCatch
            | Held::PipeChain
            | Held::Flow
            | Held::AlteredTask
            | Held::Alert
            | Held::StatementQuery
            | Held::InsertExec,
        )
        | None => driver::ContextKind::Definition,
    }
}

/// Whether a body of `kind` runs as a routine: a procedure's, a
/// function's or a trigger's.
pub(crate) fn runs_as_routine(kind: &facts::EnclosingKind) -> bool {
    match kind {
        facts::EnclosingKind::Procedure { .. }
        | facts::EnclosingKind::Function { .. }
        | facts::EnclosingKind::Trigger { .. } => true,
        facts::EnclosingKind::Event { .. }
        | facts::EnclosingKind::Task { .. }
        | facts::EnclosingKind::Pipe { .. }
        | facts::EnclosingKind::Rule { .. }
        | facts::EnclosingKind::Block
        | facts::EnclosingKind::Handler
        | facts::EnclosingKind::ControlFlow { .. } => false,
    }
}

/// The body `stmt` holds statements in, as a statement held there names
/// it; `None` for a statement that holds no body, a `DO` (whose body is a
/// block) and an `INSERT … EXEC` (whose `EXEC` is part of the insert).
pub(crate) fn holding_body(stmt: &ast::AstStmt, sql: &str) -> Option<facts::EnclosingKind> {
    use ast::BodyHolder as Held;
    use facts::{ControlFlowKind as Flow, EnclosingKind as Body};
    // Each name as an object of its kind's is compared
    // (`facts::ObjectKind::name_kind`): its qualifiers as a database's or
    // schema's, its own name as its kind's.
    let written = |span: lexer::token::Span| ir::utils::slice_span(sql, span).unwrap_or("").trim();
    let name = |span: lexer::token::Span, kind: facts::ObjectKind| {
        facts::IdentName::qualified_written(written(span), span, kind.name_kind())
    };
    let routine = |span: lexer::token::Span| facts::IdentName::routine_written(written(span), span);
    let flow = |flow_kind: Flow| Some(Body::ControlFlow { flow_kind });
    match stmt.body_holder()? {
        Held::Procedure { name_span } => Some(Body::Procedure {
            name: routine(name_span),
        }),
        Held::Function { name_span } => Some(Body::Function {
            name: routine(name_span),
        }),
        Held::Trigger { name_span } => Some(Body::Trigger {
            name: name(name_span, facts::ObjectKind::Trigger),
        }),
        // A MySQL event is an object of no kind of its own.
        Held::Event { name_span } => Some(Body::Event {
            name: name(name_span, facts::ObjectKind::Generic),
        }),
        Held::Task { name_span } => Some(Body::Task {
            name: name(name_span, facts::ObjectKind::Task),
        }),
        Held::Pipe { name_span } => Some(Body::Pipe {
            name: name(name_span, facts::ObjectKind::Pipe),
        }),
        Held::Rule { name_span } => Some(Body::Rule {
            name: name(name_span, facts::ObjectKind::PgRule),
        }),
        Held::Block => Some(Body::Block),
        Held::Handler => Some(Body::Handler),
        Held::If => flow(Flow::If),
        Held::Case => flow(Flow::Case),
        Held::While => flow(Flow::While),
        Held::For => flow(Flow::For),
        Held::Loop => flow(Flow::Loop),
        Held::Repeat => flow(Flow::Repeat),
        Held::TryCatch => flow(Flow::TryCatch),
        // A `DO`'s body is a block, an `INSERT … EXEC`'s `EXEC` is part of
        // the insert; the others name no enclosing body.
        Held::PipeChain
        | Held::DoBlock
        | Held::Flow
        | Held::AlteredTask
        | Held::Alert
        | Held::StatementQuery
        | Held::InsertExec => None,
    }
}
