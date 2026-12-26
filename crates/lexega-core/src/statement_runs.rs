// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where each statement of a script runs: the bodies statements hold, by role
//! and holder, those that may not run or may run again ([`UnsettledRange`]),
//! the statements that run in place, and the guards on a table's absence.

use crate::flatten::flatten_statement_tree;
use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// What kind of context a body runs in: where it is written, at a call, a
/// trigger's or a rule's write, as SQL text, as a prepared statement, or as
/// a `DO` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ContextKind {
    /// A routine's body where it is defined: its changes reach its own
    /// later statements only.
    Definition,
    /// A routine's body run by a call.
    Call,
    /// A trigger's body run by a write.
    Trigger,
    /// A rule's commands run by a write.
    Rule,
    /// SQL text a statement runs.
    Dynamic,
    /// A prepared statement run by an `EXECUTE`.
    Prepared,
    /// A `DO` block, run where it is written.
    Anonymous,
    /// A file a client includes, run where the include is written (psql
    /// `\i`, SnowSQL `!source`): its session changes and transaction go on
    /// after it.
    Included,
}

/// The statements a context runs, with the text their spans index.
#[derive(Debug)]
pub struct OwnBody {
    pub script: ast::AstScript,
    pub text: String,
}

/// The rights a body runs with. As far as Snowflake's abort setting goes,
/// both run with the caller's; only a caller's rights one may change it.
pub enum Rights {
    /// A caller's rights procedure.
    Callers,
    /// An owner's rights procedure.
    Owners,
    /// Either.
    NotKnown,
}

/// The rights the body of a context of `kind` that runs `procedure` runs
/// with, `unstated` where its header names none; a header read in part may
/// name either. Snowflake's `RESTRICTED CALLER` runs "as a caller's rights
/// procedure".
pub fn rights(
    kind: ContextKind,
    procedure: Option<&ast::AstCreateProcedureStmt>,
    unstated: dialect::UnstatedRights,
) -> Rights {
    let procedure = match (kind, procedure) {
        (ContextKind::Call, Some(procedure)) => procedure,
        (ContextKind::Call, None)
        | (
            ContextKind::Definition
            | ContextKind::Trigger
            | ContextKind::Rule
            | ContextKind::Dynamic
            | ContextKind::Prepared
            | ContextKind::Anonymous
            | ContextKind::Included,
            Some(_) | None,
        ) => return Rights::NotKnown,
    };
    match &procedure.execute_as_mode {
        Some(mode) => mode_rights(mode),
        None if !procedure.header_unread.is_empty() => Rights::NotKnown,
        None => match unstated {
            dialect::UnstatedRights::Owners => Rights::Owners,
            dialect::UnstatedRights::NotStated => Rights::NotKnown,
        },
    }
}

/// The rights `EXECUTE AS mode` gives a procedure, written in its `CREATE`
/// or an `ALTER PROCEDURE`.
pub(crate) fn mode_rights(mode: &ast::ExecuteAsMode) -> Rights {
    match mode {
        ast::ExecuteAsMode::Caller | ast::ExecuteAsMode::RestrictedCaller => Rights::Callers,
        ast::ExecuteAsMode::Owner => Rights::Owners,
        ast::ExecuteAsMode::Creator | ast::ExecuteAsMode::User { .. } => Rights::NotKnown,
    }
}

/// The rights the procedure `stmt` defines runs with where a call runs it;
/// `None` where `stmt` defines no procedure.
pub(crate) fn procedure_rights(
    stmt: &ast::AstStmt,
    dialect: &dyn dialect::Dialect,
) -> Option<Rights> {
    if let ast::AstStmt::CreateProcedure(procedure) = stmt {
        let unstated = dialect.script_flow().unstated_rights;
        return Some(rights(ContextKind::Call, Some(procedure), unstated));
    }
    None
}

/// How many times a site's contexts run in one run of its statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SiteRuns {
    /// Once.
    Once,
    /// Once or not at all: a call under a condition, `CASE`, `COALESCE`.
    MayNotRun,
    /// Any number of times: a call evaluated for each row a query reads.
    PerRow,
}

/// Where a statement [`for_each_statement_run`] hands over runs.
#[derive(Debug, Clone, Copy)]
pub struct StatementRun<'a> {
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
pub enum Reached {
    /// A statement that holds no body.
    Statement,
    /// A statement that holds bodies, before them: what it evaluates
    /// itself (a condition, an operand) runs where it is written.
    Holder,
}

/// [`for_each_statement_run`], handing `visit` each statement holding
/// bodies too, before its bodies, where it runs.
pub fn walk_statement_runs<'s>(
    stmts: &'s [ast::AstStmt],
    sql: &str,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>, Reached),
) {
    let mut unsettled = Vec::new();
    for stmt in stmts {
        visit_statement_run(stmt, sql, u32::MAX, &mut unsettled, None, visit);
    }
}

/// [`walk_statement_runs`] of `stmt`, `until` the end of the routine whose
/// body holds it, inside the `unsettled` bodies, its result the rows of
/// `inserted_by`.
fn visit_statement_run<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
    until: u32,
    unsettled: &mut Vec<UnsettledRange>,
    inserted_by: Option<&'s ast::AstStmt>,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>, Reached),
) {
    let bodies = stmt.bodies();
    let run = StatementRun {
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
            visit_statement_run(inner, sql, until, unsettled, inserted_by, visit);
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
/// its schema where one is written, or by `object_id = OBJECT_ID('t')`;
/// such a test that is one operand of an `AND` too ([`table_guards`]).
/// `None` for any other statement.
pub fn absence_guard(stmt: &ast::AstStmt, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstStmt::MssqlIf(branch) = stmt else {
        return None;
    };
    table_guards(&branch.condition, sql)
        .into_iter()
        .find(|guard| guard.holds == Presence::Absent)
        .map(|guard| guard.table)
}

/// What the catalogue a condition looks an object up in lists
/// ([`ExistenceTest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Catalogued {
    /// Any object: `OBJECT_ID`, `sys.objects`.
    Object,
    /// Tables: `sys.tables`, `INFORMATION_SCHEMA.TABLES`.
    Table,
    /// Procedures and functions: `sys.procedures`,
    /// `INFORMATION_SCHEMA.ROUTINES`.
    Routine,
    /// Triggers: `sys.triggers`.
    Trigger,
    /// The columns of a table: `sys.columns`, `INFORMATION_SCHEMA.COLUMNS`,
    /// `COL_LENGTH`.
    Column,
}

/// An object a condition tests the existence of ([`existence_test`]).
#[derive(Debug, Clone, PartialEq)]
pub struct ExistenceTest {
    /// Its parts as written, each normalized: for a column, its table.
    pub object: facts::reasoning::TableIdentity,
    pub catalogued: Catalogued,
    /// The column of `object` the condition tests, where it tests one
    /// ([`Catalogued::Column`]).
    pub column: Option<IdentKey>,
    /// Whether the condition holds where the object is absent.
    pub absent: bool,
}

/// The object `condition` tests the existence of: a T-SQL `OBJECT_ID('o'[,
/// type]) IS [NOT] NULL` or `COL_LENGTH('t', 'c') IS [NOT] NULL`, or an
/// `[NOT] EXISTS (SELECT … FROM <catalogue view> WHERE …)` naming it by its
/// name, and its schema where one is written, or by `object_id =
/// OBJECT_ID('o')`; a column by its name beside its table. `None` for any
/// other condition.
pub fn existence_test(condition: &ast::AstExpr, sql: &str) -> Option<ExistenceTest> {
    if let ast::AstExpr::Parenthesized { expr, .. } = condition {
        return existence_test(expr, sql);
    }
    if let ast::AstExpr::IsNull { expr, not_span, .. } = condition {
        let absent = not_span.is_none();
        if let Some(object) = object_id_of(expr, sql) {
            return Some(ExistenceTest {
                object,
                catalogued: Catalogued::Object,
                column: None,
                absent,
            });
        }
        let (object, column) = column_length_of(expr, sql)?;
        return Some(ExistenceTest {
            object,
            catalogued: Catalogued::Column,
            column: Some(column),
            absent,
        });
    }
    if let ast::AstExpr::ExistsSubquery {
        subquery, negated, ..
    } = condition
    {
        let (object, catalogued, column) = listed_object(subquery, sql)?;
        return Some(ExistenceTest {
            object,
            catalogued,
            column,
            absent: *negated,
        });
    }
    None
}

/// The operands of `expr` where it is an `AND`, each as written; `expr`
/// itself where it is none.
fn conjuncts(expr: &ast::AstExpr) -> Vec<&ast::AstExpr> {
    if let ast::AstExpr::LogicalChain {
        operator: ast::LogicalChainOperator::And,
        operands,
        ..
    } = expr
    {
        operands.iter().map(|operand| &**operand).collect()
    } else if let ast::AstExpr::BinaryOp {
        operator: ast::BinaryOperator::And,
        left,
        right,
        ..
    } = expr
    {
        vec![&**left, &**right]
    } else {
        vec![expr]
    }
}

/// Whether a table is there, as a condition tells ([`TableGuard`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    NotKnown,
}

/// What a condition tells of a table where it holds and where it fails.
#[derive(Debug, Clone)]
pub struct TableGuard {
    pub table: facts::reasoning::TableIdentity,
    pub holds: Presence,
    pub fails: Presence,
}

/// The tables `condition` tests the existence of ([`existence_test`]),
/// with what it tells of each where it holds and where it fails: its own
/// test on both edges; where it is an `AND`, each operand's where it holds.
/// A test of any object (`OBJECT_ID`) is one of the table of its name.
pub fn table_guards(condition: &ast::AstExpr, sql: &str) -> Vec<TableGuard> {
    let presence = |test: &ExistenceTest, holds: bool| match test.absent == holds {
        true => Presence::Absent,
        false => Presence::Present,
    };
    let of_tables = |test: &ExistenceTest| match test.catalogued {
        Catalogued::Object | Catalogued::Table => true,
        Catalogued::Routine | Catalogued::Trigger | Catalogued::Column => false,
    };
    if let Some(test) = existence_test(condition, sql).filter(of_tables) {
        return vec![TableGuard {
            holds: presence(&test, true),
            fails: presence(&test, false),
            table: test.object,
        }];
    }
    let mut held = Vec::new();
    tests_holding(condition, sql, &mut held);
    held.into_iter()
        .filter(of_tables)
        .map(|test| TableGuard {
            holds: presence(&test, true),
            fails: Presence::NotKnown,
            table: test.object,
        })
        .collect()
}

/// Each existence test that holds wherever `condition`, an `AND` of them
/// and of other operands at any depth, holds.
fn tests_holding(condition: &ast::AstExpr, sql: &str, out: &mut Vec<ExistenceTest>) {
    if let Some(test) = existence_test(condition, sql) {
        out.push(test);
        return;
    }
    match conjuncts(condition).as_slice() {
        [only] => {
            if let ast::AstExpr::Parenthesized { expr, .. } = only {
                tests_holding(expr, sql, out);
            }
        }
        operands => {
            for operand in operands {
                tests_holding(operand, sql, out);
            }
        }
    }
}

/// The table `expr`, an `OBJECT_ID('t'[, type])`, names.
fn object_id_of(expr: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let name = positional(called(expr, sql, "object_id")?.first()?)?;
    table_written_in(name, sql)
}

/// The table and the column `expr`, a `COL_LENGTH('t', 'c')`, names.
fn column_length_of(
    expr: &ast::AstExpr,
    sql: &str,
) -> Option<(facts::reasoning::TableIdentity, IdentKey)> {
    let [table, column] = called(expr, sql, "col_length")? else {
        return None;
    };
    Some((
        table_written_in(positional(table)?, sql)?,
        column_written_in(positional(column)?, sql)?,
    ))
}

/// The arguments of `expr`, a call of the function `function`.
fn called<'e>(
    expr: &'e ast::AstExpr,
    sql: &str,
    function: &str,
) -> Option<&'e [Box<ast::AstFunctionArg>]> {
    let ast::AstExpr::FunctionCall {
        func_name, args, ..
    } = expr
    else {
        return None;
    };
    let called = ir::utils::slice_span(sql, func_name.span)?;
    crate::dialect::normalize_identifier_as(called, crate::dialect::NameKind::Routine)
        .eq_ignore_ascii_case(function)
        .then_some(args.as_slice())
}

/// The expression `arg` passes, where it is passed by position.
fn positional(arg: &ast::AstFunctionArg) -> Option<&ast::AstExpr> {
    let ast::AstFunctionArg::Positional(expr) = arg else {
        return None;
    };
    Some(expr)
}

/// The text of the string literal `expr`.
fn string_written_in(expr: &ast::AstExpr, sql: &str) -> Option<String> {
    let ast::AstExpr::Literal {
        literal: ast::AstLiteral::String { span },
        ..
    } = expr
    else {
        return None;
    };
    ir::span_extract::string_literal_value(ir::utils::slice_span(sql, *span)?)
}

/// The column the string literal `expr` writes the name of.
fn column_written_in(expr: &ast::AstExpr, sql: &str) -> Option<IdentKey> {
    let text = string_written_in(expr, sql)?;
    Some(IdentKey::new_as(&text, crate::dialect::NameKind::Column))
}

/// The table the string literal `expr` writes the name of, its empty
/// parts not written (`tempdb..#t`).
fn table_written_in(expr: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let text = string_written_in(expr, sql)?;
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

/// The object `query`, a query of one catalogue view ([`Catalogued`]),
/// lists where its filter names it: by the view's name column and schema
/// column equal to string literals, or by `object_id = OBJECT_ID('o')`;
/// with what the view lists, and for a view of columns, the column its
/// column-name column equals.
fn listed_object(
    query: &ast::AstStmt,
    sql: &str,
) -> Option<(
    facts::reasoning::TableIdentity,
    Catalogued,
    Option<IdentKey>,
)> {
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
    let sys = is(view.schema.as_deref(), "sys");
    let standard = is(view.schema.as_deref(), "information_schema");
    let named = |name: &str| is(Some(&view.name), name);
    // The view's columns that name the object, its schema and, of a view of
    // columns, the column.
    let (name_column, schema_column, column_column, catalogued) = if sys && named("objects") {
        (Some("name"), None, None, Catalogued::Object)
    } else if sys && named("tables") {
        (Some("name"), None, None, Catalogued::Table)
    } else if sys && named("procedures") {
        (Some("name"), None, None, Catalogued::Routine)
    } else if sys && named("triggers") {
        (Some("name"), None, None, Catalogued::Trigger)
    } else if sys && named("columns") {
        (None, None, Some("name"), Catalogued::Column)
    } else if standard && named("tables") {
        (
            Some("table_name"),
            Some("table_schema"),
            None,
            Catalogued::Table,
        )
    } else if standard && named("routines") {
        (
            Some("routine_name"),
            Some("routine_schema"),
            None,
            Catalogued::Routine,
        )
    } else if standard && named("columns") {
        (
            Some("table_name"),
            Some("table_schema"),
            Some("column_name"),
            Catalogued::Column,
        )
    } else {
        return None;
    };
    let conjuncts = conjuncts(&select.where_clause.as_ref()?.expr);
    let mut object = None;
    let mut name = None;
    let mut schema = None;
    let mut column = None;
    let is_column =
        |written: &str, named: Option<&str>| named.is_some_and(|named| is(Some(written), named));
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
        let written = ir::utils::slice_span(sql, column_ref.name.span)?;
        if is(Some(written), "object_id") {
            if object.is_none() {
                object = object_id_of(right, sql);
            }
        } else if is_column(written, name_column) {
            name = table_written_in(right, sql).map(|table| table.name);
        } else if is_column(written, schema_column) {
            schema = table_written_in(right, sql).map(|table| table.name);
        } else if is_column(written, column_column) {
            column = column_written_in(right, sql);
        }
    }
    let object = match object {
        Some(object) => object,
        None => facts::reasoning::TableIdentity {
            database: None,
            schema,
            name: name?,
        },
    };
    match catalogued {
        Catalogued::Column => Some((object, catalogued, Some(column?))),
        Catalogued::Object | Catalogued::Table | Catalogued::Routine | Catalogued::Trigger => {
            Some((object, catalogued, None))
        }
    }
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
/// its own ([`VariableScope`](crate::context_fold::variables::VariableScope)).
pub fn is_routine_body(role: ast::BodyRole) -> bool {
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

/// [`flatten_stmts_for_rules`](crate::flatten_stmts_for_rules) of `stmt`, less the statements of a
/// routine's body that runs where the routine is called rather than where
/// it is written ([`is_routine_body`], [`routine_context`]): the statements
/// that run where `stmt` runs.
pub fn statements_run_in_place<'a>(stmt: &'a ast::AstStmt, out: &mut Vec<&'a ast::AstStmt>) {
    let mut tree = Vec::new();
    flatten_statement_tree(stmt, None, &mut tree);
    let mut in_place: Vec<bool> = Vec::with_capacity(tree.len());
    for (held, parent) in &tree {
        let here = match parent.and_then(|parent| Some((tree.get(parent)?.0, parent))) {
            None => parent.is_none(),
            Some((holder, parent)) => {
                let defined = match routine_context(holder) {
                    ContextKind::Definition => holder.bodies().iter().any(|body| {
                        is_routine_body(body.role)
                            && body
                                .stmts
                                .iter()
                                .any(|body_stmt| std::ptr::eq(body_stmt, *held))
                    }),
                    ContextKind::Anonymous
                    | ContextKind::Call
                    | ContextKind::Trigger
                    | ContextKind::Rule
                    | ContextKind::Dynamic
                    | ContextKind::Prepared
                    | ContextKind::Included => false,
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
pub(crate) fn routine_context(stmt: &ast::AstStmt) -> ContextKind {
    use ast::BodyHolder as Held;
    match stmt.body_holder() {
        Some(Held::DoBlock) => ContextKind::Anonymous,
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
        | None => ContextKind::Definition,
    }
}

/// Whether a body of `kind` runs as a routine: a procedure's, a
/// function's or a trigger's.
pub fn runs_as_routine(kind: &facts::EnclosingKind) -> bool {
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
pub fn holding_body(stmt: &ast::AstStmt, sql: &str) -> Option<facts::EnclosingKind> {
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
