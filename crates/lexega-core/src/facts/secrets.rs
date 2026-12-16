// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The values of a text with evidence that they are secrets, and the one
//! component every report asks what to mask ([`Secrets`]). A report prints
//! what it quotes as written; a value with evidence that it is a secret is
//! masked wherever it appears; nothing else is masked. A name is never a
//! secret.
//!
//! The evidence: a credential slot the parser records; a value written
//! into, compared with or passed as a column, setting, parameter, variable
//! or document key named for a secret, or as a routine's credential; a
//! credential's shape inside a string (a URL's or a connection string's
//! password), which the parser records; a value the run reads through
//! `--var-env` where the text uses it as a value.
//!
//! Which column a value goes to is decided through the columns of the
//! statement's plans, never by a name alone: a column of a source named for
//! a secret; a computed column whose expression reads one; a column a CTE
//! or a derived table lists, paired with a body column that reads one; a
//! set operation's or a merged column, one of whose inputs reads one; a
//! column under another name the run gives it (a rename, a view's column).

use std::collections::{BTreeMap, BTreeSet};

use lexega_syntax::secrets::{is_secret_name, is_secret_only_as_key, string_literal_content};

use crate::ast::{AstExpr, AstMysqlSetKind, AstStmt};
use crate::catalog::Resolution;
use crate::catalog::{CatalogIndex, RelationsAt};
use crate::context::node_metadata::IdentKey;
use crate::context::node_metadata::TableRef;
use crate::dialect::{normalize_identifier_as, Dialect, NameKind};
use crate::dialect::{ArgumentUse, WrittenArgument, WrittenValue};
use crate::ir::catalog::{ArgumentRoles, FunctionCatalog};
use crate::ir::column::{BindingTable, ColumnId, ColumnOrigin};
use crate::ir::lower::{lower_values_outside_query, AroundStatement};
use crate::ir::pairing::PairingSteps;
use crate::ir::plan::{
    AggregateCall, AssignedValue, Assignment, ConflictAction, GroupKey, GroupingSpec, InsertSource,
    MergeAction, MultiInsertTarget, ProjectItem, RelPlan, ResolvedFunc,
};
use crate::ir::scalar::{BinOpKind, ComparisonOp, FieldStep, Lit, QuantifiedRhs, ScalarExpr};
use crate::ir::visitor::{
    walk_rel_plan, walk_scalar_expr, walk_scalar_expr_standalone, RelPlanVisitor, ScalarExprVisitor,
};
use crate::ir::SessionContext;
use crate::lexer::token::Span;

/// The table columns each column of `query`, by position, is made of: a
/// column it copies, one its expression, aggregate or row reads, the body
/// column a CTE or a derived table pairs it with, an `UNPIVOT`'s source
/// columns, and a set operation's or a merge's inputs, followed to the
/// columns of the tables it scans,
/// each by its table and name. `None` where `query`'s columns are not all
/// known by position, or a column reads one no table it scans is known to
/// hold.
pub(crate) fn column_sources(
    query: &RelPlan,
    bindings: &BindingTable,
) -> Option<Vec<Vec<(TableRef, String)>>> {
    let positions = query.positional_columns();
    if !positions.places_every_column() {
        return None;
    }
    let mut gathered = Gathered::default();
    gathered.roots.push(query);
    gathered.visit_rel_plan(query);
    let steps = PairingSteps::of(query);
    let mut unattributed = false;
    let sources = positions
        .known
        .iter()
        .map(|column| {
            let mut found = Vec::new();
            let mut seen = BTreeSet::new();
            let mut pending = vec![*column];
            while let Some(column) = pending.pop() {
                if !seen.insert(column) {
                    continue;
                }
                let exprs: Vec<&ScalarExpr> = match gathered.definitions.get(&column) {
                    Some(Definition::Expr(expr)) => vec![expr],
                    Some(Definition::Call(args, named)) => args
                        .iter()
                        .chain(named.iter().map(|(_, expr)| expr))
                        .collect(),
                    Some(Definition::Row { rows, at }) => row_values(rows, *at),
                    None => Vec::new(),
                };
                for expr in exprs {
                    pending.extend(columns_read(expr));
                }
                pending.extend(gathered.unpivoted.get(&column).into_iter().flatten());
                pending.extend(steps.body_column(column));
                match bindings.get(column).map(|binding| &binding.origin) {
                    Some(ColumnOrigin::Table {
                        table_node,
                        column: written,
                        ..
                    }) => {
                        let table = gathered
                            .scanned
                            .get(&column)
                            .or_else(|| gathered.nodes.get(table_node));
                        if let Some(table) = table {
                            found.push(((*table).clone(), written.text().into_owned()));
                        }
                    }
                    Some(ColumnOrigin::SetOp { inputs }) => pending.extend(inputs),
                    Some(ColumnOrigin::Merged { value, .. }) => pending.extend(value.sides()),
                    Some(ColumnOrigin::OuterRef { outer_column, .. }) => {
                        pending.push(*outer_column)
                    }
                    Some(ColumnOrigin::Unattributed { .. }) => unattributed = true,
                    Some(ColumnOrigin::Computed { .. } | ColumnOrigin::RecursiveRef { .. })
                    | None => {}
                }
            }
            found
        })
        .collect();
    (!unattributed).then_some(sources)
}

/// Each table `query` scans, once, and whether it gives values of them
/// names of its own other than a select list's (an `UNPIVOT`'s value
/// columns).
pub(crate) fn tables_scanned(query: &RelPlan) -> (Vec<TableRef>, bool) {
    let mut gathered = Gathered::default();
    gathered.roots.push(query);
    gathered.visit_rel_plan(query);
    let mut tables: Vec<TableRef> = Vec::new();
    for table in gathered.nodes.into_values() {
        if !tables.contains(table) {
            tables.push(table.clone());
        }
    }
    (tables, !gathered.unpivoted.is_empty())
}

/// The columns `expr` reads outside a subquery, a scalar subquery's column
/// included.
fn columns_read(expr: &ScalarExpr) -> Vec<ColumnId> {
    struct Read(Vec<ColumnId>);
    impl<'e> ScalarExprVisitor<'e> for Read {
        fn visit_scalar_expr(&mut self, expr: &'e ScalarExpr) {
            match expr {
                ScalarExpr::Column { column, .. }
                | ScalarExpr::OuterRef { column, .. }
                | ScalarExpr::PatternVarRef { column, .. } => self.0.push(*column),
                ScalarExpr::ScalarSubquery { subquery, .. } => {
                    self.0.extend(subquery.positional_columns().at(0).column());
                    return;
                }
                ScalarExpr::Lit { .. }
                | ScalarExpr::BinOp { .. }
                | ScalarExpr::LogicalChain { .. }
                | ScalarExpr::OperatorChain { .. }
                | ScalarExpr::UnaryOp { .. }
                | ScalarExpr::FuncCall { .. }
                | ScalarExpr::Row { .. }
                | ScalarExpr::Case { .. }
                | ScalarExpr::Cast { .. }
                | ScalarExpr::InList { .. }
                | ScalarExpr::Between { .. }
                | ScalarExpr::Like { .. }
                | ScalarExpr::Exists { .. }
                | ScalarExpr::QuantifiedCmp { .. }
                | ScalarExpr::RowCmp { .. }
                | ScalarExpr::WindowFn { .. }
                | ScalarExpr::FieldAccess { .. }
                | ScalarExpr::Lambda { .. }
                | ScalarExpr::Opaque { .. } => {}
            }
            walk_scalar_expr_standalone(self, expr);
        }
    }
    let mut read = Read(Vec::new());
    read.visit_scalar_expr(expr);
    read.0
}

/// What a statement's text is read with: the text, its dialect, the
/// function catalog in force at the statement, the names the run gives each
/// column, and how a name the statement writes resolves to a table.
#[derive(Clone, Copy)]
pub(crate) struct Reading<'a> {
    pub(crate) source: &'a str,
    pub(crate) dialect: &'a dyn Dialect,
    pub(crate) functions: &'a FunctionCatalog,
    /// The names the script's statements give each column.
    pub(crate) names: &'a ColumnNames,
    /// How a name the statement writes is resolved to a table.
    pub(crate) places: Places<'a>,
}

/// Where the tables a statement names resolve: as the relations the
/// statements before it make and the catalog place a name under the
/// session the run states ([`RelationsAt::resolved`]); a schema the run
/// does not state is none, so the name meets a table of any schema.
#[derive(Clone, Copy)]
pub(crate) struct Places<'a> {
    pub(crate) relations: RelationsAt<'a>,
    pub(crate) catalog: Option<&'a CatalogIndex>,
    /// The session in force, the dialect's own path included.
    pub(crate) session: &'a SessionContext,
    /// The session as the run states it.
    pub(crate) stated: &'a SessionContext,
    /// The columns, in order, of each table variable declared where the
    /// statement is read, by its name.
    pub(crate) declared: &'a [(IdentKey, Vec<String>)],
}

impl Places<'_> {
    /// The tables `table` may name under the session the run states.
    fn resolved(&self, table: &TableRef) -> Resolution {
        self.relations.resolution(self.catalog, table, self.stated)
    }

    /// The names of the columns of `table`, in order, where every one is
    /// known in its order: from the statement that made it, or a catalog
    /// that lists every column and records their order.
    fn columns(&self, table: &TableRef) -> Option<Vec<&str>> {
        // A table variable's are its declaration's.
        if table.db.is_none() && table.schema.is_none() {
            let name = IdentKey::new_as(&table.name, crate::dialect::NameKind::Relation);
            if let Some((_, columns)) = self.declared.iter().find(|(held, _)| *held == name) {
                return Some(columns.iter().map(String::as_str).collect());
            }
        }
        let held = self
            .relations
            .catalogued_table(self.catalog, table, self.session)?;
        let every = !held.columns.is_empty()
            && held.columns_in_order
            && self.relations.lists_every_column(held)
            && self
                .catalog
                .is_none_or(|catalog| catalog.listed_columns(held).is_some());
        every.then(|| {
            held.columns
                .iter()
                .map(|column| column.name.name.as_str())
                .collect()
        })
    }
}

/// A table a run's statements name, by its name and the schema and
/// database the name resolves to. Each part is read as the dialect reads a
/// relation's name, its quotes stripped and a quoted path read as its parts
/// ([`crate::dialect::normalize_relation_name`]), and compared without
/// case: whether two spellings name one table rests on settings the run
/// does not state (MySQL's `lower_case_table_names`, a case-insensitive
/// BigQuery dataset), so two that may are taken to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NamedTable {
    database: Option<IdentKey>,
    schema: Schemas,
    name: IdentKey,
}

/// The schemas a named table may be in ([`Resolution`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Schemas {
    /// Any schema.
    Any,
    /// One of these.
    Among(BTreeSet<IdentKey>),
}

impl NamedTable {
    fn of(table: &TableRef) -> Self {
        // The parts one written part names, the last first.
        let parts = |written: &str| -> Vec<IdentKey> {
            crate::dialect::normalize_relation_name(&[written])
                .into_iter()
                .rev()
                .map(|part| IdentKey::from_normalized(part.to_lowercase()))
                .collect()
        };
        // A quoted path written as the name names the parts the reference
        // leaves out.
        let mut path = parts(&table.name).into_iter();
        let name = path
            .next()
            .unwrap_or_else(|| IdentKey::from_normalized(String::new()));
        let mut part = |written: &Option<String>| match written {
            Some(written) => parts(written).into_iter().next(),
            None => path.next(),
        };
        let schema = match part(&table.schema) {
            Some(schema) => Schemas::Among(BTreeSet::from([schema])),
            None => Schemas::Any,
        };
        let database = part(&table.db);
        Self {
            database,
            schema,
            name,
        }
    }

    /// The table, or the tables, `resolution` gives a name: any schema's
    /// where it may be any, each of a set's.
    fn resolved(resolution: &Resolution) -> Self {
        match resolution {
            Resolution::One(table) => Self::of(table),
            Resolution::Any(table) => Self {
                schema: Schemas::Any,
                ..Self::of(table)
            },
            Resolution::Among(tables) => {
                let mut each = tables.iter().map(Self::of);
                let Some(mut joined) = each.next() else {
                    return Self::of(&TableRef::new(String::new()));
                };
                for table in each {
                    joined.schema = match (joined.schema, table.schema) {
                        (Schemas::Among(mut a), Schemas::Among(b)) => {
                            a.extend(b);
                            Schemas::Among(a)
                        }
                        (Schemas::Any, _) | (_, Schemas::Any) => Schemas::Any,
                    };
                    if joined.database != table.database {
                        joined.database = None;
                    }
                }
                joined
            }
        }
    }

    /// Whether `self` and `other` may name the same table: the same name,
    /// a schema both may be in, and the same database where both resolve
    /// to one.
    fn meets(&self, other: &NamedTable) -> bool {
        let database = match (&self.database, &other.database) {
            (Some(a), Some(b)) => a == b,
            (Some(_), None) | (None, Some(_)) | (None, None) => true,
        };
        let schema = match (&self.schema, &other.schema) {
            (Schemas::Among(a), Schemas::Among(b)) => !a.is_disjoint(b),
            (Schemas::Any, _) | (_, Schemas::Any) => true,
        };
        self.name == other.name && schema && database
    }
}

/// `name`, a column's name as written, as named columns are compared: its
/// quotes stripped and without case ([`NamedTable`]).
fn column_key(name: &str) -> IdentKey {
    IdentKey::from_normalized(normalize_identifier_as(name, NameKind::Column).to_lowercase())
}

/// A column of a named table ([`NamedTable`], [`column_key`]).
type NamedColumn = (NamedTable, IdentKey);

/// The names a run's statements give a column beyond its own: a rename, a
/// synonym, a view's column and the column of the table it shows. A value
/// written into or compared with a column under one name goes to it under
/// each.
#[derive(Debug, Default, Clone)]
pub(crate) struct ColumnNames {
    /// Two names of one table whose columns keep their names: a rename, a
    /// synonym.
    same_tables: Vec<(NamedTable, NamedTable)>,
    /// Two names of one column, or a column and one it reads: a rename, a
    /// view's column and the column of the table it shows.
    same_columns: Vec<(NamedColumn, NamedColumn)>,
    /// The columns whose values a statement of the run reads back and runs
    /// as SQL text: a value stored there is SQL text the run runs.
    run: Vec<NamedColumn>,
}

impl ColumnNames {
    /// No name given.
    pub(crate) const NONE: ColumnNames = ColumnNames {
        same_tables: Vec::new(),
        same_columns: Vec::new(),
        run: Vec::new(),
    };

    /// Record every name `other` records.
    pub(crate) fn merge(&mut self, other: &ColumnNames) {
        self.same_tables.extend(other.same_tables.iter().cloned());
        self.same_columns.extend(other.same_columns.iter().cloned());
        self.run.extend(other.run.iter().cloned());
    }

    /// Record that a statement of the run reads the values of the column
    /// `column` of `table` back and runs them as SQL text.
    pub(crate) fn run_column(&mut self, table: &Resolution, column: &str) {
        let named = (NamedTable::resolved(table), column_key(column));
        if !self.run.contains(&named) {
            self.run.push(named);
        }
    }

    /// Whether the run runs the values of the column `column` of `table`
    /// as SQL text, under any name the run gives it.
    fn runs(&self, table: &Resolution, column: &str) -> bool {
        !self.run.is_empty()
            && self.names_of(table, column).iter().any(|(table, column)| {
                self.run
                    .iter()
                    .any(|(run, name)| name == column && run.meets(table))
            })
    }

    /// Record that `a` and `b`, each as its name resolves, name one table.
    pub(crate) fn same_table(&mut self, a: &Resolution, b: &Resolution) {
        self.same_tables
            .push((NamedTable::resolved(a), NamedTable::resolved(b)));
    }

    /// Record that the column `a_column` of `a` is the column `b_column` of
    /// `b`, or reads it.
    pub(crate) fn same_column(
        &mut self,
        a: &Resolution,
        a_column: &str,
        b: &Resolution,
        b_column: &str,
    ) {
        self.same_columns.push((
            (NamedTable::resolved(a), column_key(a_column)),
            (NamedTable::resolved(b), column_key(b_column)),
        ));
    }

    /// The column `column` of `table`, and every column the run names it
    /// by: through each table and column it is recorded the same as.
    fn names_of(&self, table: &Resolution, column: &str) -> Vec<NamedColumn> {
        let mut seen: Vec<NamedColumn> = Vec::new();
        let mut pending = vec![(NamedTable::resolved(table), column_key(column))];
        while let Some((table, column)) = pending.pop() {
            if seen.contains(&(table.clone(), column.clone())) {
                continue;
            }
            for (a, b) in &self.same_tables {
                for (from, to) in [(a, b), (b, a)] {
                    if from.meets(&table) {
                        pending.push((to.clone(), column.clone()));
                    }
                }
            }
            for (a, b) in &self.same_columns {
                for (from, to) in [(a, b), (b, a)] {
                    if from.1 == column && from.0.meets(&table) {
                        pending.push(to.clone());
                    }
                }
            }
            seen.push((table, column));
        }
        seen
    }

    /// The names, other than `column`, the run gives the column `column`
    /// of `table`.
    fn other_names(&self, table: &Resolution, column: &str) -> Vec<IdentKey> {
        let own = column_key(column);
        self.names_of(table, column)
            .into_iter()
            .map(|(_, name)| name)
            .filter(|name| *name != own)
            .collect()
    }
}

/// What a statement's walk finds ([`Evidence`]).
#[derive(Debug, Default)]
pub(crate) struct Found {
    /// Each literal with evidence that it is a secret's value: a string's
    /// content, a typed literal's string's, a number's whole text.
    pub(crate) secrets: Vec<Span>,
    /// Each variable or placeholder written where a secret's value goes:
    /// the value it holds, or is bound to, is the secret.
    pub(crate) references: Vec<Span>,
    /// Each string literal stored into a column whose values the run runs
    /// as SQL text ([`ColumnNames::run_column`]): its text is SQL the run
    /// runs.
    pub(crate) run_texts: Vec<Span>,
}

impl Found {
    /// Add what `other` found.
    pub(crate) fn extend(&mut self, other: Found) {
        self.secrets.extend(other.secrets);
        self.references.extend(other.references);
        self.run_texts.extend(other.run_texts);
    }
}

/// What the walk of `plans` and `bodies`, one statement's plans and a
/// policy's body expressions lowered with `bindings`, finds ([`Found`]).
pub(crate) fn plan_secrets(
    plans: &[&RelPlan],
    bodies: &[&ScalarExpr],
    bindings: &BindingTable,
    reading: Reading<'_>,
) -> Found {
    let mut gathered = Gathered::default();
    for plan in plans {
        gathered.roots.push(plan);
        gathered.visit_rel_plan(plan);
    }
    for body in bodies {
        gathered.visit_scalar_expr(body);
    }
    let classifier = Classifier::new(gathered, bindings, reading);
    let mut evidence = Evidence::new(&classifier);
    for plan in plans {
        evidence.visit_rel_plan(plan);
    }
    for body in bodies {
        evidence.visit_scalar_expr(body);
    }
    evidence.finish()
}

/// [`plan_secrets`] of the values and conditions `stmt`, a scripting
/// statement, holds outside any query: each value lowered in a scope with
/// no source, a name the scopes `around` declare read as its variable.
pub(crate) fn script_secrets(
    stmt: &AstStmt,
    session: &SessionContext,
    around: AroundStatement<'_>,
    reading: Reading<'_>,
) -> Found {
    let held = script_values(stmt);
    if held.is_empty() {
        return Found::default();
    }
    let written: Vec<&AstExpr> = held.iter().flat_map(ScriptValue::exprs).collect();
    let (lowered, bindings) =
        lower_values_outside_query(&written, reading.source, reading.functions, session, around);
    let mut gathered = Gathered::default();
    for value in lowered.iter().flatten() {
        gathered.visit_scalar_expr(value);
    }
    let classifier = Classifier::new(gathered, &bindings, reading);
    let mut evidence = Evidence::new(&classifier);
    // Each held value's expressions, in the order they were lowered.
    let mut values = lowered.iter().map(Option::as_ref);
    for value in &held {
        match value {
            ScriptValue::Alone(_) => {
                if let Some(expr) = values.next().flatten() {
                    evidence.visit_scalar_expr(expr);
                }
            }
            ScriptValue::Compared { values: whens, .. } => {
                let operand = values.next().flatten();
                let whens: Vec<&ScalarExpr> = whens
                    .iter()
                    .filter_map(|_| values.next().flatten())
                    .collect();
                for expr in operand.into_iter().chain(whens.iter().copied()) {
                    evidence.visit_scalar_expr(expr);
                }
                if let Some(operand) = operand {
                    for when in whens {
                        evidence.compared(operand, when);
                    }
                }
            }
            ScriptValue::Arguments { arguments, .. } => {
                let arguments: Vec<(Option<&str>, &ScalarExpr)> = arguments
                    .iter()
                    .filter_map(|(name, _)| {
                        let name = name.and_then(|name| {
                            reading.source.get(name.start as usize..name.end as usize)
                        });
                        values.next().flatten().map(|expr| (name, expr))
                    })
                    .collect();
                for (_, expr) in &arguments {
                    evidence.visit_scalar_expr(expr);
                }
                evidence.call(arguments.into_iter());
            }
        }
    }
    evidence.finish()
}

/// A value or a condition a scripting statement holds outside any query.
enum ScriptValue<'s> {
    /// Read on its own.
    Alone(&'s AstExpr),
    /// A simple `CASE` statement's operand and the values it is compared
    /// with.
    Compared {
        operand: &'s AstExpr,
        values: Vec<&'s AstExpr>,
    },
    /// A call's arguments, each with where the name written for it is.
    Arguments {
        arguments: Vec<(Option<Span>, &'s AstExpr)>,
    },
}

impl<'s> ScriptValue<'s> {
    /// Each expression, in the order [`script_literals`] reads them.
    fn exprs(&self) -> Vec<&'s AstExpr> {
        match self {
            ScriptValue::Alone(expr) => vec![expr],
            ScriptValue::Compared { operand, values } => std::iter::once(*operand)
                .chain(values.iter().copied())
                .collect(),
            ScriptValue::Arguments { arguments, .. } => {
                arguments.iter().map(|(_, expr)| *expr).collect()
            }
        }
    }
}

/// The values and conditions `stmt` holds outside any query: a condition
/// of an `IF`, `CASE`, `WHILE` or `REPEAT`, the value a variable is
/// assigned or declared with, a returned value, a `CALL`'s arguments.
/// Statements a statement holds are read on their own.
fn script_values(stmt: &AstStmt) -> Vec<ScriptValue<'_>> {
    match stmt {
        AstStmt::If(s) => s
            .branches
            .iter()
            .map(|branch| ScriptValue::Alone(&branch.condition))
            .collect(),
        AstStmt::CaseStmt(s) => {
            let whens = s
                .branches
                .iter()
                .flat_map(|branch| std::iter::once(&*branch.condition).chain(&branch.more_values));
            match s.operand.as_deref() {
                Some(operand) => vec![ScriptValue::Compared {
                    operand,
                    values: whens.collect(),
                }],
                None => whens.map(ScriptValue::Alone).collect(),
            }
        }
        AstStmt::While(s) => vec![ScriptValue::Alone(&s.condition)],
        AstStmt::Repeat(s) => vec![ScriptValue::Alone(&s.until_condition)],
        AstStmt::MssqlIf(s) => vec![ScriptValue::Alone(&s.condition)],
        AstStmt::MssqlWhile(s) => vec![ScriptValue::Alone(&s.condition)],
        AstStmt::Assign { expr, .. }
        | AstStmt::Let { expr, .. }
        | AstStmt::Async { job: expr, .. } => {
            vec![ScriptValue::Alone(expr)]
        }
        AstStmt::Return { expr, .. } => expr
            .as_deref()
            .map(ScriptValue::Alone)
            .into_iter()
            .collect(),
        AstStmt::Declare { variables, .. } => variables
            .iter()
            .filter_map(|variable| variable.default_expr.as_deref())
            .map(ScriptValue::Alone)
            .collect(),
        AstStmt::SetVariable { values, .. } => values.iter().map(ScriptValue::Alone).collect(),
        AstStmt::MysqlSet(s) => match &s.kind {
            AstMysqlSetKind::Assignments(assignments) => assignments
                .iter()
                .map(|assignment| ScriptValue::Alone(&assignment.value))
                .collect(),
            AstMysqlSetKind::Names(_)
            | AstMysqlSetKind::CharacterSet(_)
            | AstMysqlSetKind::Password(_)
            | AstMysqlSetKind::Role(_)
            | AstMysqlSetKind::DefaultRole(_)
            | AstMysqlSetKind::Transaction(_) => Vec::new(),
        },
        // An argument list not read has no typed argument.
        AstStmt::Call { args, .. } => vec![ScriptValue::Arguments {
            arguments: args
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|arg| (arg.name.as_ref().map(|name| name.span), &arg.value))
                .collect(),
        }],
        AstStmt::MssqlExec(exec) if exec.called_name_span().is_some() => {
            vec![ScriptValue::Arguments {
                arguments: exec
                    .args
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|arg| (arg.name.as_ref().map(|name| name.span), &arg.value))
                    .collect(),
            }]
        }
        AstStmt::CreateExternalTable(_)
        | AstStmt::Unload { .. }
        | AstStmt::Block(_)
        | AstStmt::DeclareHandler(_)
        | AstStmt::For(_)
        | AstStmt::ForEach(_)
        | AstStmt::Loop(_)
        | AstStmt::MssqlTryCatch(_)
        | AstStmt::CreateProcedure(_)
        | AstStmt::CreateFunction(_)
        | AstStmt::DoBlock(_)
        | AstStmt::CreateEvent(_)
        | AstStmt::AlterEvent(_)
        | AstStmt::CreateMysqlTrigger(_)
        | AstStmt::CreateTask(_)
        | AstStmt::CreateMssqlTrigger(_)
        | AstStmt::Insert(_)
        | AstStmt::Select(_)
        | AstStmt::Perform(_)
        | AstStmt::SetSelect(_)
        | AstStmt::ValuesQuery(_)
        | AstStmt::PipeQuery(_)
        | AstStmt::ReplaceInto(_)
        | AstStmt::MultiInsert(_)
        | AstStmt::Update(_)
        | AstStmt::Delete(_)
        | AstStmt::Merge(_)
        | AstStmt::Explain(_)
        | AstStmt::PsqlGexec(_)
        | AstStmt::ExecuteImmediate { .. }
        | AstStmt::ExecuteImmediateFrom(_)
        | AstStmt::OpaqueContent { .. }
        | AstStmt::ClauseFragment { .. }
        | AstStmt::JinjaPlaceholder { .. }
        | AstStmt::JinjaConditionalStmt(_)
        | AstStmt::Error { .. }
        | AstStmt::GoBatchSeparator { .. }
        | AstStmt::SqlcmdCommand { .. }
        | AstStmt::AlterAccount(_)
        | AstStmt::AlterAggregationPolicy(_)
        | AstStmt::AlterApiIntegration(_)
        | AstStmt::AlterNotificationIntegration(_)
        | AstStmt::CreateShare(_)
        | AstStmt::AlterShare(_)
        | AstStmt::CreateDatashare(_)
        | AstStmt::AlterDatashare(_)
        | AstStmt::CreateSecurityIntegration(_)
        | AstStmt::AlterSecurityIntegration(_)
        | AstStmt::CreateCatalogIntegration(_)
        | AstStmt::AlterCatalogIntegration(_)
        | AstStmt::CreateMcpServer(_)
        | AstStmt::CreateExternalMcpServer(_)
        | AstStmt::AlterReplicationGroup(_)
        | AstStmt::AlterFailoverGroup(_)
        | AstStmt::AlterAuthenticationPolicy(_)
        | AstStmt::AlterCatalog(_)
        | AstStmt::AlterConnection(_)
        | AstStmt::AlterDatabase(_)
        | AstStmt::AlterDomain(_)
        | AstStmt::AlterDynamicTable(_)
        | AstStmt::AlterExternalAccessIntegration(_)
        | AstStmt::AlterExternalLocation(_)
        | AstStmt::AlterFunction(_)
        | AstStmt::AlterIndex(_)
        | AstStmt::AlterMaterializedView(_)
        | AstStmt::AlterMaskingPolicy(_)
        | AstStmt::AlterNetworkPolicy(_)
        | AstStmt::AlterPasswordPolicy(_)
        | AstStmt::AlterPgPolicy(_)
        | AstStmt::AlterPgTrigger(_)
        | AstStmt::AlterPipe(_)
        | AstStmt::AlterProcedure(_)
        | AstStmt::AlterProjectionPolicy(_)
        | AstStmt::AlterJoinPolicy(_)
        | AstStmt::AlterRowAccessPolicy(_)
        | AstStmt::AlterSchema(_)
        | AstStmt::AlterSequence(_)
        | AstStmt::AlterSessionPolicy(_)
        | AstStmt::AlterSession(_)
        | AstStmt::AlterStage(_)
        | AstStmt::AlterStorageCredential(_)
        | AstStmt::AlterStorageIntegration(_)
        | AstStmt::AlterStream(_)
        | AstStmt::AlterTable(_)
        | AstStmt::AlterTask(_)
        | AstStmt::AlterType(_)
        | AstStmt::AlterUser(_)
        | AstStmt::AlterView(_)
        | AstStmt::AlterVolume(_)
        | AstStmt::AlterWarehouse(_)
        | AstStmt::AnalyzeStmt(_)
        | AstStmt::UpdateStatistics(_)
        | AstStmt::CreateStatistics(_)
        | AstStmt::DropStatistics(_)
        | AstStmt::AlterStatistics(_)
        | AstStmt::Await { .. }
        | AstStmt::BeginTransaction { .. }
        | AstStmt::BqAlterModel(_)
        | AstStmt::BqAlterVectorIndex(_)
        | AstStmt::BqAssert(_)
        | AstStmt::BqCreateModel(_)
        | AstStmt::BqCreateSearchIndex(_)
        | AstStmt::BqCreateSnapshotTable(_)
        | AstStmt::BqCreateVectorIndex(_)
        | AstStmt::BqDropModel(_)
        | AstStmt::BqDropSearchIndex(_)
        | AstStmt::BqDropSnapshotTable(_)
        | AstStmt::BqDropVectorIndex(_)
        | AstStmt::DbxCommand(_)
        | AstStmt::BqExportData(_)
        | AstStmt::BqExportModel(_)
        | AstStmt::BqLoadData(_)
        | AstStmt::MysqlLoadData(_)
        | AstStmt::MysqlRenameTable(_)
        | AstStmt::Break { .. }
        | AstStmt::CacheTable(_)
        | AstStmt::Cancel { .. }
        | AstStmt::CloseCursor { .. }
        | AstStmt::CommentOn(_)
        | AstStmt::Commit { .. }
        | AstStmt::Continue { .. }
        | AstStmt::CopyIntoLocation { .. }
        | AstStmt::RedshiftCopy { .. }
        | AstStmt::CopyIntoTable { .. }
        | AstStmt::CreateAggregationPolicy(_)
        | AstStmt::CreateApiIntegration(_)
        | AstStmt::CreateNotificationIntegration(_)
        | AstStmt::CreateAuthenticationPolicy(_)
        | AstStmt::CreateCatalog(_)
        | AstStmt::AlterUserMapping(_)
        | AstStmt::DropUserMapping(_)
        | AstStmt::CreateUserMapping(_)
        | AstStmt::CreateForeignTable(_)
        | AstStmt::ImportForeignSchema(_)
        | AstStmt::CreateForeignServer(_)
        | AstStmt::AlterForeignServer(_)
        | AstStmt::MssqlAlterServerConfiguration(_)
        | AstStmt::MssqlCreateExternalDataSource(_)
        | AstStmt::MssqlAlterExternalDataSource(_)
        | AstStmt::CreateConnection(_)
        | AstStmt::CreateDatabase(_)
        | AstStmt::CreateDomain(_)
        | AstStmt::CreateDynamicTable(_)
        | AstStmt::CreateExtension(_)
        | AstStmt::CreateExternalAccessIntegration(_)
        | AstStmt::CreateExternalLocation(_)
        | AstStmt::CreateExternalSchema(_)
        | AstStmt::CreateFlow(_)
        | AstStmt::CreateIndex(_)
        | AstStmt::CreateSynonym(_)
        | AstStmt::CreateMaskingPolicy(_)
        | AstStmt::CreateNetworkPolicy(_)
        | AstStmt::CreatePasswordPolicy(_)
        | AstStmt::CreatePgPolicy(_)
        | AstStmt::CreatePgTrigger(_)
        | AstStmt::PgCreateEventTrigger(_)
        | AstStmt::CreatePipe(_)
        | AstStmt::CreateProjectionPolicy(_)
        | AstStmt::CreateJoinPolicy(_)
        | AstStmt::CreateRowAccessPolicy(_)
        | AstStmt::CreateSchema(_)
        | AstStmt::CreateSequence(_)
        | AstStmt::CreateSessionPolicy(_)
        | AstStmt::CreateStage(_)
        | AstStmt::CreateStorageCredential(_)
        | AstStmt::CreateStorageIntegration(_)
        | AstStmt::CreateStream(_)
        | AstStmt::CreateTable(_)
        | AstStmt::CreateTableFunction(_)
        | AstStmt::CreateType(_)
        | AstStmt::CreateView(_)
        | AstStmt::CreateVolume(_)
        | AstStmt::CreateWarehouse(_)
        | AstStmt::DeclareCondition { .. }
        | AstStmt::DeclareCursor { .. }
        | AstStmt::DeclareTable { .. }
        | AstStmt::Deny(_)
        | AstStmt::AlterAuthorization(_)
        | AstStmt::MssqlExecuteAs(_)
        | AstStmt::MssqlRevert { .. }
        | AstStmt::MssqlAuditDdl(_)
        | AstStmt::MssqlEventDdl(_)
        | AstStmt::MssqlSecurityObjectDdl(_)
        | AstStmt::Describe(_)
        | AstStmt::DescribeHistory(_)
        | AstStmt::Drop(_)
        | AstStmt::DropAggregationPolicy(_)
        | AstStmt::DropAllRowAccessPolicies(_)
        | AstStmt::DropApiIntegration(_)
        | AstStmt::DropNotificationIntegration(_)
        | AstStmt::DropAuthenticationPolicy(_)
        | AstStmt::DropCatalog(_)
        | AstStmt::DropConnection(_)
        | AstStmt::DropDatabase(_)
        | AstStmt::DropDomain(_)
        | AstStmt::DropExternalAccessIntegration(_)
        | AstStmt::DropExternalLocation(_)
        | AstStmt::DropMaskingPolicy(_)
        | AstStmt::DropMssqlTrigger(_)
        | AstStmt::MssqlTriggerState(_)
        | AstStmt::DropNetworkPolicy(_)
        | AstStmt::DropPasswordPolicy(_)
        | AstStmt::DropPgPolicy(_)
        | AstStmt::DropPgTrigger(_)
        | AstStmt::DropPipe(_)
        | AstStmt::DropProjectionPolicy(_)
        | AstStmt::DropJoinPolicy(_)
        | AstStmt::DropRowAccessPolicy(_)
        | AstStmt::DropSchema(_)
        | AstStmt::DropSessionPolicy(_)
        | AstStmt::DropStorageCredential(_)
        | AstStmt::DropStorageIntegration(_)
        | AstStmt::DropStream(_)
        | AstStmt::DropTask(_)
        | AstStmt::DropVolume(_)
        | AstStmt::DropWarehouse(_)
        | AstStmt::FetchCursor { .. }
        | AstStmt::GetDiagnostics { .. }
        | AstStmt::Grant(_)
        | AstStmt::LetCursor { .. }
        | AstStmt::MssqlAlterExternalModel(_)
        | AstStmt::MssqlBulkInsert(_)
        | AstStmt::MssqlCreateExternalModel(_)
        | AstStmt::MssqlCreateVectorIndex(_)
        | AstStmt::MssqlDropExternalModel(_)
        | AstStmt::MssqlExec(_)
        | AstStmt::MssqlGoto(_)
        | AstStmt::MssqlLabel(_)
        | AstStmt::MssqlPrint(_)
        | AstStmt::MssqlRaiserror(_)
        | AstStmt::MssqlSetOption(_)
        | AstStmt::Reconfigure { .. }
        | AstStmt::MssqlServerCommand { .. }
        | AstStmt::MysqlUnlockTables(_)
        | AstStmt::MssqlThrow(_)
        | AstStmt::MssqlWaitfor(_)
        | AstStmt::MssqlReceive(_)
        | AstStmt::Null { .. }
        | AstStmt::OpenCursor { .. }
        | AstStmt::Optimize(_)
        | AstStmt::AlterPrincipal(_)
        | AstStmt::PgAlterRule(_)
        | AstStmt::PgAlterSystem(_)
        | AstStmt::PgAlterTableTriggerState(_)
        | AstStmt::PgAlterTablespace(_)
        | AstStmt::PgCluster(_)
        | AstStmt::PgCopy(_)
        | AstStmt::PgCreateAggregate(_)
        | AstStmt::PgCreateOperator(_)
        | AstStmt::CreatePrincipal(_)
        | AstStmt::PgCreateRule(_)
        | AstStmt::MssqlCreateRule(_)
        | AstStmt::MysqlDo(_)
        | AstStmt::ExecuteTask(_)
        | AstStmt::MysqlCreateLoadableFunction(_)
        | AstStmt::MysqlAdmin(_)
        | AstStmt::PgCreateTablespace(_)
        | AstStmt::PgDeallocate(_)
        | AstStmt::PgDiscard(_)
        | AstStmt::PgDropExtension(_)
        | AstStmt::PgAlterExtension(_)
        | AstStmt::PgDropIndex(_)
        | AstStmt::PgDropOwned(_)
        | AstStmt::DropPrincipal(_)
        | AstStmt::PgDropRule(_)
        | AstStmt::PgDropSequence(_)
        | AstStmt::PgDropTablespace(_)
        | AstStmt::PgDropType(_)
        | AstStmt::PgExecute(_)
        | AstStmt::PgListen(_)
        | AstStmt::PgLockTable(_)
        | AstStmt::PgNotify(_)
        | AstStmt::PgPrepare(_)
        | AstStmt::PgPublication(_)
        | AstStmt::PgReassignOwned(_)
        | AstStmt::Refresh(_)
        | AstStmt::PgSet(_)
        | AstStmt::PgSubscription(_)
        | AstStmt::PgUnlisten(_)
        | AstStmt::PipeChain { .. }
        | AstStmt::Raise { .. }
        | AstStmt::Reindex(_)
        | AstStmt::RepairTable(_)
        | AstStmt::Resignal { .. }
        | AstStmt::Restore(_)
        | AstStmt::MssqlBackup(_)
        | AstStmt::MssqlRestore(_)
        | AstStmt::MssqlDbcc(_)
        | AstStmt::MssqlKeyManagement(_)
        | AstStmt::MssqlSecurityPolicy(_)
        | AstStmt::MssqlKeyBackup(_)
        | AstStmt::MssqlAssembly(_)
        | AstStmt::MssqlAddSignature(_)
        | AstStmt::MssqlSetuser(_)
        | AstStmt::MssqlAlterServiceMasterKey(_)
        | AstStmt::PgAlterDefaultPrivileges(_)
        | AstStmt::Revoke(_)
        | AstStmt::Rollback { .. }
        | AstStmt::Savepoint(_)
        | AstStmt::Show(_)
        | AstStmt::Signal { .. }
        | AstStmt::Truncate(_)
        | AstStmt::UncacheTable(_)
        | AstStmt::UndropDatabase(_)
        | AstStmt::UndropSchema(_)
        | AstStmt::UndropTable(_)
        | AstStmt::UndropType(_)
        | AstStmt::CreateTag(_)
        | AstStmt::AlterTag(_)
        | AstStmt::UndropTag(_)
        | AstStmt::CreateFileFormat(_)
        | AstStmt::AlterFileFormat(_)
        | AstStmt::CreateSecret(_)
        | AstStmt::AlterSecret(_)
        | AstStmt::CreateNetworkRule(_)
        | AstStmt::AlterNetworkRule(_)
        | AstStmt::CreateResourceMonitor(_)
        | AstStmt::AlterResourceMonitor(_)
        | AstStmt::CreateComputePool(_)
        | AstStmt::AlterComputePool(_)
        | AstStmt::CreateGitRepository(_)
        | AstStmt::CreateExternalFunction(_)
        | AstStmt::AlterGitRepository(_)
        | AstStmt::CreateImageRepository(_)
        | AstStmt::AlterImageRepository(_)
        | AstStmt::CreateStreamlit(_)
        | AstStmt::AlterStreamlit(_)
        | AstStmt::CreateService(_)
        | AstStmt::AlterService(_)
        | AstStmt::CreateNotebook(_)
        | AstStmt::CreateSnapshot(_)
        | AstStmt::AlterSnapshot(_)
        | AstStmt::CreateContact(_)
        | AstStmt::AlterContact(_)
        | AstStmt::AlterNotebook(_)
        | AstStmt::CreateSemanticView(_)
        | AstStmt::AlterSemanticView(_)
        | AstStmt::CreateCortexSearchService(_)
        | AstStmt::AlterCortexSearchService(_)
        | AstStmt::CreateApplication(_)
        | AstStmt::AlterApplication(_)
        | AstStmt::CreateApplicationPackage(_)
        | AstStmt::AlterApplicationPackage(_)
        | AstStmt::CreateListing(_)
        | AstStmt::AlterListing(_)
        | AstStmt::CreateManagedAccount(_)
        | AstStmt::CreateAccount(_)
        | AstStmt::StageFileCommand(_)
        | AstStmt::CreateAlert(_)
        | AstStmt::CreateDataMetricFunction(_)
        | AstStmt::CreateReplicationFailoverGroup(_)
        | AstStmt::AlterAlert(_)
        | AstStmt::Use(_)
        | AstStmt::Vacuum(_) => Vec::new(),
    }
}

/// How a computed column is defined.
enum Definition<'p> {
    /// By an expression.
    Expr(&'p ScalarExpr),
    /// By an aggregate's or a window function's arguments.
    Call(&'p [ScalarExpr], &'p [(IdentKey, ScalarExpr)]),
    /// By the values at its place in the rows of a `VALUES`.
    Row {
        rows: &'p [Vec<ScalarExpr>],
        at: usize,
    },
}

/// Where a value is written.
enum Target<'p> {
    /// A column of a table.
    Column(ColumnId),
    /// A column a statement creates, by the name it is given.
    Named(&'p IdentKey),
    /// A column a statement creates, named as the select list names it.
    Output(ColumnId),
}

/// What a write by position writes.
enum Positional<'p> {
    /// The columns of a query, in order.
    Query(&'p RelPlan),
    /// Rows of values, in order.
    Rows(&'p [Vec<ScalarExpr>]),
}

/// The value written.
enum Written<'p> {
    Value(&'p ScalarExpr),
    /// The value of a column of the query a statement writes from.
    Column(ColumnId),
}

/// An aggregate or window call's positional and named arguments.
type CallArgs<'p> = (&'p [ScalarExpr], &'p [(IdentKey, ScalarExpr)]);

/// What one walk of a statement's plans finds: how each computed column is
/// defined, the name a select list gives an output column, the arguments
/// of each aggregate and window call of a plan node, and each value
/// written into a column.
#[derive(Default)]
struct Gathered<'p> {
    definitions: BTreeMap<ColumnId, Definition<'p>>,
    aliases: BTreeMap<ColumnId, &'p IdentKey>,
    calls: Vec<CallArgs<'p>>,
    writes: Vec<(Target<'p>, Written<'p>)>,
    /// The two sides of each equality.
    equalities: Vec<(&'p ScalarExpr, &'p ScalarExpr)>,
    /// The plans walked from outside any plan: a statement's, or a
    /// subquery a value outside a query holds.
    roots: Vec<&'p RelPlan>,
    /// The table each column a statement writes is of.
    written_tables: BTreeMap<ColumnId, &'p TableRef>,
    /// Each write by position: its table, and the query or the rows it
    /// writes.
    positional: Vec<(&'p TableRef, Positional<'p>)>,
    /// The table each column a scan reads is of.
    scanned: BTreeMap<ColumnId, &'p TableRef>,
    /// The source columns each value column of an `UNPIVOT` takes its
    /// values from, one of each group.
    unpivoted: BTreeMap<ColumnId, Vec<ColumnId>>,
    /// The table each scan or write target reads, by the node its columns
    /// are allocated on.
    nodes: BTreeMap<crate::ast::NodeId, &'p TableRef>,
    /// How many plans the walk is inside.
    depth: usize,
}

impl<'p> Gathered<'p> {
    fn record(&mut self, plan: &'p RelPlan) {
        match plan {
            RelPlan::Values { rows, columns, .. } => {
                for (at, column) in columns.iter().enumerate() {
                    self.definitions
                        .insert(*column, Definition::Row { rows, at });
                }
            }
            RelPlan::Project { items, .. } => {
                for item in items {
                    match item {
                        ProjectItem::Expr(expr) => {
                            self.define(expr.output, &expr.expr);
                            if let Some(alias) = &expr.alias {
                                self.aliases.insert(expr.output, alias);
                            }
                        }
                        ProjectItem::Star(_) => {}
                    }
                }
            }
            RelPlan::Filter { computed, .. } => self.computed(computed),
            RelPlan::Aggregate {
                grouping,
                aggregates,
                computed,
                ..
            } => {
                let keys: &[GroupKey] = match grouping {
                    GroupingSpec::None => &[],
                    GroupingSpec::Standard(keys)
                    | GroupingSpec::Cube(keys)
                    | GroupingSpec::Rollup(keys)
                    | GroupingSpec::All { keys, .. } => keys,
                    GroupingSpec::GroupingSets(sets) => &sets.keys,
                };
                for key in keys {
                    self.define(key.output, &key.expr);
                }
                self.computed(computed);
                self.aggregates(aggregates);
            }
            RelPlan::Window {
                windows, computed, ..
            } => {
                self.computed(computed);
                for window in windows {
                    self.definitions
                        .insert(window.output, Definition::Call(&window.args, &[]));
                    self.calls.push((&window.args, &[]));
                }
            }
            RelPlan::Pivot { aggregates, .. } => {
                for aggregate in aggregates {
                    self.calls.push((&aggregate.args, &aggregate.named_args));
                }
            }
            RelPlan::Unnest {
                array,
                value_column,
                ..
            } => {
                self.define(*value_column, array);
            }
            RelPlan::Scan {
                table,
                columns,
                node_id,
                ..
            } => {
                self.nodes.insert(*node_id, table);
                self.scanned(columns, table);
            }
            RelPlan::Unpivot {
                value_columns,
                unpivoted_columns,
                ..
            } => {
                for (at, value) in value_columns.iter().enumerate() {
                    let sources = unpivoted_columns
                        .iter()
                        .filter_map(|group| group.columns.get(at).copied());
                    self.unpivoted.entry(*value).or_default().extend(sources);
                }
            }
            // A table function's columns are made of its call, which no
            // column of them copies; its row number is made of none.
            RelPlan::TableFunction {
                call,
                output_columns,
                ..
            } => {
                for column in output_columns {
                    self.definitions
                        .insert(*column, Definition::Call(std::slice::from_ref(call), &[]));
                }
            }
            RelPlan::Insert {
                target,
                target_columns,
                source,
                on_conflict,
                ..
            } => {
                if target_columns.is_empty() {
                    match source {
                        InsertSource::Values(query) | InsertSource::Query(query) => {
                            self.positional.push((target, Positional::Query(query)))
                        }
                        InsertSource::DefaultValues | InsertSource::FromClient => {}
                    }
                }
                self.written_into(target_columns, target);
                match source {
                    InsertSource::Values(rows) | InsertSource::Query(rows) => {
                        self.write_query(target_columns.iter().map(|c| Target::Column(*c)), rows);
                    }
                    InsertSource::DefaultValues | InsertSource::FromClient => {}
                }
                if let Some(conflict) = on_conflict {
                    match &conflict.action {
                        ConflictAction::DoNothing => {}
                        ConflictAction::DoUpdate { assignments, .. }
                        | ConflictAction::MySqlDuplicateKeyUpdate { assignments } => {
                            self.assignments(assignments, target);
                        }
                    }
                }
            }
            RelPlan::Update {
                target,
                target_node,
                target_read_columns,
                assignments,
                ..
            } => {
                self.nodes.insert(*target_node, target);
                self.scanned(target_read_columns, target);
                self.assignments(assignments, target);
            }
            RelPlan::Delete {
                target,
                target_node,
                target_read_columns,
                ..
            } => {
                self.nodes.insert(*target_node, target);
                self.scanned(target_read_columns, target);
            }
            RelPlan::Merge {
                target,
                target_node,
                target_read_columns,
                branches,
                ..
            } => {
                self.nodes.insert(*target_node, target);
                self.scanned(target_read_columns, target);
                for branch in branches {
                    match &branch.action {
                        MergeAction::Insert {
                            target_columns,
                            values,
                            ..
                        } => {
                            self.written_into(target_columns, target);
                            self.write_values(target_columns, values);
                        }
                        MergeAction::Update { assignments } => {
                            self.assignments(assignments, target)
                        }
                        MergeAction::InsertStar { .. }
                        | MergeAction::InsertAllByName { .. }
                        | MergeAction::UpdateSetStar { .. }
                        | MergeAction::UpdateAllByName { .. }
                        | MergeAction::Delete
                        | MergeAction::DoNothing => {}
                    }
                }
            }
            RelPlan::MultiInsert {
                unconditional_clauses,
                when_clauses,
                else_clauses,
                ..
            } => {
                let targets = unconditional_clauses
                    .iter()
                    .chain(when_clauses.iter().flat_map(|when| &when.targets))
                    .chain(else_clauses);
                for MultiInsertTarget {
                    target,
                    target_columns,
                    values,
                    ..
                } in targets
                {
                    if target_columns.is_empty() {
                        self.positional.push((target, Positional::Rows(values)));
                    }
                    self.written_into(target_columns, target);
                    for row in values {
                        self.write_values(target_columns, row);
                    }
                }
            }
            RelPlan::CreateAsQuery {
                columns,
                body: Some(body),
                ..
            } => match columns {
                Some(names) => {
                    self.write_query(names.iter().map(|named| Target::Named(&named.name)), body)
                }
                // Each column the query lists is the column of its name.
                None => {
                    for column in body.positional_columns().columns() {
                        self.writes
                            .push((Target::Output(column), Written::Column(column)));
                    }
                }
            },
            RelPlan::CreateAsQuery { body: None, .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Join { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => {}
        }
    }

    /// Each of `columns` is a column of `table` the statement reads.
    fn scanned(&mut self, columns: &[ColumnId], table: &'p TableRef) {
        self.scanned
            .extend(columns.iter().map(|column| (*column, table)));
    }

    fn computed(&mut self, computed: &'p [crate::ir::plan::ComputedItem]) {
        for item in computed {
            self.define(item.output, &item.expr);
        }
    }

    /// `column` is defined by `expr`; a column whose expression is the
    /// column itself (a group key over its input) is the input column and
    /// defines nothing.
    fn define(&mut self, column: ColumnId, expr: &'p ScalarExpr) {
        if matches!(expr, ScalarExpr::Column { column: copied, .. } if *copied == column) {
            return;
        }
        self.definitions.insert(column, Definition::Expr(expr));
    }

    fn aggregates(&mut self, aggregates: &'p [AggregateCall]) {
        for aggregate in aggregates {
            self.definitions.insert(
                aggregate.output,
                Definition::Call(&aggregate.args, &aggregate.named_args),
            );
            self.calls.push((&aggregate.args, &aggregate.named_args));
        }
    }

    /// Each of `columns` is a column of `table` the statement writes.
    fn written_into(&mut self, columns: &[ColumnId], table: &'p TableRef) {
        self.written_tables
            .extend(columns.iter().map(|column| (*column, table)));
    }

    /// `assignments`, of columns of `table`.
    fn assignments(&mut self, assignments: &'p [Assignment], table: &'p TableRef) {
        for assignment in assignments {
            self.written_into(&assignment.columns, table);
            match &assignment.value {
                AssignedValue::Row(values) => self.write_values(&assignment.columns, values),
                AssignedValue::Query { subquery, .. } => self.write_query(
                    assignment.columns.iter().map(|c| Target::Column(*c)),
                    subquery,
                ),
            }
        }
    }

    /// Each of `targets` is written the value at its place in `values`; a
    /// row of another length (`(a, b) = f(…)`) places none.
    fn write_values(&mut self, targets: &[ColumnId], values: &'p [ScalarExpr]) {
        if targets.len() != values.len() {
            return;
        }
        for (target, value) in targets.iter().zip(values) {
            self.writes
                .push((Target::Column(*target), Written::Value(value)));
        }
    }

    /// Each of `targets` is written the column at its place in `query`.
    fn write_query(&mut self, targets: impl Iterator<Item = Target<'p>>, query: &RelPlan) {
        let positions = query.positional_columns();
        for (at, target) in targets.enumerate() {
            if let Some(column) = positions.at(at).column() {
                self.writes.push((target, Written::Column(column)));
            }
        }
    }
}

impl<'p> RelPlanVisitor<'p> for Gathered<'p> {
    fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
        self.record(plan);
        self.depth += 1;
        walk_rel_plan(self, plan);
        self.depth -= 1;
    }

    fn visit_subquery(&mut self, plan: &'p RelPlan, _correlates_with: &'p [ColumnId]) {
        if self.depth == 0 {
            self.roots.push(plan);
        }
        self.visit_rel_plan(plan);
    }

    fn visit_scalar_expr(&mut self, expr: &'p ScalarExpr) {
        if let ScalarExpr::BinOp {
            op: BinOpKind::Cmp(ComparisonOp::Eq),
            left,
            right,
            ..
        } = expr
        {
            self.equalities.push((left, right));
        }
        walk_scalar_expr(self, expr);
    }
}

/// The column `expr` is, converted or not: a scalar subquery is its
/// column's.
fn equated_column(expr: &ScalarExpr) -> Option<ColumnId> {
    match expr {
        ScalarExpr::Column { column, .. } | ScalarExpr::OuterRef { column, .. } => Some(*column),
        ScalarExpr::Cast { expr, .. } => equated_column(expr),
        ScalarExpr::ScalarSubquery { subquery, .. } => subquery.positional_columns().at(0).column(),
        ScalarExpr::Lit { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::FuncCall { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => None,
    }
}

/// Which columns of a statement read a secret.
struct Classifier<'p, 'a> {
    gathered: Gathered<'p>,
    bindings: &'a BindingTable,
    steps: Vec<PairingSteps<'p>>,
    reading: Reading<'a>,
    secret: BTreeSet<ColumnId>,
}

impl<'p, 'a> Classifier<'p, 'a> {
    fn new(gathered: Gathered<'p>, bindings: &'a BindingTable, reading: Reading<'a>) -> Self {
        let steps = gathered
            .roots
            .iter()
            .map(|root| PairingSteps::of(root))
            .collect();
        let mut classifier = Self {
            gathered,
            bindings,
            steps,
            reading,
            secret: BTreeSet::new(),
        };
        classifier.secret = classifier.secret_columns();
        classifier
    }

    /// Every column that reads a secret: those that read one directly,
    /// then, in one pass over the columns each column reads, every column
    /// reading one of them.
    fn secret_columns(&self) -> BTreeSet<ColumnId> {
        let columns: BTreeSet<ColumnId> = self
            .bindings
            .iter()
            .map(|(column, _)| *column)
            .chain(self.gathered.definitions.keys().copied())
            .collect();
        let mut readers: BTreeMap<ColumnId, Vec<ColumnId>> = BTreeMap::new();
        let mut pending = Vec::new();
        for column in columns {
            let reads = self.column_reads(column);
            if reads.direct {
                pending.push(column);
            }
            for read in reads.columns {
                readers.entry(read).or_default().push(column);
            }
        }
        // A column equated with one that reads a secret holds that secret.
        for (left, right) in &self.gathered.equalities {
            if let (Some(left), Some(right)) = (equated_column(left), equated_column(right)) {
                readers.entry(left).or_default().push(right);
                readers.entry(right).or_default().push(left);
            }
        }
        let mut secret = BTreeSet::new();
        while let Some(column) = pending.pop() {
            if secret.insert(column) {
                pending.extend(readers.get(&column).into_iter().flatten().copied());
            }
        }
        secret
    }

    /// What `column` reads: its own name, its definition, the body column
    /// it is paired with, the columns its value is made of.
    fn column_reads(&self, column: ColumnId) -> Reads {
        let mut reads = Reads::default();
        if let Some(binding) = self.bindings.get(column) {
            match &binding.origin {
                ColumnOrigin::Table { column, .. } | ColumnOrigin::Unattributed { column, .. } => {
                    reads.direct |= names_a_secret(&column.text());
                }
                ColumnOrigin::SetOp { inputs } => reads.columns.extend(inputs),
                ColumnOrigin::Merged { value, .. } => reads.columns.extend(value.sides()),
                ColumnOrigin::OuterRef { outer_column, .. } => reads.columns.push(*outer_column),
                ColumnOrigin::Computed { .. } | ColumnOrigin::RecursiveRef { .. } => {}
            }
        }
        reads.columns.extend(self.body_column(column));
        match self.gathered.definitions.get(&column) {
            Some(Definition::Expr(expr)) => self.expr_reads(expr, &mut reads),
            Some(Definition::Call(args, named)) => {
                for expr in args.iter().chain(named.iter().map(|(_, expr)| expr)) {
                    self.expr_reads(expr, &mut reads);
                }
            }
            Some(Definition::Row { rows, at }) => {
                for expr in row_values(rows, *at) {
                    self.expr_reads(expr, &mut reads);
                }
            }
            None => {}
        }
        reads
    }

    /// The body column `column`, listed by a CTE or a derived table, is
    /// paired with.
    fn body_column(&self, column: ColumnId) -> Option<ColumnId> {
        self.steps
            .iter()
            .find_map(|steps| steps.body_column(column))
    }

    /// Adds to `reads` what `expr` reads outside a subquery, a scalar
    /// subquery's column included.
    fn expr_reads(&self, expr: &ScalarExpr, reads: &mut Reads) {
        let mut walk = ReadsOf {
            reading: self.reading,
            reads,
        };
        walk.visit_scalar_expr(expr);
    }

    /// Whether `expr` reads a secret.
    fn reads_secret(&self, expr: &ScalarExpr) -> bool {
        let mut reads = Reads::default();
        self.expr_reads(expr, &mut reads);
        reads.direct
            || reads
                .columns
                .iter()
                .any(|column| self.secret.contains(column))
    }

    /// The table `column` is a column of, where the statement scans,
    /// writes or reads it from one.
    fn table_of(&self, column: ColumnId) -> Option<&'p TableRef> {
        let gathered = &self.gathered;
        gathered
            .written_tables
            .get(&column)
            .or_else(|| gathered.scanned.get(&column))
            .copied()
            .or_else(
                || match self.bindings.get(column).map(|binding| &binding.origin) {
                    Some(ColumnOrigin::Table { table_node, .. }) => {
                        gathered.nodes.get(table_node).copied()
                    }
                    Some(
                        ColumnOrigin::Computed { .. }
                        | ColumnOrigin::Merged { .. }
                        | ColumnOrigin::SetOp { .. }
                        | ColumnOrigin::OuterRef { .. }
                        | ColumnOrigin::RecursiveRef { .. }
                        | ColumnOrigin::Unattributed { .. },
                    )
                    | None => None,
                },
            )
    }

    /// Whether the run runs the values of the column `target` as SQL text
    /// ([`ColumnNames::runs`]).
    fn runs(&self, target: &Target<'_>) -> bool {
        match target {
            Target::Column(column) => self.bindings.get(*column).is_some_and(|binding| {
                self.table_of(*column).is_some_and(|table| {
                    self.reading
                        .names
                        .runs(&self.reading.places.resolved(table), &binding.display_name)
                })
            }),
            // A column the statement creates holds nothing yet run.
            Target::Named(_) | Target::Output(_) => false,
        }
    }

    /// Each string literal the value of the column `column` of the query a
    /// statement writes from may be: its definition, where that is one, or
    /// each row's at its place in a `VALUES`.
    fn defined_literals(&self, column: ColumnId) -> Vec<Span> {
        match self.gathered.definitions.get(&column) {
            Some(Definition::Expr(expr)) => text_literal_span(expr).into_iter().collect(),
            Some(Definition::Row { rows, at }) => row_values(rows, *at)
                .into_iter()
                .filter_map(text_literal_span)
                .collect(),
            Some(Definition::Call(..)) | None => Vec::new(),
        }
    }

    /// How the column `target` names a secret.
    fn naming(&self, target: &Target<'_>) -> Naming {
        match target {
            // A written column is named as the statement writes it, and as
            // the run names it elsewhere: the table column a view's column
            // shows.
            Target::Column(column) => self.bindings.get(*column).map_or(Naming::Plain, |binding| {
                let others = self
                    .table_of(*column)
                    .map(|table| {
                        self.reading.names.other_names(
                            &self.reading.places.resolved(table),
                            &binding.display_name,
                        )
                    })
                    .unwrap_or_default();
                others
                    .iter()
                    .map(|name| Naming::of_column(name.as_str()))
                    .fold(Naming::of_column(&binding.display_name), Naming::max)
            }),
            Target::Named(name) => Naming::as_written(name.as_str()),
            Target::Output(column) => self
                .gathered
                .aliases
                .get(column)
                .map_or(Naming::Plain, |alias| Naming::as_written(alias.as_str())),
        }
    }

    /// Whether `written`, the value of a column named as `naming` says, is
    /// a secret's: a column named for one holds one, but a column named for
    /// one only as a key holds that row's key where the value is computed
    /// from columns of the tables the statement reads and reads no secret
    /// (`md5(concat_ws('-', order_id, line_no)) AS order_line_key`).
    fn holds_a_secret(&self, naming: Naming, written: &Written<'_>) -> bool {
        match naming {
            Naming::Plain => false,
            Naming::Key => match written {
                Written::Value(expr) => {
                    let mut reads = Reads::default();
                    self.expr_reads(expr, &mut reads);
                    reads.direct
                        || reads
                            .columns
                            .iter()
                            .any(|column| self.secret.contains(column))
                        || !self.read_from_a_table(reads.columns)
                }
                Written::Column(column) => {
                    self.secret.contains(column) || !self.read_from_a_table(vec![*column])
                }
            },
            Naming::Secret => true,
        }
    }

    /// Whether the value of one of `columns` is read from a table: a column
    /// of a source, or one it is computed from, copies, is paired with or
    /// is an input of.
    fn read_from_a_table(&self, mut columns: Vec<ColumnId>) -> bool {
        let mut seen = BTreeSet::new();
        while let Some(column) = columns.pop() {
            if !seen.insert(column) {
                continue;
            }
            match self.bindings.get(column).map(|binding| &binding.origin) {
                Some(ColumnOrigin::Table { .. } | ColumnOrigin::Unattributed { .. }) => {
                    return true
                }
                Some(
                    ColumnOrigin::Computed { .. }
                    | ColumnOrigin::Merged { .. }
                    | ColumnOrigin::SetOp { .. }
                    | ColumnOrigin::OuterRef { .. }
                    | ColumnOrigin::RecursiveRef { .. },
                )
                | None => {}
            }
            columns.extend(self.column_reads(column).columns);
        }
        false
    }
}

/// What an expression or a column reads: a secret, directly, and the
/// columns it reads.
#[derive(Default)]
struct Reads {
    direct: bool,
    columns: Vec<ColumnId>,
}

/// One walk of an expression for what it reads.
struct ReadsOf<'r, 'a> {
    reading: Reading<'a>,
    reads: &'r mut Reads,
}

impl<'e> ScalarExprVisitor<'e> for ReadsOf<'_, '_> {
    fn visit_scalar_expr(&mut self, expr: &'e ScalarExpr) {
        match expr {
            ScalarExpr::Column { column, .. }
            | ScalarExpr::OuterRef { column, .. }
            | ScalarExpr::PatternVarRef { column, .. } => self.reads.columns.push(*column),
            ScalarExpr::Lit { value, .. } => {
                self.reads.direct |= match value {
                    Lit::Variable { name, .. } => is_secret_name(name.as_str()),
                    // A reference to a variable no scope around declares
                    // (`$v`, `:v`), by its name as written.
                    Lit::Variant(name) => is_secret_name(name),
                    Lit::Null
                    | Lit::Default
                    | Lit::Bool(_)
                    | Lit::Integer(_)
                    | Lit::Float(_)
                    | Lit::Str(_)
                    | Lit::Bytes { .. }
                    | Lit::Typed { .. } => false,
                };
            }
            ScalarExpr::FieldAccess { path, .. } => {
                self.reads.direct |= path.iter().any(|step| match step {
                    FieldStep::Field(name) => names_a_secret(name),
                    // A slice selects by position, never by key.
                    FieldStep::Index(_) | FieldStep::Slice { .. } => false,
                    FieldStep::IndexExpr(key) => self.names_a_secret_key(key),
                });
            }
            ScalarExpr::BinOp { op, right, .. } => {
                self.reads.direct |= reads_a_key(*op) && self.names_a_secret_key(right);
            }
            ScalarExpr::FuncCall { func, args, .. } => {
                match self.reading.functions.argument_roles(func) {
                    Some(ArgumentRoles::Path { from }) => {
                        self.reads.direct |= args
                            .iter()
                            .skip(from)
                            .any(|key| self.names_a_secret_key(key));
                    }
                    Some(
                        ArgumentRoles::KeyValuePairs { .. } | ArgumentRoles::PathValuePairs { .. },
                    )
                    | None => {}
                }
            }
            // A scalar subquery's value is its column's.
            ScalarExpr::ScalarSubquery { subquery, .. } => {
                self.reads
                    .columns
                    .extend(subquery.positional_columns().at(0).column());
                return;
            }
            ScalarExpr::Row { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::Opaque { .. } => {}
        }
        walk_scalar_expr_standalone(self, expr);
    }
}

impl ReadsOf<'_, '_> {
    /// Whether `key`, a string written as a key of or a path into a
    /// document, names a secret.
    fn names_a_secret_key(&self, key: &ScalarExpr) -> bool {
        string_text(key, self.reading).is_some_and(is_secret_name)
    }
}

/// Whether a column or field name, as written, names a secret: its words
/// are read as written (`userPw`), before the dialect folds its case.
fn names_a_secret(name: &str) -> bool {
    Naming::of_column(name) != Naming::Plain
}

/// How a name names a secret; a name of several forms, or a column of
/// several names, by the one that says most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Naming {
    /// It names none.
    Plain,
    /// Only by its last word `key` ([`is_secret_only_as_key`]): the key may
    /// as well be a row's.
    Key,
    /// Otherwise.
    Secret,
}

impl Naming {
    /// How `name`, as written, names a secret ([`is_secret_name`]).
    fn as_written(name: &str) -> Self {
        if !is_secret_name(name) {
            Self::Plain
        } else if is_secret_only_as_key(name) {
            Self::Key
        } else {
            Self::Secret
        }
    }

    /// How a column or field name names a secret ([`names_a_secret`]).
    fn of_column(name: &str) -> Self {
        Self::as_written(name).max(Self::as_written(&normalize_identifier_as(
            name,
            NameKind::Column,
        )))
    }
}

/// The text between the quotes of `expr`, where it is a string literal.
fn string_text<'a>(expr: &ScalarExpr, reading: Reading<'a>) -> Option<&'a str> {
    let span = string_literal_span(expr)?;
    let content = string_literal_content(span, reading.source, reading.dialect);
    reading
        .source
        .get(content.start as usize..content.end as usize)
}

/// The span of `expr` where it is a string or a binary literal.
fn string_literal_span(expr: &ScalarExpr) -> Option<Span> {
    let ScalarExpr::Lit { value, span } = expr else {
        return None;
    };
    match value {
        Lit::Str(_) | Lit::Bytes { .. } => Some(*span),
        Lit::Null
        | Lit::Default
        | Lit::Bool(_)
        | Lit::Integer(_)
        | Lit::Float(_)
        | Lit::Typed { .. }
        | Lit::Variant(_)
        | Lit::Variable { .. } => None,
    }
}

/// The span of `expr` where it is a string literal.
fn text_literal_span(expr: &ScalarExpr) -> Option<Span> {
    match expr {
        ScalarExpr::Lit {
            value: Lit::Str(_),
            span,
        } => Some(*span),
        ScalarExpr::Lit { .. }
        | ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::FuncCall { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => None,
    }
}

/// The values at place `at` of `rows`; every value of them where a row
/// has none there, as any of them may be the column's.
fn row_values(rows: &[Vec<ScalarExpr>], at: usize) -> Vec<&ScalarExpr> {
    match rows.iter().all(|row| at < row.len()) {
        true => rows.iter().filter_map(|row| row.get(at)).collect(),
        false => rows.iter().flatten().collect(),
    }
}

/// What a call writes as the argument `expr`, as a routine's forms tell it
/// apart.
fn written_value(expr: &ScalarExpr) -> WrittenValue {
    match expr {
        ScalarExpr::Lit {
            value: Lit::Str(_), ..
        } => WrittenValue::Text,
        ScalarExpr::Lit {
            value: Lit::Bool(_),
            ..
        } => WrittenValue::Flag,
        ScalarExpr::Lit { .. }
        | ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::FuncCall { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => WrittenValue::Other,
    }
}

/// Whether `op` reads the value its right operand, a key or a path, names
/// in the document its left operand is.
fn reads_a_key(op: BinOpKind) -> bool {
    match op {
        BinOpKind::JsonField
        | BinOpKind::JsonFieldText
        | BinOpKind::JsonPath
        | BinOpKind::JsonPathText => true,
        BinOpKind::Add
        | BinOpKind::Sub
        | BinOpKind::Mul
        | BinOpKind::Div
        | BinOpKind::Mod
        | BinOpKind::IntDiv
        | BinOpKind::Cmp(_)
        | BinOpKind::IsDistinctFrom
        | BinOpKind::IsNotDistinctFrom
        | BinOpKind::And
        | BinOpKind::Or
        | BinOpKind::Xor
        | BinOpKind::Concat
        | BinOpKind::LogicalOr
        | BinOpKind::AtTimeZone
        | BinOpKind::Distance
        | BinOpKind::ArrayContains
        | BinOpKind::ArrayContainedBy
        | BinOpKind::ArrayOverlap
        | BinOpKind::JsonContains
        | BinOpKind::JsonExists
        | BinOpKind::RegexMatch
        | BinOpKind::RegexMatchI
        | BinOpKind::RegexNotMatch
        | BinOpKind::RegexNotMatchI
        | BinOpKind::Shl
        | BinOpKind::Shr
        | BinOpKind::BitXor
        | BinOpKind::BitXorPg
        | BinOpKind::BitAnd
        | BinOpKind::BitOr
        | BinOpKind::Exponent
        | BinOpKind::QueryMatch
        | BinOpKind::JsonExistsAny
        | BinOpKind::JsonExistsAll
        | BinOpKind::StartsWith
        | BinOpKind::Overlaps
        | BinOpKind::SoundsLike
        | BinOpKind::MemberOf => false,
    }
}

/// Whether `op` compares its operands' values, so that a value of either
/// side tells what the other holds.
fn compares(op: BinOpKind) -> bool {
    match op {
        BinOpKind::Cmp(_)
        | BinOpKind::IsDistinctFrom
        | BinOpKind::IsNotDistinctFrom
        | BinOpKind::RegexMatch
        | BinOpKind::RegexMatchI
        | BinOpKind::RegexNotMatch
        | BinOpKind::RegexNotMatchI
        | BinOpKind::StartsWith
        | BinOpKind::SoundsLike
        | BinOpKind::QueryMatch
        | BinOpKind::ArrayContains
        | BinOpKind::ArrayContainedBy
        | BinOpKind::ArrayOverlap
        | BinOpKind::JsonContains
        | BinOpKind::MemberOf => true,
        BinOpKind::Add
        | BinOpKind::Sub
        | BinOpKind::Mul
        | BinOpKind::Div
        | BinOpKind::Mod
        | BinOpKind::IntDiv
        | BinOpKind::And
        | BinOpKind::Or
        | BinOpKind::Xor
        | BinOpKind::Concat
        | BinOpKind::LogicalOr
        | BinOpKind::AtTimeZone
        | BinOpKind::Distance
        | BinOpKind::JsonField
        | BinOpKind::JsonFieldText
        | BinOpKind::JsonPath
        | BinOpKind::JsonPathText
        | BinOpKind::JsonExists
        | BinOpKind::JsonExistsAny
        | BinOpKind::JsonExistsAll
        | BinOpKind::Shl
        | BinOpKind::Shr
        | BinOpKind::BitXor
        | BinOpKind::BitXorPg
        | BinOpKind::BitAnd
        | BinOpKind::BitOr
        | BinOpKind::Exponent
        | BinOpKind::Overlaps => false,
    }
}

/// One walk of a statement's expressions for the literals with evidence
/// that they are a secret's value: written into, compared with or passed as
/// something named for a secret, or passed as a routine's credential.
struct Evidence<'c, 'p, 'a> {
    classifier: &'c Classifier<'p, 'a>,
    /// The span of each: a string's content, a typed literal's string's,
    /// a number's whole text.
    secrets: BTreeSet<(u32, u32)>,
    /// The span of each variable or placeholder written where a secret's
    /// value goes.
    references: BTreeSet<(u32, u32)>,
    /// The span of each string literal stored where the run runs it.
    run_texts: BTreeSet<(u32, u32)>,
}

impl<'c, 'p, 'a> Evidence<'c, 'p, 'a> {
    /// The walk of a statement `classifier` reads, with what the statement
    /// writes and the arguments of its aggregate and window calls read.
    fn new(classifier: &'c Classifier<'p, 'a>) -> Self {
        let mut evidence = Self {
            classifier,
            secrets: BTreeSet::new(),
            references: BTreeSet::new(),
            run_texts: BTreeSet::new(),
        };
        for (args, named) in &classifier.gathered.calls {
            evidence.call(
                args.iter()
                    .map(|expr| (None, expr))
                    .chain(named.iter().map(|(name, expr)| (Some(name.as_str()), expr))),
            );
        }
        // A value written into a column named for a secret, of any kind;
        // a string stored where the run runs it is SQL text.
        for (target, written) in &classifier.gathered.writes {
            if classifier.holds_a_secret(classifier.naming(target), written) {
                match written {
                    Written::Value(expr) => evidence.mask_value(expr),
                    Written::Column(column) => evidence.mask_column(*column),
                }
            }
            if classifier.runs(target) {
                let stored = match written {
                    Written::Value(expr) => text_literal_span(expr).into_iter().collect(),
                    Written::Column(column) => classifier.defined_literals(*column),
                };
                evidence.run_texts(stored);
            }
        }
        // A value written by position goes to the column of its place in
        // the table's columns, where every one is known in its order. A
        // value whose place, or whose column there, is not known goes to
        // no column known to be a secret's.
        for (table, written) in &classifier.gathered.positional {
            let names = classifier.reading.places.columns(table);
            let name_at = |at: usize| names.as_ref().and_then(|names| names.get(at)).copied();
            let naming = |at: usize| name_at(at).map_or(Naming::Plain, Naming::of_column);
            let resolved = classifier.reading.places.resolved(table);
            let runs = |at: usize| {
                name_at(at).is_some_and(|name| classifier.reading.names.runs(&resolved, name))
            };
            match written {
                Positional::Query(query) => {
                    let positions = query.positional_columns();
                    for (at, column) in positions.known.iter().enumerate() {
                        if classifier.holds_a_secret(naming(at), &Written::Column(*column)) {
                            evidence.mask_column(*column);
                        }
                        if runs(at) {
                            evidence.run_texts(classifier.defined_literals(*column));
                        }
                    }
                }
                Positional::Rows(rows) => {
                    for row in rows.iter() {
                        for (at, expr) in row.iter().enumerate() {
                            if classifier.holds_a_secret(naming(at), &Written::Value(expr)) {
                                evidence.mask_value(expr);
                            }
                            if runs(at) {
                                evidence.run_texts(text_literal_span(expr));
                            }
                        }
                    }
                }
            }
        }
        // A value a select item names for a secret (`SELECT 4821 AS pin`)
        // is that secret's value.
        for (column, alias) in &classifier.gathered.aliases {
            let naming = Naming::of_column(alias.as_str());
            if classifier.holds_a_secret(naming, &Written::Column(*column)) {
                evidence.mask_column(*column);
            }
        }
        evidence
    }

    /// The secrets and the references found, each in source order.
    fn finish(self) -> Found {
        let spans = |set: BTreeSet<(u32, u32)>| {
            set.into_iter()
                .map(|(start, end)| Span { start, end })
                .collect()
        };
        Found {
            secrets: spans(self.secrets),
            references: spans(self.references),
            run_texts: spans(self.run_texts),
        }
    }

    /// Each string literal at `stored`, stored where the run runs it, is
    /// SQL text the run runs.
    fn run_texts(&mut self, stored: impl IntoIterator<Item = Span>) {
        self.run_texts
            .extend(stored.into_iter().map(|span| (span.start, span.end)));
    }

    /// Each literal of `expr` of any kind, at any depth, and of every value
    /// it reads, is a secret: `expr` is a secret's value, or is compared
    /// with one or with a value computed from one ([`Self::reach`]).
    fn mask_value(&mut self, expr: &ScalarExpr) {
        let columns = self.literals_and_reads(expr);
        self.reach(columns);
    }

    /// The literals the value of `column`, a column of a query, is written
    /// with are secrets ([`Self::mask_value`]).
    fn mask_column(&mut self, column: ColumnId) {
        self.reach(vec![column]);
    }

    /// Each literal of `expr` is a secret; the columns `expr` reads.
    fn literals_and_reads(&mut self, expr: &ScalarExpr) -> Vec<ColumnId> {
        let mut literals = Literals {
            reading: self.classifier.reading,
            secrets: &mut self.secrets,
            references: &mut self.references,
        };
        literals.visit_scalar_expr(expr);
        let mut reads = Reads::default();
        self.classifier.expr_reads(expr, &mut reads);
        reads.columns
    }

    /// The literals the value of each of `columns` is made of are secrets
    /// ([`Self::literals_and_reads`]): its definition's, where a statement
    /// computes it, and those of every column that definition reads, it
    /// copies, it is paired with, or it is a set operation's, a merge's or a
    /// correlation's input of. A column of a table holds no literal of the
    /// statement.
    fn reach(&mut self, mut columns: Vec<ColumnId>) {
        let classifier = self.classifier;
        let mut seen = BTreeSet::new();
        while let Some(column) = columns.pop() {
            if !seen.insert(column) {
                continue;
            }
            let defined: Vec<&ScalarExpr> = match classifier.gathered.definitions.get(&column) {
                Some(Definition::Expr(expr)) => vec![expr],
                Some(Definition::Call(args, named)) => args
                    .iter()
                    .chain(named.iter().map(|(_, expr)| expr))
                    .collect(),
                Some(Definition::Row { rows, at }) => row_values(rows, *at),
                None => Vec::new(),
            };
            for expr in defined {
                let read = self.literals_and_reads(expr);
                columns.extend(read);
            }
            columns.extend(classifier.body_column(column));
            match classifier
                .bindings
                .get(column)
                .map(|binding| &binding.origin)
            {
                Some(ColumnOrigin::SetOp { inputs }) => columns.extend(inputs),
                Some(ColumnOrigin::Merged { value, .. }) => columns.extend(value.sides()),
                Some(ColumnOrigin::OuterRef { outer_column, .. }) => columns.push(*outer_column),
                Some(
                    ColumnOrigin::Table { .. }
                    | ColumnOrigin::Unattributed { .. }
                    | ColumnOrigin::Computed { .. }
                    | ColumnOrigin::RecursiveRef { .. },
                )
                | None => {}
            }
        }
    }

    /// `left` and `right` are compared: each literal of either, of any
    /// kind, is a secret where the other reads one, as its value or as a
    /// value computed from it.
    fn compared(&mut self, left: &ScalarExpr, right: &ScalarExpr) {
        self.compared_with(left, right);
        self.compared_with(right, left);
    }

    /// `value` is compared with `other` ([`Self::compared`]).
    fn compared_with(&mut self, other: &ScalarExpr, value: &ScalarExpr) {
        if self.classifier.reads_secret(other) {
            self.mask_value(value);
        }
    }

    /// `left` is compared with the column at `at` of `query`
    /// ([`Self::compared`]).
    fn compared_with_query(&mut self, left: &ScalarExpr, query: &RelPlan, at: usize) {
        let Some(column) = query.positional_columns().at(at).column() else {
            return;
        };
        let classifier = self.classifier;
        if classifier.reads_secret(left) {
            self.mask_column(column);
        }
        if classifier.secret.contains(&column) {
            self.mask_value(left);
        }
    }

    /// A call's arguments, each with its name where it has one: an
    /// argument named for a secret is a secret's value.
    fn call<'e>(&mut self, arguments: impl Iterator<Item = (Option<&'e str>, &'e ScalarExpr)>) {
        for (name, expr) in arguments {
            if name.is_some_and(is_secret_name) {
                self.mask_value(expr);
            }
        }
    }

    /// Each argument of a call of `func`, a routine of the dialect, that
    /// the dialect's routine table gives as a credential
    /// ([`ArgumentUse::Credential`]) is a secret's value.
    fn credential_arguments(
        &mut self,
        func: &ResolvedFunc,
        args: &[ScalarExpr],
        named: &[(IdentKey, ScalarExpr)],
    ) {
        let reading = self.classifier.reading;
        let name = match func {
            ResolvedFunc::Resolved { id, .. } => match reading.functions.signature(*id) {
                Some(signature) => signature.display_name.clone(),
                None => return,
            },
            ResolvedFunc::Unresolved {
                raw_name,
                namespace: None,
                ..
            } => raw_name.clone(),
            ResolvedFunc::Unresolved { .. } => return,
        };
        let parts = crate::ir::lower::routine_name(&name);
        let parts: Vec<&str> = parts.iter().map(IdentKey::as_str).collect();
        let Some(routine) = reading.dialect.system_routine(&parts) else {
            return;
        };
        let written: Vec<(Option<&str>, &ScalarExpr)> = args
            .iter()
            .map(|expr| (None, expr))
            .chain(named.iter().map(|(name, expr)| (Some(name.as_str()), expr)))
            .collect();
        let uses = routine.argument_uses(
            &written
                .iter()
                .map(|(name, expr)| WrittenArgument {
                    name: *name,
                    value: written_value(expr),
                    // A credential is no use another argument's text chooses.
                    text: None,
                })
                .collect::<Vec<_>>(),
        );
        for ((_, expr), reads) in written.iter().zip(uses) {
            if reads == Some(ArgumentUse::Credential) {
                self.mask_value(expr);
            }
        }
    }

    /// The pairs of a call taking paths and the values set at them in turn
    /// from `from`: a value, of any kind, is a secret's where a key of its
    /// path names a secret, whatever follows it (`'$.pin[0]'`, `'{pin,0}'`).
    fn path_pairs(&mut self, args: &[ScalarExpr], from: usize) {
        let reading = self.classifier.reading;
        for pair in args.get(from..).unwrap_or_default().chunks(2) {
            if let [path, value] = pair {
                let keyed = string_text(path, reading).is_some_and(|path| {
                    path.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .any(|key| !key.is_empty() && is_secret_name(key))
                });
                if keyed {
                    self.mask_value(value);
                }
            }
        }
    }

    /// The pairs of a call taking keys and values in turn from `from`: a
    /// value, of any kind, is a secret's where its key names a secret.
    fn pairs(&mut self, args: &[ScalarExpr], from: usize) {
        let reading = self.classifier.reading;
        for pair in args.get(from..).unwrap_or_default().chunks(2) {
            if let [key, value] = pair {
                if string_text(key, reading).is_some_and(is_secret_name) {
                    self.mask_value(value);
                }
            }
        }
    }

    /// The pairs of a call of `func`, where the catalog says it takes keys
    /// and values in turn.
    fn constructed(&mut self, func: &ResolvedFunc, args: &[ScalarExpr]) {
        match self.classifier.reading.functions.argument_roles(func) {
            Some(ArgumentRoles::KeyValuePairs { from }) => self.pairs(args, from),
            Some(ArgumentRoles::PathValuePairs { from }) => self.path_pairs(args, from),
            Some(ArgumentRoles::Path { .. }) | None => {}
        }
    }
}

impl<'e> RelPlanVisitor<'e> for Evidence<'_, '_, '_> {
    fn visit_scalar_expr(&mut self, expr: &'e ScalarExpr) {
        match expr {
            ScalarExpr::BinOp {
                op, left, right, ..
            } => {
                if compares(*op) {
                    self.compared(left, right);
                }
            }
            ScalarExpr::OperatorChain {
                operands,
                operators,
                ..
            } => {
                // `operators[i]` joins the fold of `operands[..=i]` with
                // `operands[i + 1]`.
                let mut folded_reads = false;
                for (at, (op, right)) in operators.iter().zip(operands.iter().skip(1)).enumerate() {
                    folded_reads |= operands
                        .get(at)
                        .is_some_and(|left| self.classifier.reads_secret(left));
                    if !compares(*op) {
                        continue;
                    }
                    if folded_reads {
                        self.mask_value(right);
                    }
                    if self.classifier.reads_secret(right) {
                        for left in operands.iter().take(at + 1) {
                            self.mask_value(left);
                        }
                    }
                }
            }
            ScalarExpr::Like { expr, pattern, .. } => self.compared(expr, pattern),
            ScalarExpr::InList { expr, list, .. }
            | ScalarExpr::QuantifiedCmp {
                left: expr,
                right: QuantifiedRhs::List(list),
                ..
            } => {
                for item in list {
                    self.compared(expr, item);
                }
            }
            ScalarExpr::QuantifiedCmp {
                left,
                right: QuantifiedRhs::Subquery(query, _),
                ..
            } => self.compared_with_query(left, query, 0),
            ScalarExpr::QuantifiedCmp {
                right: QuantifiedRhs::Array(_),
                ..
            } => {}
            ScalarExpr::RowCmp { left, subquery, .. } => {
                for (at, element) in left.iter().enumerate() {
                    self.compared_with_query(element, subquery, at);
                }
            }
            ScalarExpr::Between {
                expr, low, high, ..
            } => {
                self.compared(expr, low);
                self.compared(expr, high);
            }
            ScalarExpr::Case {
                operand: Some(operand),
                branches,
                ..
            } => {
                for (when, _) in branches {
                    self.compared(operand, when);
                }
            }
            ScalarExpr::Row { elements, .. } => {
                self.call(elements.iter().map(|expr| (None, expr)));
            }
            ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                ..
            } => {
                self.call(
                    args.iter().map(|expr| (None, expr)).chain(
                        named_args
                            .iter()
                            .map(|(name, expr)| (Some(name.as_str()), expr)),
                    ),
                );
                self.constructed(func, args);
                self.credential_arguments(func, args, named_args);
            }
            ScalarExpr::WindowFn { call, .. } => {
                self.call(call.args.iter().map(|expr| (None, expr)));
            }
            ScalarExpr::Case { operand: None, .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => {}
        }
        walk_scalar_expr(self, expr);
    }
}

/// One walk of an expression, the plans it holds included, adding to
/// `secrets` the content span of each string literal, of the string of
/// each typed literal, and the span of each number and binary value.
struct Literals<'m, 'a> {
    reading: Reading<'a>,
    secrets: &'m mut BTreeSet<(u32, u32)>,
    /// Each variable or placeholder met, whose value is the secret.
    references: &'m mut BTreeSet<(u32, u32)>,
}

impl<'e> RelPlanVisitor<'e> for Literals<'_, '_> {
    fn visit_scalar_expr(&mut self, expr: &'e ScalarExpr) {
        if let Some(span) = string_literal_span(expr) {
            let content = string_literal_content(span, self.reading.source, self.reading.dialect);
            self.secrets.insert((content.start, content.end));
        }
        if let ScalarExpr::Lit { value, span } = expr {
            let masked = match value {
                // A typed literal (`DATE '…'`) is a string under its type's
                // name: the string is the value.
                Lit::Typed { .. } => Some(typed_literal_content(*span, self.reading)),
                Lit::Integer(_) | Lit::Float(_) | Lit::Bytes { .. } => Some(*span),
                // A variable or a placeholder is a name: what it holds is
                // the secret.
                Lit::Variant(_) | Lit::Variable { .. } => {
                    self.references.insert((span.start, span.end));
                    None
                }
                // A truth value or NULL holds no secret; a string is masked
                // by its content.
                Lit::Null | Lit::Default | Lit::Bool(_) | Lit::Str(_) => None,
            };
            if let Some(masked) = masked {
                self.secrets.insert((masked.start, masked.end));
            }
        }
        walk_scalar_expr(self, expr);
    }
}

/// The content of the string the typed literal written at `span` holds
/// (`DATE '…'`, `JSON '…'`), read as the dialect reads a string; `span`
/// where no string is written in it.
fn typed_literal_content(span: Span, reading: Reading<'_>) -> Span {
    let Some(text) = reading.source.get(span.start as usize..span.end as usize) else {
        return span;
    };
    let string = crate::ir::normalize::tokenize_in_force(text, reading.dialect)
        .tokens
        .into_iter()
        .find(|token| {
            matches!(
                token.kind,
                crate::lexer::TokenKind::Literal(crate::lexer::LiteralKind::String)
            )
        });
    match string {
        Some(token) => string_literal_content(
            Span {
                start: span.start + token.span.start,
                end: span.start + token.span.end,
            },
            reading.source,
            reading.dialect,
        ),
        None => span,
    }
}

/// One secret of a text: the bytes masked, the tokens that hold them, and
/// their text.
#[derive(Debug, Clone)]
struct Secret {
    span: Span,
    /// From the start of the first token that holds part of `span` to the
    /// end of the last.
    token: Span,
    text: String,
}

/// The values of one text with evidence that they are secrets (see the
/// module's documentation): what every report of the text masks, and the
/// only thing it masks. Every quote of the text ([`Self::quote`]) and every
/// fact string read from it ([`printing`]) asks it.
#[derive(Debug, Default)]
pub(crate) struct Secrets {
    /// The text the secrets are of.
    source: String,
    /// The text's significant tokens, in source order.
    tokens: Vec<Span>,
    /// In source order, none overlapping another. It grows as each
    /// statement is read ([`Self::add`]).
    secrets: std::cell::RefCell<Vec<Secret>>,
}

impl Secrets {
    /// The secrets of `source`, whose significant tokens are at `tokens`,
    /// at `spans`.
    pub(crate) fn new(source: &str, tokens: Vec<Span>, spans: &[Span]) -> Self {
        let secrets = Self {
            source: source.to_string(),
            tokens,
            secrets: std::cell::RefCell::default(),
        };
        secrets.add(spans);
        secrets
    }

    /// Add the secrets at `spans`.
    pub(crate) fn add(&self, spans: &[Span]) {
        let spans: Vec<Span> = spans
            .iter()
            .copied()
            .filter(|span| span.start < span.end)
            .collect();
        if spans.is_empty() {
            return;
        }
        let mut secrets = self.secrets.borrow_mut();
        let joined = joined_spans(
            secrets
                .iter()
                .map(|secret| secret.span)
                .chain(spans)
                .collect(),
        );
        *secrets = joined.into_iter().map(|span| self.secret(span)).collect();
    }

    /// The secret at `span`.
    fn secret(&self, span: Span) -> Secret {
        let first = self.tokens.partition_point(|token| token.end <= span.start);
        let holding = self.tokens[first..]
            .iter()
            .take_while(|token| token.start < span.end);
        let token = holding.fold(span, |token, held| Span {
            start: token.start.min(held.start),
            end: token.end.max(held.end),
        });
        let text = self
            .source
            .get(span.start as usize..span.end as usize)
            .unwrap_or_default()
            .to_string();
        Secret { span, token, text }
    }

    /// Whether the text holds no secret.
    pub(crate) fn is_empty(&self) -> bool {
        self.secrets.borrow().is_empty()
    }

    /// The span of each secret, in source order.
    pub(crate) fn masked_spans(&self) -> Vec<Span> {
        self.secrets
            .borrow()
            .iter()
            .map(|secret| secret.span)
            .collect()
    }

    /// [`Self::masked_spans`], those touching another joined with it: each
    /// is printed as one mask ([`masked_fixed`]).
    pub(crate) fn masked_runs(&self) -> Vec<Span> {
        let mut runs: Vec<Span> = Vec::new();
        for span in self.masked_spans() {
            match runs.last_mut() {
                Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
                Some(_) | None => runs.push(span),
            }
        }
        runs
    }

    /// `src`, the text, as a report prints it whole: each secret printed as
    /// one mask whatever its length ([`masked_fixed`]).
    pub(crate) fn quote_fixed(&self, src: &str) -> String {
        masked_fixed(src, 0, src.len(), &self.masked_runs()).into_owned()
    }

    /// `src`, the text, as a report quotes it: each secret overwritten with
    /// `*`, byte for byte, so each offset of the text is that of the quote.
    /// Borrowed where it holds none.
    pub(crate) fn quote<'a>(&self, src: &'a str) -> std::borrow::Cow<'a, str> {
        let masked = self.masked_spans();
        if masked.is_empty() {
            return std::borrow::Cow::Borrowed(src);
        }
        let mut bytes = src.as_bytes().to_vec();
        let len = bytes.len();
        for span in masked {
            let start = (span.start as usize).min(len);
            let end = (span.end as usize).min(len).max(start);
            for byte in &mut bytes[start..end] {
                *byte = b'*';
            }
        }
        // A masked range is all `*`; a span that splits a character
        // degrades to the replacement character, never to what it held.
        std::borrow::Cow::Owned(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// `text`, a value the text writes at `origin`, as a report prints it,
    /// where that differs: each secret meeting `origin` masked where `text`
    /// holds it, and `text` masked whole where it holds a secret it does
    /// not hold as written (a secret converted, or unescaped).
    fn printed_value(&self, origin: Span, text: &str) -> Option<String> {
        let secrets = self.secrets.borrow();
        let mut printed = std::borrow::Cow::Borrowed(text);
        for secret in secrets.iter().filter(|secret| meets(secret.span, origin)) {
            match mask_held(&printed, &secret.text) {
                Some(masked) => printed = std::borrow::Cow::Owned(masked),
                None if within(origin, secret.token) => return Some(super::MASKED_VALUE.into()),
                None => {}
            }
        }
        match printed {
            std::borrow::Cow::Owned(printed) => Some(printed),
            std::borrow::Cow::Borrowed(_) => None,
        }
    }

    /// `text`, made of text outside the statement that writes it, as a
    /// report prints it, where that differs: each secret of the text it
    /// holds masked.
    fn printed_elsewhere(&self, text: &str) -> Option<String> {
        let secrets = self.secrets.borrow();
        let mut printed: Option<String> = None;
        for secret in secrets.iter() {
            if let Some(masked) = mask_held(printed.as_deref().unwrap_or(text), &secret.text) {
                printed = Some(masked);
            }
        }
        printed
    }

    /// `facts`, a statement's, as a report prints them: each credential
    /// value masked ([`super::StatementFacts::mask_credential_values`]) and
    /// each value holding a secret masked ([`printing`]). A name, and text
    /// the engine makes, print as they are.
    pub(crate) fn printed(
        self: &std::rc::Rc<Self>,
        facts: &super::StatementFacts,
    ) -> Result<super::StatementFacts, serde_json::Error> {
        self.printed_or_unchanged(facts).map(|(printed, _)| printed)
    }

    /// [`Self::printed`], and whether it may differ from `facts`.
    fn printed_or_unchanged(
        self: &std::rc::Rc<Self>,
        facts: &super::StatementFacts,
    ) -> Result<(super::StatementFacts, bool), serde_json::Error> {
        let mut printed = facts.clone();
        let values = printed.mask_credential_values();
        if values.is_empty() && !self.masks_a_string_of(facts) {
            return Ok((printed, false));
        }
        let written = printing(self, || serde_json::to_value(&printed))?;
        serde_json::from_value(written).map(|printed| (printed, true))
    }

    /// Whether printing `facts` masks a string. A fact that cannot be
    /// serialized is taken to.
    fn masks_a_string_of(self: &std::rc::Rc<Self>, facts: &super::StatementFacts) -> bool {
        if self.is_empty() {
            return false;
        }
        let before = MASKED_IN_PRINT.with(|masked| masked.replace(false));
        let written = printing(self, || serde_json::to_writer(std::io::sink(), facts));
        let masked = MASKED_IN_PRINT.with(|masked| masked.replace(before));
        masked || written.is_err()
    }

    /// The strings of `written`, the serialized `facts` of a statement,
    /// that a report masks where it prints `facts` ([`Self::printed`]),
    /// each by the value that holds it, with its masked text.
    pub(crate) fn quoting_strings(
        self: &std::rc::Rc<Self>,
        facts: &super::StatementFacts,
        written: &serde_json::Value,
    ) -> QuotingStrings {
        let mut by_node = std::collections::HashMap::new();
        let printed = match self.printed_or_unchanged(facts) {
            // Printed as written: no string differs.
            Ok((_, false)) => return QuotingStrings { by_node },
            Ok((printed, true)) => {
                #[cfg(test)]
                MASKED_COPIES.with(|copies| copies.set(copies.get() + 1));
                serde_json::to_value(&printed)
            }
            Err(e) => Err(e),
        };
        match printed {
            Ok(printed) => differing_strings(written, &printed, &mut by_node),
            // Facts that cannot be printed are masked whole.
            Err(_) => mask_every_string(written, &mut by_node),
        }
        QuotingStrings { by_node }
    }
}

/// Whether `a` and `b` share a byte.
fn meets(a: Span, b: Span) -> bool {
    a.start < b.end && b.start < a.end
}

/// Whether `inner` lies inside `outer`.
fn within(inner: Span, outer: Span) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// `text` with each occurrence of `secret` masked, ASCII case aside, where
/// it holds one; a secret of one or two characters only where it stands
/// alone, not inside a word. `None` where it holds none.
fn mask_held(text: &str, secret: &str) -> Option<String> {
    if secret.is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let needle = secret.to_ascii_lowercase();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut runs: Vec<Span> = Vec::new();
    for (at, found) in lower.match_indices(&needle) {
        let end = at + found.len();
        let alone = needle.chars().count() > 2
            || (!word(lower[..at].chars().next_back()) && !word(lower[end..].chars().next()));
        if alone {
            runs.push(Span {
                start: at as u32,
                end: end as u32,
            });
        }
    }
    if runs.is_empty() {
        return None;
    }
    Some(masked_fixed(text, 0, text.len(), &joined_spans(runs)).into_owned())
}

/// `text[from..to]`, `text` a text or a quote of it that keeps its offsets,
/// with what each of `runs` (in source order, none touching another) covers
/// of it printed as one mask, `****`, whatever its length: a masked value
/// tells nothing of its length. The line breaks a run covers are kept after
/// its mask, so every line after it keeps its number. Borrowed where no run
/// meets the range; a bound that is not a char boundary is moved back to
/// one.
pub(crate) fn masked_fixed<'a>(
    text: &'a str,
    from: usize,
    to: usize,
    runs: &[Span],
) -> std::borrow::Cow<'a, str> {
    let boundary = |at: usize| {
        let mut at = at.min(text.len());
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        at
    };
    let (from, to) = (boundary(from), boundary(to));
    let to = to.max(from);
    let first = runs.partition_point(|run| run.end as usize <= from);
    let mut meeting = runs[first..]
        .iter()
        .take_while(|run| (run.start as usize) < to)
        .peekable();
    if meeting.peek().is_none() {
        return std::borrow::Cow::Borrowed(&text[from..to]);
    }
    let mut out = String::with_capacity(to - from);
    let mut at = from;
    for run in meeting {
        let start = boundary((run.start as usize).max(at));
        let end = boundary((run.end as usize).min(to)).max(start);
        out.push_str(&text[at..start]);
        out.push_str(super::MASKED_VALUE);
        out.extend(text[start..end].chars().filter(|c| *c == '\n'));
        at = end;
    }
    out.push_str(&text[at..to]);
    std::borrow::Cow::Owned(out)
}

/// Where a report prints a statement's facts from: the secrets of the
/// text.
#[derive(Clone, Copy)]
pub(crate) struct PrintedAt<'a> {
    pub(crate) secrets: &'a std::rc::Rc<Secrets>,
}

impl PrintedAt<'_> {
    /// [`Secrets::quoting_strings`] of the statement.
    pub(crate) fn quoting_strings(
        self,
        facts: &super::StatementFacts,
        written: &serde_json::Value,
    ) -> QuotingStrings {
        self.secrets.quoting_strings(facts, written)
    }
}

std::thread_local! {
    /// The secrets of the text whose facts this thread is printing
    /// ([`printing`]).
    static PRINTING: std::cell::RefCell<Option<std::rc::Rc<Secrets>>> =
        const { std::cell::RefCell::new(None) };
    /// Whether a string serialized inside [`printing`] was masked.
    static MASKED_IN_PRINT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `print` with `secrets` the secrets of the text its facts are printed
/// from: a value serialized inside it is printed as [`printed_text`] says.
pub(crate) fn printing<R>(secrets: &std::rc::Rc<Secrets>, print: impl FnOnce() -> R) -> R {
    struct Restore(Option<std::rc::Rc<Secrets>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let before = self.0.take();
            PRINTING.with(|printing| *printing.borrow_mut() = before);
        }
    }
    let before = PRINTING.with(|printing| printing.borrow_mut().replace(secrets.clone()));
    let _restore = Restore(before);
    print()
}

/// `text`, a value the source writes at `origin`, as it is serialized
/// inside [`printing`], where that differs from `text`: each secret meeting
/// `origin` masked ([`Secrets::printed_value`]). Outside [`printing`], or
/// where the value holds no secret, `None`.
pub(crate) fn printed_text(origin: Option<Span>, text: &str) -> Option<String> {
    let origin = origin?;
    let printed = PRINTING.with(|printing| {
        printing
            .borrow()
            .as_ref()
            .and_then(|secrets| secrets.printed_value(origin, text))
    });
    if printed.is_some() {
        MASKED_IN_PRINT.with(|any| any.set(true));
    }
    printed
}

/// `text`, made of text outside the statement that writes it, as it is
/// serialized inside [`printing`], where that differs from `text`
/// ([`Secrets::printed_elsewhere`]).
pub(crate) fn printed_elsewhere(text: &str) -> Option<String> {
    let printed = PRINTING.with(|printing| {
        printing
            .borrow()
            .as_ref()
            .and_then(|secrets| secrets.printed_elsewhere(text))
    });
    if printed.is_some() {
        MASKED_IN_PRINT.with(|any| any.set(true));
    }
    printed
}

/// `spans` in source order, each run of overlapping spans joined into one.
fn joined_spans(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|span| (span.start, span.end));
    let mut joined: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match joined.last_mut() {
            Some(last) if span.start < last.end => last.end = last.end.max(span.end),
            Some(_) | None => joined.push(span),
        }
    }
    joined
}

/// Each string of `written`, by the value that holds it, masked.
fn mask_every_string(
    written: &serde_json::Value,
    by_node: &mut std::collections::HashMap<*const serde_json::Value, String>,
) {
    use serde_json::Value;
    match written {
        Value::String(_) => {
            by_node.insert(written as *const Value, super::MASKED_VALUE.to_string());
        }
        Value::Array(items) => {
            for item in items {
                mask_every_string(item, by_node);
            }
        }
        Value::Object(fields) => {
            for field in fields.values() {
                mask_every_string(field, by_node);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Each string of `written` whose place in `printed`, the same value with
/// strings masked, holds another string, by the value that holds it, with
/// that string.
fn differing_strings(
    written: &serde_json::Value,
    printed: &serde_json::Value,
    by_node: &mut std::collections::HashMap<*const serde_json::Value, String>,
) {
    use serde_json::Value;
    match (written, printed) {
        (Value::String(text), Value::String(masked)) => {
            if text != masked {
                by_node.insert(written as *const Value, masked.clone());
            }
        }
        (Value::Array(items), Value::Array(masked)) => {
            for (item, masked) in items.iter().zip(masked) {
                differing_strings(item, masked, by_node);
            }
        }
        (Value::Object(fields), Value::Object(masked)) => {
            for (key, field) in fields {
                match masked.get(key) {
                    Some(masked) => differing_strings(field, masked, by_node),
                    // A value the printed facts hold no more (a number
                    // masked whole) is masked.
                    None => {
                        by_node.insert(field as *const Value, super::MASKED_VALUE.to_string());
                    }
                }
            }
        }
        // A number printed as something else is masked.
        (Value::Number(_), printed) if printed != written => {
            by_node.insert(written as *const Value, super::MASKED_VALUE.to_string());
        }
        (Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_), _)
        | (Value::Array(_) | Value::Object(_), _) => {}
    }
}

#[cfg(test)]
std::thread_local! {
    /// How many masked copies of facts this thread has serialized.
    static MASKED_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many masked copies of facts this thread has serialized
/// ([`Secrets::quoting_strings`]).
#[cfg(test)]
pub(crate) fn masked_copies_serialized() -> usize {
    MASKED_COPIES.with(std::cell::Cell::get)
}

/// The strings of a statement's serialized facts that hold a secret, each
/// by the value that holds it ([`Secrets::quoting_strings`]), with its
/// masked text.
#[derive(Default)]
pub(crate) struct QuotingStrings {
    by_node: std::collections::HashMap<*const serde_json::Value, String>,
}

impl QuotingStrings {
    /// The masked text of `node`, a value of the serialized facts these
    /// strings were read from, where it is a string that holds a secret.
    pub(crate) fn masked(&self, node: &serde_json::Value) -> Option<&str> {
        self.by_node
            .get(&(node as *const serde_json::Value))
            .map(String::as_str)
    }

    /// `node`, a value of the serialized facts these strings were read
    /// from, with each string under it that holds a secret masked.
    pub(crate) fn masked_value(&self, node: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        if let Some(text) = self.masked(node) {
            return Value::String(text.to_string());
        }
        match node {
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.masked_value(item)).collect())
            }
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .map(|(key, field)| (key.clone(), self.masked_value(field)))
                    .collect(),
            ),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => node.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{mask_held, Secrets, Span};

    fn span(start: u32, end: u32) -> Span {
        Span { start, end }
    }

    // Secrets that overlap are one secret, masked as one.
    #[test]
    fn overlapping_secrets_are_one() {
        let source = "SET password = 'hunter2';";
        let secrets = Secrets::new(source, vec![span(16, 23)], &[span(16, 23), span(18, 20)]);
        assert_eq!(secrets.masked_spans(), vec![span(16, 23)]);
        assert_eq!(secrets.quote_fixed(source), "SET password = '****';");
    }

    // A value holding a secret prints with the secret masked; a secret of
    // one or two characters is masked only where it stands alone.
    #[test]
    fn a_value_prints_with_each_secret_it_holds_masked() {
        assert_eq!(
            mask_held("https://u:Hunter2@host", "hunter2").as_deref(),
            Some("https://u:****@host")
        );
        assert_eq!(
            mask_held("flag = 'Y'", "y").as_deref(),
            Some("flag = '****'")
        );
        assert_eq!(mask_held("YEAR", "y"), None);
        assert_eq!(mask_held("active", "hunter2"), None);
    }
}
