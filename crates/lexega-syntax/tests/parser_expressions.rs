// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// Expression parsing tests
// Tests for IS NULL, CASE expressions, and other complex expressions
use expression_walk::{parts, Part};
use lexega_syntax::ast::{
    AstPipeGrouping, AstPipeOperatorKind, AstProjectionKind, ProjectionItemKind,
};
use lexega_syntax::{
    dialect_from_name, parse_sql, parse_sql_with_dialect, AstExpr, AstQuery, AstStmt, Span,
};
use std::path::{Path, PathBuf};

// IS NULL / IS NOT NULL expression tests

#[test]
fn test_is_null_in_if_condition() {
    let src = r#"
CREATE OR REPLACE FUNCTION test_func(years INTEGER)
RETURNS NUMBER
LANGUAGE SQL
AS
BEGIN
    IF (years IS NULL) THEN
        RETURN 0;
    END IF;
    
    RETURN years;
END;
"#;

    let script = parse_sql(src);
    assert!(script.is_ok(), "failed to parse IS NULL in IF condition");
}

#[test]
fn test_is_null_in_complex_function() {
    let src = r#"
CREATE OR REPLACE FUNCTION calculate_bonus(employee_id INTEGER, base_salary NUMBER)
RETURNS NUMBER
LANGUAGE SQL
AS
DECLARE
    years_of_service INTEGER;
    performance_rating NUMBER;
    bonus NUMBER DEFAULT 0;
    bonus_pct NUMBER;
BEGIN
    -- Get employee info
    SELECT DATEDIFF(year, hire_date, CURRENT_DATE()), last_performance_rating
    INTO years_of_service, performance_rating
    FROM employees
    WHERE id = :employee_id;
    
    -- Check for NULL
    IF (years_of_service IS NULL) THEN
        RETURN 0;
    END IF;
    
    -- Calculate bonus percentage
    CASE
        WHEN years_of_service < 2 THEN
            LET bonus_pct := 0.03;
        WHEN years_of_service < 5 THEN
            LET bonus_pct := 0.05;
        WHEN years_of_service < 10 THEN
            LET bonus_pct := 0.08;
        ELSE
            LET bonus_pct := 0.12;
    END CASE;
    
    -- Adjust for performance
    IF (performance_rating >= 4.5) THEN
        LET bonus_pct := bonus_pct * 1.5;
    ELSIF (performance_rating >= 3.5) THEN
        LET bonus_pct := bonus_pct * 1.2;
    ELSIF (performance_rating < 2.0) THEN
        LET bonus_pct := bonus_pct * 0.5;
    END IF;
    
    LET bonus := base_salary * bonus_pct;
    
    -- Cap bonus at 20% of salary
    IF (bonus > base_salary * 0.20) THEN
        LET bonus := base_salary * 0.20;
    END IF;
    
    RETURN bonus;
END;
"#;

    let script = parse_sql(src);
    assert!(
        script.is_ok(),
        "failed to parse IS NULL in complex function"
    );
}

#[test]
fn a_collation_named_by_a_name_or_a_string_is_read() {
    use lexega_syntax::dialect::{databricks, mssql, mysql, postgres, snowflake};
    use lexega_syntax::{
        format_sql_with_config, parse_sql_with_dialect, verify_formatting_safe_with_dialect,
        FormatterConfig,
    };

    for (dialect, sql) in [
        (mssql(), "SELECT id FROM t WHERE c COLLATE Latin1_General_CS_AS = 'x'"),
        (mssql(), "SELECT c COLLATE Latin1_General_CI_AS AS n FROM t"),
        (
            mssql(),
            "SELECT a.id FROM a JOIN b ON a.c COLLATE DATABASE_DEFAULT = b.c COLLATE DATABASE_DEFAULT",
        ),
        (mysql(), "SELECT id FROM t WHERE c = 'x' COLLATE utf8mb4_bin"),
        (mysql(), "SELECT id FROM t WHERE c = _utf8mb4'x' COLLATE utf8mb4_bin"),
        (postgres(), "SELECT id FROM t ORDER BY c COLLATE \"C\""),
        (databricks(), "SELECT id FROM t WHERE c COLLATE UTF8_LCASE = 'x'"),
        (snowflake(), "SELECT id FROM t WHERE c COLLATE 'en-ci' = 'x'"),
    ] {
        let script = parse_sql_with_dialect(sql, dialect.as_ref()).expect("parses");
        assert_eq!(script.stmts.len(), 1, "{sql}: {:?}", script.stmts);
        let tree = format!("{:?}", script.stmts[0]);
        assert!(tree.contains("Collate {"), "{sql}: {tree}");
        assert!(!tree.contains("Error {"), "{sql}: {tree}");
        let config = FormatterConfig { dialect, ..Default::default() };
        let formatted = format_sql_with_config(sql, &config).expect("formats");
        verify_formatting_safe_with_dialect(sql, &formatted, config.dialect.as_ref())
            .unwrap_or_else(|e| panic!("{sql} -> {formatted}: {e}"));
    }
}

/// The elements `row_elements` reads of the one item `SELECT <expr>` projects.
fn row_element_count(expr: &str) -> Option<usize> {
    use lexega_syntax::ast::{AstProjectionKind, AstQuery, AstStmt, ProjectionItemKind};
    let sql = format!("SELECT {expr}");
    let script = parse_sql(&sql).expect("parses");
    let Some(AstStmt::Query(AstQuery::Select(select))) = script.stmts.first() else {
        panic!("{sql}: not a SELECT");
    };
    let AstProjectionKind::Columns(items) = &select.projection.kind else {
        panic!("{sql}: no column list");
    };
    let ProjectionItemKind::SelectItem(item) = &items[0].kind else {
        panic!("{sql}: no select item");
    };
    item.expr.row_elements(&sql).map(|elements| elements.len())
}

#[test]
fn a_row_is_a_parenthesised_list_or_a_row_call_without_modifiers() {
    for (expr, expected) in [
        ("(a, b)", Some(2)),
        ("ROW(a, b, 'c')", Some(3)),
        ("row(a, b)", Some(2)),
        ("ROW(DISTINCT a, b)", None),
        ("ROW(a => 1, b)", None),
        ("COALESCE(a, b)", None),
        ("a", None),
    ] {
        assert_eq!(row_element_count(expr), expected, "{expr}");
    }
}

// The span of an expression is the text it is written over: a column's
// from its qualifier, and, in every fixture read in each dialect, a part
// of an expression inside it.

mod expression_walk {
    //! The expressions of a parsed script, each with the expression it is
    //! written in: those of queries, DML, and the scripting statements that
    //! hold a condition or a value, at any depth, the queries an expression
    //! holds included, and those of every statement body a statement holds
    //! ([`AstStmt::bodies`]). A statement of any other kind gives none of its
    //! own.

    use lexega_syntax::ast::*;

    /// An expression, with the expression it is a part of: `None` for one a
    /// statement holds directly.
    pub struct Part<'a> {
        pub expr: &'a AstExpr,
        pub parent: Option<&'a AstExpr>,
    }

    /// Every [`Part`] of `stmts`, parents before their parts.
    pub fn parts(stmts: &[AstStmt]) -> Vec<Part<'_>> {
        let mut out = Vec::new();
        for stmt in stmts {
            stmt_parts(stmt, &mut out);
        }
        out
    }

    fn query_parts<'a>(query: &'a AstQuery, out: &mut Vec<Part<'a>>) {
        match query {
            AstQuery::Select(select) => select_parts(select, out),
            AstQuery::Set(set) => {
                with_parts(set.with_clause.as_deref(), out);
                for query in set.queries() {
                    query_parts(query, out);
                }
                tail_parts(
                    set.order_by.as_deref(),
                    set.limit.as_deref(),
                    set.offset.as_deref(),
                    out,
                );
                query_tail_parts(set.outer_tail.as_deref(), out);
            }
            AstQuery::Values(values) => {
                with_parts(values.with_clause.as_deref(), out);
                rows_parts(&values.values.rows, out);
                tail_parts(
                    values.order_by.as_deref(),
                    values.limit.as_deref(),
                    values.offset.as_deref(),
                    out,
                );
                query_tail_parts(values.outer_tail.as_deref(), out);
            }
            AstQuery::Pipe(pipe) => pipe_parts(pipe, out),
        }
    }

    fn stmt_parts<'a>(stmt: &'a AstStmt, out: &mut Vec<Part<'a>>) {
        if let AstStmt::Query(query) = stmt {
            query_parts(query, out);
        } else if let AstStmt::Insert(insert) = stmt {
            with_parts(insert.with_clause.as_ref(), out);
            roots(&insert.columns, out);
            rows_parts(&insert.values_rows, out);
            if let Some(query) = &insert.query {
                stmt_parts(query, out);
            }
            for (_, value) in &insert.set_assignments {
                root(value, out);
            }
            if let Some(conflict) = &insert.on_conflict {
                match &conflict.action {
                    AstConflictAction::DoNothing(_) => {}
                    AstConflictAction::DoUpdate {
                        set_items,
                        where_clause,
                        ..
                    } => {
                        assignment_parts(set_items, out);
                        if let Some(predicate) = where_clause {
                            root(predicate, out);
                        }
                    }
                }
            }
            returning_parts(insert.returning.as_ref(), out);
        } else if let AstStmt::Update(update) = stmt {
            with_parts(update.with_clause.as_ref(), out);
            if let Some(target) = &update.target_table {
                table_ref_parts(target, out);
            }
            assignment_parts(&update.set_assignments, out);
            for source in update.from.iter().chain(&update.additional_targets) {
                table_ref_parts(source, out);
            }
            if let Some(predicate) = &update.where_clause {
                root(predicate, out);
            }
            tail_parts(
                update.order_by.as_deref(),
                update.limit.as_deref(),
                None,
                out,
            );
            returning_parts(update.returning.as_ref(), out);
        } else if let AstStmt::Delete(delete) = stmt {
            with_parts(delete.with_clause.as_ref(), out);
            if let Some(target) = &delete.target_table {
                table_ref_parts(target, out);
            }
            for source in delete
                .targets
                .iter()
                .chain(&delete.from_rest)
                .chain(&delete.using)
            {
                table_ref_parts(source, out);
            }
            if let Some(predicate) = &delete.where_clause {
                root(predicate, out);
            }
            tail_parts(
                delete.order_by.as_deref(),
                delete.limit.as_deref(),
                None,
                out,
            );
            returning_parts(delete.returning.as_ref(), out);
        } else if let AstStmt::Merge(merge) = stmt {
            with_parts(merge.with_clause.as_ref(), out);
            if let Some(source) = &merge.using_table_ref {
                table_ref_parts(source, out);
            }
            if let Some(source) = &merge.using_subquery {
                stmt_parts(source, out);
            }
            if let Some(on) = &merge.on_condition {
                root(on, out);
            }
            for clause in &merge.clauses {
                if let Some(condition) = &clause.and_condition {
                    root(condition, out);
                }
                match &clause.action {
                    AstMergeActionKind::UpdateSet { assignments, .. } => {
                        assignment_parts(assignments, out);
                    }
                    AstMergeActionKind::InsertValues {
                        columns, values, ..
                    } => {
                        roots(columns, out);
                        roots(values, out);
                    }
                    AstMergeActionKind::DoNothing { .. }
                    | AstMergeActionKind::UpdateAllByName { .. }
                    | AstMergeActionKind::UpdateSetStar { .. }
                    | AstMergeActionKind::Delete { .. }
                    | AstMergeActionKind::InsertAllByName { .. }
                    | AstMergeActionKind::InsertStar { .. }
                    | AstMergeActionKind::InsertRow { .. }
                    | AstMergeActionKind::InsertDefaultValues { .. }
                    | AstMergeActionKind::Unread(_) => {}
                }
            }
            returning_parts(merge.returning.as_ref(), out);
        } else if let AstStmt::CreateView(view) = stmt {
            if let Some(Ok(query)) = &view.query {
                stmt_parts(query, out);
            }
        } else if let AstStmt::CreateTable(table) = stmt {
            if let Some(Ok(query)) = &table.ctas_query {
                stmt_parts(query, out);
            }
            if let Some(keys) = &table.cluster_by_exprs {
                roots(keys, out);
            }
        } else if let AstStmt::If(branches) = stmt {
            for branch in &branches.branches {
                root(&branch.condition, out);
            }
        } else if let AstStmt::MssqlIf(branch) = stmt {
            root(&branch.condition, out);
        } else if let AstStmt::While(looped) = stmt {
            root(&looped.condition, out);
        } else if let AstStmt::SetVariable { values, .. } = stmt {
            roots(values, out);
        } else if let AstStmt::Assign { expr, .. } | AstStmt::Let { expr, .. } = stmt {
            root(expr, out);
        } else if let AstStmt::Return {
            expr: Some(expr), ..
        } = stmt
        {
            root(expr, out);
        }
        for body in stmt.bodies() {
            for inner in body.stmts {
                stmt_parts(inner, out);
            }
        }
    }

    fn select_parts<'a>(select: &'a AstSelect, out: &mut Vec<Part<'a>>) {
        with_parts(select.with_clause.as_deref(), out);
        match &select.projection.kind {
            AstProjectionKind::Star(star) => {
                for item in star.replace.iter().flat_map(|replace| &replace.items) {
                    root(&item.expr, out);
                }
            }
            AstProjectionKind::Columns(items) => {
                for item in items {
                    projection_item_parts(item, out);
                }
            }
        }
        for item in &select.from {
            match &item.kind {
                FromItemKind::TableRef(table) => table_ref_parts(table, out),
                FromItemKind::JinjaBlock(_) | FromItemKind::JinjaTableName(_) => {}
            }
        }
        for clause in [&select.where_clause, &select.having, &select.qualify]
            .into_iter()
            .flatten()
        {
            root(&clause.expr, out);
            for (_, expr) in &clause.continuation_fragments {
                root(expr, out);
            }
        }
        if let Some(group_by) = &select.group_by {
            match &group_by.variant {
                AstGroupByVariant::Standard(items) => group_items_parts(items, out),
                AstGroupByVariant::Elements(elements) => {
                    for element in elements {
                        match &element.kind {
                            AstGroupElementKind::Expr(item) => root(&item.expr, out),
                            AstGroupElementKind::Cube { items, .. }
                            | AstGroupElementKind::Rollup { items, .. } => {
                                group_items_parts(items, out)
                            }
                            AstGroupElementKind::GroupingSets { sets, .. } => {
                                for set in sets {
                                    group_items_parts(&set.items, out);
                                }
                            }
                            AstGroupElementKind::EmptySet => {}
                        }
                    }
                }
                AstGroupByVariant::All | AstGroupByVariant::JinjaPlaceholder(_) => {}
            }
        }
        tail_parts(
            select.order_by.as_deref(),
            select.limit.as_deref(),
            select.offset.as_deref(),
            out,
        );
        query_tail_parts(select.outer_tail.as_deref(), out);
    }

    fn pipe_parts<'a>(pipe: &'a AstPipeQuery, out: &mut Vec<Part<'a>>) {
        with_parts(pipe.with_clause.as_deref(), out);
        match &pipe.input {
            AstPipeInput::From { items, .. } => {
                for item in items {
                    match &item.kind {
                        FromItemKind::TableRef(table) => table_ref_parts(table, out),
                        FromItemKind::JinjaBlock(_) | FromItemKind::JinjaTableName(_) => {}
                    }
                }
            }
            AstPipeInput::Query(query) => query_parts(query, out),
        }
        let keys = |grouping: Option<&'a AstPipeGrouping>, out: &mut Vec<Part<'a>>| match grouping {
            Some(AstPipeGrouping::Keys { keys, .. }) => {
                for key in keys {
                    root(&key.expr, out);
                }
            }
            Some(AstPipeGrouping::Shared { group_by, .. }) => match &group_by.variant {
                AstGroupByVariant::Standard(items) => group_items_parts(items, out),
                AstGroupByVariant::Elements(elements) => {
                    for element in elements {
                        match &element.kind {
                            AstGroupElementKind::Expr(item) => root(&item.expr, out),
                            AstGroupElementKind::Cube { items, .. }
                            | AstGroupElementKind::Rollup { items, .. } => {
                                group_items_parts(items, out)
                            }
                            AstGroupElementKind::GroupingSets { sets, .. } => {
                                for set in sets {
                                    group_items_parts(&set.items, out);
                                }
                            }
                            AstGroupElementKind::EmptySet => {}
                        }
                    }
                }
                AstGroupByVariant::All | AstGroupByVariant::JinjaPlaceholder(_) => {}
            },
            None => {}
        };
        for operator in &pipe.operators {
            match &operator.kind {
                AstPipeOperatorKind::Select(select) => {
                    for item in &select.items {
                        projection_item_parts(item, out);
                    }
                    keys(select.group_by.as_ref(), out);
                }
                AstPipeOperatorKind::Extend(extend) => {
                    for item in &extend.items {
                        projection_item_parts(item, out);
                    }
                }
                AstPipeOperatorKind::Set { assignments, .. } => assignment_parts(assignments, out),
                AstPipeOperatorKind::Where { predicate, .. } => root(predicate, out),
                AstPipeOperatorKind::Limit(AstPipeLimit::Limit { count, offset, .. }) => {
                    root(count, out);
                    if let Some(offset) = offset {
                        root(&offset.skip, out);
                    }
                }
                AstPipeOperatorKind::Limit(AstPipeLimit::Offset(offset)) => root(&offset.skip, out),
                AstPipeOperatorKind::Aggregate(aggregate) => {
                    for item in &aggregate.items {
                        root(&item.expr, out);
                    }
                    keys(aggregate.grouping.as_ref(), out);
                }
                AstPipeOperatorKind::OrderBy(order_by) => {
                    tail_parts(Some(order_by), None, None, out)
                }
                AstPipeOperatorKind::Join(joins) => {
                    for join in joins {
                        table_ref_parts(&join.right, out);
                        match &join.constraint {
                            AstJoinConstraint::On(on) => root(on, out),
                            AstJoinConstraint::Using(_) | AstJoinConstraint::None => {}
                        }
                    }
                }
                AstPipeOperatorKind::SetOperation(set) => {
                    for query in &set.queries {
                        query_parts(query, out);
                    }
                }
                AstPipeOperatorKind::Call { call, .. } => root(call, out),
                AstPipeOperatorKind::With(with) => with_parts(Some(with), out),
                AstPipeOperatorKind::Drop { .. }
                | AstPipeOperatorKind::Rename { .. }
                | AstPipeOperatorKind::As { .. }
                | AstPipeOperatorKind::Distinct { .. }
                | AstPipeOperatorKind::TableSample(_)
                | AstPipeOperatorKind::Pivot { .. }
                | AstPipeOperatorKind::Unpivot { .. }
                | AstPipeOperatorKind::MatchRecognize(_) => {}
            }
        }
    }

    fn projection_item_parts<'a>(item: &'a ProjectionItem, out: &mut Vec<Part<'a>>) {
        match &item.kind {
            ProjectionItemKind::SelectItem(select_item) => root(&select_item.expr, out),
            ProjectionItemKind::JinjaBlock(block) => {
                let branches = block
                    .then_items
                    .iter()
                    .chain(block.elif_branches.iter().flat_map(|branch| &branch.items))
                    .chain(block.else_branch.iter().flat_map(|branch| &branch.items));
                for inner in branches {
                    projection_item_parts(inner, out);
                }
            }
        }
    }

    fn table_ref_parts<'a>(table: &'a AstTableRef, out: &mut Vec<Part<'a>>) {
        match &table.source {
            AstTableSource::Named(_) | AstTableSource::Stage(_) | AstTableSource::RowsFrom(_) => {}
            AstTableSource::Subquery(source) => stmt_parts(&source.query, out),
            AstTableSource::Values(source) => rows_parts(&source.values.rows, out),
            AstTableSource::TableFunction(source) => {
                if let Some(call) = &source.call {
                    root(call, out);
                }
            }
            AstTableSource::Joined(source) => table_ref_parts(&source.table, out),
            AstTableSource::SemanticView(source) => {
                let items = source
                    .metrics
                    .iter()
                    .chain(&source.facts)
                    .chain(&source.dimensions);
                for item in items {
                    root(&item.expr, out);
                }
                if let Some(filter) = &source.filter {
                    root(filter, out);
                }
                for variable in &source.variables {
                    root(&variable.value, out);
                }
            }
        }
        for join in table.joins.iter() {
            table_ref_parts(&join.right, out);
            match &join.constraint {
                AstJoinConstraint::On(on) => root(on, out),
                AstJoinConstraint::Using(_) | AstJoinConstraint::None => {}
            }
        }
    }

    fn with_parts<'a>(with: Option<&'a AstWithClause>, out: &mut Vec<Part<'a>>) {
        for cte in with.iter().flat_map(|with| &with.ctes) {
            match cte {
                CteItem::Cte(cte) => stmt_parts(&cte.query, out),
                CteItem::JinjaBlock(block) => {
                    for fragment in &block.then_ctes {
                        stmt_parts(&fragment.query, out);
                    }
                }
            }
        }
    }

    fn tail_parts<'a>(
        order_by: Option<&'a AstOrderBy>,
        limit: Option<&'a AstExpr>,
        offset: Option<&'a AstExpr>,
        out: &mut Vec<Part<'a>>,
    ) {
        for item in order_by.iter().flat_map(|order_by| &order_by.items) {
            root(&item.expr, out);
        }
        for expr in limit.into_iter().chain(offset) {
            root(expr, out);
        }
    }

    fn query_tail_parts<'a>(tail: Option<&'a AstQueryTail>, out: &mut Vec<Part<'a>>) {
        if let Some(tail) = tail {
            tail_parts(
                tail.order_by.as_deref(),
                tail.limit.as_deref(),
                tail.offset.as_deref(),
                out,
            );
        }
    }

    fn group_items_parts<'a>(items: &'a [AstGroupItem], out: &mut Vec<Part<'a>>) {
        for item in items {
            root(&item.expr, out);
        }
    }

    fn rows_parts<'a>(rows: &'a [Vec<AstExpr>], out: &mut Vec<Part<'a>>) {
        for row in rows {
            roots(row, out);
        }
    }

    fn assignment_parts<'a>(assignments: &'a [AstSetAssignment], out: &mut Vec<Part<'a>>) {
        for assignment in assignments {
            root(&assignment.column, out);
            root(&assignment.value, out);
        }
    }

    fn returning_parts<'a>(returning: Option<&'a AstReturning>, out: &mut Vec<Part<'a>>) {
        for item in returning.iter().flat_map(|returning| &returning.items) {
            root(&item.expr, out);
        }
    }

    fn roots<'a>(exprs: &'a [AstExpr], out: &mut Vec<Part<'a>>) {
        for expr in exprs {
            root(expr, out);
        }
    }

    fn root<'a>(expr: &'a AstExpr, out: &mut Vec<Part<'a>>) {
        expr_parts(expr, None, out);
    }

    fn expr_parts<'a>(expr: &'a AstExpr, parent: Option<&'a AstExpr>, out: &mut Vec<Part<'a>>) {
        out.push(Part { expr, parent });
        let mut exprs: Vec<&'a AstExpr> = Vec::new();
        let mut stmts: Vec<&'a AstStmt> = Vec::new();
        match expr {
            AstExpr::Ident { .. }
            | AstExpr::Literal { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::Placeholder { .. }
            | AstExpr::JinjaPlaceholder { .. }
            | AstExpr::DbtRef { .. }
            | AstExpr::DbtSource { .. }
            | AstExpr::DbtVar { .. }
            | AstExpr::DbtConfig { .. }
            | AstExpr::DbtThis { .. }
            | AstExpr::PositionRef { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::ScriptingVarRef { .. }
            | AstExpr::SessionVarRef { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. } => {}
            AstExpr::InList { expr, list, .. } => {
                exprs.push(expr);
                exprs.extend(list);
            }
            AstExpr::IdentifierName { name, .. } => {
                for part in &name.parts {
                    match part {
                        lexega_syntax::ast::AstWrittenPart::Identifier {
                            argument: Some(argument),
                            ..
                        } => exprs.push(argument),
                        lexega_syntax::ast::AstWrittenPart::Identifier {
                            argument: None, ..
                        }
                        | lexega_syntax::ast::AstWrittenPart::Name(_) => {}
                    }
                }
            }
            AstExpr::Spread { expr, .. }
            | AstExpr::Prior { expr, .. }
            | AstExpr::ConnectByRoot { expr, .. }
            | AstExpr::IsNull { expr, .. }
            | AstExpr::IsPredicate { expr, .. }
            | AstExpr::Cast { expr, .. }
            | AstExpr::TryCast { expr, .. }
            | AstExpr::SafeCast { expr, .. }
            | AstExpr::TypeCast { expr, .. }
            | AstExpr::Extract { expr, .. }
            | AstExpr::Collate { expr, .. }
            | AstExpr::Parenthesized { expr, .. }
            | AstExpr::ObjectFieldColon { base: expr, .. }
            | AstExpr::ObjectFieldDot { base: expr, .. }
            | AstExpr::QualifiedStarFromExpr { base: expr, .. }
            | AstExpr::TvfWithSchema {
                func_call: expr, ..
            } => exprs.push(expr),
            AstExpr::Case {
                operand,
                whens,
                else_expr,
                ..
            } => {
                exprs.extend(operand.as_deref());
                for when in whens {
                    exprs.push(&when.cond);
                    exprs.push(&when.result);
                }
                exprs.extend(else_expr.as_deref());
            }
            AstExpr::InSubquery { expr, subquery, .. } => {
                exprs.push(expr);
                stmts.push(subquery);
            }
            AstExpr::BinaryOp { left, right, .. } | AstExpr::IsDistinctFrom { left, right, .. } => {
                exprs.push(left);
                exprs.push(right);
            }
            AstExpr::LogicalChain { operands, .. } | AstExpr::OperatorChain { operands, .. } => {
                exprs.extend(operands.iter().map(AsRef::as_ref));
            }
            AstExpr::ExistsSubquery { subquery, .. }
            | AstExpr::ScalarSubquery { subquery, .. }
            | AstExpr::SubqueryArg { subquery, .. } => stmts.push(subquery),
            AstExpr::Array { elements, .. } | AstExpr::RowConstructor { elements, .. } => {
                exprs.extend(elements);
            }
            AstExpr::Object { entries, .. } => {
                for (key, value) in entries {
                    exprs.push(key);
                    exprs.push(value);
                }
            }
            AstExpr::WindowFn {
                args,
                within_group,
                filter,
                window,
                ..
            } => {
                args_parts(args, &mut exprs);
                within_filter_parts(within_group.as_deref(), filter.as_deref(), &mut exprs);
                window_parts(window, &mut exprs);
            }
            AstExpr::WindowExpr { base, window, .. } => {
                exprs.push(base);
                window_parts(window, &mut exprs);
            }
            AstExpr::QuantifiedSubquery { left, subquery, .. } => {
                exprs.push(left);
                stmts.push(subquery);
            }
            AstExpr::QuantifiedArray { left, array, .. }
            | AstExpr::InUnnest {
                expr: left, array, ..
            } => {
                exprs.push(left);
                exprs.push(array);
            }
            AstExpr::QualifiedStar { replace, .. } | AstExpr::UnqualifiedStar { replace, .. } => {
                exprs.extend(replace.iter().flat_map(|r| &r.items).map(|item| &item.expr));
            }
            AstExpr::Like {
                expr,
                pattern,
                escape_clause,
                ..
            }
            | AstExpr::SimilarTo {
                expr,
                pattern,
                escape_clause,
                ..
            } => {
                exprs.push(expr);
                exprs.push(pattern);
                exprs.extend(escape_clause.as_deref());
            }
            AstExpr::Position {
                needle, haystack, ..
            } => {
                exprs.push(needle);
                exprs.push(haystack);
            }
            AstExpr::MatchAgainst {
                match_call, search, ..
            } => {
                exprs.push(match_call);
                exprs.push(search);
            }
            AstExpr::FullTextPredicate {
                columns,
                search,
                language,
                ..
            } => {
                if let lexega_syntax::ast::AstFullTextColumns::Listed(listed) = columns {
                    exprs.extend(listed);
                }
                exprs.push(search);
                exprs.extend(language.as_deref());
            }
            AstExpr::Trim { chars, source, .. } => {
                exprs.extend(chars.as_deref());
                exprs.push(source);
            }
            AstExpr::Substring {
                source,
                from,
                for_len,
                ..
            } => {
                exprs.push(source);
                exprs.extend(from.as_deref());
                exprs.extend(for_len.as_deref());
            }
            AstExpr::Between {
                expr, lower, upper, ..
            } => {
                exprs.push(expr);
                exprs.push(lower);
                exprs.push(upper);
            }
            AstExpr::FunctionCall {
                args,
                inline_order_by,
                within_group,
                filter,
                ..
            } => {
                args_parts(args, &mut exprs);
                exprs.extend(inline_order_by.iter().flatten().map(|item| &item.expr));
                within_filter_parts(within_group.as_deref(), filter.as_deref(), &mut exprs);
            }
            AstExpr::ArraySubscript { base, index, .. }
            | AstExpr::ObjectFieldBracket {
                base, field: index, ..
            } => {
                exprs.push(base);
                exprs.push(index);
            }
            AstExpr::ArraySlice {
                base, lower, upper, ..
            } => {
                exprs.push(base);
                exprs.extend(lower.iter().chain(upper).map(|bound| &**bound));
            }
            AstExpr::MethodCall { base, args, .. } => {
                exprs.push(base);
                exprs.extend(args);
            }
            AstExpr::StaticMethodCall { args, .. } => exprs.extend(args),
            AstExpr::JinjaConditional {
                then_body,
                elif_branches,
                else_branch,
                ..
            } => {
                let bodies = std::iter::once(then_body.as_ref())
                    .chain(elif_branches.iter().map(|(_, body)| body))
                    .chain(else_branch.iter().map(|branch| &branch.1));
                for body in bodies {
                    match body {
                        JinjaBody::Expression(expr) => exprs.push(expr),
                        JinjaBody::Unparsed(_) => {}
                    }
                }
            }
            AstExpr::AtTimeZone { expr, zone, .. } => {
                exprs.push(expr);
                exprs.extend(zone.as_deref());
            }
        }
        for child in exprs {
            expr_parts(child, Some(expr), out);
        }
        for stmt in stmts {
            stmt_parts(stmt, out);
        }
    }

    fn args_parts<'a>(args: &'a [Box<AstFunctionArg>], exprs: &mut Vec<&'a AstExpr>) {
        for arg in args {
            match arg.as_ref() {
                AstFunctionArg::Positional(value)
                | AstFunctionArg::Named { value, .. }
                | AstFunctionArg::Lambda { body: value, .. }
                | AstFunctionArg::AliasedArg { value, .. }
                | AstFunctionArg::BulkArg { value, .. } => exprs.push(value),
                AstFunctionArg::Introduced { value, .. } => match value {
                    AstIntroducedValue::Expr(value) => exprs.push(value),
                    AstIntroducedValue::DataType { .. } | AstIntroducedValue::Name(_) => {}
                },
                AstFunctionArg::Table {
                    partition_by,
                    order_by,
                    ..
                } => {
                    exprs.extend(partition_by);
                    exprs.extend(order_by.iter().map(|item| &item.expr));
                }
                AstFunctionArg::Unparsed { .. }
                | AstFunctionArg::DataType { .. }
                | AstFunctionArg::NonValue { .. }
                | AstFunctionArg::Stage { .. } => {}
            }
        }
    }

    fn within_filter_parts<'a>(
        within_group: Option<&'a AstWithinGroup>,
        filter: Option<&'a AstFilterClause>,
        exprs: &mut Vec<&'a AstExpr>,
    ) {
        exprs.extend(
            within_group
                .iter()
                .flat_map(|w| &w.order_by)
                .map(|item| &item.expr),
        );
        exprs.extend(filter.map(|filter| filter.expr.as_ref()));
    }

    fn window_parts<'a>(window: &'a AstWindowSpec, exprs: &mut Vec<&'a AstExpr>) {
        exprs.extend(&window.partition_by);
        exprs.extend(window.order_by.iter().map(|item| &item.expr));
        if let Some(frame) = &window.frame {
            let bounds = std::iter::once(&frame.start).chain(frame.end.as_ref());
            exprs.extend(bounds.filter_map(|bound| bound.value.as_deref()));
        }
    }
}

/// The statements `src` parses to in `dialect`.
fn parsed(src: &str, dialect: &str) -> Vec<AstStmt> {
    let dialect = dialect_from_name(dialect).expect("a dialect");
    parse_sql_with_dialect(src, &*dialect)
        .expect("parses")
        .stmts
}

#[test]
fn a_column_is_written_from_its_qualifier_to_its_name() {
    let src = "SELECT ts, s.ts, db.s.ts FROM db.s";
    let stmts = parsed(src, "snowflake");
    let [AstStmt::Query(AstQuery::Select(select))] = stmts.as_slice() else {
        panic!("one query: {stmts:#?}");
    };
    let AstProjectionKind::Columns(items) = &select.projection.kind else {
        panic!("a column list: {select:#?}");
    };
    let mut seen = Vec::new();
    for item in items {
        let ProjectionItemKind::SelectItem(item) = &item.kind else {
            panic!("a select item: {item:#?}");
        };
        let AstExpr::Ident { column_ref, .. } = &item.expr else {
            panic!("a column: {item:#?}");
        };
        assert_eq!(column_ref.span(), item.expr.span());
        seen.push((
            text(src, column_ref.span()),
            text(src, column_ref.name.span),
        ));
    }
    assert_eq!(
        seen,
        [("ts", "ts"), ("s.ts", "ts"), ("db.s.ts", "ts")],
        "{select:#?}"
    );
}

#[test]
fn an_operation_on_an_approximate_window_call_is_written_from_the_keyword() {
    let src = "SELECT APPROXIMATE COUNT(DISTINCT x) OVER () + 1 FROM t";
    let stmts = parsed(src, "redshift");
    let [AstStmt::Query(AstQuery::Select(select))] = stmts.as_slice() else {
        panic!("one query: {stmts:#?}");
    };
    let AstProjectionKind::Columns(items) = &select.projection.kind else {
        panic!("a column list: {select:#?}");
    };
    let [item] = items.as_slice() else {
        panic!("one item: {items:#?}");
    };
    let ProjectionItemKind::SelectItem(item) = &item.kind else {
        panic!("a select item: {item:#?}");
    };
    let AstExpr::BinaryOp { left, .. } = &item.expr else {
        panic!("an operation: {item:#?}");
    };
    assert_eq!(
        text(src, left.span()),
        "APPROXIMATE COUNT(DISTINCT x) OVER ()"
    );
    assert_eq!(
        text(src, item.expr.span()),
        "APPROXIMATE COUNT(DISTINCT x) OVER () + 1"
    );
}

#[test]
fn a_pipe_aggregate_key_is_one_qualified_node() {
    let src = "FROM s |> AGGREGATE SUM(x) GROUP AND ORDER BY s.region";
    let stmts = parsed(src, "bigquery");
    let [AstStmt::Query(AstQuery::Pipe(pipe))] = stmts.as_slice() else {
        panic!("a pipe query: {stmts:#?}");
    };
    let [operator] = pipe.operators.as_slice() else {
        panic!("one operator: {pipe:#?}");
    };
    let AstPipeOperatorKind::Aggregate(aggregate) = &operator.kind else {
        panic!("an AGGREGATE: {operator:#?}");
    };
    let Some(AstPipeGrouping::Keys {
        keys,
        and_order_span: Some(_),
        ..
    }) = &aggregate.grouping
    else {
        panic!("sorted keys: {aggregate:#?}");
    };
    let read: Vec<(&str, bool)> = keys
        .iter()
        .map(|key| {
            let qualified = matches!(
                &key.expr,
                AstExpr::Ident { column_ref, .. } if column_ref.qualifier.is_some()
            );
            (text(src, key.expr.span()), qualified)
        })
        .collect();
    assert_eq!(read, [("s.region", true)], "{aggregate:#?}");
    // The key is met once.
    let met = parts(&stmts)
        .iter()
        .filter(|part| part.parent.is_none() && text(src, part.expr.span()) == "s.region")
        .count();
    assert_eq!(met, 1, "{src}");
}

#[test]
fn a_grouping_key_is_a_position_where_an_integer_is_written_alone() {
    // Every reader of grouping keys reads them alike: an integer alone is
    // the column at that position, `$n` a column by position, anything
    // else an expression.
    let kind = |expr: &AstExpr| {
        if let AstExpr::PositionRef { dollar_span, .. } = expr {
            return match dollar_span.start < dollar_span.end {
                true => "$n",
                false => "position",
            };
        }
        "expression"
    };
    for (src, dialect, expected) in [
        (
            "SELECT k FROM t GROUP BY 1, $2, 1 + x",
            "snowflake",
            &[("1", "position"), ("$2", "$n"), ("1 + x", "expression")][..],
        ),
        (
            "FROM t |> SELECT k GROUP BY 1, 1 + x",
            "databricks",
            &[("1", "position"), ("1 + x", "expression")][..],
        ),
        (
            "FROM t |> AGGREGATE COUNT(*) GROUP BY 1, 1 + x",
            "bigquery",
            &[("1", "position"), ("1 + x", "expression")][..],
        ),
    ] {
        let stmts = parsed(src, dialect);
        let read: Vec<(&str, &str)> = parts(&stmts)
            .iter()
            .filter(|part| part.parent.is_none())
            .map(|part| (text(src, part.expr.span()), kind(part.expr)))
            .filter(|(written, _)| expected.iter().any(|(key, _)| key == written))
            .collect();
        assert_eq!(read, expected, "{dialect}: {src}");
    }
}

const DIALECTS: [&str; 7] = [
    "snowflake",
    "bigquery",
    "postgres",
    "databricks",
    "mysql",
    "mssql",
    "redshift",
];

fn sql_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("a fixture directory")
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            sql_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "sql") {
            out.push(path);
        }
    }
}

/// `check` of every [`Part`] of every fixture parsed in every dialect, each
/// failure as `file dialect: what`.
fn corpus_failures(check: fn(&str, &Part<'_>) -> Option<String>) -> Vec<String> {
    let mut files = Vec::new();
    sql_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
        &mut files,
    );
    assert!(!files.is_empty(), "no fixtures");
    let mut failures = Vec::new();
    for path in &files {
        let src = std::fs::read_to_string(path).expect("a fixture");
        for name in DIALECTS {
            let dialect = dialect_from_name(name).expect("a dialect");
            let Ok(script) = parse_sql_with_dialect(&src, &*dialect) else {
                continue;
            };
            for part in parts(&script.stmts) {
                if let Some(what) = check(&src, &part) {
                    failures.push(format!("{} {name}: {what}", path.display()));
                }
            }
        }
    }
    failures
}

fn text(src: &str, span: Span) -> &str {
    src.get(span.start as usize..span.end as usize)
        .unwrap_or("<out of range>")
}

/// Runs `test` on a thread with the stack a deeply nested fixture needs.
fn with_stack(test: fn()) {
    std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(test)
        .expect("spawn")
        .join()
        .expect("the test thread");
}

fn inside(src: &str, part: &Part<'_>) -> Option<String> {
    let parent = part.parent?;
    let (outer, inner) = (parent.span(), part.expr.span());
    (inner.start < outer.start || inner.end > outer.end).then(|| {
        format!(
            "`{}` at {inner:?} outside `{}` at {outer:?}",
            text(src, inner),
            text(src, outer)
        )
    })
}

#[test]
fn every_part_of_an_expression_is_written_inside_it() {
    with_stack(|| {
        let failures = corpus_failures(inside);
        assert!(
            failures.is_empty(),
            "{} parts outside their expression:\n{}",
            failures.len(),
            failures.join("\n")
        );
    });
}

fn spans_operands(src: &str, part: &Part<'_>) -> Option<String> {
    let AstExpr::BinaryOp {
        left, right, span, ..
    } = part.expr
    else {
        return None;
    };
    let operands = Span {
        start: left.span().start,
        end: right.span().end,
    };
    (operands != *span).then(|| {
        format!(
            "`{}` at {span:?}, its operands `{}` at {operands:?}",
            text(src, *span),
            text(src, operands)
        )
    })
}

#[test]
fn a_binary_operation_is_written_from_its_left_operand_to_its_right() {
    with_stack(|| {
        let failures = corpus_failures(spans_operands);
        assert!(
            failures.is_empty(),
            "{} binary operations written otherwise than their operands:\n{}",
            failures.len(),
            failures.join("\n")
        );
    });
}
