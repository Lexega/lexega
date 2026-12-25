// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use super::*;
use crate::ast::AstStmt;
use crate::catalog::{CatalogIndex, RelationsAt};
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::dialect::SyntaxMeaning;
use crate::dialect::{postgres, Dialect};
use crate::ir::catalog::{CatalogDialect, FunctionCatalog};
use crate::ir::catalog_context::IndexedCatalogContext;
use crate::ir::column::{BindingTable, ColumnId, ColumnKey, ColumnOrigin, WrittenColumn};
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::plan::{
    AggregateCall, AssignedValue, Assignment, ChangesInformation, ComputedItem, ConflictAction,
    CreateAsKind, CreateSideOptionKind, CreateTableFormKind, CteBinding, CteBody, DemandedColumn,
    FilterKind, GeneratedColumn, GroupKey, GroupingSet, GroupingSets, GroupingSpec, InsertSource,
    JoinKind, JoinMerges, LimitKind, MergeAction, MergeBranch, MergeStarColumn, PivotValues,
    ProjectExpr, ProjectItem, ProjectStar, RelPlan, ResolvedFunc, ReturnedMerge, ReturnedStar,
    ReturnedStarRange, Returning, ReturningItem, ScanModifier, ScanTableHintKind, SetOpKind,
    SetPairingKind, SlotColumn, SortKey, StarQualifier, TimeTravel, UsingColumn, WindowCall,
};
use crate::ir::scalar::{BinOpKind, Lit, NonValue, NonValueArg, ScalarExpr};
use crate::ir::schema::{Position, Unplaced};
use crate::ir::strict::{
    AggregateContextCategory, CatalogLookupKind, OpaqueReason, StrictMode, WindowContextCategory,
};
use crate::ir::visitor::{
    walk_rel_plan, walk_scalar_expr_standalone, RelPlanVisitor, ScalarExprVisitor,
};
use crate::ir::{slice_span, SessionContext};
use crate::lexer::Span;
use crate::lexer::{tokenize, tokenize_with_dialect};
use crate::parser::{parse_script, try_parse_script_with_dialect};
use std::collections::{BTreeMap, BTreeSet};

fn parse_one(src: &str) -> AstStmt {
    let tokens = tokenize(src);
    let script = parse_script(src, &tokens.tokens).expect("parse");
    assert_eq!(script.stmts.len(), 1, "expected single statement");
    script.stmts.into_iter().next().unwrap()
}

fn parse_one_with_dialect(src: &str, dialect: &dyn Dialect) -> AstStmt {
    let lex = tokenize_with_dialect(src, dialect);
    let script =
        try_parse_script_with_dialect(src, &lex.tokens, dialect).expect("parse with dialect");
    assert_eq!(script.stmts.len(), 1, "expected single statement");
    script.stmts.into_iter().next().unwrap()
}

fn lower(src: &str) -> RelPlan {
    let stmt = parse_one(src);
    lower_query(&stmt, src, StrictMode::Permissive).expect("lower")
}

/// Test helper: lower a single statement and also return the
/// [`BindingTable`] needed by [`derive_facts_from_plan`]. Mirrors
/// the public `lower_query_full_with_bindings` API but with the
/// same defaults [`lower`] uses (default catalog, empty session,
/// permissive strictness).
fn lower_with_bindings(src: &str) -> (RelPlan, BindingTable) {
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    (plan, bindings)
}

/// Test helper: lower a single statement and return only the
/// [`super::super::statement_facts::StatementFacts`] sibling.
/// Used by the unit test for `FOR UPDATE` lowering.
fn lower_facts(src: &str) -> super::super::statement_facts::StatementFacts {
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (_plan, _catalog_ctx, _bindings, facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    facts
}

fn lower_with_dialect(src: &str, dialect: &dyn Dialect) -> RelPlan {
    let stmt = parse_one_with_dialect(src, dialect);
    lower_query(&stmt, src, StrictMode::Permissive).expect("lower")
}

/// Every column `assignments` write, in order.
fn written_by(assignments: &[Assignment]) -> Vec<ColumnId> {
    assignments
        .iter()
        .flat_map(|assignment| assignment.columns.iter().copied())
        .collect()
}

/// Each column a row of `assignments` writes, with the expression it
/// takes; a query's columns are left out.
fn row_pairs(assignments: &[Assignment]) -> Vec<(ColumnId, &ScalarExpr)> {
    assignments
        .iter()
        .flat_map(|assignment| match &assignment.value {
            AssignedValue::Row(values) => assignment
                .columns
                .iter()
                .copied()
                .zip(values)
                .collect::<Vec<_>>(),
            AssignedValue::Query { .. } => Vec::new(),
        })
        .collect()
}

/// Every column an expression reads, outer references included, in
/// walk order; nested plans are not entered.
fn columns_read(expr: &ScalarExpr) -> Vec<ColumnId> {
    struct Reads(Vec<ColumnId>);
    impl<'a> ScalarExprVisitor<'a> for Reads {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::Column { column, .. } | ScalarExpr::OuterRef { column, .. } = expr {
                self.0.push(*column);
            }
            walk_scalar_expr_standalone(self, expr);
        }
    }
    let mut reads = Reads(Vec::new());
    reads.visit_scalar_expr(expr);
    reads.0
}

/// The expression of the only item of a `Project`.
fn single_item_expr(plan: &RelPlan) -> &ScalarExpr {
    let RelPlan::Project { items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    match items.as_slice() {
        [ProjectItem::Expr(item)] => &item.expr,
        _ => panic!("expected one expression item, got {items:#?}"),
    }
}

#[test]
fn two_qualified_references_share_an_id() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _bindings) =
        lower_with_bindings("SELECT u.email FROM users u WHERE u.email IS NOT NULL");
    let projected = columns_read(single_item_expr(&plan));
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter {
        input, predicate, ..
    } = input.as_ref()
    else {
        panic!("expected Filter under the Project, got {input:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected Scan under the Filter, got {input:#?}");
    };
    assert_eq!(projected.len(), 1, "{plan:#?}");
    assert_eq!(columns_read(predicate), projected, "{plan:#?}");
    assert_eq!(columns, &projected, "{plan:#?}");
}

#[test]
fn an_order_by_only_column_is_listed() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT u.id FROM users u ORDER BY u.email");
    let RelPlan::Sort { input, keys, .. } = &plan else {
        panic!("expected Sort, got {plan:#?}");
    };
    let [key] = keys.as_slice() else {
        panic!("expected one sort key, got {keys:#?}");
    };
    let [email] = columns_read(&key.expr)[..] else {
        panic!("expected the key to read one column, got {key:#?}");
    };
    assert_eq!(
        bindings.get(email).map(|b| b.display_name.as_str()),
        Some("EMAIL")
    );
    let RelPlan::Project { input, .. } = input.as_ref() else {
        panic!("expected Project under the Sort, got {input:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected Scan under the Project, got {input:#?}");
    };
    assert!(columns.contains(&email), "{plan:#?}");
}

#[test]
fn a_correlated_column_is_listed_on_its_source() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _bindings) = lower_with_bindings(
        "SELECT u.id FROM users u \
             WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)",
    );
    let [id] = columns_read(single_item_expr(&plan))[..] else {
        panic!("expected the item to read one column: {plan:#?}");
    };
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter {
        input, predicate, ..
    } = input.as_ref()
    else {
        panic!("expected Filter under the Project, got {input:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected Scan under the Filter, got {input:#?}");
    };
    assert_eq!(columns, &vec![id], "{plan:#?}");
    let ScalarExpr::Exists { subquery, .. } = predicate else {
        panic!("expected EXISTS, got {predicate:#?}");
    };
    let RelPlan::Project { input, .. } = subquery.as_ref() else {
        panic!("expected Project in the subquery, got {subquery:#?}");
    };
    let RelPlan::Filter { predicate, .. } = input.as_ref() else {
        panic!("expected Filter in the subquery, got {input:#?}");
    };
    assert!(
        columns_read(predicate).contains(&id),
        "the nested filter does not read {id:?}: {predicate:#?}"
    );
}

#[test]
fn a_column_under_a_wrapper_is_listed() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("SELECT * FROM orders UNPIVOT (val FOR col IN (amount, user_id))");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Unpivot {
        input,
        unpivoted_columns,
        ..
    } = input.as_ref()
    else {
        panic!("expected Unpivot under the Project, got {input:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected Scan under the Unpivot, got {input:#?}");
    };
    let names: Vec<&str> = columns
        .iter()
        .map(|c| bindings.get(*c).map_or("", |b| b.display_name.as_str()))
        .collect();
    assert_eq!(names, vec!["AMOUNT", "USER_ID"], "{plan:#?}");
    let unpivoted: Vec<ColumnId> = unpivoted_columns
        .iter()
        .flat_map(|group| group.columns.iter().copied())
        .collect();
    assert_eq!(&unpivoted, columns, "{plan:#?}");
}

#[test]
fn an_unpivot_name_is_a_column_of_the_wrapped_source() {
    let _folding = crate::ir::normalize::default_folding();
    // The IN-list names are demanded through `y` and paired with
    // columns of `c`'s scan, which lists them; `b` does not.
    let (plan, bindings) = lower_with_bindings(
        "WITH c AS (SELECT * FROM t) \
             SELECT 1 AS one FROM c x JOIN b ON x.id = b.id \
             JOIN c y UNPIVOT (v FOR k IN (p, q)) ON y.id = b.id",
    );
    struct Scans<'p>(Vec<&'p RelPlan>);
    impl<'p> RelPlanVisitor<'p> for Scans<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::Scan { .. } = plan {
                self.0.push(plan);
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut scans = Scans(Vec::new());
    scans.visit_rel_plan(&plan);
    let listed = |table_name: &str| -> Vec<String> {
        scans
            .0
            .iter()
            .find_map(|scan| {
                let RelPlan::Scan { table, columns, .. } = scan else {
                    return None;
                };
                (table.name == table_name).then(|| {
                    columns
                        .iter()
                        .map(|c| bindings.get(*c).map_or("", |b| b.display_name.as_str()))
                        .map(str::to_string)
                        .collect()
                })
            })
            .unwrap_or_else(|| panic!("no scan of {table_name}: {plan:#?}"))
    };
    let on_t = listed("t");
    let on_b = listed("b");
    assert!(
        on_t.contains(&"P".to_string()) && on_t.contains(&"Q".to_string()),
        "t lists {on_t:?}\n{plan:#?}"
    );
    assert!(
        !on_b.contains(&"P".to_string()) && !on_b.contains(&"Q".to_string()),
        "b lists {on_b:?}\n{plan:#?}"
    );
}

#[test]
fn a_written_column_is_not_in_the_name_cache() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("UPDATE users SET name = 'x' WHERE name IS NULL");
    let RelPlan::Update {
        assignments,
        predicate: Some(predicate),
        ..
    } = &plan
    else {
        panic!("expected Update with WHERE, got {plan:#?}");
    };
    let [written] = written_by(assignments)[..] else {
        panic!("expected one assignment, got {assignments:#?}");
    };
    let read = columns_read(predicate);
    assert_eq!(read.len(), 1, "{plan:#?}");
    assert_ne!(
        read[0], written,
        "the predicate reads the written id: {plan:#?}"
    );
}

/// The `WHERE` predicate under the plan's projection.
fn filter_under_projection(plan: &RelPlan) -> &ScalarExpr {
    let RelPlan::Project { input, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter { predicate, .. } = input.as_ref() else {
        panic!("expected Filter under the projection, got {plan:#?}");
    };
    predicate
}

/// The operator at the top of the `WHERE` of `src` under `dialect`,
/// and the text it spans.
fn filter_operator<'s>(
    src: &'s str,
    dialect: &dyn Dialect,
) -> (crate::ir::scalar::BinOpKind, Option<&'s str>) {
    let plan = lower_with_dialect(src, dialect);
    let ScalarExpr::BinOp { op, span, .. } = filter_under_projection(&plan) else {
        panic!(
            "expected a binary operation under {}: {plan:#?}",
            dialect.name()
        );
    };
    (*op, slice_span(src, *span))
}

#[test]
fn a_mysql_conjunction_and_exclusive_or_lower_whole() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::scalar::{BinOpKind, LogicalOp};
    let mysql = crate::dialect::mysql();
    // `&&` is the chain `AND` is.
    let src = "SELECT 1 FROM t WHERE c > 0 && d > 0";
    let plan = lower_with_dialect(src, mysql.as_ref());
    let ScalarExpr::LogicalChain {
        op: LogicalOp::And,
        operands,
        span,
    } = filter_under_projection(&plan)
    else {
        panic!("expected a conjunction: {plan:#?}");
    };
    assert_eq!(operands.len(), 2, "{plan:#?}");
    assert_eq!(slice_span(src, *span), Some("c > 0 && d > 0"));

    assert_eq!(
        filter_operator("SELECT 1 FROM t WHERE c > 0 XOR d > 0", mysql.as_ref()),
        (BinOpKind::Xor, Some("c > 0 XOR d > 0"))
    );
    // Elsewhere `&&` asks whether two arrays overlap.
    assert_eq!(
        filter_operator("SELECT 1 FROM t WHERE c && d", postgres().as_ref()),
        (BinOpKind::ArrayOverlap, Some("c && d"))
    );
}

#[test]
fn mysql_div_and_mod_lower_whole() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::scalar::{BinOpKind, ComparisonOp};
    let mysql = crate::dialect::mysql();
    let databricks = crate::dialect::databricks();
    for (dialect, src, kind, quotient) in [
        (
            &mysql,
            "SELECT 1 FROM t WHERE c DIV 2 > 0",
            BinOpKind::IntDiv,
            "c DIV 2",
        ),
        (
            &mysql,
            "SELECT 1 FROM t WHERE c MOD 2 > 0",
            BinOpKind::Mod,
            "c MOD 2",
        ),
        (
            &databricks,
            "SELECT 1 FROM t WHERE c div 2 > 0",
            BinOpKind::IntDiv,
            "c div 2",
        ),
    ] {
        let plan = lower_with_dialect(src, dialect.as_ref());
        let ScalarExpr::BinOp {
            op: BinOpKind::Cmp(ComparisonOp::Gt),
            left,
            ..
        } = filter_under_projection(&plan)
        else {
            panic!("expected a comparison: {plan:#?}");
        };
        let ScalarExpr::BinOp { op, span, .. } = left.as_ref() else {
            panic!("expected a binary operation: {plan:#?}");
        };
        assert_eq!((*op, slice_span(src, *span)), (kind, Some(quotient)));
    }
}

#[test]
fn a_postfix_null_test_lowers_as_the_test_it_spells() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::scalar::UnaryOpKind;
    for dialect in [postgres(), crate::dialect::redshift()] {
        for (src, kind, whole) in [
            (
                "SELECT 1 FROM t WHERE c ISNULL",
                UnaryOpKind::IsNull,
                "c ISNULL",
            ),
            (
                "SELECT 1 FROM t WHERE c NOTNULL",
                UnaryOpKind::IsNotNull,
                "c NOTNULL",
            ),
        ] {
            let plan = lower_with_dialect(src, dialect.as_ref());
            let ScalarExpr::UnaryOp { op, arg, span } = filter_under_projection(&plan) else {
                panic!("expected a NULL test under {}: {plan:#?}", dialect.name());
            };
            assert_eq!((*op, slice_span(src, *span)), (kind, Some(whole)));
            assert!(matches!(**arg, ScalarExpr::Column { .. }), "{plan:#?}");
        }
    }
}

#[test]
fn a_one_argument_isnull_is_a_null_test() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::scalar::UnaryOpKind;
    for dialect in [crate::dialect::mysql(), crate::dialect::databricks()] {
        let src = "SELECT 1 FROM t WHERE ISNULL(c)";
        let plan = lower_with_dialect(src, dialect.as_ref());
        let ScalarExpr::UnaryOp {
            op: UnaryOpKind::IsNull,
            arg,
            span,
        } = filter_under_projection(&plan)
        else {
            panic!("expected a NULL test under {}: {plan:#?}", dialect.name());
        };
        assert!(matches!(**arg, ScalarExpr::Column { .. }), "{plan:#?}");
        assert_eq!(slice_span(src, *span), Some("ISNULL(c)"));

        // Negated, it is the negation of that test.
        let plan = lower_with_dialect("SELECT 1 FROM t WHERE NOT isnull(c)", dialect.as_ref());
        let ScalarExpr::UnaryOp {
            op: UnaryOpKind::Not,
            arg,
            ..
        } = filter_under_projection(&plan)
        else {
            panic!("expected NOT under {}: {plan:#?}", dialect.name());
        };
        assert!(
            matches!(
                **arg,
                ScalarExpr::UnaryOp {
                    op: UnaryOpKind::IsNull,
                    ..
                }
            ),
            "{plan:#?}"
        );
    }
}

#[test]
fn a_two_argument_isnull_is_a_call() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower_with_dialect(
        "SELECT 1 FROM t WHERE ISNULL(c, 0) > 0",
        crate::dialect::mssql().as_ref(),
    );
    let ScalarExpr::BinOp { left, .. } = filter_under_projection(&plan) else {
        panic!("expected a comparison: {plan:#?}");
    };
    let ScalarExpr::FuncCall { args, .. } = left.as_ref() else {
        panic!("expected a call: {plan:#?}");
    };
    assert_eq!(args.len(), 2, "{plan:#?}");
}

#[test]
fn a_lambda_parameter_hides_a_written_column() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("UPDATE t SET x = 1 RETURNING filter_arr(arr, x -> x > 5)");
    let RelPlan::Update {
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected Update with RETURNING, got {plan:#?}");
    };
    let [ReturningItem::Expr {
        expr: ScalarExpr::FuncCall { args, .. },
        ..
    }] = returning.items.as_slice()
    else {
        panic!("expected one call item, got {returning:#?}");
    };
    let Some(ScalarExpr::Lambda { params, body, .. }) = args.get(1) else {
        panic!("expected a lambda argument, got {args:#?}");
    };
    assert_eq!(columns_read(body), vec![params[0].id], "{plan:#?}");
}

#[test]
fn a_lambda_parameter_does_not_hide_a_row_version() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("UPDATE t SET x = 1 RETURNING filter_arr(arr, x -> new.x + old.x + x)");
    let RelPlan::Update {
        assignments,
        target_node,
        target_read_columns,
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected Update with RETURNING, got {plan:#?}");
    };
    let [ReturningItem::Expr {
        expr: ScalarExpr::FuncCall { args, .. },
        ..
    }] = returning.items.as_slice()
    else {
        panic!("expected one call item, got {returning:#?}");
    };
    let Some(ScalarExpr::Lambda { params, body, .. }) = args.get(1) else {
        panic!("expected a lambda argument, got {args:#?}");
    };
    let [new, old, bare] = columns_read(body)[..] else {
        panic!("expected three column reads, got {body:#?}");
    };
    // The parameter shadows the bare name alone: `new.x` is the
    // written column and `old.x` the target's stored one.
    assert_eq!(new, written_by(assignments)[0], "{plan:#?}");
    assert_eq!(bare, params[0].id, "{plan:#?}");
    assert!(target_read_columns.contains(&old), "{plan:#?}");
    assert!(
        matches!(
            bindings.get(old).map(|binding| &binding.origin),
            Some(ColumnOrigin::Table { table_node, column, .. })
                if table_node == target_node && column.name() == Some("x")
        ),
        "{plan:#?}"
    );
}

#[test]
fn a_lambda_parameter_does_not_hide_a_name_read_through_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _) =
        lower_with_bindings("UPDATE t SET x = 1 RETURNING filter_arr(arr, x -> t.x + x)");
    let RelPlan::Update {
        assignments,
        target_read_columns,
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected Update with RETURNING, got {plan:#?}");
    };
    let [ReturningItem::Expr {
        expr: ScalarExpr::FuncCall { args, .. },
        ..
    }] = returning.items.as_slice()
    else {
        panic!("expected one call item, got {returning:#?}");
    };
    let Some(ScalarExpr::Lambda { params, body, .. }) = args.get(1) else {
        panic!("expected a lambda argument, got {args:#?}");
    };
    let [qualified, bare] = columns_read(body)[..] else {
        panic!("expected two column reads, got {body:#?}");
    };
    // The parameter shadows the bare name alone: `t.x` is what the
    // statement wrote under `x`.
    assert_eq!(qualified, written_by(assignments)[0], "{plan:#?}");
    assert_eq!(bare, params[0].id, "{plan:#?}");
    assert!(!target_read_columns.contains(&qualified), "{plan:#?}");
}

#[test]
fn a_lambda_parameter_does_not_hide_the_written_column_of_a_nested_statement() {
    let _folding = crate::ir::normalize::default_folding();
    struct Updates<'p>(Vec<&'p RelPlan>);
    impl<'p> RelPlanVisitor<'p> for Updates<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::Update { .. } = plan {
                self.0.push(plan);
            }
            walk_rel_plan(self, plan);
        }
    }
    let (plan, _) = lower_with_bindings(
        "SELECT filter_arr(arr, x -> (SELECT q.r FROM (WITH w AS \
             (UPDATE u SET x = 2 RETURNING x AS r) SELECT r FROM w) q)) FROM t",
    );
    let mut updates = Updates(Vec::new());
    updates.visit_rel_plan(&plan);
    let [RelPlan::Update {
        assignments,
        target_read_columns,
        returning: Some(returning),
        ..
    }] = updates.0[..]
    else {
        panic!("expected one UPDATE with a RETURNING list, got {plan:#?}");
    };
    let [ReturningItem::Expr { expr, .. }] = returning.items.as_slice() else {
        panic!("expected one item, got {returning:#?}");
    };
    // The nested statement's own row is the nearer scope: its list
    // reads what it wrote under `x`, whatever the lambda outside
    // names its parameter.
    assert_eq!(
        columns_read(expr),
        vec![written_by(assignments)[0]],
        "{plan:#?}"
    );
    assert!(target_read_columns.is_empty(), "{plan:#?}");
}

#[test]
fn a_row_version_is_named_by_its_identifier_key() {
    let _folding = crate::ir::normalize::default_folding();
    let stored = |name: &str| Returned::Stored(name.to_string());
    // Unquoted in any case, and quoted as the key spells it.
    for old in ["old", "OLD", "Old", "\"OLD\""] {
        let (reads, plan) = returned_reads_of(&format!(
            "UPDATE users SET name = 'x' WHERE id = 1 RETURNING {old}.name, {old}.email"
        ));
        assert_eq!(reads, [stored("NAME"), stored("EMAIL")], "{old}\n{plan:#?}");
    }
    // A quoted name of another key is no row version: it reads as
    // any qualifier that names nothing does.
    let (reads, plan) = returned_reads_of(
        "UPDATE users SET name = 'x' WHERE id = 1 RETURNING \"old\".name, \"old\".email",
    );
    let unknown = Returned::Unattributed(Some("\"old\"".to_string()));
    assert!(
        matches!(&reads[..], [Returned::Written(_), other] if *other == unknown),
        "{reads:?}\n{plan:#?}"
    );
}

#[test]
fn a_star_of_a_row_version_is_a_star() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _) = lower_as(
        "UPDATE users SET name = email WHERE id = 1 RETURNING old.*, new.*, id",
        crate::dialect::postgres().as_ref(),
    );
    let RelPlan::Update {
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected Update with RETURNING, got {plan:#?}");
    };
    // Neither star has a column; the item beside them keeps its own.
    assert!(
        matches!(
            returning.items.as_slice(),
            [
                ReturningItem::Star(ReturnedStar {
                    range: ReturnedStarRange::Stored,
                    ..
                }),
                ReturningItem::Star(ReturnedStar {
                    range: ReturnedStarRange::Written,
                    ..
                }),
                ReturningItem::Expr {
                    output: Some(_),
                    ..
                }
            ]
        ),
        "{plan:#?}"
    );
    assert_eq!(returning.columns().len(), 1, "{plan:#?}");
}

/// The columns the only item of a `RETURNING` list reads.
fn returned_reads(returning: &Option<Returning>) -> Vec<ColumnId> {
    let Some(returning) = returning else {
        panic!("expected a RETURNING list");
    };
    let [ReturningItem::Expr { expr, .. }] = returning.items.as_slice() else {
        panic!("expected one expression item, got {:#?}", returning.items);
    };
    columns_read(expr)
}

#[test]
fn a_returned_item_reads_the_written_column() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("UPDATE users SET name = 'x' RETURNING name");
    let RelPlan::Update {
        assignments,
        returning,
        ..
    } = &plan
    else {
        panic!("expected Update, got {plan:#?}");
    };
    let [written] = written_by(assignments)[..] else {
        panic!("expected one assignment, got {assignments:#?}");
    };
    assert_eq!(returned_reads(returning), vec![written], "{plan:#?}");

    let pg = crate::dialect::postgres();
    let plan = lower_with_dialect(
        "INSERT INTO users (name) VALUES ('x') RETURNING name",
        pg.as_ref(),
    );
    let RelPlan::Insert {
        target_columns,
        returning,
        ..
    } = &plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    assert_eq!(&returned_reads(returning), target_columns, "{plan:#?}");

    let src = "DELETE FROM users RETURNING name";
    let stmt = parse_one_with_dialect(src, pg.as_ref());
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    let RelPlan::Delete {
        target_node,
        returning,
        ..
    } = &plan
    else {
        panic!("expected Delete, got {plan:#?}");
    };
    let [read] = returned_reads(returning)[..] else {
        panic!("expected one column read: {plan:#?}");
    };
    let Some(ColumnOrigin::Table { table_node, .. }) = bindings.get(read).map(|b| &b.origin) else {
        panic!("expected a table column: {bindings:#?}");
    };
    assert_eq!(table_node, target_node, "{plan:#?}");
}

/// The branches of a set operation at the root of `plan`.
fn branches(plan: &RelPlan) -> &[Box<RelPlan>] {
    let RelPlan::SetOp { inputs, .. } = plan else {
        panic!("expected SetOp, got {plan:#?}");
    };
    inputs
}

/// Every `Scan` of `plan` on `table_name`, nested plans included,
/// with the display names of the columns it lists.
fn scans_of(plan: &RelPlan, bindings: &BindingTable, table_name: &str) -> Vec<Vec<String>> {
    struct Scans<'p>(Vec<&'p RelPlan>);
    impl<'p> RelPlanVisitor<'p> for Scans<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::Scan { .. } = plan {
                self.0.push(plan);
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut scans = Scans(Vec::new());
    scans.visit_rel_plan(plan);
    scans
        .0
        .iter()
        .filter_map(|scan| {
            let RelPlan::Scan { table, columns, .. } = scan else {
                return None;
            };
            (table.name == table_name).then(|| display_names(columns, bindings))
        })
        .collect()
}

fn display_names(columns: &[ColumnId], bindings: &BindingTable) -> Vec<String> {
    columns
        .iter()
        .map(|c| bindings.get(*c).map_or("", |b| b.display_name.as_str()))
        .map(str::to_string)
        .collect()
}

/// The column the only item of the `Project` at the root of a set
/// operation's last branch reads, and what that branch's scan lists.
fn last_branch_read(plan: &RelPlan) -> (ColumnId, &[ColumnId]) {
    let Some(last) = branches(plan).last() else {
        panic!("expected a branch: {plan:#?}");
    };
    let [read] = columns_read(single_item_expr(last))[..] else {
        panic!("expected the item to read one column: {last:#?}");
    };
    let RelPlan::Project { input, .. } = last.as_ref() else {
        panic!("expected Project, got {last:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected Scan under the Project, got {input:#?}");
    };
    (read, columns)
}

#[test]
fn a_second_branch_has_its_own_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT id FROM users UNION ALL SELECT id FROM orders");
    let (read, listed) = last_branch_read(&plan);
    assert_eq!(listed, &[read], "{plan:#?}");
}

#[test]
fn a_branch_does_not_read_an_earlier_branchs_merged_column() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT id FROM a JOIN b USING (id) UNION ALL SELECT id FROM c");
    let (read, listed) = last_branch_read(&plan);
    assert_eq!(listed, &[read], "{plan:#?}");
}

#[test]
fn a_branch_does_not_read_a_name_an_earlier_branch_could_not_attribute() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT x FROM a, b UNION ALL SELECT x FROM c");
    let (read, listed) = last_branch_read(&plan);
    assert_eq!(listed, &[read], "{plan:#?}");
}

#[test]
fn a_set_operations_order_by_does_not_resolve_in_its_last_branch() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("SELECT a FROM t UNION ALL SELECT b FROM u ORDER BY c");
    let RelPlan::Sort { input, keys, .. } = &plan else {
        panic!("expected Sort, got {plan:#?}");
    };
    let [key] = keys.as_slice() else {
        panic!("expected one sort key, got {keys:#?}");
    };
    assert_eq!(columns_read(&key.expr).len(), 1, "{plan:#?}");
    assert_eq!(
        scans_of(input, &bindings, "u"),
        vec![vec!["B".to_string()]],
        "{plan:#?}"
    );
}

#[test]
fn a_correlated_reference_in_a_branch_keeps_its_depth() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "SELECT u.id FROM users u WHERE EXISTS (\
             SELECT 1 FROM orders o WHERE o.user_id = u.id \
             UNION ALL SELECT 1 FROM orders p WHERE p.user_id = u.id)",
    );
    let depths: Vec<u32> = outer_refs(&plan).iter().map(|(depth, _)| *depth).collect();
    assert_eq!(depths, vec![1, 1], "{plan:#?}");
}

#[test]
fn a_set_operation_in_a_branchs_subquery_is_one_boundary_deeper() {
    let _folding = crate::ir::normalize::default_folding();
    // The inner set operation sits in a subquery of the outer one's
    // second branch: `p` is one boundary out, `u` two, from either of
    // its branches.
    let plan = lower(
        "SELECT u.id FROM users u WHERE EXISTS (\
             SELECT 1 FROM orders o WHERE o.user_id = u.id \
             UNION ALL SELECT 1 FROM orders p WHERE EXISTS (\
             SELECT 1 FROM items i WHERE i.order_id = p.id AND i.user_id = u.id \
             UNION ALL SELECT 1 FROM items j WHERE j.order_id = p.id AND j.user_id = u.id))",
    );
    let depths: Vec<u32> = outer_refs(&plan).iter().map(|(depth, _)| *depth).collect();
    assert_eq!(depths, vec![1, 1, 2, 1, 2], "{plan:#?}");
}

#[test]
fn an_assignment_reads_the_prior_value() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("UPDATE users SET name = email, email = name");
    let RelPlan::Update {
        target_read_columns,
        assignments,
        ..
    } = &plan
    else {
        panic!("expected Update, got {plan:#?}");
    };
    let [(written_name, name_value), (written_email, email_value)] = row_pairs(assignments)[..]
    else {
        panic!("expected two assignments, got {assignments:#?}");
    };
    let [email] = columns_read(name_value)[..] else {
        panic!("expected one column read: {name_value:#?}");
    };
    let [name] = columns_read(email_value)[..] else {
        panic!("expected one column read: {email_value:#?}");
    };
    assert_eq!(target_read_columns, &vec![email, name], "{plan:#?}");
    assert_eq!(
        display_names(target_read_columns, &bindings),
        vec!["EMAIL", "NAME"]
    );
    for written in [written_name, written_email] {
        assert!(!target_read_columns.contains(&written), "{plan:#?}");
    }
}

#[test]
fn a_target_lists_the_columns_read_from_it() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("DELETE FROM users WHERE name IS NULL");
    let RelPlan::Delete {
        target_read_columns,
        predicate: Some(predicate),
        ..
    } = &plan
    else {
        panic!("expected Delete with WHERE, got {plan:#?}");
    };
    assert_eq!(target_read_columns, &columns_read(predicate), "{plan:#?}");
    assert_eq!(display_names(target_read_columns, &bindings), vec!["NAME"]);

    let (plan, bindings) = lower_with_bindings(
        "MERGE INTO users USING orders o ON users.id = o.user_id \
             WHEN MATCHED THEN UPDATE SET name = users.email",
    );
    let RelPlan::Merge {
        target_read_columns,
        source,
        ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    assert_eq!(
        display_names(target_read_columns, &bindings),
        vec!["ID", "EMAIL"],
        "{plan:#?}"
    );
    assert_eq!(
        scans_of(source, &bindings, "orders"),
        vec![vec!["USER_ID".to_string()]],
        "{plan:#?}"
    );

    let src = "INSERT INTO users (id, name) VALUES (1, 'x') \
                   ON CONFLICT (id) DO UPDATE SET name = users.email";
    let pg = crate::dialect::postgres();
    let stmt = parse_one_with_dialect(src, pg.as_ref());
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    let RelPlan::Insert {
        target_read_columns,
        target_columns,
        ..
    } = &plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    assert_eq!(
        display_names(target_read_columns, &bindings),
        vec!["EMAIL"],
        "{plan:#?}"
    );
    assert!(
        target_columns
            .iter()
            .all(|c| !target_read_columns.contains(c)),
        "{plan:#?}"
    );
}

#[test]
fn a_statement_that_reads_nothing_of_its_target_lists_nothing() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("INSERT INTO users (id, name) SELECT o.id, o.name FROM orders o");
    let RelPlan::Insert {
        target_read_columns,
        ..
    } = &plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    assert!(target_read_columns.is_empty(), "{plan:#?}");
}

#[test]
fn a_merge_using_subquery_keeps_its_names_to_itself() {
    let _folding = crate::ir::normalize::default_folding();
    // `o` is a source of the subquery only: outside it the qualifier
    // names nothing, and the inner scan lists what the subquery reads.
    let (plan, bindings) = lower_with_bindings(
        "MERGE INTO users USING (SELECT o.user_id, o.amount FROM orders o) s \
             ON users.id = s.user_id WHEN MATCHED THEN UPDATE SET name = o.total",
    );
    assert_eq!(
        scans_of(&plan, &bindings, "orders"),
        vec![vec!["USER_ID".to_string(), "AMOUNT".to_string()]],
        "{plan:#?}"
    );
}

#[test]
fn an_unqualified_name_beside_a_merge_using_subquery_is_the_subquerys_or_the_targets() {
    let _folding = crate::ir::normalize::default_folding();
    // The subquery's own source is no source of the MERGE: a name the
    // subquery could have has one source to belong to, the derived
    // table.
    let value_read = |src: &str| {
        let (plan, bindings) = lower_with_bindings(src);
        let RelPlan::Merge { branches, .. } = &plan else {
            panic!("expected Merge, got {plan:#?}");
        };
        let [MergeBranch {
            action: MergeAction::Update { assignments },
            ..
        }] = branches.as_slice()
        else {
            panic!("expected one UPDATE branch, got {branches:#?}");
        };
        let [(_, value)] = row_pairs(assignments)[..] else {
            panic!("expected one assignment, got {assignments:#?}");
        };
        let [read] = columns_read(value)[..] else {
            panic!("expected one column read: {value:#?}");
        };
        (read, plan, bindings)
    };
    let (total, plan, _) = value_read(
        "MERGE INTO users USING (SELECT * FROM orders o) s \
             ON users.id = s.user_id WHEN MATCHED THEN UPDATE SET name = total",
    );
    let RelPlan::Merge { source, .. } = &plan else {
        panic!("expected Merge, got {plan:#?}");
    };
    let RelPlan::DerivedTable { columns, .. } = source.as_ref() else {
        panic!("expected a DerivedTable, got {source:#?}");
    };
    assert!(columns.contains(&total), "{plan:#?}");
    // A subquery that lists every column it has, and not the name,
    // cannot have it: the name is the target's.
    let (total, plan, bindings) = value_read(
        "MERGE INTO users USING (SELECT o.user_id FROM orders o) s \
             ON users.id = s.user_id WHEN MATCHED THEN UPDATE SET name = total",
    );
    let (target_node, _) = dml_target(&plan);
    assert_eq!(table_node_of(total, &bindings), target_node, "{plan:#?}");
    assert_eq!(
        scans_of(&plan, &bindings, "orders"),
        vec![names(&["USER_ID"])]
    );
}

#[test]
fn a_multi_insert_source_keeps_its_names_to_itself() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "INSERT ALL INTO t1 (a) VALUES (x) INTO t2 (b) VALUES (y) \
                   SELECT x, y FROM src1 JOIN src2 USING (k)";
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let mut ctx = LowerCtx::new(src, &catalog, StrictMode::Permissive, &session);
    let plan = ctx.lower_stmt(&stmt).expect("lower");
    assert!(matches!(plan, RelPlan::MultiInsert { .. }), "{plan:#?}");
    assert!(ctx.from_aliases.is_empty(), "{:?}", ctx.from_aliases);
    assert!(ctx.from_source_order.is_empty());
    assert!(ctx.from_scope.is_empty(), "{:?}", ctx.from_scope);
    assert!(ctx.bindings.is_empty(), "{:?}", ctx.bindings);
}

#[test]
fn a_replace_where_condition_reads_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let dbx = crate::dialect::databricks();
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO sales (amount, tx_date) \
             REPLACE WHERE tx_date >= '2022-10-01' AND region = 'us' \
             SELECT amount, tx_date FROM staged",
        dbx.as_ref(),
    );
    let RelPlan::Insert {
        overwrite,
        target_columns,
        ..
    } = &plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    assert!(
        matches!(
            overwrite,
            Some(crate::ir::plan::OverwriteScope::Matching { .. })
        ),
        "{overwrite:#?}"
    );
    // The condition's columns are the target's stored ones, not the
    // columns the statement writes.
    let (target_node, read) = dml_target(&plan);
    let mut names: Vec<String> = read
        .iter()
        .map(|column| {
            assert_eq!(table_node_of(*column, &bindings), target_node);
            assert!(!target_columns.contains(column), "{plan:#?}");
            bindings
                .get(*column)
                .map(|b| b.display_name.to_ascii_lowercase())
                .unwrap_or_default()
        })
        .collect();
    names.sort();
    assert_eq!(names, ["region", "tx_date"]);

    // `REPLACE USING` reads the listed columns of the target's stored
    // row; they are not a column list of the insert.
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO sales REPLACE USING (region, tx_date) SELECT * FROM staged",
        dbx.as_ref(),
    );
    let RelPlan::Insert {
        overwrite,
        target_columns,
        ..
    } = &plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    let Some(crate::ir::plan::OverwriteScope::MatchingSource {
        on: crate::ir::plan::SourceMatch::Using(keys),
    }) = overwrite
    else {
        panic!("{overwrite:#?}");
    };
    assert_eq!(keys.len(), 2);
    assert!(target_columns.is_empty(), "{plan:#?}");
    let (target_node, read) = dml_target(&plan);
    let mut names: Vec<String> = read
        .iter()
        .map(|column| {
            assert_eq!(table_node_of(*column, &bindings), target_node);
            bindings
                .get(*column)
                .map(|b| b.display_name.to_ascii_lowercase())
                .unwrap_or_default()
        })
        .collect();
    names.sort();
    assert_eq!(names, ["region", "tx_date"]);

    // `REPLACE ON` holds its condition.
    let (plan, _) = lower_with_dialect_and_bindings(
        "INSERT INTO sales AS t REPLACE ON t.id = s.id SELECT * FROM staged AS s",
        dbx.as_ref(),
    );
    let RelPlan::Insert { overwrite, .. } = &plan else {
        panic!("expected Insert, got {plan:#?}");
    };
    assert!(
        matches!(
            overwrite,
            Some(crate::ir::plan::OverwriteScope::MatchingSource {
                on: crate::ir::plan::SourceMatch::Condition(_)
            })
        ),
        "{overwrite:#?}"
    );

    // An insert with no such clause replaces nothing.
    let (plain, _) =
        lower_with_dialect_and_bindings("INSERT INTO sales SELECT * FROM staged", dbx.as_ref());
    let RelPlan::Insert { overwrite, .. } = &plain else {
        panic!("expected Insert, got {plain:#?}");
    };
    assert!(overwrite.is_none());
}

/// The declared columns, the columns the conflict update writes and
/// what the one `RETURNING` item reads, for an
/// `INSERT … ON CONFLICT … DO UPDATE … RETURNING <item>`.
fn conflict_update_returning(src: &str) -> (Vec<ColumnId>, Vec<ColumnId>, Vec<ColumnId>) {
    let pg = crate::dialect::postgres();
    let plan = lower_with_dialect(src, pg.as_ref());
    let RelPlan::Insert {
        target_columns,
        on_conflict: Some(on_conflict),
        returning,
        ..
    } = &plan
    else {
        panic!("expected Insert with ON CONFLICT, got {plan:#?}");
    };
    let ConflictAction::DoUpdate { assignments, .. } = &on_conflict.action else {
        panic!("expected DO UPDATE, got {on_conflict:#?}");
    };
    (
        target_columns.clone(),
        written_by(assignments),
        returned_reads(returning),
    )
}

/// The declared columns, the returned merges and what the one
/// `RETURNING` item reads, for an `INSERT`.
fn insert_returning(plan: &RelPlan) -> (&[ColumnId], &[ReturnedMerge], Vec<ColumnId>) {
    let RelPlan::Insert {
        target_columns,
        returned_merges,
        returning,
        ..
    } = plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    (target_columns, returned_merges, returned_reads(returning))
}

#[test]
fn a_returned_column_the_update_leaves_is_the_inserted_or_the_stored_one() {
    let _folding = crate::ir::normalize::default_folding();
    // On a conflict the row returned holds the stored `email`.
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = 'x' RETURNING email",
    );
    let (declared, merges, returned) = insert_returning(&plan);
    let [merge] = merges else {
        panic!("expected one returned merge: {plan:#?}");
    };
    assert_eq!(returned, vec![merge.column], "{plan:#?}");
    let (target_node, listed) = dml_target(&plan);
    let [stored] = listed else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_eq!(merge.alternatives, vec![declared[1], *stored], "{plan:#?}");
    assert_eq!(table_node_of(*stored, &bindings), target_node, "{plan:#?}");
    assert_eq!(display_names(listed, &bindings), vec!["EMAIL"], "{plan:#?}");

    // MariaDB's `RETURNING` after `ON DUPLICATE KEY UPDATE` is the same.
    let mysql = crate::dialect::mysql();
    let (plan, _) = lower_with_dialect_and_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON DUPLICATE KEY UPDATE name = 'x' RETURNING email",
        mysql.as_ref(),
    );
    let (declared, merges, returned) = insert_returning(&plan);
    let (_, listed) = dml_target(&plan);
    let ([merge], [stored]) = (merges, listed) else {
        panic!("expected one merge with one column of the target: {plan:#?}");
    };
    assert_eq!(returned, vec![merge.column], "{plan:#?}");
    assert_eq!(merge.alternatives, vec![declared[1], *stored], "{plan:#?}");

    // No row is returned for a conflict that does nothing, and none
    // conflicts without a conflict clause.
    for src in [
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO NOTHING RETURNING email",
        "INSERT INTO users (id, email) VALUES (1, 'a') RETURNING email",
    ] {
        let (plan, _) = lower_with_bindings(src);
        let (declared, merges, returned) = insert_returning(&plan);
        assert!(merges.is_empty(), "{src}\n{plan:#?}");
        assert_eq!(returned, vec![declared[1]], "{src}\n{plan:#?}");
        let (_, listed) = dml_target(&plan);
        assert!(listed.is_empty(), "{src}\n{plan:#?}");
    }
}

#[test]
fn a_returned_column_only_the_conflict_update_writes_is_the_updated_one() {
    let _folding = crate::ir::normalize::default_folding();
    let (declared, updated, returned) = conflict_update_returning(
        "INSERT INTO users (id) VALUES (1) \
             ON CONFLICT (id) DO UPDATE SET b = 3 RETURNING b",
    );
    assert_eq!(returned, updated);
    assert_eq!(declared.len(), 1);
}

/// The `RETURNING` subquery of an `UPDATE`: the written columns, the
/// subquery's plan and the bindings.
fn update_returning_subquery(src: &str) -> (Vec<ColumnId>, RelPlan, BindingTable) {
    let (plan, bindings) = lower_with_bindings(src);
    let RelPlan::Update {
        assignments,
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected Update with RETURNING, got {plan:#?}");
    };
    let [ReturningItem::Expr {
        expr: ScalarExpr::ScalarSubquery { subquery, .. },
        ..
    }] = returning.items.as_slice()
    else {
        panic!("expected one scalar subquery item, got {returning:#?}");
    };
    let written = written_by(assignments);
    (written, subquery.as_ref().clone(), bindings)
}

/// Every `OuterRef` of `plan`, as (depth, column).
fn outer_refs(plan: &RelPlan) -> Vec<(u32, ColumnId)> {
    struct Outer(Vec<(u32, ColumnId)>);
    impl<'p> RelPlanVisitor<'p> for Outer {
        fn visit_scalar_expr(&mut self, expr: &'p ScalarExpr) {
            if let ScalarExpr::OuterRef { scope, column, .. } = expr {
                self.0.push((scope.0, *column));
            }
            crate::ir::visitor::walk_scalar_expr(self, expr);
        }
    }
    let mut outer = Outer(Vec::new());
    outer.visit_rel_plan(plan);
    outer.0
}

#[test]
fn a_subquery_in_returning_reads_the_written_column_through_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let (written, subquery, bindings) = update_returning_subquery(
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE s.k = t.a)",
    );
    assert_eq!(
        outer_refs(&subquery),
        vec![(1, written[0])],
        "{subquery:#?}"
    );
    assert_eq!(
        scans_of(&subquery, &bindings, "s"),
        vec![vec!["X".to_string(), "K".to_string()]],
        "{subquery:#?}"
    );
    // Two subquery boundaries away.
    let (written, subquery, _) = update_returning_subquery(
        "UPDATE t SET a = 1 \
             RETURNING (SELECT MAX(x) FROM s WHERE EXISTS (SELECT 1 FROM r WHERE r.k = t.a))",
    );
    assert_eq!(
        outer_refs(&subquery),
        vec![(2, written[0])],
        "{subquery:#?}"
    );
}

#[test]
fn an_unqualified_name_in_a_returning_subquery_is_its_one_sources() {
    let _folding = crate::ir::normalize::default_folding();
    let (_, subquery, bindings) = update_returning_subquery(
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE s.k = a)",
    );
    assert_eq!(outer_refs(&subquery), vec![], "{subquery:#?}");
    assert_eq!(
        scans_of(&subquery, &bindings, "s"),
        vec![vec!["X".to_string(), "K".to_string(), "A".to_string()]],
        "{subquery:#?}"
    );
}

#[test]
fn a_returning_subquery_with_no_source_reads_the_written_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (written, subquery, _) =
        update_returning_subquery("UPDATE t SET a = 1 RETURNING (SELECT a + 1)");
    assert_eq!(
        outer_refs(&subquery),
        vec![(1, written[0])],
        "{subquery:#?}"
    );
}

#[test]
fn a_subquerys_own_column_hides_a_written_column() {
    let _folding = crate::ir::normalize::default_folding();
    // A column the subquery's source lists, a source the qualifier
    // names, a select alias the subquery defines, and an unqualified
    // name beside a qualified read of it, in either order.
    for src in [
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(a) FROM (SELECT x AS a FROM s) d)",
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(s.a) FROM s)",
        "UPDATE t SET a = 1 RETURNING (SELECT x AS a FROM s ORDER BY a LIMIT 1)",
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE s.a > 0 AND a < 9)",
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE a < 9 AND s.a > 0)",
    ] {
        let (_, subquery, _) = update_returning_subquery(src);
        assert_eq!(outer_refs(&subquery), vec![], "{src}\n{subquery:#?}");
    }
    // Both orders read one column of `s` twice.
    for src in [
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE s.a > 0 AND a < 9)",
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE a < 9 AND s.a > 0)",
    ] {
        let (_, subquery, bindings) = update_returning_subquery(src);
        assert_eq!(
            scans_of(&subquery, &bindings, "s"),
            vec![vec!["X".to_string(), "A".to_string()]],
            "{src}\n{subquery:#?}"
        );
    }
}

#[test]
fn the_catalog_says_whether_a_subquerys_table_has_the_written_name() {
    let _folding = crate::ir::normalize::default_folding();
    // `users` has a `name`: the subquery reads its own table's column.
    let declared = lower_with_users_catalog(
        "UPDATE t SET name = 'x' \
             RETURNING (SELECT MAX(id) FROM analytics.public.users WHERE name IS NOT NULL)",
    );
    assert_eq!(outer_refs(&declared), vec![], "{declared:#?}");
    // It has no `flag`: the subquery reads the written column.
    let undeclared = lower_with_users_catalog(
        "UPDATE t SET flag = 1 \
             RETURNING (SELECT MAX(id) FROM analytics.public.users WHERE flag = 1)",
    );
    let RelPlan::Update { assignments, .. } = &undeclared else {
        panic!("expected Update, got {undeclared:#?}");
    };
    assert_eq!(
        outer_refs(&undeclared),
        vec![(1, written_by(assignments)[0])],
        "{undeclared:#?}"
    );
}

/// The target's node and read list of the DML statement `plan`.
fn dml_target(plan: &RelPlan) -> (crate::ast::NodeId, &[ColumnId]) {
    let (RelPlan::Insert {
        target_node,
        target_read_columns,
        ..
    }
    | RelPlan::Update {
        target_node,
        target_read_columns,
        ..
    }
    | RelPlan::Delete {
        target_node,
        target_read_columns,
        ..
    }
    | RelPlan::Merge {
        target_node,
        target_read_columns,
        ..
    }) = plan
    else {
        panic!("expected a DML statement, got {plan:#?}");
    };
    (*target_node, target_read_columns)
}

/// The node a table column belongs to.
fn table_node_of(column: ColumnId, bindings: &BindingTable) -> crate::ast::NodeId {
    match bindings.get(column).map(|b| &b.origin) {
        Some(ColumnOrigin::Table { table_node, .. }) => *table_node,
        other => panic!("expected a table column, got {other:?}"),
    }
}

/// Checks that the nested queries of the DML statement `src` read
/// one column of its target, one boundary out, `reads` times, and
/// that the target lists that column alone.
fn assert_nested_reads_of_the_target(src: &str, reads: usize) {
    let (plan, bindings) = lower_with_bindings(src);
    let (target_node, listed) = dml_target(&plan);
    let outer = outer_refs(&plan);
    let Some(&(_, column)) = outer.first() else {
        panic!("expected a correlated read: {plan:#?}");
    };
    assert_eq!(outer, vec![(1, column); reads], "{plan:#?}");
    assert_eq!(table_node_of(column, &bindings), target_node, "{plan:#?}");
    assert_eq!(listed, &[column], "{plan:#?}");
    assert_eq!(display_names(listed, &bindings), vec!["ID"], "{plan:#?}");
}

#[test]
fn a_nested_query_reads_the_dml_target() {
    let _folding = crate::ir::normalize::default_folding();
    assert_nested_reads_of_the_target(
        "UPDATE products p SET x = (SELECT MAX(o.amt) FROM orders o WHERE o.pid = p.id)",
        1,
    );
}

#[test]
fn a_nested_query_reads_the_target_by_table_name() {
    let _folding = crate::ir::normalize::default_folding();
    assert_nested_reads_of_the_target(
        "UPDATE products SET x = (SELECT MAX(o.amt) FROM orders o WHERE o.pid = products.id)",
        1,
    );
}

#[test]
fn a_table_name_an_inner_alias_hides_is_the_outer_table() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "DELETE FROM orders WHERE amount < \
             (SELECT AVG(o2.amount) FROM orders o2 WHERE o2.k = orders.id)",
        "UPDATE orders SET amount = 0 WHERE amount < \
             (SELECT AVG(o2.amount) FROM orders o2 WHERE o2.k = orders.id)",
        "DELETE FROM orders WHERE EXISTS \
             (SELECT 1 FROM orders o2 WHERE o2.k = orders.id AND o2.id > orders.id)",
    ] {
        let reads = if src.contains("EXISTS") { 2 } else { 1 };
        let (plan, bindings) = lower_with_bindings(src);
        let (target_node, _) = dml_target(&plan);
        let outer = outer_refs(&plan);
        let Some(&(_, column)) = outer.first() else {
            panic!("expected a correlated read: {plan:#?}");
        };
        assert_eq!(outer, vec![(1, column); reads], "{plan:#?}");
        assert_eq!(table_node_of(column, &bindings), target_node, "{plan:#?}");
        assert_eq!(display_names(&[column], &bindings), vec!["ID"], "{plan:#?}");
    }
    // A query with no target: the outer scan's column, one boundary out.
    let (plan, bindings) = lower_with_bindings(
        "SELECT id FROM orders WHERE amount < \
             (SELECT AVG(o2.amount) FROM orders o2 WHERE o2.user_id = orders.user_id)",
    );
    let outer = outer_refs(&plan);
    let [(1, column)] = outer.as_slice() else {
        panic!("expected one correlated read: {plan:#?}");
    };
    assert_eq!(
        display_names(&[*column], &bindings),
        vec!["USER_ID"],
        "{plan:#?}"
    );
}

#[test]
fn a_delete_target_is_read_from_exists() {
    let _folding = crate::ir::normalize::default_folding();
    assert_nested_reads_of_the_target(
        "DELETE FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)",
        1,
    );
}

#[test]
fn two_nested_queries_share_the_targets_column() {
    let _folding = crate::ir::normalize::default_folding();
    assert_nested_reads_of_the_target(
        "UPDATE products p SET \
             x = (SELECT MAX(o.amt) FROM orders o WHERE o.pid = p.id), \
             y = (SELECT MIN(o.amt) FROM orders o WHERE o.pid = p.id)",
        2,
    );
}

#[test]
fn the_target_is_not_the_blocks_single_source() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("UPDATE t SET a = 1 FROM s WHERE k = 2");
    let RelPlan::Update {
        target_read_columns,
        from: Some(from),
        predicate: Some(predicate),
        ..
    } = &plan
    else {
        panic!("expected Update with FROM and WHERE, got {plan:#?}");
    };
    let RelPlan::Scan { columns, .. } = from.as_ref() else {
        panic!("expected a Scan, got {from:#?}");
    };
    assert_eq!(columns, &columns_read(predicate), "{plan:#?}");
    assert_eq!(display_names(columns, &bindings), vec!["K"], "{plan:#?}");
    assert!(target_read_columns.is_empty(), "{plan:#?}");
}

#[test]
fn a_catalogued_target_lists_only_what_is_read() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::catalog_context::CatalogContext;
    let (plan, catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(
        "UPDATE analytics.public.users SET name = 'x' WHERE id = 1",
    );
    let RelPlan::Update {
        target_read_columns,
        predicate: Some(predicate),
        ..
    } = &plan
    else {
        panic!("expected Update with WHERE, got {plan:#?}");
    };
    assert_eq!(target_read_columns, &columns_read(predicate), "{plan:#?}");
    assert_eq!(
        display_names(target_read_columns, &bindings),
        vec!["ID"],
        "{plan:#?}"
    );
    let metadata = catalog_ctx.column_metadata(target_read_columns[0]);
    assert_eq!(
        metadata.map(|m| (m.nullable, m.data_type.as_deref())),
        Some((Some(true), Some("NUMBER"))),
        "{plan:#?}"
    );
}

#[test]
fn an_insert_with_no_read_lists_nothing() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower_with_users_catalog("INSERT INTO analytics.public.users (id) VALUES (1)");
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
}

/// Every unattributed column of the statement: its id and its
/// qualifier and name as written, in allocation order.
fn unattributed(bindings: &BindingTable) -> Vec<(ColumnId, String)> {
    bindings
        .iter()
        .filter_map(|(id, binding)| match &binding.origin {
            ColumnOrigin::Unattributed {
                qualifier, column, ..
            } => Some((
                *id,
                match qualifier {
                    Some(qualifier) => format!("{qualifier}.{}", column.text()),
                    None => column.text().into_owned(),
                },
            )),
            ColumnOrigin::Table { .. }
            | ColumnOrigin::Computed { .. }
            | ColumnOrigin::Merged { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Variable { .. } => None,
        })
        .collect()
}

/// Every column a source or a DML target of `plan` lists, nested
/// plans included.
fn listed_by_sources(plan: &RelPlan) -> Vec<ColumnId> {
    struct Listed(Vec<ColumnId>);
    impl<'a> RelPlanVisitor<'a> for Listed {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            match plan {
                RelPlan::Scan { columns, .. }
                | RelPlan::Values { columns, .. }
                | RelPlan::ModelRef { columns, .. }
                | RelPlan::DerivedTable { columns, .. } => self.0.extend(columns),
                RelPlan::CteRef {
                    columns, demanded, ..
                } => {
                    self.0.extend(columns);
                    self.0.extend(demanded.iter().map(|d| d.column));
                }
                RelPlan::TableFunction {
                    output_columns,
                    ordinality,
                    ..
                } => {
                    self.0.extend(output_columns);
                    self.0
                        .extend(ordinality.as_deref().map(|ordinality| ordinality.output));
                }
                RelPlan::Insert {
                    target_read_columns,
                    ..
                }
                | RelPlan::Update {
                    target_read_columns,
                    ..
                }
                | RelPlan::Delete {
                    target_read_columns,
                    ..
                }
                | RelPlan::Merge {
                    target_read_columns,
                    ..
                } => self.0.extend(target_read_columns),
                RelPlan::Project { .. }
                | RelPlan::Filter { .. }
                | RelPlan::Aggregate { .. }
                | RelPlan::Window { .. }
                | RelPlan::Join { .. }
                | RelPlan::SetOp { .. }
                | RelPlan::Lockstep { .. }
                | RelPlan::Sort { .. }
                | RelPlan::Limit { .. }
                | RelPlan::MultiInsert { .. }
                | RelPlan::Explain { .. }
                | RelPlan::CreateAsQuery { .. }
                | RelPlan::CreateTableForm { .. }
                | RelPlan::WithScope { .. }
                | RelPlan::Unnest { .. }
                | RelPlan::Pivot { .. }
                | RelPlan::Unpivot { .. }
                | RelPlan::MatchRecognize { .. }
                | RelPlan::ConnectBy { .. }
                | RelPlan::TableSample { .. }
                | RelPlan::InvalidInput { .. }
                | RelPlan::ParseRecovery { .. }
                | RelPlan::Opaque { .. } => {}
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut listed = Listed(Vec::new());
    listed.visit_rel_plan(plan);
    listed.0
}

/// Checks that `src` has exactly the unattributed columns `names`,
/// each under one id, and that no source or target lists any.
fn assert_unattributed(src: &str, names: &[&str]) -> (RelPlan, BindingTable) {
    let (plan, bindings) = lower_with_bindings(src);
    let found = unattributed(&bindings);
    let found_names: Vec<&str> = found.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(found_names, names, "{src}\n{plan:#?}");
    let listed = listed_by_sources(&plan);
    for (id, name) in &found {
        assert!(!listed.contains(id), "{src}: {name} is listed\n{plan:#?}");
    }
    (plan, bindings)
}

#[test]
fn an_ambiguous_name_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = assert_unattributed("SELECT a FROM t1 JOIN t2 ON t1.k = t2.k", &["a"]);
    let RelPlan::Project { items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one expression item, got {items:#?}");
    };
    assert_eq!(
        columns_read(&item.expr),
        vec![unattributed(&bindings)[0].0],
        "{plan:#?}"
    );
}

#[test]
fn a_block_has_one_unattributed_id_per_qualifier_and_name() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = assert_unattributed(
        "SELECT a, zz.a AS b, ZZ.A AS c, yy.a AS d FROM t1 JOIN t2 ON t1.k = t2.k WHERE a > 0",
        &["a", "zz.a", "yy.a"],
    );
    let ids: Vec<ColumnId> = unattributed(&bindings).iter().map(|(id, _)| *id).collect();
    let RelPlan::Project { items, input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter { predicate, .. } = input.as_ref() else {
        panic!("expected Filter under the Project, got {input:#?}");
    };
    let mut reads = columns_read(predicate);
    for item in items {
        if let ProjectItem::Expr(item) = item {
            reads.extend(columns_read(&item.expr));
        }
    }
    assert_eq!(
        reads,
        vec![ids[0], ids[0], ids[1], ids[1], ids[2]],
        "{plan:#?}"
    );
    // Two pseudo rows of a trigger are two columns.
    assert_unattributed(
        "UPDATE audit SET n = 1 WHERE OLD.total = 1 AND NEW.total = 2",
        &["OLD.total", "NEW.total"],
    );
    // So are two dotted paths that end in one name and start with no
    // source, and one path written twice is one column.
    assert_unattributed(
        "SELECT a.id FROM t a JOIN t b ON a.id = b.id \
             WHERE x.addr.zip = 1 AND y.addr.zip = 2 AND X.ADDR.zip > 0",
        &["x.addr.zip", "y.addr.zip"],
    );
}

// The column list after a pivot's alias names its columns by position:
// the columns it passes, then its value columns. A position is known
// where the catalog declares the table, or the subquery places its
// columns; the list does not rename the subquery's.
#[test]
fn a_pivots_alias_list_names_its_columns_by_position() {
    let _folding = crate::ir::normalize::default_folding();
    let pivot = "PIVOT (SUM(amount) FOR quarter IN ('Q1', 'Q2')) AS p (region, first_q, second_q)";
    let table = [("T", &["K", "QUARTER", "AMOUNT"][..])];
    // The Pivot under the Project, and the columns each item reads.
    fn read(plan: &RelPlan) -> (&RelPlan, Vec<Vec<ColumnId>>) {
        let RelPlan::Project { items, input, .. } = plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let reads = items
            .iter()
            .map(|item| match item {
                ProjectItem::Expr(item) => columns_read(&item.expr),
                other => panic!("an expression item: {other:#?}"),
            })
            .collect();
        (input.as_ref(), reads)
    }
    for from in [
        format!("analytics.public.t {pivot}"),
        format!("(SELECT k, quarter, amount FROM analytics.public.t) {pivot}"),
    ] {
        let (plan, _, bindings) = lower_with_catalog_tables(
            &format!("SELECT p.region, first_q, p.second_q FROM {from}"),
            &table,
        );
        let (pivot_plan, reads) = read(&plan);
        assert!(matches!(pivot_plan, RelPlan::Pivot { .. }), "{plan:#?}");
        let schema = pivot_plan.output_schema();
        assert_eq!(schema.len(), 3, "{plan:#?}");
        assert_eq!(
            reads,
            schema
                .iter()
                .map(|&column| vec![column])
                .collect::<Vec<_>>(),
            "{from}"
        );
        // The aggregate reads the subquery's own `amount`.
        if let RelPlan::Pivot { aggregates, .. } = pivot_plan {
            let arg = aggregates[0].args[0].clone();
            assert!(
                columns_read(&arg).iter().all(|&column| bindings
                    .get(column)
                    .is_some_and(|b| b.display_name.eq_ignore_ascii_case("amount"))),
                "{from}: {plan:#?}"
            );
        }
        assert!(unattributed(&bindings).is_empty(), "{from}: {plan:#?}");
    }
    // A star over it has the names the list gives.
    let (plan, _, bindings) =
        lower_with_catalog_tables(&format!("SELECT * FROM analytics.public.t {pivot}"), &table);
    let names: Vec<String> = plan
        .output_schema()
        .iter()
        .filter_map(|&column| {
            bindings
                .get(column)
                .map(|b| b.display_name.to_ascii_lowercase())
        })
        .collect();
    assert_eq!(names, ["region", "first_q", "second_q"], "{plan:#?}");
    // An unpivot's: the columns it passes, its name column, its value.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "SELECT region, qtr, u.amt FROM analytics.public.q \
             UNPIVOT (amount FOR quarter IN (q1, q2)) AS u (region, qtr, amt)",
        &[("Q", &["K", "Q1", "Q2"])],
    );
    let (unpivot, reads) = read(&plan);
    let RelPlan::Unpivot {
        value_columns,
        name_column,
        ..
    } = unpivot
    else {
        panic!("expected Unpivot, got {plan:#?}");
    };
    assert_eq!(
        reads[1..],
        [vec![*name_column], vec![value_columns[0]]],
        "{plan:#?}"
    );
    assert!(
        bindings
            .get(reads[0][0])
            .is_some_and(|b| b.display_name.eq_ignore_ascii_case("k")),
        "{plan:#?}"
    );
    // Without the catalog no position is known: a name of the list is
    // read as a name under any pivot of an unlisted table is.
    let (plan, _) = lower_with_bindings(&format!("SELECT region FROM t {pivot}"));
    let (pivot_plan, reads) = read(&plan);
    let RelPlan::Pivot { output_columns, .. } = pivot_plan else {
        panic!("expected Pivot, got {plan:#?}");
    };
    assert!(!output_columns.contains(&reads[0][0]), "{plan:#?}");
}

#[test]
fn a_catalog_attributes_it() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog_ctx, bindings) = lower_with_catalog_tables(
        "SELECT a FROM analytics.public.t1 JOIN analytics.public.t2 ON t1.k = t2.k",
        &[("T1", &["K"]), ("T2", &["K", "A"])],
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let RelPlan::Project { items, input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one expression item, got {items:#?}");
    };
    let RelPlan::Join { right, .. } = input.as_ref() else {
        panic!("expected a Join under the Project, got {input:#?}");
    };
    let RelPlan::Scan {
        columns, node_id, ..
    } = right.as_ref()
    else {
        panic!("expected a Scan on the right, got {right:#?}");
    };
    let [a] = columns_read(&item.expr)[..] else {
        panic!("expected one column read, got {:#?}", item.expr);
    };
    assert_eq!(table_node_of(a, &bindings), *node_id, "{plan:#?}");
    assert!(columns.contains(&a), "{plan:#?}");
}

#[test]
fn a_natural_joins_common_column_is_unattributed_where_the_tables_columns_are_not_known() {
    let _folding = crate::ir::normalize::default_folding();
    assert_unattributed("SELECT id FROM users NATURAL JOIN orders", &["id"]);
    // A catalog that declares both tables says which names they
    // share: the name reads the column the join merges.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "SELECT id FROM analytics.public.users NATURAL JOIN analytics.public.orders",
        &[("USERS", &["ID", "NAME"]), ("ORDERS", &["ID", "TOTAL"])],
    );
    assert!(unattributed(&bindings).is_empty(), "{plan:#?}");
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Join { using, .. } = input.as_ref() else {
        panic!("expected Join, got {input:#?}");
    };
    let [merged] = using.as_slice() else {
        panic!("expected one merged column: {plan:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one item: {plan:#?}");
    };
    assert!(
        matches!(&item.expr, ScalarExpr::Column { column, .. } if *column == merged.merged),
        "{plan:#?}"
    );
    // The join reads the column of each table it merges.
    let listed = listed_by_sources(&plan);
    assert!(
        listed.contains(&merged.left) && listed.contains(&merged.right),
        "{plan:#?}"
    );
}

#[test]
fn an_unknown_qualifier_in_dml_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = assert_unattributed("UPDATE t SET a = zz.e WHERE id = 1", &["zz.e"]);
    let (_, listed) = dml_target(&plan);
    assert_eq!(display_names(listed, &bindings), vec!["ID"], "{plan:#?}");
}

#[test]
fn an_ambiguous_name_in_dml_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _) = assert_unattributed("UPDATE t SET a = b FROM u, v", &["b"]);
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    // In a join condition of a `USING` list.
    let (plan, _) = assert_unattributed(
        "DELETE FROM t USING u JOIN v ON k = 1 WHERE t.id = u.id",
        &["k"],
    );
    let (_, listed) = dml_target(&plan);
    assert_eq!(listed.len(), 1, "{plan:#?}");
}

/// What an `INSERT` with a conflict clause holds for its proposed and
/// returned rows.
struct Upsert<'p> {
    declared: &'p [ColumnId],
    unplaced: &'p [ColumnId],
    defaulted: &'p [ColumnId],
    /// The columns the conflict action writes.
    updated: Vec<ColumnId>,
    /// The conflict action's `WHERE`.
    action_where: Option<&'p ScalarExpr>,
    merges: &'p [ReturnedMerge],
    returning: &'p Option<Returning>,
}

fn upsert(plan: &RelPlan) -> Upsert<'_> {
    let RelPlan::Insert {
        target_columns,
        unplaced_columns,
        defaulted_columns,
        on_conflict: Some(conflict),
        returned_merges,
        returning,
        ..
    } = plan
    else {
        panic!("expected an INSERT with a conflict clause, got {plan:#?}");
    };
    let (assignments, action_where) = match &conflict.action {
        ConflictAction::DoUpdate {
            assignments,
            where_clause,
        } => (assignments, where_clause.as_ref()),
        ConflictAction::MySqlDuplicateKeyUpdate { assignments } => (assignments, None),
        ConflictAction::DoNothing => panic!("expected an updating action, got {plan:#?}"),
    };
    Upsert {
        declared: target_columns,
        unplaced: unplaced_columns,
        defaulted: defaulted_columns,
        updated: written_by(assignments),
        action_where,
        merges: returned_merges,
        returning,
    }
}

fn lower_with_dialect_and_bindings(src: &str, dialect: &dyn Dialect) -> (RelPlan, BindingTable) {
    let stmt = parse_one_with_dialect(src, dialect);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    (plan, bindings)
}

#[test]
fn excluded_reads_the_inserted_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email",
    );
    let declared = upsert(&plan).declared;
    assert_eq!(conflict_action_reads(&plan), vec![declared[1]], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
}

#[test]
fn excluded_of_an_unwritten_column_is_its_default() {
    let _folding = crate::ir::normalize::default_folding();
    let (postgres, mysql) = (crate::dialect::postgres(), crate::dialect::mysql());
    for (src, dialect) in [
        (
            "INSERT INTO users (id) VALUES (1) \
                 ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email, name = EXCLUDED.email",
            postgres.as_ref(),
        ),
        (
            "INSERT INTO users (id) VALUES (1) \
                 ON DUPLICATE KEY UPDATE email = VALUES(email), name = VALUES(email)",
            mysql.as_ref(),
        ),
        (
            "INSERT INTO users (id) VALUES (1) AS n \
                 ON DUPLICATE KEY UPDATE email = n.email, name = n.email",
            mysql.as_ref(),
        ),
    ] {
        let (plan, bindings) = lower_with_dialect_and_bindings(src, dialect);
        // Both reads are one column of the INSERT, which holds the
        // target column's default: no read of the target.
        let [read, again] = conflict_action_reads(&plan)[..] else {
            panic!("{src}: expected two column reads: {plan:#?}");
        };
        assert_eq!(read, again, "{src}\n{plan:#?}");
        assert_eq!(upsert(&plan).defaulted, &[read], "{src}\n{plan:#?}");
        assert!(
            matches!(
                bindings.get(read).map(|b| &b.origin),
                Some(ColumnOrigin::Computed { .. })
            ),
            "{src}\n{plan:#?}"
        );
        let (_, listed) = dml_target(&plan);
        assert!(listed.is_empty(), "{src}\n{plan:#?}");
        assert_eq!(display_names(&[read], &bindings), vec!["EMAIL"], "{src}");
        assert_eq!(unattributed(&bindings), vec![], "{src}\n{plan:#?}");
    }
}

#[test]
fn a_conflict_actions_where_reads_the_target_and_the_proposed_row() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO t (a) VALUES (1) \
             ON CONFLICT (a) DO UPDATE SET a = EXCLUDED.a WHERE t.a <> EXCLUDED.a",
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (target_node, listed) = dml_target(&plan);
    let [of_target] = listed else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_eq!(
        table_node_of(*of_target, &bindings),
        target_node,
        "{plan:#?}"
    );
    let upsert = upsert(&plan);
    let Some(action_where) = upsert.action_where else {
        panic!("expected a WHERE on the conflict action: {plan:#?}");
    };
    assert_eq!(
        columns_read(action_where),
        vec![*of_target, upsert.declared[0]],
        "{plan:#?}"
    );
    assert_eq!(
        conflict_action_reads(&plan),
        vec![upsert.declared[0]],
        "{plan:#?}"
    );
}

#[test]
fn a_mysql_row_alias_is_the_proposed_row() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') AS new \
             ON DUPLICATE KEY UPDATE email = new.email",
        mysql.as_ref(),
    );
    let declared = upsert(&plan).declared;
    assert_eq!(conflict_action_reads(&plan), vec![declared[1]], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");

    // A column the INSERT does not write holds its default.
    let (plan, _) = lower_with_dialect_and_bindings(
        "INSERT INTO users (id) VALUES (1) AS new ON DUPLICATE KEY UPDATE email = new.email",
        mysql.as_ref(),
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    assert_eq!(
        conflict_action_reads(&plan),
        upsert(&plan).defaulted,
        "{plan:#?}"
    );

    // The alias's column list renames the written columns by position.
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') AS /* row */ new (i, e) \
             ON DUPLICATE KEY UPDATE email = new.e",
        mysql.as_ref(),
    );
    let declared = upsert(&plan).declared;
    assert_eq!(conflict_action_reads(&plan), vec![declared[1]], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn mysql_values_function_reads_the_proposed_row() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON DUPLICATE KEY UPDATE email = VALUES(email)",
        mysql.as_ref(),
    );
    let declared = upsert(&plan).declared;
    assert_eq!(conflict_action_reads(&plan), vec![declared[1]], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");

    // A column the INSERT does not write holds its default.
    let (plan, _) = lower_with_dialect_and_bindings(
        "INSERT INTO users (id) VALUES (1) ON DUPLICATE KEY UPDATE email = VALUES(email)",
        mysql.as_ref(),
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    assert_eq!(
        conflict_action_reads(&plan),
        upsert(&plan).defaulted,
        "{plan:#?}"
    );

    // Outside the clause `VALUES` is a call like any other.
    let (plan, _) = lower_with_dialect_and_bindings(
        "UPDATE users SET email = VALUES(email) WHERE id = 1",
        mysql.as_ref(),
    );
    let RelPlan::Update { assignments, .. } = &plan else {
        panic!("expected Update, got {plan:#?}");
    };
    assert!(
        matches!(row_pairs(assignments)[0].1, ScalarExpr::FuncCall { .. }),
        "{plan:#?}"
    );
}

#[test]
fn unqualified_row_alias_columns_read_the_proposed_row() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO t (a, b) VALUES (1, 2) AS new (m, n) \
             ON DUPLICATE KEY UPDATE c = m + n",
        mysql.as_ref(),
    );
    let declared = upsert(&plan).declared;
    assert_eq!(
        conflict_action_reads(&plan),
        vec![declared[0], declared[1]],
        "{plan:#?}"
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");

    // From a query nested in the action, one boundary out.
    let (plan, _) = lower_with_dialect_and_bindings(
        "INSERT INTO t (a, b) VALUES (1, 2) AS new (m, n) \
             ON DUPLICATE KEY UPDATE c = (SELECT n)",
        mysql.as_ref(),
    );
    let declared = upsert(&plan).declared;
    assert_eq!(outer_refs(&plan), vec![(1, declared[1])], "{plan:#?}");

    // A name the list lacks is the target's column, as a bare name
    // in the clause is.
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO t (a, b) VALUES (1, 2) AS new (m, n) \
             ON DUPLICATE KEY UPDATE c = a + 1",
        mysql.as_ref(),
    );
    let (target_node, listed) = dml_target(&plan);
    assert_eq!(conflict_action_reads(&plan), listed, "{plan:#?}");
    assert_eq!(
        table_node_of(listed[0], &bindings),
        target_node,
        "{plan:#?}"
    );

    // A column the catalog declares for the target keeps the name.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.t (a, b) VALUES (1, 2) AS new (m, n) \
             ON DUPLICATE KEY UPDATE c = m + n",
        &[("T", &["A", "B", "C", "M"])],
    );
    let declared = upsert(&plan).declared;
    let (target_node, listed) = dml_target(&plan);
    let [of_target] = listed else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_eq!(
        conflict_action_reads(&plan),
        vec![*of_target, declared[1]],
        "{plan:#?}"
    );
    assert_eq!(
        table_node_of(*of_target, &bindings),
        target_node,
        "{plan:#?}"
    );
    assert_eq!(display_names(listed, &bindings), vec!["M"], "{plan:#?}");
}

#[test]
fn a_row_alias_column_named_like_a_declared_column_reads_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    // The bare name is the target's column; the proposed one is
    // written through the alias.
    for (alias_list, assignment) in [("(a, b)", "b = b + 1"), ("(b, a)", "a = b")] {
        let insert = |table: &str| {
            format!(
                "INSERT INTO {table} (a, b) VALUES (1, 2) AS new {alias_list} \
                     ON DUPLICATE KEY UPDATE {assignment}"
            )
        };
        let plain = lower_with_bindings(&insert("t"));
        let (plan, _, bindings) =
            lower_with_catalog_tables(&insert("analytics.public.t"), &[("T", &["A", "B"])]);
        for (plan, bindings) in [plain, (plan, bindings)] {
            let (target_node, listed) = dml_target(&plan);
            let [of_target] = listed else {
                panic!("{assignment}: expected one column read of the target: {plan:#?}");
            };
            assert_eq!(
                conflict_action_reads(&plan),
                vec![*of_target],
                "{assignment}\n{plan:#?}"
            );
            assert_eq!(table_node_of(*of_target, &bindings), target_node);
            assert_eq!(display_names(listed, &bindings), vec!["B"], "{plan:#?}");
            assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
        }
    }
}

#[test]
fn a_row_alias_column_with_no_declared_position_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    // No column list to count the alias list against: bare and
    // through the alias, one column of no source.
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO users VALUES (1, 'a') AS new (m, n) \
             ON DUPLICATE KEY UPDATE email = n, id = new.n",
    );
    let [(column, written)] = &unattributed(&bindings)[..] else {
        panic!("expected one unattributed column: {plan:#?}");
    };
    assert_eq!(written, "new.n", "{plan:#?}");
    assert_eq!(
        conflict_action_reads(&plan),
        vec![*column, *column],
        "{plan:#?}"
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");

    // With a catalog that lists the target's columns in order, the
    // INSERT writes them by position: `n` is the second, EMAIL.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.users VALUES (1, 'a') AS new (m, n) \
             ON DUPLICATE KEY UPDATE email = n",
        &[("USERS", &["ID", "EMAIL"])],
    );
    let declared = upsert(&plan).declared;
    assert_eq!(conflict_action_reads(&plan), vec![declared[1]], "{plan:#?}");
    assert_eq!(display_names(&[declared[1]], &bindings), vec!["EMAIL"]);
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");

    // An alias list longer than the column list: its last name has no
    // position, with a catalog as without one.
    let src = "INSERT INTO analytics.public.users (id) VALUES (1) AS new (m, n) \
             ON DUPLICATE KEY UPDATE email = n";
    let (plan, _, bindings) = lower_with_catalog_tables(src, &[("USERS", &["ID", "EMAIL"])]);
    let [(column, written)] = &unattributed(&bindings)[..] else {
        panic!("{src}: expected one unattributed column: {plan:#?}");
    };
    assert_eq!(written, "new.n", "{src}");
    assert_eq!(conflict_action_reads(&plan), vec![*column], "{src}");
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{src}\n{plan:#?}");
}

#[test]
fn mysql_values_names_a_target_column_not_an_alias() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    // `m` is no column the INSERT writes: the target's `m`, which
    // holds its default.
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO t (a, b) VALUES (1, 2) AS new (m, n) \
             ON DUPLICATE KEY UPDATE b = VALUES(m)",
        mysql.as_ref(),
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    let defaulted = upsert(&plan).defaulted;
    assert_eq!(conflict_action_reads(&plan), defaulted, "{plan:#?}");
    assert_eq!(display_names(defaulted, &bindings), vec!["M"], "{plan:#?}");

    // A written column is read by its own name beside the list.
    let (plan, bindings) = lower_with_dialect_and_bindings(
        "INSERT INTO t (a, b) VALUES (1, 2) AS new (m, n) \
             ON DUPLICATE KEY UPDATE b = VALUES(b)",
        mysql.as_ref(),
    );
    let declared = upsert(&plan).declared;
    assert_eq!(conflict_action_reads(&plan), vec![declared[1]], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn excluded_outside_a_conflict_action_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    assert_unattributed("SELECT excluded.x FROM t", &["excluded.x"]);
    // A conflict target's predicate is over the existing row.
    let (plan, _) = assert_unattributed(
        "INSERT INTO t (a) VALUES (1) \
             ON CONFLICT (a) WHERE EXCLUDED.a > 0 DO UPDATE SET a = 2",
        &["EXCLUDED.a"],
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    // The INSERT's own source is lowered before the row is in scope.
    assert_unattributed(
        "INSERT INTO t (a) SELECT EXCLUDED.a FROM s \
             ON CONFLICT (a) DO UPDATE SET a = EXCLUDED.a",
        &["EXCLUDED.a"],
    );
}

#[test]
fn a_nested_query_in_a_conflict_action_reads_the_proposed_row() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') ON CONFLICT (id) DO UPDATE \
             SET email = (SELECT EXCLUDED.email) \
             WHERE EXISTS (SELECT 1 FROM t2 WHERE t2.k = EXCLUDED.id)",
    );
    let declared = upsert(&plan).declared;
    assert_eq!(
        outer_refs(&plan),
        vec![(1, declared[1]), (1, declared[0])],
        "{plan:#?}"
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");

    // A column the INSERT does not write holds its default, read one
    // boundary out.
    let (plan, _) = lower_with_bindings(
        "INSERT INTO users (id) VALUES (1) ON CONFLICT (id) DO UPDATE \
             SET email = (SELECT EXCLUDED.email)",
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    let [read] = upsert(&plan).defaulted else {
        panic!("expected one defaulted column: {plan:#?}");
    };
    assert_eq!(outer_refs(&plan), vec![(1, *read)], "{plan:#?}");
}

#[test]
fn an_insert_with_no_column_list_writes_every_proposed_column() {
    let _folding = crate::ir::normalize::default_folding();
    let users: &[(&str, &[&str])] = &[("USERS", &["ID", "EMAIL"])];
    // No column list: the INSERT writes every column the catalog lists,
    // by position; `EXCLUDED.email` reads the second.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.users VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email WHERE EXCLUDED.email <> 'b'",
        users,
    );
    let upsert_parts = upsert(&plan);
    let [_, written] = upsert_parts.declared else {
        panic!("expected the catalog's two columns: {plan:#?}");
    };
    assert!(upsert_parts.unplaced.is_empty(), "{plan:#?}");
    assert_eq!(conflict_action_reads(&plan), vec![*written], "{plan:#?}");
    assert_eq!(display_names(&[*written], &bindings), vec!["EMAIL"]);
    assert!(
        matches!(
            bindings.get(*written).map(|b| &b.origin),
            Some(ColumnOrigin::Computed { .. })
        ),
        "{plan:#?}"
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");

    // A name the catalog does not declare is the target's, with or
    // without a column list that names it.
    for src in [
        "INSERT INTO analytics.public.users VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.nope",
        "INSERT INTO analytics.public.users (id, nope) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.nope",
    ] {
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(src, users);
        let (target_node, listed) = dml_target(&plan);
        let [read] = listed else {
            panic!("{src}: expected one column read of the target: {plan:#?}");
        };
        assert_eq!(
            conflict_action_reads(&plan),
            vec![*read],
            "{src}\n{plan:#?}"
        );
        assert_eq!(table_node_of(*read, &bindings), target_node, "{src}");
        assert_eq!(catalog_ctx.column_in_catalog(*read), Some(false), "{src}");
        assert!(upsert(&plan).unplaced.is_empty(), "{src}\n{plan:#?}");
    }

    // With no catalog entry for the target it writes the name all the
    // same.
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO users VALUES (1, 'a') ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email",
    );
    let [written] = upsert(&plan).unplaced else {
        panic!("expected one unplaced column: {plan:#?}");
    };
    assert_eq!(conflict_action_reads(&plan), vec![*written], "{plan:#?}");
    assert_eq!(display_names(&[*written], &bindings), vec!["EMAIL"]);
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn a_returned_column_of_an_insert_with_no_column_list_is_the_written_one() {
    let _folding = crate::ir::normalize::default_folding();
    // With no conflict clause, and under one that does nothing.
    for src in [
        "INSERT INTO users VALUES (1, 'a') RETURNING email",
        "INSERT INTO users VALUES (1, 'a') ON CONFLICT (id) DO NOTHING RETURNING email",
        "INSERT INTO users AS u VALUES (1, 'a') RETURNING u.email",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let RelPlan::Insert {
            unplaced_columns,
            returned_merges,
            returning,
            ..
        } = &plan
        else {
            panic!("{src}: expected Insert, got {plan:#?}");
        };
        let [written] = unplaced_columns.as_slice() else {
            panic!("{src}: expected one unplaced column: {plan:#?}");
        };
        assert_eq!(returned_reads(returning), vec![*written], "{src}");
        assert_eq!(display_names(&[*written], &bindings), vec!["EMAIL"]);
        assert!(returned_merges.is_empty(), "{src}\n{plan:#?}");
        let (_, listed) = dml_target(&plan);
        assert!(listed.is_empty(), "{src}\n{plan:#?}");
    }

    // Under an update that leaves the column, the stored value too.
    let (plan, bindings) = lower_with_bindings(
        "INSERT INTO users VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = 'x' RETURNING email",
    );
    let parts = upsert(&plan);
    let (_, listed) = dml_target(&plan);
    let ([merge], [written], [stored]) = (parts.merges, parts.unplaced, listed) else {
        panic!("expected one merge of an unplaced and a stored column: {plan:#?}");
    };
    assert_eq!(returned_reads(parts.returning), vec![merge.column]);
    assert_eq!(merge.alternatives, vec![*written, *stored], "{plan:#?}");
    assert_eq!(display_names(listed, &bindings), vec!["EMAIL"], "{plan:#?}");

    // A name the catalog says the target lacks is the target's.
    let (plan, catalog_ctx, _) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.users VALUES (1, 'a') RETURNING nope",
        &[("USERS", &["ID", "EMAIL"])],
    );
    let RelPlan::Insert {
        unplaced_columns,
        returning,
        ..
    } = &plan
    else {
        panic!("expected Insert, got {plan:#?}");
    };
    let (_, listed) = dml_target(&plan);
    assert_eq!(returned_reads(returning), listed, "{plan:#?}");
    assert_eq!(catalog_ctx.column_in_catalog(listed[0]), Some(false));
    assert!(unplaced_columns.is_empty(), "{plan:#?}");
}

#[test]
fn an_upserts_returned_column_reads_both_written_values() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = 'b' RETURNING email",
    );
    let parts = upsert(&plan);
    let [merge] = parts.merges else {
        panic!("expected one returned merge: {plan:#?}");
    };
    assert_eq!(returned_reads(parts.returning), vec![merge.column]);
    assert_eq!(
        merge.alternatives,
        vec![parts.declared[1], parts.updated[0]],
        "{plan:#?}"
    );

    // No column list and no catalog: the INSERT writes the column
    // all the same.
    let (plan, _) = lower_with_bindings(
        "INSERT INTO users VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = 'b' RETURNING email",
    );
    let parts = upsert(&plan);
    let ([merge], [inserted]) = (parts.merges, parts.unplaced) else {
        panic!("expected one returned merge of one unplaced column: {plan:#?}");
    };
    assert_eq!(returned_reads(parts.returning), vec![merge.column]);
    assert_eq!(
        merge.alternatives,
        vec![*inserted, parts.updated[0]],
        "{plan:#?}"
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");

    // A name the catalog says the target lacks, the catalog listing the
    // columns the INSERT writes: the update's column, as for a column
    // list that leaves the name out.
    let (plan, _, _) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.users VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET nope = 'b' RETURNING nope",
        &[("USERS", &["ID", "EMAIL"])],
    );
    let parts = upsert(&plan);
    assert!(parts.merges.is_empty(), "{plan:#?}");
    assert_eq!(
        returned_reads(parts.returning),
        vec![parts.updated[0]],
        "{plan:#?}"
    );
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
    assert!(parts.unplaced.is_empty(), "{plan:#?}");

    // No column list and a catalog that lists the columns in order: the
    // INSERT writes them by position, as a column list would.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.users VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email RETURNING email",
        &[("USERS", &["ID", "EMAIL"])],
    );
    let parts = upsert(&plan);
    let [merge] = parts.merges else {
        panic!("expected one returned merge: {plan:#?}");
    };
    assert!(parts.unplaced.is_empty(), "{plan:#?}");
    assert_eq!(returned_reads(parts.returning), vec![merge.column]);
    assert_eq!(
        merge.alternatives,
        vec![parts.declared[1], parts.updated[0]],
        "{plan:#?}"
    );
    assert_eq!(
        conflict_action_reads(&plan),
        vec![parts.declared[1]],
        "{plan:#?}"
    );
    assert_eq!(display_names(&[merge.column], &bindings), vec!["EMAIL"]);
    let (_, listed) = dml_target(&plan);
    assert!(listed.is_empty(), "{plan:#?}");
}

#[test]
fn a_returned_merge_is_made_once_and_only_where_it_is_read() {
    let _folding = crate::ir::normalize::default_folding();
    // Two items and a nested query read one merged column.
    let (plan, _) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = 'b' \
             RETURNING email, LOWER(email), (SELECT email)",
    );
    let parts = upsert(&plan);
    let [merge] = parts.merges else {
        panic!("expected one returned merge: {plan:#?}");
    };
    assert_eq!(outer_refs(&plan), vec![(1, merge.column)], "{plan:#?}");

    // A list that reads no column the statement writes makes none.
    let (plan, _) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = 'b' RETURNING name",
    );
    let parts = upsert(&plan);
    assert!(parts.merges.is_empty(), "{plan:#?}");
    let (_, listed) = dml_target(&plan);
    assert_eq!(returned_reads(parts.returning), listed, "{plan:#?}");

    // A nested query whose own source has the name reads its own.
    let (plan, _) = lower_with_bindings(
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET email = 'b' \
             RETURNING (SELECT MAX(s.email) FROM s)",
    );
    assert!(upsert(&plan).merges.is_empty(), "{plan:#?}");
}

#[test]
fn a_values_row_identifier_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "INSERT INTO t (id) VALUES (my_var)",
        "REPLACE INTO t (id) VALUES (my_var)",
    ] {
        let (plan, _) = assert_unattributed(src, &["my_var"]);
        let (_, listed) = dml_target(&plan);
        assert!(listed.is_empty(), "{src}\n{plan:#?}");
    }
    // Where the target's row is in scope the name is the target's.
    let (plan, bindings) = assert_unattributed(
        "INSERT INTO t (id) VALUES (my_var) ON CONFLICT (id) DO UPDATE SET n = n + 1",
        &["my_var"],
    );
    let (_, listed) = dml_target(&plan);
    assert_eq!(display_names(listed, &bindings), vec!["N"], "{plan:#?}");
}

/// The columns the conflict action of the `INSERT` `plan` reads on
/// the right of its assignments.
fn conflict_action_reads(plan: &RelPlan) -> Vec<ColumnId> {
    let RelPlan::Insert {
        on_conflict: Some(conflict),
        ..
    } = plan
    else {
        panic!("expected an INSERT with a conflict clause, got {plan:#?}");
    };
    let assignments = match &conflict.action {
        ConflictAction::DoUpdate { assignments, .. }
        | ConflictAction::MySqlDuplicateKeyUpdate { assignments } => assignments,
        ConflictAction::DoNothing => panic!("expected an updating action, got {plan:#?}"),
    };
    row_pairs(assignments)
        .into_iter()
        .flat_map(|(_, value)| columns_read(value))
        .collect()
}

#[test]
fn a_values_identifier_does_not_hide_the_targets_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = assert_unattributed(
        "INSERT INTO t (id) VALUES (nope) \
             ON CONFLICT (id) DO UPDATE SET email = nope RETURNING nope",
        &["nope"],
    );
    let in_values = unattributed(&bindings)[0].0;
    let (target_node, listed) = dml_target(&plan);
    let [of_target] = listed else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_ne!(*of_target, in_values, "{plan:#?}");
    assert_eq!(
        table_node_of(*of_target, &bindings),
        target_node,
        "{plan:#?}"
    );
    assert_eq!(conflict_action_reads(&plan), vec![*of_target], "{plan:#?}");
    let RelPlan::Insert {
        source: InsertSource::Values(values),
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected an INSERT of VALUES with RETURNING, got {plan:#?}");
    };
    let RelPlan::Values { rows, .. } = values.as_ref() else {
        panic!("expected Values, got {values:#?}");
    };
    assert_eq!(columns_read(&rows[0][0]), vec![in_values], "{plan:#?}");
    let [ReturningItem::Expr { expr, .. }] = returning.items.as_slice() else {
        panic!("expected one returned expression, got {returning:#?}");
    };
    assert_eq!(columns_read(expr), vec![*of_target], "{plan:#?}");
}

#[test]
fn a_plan_held_in_a_policy_body_lists_its_sources_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "CREATE ROW ACCESS POLICY p AS (customer_id NUMBER) RETURNS BOOLEAN -> \
                   EXISTS (SELECT 1 FROM allowed ac \
                   WHERE ac.customer_id = customer_id AND ac.role_name = CURRENT_ROLE())";
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (_plan, _catalog_ctx, bindings, _facts, policy) =
        lower_query_full_with_bindings_models_and_policy_facts(
            &stmt,
            src,
            StrictMode::Permissive,
            &catalog,
            &session,
            None,
            None,
        )
        .expect("lower");
    let Some(crate::ir::policy_facts::PolicyStatementFacts::RowAccess(fact)) = policy else {
        panic!("expected row access policy facts, got {policy:#?}");
    };
    let Some(ScalarExpr::Exists { subquery, .. }) = &fact.body else {
        panic!("expected an EXISTS body, got {:#?}", fact.body);
    };
    assert_eq!(
        scans_of(subquery, &bindings, "allowed"),
        vec![vec!["CUSTOMER_ID".to_string(), "ROLE_NAME".to_string()]],
        "{subquery:#?}"
    );
}

#[test]
fn a_values_identifier_does_not_hide_the_targets_column_on_duplicate_key() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    let plan = lower_with_dialect(
        "INSERT INTO t (id) VALUES (nope) ON DUPLICATE KEY UPDATE email = nope",
        mysql.as_ref(),
    );
    let (_, listed) = dml_target(&plan);
    let [of_target] = listed else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_eq!(conflict_action_reads(&plan), vec![*of_target], "{plan:#?}");
    let RelPlan::Insert {
        source: InsertSource::Values(values),
        ..
    } = &plan
    else {
        panic!("expected an INSERT of VALUES, got {plan:#?}");
    };
    let RelPlan::Values { rows, .. } = values.as_ref() else {
        panic!("expected Values, got {values:#?}");
    };
    assert_ne!(columns_read(&rows[0][0]), vec![*of_target], "{plan:#?}");
}

#[test]
fn a_name_the_catalog_gives_no_from_source_is_the_targets() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog_ctx, bindings) = lower_with_catalog_tables(
        "UPDATE analytics.public.users SET name = 'x' \
             FROM analytics.public.a, analytics.public.b WHERE flag = 1 AND a.k = b.k",
        &[
            ("USERS", &["ID", "NAME", "FLAG"]),
            ("A", &["K"]),
            ("B", &["K"]),
        ],
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (target_node, listed) = dml_target(&plan);
    assert_eq!(display_names(listed, &bindings), vec!["FLAG"], "{plan:#?}");
    assert_eq!(
        table_node_of(listed[0], &bindings),
        target_node,
        "{plan:#?}"
    );
}

#[test]
fn an_unattributed_name_in_dml_has_no_catalog_presence() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, name) in [
        (
            "UPDATE analytics.public.users SET name = a.name FROM a, b \
                 WHERE k = 1 AND users.id = a.id",
            "k",
        ),
        (
            "UPDATE analytics.public.users SET name = zz.e WHERE id = 1",
            "zz.e",
        ),
        (
            "INSERT INTO analytics.public.users (id) VALUES (my_var)",
            "my_var",
        ),
    ] {
        let (plan, catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(src);
        let [(id, written)] = &unattributed(&bindings)[..] else {
            panic!("{src}: expected one unattributed column: {plan:#?}");
        };
        assert_eq!(written, name, "{src}");
        let (_, listed) = dml_target(&plan);
        assert!(!listed.contains(id), "{src}\n{plan:#?}");
        assert_eq!(catalog_ctx.column_in_catalog(*id), None, "{src}");
        assert!(catalog_ctx.column_origin(*id).is_none(), "{src}");
    }
}

#[test]
fn a_source_cannot_name_the_target_in_insert_or_replace() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "INSERT INTO t (a) VALUES ((SELECT MAX(u.x) FROM u WHERE u.k = t.k))",
        "REPLACE INTO t (a) VALUES ((SELECT MAX(u.x) FROM u WHERE u.k = t.k))",
    ] {
        let (plan, _) = assert_unattributed(src, &["t.k"]);
        let (_, listed) = dml_target(&plan);
        assert!(listed.is_empty(), "{src}\n{plan:#?}");
        assert_eq!(outer_refs(&plan), vec![], "{src}\n{plan:#?}");
    }
}

#[test]
fn the_target_answers_to_a_name_a_from_items_alias_hides() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("UPDATE t SET a = s.a FROM t AS s WHERE t.id = s.pid");
    let RelPlan::Update {
        target_node,
        target_read_columns,
        from: Some(from),
        ..
    } = &plan
    else {
        panic!("expected Update with FROM, got {plan:#?}");
    };
    let RelPlan::Scan { columns, .. } = from.as_ref() else {
        panic!("expected a Scan, got {from:#?}");
    };
    assert_eq!(
        display_names(target_read_columns, &bindings),
        vec!["ID"],
        "{plan:#?}"
    );
    assert_eq!(
        table_node_of(target_read_columns[0], &bindings),
        *target_node,
        "{plan:#?}"
    );
    assert_eq!(
        display_names(columns, &bindings),
        vec!["A", "PID"],
        "{plan:#?}"
    );
    // `RETURNING` reads the written column through the same name.
    let (plan, _) =
        lower_with_bindings("UPDATE t SET a = s.a FROM t AS s WHERE t.id = s.pid RETURNING t.a");
    let RelPlan::Update {
        assignments,
        returning: Some(returning),
        ..
    } = &plan
    else {
        panic!("expected Update with RETURNING, got {plan:#?}");
    };
    let [ReturningItem::Expr { expr, .. }] = returning.items.as_slice() else {
        panic!("expected one returned expression, got {returning:#?}");
    };
    assert_eq!(
        columns_read(expr),
        vec![written_by(assignments)[0]],
        "{plan:#?}"
    );
}

#[test]
fn an_unaliased_from_item_keeps_its_tables_name() {
    let _folding = crate::ir::normalize::default_folding();
    // In a DML block, and in a block with no target.
    let (plan, bindings) = lower_with_bindings("UPDATE t SET a = 1 FROM t WHERE t.id = 1");
    let RelPlan::Update {
        target_read_columns,
        from: Some(from),
        ..
    } = &plan
    else {
        panic!("expected Update with FROM, got {plan:#?}");
    };
    let RelPlan::Scan { columns, .. } = from.as_ref() else {
        panic!("expected a Scan, got {from:#?}");
    };
    assert_eq!(display_names(columns, &bindings), vec!["ID"], "{plan:#?}");
    assert!(target_read_columns.is_empty(), "{plan:#?}");
    let (plan, bindings) = lower_with_bindings("SELECT t.id FROM t AS s");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected a Scan, got {input:#?}");
    };
    assert_eq!(display_names(columns, &bindings), vec!["ID"], "{plan:#?}");
}

/// Checks the one branch of the catalogued self-`MERGE` `src`, a star
/// action: it writes a column of the `Merge`'s own per declared
/// target column, each from the source's column of that position,
/// and the target lists none of them.
fn assert_a_star_action_writes_its_own_columns(src: &str) {
    let (plan, _catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(src);
    let RelPlan::Merge {
        target_read_columns,
        source,
        node_id,
        ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    let columns = star_action_columns(&plan);
    let RelPlan::Scan {
        columns: listed,
        node_id: source_node,
        ..
    } = source.as_ref()
    else {
        panic!("expected a Scan, got {source:#?}");
    };
    let written: Vec<ColumnId> = columns.iter().map(|c| c.written).collect();
    assert_eq!(
        display_names(&written, &bindings),
        vec!["ID", "NAME"],
        "{plan:#?}"
    );
    for column in &written {
        let origin = bindings.get(*column).map(|b| &b.origin);
        assert!(
            matches!(
                origin,
                Some(ColumnOrigin::Computed { producing_node, .. }) if producing_node == node_id
            ),
            "{origin:?}\n{plan:#?}"
        );
        assert!(!target_read_columns.contains(column), "{plan:#?}");
    }
    let taken: Vec<ColumnId> = columns.iter().filter_map(|c| c.source).collect();
    assert_eq!(
        display_names(&taken, &bindings),
        vec!["ID", "NAME"],
        "{plan:#?}"
    );
    for column in &taken {
        assert_eq!(table_node_of(*column, &bindings), *source_node, "{plan:#?}");
        assert!(listed.contains(column), "{plan:#?}");
    }
    // The `ON` condition's read of the target is all the target lists.
    assert_eq!(
        display_names(target_read_columns, &bindings),
        vec!["ID"],
        "{plan:#?}"
    );
}

#[test]
fn a_returned_column_qualified_by_the_target_is_the_written_one() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("UPDATE t SET a = 1 RETURNING t.a + t.b");
    let RelPlan::Update {
        target_read_columns,
        assignments,
        returning,
        ..
    } = &plan
    else {
        panic!("expected Update, got {plan:#?}");
    };
    let [unwritten] = target_read_columns[..] else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_eq!(
        returned_reads(returning),
        vec![written_by(assignments)[0], unwritten],
        "{plan:#?}"
    );
}

#[test]
fn a_target_named_before_from_answers_to_its_alias() {
    let _folding = crate::ir::normalize::default_folding();
    let mssql = crate::dialect::mssql();
    let plan = lower_with_dialect(
        "DELETE a FROM tbl a WHERE EXISTS (SELECT 1 FROM o WHERE o.k = a.id)",
        mssql.as_ref(),
    );
    let (_, listed) = dml_target(&plan);
    let [column] = listed[..] else {
        panic!("expected one column read of the target: {plan:#?}");
    };
    assert_eq!(outer_refs(&plan), vec![(1, column)], "{plan:#?}");
}

#[test]
fn a_from_item_answers_before_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    // The join chain lowers `tbl a` as a source of the block: the
    // alias is that source's.
    let mssql = crate::dialect::mssql();
    let plan = lower_with_dialect(
        "DELETE a FROM tbl a JOIN b ON b.id = a.id \
             WHERE EXISTS (SELECT 1 FROM o WHERE o.k = a.y)",
        mssql.as_ref(),
    );
    let RelPlan::Delete {
        target_read_columns,
        using: Some(using),
        ..
    } = &plan
    else {
        panic!("expected Delete with a join chain, got {plan:#?}");
    };
    let RelPlan::Join { left, .. } = using.as_ref() else {
        panic!("expected a Join, got {using:#?}");
    };
    let RelPlan::Scan { columns, .. } = left.as_ref() else {
        panic!("expected a Scan on the left, got {left:#?}");
    };
    let [(1, column)] = outer_refs(&plan)[..] else {
        panic!("expected one correlated read: {plan:#?}");
    };
    assert!(columns.contains(&column), "{plan:#?}");
    assert!(target_read_columns.is_empty(), "{plan:#?}");
}

/// The columns of the one branch of a `MERGE`, an action over every
/// target column; the `MERGE` may sit under a `WITH`.
fn star_action_columns(plan: &RelPlan) -> &[MergeStarColumn] {
    let merge = if let RelPlan::WithScope { body, .. } = plan {
        body.as_ref()
    } else {
        plan
    };
    let RelPlan::Merge { branches, .. } = merge else {
        panic!("expected Merge, got {merge:#?}");
    };
    let [MergeBranch {
        action:
            MergeAction::UpdateSetStar { columns, .. }
            | MergeAction::InsertStar { columns, .. }
            | MergeAction::UpdateAllByName { columns }
            | MergeAction::InsertAllByName { columns },
        ..
    }] = branches.as_slice()
    else {
        panic!("expected one branch over every column, got {branches:#?}");
    };
    columns
}

/// The display names of the source columns the action's columns
/// take, `None` where one takes none.
fn taken_names(columns: &[MergeStarColumn], bindings: &BindingTable) -> Vec<Option<String>> {
    columns
        .iter()
        .map(|c| {
            c.source
                .and_then(|id| bindings.get(id))
                .map(|b| b.display_name.to_string())
        })
        .collect()
}

#[test]
fn a_star_action_pairs_a_derived_tables_columns_by_name() {
    let _folding = crate::ir::normalize::default_folding();
    // The source lists `name` before `id`; the target declares `id`
    // first.
    let (plan, _catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(
        "MERGE INTO analytics.public.users t USING (SELECT x AS name, y AS id FROM staging) s \
             ON t.id = s.id WHEN MATCHED THEN UPDATE SET *",
    );
    let RelPlan::Merge { source, .. } = &plan else {
        panic!("expected Merge, got {plan:#?}");
    };
    let RelPlan::DerivedTable {
        columns: listed, ..
    } = source.as_ref()
    else {
        panic!("expected a DerivedTable, got {source:#?}");
    };
    let columns = star_action_columns(&plan);
    let taken: Vec<Option<ColumnId>> = columns.iter().map(|c| c.source).collect();
    assert_eq!(taken, vec![Some(listed[1]), Some(listed[0])], "{plan:#?}");
    assert_eq!(
        taken_names(columns, &bindings),
        vec![Some("ID".to_string()), Some("NAME".to_string())],
        "{plan:#?}"
    );
}

#[test]
fn a_star_action_takes_nothing_for_a_column_a_narrower_source_lacks() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(
        "WITH c AS (SELECT y AS id FROM staging) \
             MERGE INTO analytics.public.users t USING c \
             ON t.id = c.id WHEN NOT MATCHED THEN INSERT *",
    );
    let columns = star_action_columns(&plan);
    let written: Vec<ColumnId> = columns.iter().map(|c| c.written).collect();
    assert_eq!(
        display_names(&written, &bindings),
        vec!["ID", "NAME"],
        "{plan:#?}"
    );
    assert_eq!(
        taken_names(columns, &bindings),
        vec![Some("ID".to_string()), None],
        "{plan:#?}"
    );
}

#[test]
fn a_star_action_takes_nothing_from_a_source_over_an_unexpanded_star() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(
        "MERGE INTO analytics.public.users t USING (SELECT id, * FROM staging) s \
             ON t.id = s.id WHEN MATCHED THEN UPDATE SET *",
    );
    let columns = star_action_columns(&plan);
    assert_eq!(
        taken_names(columns, &bindings),
        vec![None, None],
        "{plan:#?}"
    );
}

#[test]
fn a_by_name_action_writes_its_own_columns() {
    let _folding = crate::ir::normalize::default_folding();
    for action in [
        "WHEN MATCHED THEN UPDATE ALL BY NAME",
        "WHEN NOT MATCHED THEN INSERT ALL BY NAME",
    ] {
        assert_a_star_action_writes_its_own_columns(&format!(
            "MERGE INTO analytics.public.users t USING analytics.public.users s \
                 ON t.id = s.id {action}"
        ));
    }
}

#[test]
fn an_insert_source_cannot_name_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("INSERT INTO t (a) SELECT s.x FROM s WHERE s.k = t.id");
    let (_, listed) = dml_target(&plan);
    assert_eq!(outer_refs(&plan), vec![], "{plan:#?}");
    assert!(listed.is_empty(), "{plan:#?}");
}

#[test]
fn a_merge_using_subquery_cannot_name_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "MERGE INTO t USING (SELECT s.k FROM s WHERE s.k = t.id) q \
             ON t.id = q.k WHEN MATCHED THEN DELETE",
    );
    let (_, listed) = dml_target(&plan);
    assert_eq!(outer_refs(&plan), vec![], "{plan:#?}");
    // The `ON` condition's read.
    assert_eq!(display_names(listed, &bindings), vec!["ID"], "{plan:#?}");
    let RelPlan::Merge { on, .. } = &plan else {
        panic!("expected Merge, got {plan:#?}");
    };
    assert!(columns_read(on).contains(&listed[0]), "{plan:#?}");
}

#[test]
fn a_query_two_boundaries_in_reads_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "UPDATE products p SET x = (SELECT MAX(o.amt) FROM orders o WHERE EXISTS (\
             SELECT 1 FROM items i WHERE i.oid = o.id AND i.pid = p.id))",
    );
    let (target_node, listed) = dml_target(&plan);
    let [(1, of_orders), (2, of_target)] = outer_refs(&plan)[..] else {
        panic!("expected two correlated reads: {plan:#?}");
    };
    assert_ne!(
        table_node_of(of_orders, &bindings),
        target_node,
        "{plan:#?}"
    );
    assert_eq!(
        table_node_of(of_target, &bindings),
        target_node,
        "{plan:#?}"
    );
    assert_eq!(listed, &[of_target], "{plan:#?}");
}

#[test]
fn a_set_operation_branch_reads_the_target_at_its_subquerys_depth() {
    let _folding = crate::ir::normalize::default_folding();
    assert_nested_reads_of_the_target(
        "DELETE FROM users u WHERE EXISTS (\
             SELECT 1 FROM orders o WHERE o.user_id = u.id \
             UNION ALL SELECT 1 FROM refunds r WHERE r.user_id = u.id)",
        2,
    );
}

#[test]
fn a_star_action_takes_nothing_from_a_table_the_catalog_does_not_know() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog_ctx, bindings) = lower_with_users_catalog_and_bindings(
        "MERGE INTO analytics.public.users t USING staging s \
             ON t.id = s.id WHEN MATCHED THEN UPDATE SET *",
    );
    let columns = star_action_columns(&plan);
    assert_eq!(columns.len(), 2, "{plan:#?}");
    assert!(columns.iter().all(|c| c.source.is_none()), "{plan:#?}");
    assert_eq!(
        scans_of(&plan, &bindings, "staging"),
        vec![vec!["ID".to_string()]],
        "{plan:#?}"
    );
}

#[test]
fn a_star_action_on_a_target_the_catalog_does_not_know_writes_nothing() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("MERGE INTO t USING s ON t.id = s.id WHEN NOT MATCHED THEN INSERT *");
    assert!(star_action_columns(&plan).is_empty(), "{plan:#?}");
}

#[test]
fn a_merge_star_update_writes_its_own_columns() {
    let _folding = crate::ir::normalize::default_folding();
    assert_a_star_action_writes_its_own_columns(
        "MERGE INTO analytics.public.users t USING analytics.public.users s \
             ON t.id = s.id WHEN MATCHED THEN UPDATE SET *",
    );
}

#[test]
fn a_merge_star_insert_writes_its_own_columns() {
    let _folding = crate::ir::normalize::default_folding();
    assert_a_star_action_writes_its_own_columns(
        "MERGE INTO analytics.public.users t USING analytics.public.users s \
             ON t.id = s.id WHEN NOT MATCHED THEN INSERT *",
    );
}

/// The `Project` over a two-scan `Join`: its items, the join's
/// `USING` columns, and what each scan lists.
fn using_join(plan: &RelPlan) -> (&[ProjectItem], &[UsingColumn], &[ColumnId], &[ColumnId]) {
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Join {
        left, right, using, ..
    } = input.as_ref()
    else {
        panic!("expected Join under the Project, got {input:#?}");
    };
    let (RelPlan::Scan { columns: left, .. }, RelPlan::Scan { columns: right, .. }) =
        (left.as_ref(), right.as_ref())
    else {
        panic!("expected two Scans under the Join, got {input:#?}");
    };
    (items, using, left, right)
}

#[test]
fn a_using_column_names_both_sides() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT id, amount FROM users u JOIN orders o USING (id)");
    let (items, using, users, orders) = using_join(&plan);
    let [column] = using else {
        panic!("expected one USING column, got {using:#?}");
    };
    assert!(users.contains(&column.left), "{plan:#?}");
    assert!(orders.contains(&column.right), "{plan:#?}");
    let ProjectItem::Expr(id) = &items[0] else {
        panic!("expected an expression item, got {items:#?}");
    };
    assert_eq!(columns_read(&id.expr), vec![column.merged], "{plan:#?}");
}

#[test]
fn a_using_column_is_paired_in_either_order() {
    let _folding = crate::ir::normalize::default_folding();
    for (sql, derived_on_the_left) in [
        (
            "SELECT id FROM users b LEFT JOIN (SELECT user_id AS id FROM orders) a USING (id)",
            false,
        ),
        (
            "SELECT id FROM (SELECT user_id AS id FROM orders) a LEFT JOIN users b USING (id)",
            true,
        ),
    ] {
        let plan = lower(sql);
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Join {
            left, right, using, ..
        } = input.as_ref()
        else {
            panic!("expected Join under the Project, got {input:#?}");
        };
        let [column] = using.as_slice() else {
            panic!("{sql}: expected one USING column, got {using:#?}");
        };
        let (derived, scan, of_derived, of_scan) = if derived_on_the_left {
            (left, right, column.left, column.right)
        } else {
            (right, left, column.right, column.left)
        };
        let RelPlan::DerivedTable { columns, .. } = derived.as_ref() else {
            panic!("{sql}: expected a derived table, got {derived:#?}");
        };
        assert_eq!(columns, &[of_derived], "{sql}");
        let RelPlan::Scan { columns, .. } = scan.as_ref() else {
            panic!("{sql}: expected a scan, got {scan:#?}");
        };
        assert_eq!(columns, &[of_scan], "{sql}");
        let ProjectItem::Expr(id) = &items[0] else {
            panic!("expected an expression item, got {items:#?}");
        };
        assert_eq!(columns_read(&id.expr), vec![column.merged], "{sql}");
    }
}

#[test]
fn each_using_name_pairs_its_own_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a, b FROM t JOIN u USING (a, b)");
    let (items, using, on_t, on_u) = using_join(&plan);
    let [first, second] = using else {
        panic!("expected two USING columns, got {using:#?}");
    };
    assert_eq!(on_t, &[first.left, second.left], "{plan:#?}");
    assert_eq!(on_u, &[first.right, second.right], "{plan:#?}");
    let reads: Vec<Vec<ColumnId>> = items
        .iter()
        .map(|item| match item {
            ProjectItem::Expr(e) => columns_read(&e.expr),
            ProjectItem::Star(_) => panic!("expected expression items, got {items:#?}"),
        })
        .collect();
    assert_eq!(
        reads,
        vec![vec![first.merged], vec![second.merged]],
        "{plan:#?}"
    );
}

#[test]
fn a_using_side_that_is_a_cte_reference_is_its_column() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("WITH c AS (SELECT id FROM users) SELECT id FROM c JOIN orders o USING (id)");
    let RelPlan::WithScope { body, .. } = &plan else {
        panic!("expected WithScope, got {plan:#?}");
    };
    let RelPlan::Project { input, .. } = body.as_ref() else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::Join {
        left, right, using, ..
    } = input.as_ref()
    else {
        panic!("expected Join under the Project, got {input:#?}");
    };
    let (RelPlan::CteRef { columns: on_c, .. }, RelPlan::Scan { columns: on_o, .. }) =
        (left.as_ref(), right.as_ref())
    else {
        panic!("expected a CteRef and a Scan under the Join, got {input:#?}");
    };
    let [column] = using.as_slice() else {
        panic!("expected one USING column, got {using:#?}");
    };
    assert_eq!(on_c, &vec![column.left], "{plan:#?}");
    assert_eq!(on_o, &vec![column.right], "{plan:#?}");
}

#[test]
fn a_nested_using_join_gives_its_merged_column() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT id FROM a JOIN b USING (id) JOIN c USING (id)");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Join {
        left,
        right,
        using: outer,
        ..
    } = input.as_ref()
    else {
        panic!("expected Join under the Project, got {input:#?}");
    };
    let RelPlan::Join { using: inner, .. } = left.as_ref() else {
        panic!("expected a Join on the left, got {left:#?}");
    };
    let RelPlan::Scan { columns: on_c, .. } = right.as_ref() else {
        panic!("expected a Scan on the right, got {right:#?}");
    };
    let ([outer], [inner]) = (outer.as_slice(), inner.as_slice()) else {
        panic!("expected one USING column per join: {input:#?}");
    };
    assert_eq!(outer.left, inner.merged, "{plan:#?}");
    assert_eq!(on_c, &vec![outer.right], "{plan:#?}");
    assert_eq!(
        columns_read(single_item_expr(&plan)),
        vec![outer.merged],
        "{plan:#?}"
    );
}

#[test]
fn a_qualified_reference_beside_using_is_the_sides_column() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT u.id FROM users u JOIN orders o USING (id)");
    let (items, using, _, _) = using_join(&plan);
    let [column] = using else {
        panic!("expected one USING column, got {using:#?}");
    };
    let [ProjectItem::Expr(id)] = items else {
        panic!("expected one expression item, got {items:#?}");
    };
    assert_eq!(columns_read(&id.expr), vec![column.left], "{plan:#?}");
}

#[test]
fn a_scan_in_a_scalar_subquery_is_seeded() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::catalog::{
        CatalogColumn, CatalogDatabase, CatalogIdent, CatalogSchema, CatalogSnapshot, CatalogTable,
        CatalogTableKind,
    };
    let column = |name: &str| CatalogColumn {
        declared: Default::default(),
        name: CatalogIdent {
            name: name.to_string(),
        },
        data_type: Some("NUMBER".to_string()),
        nullable: Some(true),
        tags: vec![],
    };
    let table = |name: &str, columns: Vec<CatalogColumn>| CatalogTable {
        format: None,
        name: CatalogIdent {
            name: name.to_string(),
        },
        kind: CatalogTableKind::Table,
        columns,
        row_count_estimate: None,
        row_count_estimate_as_of: None,
        bytes_estimate: None,
        bytes_estimate_as_of: None,
        constraints: vec![],
        comment: None,
        tags: vec![],
        columns_in_order: true,
    };
    let snapshot = CatalogSnapshot {
        definitions: Vec::new(),
        definitions_unread: Vec::new(),
        listed_at: None,
        schema_version: crate::CATALOG_SCHEMA_VERSION,
        listing: crate::catalog::CatalogListing::Inventory,
        generated_at: None,
        source: Some("scalar-subquery-seed-test".to_string()),
        policies: vec![],
        policy_references: vec![],
        grants: None,
        provider: None,
        databases: vec![CatalogDatabase {
            name: CatalogIdent {
                name: "ANALYTICS".to_string(),
            },
            schemas: vec![CatalogSchema {
                name: CatalogIdent {
                    name: "PUBLIC".to_string(),
                },
                tables: vec![
                    table("USERS", vec![column("ID")]),
                    table("ORDERS", vec![column("AMOUNT")]),
                ],
            }],
        }],
    };
    let catalog = CatalogIndex::from_snapshot(snapshot).expect("valid catalog");
    let src = "SELECT (SELECT MAX(o.amount) FROM analytics.public.orders o) AS m \
                   FROM analytics.public.users u";
    let stmt = parse_one(src);
    let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &functions,
        &session,
        Some(&catalog),
    )
    .expect("lower");
    let ScalarExpr::ScalarSubquery { subquery, .. } = single_item_expr(&plan) else {
        panic!("expected a scalar subquery item: {plan:#?}");
    };
    let RelPlan::Project { input, .. } = subquery.as_ref() else {
        panic!("expected Project in the subquery, got {subquery:#?}");
    };
    let RelPlan::Aggregate { input, .. } = input.as_ref() else {
        panic!("expected Aggregate in the subquery, got {input:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("expected Scan in the subquery, got {input:#?}");
    };
    let amount = columns
        .iter()
        .copied()
        .find(|c| {
            bindings
                .get(*c)
                .is_some_and(|b| b.display_name.as_str() == "AMOUNT")
        })
        .unwrap_or_else(|| panic!("the nested scan lists no AMOUNT: {plan:#?}"));
    assert!(
        super::super::catalog_context::CatalogContext::column_metadata(&catalog_ctx, amount)
            .is_some(),
        "no catalog metadata for the nested scan's AMOUNT"
    );
}

#[test]
fn the_first_references_span_is_the_origins() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("SELECT u.email FROM users u WHERE u.email IS NOT NULL");
    let ScalarExpr::Column {
        column,
        span: projected_span,
    } = single_item_expr(&plan)
    else {
        panic!("expected a column item: {plan:#?}");
    };
    let ColumnOrigin::Table { span, .. } = &bindings.get(*column).expect("binding").origin else {
        panic!("expected a table origin: {bindings:#?}");
    };
    assert_eq!(span, projected_span);
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter { predicate, .. } = input.as_ref() else {
        panic!("expected Filter under the Project, got {input:#?}");
    };
    struct Spans(Vec<Span>);
    impl<'a> ScalarExprVisitor<'a> for Spans {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::Column { span, .. } = expr {
                self.0.push(*span);
            }
            walk_scalar_expr_standalone(self, expr);
        }
    }
    let mut spans = Spans(Vec::new());
    spans.visit_scalar_expr(predicate);
    let [filter_span] = spans.0[..] else {
        panic!("expected the filter to read one column: {predicate:#?}");
    };
    assert_ne!(&filter_span, projected_span);
    assert!(filter_span.start > projected_span.start, "{predicate:#?}");
}

/// The bindings and the body of a `WithScope` root.
fn with_scope(plan: &RelPlan) -> (&[CteBinding], &RelPlan) {
    let RelPlan::WithScope { ctes, body, .. } = plan else {
        panic!("expected WithScope, got {plan:#?}");
    };
    (ctes, body)
}

/// The columns of the only `Scan` under `plan`, which must be one.
fn only_scan_columns(plan: &RelPlan) -> &[ColumnId] {
    struct Scans<'p>(Vec<&'p [ColumnId]>);
    impl<'p> RelPlanVisitor<'p> for Scans<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::Scan { columns, .. } = plan {
                self.0.push(columns);
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut scans = Scans(Vec::new());
    scans.visit_rel_plan(plan);
    let [columns] = scans.0[..] else {
        panic!("expected one Scan, got {plan:#?}");
    };
    columns
}

/// The scan column named `name` among `columns`.
fn scan_column(columns: &[ColumnId], bindings: &BindingTable, name: &str) -> ColumnId {
    columns
        .iter()
        .copied()
        .find(|c| {
            bindings
                .get(*c)
                .is_some_and(|b| b.display_name.eq_ignore_ascii_case(name))
        })
        .unwrap_or_else(|| panic!("no scan column named {name} among {columns:?}"))
}

/// The `CteRef` the only `Project` of `body` reads from, and the
/// column its only item reads.
fn reference_and_read(body: &RelPlan) -> (&RelPlan, ColumnId) {
    let RelPlan::Project { input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let [read] = columns_read(single_item_expr(body))[..] else {
        panic!("expected one column read, got {body:#?}");
    };
    (input.as_ref(), read)
}

#[test]
fn an_unaliased_qualified_item_is_named_by_its_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("WITH c AS (SELECT s.ts FROM s) SELECT ts FROM c");
    let (ctes, body) = with_scope(&plan);
    assert_eq!(
        display_names(&ctes[0].output_columns, &bindings),
        ["ts"],
        "{plan:#?}"
    );
    // The outer `ts` is the CTE's column.
    let (reference, read) = reference_and_read(body);
    let RelPlan::CteRef { columns, .. } = reference else {
        panic!("expected a CteRef under the Project, got {reference:#?}");
    };
    assert_eq!(columns.as_slice(), [read], "{plan:#?}");
}

#[test]
fn a_star_cte_column_is_the_references_own() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("WITH c AS (SELECT * FROM users) SELECT x.name FROM c x");
    let (ctes, body) = with_scope(&plan);
    let (reference, read) = reference_and_read(body);
    let RelPlan::CteRef {
        demanded, node_id, ..
    } = reference
    else {
        panic!("expected a CteRef under the Project, got {reference:#?}");
    };
    let Some(ColumnOrigin::Computed { producing_node, .. }) = bindings.get(read).map(|b| &b.origin)
    else {
        panic!("expected a computed column, got {:#?}", bindings.get(read));
    };
    assert_eq!(producing_node, node_id, "{plan:#?}");
    let [demand] = demanded.as_slice() else {
        panic!("expected one demanded column, got {demanded:#?}");
    };
    assert_eq!(demand.column, read, "{plan:#?}");
    let name = scan_column(only_scan_columns(&plan), &bindings, "name");
    assert_eq!(
        ctes[0].slot_columns.get(demand.slot as usize),
        Some(&SlotColumn::Column(name)),
        "{plan:#?}"
    );
}

#[test]
fn two_references_get_two_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH c AS (SELECT * FROM users) \
             SELECT x.name, y.name AS yn FROM c x LEFT JOIN c y ON y.id = x.id",
    );
    let (ctes, body) = with_scope(&plan);
    let RelPlan::Project { input, items, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::Join { left, right, .. } = input.as_ref() else {
        panic!("expected a Join under the Project, got {input:#?}");
    };
    let (RelPlan::CteRef { demanded: on_x, .. }, RelPlan::CteRef { demanded: on_y, .. }) =
        (left.as_ref(), right.as_ref())
    else {
        panic!("expected two CteRefs under the Join, got {input:#?}");
    };
    let reads: Vec<ColumnId> = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(e) => columns_read(&e.expr).first().copied(),
            ProjectItem::Star(_) => None,
        })
        .collect();
    let [x_name, y_name] = reads[..] else {
        panic!("expected two column reads, got {items:#?}");
    };
    assert_ne!(x_name, y_name, "{plan:#?}");
    let slot_of = |demanded: &[DemandedColumn], column: ColumnId| {
        demanded
            .iter()
            .find(|d| d.column == column)
            .map(|d| d.slot)
            .unwrap_or_else(|| panic!("{column:?} is not demanded in {demanded:#?}"))
    };
    let slot = slot_of(on_x, x_name);
    assert_eq!(slot, slot_of(on_y, y_name), "{plan:#?}");
    let name = scan_column(only_scan_columns(&plan), &bindings, "name");
    assert_eq!(
        ctes[0].slot_columns.get(slot as usize),
        Some(&SlotColumn::Column(name)),
        "{plan:#?}"
    );
}

#[test]
fn a_demanded_column_does_not_become_a_star_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH a AS (SELECT * FROM t), b AS (SELECT a.x FROM a) SELECT * FROM a",
    );
    let (ctes, body) = with_scope(&plan);
    let RelPlan::Project { input, items, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    // The star makes no item of `x` and stays open.
    let [ProjectItem::Star(star)] = items.as_slice() else {
        panic!("expected the star alone, got {plan:#?}");
    };
    assert!(!star.complete && star.enumerated.is_empty(), "{plan:#?}");
    let RelPlan::CteRef {
        columns, demanded, ..
    } = input.as_ref()
    else {
        panic!("expected a CteRef under the Project, got {input:#?}");
    };
    assert!(columns.is_empty(), "{plan:#?}");
    // `b`'s read makes `x` a known column of `a`'s body: the star reads
    // it through the reference, as a demand of the reference's own.
    let [DemandedColumn { slot, .. }] = demanded.as_slice() else {
        panic!("expected one demanded column, got {plan:#?}");
    };
    let x = scan_column(only_scan_columns(&plan), &bindings, "x");
    assert_eq!(
        ctes[0].slot_columns.get(*slot as usize),
        Some(&SlotColumn::Column(x)),
        "{plan:#?}"
    );
}

#[test]
fn a_name_one_source_is_read_qualified_of_is_that_sources_column_through_a_star() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH c AS (SELECT * FROM t1 JOIN t2 ON t1.id = t2.id WHERE t1.x > 5) \
             SELECT x FROM c",
    );
    let (ctes, body) = with_scope(&plan);
    let (reference, read) = reference_and_read(body);
    let RelPlan::CteRef { demanded, .. } = reference else {
        panic!("expected a CteRef under the Project, got {reference:#?}");
    };
    let slot = demanded
        .iter()
        .find(|d| d.column == read)
        .map(|d| d.slot)
        .unwrap_or_else(|| panic!("{read:?} is not demanded: {plan:#?}"));
    let paired = ctes[0]
        .slot_columns
        .get(slot as usize)
        .and_then(|slot| slot.column())
        .unwrap_or_else(|| panic!("`x` is paired with no column: {plan:#?}"));
    struct Scans(Vec<(String, crate::ast::NodeId)>);
    impl<'p> RelPlanVisitor<'p> for Scans {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::Scan { table, node_id, .. } = plan {
                self.0.push((table.name.clone(), *node_id));
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut scans = Scans(Vec::new());
    scans.visit_rel_plan(&plan);
    let t1 = scans
        .0
        .iter()
        .find(|(name, _)| name == "t1")
        .map(|(_, node)| *node)
        .expect("the scan of t1");
    let Some(ColumnOrigin::Table {
        table_node, column, ..
    }) = bindings.get(paired).map(|b| &b.origin)
    else {
        panic!("`x` is paired with no table column: {plan:#?}");
    };
    assert_eq!((*table_node, column.name()), (t1, Some("x")), "{plan:#?}");
}

#[test]
fn a_chain_of_star_ctes_demands_through() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH a AS (SELECT * FROM t), b AS (SELECT * FROM a) SELECT b.x FROM b",
    );
    let [root] = plan.output_schema()[..] else {
        panic!("expected one output column, got {plan:#?}");
    };
    let x = scan_column(only_scan_columns(&plan), &bindings, "x");
    assert_eq!(
        super::super::pairing::source_column(&plan, root),
        Some(x),
        "{plan:#?}"
    );
}

// A declared name over a star stands at a position the star holds:
// the star's one source's column there.
#[test]
fn a_declared_column_over_a_star_is_the_stars_source_column_there() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH c(a, b) AS (SELECT * FROM users WHERE status = 'A') SELECT a FROM c",
    );
    let (ctes, body) = with_scope(&plan);
    let (reference, read) = reference_and_read(body);
    let RelPlan::CteRef { columns, .. } = reference else {
        panic!("expected a CteRef under the Project, got {reference:#?}");
    };
    let slot = columns
        .iter()
        .position(|c| *c == read)
        .unwrap_or_else(|| panic!("the reference does not list the read column: {plan:#?}"));
    let first = scan_column(only_scan_columns(&plan), &bindings, "$1");
    let second = scan_column(only_scan_columns(&plan), &bindings, "$2");
    assert_eq!(
        ctes[0].slot_columns,
        [SlotColumn::Column(first), SlotColumn::Column(second)],
        "{plan:#?}"
    );
    assert_eq!(slot, 0, "{plan:#?}");
    assert!(
        matches!(
            bindings.get(first).map(|b| &b.origin),
            Some(ColumnOrigin::Table {
                column: WrittenColumn::Position(0),
                ..
            })
        ),
        "{plan:#?}"
    );
}

#[test]
fn a_declared_list_shorter_than_the_body_keeps_the_rest() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("WITH c(a) AS (SELECT x, y FROM t) SELECT y FROM c");
    let (ctes, body) = with_scope(&plan);
    let (reference, read) = reference_and_read(body);
    let RelPlan::CteRef { columns, .. } = reference else {
        panic!("expected a CteRef under the Project, got {reference:#?}");
    };
    let CteBody::NonRecursive(cte_body) = &ctes[0].body else {
        panic!("expected a non-recursive body, got {plan:#?}");
    };
    let [_, second] = cte_body.output_schema()[..] else {
        panic!("expected the body to list two columns, got {cte_body:#?}");
    };
    assert_eq!(columns.get(1), Some(&read), "{plan:#?}");
    assert_eq!(
        ctes[0].slot_columns.get(1),
        Some(&SlotColumn::Column(second)),
        "{plan:#?}"
    );
}

#[test]
fn an_alias_list_renames_derived_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT d.x FROM (SELECT id FROM users) AS d(x)");
    let (derived, read) = reference_and_read(&plan);
    let RelPlan::DerivedTable {
        input,
        columns,
        body_columns,
        ..
    } = derived
    else {
        panic!("expected a DerivedTable under the Project, got {derived:#?}");
    };
    let [id] = input.output_schema()[..] else {
        panic!("expected the body to list one column, got {input:#?}");
    };
    assert_eq!(columns, &vec![read], "{plan:#?}");
    assert_eq!(
        bindings.get(read).map(|b| b.display_name.as_str()),
        Some("X"),
        "{plan:#?}"
    );
    assert_eq!(body_columns, &vec![SlotColumn::Column(id)], "{plan:#?}");
}

#[test]
fn a_star_over_a_join_pairs_by_name() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH c AS (SELECT u.*, o.amount FROM users u JOIN orders o ON o.user_id = u.id) \
             SELECT c.name FROM c",
    );
    let (ctes, body) = with_scope(&plan);
    let (reference, read) = reference_and_read(body);
    let RelPlan::CteRef { demanded, .. } = reference else {
        panic!("expected a CteRef under the Project, got {reference:#?}");
    };
    let slot = demanded
        .iter()
        .find(|d| d.column == read)
        .map(|d| d.slot as usize)
        .unwrap_or_else(|| panic!("the read column is not demanded: {plan:#?}"));
    let CteBody::NonRecursive(cte_body) = &ctes[0].body else {
        panic!("expected a non-recursive body, got {plan:#?}");
    };
    let RelPlan::Scan { table, columns, .. } = find_scan(cte_body) else {
        panic!("find_scan returned another variant");
    };
    assert_eq!(table.name, "users", "{plan:#?}");
    let name = scan_column(columns, &bindings, "name");
    assert_eq!(
        ctes[0].slot_columns.get(slot),
        Some(&SlotColumn::Column(name)),
        "{plan:#?}"
    );
}

#[test]
fn a_references_table_is_still_its_source() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::derived_facts::derive_facts_from_plan;
    let src = "WITH src AS (SELECT * FROM t) SELECT src.col FROM src WHERE src.col > 1";
    let (plan, bindings) = lower_with_bindings(src);
    let facts = derive_facts_from_plan(
        src,
        &plan,
        &bindings,
        &crate::ir::catalog::FunctionCatalog::empty(),
    );
    let [predicate] = facts.where_predicates.as_slice() else {
        panic!(
            "expected one WHERE predicate, got {:#?}",
            facts.where_predicates
        );
    };
    assert_eq!(
        predicate
            .column
            .resolved_table
            .as_ref()
            .map(|t| t.name.as_str()),
        Some("t"),
        "{predicate:#?}\n{plan:#?}"
    );
}

#[test]
fn each_item_of_an_update_from_list_has_its_own_id() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "UPDATE users SET name = a.amount FROM orders a, orders b \
             WHERE a.id = users.id AND b.user_id = users.id",
    );
    let RelPlan::Update {
        from: Some(from),
        node_id,
        ..
    } = &plan
    else {
        panic!("expected Update with FROM, got {plan:#?}");
    };
    let RelPlan::Join { left, right, .. } = from.as_ref() else {
        panic!("expected the FROM list to be a Join, got {from:#?}");
    };
    let (RelPlan::Scan { node_id: a, .. }, RelPlan::Scan { node_id: b, .. }) =
        (left.as_ref(), right.as_ref())
    else {
        panic!("expected two Scans, got {from:#?}");
    };
    assert_ne!(a, b, "the two FROM items share a node id");
    assert_ne!(a, node_id, "a FROM item carries the statement's id");
    assert_ne!(b, node_id, "a FROM item carries the statement's id");
}

#[test]
fn a_merge_using_subquery_is_a_derived_table() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "MERGE INTO t USING (SELECT id FROM s) src ON t.id = src.id \
             WHEN MATCHED THEN DELETE",
    );
    let RelPlan::Merge { source, .. } = &plan else {
        panic!("expected Merge, got {plan:#?}");
    };
    let RelPlan::DerivedTable { alias, .. } = source.as_ref() else {
        panic!("expected the USING source to be a DerivedTable, got {source:#?}");
    };
    assert_eq!(alias.as_ref().map(|a| a.name.as_str()), Some("SRC"));
}

#[test]
fn a_from_less_select_has_a_source_of_its_own() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT 1");
    let RelPlan::Project { input, node_id, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Values {
        node_id: values_node,
        ..
    } = input.as_ref()
    else {
        panic!("expected Values under the Project, got {input:#?}");
    };
    assert_ne!(
        values_node, node_id,
        "the row source carries the Project's id"
    );
}

#[test]
fn derived_table_wraps_subquery() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT d.a FROM (SELECT a FROM t WHERE x=1) d");
    // Project(DerivedTable(Filter(Scan t) predicate …))
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::DerivedTable {
            input,
            alias,
            columns,
            ..
        } => {
            assert!(alias.is_some(), "d alias must be captured");
            assert!(!columns.is_empty(), "derived columns fresh-allocated");
            // Inner SHOULD contain a Filter with the WHERE —
            // the scope boundary doesn't remove it, it merely
            // isolates fact projection.
            match input.as_ref() {
                RelPlan::Project {
                    input: inner_input, ..
                } => {
                    assert!(
                        matches!(inner_input.as_ref(), RelPlan::Filter { .. }),
                        "inner filter must survive, got {:?}",
                        inner_input
                    );
                }
                other => panic!("expected inner Project, got {:?}", other),
            }
        }
        other => panic!("expected DerivedTable, got {:?}", other),
    }
}

#[test]
fn subquery_wrapped_by_sample_lowers_to_table_sample() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM (SELECT a FROM t) SAMPLE (1)";
    let plan = lower(src);
    match plan {
        RelPlan::Project { input, .. } => match *input {
            RelPlan::TableSample { input, .. } => match *input {
                RelPlan::DerivedTable { .. } => {}
                other => panic!("expected DerivedTable inside TableSample, got {other:?}"),
            },
            other => panic!("expected TableSample inside Project, got {other:?}"),
        },
        other => panic!("expected Project at root, got {other:?}"),
    }
}

#[test]
fn from_values_lowers_to_values_source() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM VALUES (1, 'a'), (2, 'b') AS v(id, name)";
    let plan = lower(src);
    let input = match plan {
        RelPlan::Project { input, .. } => input,
        other => panic!("expected Project, got {:?}", other),
    };
    match *input {
        RelPlan::Values {
            rows,
            columns,
            alias,
            ..
        } => {
            assert_eq!(rows.len(), 2, "VALUES row count");
            assert_eq!(columns.len(), 2, "VALUES arity");
            assert_eq!(alias.map(|k| k.as_str().to_string()), Some("V".to_string()));
        }
        other => panic!("expected Values source, got {:?}", other),
    }
}

#[test]
fn strict_mode_accepts_from_values() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM VALUES (1), (2) AS v(c1)";
    let stmt = parse_one(src);
    let plan =
        lower_query(&stmt, src, StrictMode::Strict).expect("strict lower must accept FROM VALUES");
    assert!(matches!(plan, RelPlan::Project { .. }));
}

#[test]
fn scan_project_only() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t");
    match plan {
        RelPlan::Project {
            ref input,
            ref items,
            distinct,
            ..
        } => {
            assert!(!distinct);
            assert_eq!(items.len(), 1);
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            assert!(matches!(e0.expr, ScalarExpr::Column { .. }));
            assert!(matches!(**input, RelPlan::Scan { .. }));
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn scan_filter_project() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t WHERE a = 1");
    // Project → Filter → Scan
    let filter_input = match plan {
        RelPlan::Project { input, .. } => input,
        other => panic!("expected Project, got {:?}", other),
    };
    match *filter_input {
        RelPlan::Filter {
            ref input,
            ref predicate,
            ..
        } => {
            assert!(matches!(predicate, ScalarExpr::BinOp { .. }));
            assert!(matches!(**input, RelPlan::Scan { .. }));
        }
        other => panic!("expected Filter, got {:?}", other),
    }
}

#[test]
fn ambiguous_unqualified_ref_does_not_bind_to_leftmost_source() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT d FROM t1 JOIN t2 ON t1.id = t2.id";
    let stmt = parse_one(src);

    let (plan, _, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &FunctionCatalog::for_dialect(CatalogDialect::Default),
        &SessionContext::default(),
        None,
    )
    .expect("lower with bindings");

    let (project_col, left_scan_columns) = match &plan {
        RelPlan::Project { items, input, .. } => {
            let col = match &items[0] {
                ProjectItem::Expr(e) => match e.expr {
                    ScalarExpr::Column { column, .. } => column,
                    ref other => panic!("expected projected column ref, got {:?}", other),
                },
                other => panic!("expected ProjectItem::Expr, got {:?}", other),
            };
            let left_columns = match input.as_ref() {
                RelPlan::Join { left, .. } => match left.as_ref() {
                    RelPlan::Scan { columns, .. } => columns,
                    other => panic!("expected left Scan under Join, got {:?}", other),
                },
                other => panic!("expected Join input under Project, got {:?}", other),
            };
            (col, left_columns)
        }
        other => panic!("expected Project root, got {:?}", other),
    };

    let binding = bindings
        .get(project_col)
        .expect("projected column id must exist in binding table");
    assert!(
        matches!(binding.origin, ColumnOrigin::Unattributed { .. }),
        "ambiguous unqualified ref should be unattributed, got {:?}",
        binding.origin
    );
    assert!(
        !left_scan_columns.contains(&project_col),
        "ambiguous unqualified ref must not fabricate leftmost source attribution"
    );
}

#[test]
fn qualified_correlated_ref_keeps_outer_source_provenance() {
    let _folding = crate::ir::normalize::default_folding();
    let src =
        "SELECT (SELECT 1 FROM payments p WHERE p.order_id = o.order_id) AS keep FROM orders o";
    let stmt = parse_one(src);

    let select_node = match &stmt {
        AstStmt::Select(s) => s.node_id,
        other => panic!("expected Select stmt, got {:?}", other),
    };

    let (plan, _, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &FunctionCatalog::for_dialect(CatalogDialect::Default),
        &SessionContext::default(),
        None,
    )
    .expect("lower with bindings");

    let outer_scan_node = match &plan {
        RelPlan::Project { input, .. } => match input.as_ref() {
            RelPlan::Scan { node_id, .. } => *node_id,
            other => panic!("expected outer Scan under Project, got {:?}", other),
        },
        other => panic!("expected Project root, got {:?}", other),
    };

    let correlated_col = match &plan {
        RelPlan::Project { items, .. } => {
            let subquery = match &items[0] {
                ProjectItem::Expr(e) => match &e.expr {
                    ScalarExpr::ScalarSubquery { subquery, .. } => subquery.as_ref(),
                    other => panic!("expected ScalarSubquery, got {:?}", other),
                },
                other => panic!("expected ProjectItem::Expr, got {:?}", other),
            };
            match subquery {
                RelPlan::Project { input, .. } => match input.as_ref() {
                    RelPlan::Filter { predicate, .. } => match predicate {
                        ScalarExpr::BinOp { right, .. } => match right.as_ref() {
                            // A qualified
                            // correlated ref lowers to a first-class
                            // `OuterRef`. Its `column` still carries the
                            // outer column's id, whose binding keeps the
                            // `ColumnOrigin::Table` outer-source provenance
                            // asserted below.
                            ScalarExpr::OuterRef { column, .. } => *column,
                            other => panic!("expected correlated OuterRef, got {:?}", other),
                        },
                        other => panic!("expected BinOp predicate, got {:?}", other),
                    },
                    other => panic!("expected Filter under scalar subquery, got {:?}", other),
                },
                other => panic!("expected Project subquery body, got {:?}", other),
            }
        }
        other => panic!("expected Project root, got {:?}", other),
    };

    let binding = bindings
        .get(correlated_col)
        .expect("correlated ref column id must exist in binding table");
    match &binding.origin {
        ColumnOrigin::Table { table_node, .. } => {
            assert_eq!(
                *table_node, outer_scan_node,
                "qualified correlated ref should inherit outer source node provenance"
            );
            assert_ne!(
                *table_node, select_node,
                "qualified correlated ref must not remain anchored to statement node"
            );
        }
        other => panic!("expected Table origin for correlated ref, got {:?}", other),
    }
}

#[test]
fn select_distinct_sets_project_flag() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT DISTINCT a FROM t");
    match plan {
        RelPlan::Project { distinct, .. } => assert!(distinct),
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn scan_columns_track_referenced_names() {
    let _folding = crate::ir::normalize::default_folding();
    // `b` is referenced only in WHERE — it should still show up on
    // the scan's column list.
    let plan = lower("SELECT a FROM t WHERE b = 1");
    let scan = find_scan(&plan);
    match scan {
        RelPlan::Scan { columns, .. } => assert_eq!(columns.len(), 2),
        _ => unreachable!(),
    }
}

#[test]
fn qualified_table_splits_schema_and_db() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM db1.sch1.t1");
    let scan = find_scan(&plan);
    match scan {
        RelPlan::Scan { table, .. } => {
            assert_eq!(table.db.as_deref(), Some("db1"));
            assert_eq!(table.schema.as_deref(), Some("sch1"));
            assert_eq!(table.name, "t1");
        }
        _ => unreachable!(),
    }
}

#[test]
fn select_star_lowers_as_project_star_in_permissive() {
    let _folding = crate::ir::normalize::default_folding();
    // `SELECT *` does not short-circuit to Opaque in
    // permissive mode. It lowers to a `ProjectItem::Star` with
    // an unqualified qualifier and no modifiers.
    let plan = lower("SELECT * FROM t");
    match &plan {
        RelPlan::Project { items, .. } => {
            assert_eq!(items.len(), 1, "single star item");
            match &items[0] {
                ProjectItem::Star(s) => {
                    assert!(matches!(s.qualifier, StarQualifier::Unqualified));
                    assert!(s.exclude.is_empty());
                    assert!(s.replace.is_empty());
                    assert!(s.rename.is_empty());
                    assert!(s.ilike.is_none());
                }
                other => panic!("expected ProjectItem::Star, got {:?}", other),
            }
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn group_by_lowers_to_aggregate_node() {
    let _folding = crate::ir::normalize::default_folding();
    // Plain GROUP BY with aggregates lowers to a real Aggregate
    // node, not Opaque.
    let plan = lower("SELECT a, COUNT(*) FROM t GROUP BY a");
    assert!(
        !matches!(plan, RelPlan::Opaque { .. }),
        "plain GROUP BY with aggregates must lower"
    );
}

#[test]
fn join_is_opaque_in_permissive() {
    let _folding = crate::ir::normalize::default_folding();
    // Explicit joins lower to a real plan and are not Opaque.
    let plan = lower("SELECT a FROM t JOIN u ON t.a = u.a");
    assert!(
        !matches!(plan, RelPlan::Opaque { .. }),
        "explicit joins must lower"
    );
}

#[test]
fn non_recursive_cte_lowers_to_with_scope() {
    let _folding = crate::ir::normalize::default_folding();
    // A non-recursive CTE with a lowerable body produces
    // a `WithScope` wrapping the main body, and the CTE-name
    // reference in the outer FROM resolves to `CteRef` (not
    // `Scan`).
    let plan = lower("WITH x AS (SELECT a FROM t) SELECT a FROM x");
    let (ctes, body, recursive) = match plan {
        RelPlan::WithScope {
            ctes,
            body,
            recursive,
            ..
        } => (ctes, body, recursive),
        other => panic!("expected WithScope, got {:?}", other),
    };
    assert!(!recursive);
    assert_eq!(ctes.len(), 1);
    assert!(matches!(ctes[0].body, CteBody::NonRecursive(_)));
    // Outer body's FROM resolves `x` as a `CteRef`. After
    // projection lowering the shape is Project -> CteRef.
    match *body {
        RelPlan::Project { input, .. } => match *input {
            RelPlan::CteRef { ref name, .. } => {
                assert_eq!(name.as_str(), "X");
            }
            other => panic!("expected CteRef under Project, got {:?}", other),
        },
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn pivot_cte_binding_uses_visible_body_schema_width() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "WITH src AS (SELECT parity, bucket, total, avg FROM agg), \
               pvt AS (SELECT * FROM src PIVOT(SUM(total) FOR bucket IN (0, 1))) \
             SELECT * FROM pvt",
    );

    let ctes = match plan {
        RelPlan::WithScope { ctes, .. } => ctes,
        other => panic!("expected WithScope, got {:?}", other),
    };
    assert_eq!(ctes.len(), 2);

    let binding = &ctes[1];
    let body = match &binding.body {
        CteBody::NonRecursive(body) => body,
        CteBody::Recursive { .. } => panic!("expected non-recursive CTE body"),
    };

    assert_eq!(
        binding.output_columns.len(),
        body.cte_visible_output_schema().len()
    );
    assert_eq!(binding.output_columns.len(), 4);
}

#[test]
fn pivot_string_values_use_quoted_identifier_display_names() {
    let _folding = crate::ir::normalize::default_folding();
    let src =
        "WITH pvt AS (SELECT * FROM src PIVOT(COUNT(*) FOR event_type IN ('click', 'view'))) \
             SELECT \"view\" FROM pvt";
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");

    let (ctes, body) = match plan {
        RelPlan::WithScope { ctes, body, .. } => (ctes, body),
        other => panic!("expected WithScope, got {:?}", other),
    };

    let cte = &ctes[0];
    let output_names: Vec<&str> = cte
        .output_columns
        .iter()
        .map(|id| {
            bindings
                .get(*id)
                .expect("pivot output binding")
                .display_name
                .as_str()
        })
        .collect();
    assert_eq!(output_names, vec!["\"click\"", "\"view\""]);

    match *body {
        RelPlan::Project { items, .. } => match &items[0] {
            ProjectItem::Expr(ProjectExpr {
                expr: ScalarExpr::Column { column, .. },
                ..
            }) => {
                let display = bindings
                    .get(*column)
                    .expect("project column binding")
                    .display_name
                    .as_str();
                assert_eq!(display, "\"view\"");
            }
            other => panic!("expected column projection, got {:?}", other),
        },
        other => panic!("expected Project body, got {:?}", other),
    }
}

/// `PIVOT … IN (SELECT …)` lowering populates `output_columns`
/// from the subquery's projection arity:
/// arity = `aggregates.len() * subquery_schema.len()`.
#[test]
fn pivot_subquery_in_list_populates_output_columns_arity() {
    let _folding = crate::ir::normalize::default_folding();
    // Subquery projects 3 columns; one aggregate → expect 3 output cols.
    let plan = lower(
        "SELECT * FROM src PIVOT(SUM(total) FOR bucket \
             IN (SELECT b FROM (SELECT 1 AS b, 2 AS c, 3 AS d)))",
    );

    // Walk to the Pivot node (top-level may be wrapped).
    fn find_pivot(p: &RelPlan) -> Option<&RelPlan> {
        match p {
            RelPlan::Pivot { .. } => Some(p),
            RelPlan::Project { input, .. }
            | RelPlan::Filter { input, .. }
            | RelPlan::WithScope { body: input, .. } => find_pivot(input),
            _ => None,
        }
    }

    let pivot = find_pivot(&plan).expect("pivot present");
    let (output_columns, pivot_values, aggregates) = match pivot {
        RelPlan::Pivot {
            output_columns,
            pivot_values,
            aggregates,
            ..
        } => (output_columns, pivot_values, aggregates),
        _ => unreachable!(),
    };

    match pivot_values {
        crate::ir::PivotValues::Subquery(inner) => {
            let inner_arity = inner.output_schema().len();
            assert!(
                inner_arity > 0,
                "subquery projection arity must be > 0; got {inner_arity}"
            );
            assert_eq!(
                output_columns.len(),
                aggregates.len() * inner_arity,
                "PIVOT(Subquery) output_columns arity: {} aggregates × {} subquery cols",
                aggregates.len(),
                inner_arity,
            );
        }
        other => panic!("expected PivotValues::Subquery, got {:?}", other),
    }

    assert_eq!(
        pivot.output_schema().len(),
        output_columns.len(),
        "Pivot output_schema must match output_columns arity"
    );
}

/// `PIVOT … IN (ANY)` under permissive mode keeps zero output
/// columns; under strict mode surfaces
/// `CatalogMissing { kind: PivotAnyDistinctValues }`.
#[test]
fn pivot_any_in_list_permissive_zero_columns_strict_catalog_missing() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM src PIVOT(SUM(total) FOR bucket IN (ANY))";

    // Permissive: lowering succeeds; output_columns empty.
    let stmt = parse_one(src);
    let permissive_plan =
        lower_query(&stmt, src, StrictMode::Permissive).expect("permissive lower");

    fn find_pivot(p: &RelPlan) -> Option<&RelPlan> {
        match p {
            RelPlan::Pivot { .. } => Some(p),
            RelPlan::Project { input, .. }
            | RelPlan::Filter { input, .. }
            | RelPlan::WithScope { body: input, .. } => find_pivot(input),
            _ => None,
        }
    }

    let pivot = find_pivot(&permissive_plan).expect("pivot present");
    let (output_columns, pivot_values) = match pivot {
        RelPlan::Pivot {
            output_columns,
            pivot_values,
            ..
        } => (output_columns, pivot_values),
        _ => unreachable!(),
    };
    assert!(
        matches!(pivot_values, crate::ir::PivotValues::Any { .. }),
        "expected PivotValues::Any"
    );
    assert!(
        output_columns.is_empty(),
        "permissive ANY: output_columns must be empty"
    );

    // Strict: lowering surfaces CatalogMissing { PivotAnyDistinctValues }.
    let strict_err = lower_query(&stmt, src, StrictMode::Strict)
        .expect_err("strict lower must fail on PIVOT IN (ANY) without catalog");
    match strict_err.kind {
        LowerErrorKind::Opaque(OpaqueReason::CatalogMissing {
            kind: CatalogLookupKind::PivotAnyDistinctValues,
        }) => {}
        other => panic!(
            "expected CatalogMissing {{ PivotAnyDistinctValues }}, got {:?}",
            other
        ),
    }
}

// ─── TVF + wrapper compositions ─────────────────────────────
//
// Non-wrapped TVFs lower to `RelPlan::TableFunction` directly
// (see `lower_base_table_ref`). When a TVF carries a composable
// wrapper — `PIVOT`, `UNPIVOT`, `TABLESAMPLE`, `MATCH_RECOGNIZE` —
// the same wrapper chain used by Scan/DerivedTable applies, with
// `RelPlan::TableFunction` as the wrapped inner. TVF modifiers
// (`time_travel`, `changes`, `with_offset`, `table_hints`, the
// schema clause) are all lowered into `ScanModifier` by the TVF
// branch.

#[test]
fn tvf_alone_lowers_to_table_function() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT v FROM TABLE(FLATTEN(input => arr)) AS f");
    // Project(TableFunction(...))
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::TableFunction { alias, .. } => {
            assert!(alias.is_some(), "TVF alias must be captured");
        }
        other => panic!("expected TableFunction, got {:?}", other),
    }
}

#[test]
fn tvf_with_pivot_wraps_table_function() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "SELECT * FROM TABLE(MY_TVF()) AS f \
               PIVOT(SUM(amount) FOR bucket IN (1, 2))",
    );
    // Project(Pivot(TableFunction(...)))
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::Pivot { input, .. } => match input.as_ref() {
            RelPlan::TableFunction { .. } => {}
            other => panic!("expected TableFunction inside Pivot, got {:?}", other),
        },
        other => panic!("expected Pivot, got {:?}", other),
    }
}

#[test]
fn tvf_with_unpivot_wraps_table_function() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "SELECT * FROM TABLE(MY_TVF()) AS f \
               UNPIVOT(value FOR metric IN (a, b, c))",
    );
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::Unpivot { input, .. } => match input.as_ref() {
            RelPlan::TableFunction { .. } => {}
            other => panic!("expected TableFunction inside Unpivot, got {:?}", other),
        },
        other => panic!("expected Unpivot, got {:?}", other),
    }
}

#[test]
fn tvf_with_sample_wraps_table_function() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT * FROM TABLE(MY_TVF()) AS f SAMPLE (10 ROWS)");
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::TableSample { input, .. } => match input.as_ref() {
            RelPlan::TableFunction { .. } => {}
            other => panic!("expected TableFunction inside TableSample, got {:?}", other),
        },
        other => panic!("expected TableSample, got {:?}", other),
    }
}

#[test]
fn table_function_with_offset_populates_scan_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    // `WITH OFFSET` is read after a table function only; its modifier
    // is the table function's.
    let bq = crate::dialect::bigquery();
    let plan = lower_with_dialect("SELECT * FROM UNNEST([1, 2]) AS x WITH OFFSET", bq.as_ref());
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::TableFunction {
            modifier:
                ScanModifier {
                    with_offset: Some(with_offset),
                    ..
                },
            ..
        } => {
            assert!(with_offset.alias.is_none(), "expected no offset alias");
        }
        other => panic!("expected TableFunction with with_offset, got {:?}", other),
    }
}

#[test]
fn scan_only_qualifier_populates_scan_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    let pg = crate::dialect::postgres();
    let plan = lower_with_dialect("SELECT * FROM ONLY parent_table", pg.as_ref());
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::Scan {
            modifier: ScanModifier { only: Some(_), .. },
            ..
        } => {}
        other => panic!("expected Scan with only qualifier, got {:?}", other),
    }
}

#[test]
fn scan_table_hints_populate_scan_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    let mssql = crate::dialect::mssql();
    let plan = lower_with_dialect(
        "SELECT * FROM Orders WITH (NOLOCK, INDEX(idx_order_date))",
        mssql.as_ref(),
    );
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::Scan {
            modifier: ScanModifier { table_hints, .. },
            ..
        } => {
            assert_eq!(table_hints.len(), 2, "expected two table hints");
            assert!(matches!(table_hints[0].kind, ScanTableHintKind::NoLock));
            assert!(matches!(
                table_hints[1].kind,
                ScanTableHintKind::Index { .. }
            ));
        }
        other => panic!("expected Scan with table hints, got {:?}", other),
    }
}

#[test]
fn table_function_schema_populates_scan_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    // A schema clause is read after a table function's call only
    // (`finish_table_function_parse`); its modifier is the table
    // function's. `OPENJSON(…) WITH (…)` is read as one expression.
    let mssql = crate::dialect::mssql();
    let plan = lower_with_dialect(
        "SELECT * FROM dbo.json_rows(@j) WITH (a INT '$.a') AS j",
        mssql.as_ref(),
    );
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::TableFunction {
            modifier:
                ScanModifier {
                    tvf_schema: Some(_),
                    ..
                },
            ..
        } => {}
        other => panic!(
            "expected TableFunction with tvf_schema set, got {:?}",
            other
        ),
    }
}

#[test]
fn cte_ref_with_table_hints_passes_through_as_cte_ref() {
    let _folding = crate::ir::normalize::default_folding();
    let mssql = crate::dialect::mssql();
    // T-SQL `FROM my_cte WITH (NOLOCK)` — optimizer hint on a CTE
    // ref. Table hints are lowered onto `ScanModifier.table_hints`
    // for base Scans and are no-ops for static analysis (they don't
    // affect lineage/nullability/taint), so the CteRef passes
    // through silently. The hint is not visible on the CteRef plan
    // but the plan itself must be a CteRef, not Opaque.
    let src = "WITH cte AS (SELECT id FROM orders) SELECT id FROM cte WITH (NOLOCK)";
    let plan = lower_with_dialect(src, mssql.as_ref());
    let inner = match &plan {
        RelPlan::WithScope { body, .. } => match body.as_ref() {
            RelPlan::Project { input, .. } => input.as_ref().clone(),
            other => panic!("expected Project inside WithScope, got {:?}", other),
        },
        other => panic!("expected WithScope, got {:?}", other),
    };
    assert!(
        matches!(inner, RelPlan::CteRef { .. }),
        "expected CteRef, got {:?}",
        inner
    );
}

#[test]
fn tvf_with_time_travel_lowers_to_table_function_with_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    // Snowflake: `FROM TABLE(my_udtf(x)) AT(TIMESTAMP => :ts)`.
    // Time-travel is a valid modifier on a TVF output in Snowflake.
    // It lowers to
    // `RelPlan::TableFunction { modifier: ScanModifier { time_travel: Some(_), .. }, .. }`.
    let src = "SELECT * FROM TABLE(my_udtf(1)) AT(TIMESTAMP => '2024-01-01'::timestamp)";
    let plan = lower(src);
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::TableFunction {
            modifier:
                ScanModifier {
                    time_travel: Some(_),
                    ..
                },
            ..
        } => {}
        other => panic!(
            "expected TableFunction with time_travel on modifier, got {:?}",
            other
        ),
    }
}

#[test]
fn tvf_with_changes_lowers_to_table_function_with_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    // Snowflake: `FROM TABLE(my_udtf(x)) CHANGES(INFORMATION => DEFAULT)`.
    // CHANGES is valid on TVF outputs in Snowflake (same as on base tables).
    let src = "SELECT * FROM TABLE(my_udtf(1)) CHANGES(INFORMATION => DEFAULT) AT(TIMESTAMP => '2024-01-01'::timestamp)";
    let plan = lower(src);
    let inner = match &plan {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected Project, got {:?}", other),
    };
    match inner {
        RelPlan::TableFunction {
            modifier: ScanModifier {
                changes: Some(_), ..
            },
            ..
        } => {}
        other => panic!(
            "expected TableFunction with changes on modifier, got {:?}",
            other
        ),
    }
}

#[test]
fn cte_base_tables_surface_in_derived_facts_tables_read() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::derived_facts::derive_facts_from_plan;
    // The outer `tables_read` includes tables scanned inside
    // CTE bodies (CTE refs resolve to their base tables). The
    // CTE name itself (`x`) must NOT appear in the derived
    // tables set.
    let (plan, bindings) =
        lower_with_bindings("WITH x AS (SELECT a FROM t1) SELECT a FROM x JOIN t2 ON t2.b = 1");
    let facts = derive_facts_from_plan(
        "",
        &plan,
        &bindings,
        &crate::ir::catalog::FunctionCatalog::empty(),
    );
    let names: Vec<&str> = facts.tables_read.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["t1", "t2"], "got {:?}", names);
}

#[test]
fn cte_outer_scope_flags_do_not_leak_from_cte_bodies() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::derived_facts::derive_facts_from_plan;
    // Outer-scope flags (`has_where`, `has_group_by`,
    // `has_distinct`, `has_aggregates`) describe the body's
    // own scope only. CTE bodies are scope boundaries: a CTE's
    // aggregates / DISTINCT do NOT leak into the enclosing
    // scope.
    let (plan, bindings) = lower_with_bindings(
        "WITH x AS (SELECT a, COUNT(*) FROM t WHERE a > 0 GROUP BY a) \
             SELECT a FROM x",
    );
    let facts = derive_facts_from_plan(
        "",
        &plan,
        &bindings,
        &crate::ir::catalog::FunctionCatalog::empty(),
    );
    assert!(!facts.has_where, "CTE WHERE must not leak to outer");
    assert!(!facts.has_group_by, "CTE GROUP BY must not leak to outer",);
    assert!(
        !facts.has_aggregates,
        "CTE aggregates must not leak to outer scope",
    );
    assert!(
        !facts.has_distinct,
        "CTE DISTINCT must not leak to outer scope",
    );
}

#[test]
fn unreferenced_cte_does_not_contribute_tables_read() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::derived_facts::derive_facts_from_plan;
    // A CTE that the outer body never references must not
    // contribute its base tables to the outer `tables_read`:
    // CTE base tables are appended only when a `FROM` element
    // resolves to the CTE. An unused CTE therefore leaves no
    // trace in `tables_read`.
    let (plan, bindings) =
        lower_with_bindings("WITH unused AS (SELECT id FROM customers) SELECT a FROM orders");
    let facts = derive_facts_from_plan(
        "",
        &plan,
        &bindings,
        &crate::ir::catalog::FunctionCatalog::empty(),
    );
    let names: Vec<&str> = facts.tables_read.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["orders"], "got {:?}", names);
}

#[test]
fn recursive_cte_with_union_body_splits_anchor_and_step() {
    let _folding = crate::ir::normalize::default_folding();
    // Anchor is lowerable (has FROM), step self-references the
    // CTE name. The binding must carry a `CteBody::Recursive` and
    // the step's FROM must resolve to `CteRef` for the
    // self-reference.
    let plan = lower(
        "WITH RECURSIVE e AS ( \
               SELECT id FROM emp WHERE mgr = 0 \
               UNION ALL \
               SELECT id FROM emp JOIN e ON emp.mgr = e.id \
             ) SELECT id FROM e",
    );
    let (ctes, recursive) = match plan {
        RelPlan::WithScope {
            ctes, recursive, ..
        } => (ctes, recursive),
        other => panic!("expected WithScope, got {:?}", other),
    };
    assert!(recursive);
    assert_eq!(ctes.len(), 1);
    match &ctes[0].body {
        CteBody::Recursive {
            anchor,
            step,
            union_kind,
        } => {
            assert_eq!(*union_kind, SetOpKind::UnionAll);
            // Anchor's FROM is a real Scan on `emp`.
            let anchor_kind = match anchor.as_ref() {
                RelPlan::Project { .. } => "project",
                other => panic!("expected Project as anchor, got {:?}", other),
            };
            assert_eq!(anchor_kind, "project");
            // Step walks down to a CteRef for the self-reference.
            // Shape: Project -> Join(Scan(emp), CteRef(e)).
            let step_has_cte_ref = plan_contains_cte_ref(step, "E");
            assert!(
                step_has_cte_ref,
                "step side of recursive CTE must contain a CteRef back to the CTE name"
            );
        }
        CteBody::NonRecursive(_) => {
            panic!("expected Recursive body for WITH RECURSIVE")
        }
    }
}

#[test]
fn recursive_cte_non_union_body_lowers_as_non_recursive() {
    let _folding = crate::ir::normalize::default_folding();
    // `RECURSIVE` is a clause-level hint:
    // a CTE under `WITH RECURSIVE` whose body is not UNION-shaped
    // is lowered as `CteBody::NonRecursive`, not rejected. The
    // common `WITH RECURSIVE anchor AS (…union…), helper AS
    // (SELECT … FROM anchor) SELECT …` idiom relies on this.
    let plan = lower("WITH RECURSIVE x AS (SELECT a FROM t) SELECT a FROM x");
    match plan {
        RelPlan::WithScope {
            ctes, recursive, ..
        } => {
            assert!(
                recursive,
                "WithScope.recursive mirrors the RECURSIVE keyword"
            );
            assert_eq!(ctes.len(), 1);
            match &ctes[0].body {
                CteBody::NonRecursive(_) => {}
                CteBody::Recursive { .. } => {
                    panic!("non-union body under WITH RECURSIVE must lower as NonRecursive")
                }
            }
        }
        other => panic!("expected WithScope, got {:?}", other),
    }
}

#[test]
fn recursive_cte_mixed_bodies_lower_cleanly() {
    let _folding = crate::ir::normalize::default_folding();
    // Mixed recursive + non-recursive CTEs in one WITH RECURSIVE
    // clause are legal in PG / Snowflake / BigQuery. The union-
    // shaped body becomes `Recursive`, the non-union body
    // becomes `NonRecursive`, and the outer plan lowers without
    // any `Opaque`.
    let plan = lower(
        "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 5), \
             agg AS (SELECT n FROM seq) \
             SELECT n FROM agg",
    );
    match plan {
        RelPlan::WithScope { ctes, .. } => {
            assert_eq!(ctes.len(), 2);
            assert!(matches!(ctes[0].body, CteBody::Recursive { .. }));
            assert!(matches!(ctes[1].body, CteBody::NonRecursive(_)));
        }
        other => panic!("expected WithScope, got {:?}", other),
    }
}

#[test]
fn qualified_name_matching_cte_stays_scan() {
    let _folding = crate::ir::normalize::default_folding();
    // Only unqualified single-segment names can match a CTE
    // binding; `schema.x` is a qualified physical table even if
    // a CTE named `x` is also in scope.
    let plan = lower("WITH x AS (SELECT a FROM t) SELECT a FROM schema.x");
    // The outer FROM must be a Scan of `schema.x`, not a CteRef.
    let contains_scan_on_qualified = plan_contains_scan_named(&plan, "x");
    assert!(
        contains_scan_on_qualified,
        "qualified schema.x must stay a Scan"
    );
}

#[test]
fn cte_column_list_sets_binding_arity() {
    let _folding = crate::ir::normalize::default_folding();
    // `WITH cte(a, b) AS (...)` declares a two-column schema;
    // the lowered binding's `output_columns` must have two
    // entries regardless of the body's actual projection
    // length.
    let plan = lower("WITH x(c1, c2) AS (SELECT a, b FROM t) SELECT c1 FROM x");
    match plan {
        RelPlan::WithScope { ctes, .. } => {
            assert_eq!(ctes.len(), 1);
            assert_eq!(ctes[0].output_columns.len(), 2);
            let declared = ctes[0]
                .declared_columns
                .as_ref()
                .expect("declared_columns populated");
            assert_eq!(declared.len(), 2);
        }
        other => panic!("expected WithScope, got {:?}", other),
    }
}

#[test]
fn sibling_cte_can_reference_earlier_cte() {
    let _folding = crate::ir::normalize::default_folding();
    // Non-recursive WITH: a later CTE may reference an earlier
    // one. The later body's scan on the earlier name must
    // resolve to `CteRef`.
    let plan = lower("WITH a AS (SELECT x FROM t1), b AS (SELECT x FROM a) SELECT x FROM b");
    let ctes = match plan {
        RelPlan::WithScope { ctes, .. } => ctes,
        other => panic!("expected WithScope, got {:?}", other),
    };
    assert_eq!(ctes.len(), 2);
    // Second CTE body contains a CteRef to `a`.
    match &ctes[1].body {
        CteBody::NonRecursive(plan) => {
            assert!(
                plan_contains_cte_ref(plan, "A"),
                "second CTE must resolve `a` reference to CteRef"
            );
        }
        other => panic!("expected NonRecursive CTE body, got {:?}", other),
    }
}

fn plan_contains_cte_ref(plan: &RelPlan, name: &str) -> bool {
    match plan {
        RelPlan::CteRef { name: n, .. } => n.as_str() == name,
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => false,
        RelPlan::InvalidInput { .. } => false,
        RelPlan::Project { input, .. }
        | RelPlan::Filter { input, .. }
        | RelPlan::Aggregate { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::Unnest { input, .. }
        | RelPlan::Pivot { input, .. }
        | RelPlan::Unpivot { input, .. }
        | RelPlan::MatchRecognize { input, .. }
        | RelPlan::ConnectBy { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::DerivedTable { input, .. } => plan_contains_cte_ref(input, name),
        RelPlan::Join { left, right, .. } => {
            plan_contains_cte_ref(left, name) || plan_contains_cte_ref(right, name)
        }
        RelPlan::SetOp { inputs, .. } => inputs.iter().any(|p| plan_contains_cte_ref(p, name)),
        RelPlan::Insert { source, .. } => match source {
            crate::ir::plan::InsertSource::Values(p) | crate::ir::plan::InsertSource::Query(p) => {
                plan_contains_cte_ref(p, name)
            }
            crate::ir::plan::InsertSource::DefaultValues
            | crate::ir::plan::InsertSource::FromClient => false,
        },
        RelPlan::Update { from, .. } => from
            .as_deref()
            .map(|p| plan_contains_cte_ref(p, name))
            .unwrap_or(false),
        RelPlan::Delete { using, .. } => using
            .as_deref()
            .map(|p| plan_contains_cte_ref(p, name))
            .unwrap_or(false),
        RelPlan::Merge { source, .. } => plan_contains_cte_ref(source, name),
        RelPlan::MultiInsert { source, .. } => plan_contains_cte_ref(source, name),
        RelPlan::Explain { body, .. } => plan_contains_cte_ref(body, name),
        RelPlan::CreateTableForm { template, .. } => template
            .as_deref()
            .is_some_and(|t| plan_contains_cte_ref(t, name)),
        RelPlan::CreateAsQuery { body, .. } => body
            .as_deref()
            .is_some_and(|body| plan_contains_cte_ref(body, name)),
        RelPlan::WithScope { body, ctes, .. } => {
            if plan_contains_cte_ref(body, name) {
                return true;
            }
            ctes.iter().any(|b| match &b.body {
                CteBody::NonRecursive(p) => plan_contains_cte_ref(p, name),
                CteBody::Recursive { anchor, step, .. } => {
                    plan_contains_cte_ref(anchor, name) || plan_contains_cte_ref(step, name)
                }
            })
        }
    }
}

fn plan_contains_scan_named(plan: &RelPlan, name: &str) -> bool {
    match plan {
        RelPlan::Scan { table, .. } => table.name == name,
        RelPlan::CteRef { .. }
        | RelPlan::Values { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => false,
        RelPlan::InvalidInput { .. } => false,
        RelPlan::Project { input, .. }
        | RelPlan::Filter { input, .. }
        | RelPlan::Aggregate { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::Unnest { input, .. }
        | RelPlan::Pivot { input, .. }
        | RelPlan::Unpivot { input, .. }
        | RelPlan::MatchRecognize { input, .. }
        | RelPlan::ConnectBy { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::DerivedTable { input, .. } => plan_contains_scan_named(input, name),
        RelPlan::Join { left, right, .. } => {
            plan_contains_scan_named(left, name) || plan_contains_scan_named(right, name)
        }
        RelPlan::SetOp { inputs, .. } => inputs.iter().any(|p| plan_contains_scan_named(p, name)),
        RelPlan::Insert { source, .. } => match source {
            crate::ir::plan::InsertSource::Values(p) | crate::ir::plan::InsertSource::Query(p) => {
                plan_contains_scan_named(p, name)
            }
            crate::ir::plan::InsertSource::DefaultValues
            | crate::ir::plan::InsertSource::FromClient => false,
        },
        RelPlan::Update { from, .. } => from
            .as_deref()
            .map(|p| plan_contains_scan_named(p, name))
            .unwrap_or(false),
        RelPlan::Delete { using, .. } => using
            .as_deref()
            .map(|p| plan_contains_scan_named(p, name))
            .unwrap_or(false),
        RelPlan::Merge { source, .. } => plan_contains_scan_named(source, name),
        RelPlan::MultiInsert { source, .. } => plan_contains_scan_named(source, name),
        RelPlan::Explain { body, .. } => plan_contains_scan_named(body, name),
        RelPlan::CreateTableForm { template, .. } => template
            .as_deref()
            .is_some_and(|t| plan_contains_scan_named(t, name)),
        RelPlan::CreateAsQuery { body, .. } => body
            .as_deref()
            .is_some_and(|body| plan_contains_scan_named(body, name)),
        RelPlan::WithScope { body, ctes, .. } => {
            if plan_contains_scan_named(body, name) {
                return true;
            }
            ctes.iter().any(|b| match &b.body {
                CteBody::NonRecursive(p) => plan_contains_scan_named(p, name),
                CteBody::Recursive { anchor, step, .. } => {
                    plan_contains_scan_named(anchor, name) || plan_contains_scan_named(step, name)
                }
            })
        }
    }
}

// ── Bare SELECT ─────────────────────────────────────────────────────

/// `SELECT 1 + 1` lowers to `Project` over a zero-column, one-row
/// `Values`. The synthesized `Values` exists solely to satisfy the
/// relational contract; no columns flow from it.
#[test]
fn bare_select_lowers_to_project_over_values() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT 1 + 1");
    match plan {
        RelPlan::Project {
            input,
            items,
            distinct,
            ..
        } => {
            assert!(!distinct);
            assert_eq!(items.len(), 1);
            match *input {
                RelPlan::Values { rows, columns, .. } => {
                    assert_eq!(rows.len(), 1, "exactly one synthesized row");
                    assert!(rows[0].is_empty(), "synthesized row carries no values");
                    assert!(columns.is_empty(), "synthesized Values has no ColumnIds");
                }
                other => panic!("expected Values as FROM, got {:?}", other),
            }
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

/// A bare SELECT with aliases, multiple items, and `WHERE TRUE`
/// composes through the normal pipeline on top of the synthesized
/// `Values`: `Project → Filter → Values`.
#[test]
fn bare_select_with_where_lowers_filter_over_values() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT 1 AS x, 'y' AS lbl WHERE TRUE");
    let filter = match plan {
        RelPlan::Project { input, items, .. } => {
            assert_eq!(items.len(), 2);
            *input
        }
        other => panic!("expected Project, got {:?}", other),
    };
    match filter {
        RelPlan::Filter { input, .. } => match *input {
            RelPlan::Values { rows, columns, .. } => {
                assert_eq!(rows.len(), 1);
                assert!(rows[0].is_empty());
                assert!(columns.is_empty());
            }
            other => panic!("expected Values under Filter, got {:?}", other),
        },
        other => panic!("expected Filter, got {:?}", other),
    }
}

/// Under `Strict`, a bare SELECT must lower cleanly: the
/// lowering produces a real plan.
#[test]
fn strict_mode_accepts_bare_select() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT 42";
    let stmt = parse_one(src);
    let plan =
        lower_query(&stmt, src, StrictMode::Strict).expect("strict lower must accept bare SELECT");
    assert!(matches!(plan, RelPlan::Project { .. }));
}

/// Permissive unresolved refs in a bare SELECT should attach to
/// the synthetic `Values` source so lineage can resolve them as
/// unqualified sources instead of dangling table-origin ids.
#[test]
fn bare_select_unresolved_refs_attach_to_values_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT a, b";
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");

    let values_cols = match plan {
        RelPlan::Project { input, .. } => match *input {
            RelPlan::Values { columns, .. } => columns,
            other => panic!("expected Values under Project, got {:?}", other),
        },
        other => panic!("expected Project, got {:?}", other),
    };

    assert_eq!(values_cols.len(), 2, "both refs should attach to Values");
    assert!(values_cols.iter().all(|id| bindings.get(*id).is_some()));
}

// ── Joins ───────────────────────────────────────────────────────────

#[test]
fn inner_join_on_lowers_to_join_node() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t JOIN u ON t.a = u.a");
    let join = match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    };
    match join {
        RelPlan::Join {
            kind,
            on,
            using,
            natural,
            lateral,
            left,
            right,
            ..
        } => {
            assert_eq!(kind, JoinKind::Inner);
            assert!(matches!(on, Some(ScalarExpr::BinOp { .. })));
            assert!(using.is_empty());
            assert!(!natural);
            assert!(!lateral);
            assert!(matches!(*left, RelPlan::Scan { .. }));
            assert!(matches!(*right, RelPlan::Scan { .. }));
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn left_outer_join_preserves_kind() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t LEFT OUTER JOIN u ON t.a = u.a");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join { kind, .. } => assert_eq!(kind, JoinKind::LeftOuter),
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn cross_join_has_no_predicate() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t CROSS JOIN u");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join {
            kind,
            on,
            using,
            origin,
            ..
        } => {
            assert_eq!(kind, JoinKind::Cross);
            assert!(on.is_none());
            assert!(using.is_empty());
            assert_eq!(origin, crate::ir::JoinOrigin::Keyword);
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn comma_from_list_lowers_to_cross_join() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t, u");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join {
            kind,
            on,
            natural,
            lateral,
            origin,
            ..
        } => {
            assert_eq!(kind, JoinKind::Cross);
            assert!(on.is_none());
            assert!(!natural);
            assert!(!lateral);
            assert_eq!(origin, crate::ir::JoinOrigin::Comma);
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn three_way_comma_join_is_left_deep() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t, u, v");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join {
            left, right, kind, ..
        } => {
            assert_eq!(kind, JoinKind::Cross);
            assert!(matches!(*right, RelPlan::Scan { .. }));
            // Left is itself a Cross join of (t, u).
            match *left {
                RelPlan::Join {
                    kind: inner_kind,
                    left: inner_left,
                    right: inner_right,
                    ..
                } => {
                    assert_eq!(inner_kind, JoinKind::Cross);
                    assert!(matches!(*inner_left, RelPlan::Scan { .. }));
                    assert!(matches!(*inner_right, RelPlan::Scan { .. }));
                }
                other => panic!("expected inner Join, got {:?}", other),
            }
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn join_using_records_column_list() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t JOIN u USING (a, b)");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join { on, using, .. } => {
            assert!(on.is_none());
            assert_eq!(using.len(), 2);
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn natural_join_sets_natural_flag() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t NATURAL JOIN u");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join {
            kind,
            on,
            using,
            natural,
            ..
        } => {
            assert_eq!(kind, JoinKind::Inner);
            assert!(natural);
            assert!(on.is_none());
            assert!(using.is_empty());
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn match_recognize_over_cte_resolves_as_cte_ref() {
    let _folding = crate::ir::normalize::default_folding();
    // Regression: an earlier guard (`!has_match_recognize`) in
    // `lower_table_ref` skipped CTE lookup whenever a
    // MATCH_RECOGNIZE clause was present, causing the CTE name
    // to be Scan-lowered as if it were a base table. Snowflake
    // permits `FROM <cte> MATCH_RECOGNIZE (...)`, so the CTE
    // must resolve to `CteRef` and the MR wrapper must sit on
    // top.
    let plan = lower(
        "WITH c AS (SELECT a, ts FROM t) \
             SELECT * FROM c \
             MATCH_RECOGNIZE ( \
                 PARTITION BY a ORDER BY ts \
                 MEASURES first(x.ts) AS s \
                 ALL ROWS PER MATCH \
                 PATTERN (x+) \
                 DEFINE X AS true \
             )",
    );
    // Project(MatchRecognize(CteRef c)), wrapped in WithScope.
    let body = match &plan {
        RelPlan::WithScope { body, .. } => body.as_ref(),
        other => panic!("expected WithScope, got {:?}", other),
    };
    let mr = match body {
        RelPlan::Project { input, .. } => input.as_ref(),
        other => panic!("expected outer Project, got {:?}", other),
    };
    match mr {
        RelPlan::MatchRecognize { input, .. } => {
            assert!(
                matches!(input.as_ref(), RelPlan::CteRef { .. }),
                "MATCH_RECOGNIZE input must resolve to CteRef, got {:?}",
                input
            );
        }
        other => panic!("expected MatchRecognize, got {:?}", other),
    }
}

#[test]
fn natural_left_outer_preserves_kind_and_flag() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t NATURAL LEFT OUTER JOIN u");
    let join = unwrap_project(plan);
    match join {
        RelPlan::Join { kind, natural, .. } => {
            assert_eq!(kind, JoinKind::LeftOuter);
            assert!(natural);
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn join_chain_is_left_deep_with_where() {
    let _folding = crate::ir::normalize::default_folding();
    // a JOIN b ON ... JOIN c ON ... WHERE ... should nest as
    // Project(Filter(Join(Join(a, b), c))).
    let plan = lower("SELECT a FROM t JOIN u ON t.a = u.a JOIN v ON u.b = v.b WHERE v.c = 1");
    let filter = match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    };
    let outer_join = match filter {
        RelPlan::Filter { input, .. } => *input,
        other => panic!("expected Filter, got {:?}", other),
    };
    match outer_join {
        RelPlan::Join {
            kind, left, right, ..
        } => {
            assert_eq!(kind, JoinKind::Inner);
            assert!(matches!(*right, RelPlan::Scan { .. }));
            assert!(matches!(*left, RelPlan::Join { .. }));
        }
        other => panic!("expected outer Join, got {:?}", other),
    }
}

#[test]
fn asof_join_lowers_with_match_condition() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t ASOF JOIN u MATCH_CONDITION(t.ts >= u.ts) ON t.a = u.a");
    match unwrap_project(plan) {
        RelPlan::Join {
            kind,
            on,
            match_condition,
            directed,
            lateral,
            ..
        } => {
            assert_eq!(kind, JoinKind::Asof);
            assert!(on.is_some());
            assert!(match_condition.is_some());
            assert!(!directed);
            assert!(!lateral);
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn tsql_apply_lowers_to_lateral_join() {
    let _folding = crate::ir::normalize::default_folding();
    // Parse with the T-SQL dialect. APPLY is dialect-specific.
    let src = "SELECT a FROM t CROSS APPLY dbo.fn(t.a) AS u";
    let tokens = crate::lexer::tokenize_with_dialect(src, &crate::dialect::MsSqlDialect);
    let script = crate::parser::parse_script(src, &tokens.tokens).expect("parse");
    let stmt = script.stmts.into_iter().next().unwrap();
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    match unwrap_project(plan) {
        RelPlan::Join {
            kind,
            lateral,
            match_condition,
            directed,
            ..
        } => {
            assert_eq!(kind, JoinKind::Inner);
            assert!(lateral);
            assert!(match_condition.is_none());
            assert!(!directed);
        }
        other => panic!("expected Join, got {:?}", other),
    }
}

#[test]
fn strict_mode_accepts_apply() {
    let _folding = crate::ir::normalize::default_folding();
    // A function the catalog knows: strict lowering refuses an unknown one.
    let src = "SELECT a FROM t CROSS APPLY FLATTEN(t.a) AS u";
    let tokens = crate::lexer::tokenize_with_dialect(src, &crate::dialect::MsSqlDialect);
    let script = crate::parser::parse_script(src, &tokens.tokens).expect("parse");
    let stmt = script.stmts.into_iter().next().unwrap();
    let plan = lower_query(&stmt, src, StrictMode::Strict).expect("strict lower");
    assert!(matches!(plan, RelPlan::Project { .. }));
}

#[test]
fn strict_mode_accepts_joins() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT a FROM t LEFT JOIN u ON t.a = u.a WHERE t.a = 1";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Strict).expect("strict lower");
    assert!(matches!(plan, RelPlan::Project { .. }));
}

fn unwrap_project(plan: RelPlan) -> RelPlan {
    match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn strict_mode_lowers_unqualified_star() {
    let _folding = crate::ir::normalize::default_folding();
    // `SELECT *` lowers to a typed `ProjectItem::Star` rather
    // than an opaque reason. Strict mode must accept the
    // structural form — catalog expansion happens later.
    let src = "SELECT * FROM t";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Strict).expect("strict lower");
    match plan {
        RelPlan::Project { items, .. } => {
            assert_eq!(items.len(), 1);
            assert!(matches!(
                items[0],
                ProjectItem::Star(ref s)
                    if matches!(s.qualifier, StarQualifier::Unqualified)
            ));
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn pedantic_lowers_unqualified_star() {
    let _folding = crate::ir::normalize::default_folding();
    // Same as above under `Pedantic`: the star is a structural
    // shape, not an opaque fallback, so Pedantic accepts it.
    let src = "SELECT * FROM t";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Pedantic).expect("strict lower");
    match plan {
        RelPlan::Project { items, .. } => {
            assert_eq!(items.len(), 1);
            assert!(matches!(items[0], ProjectItem::Star(_)));
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn strict_mode_accepts_in_scope() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT a FROM t WHERE a = 1";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Strict).expect("strict lower");
    assert!(matches!(plan, RelPlan::Project { .. }));
}

#[test]
fn non_select_statement_is_opaque() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "CREATE TABLE t (a INT)";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    // `CREATE TABLE t (a INT)` is `AstCreateTableVariant::Plain` —
    // no query body, no IR-representable relational shape. Lowering
    // produces a `CreateTableForm` leaf instead of Opaque.
    assert!(matches!(
        plan,
        RelPlan::CreateTableForm {
            kind: CreateTableFormKind::Plain,
            ..
        }
    ));
}

#[test]
fn like_and_clone_forms_name_the_table_they_copy() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, kind) in [
        (
            "CREATE TABLE t LIKE s1.orders_src",
            CreateTableFormKind::Like,
        ),
        (
            "CREATE TABLE t CLONE s1.orders_src",
            CreateTableFormKind::Clone,
        ),
    ] {
        let stmt = parse_one(src);
        let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
        let RelPlan::CreateTableForm {
            kind: found,
            source: Some(source),
            ..
        } = plan
        else {
            panic!("{src}: not a copy form with a source");
        };
        assert_eq!(found, kind, "{src}");
        assert_eq!(source.name, "orders_src", "{src}");
        assert_eq!(source.schema.as_deref(), Some("s1"), "{src}");
    }
}

// ── Aggregates ──────────────────────────────────────────────────────

/// Pull the `Aggregate` out of a `Project → Aggregate → ...` plan.
fn unwrap_project_agg(plan: RelPlan) -> RelPlan {
    match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn plain_group_by_lowers_to_standard_spec() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a, COUNT(*) FROM t GROUP BY a");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate {
            grouping,
            aggregates,
            having,
            output_columns,
            ..
        } => {
            assert!(matches!(grouping, GroupingSpec::Standard(ref keys) if keys.len() == 1));
            assert_eq!(aggregates.len(), 1);
            // Being harvested into `aggregates` at all already
            // means the lowerer classified the call as aggregate-
            // shaped (otherwise it would have stayed as a
            // `ScalarExpr::FuncCall` on the projection). The
            // remaining assertion pins the specific function
            // identity — the resolved display hint should be
            // `COUNT` for `SELECT COUNT(*) ... GROUP BY a`.
            assert!(matches!(aggregates[0].func, ResolvedFunc::Resolved { .. }));
            // The resolved id is into the default catalog; look
            // up the signature to confirm this is in fact COUNT.
            // The id is only meaningful against the *same* catalog
            // instance that resolved it, so we rebuild the default
            // here — `FunctionCatalog::for_dialect(Default)` is
            // deterministic.
            let cat = FunctionCatalog::for_dialect(CatalogDialect::Default);
            let ResolvedFunc::Resolved { id, .. } = aggregates[0].func else {
                unreachable!()
            };
            assert_eq!(cat.signature(id).unwrap().display_name, "COUNT");
            assert!(having.is_none());
            // group key + aggregate output.
            assert_eq!(output_columns.len(), 2);
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn bare_count_without_group_by_still_aggregates() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT COUNT(*) FROM t");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate {
            grouping,
            aggregates,
            ..
        } => {
            assert!(matches!(grouping, GroupingSpec::None));
            assert_eq!(aggregates.len(), 1);
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn count_distinct_sets_distinct_flag() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT COUNT(DISTINCT a) FROM t");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate { aggregates, .. } => {
            assert_eq!(aggregates.len(), 1);
            assert!(aggregates[0].distinct);
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn having_lowers_onto_aggregate_node() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a, COUNT(*) FROM t GROUP BY a HAVING COUNT(*) > 1");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate {
            aggregates, having, ..
        } => {
            // The same textual `COUNT(*)` appears in projection
            // and in HAVING; lowering collects them as *two
            // occurrences* (distinct spans, distinct output ids).
            // Structurally-equal calls are not merged; the
            // assertion below pins current behavior so a
            // canonicalization change is intentional.
            assert_eq!(
                aggregates.len(),
                2,
                "identical aggregate calls are not canonicalized"
            );
            assert!(having.is_some());
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn cube_rollup_and_grouping_sets_preserve_shape() {
    let _folding = crate::ir::normalize::default_folding();
    let cube = unwrap_project_agg(lower("SELECT a, b, SUM(c) FROM t GROUP BY CUBE (a, b)"));
    match cube {
        RelPlan::Aggregate { grouping, .. } => {
            assert!(matches!(grouping, GroupingSpec::Cube(ref k) if k.len() == 2));
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }

    let rollup = unwrap_project_agg(lower("SELECT a, b, SUM(c) FROM t GROUP BY ROLLUP (a, b)"));
    match rollup {
        RelPlan::Aggregate { grouping, .. } => {
            assert!(matches!(grouping, GroupingSpec::Rollup(ref k) if k.len() == 2));
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }

    let sets = unwrap_project_agg(lower(
        "SELECT a, b, SUM(c) FROM t GROUP BY GROUPING SETS ((a), (a, b))",
    ));
    match sets {
        RelPlan::Aggregate { grouping, .. } => {
            assert!(matches!(grouping, GroupingSpec::GroupingSets(ref s) if s.sets.len() == 2));
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn group_by_ordinal_resolves_to_projection_item() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a, COUNT(*) FROM t GROUP BY 1");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate {
            grouping,
            aggregates,
            ..
        } => {
            let keys = match grouping {
                GroupingSpec::Standard(k) => k,
                other => panic!("expected Standard, got {:?}", other),
            };
            assert_eq!(keys.len(), 1);
            // The key holds the first item's column reference.
            match &keys[0].expr {
                ScalarExpr::Column { .. } => {}
                other => panic!("expected Column expr, got {:?}", other),
            }
            assert_eq!(aggregates.len(), 1);
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn group_by_ordinal_out_of_range_errors() {
    let _folding = crate::ir::normalize::default_folding();
    // An ordinal that exceeds the projection width is out of range.
    // Per the comment at `try_resolve_group_by_ordinal` (line ~7709),
    // the lowerer intentionally falls through to scalar lowering
    // rather than producing `InvalidInput` — emitting `InvalidInput`
    // would discard all table/column information from the statement.
    // The result is a valid `Project → Aggregate` plan whose group
    // key is a `ScalarExpr::Opaque` (positional ref, unresolvable).
    let src = "SELECT a FROM t GROUP BY 5";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Strict)
        .expect("out-of-range ordinal lowers to a valid plan, not LowerError");
    // Should produce a relational plan (Project/Aggregate), not InvalidInput.
    assert!(
        !matches!(plan, RelPlan::InvalidInput { .. }),
        "out-of-range GROUP BY ordinal must not produce InvalidInput (see \
             try_resolve_group_by_ordinal fallthrough): got {:?}",
        plan
    );
    assert!(
        !matches!(plan, RelPlan::Opaque { .. }),
        "out-of-range GROUP BY ordinal must not produce Opaque: got {:?}",
        plan
    );
}

/// The keys of the plain `GROUP BY` under the projection `plan`.
fn standard_keys(plan: RelPlan) -> Vec<GroupKey> {
    match unwrap_project_agg(plan) {
        RelPlan::Aggregate {
            grouping: GroupingSpec::Standard(keys),
            ..
        } => keys,
        other => panic!("expected an Aggregate with a plain grouping, got {other:#?}"),
    }
}

fn is_unresolved_position(key: &GroupKey) -> bool {
    matches!(
        &key.expr,
        ScalarExpr::Opaque {
            reason: crate::ir::scalar::OpaqueScalarReason::GroupByPosition,
            ..
        }
    )
}

#[test]
fn an_unresolved_position_is_no_constant_key() {
    let _folding = crate::ir::normalize::default_folding();
    // The star's columns cannot be counted: position 1 is one of them.
    let keys = standard_keys(lower("SELECT *, COUNT(*) AS n FROM users GROUP BY 1"));
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert!(is_unresolved_position(key), "{key:#?}");

    // With the star's columns listed, position 1 is the first of them.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "SELECT *, COUNT(*) AS n FROM analytics.public.users GROUP BY 1",
        &[("USERS", &["ID", "NAME"])],
    );
    let keys = standard_keys(plan);
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    let ScalarExpr::Column { column, .. } = &key.expr else {
        panic!("expected a column key, got {key:#?}");
    };
    let name = bindings.get(*column).map(|b| b.display_name.as_str());
    assert_eq!(name, Some("ID"));
}

#[test]
fn a_position_past_an_uncounted_star_is_unresolved() {
    let _folding = crate::ir::normalize::default_folding();
    // `nm` is the second item lowered, and no one knows which column
    // of the select list it is.
    for sql in [
        "SELECT *, name AS nm, COUNT(*) AS n FROM users GROUP BY 2",
        "SELECT *, name AS nm, COUNT(*) AS n FROM (SELECT *, a FROM t) d GROUP BY 1",
    ] {
        let keys = standard_keys(lower(sql));
        let [key] = keys.as_slice() else {
            panic!("expected one key, got {keys:#?}");
        };
        assert!(is_unresolved_position(key), "{sql}: {key:#?}");
    }
    // A position before the star is counted.
    let keys = standard_keys(lower(
        "SELECT name AS nm, *, COUNT(*) AS n FROM users GROUP BY 1",
    ));
    assert!(
        matches!(keys.as_slice(), [key] if matches!(key.expr, ScalarExpr::Column { .. })),
        "{keys:#?}"
    );
}

#[test]
fn a_listed_star_is_no_position_of_its_own() {
    let _folding = crate::ir::normalize::default_folding();
    // `ID`, `NAME`, then `nm`: the third column.
    let (plan, _, _) = lower_with_catalog_tables(
        "SELECT *, UPPER(name) AS nm, COUNT(*) AS n FROM analytics.public.users GROUP BY 3",
        &[("USERS", &["ID", "NAME"])],
    );
    let RelPlan::Project { items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let nm = items
        .iter()
        .find_map(|item| match item {
            ProjectItem::Expr(e) if e.alias.as_ref().is_some_and(|a| a.as_str() == "NM") => Some(e),
            ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
        })
        .expect("the item nm");
    let ScalarExpr::Column { column: read, .. } = &nm.expr else {
        panic!("expected nm to read its key, got {nm:#?}");
    };
    let read = *read;
    let keys = standard_keys(plan);
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert_eq!(key.output, read);
    assert!(matches!(key.expr, ScalarExpr::FuncCall { .. }), "{key:#?}");
}

/// A grouped block: its select items, the key columns of its
/// grouping, its aggregate calls, its `HAVING`, and the keys and
/// window calls of the sort and window stages around it.
struct GroupedBlock {
    items: Vec<ProjectItem>,
    grouping: GroupingSpec,
    aggregates: Vec<AggregateCall>,
    having: Option<ScalarExpr>,
    windows: Vec<WindowCall>,
    sort: Vec<SortKey>,
}

impl GroupedBlock {
    fn of(plan: RelPlan) -> Self {
        let (plan, sort) = match plan {
            RelPlan::Sort { input, keys, .. } => (*input, keys),
            other => (other, Vec::new()),
        };
        let RelPlan::Project { input, items, .. } = plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let (input, windows) = match *input {
            RelPlan::Window { input, windows, .. } => (*input, windows),
            other => (other, Vec::new()),
        };
        let RelPlan::Aggregate {
            grouping,
            aggregates,
            having,
            ..
        } = input
        else {
            panic!("expected Aggregate, got {input:#?}");
        };
        Self {
            items,
            grouping,
            aggregates,
            having,
            windows,
            sort,
        }
    }

    fn lowered(src: &str) -> Self {
        Self::of(lower(src))
    }

    /// The grouping's keys, in the order held.
    fn keys(&self) -> &[GroupKey] {
        match &self.grouping {
            GroupingSpec::None => &[],
            GroupingSpec::Standard(keys)
            | GroupingSpec::Cube(keys)
            | GroupingSpec::Rollup(keys)
            | GroupingSpec::All { keys, .. } => keys,
            GroupingSpec::GroupingSets(sets) => &sets.keys,
        }
    }

    /// The expression of the item at `position`.
    fn item(&self, position: usize) -> &ScalarExpr {
        match &self.items[position] {
            ProjectItem::Expr(item) => &item.expr,
            ProjectItem::Star(star) => panic!("expected an expression item, got {star:#?}"),
        }
    }
}

/// Where the query wrote the key's expression again: the span of each
/// occurrence the key keeps.
fn written_at(key: &GroupKey) -> Vec<Span> {
    key.written_again.iter().map(ScalarExpr::span).collect()
}

/// Whether `expr` is a bare read of `column`.
fn reads_only(expr: &ScalarExpr, column: ColumnId) -> bool {
    matches!(expr, ScalarExpr::Column { column: read, .. } if *read == column)
}

#[test]
fn a_written_out_group_key_reads_its_key() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(name) AS k, COUNT(*) FROM users GROUP BY LOWER(name)";
    let (plan, bindings) = lower_with_bindings(src);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
    let block = GroupedBlock::of(plan);
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    assert!(matches!(key.expr, ScalarExpr::FuncCall { .. }), "{key:#?}");
    assert!(reads_only(block.item(0), key.output), "{:#?}", block.items);
    // The read stands where the query wrote the expression again.
    assert_eq!(written_at(key), vec![block.item(0).span()]);
    assert_eq!(slice_span(src, written_at(key)[0]), Some("LOWER(name)"));
    // What was written there: the call over the column, with the
    // spans of the select list.
    let [ScalarExpr::FuncCall { args, span, .. }] = key.written_again.as_slice() else {
        panic!("expected one call, got {:#?}", key.written_again);
    };
    assert_eq!(slice_span(src, *span), Some("LOWER(name)"));
    assert_eq!(slice_span(src, args[0].span()), Some("name"));
    assert!(args[0].span().end < key.expr.span().start);
    assert_eq!(columns_read(&args[0]), columns_read(&key.expr));
}

#[test]
fn a_written_out_key_is_read_at_any_depth() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered(
        "SELECT COALESCE(UPPER(LOWER(name)), 'Total') AS k, COUNT(*) FROM users \
             GROUP BY ROLLUP(LOWER(name))",
    );
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    let ScalarExpr::FuncCall { args: coalesce, .. } = block.item(0) else {
        panic!("expected COALESCE, got {:#?}", block.items);
    };
    let ScalarExpr::FuncCall { args: upper, .. } = &coalesce[0] else {
        panic!("expected UPPER, got {coalesce:#?}");
    };
    assert!(reads_only(&upper[0], key.output), "{upper:#?}");
    // No column of `users` is read above the grouping.
    assert_eq!(columns_read(block.item(0)), vec![key.output]);
    assert_eq!(written_at(key), vec![upper[0].span()]);
}

#[test]
fn the_largest_matching_key_wins() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered("SELECT a + b AS s, COUNT(*) FROM t GROUP BY a, b, a + b");
    let [_, _, sum] = block.keys() else {
        panic!("expected three keys, got {:#?}", block.grouping);
    };
    assert!(reads_only(block.item(0), sum.output), "{:#?}", block.items);
    assert_eq!(written_at(sum), vec![block.item(0).span()]);
}

#[test]
fn a_key_written_inside_another_keeps_both_occurrences() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT UPPER(LOWER(name)) AS k, COUNT(*) FROM users \
                   GROUP BY LOWER(name), UPPER(LOWER(name))";
    let block = GroupedBlock::lowered(src);
    let [lower, upper] = block.keys() else {
        panic!("expected two keys, got {:#?}", block.grouping);
    };
    assert!(
        reads_only(block.item(0), upper.output),
        "{:#?}",
        block.items
    );
    // The outer occurrence holds the inner one as a read, and the
    // inner key keeps what was written there.
    let [ScalarExpr::FuncCall { args, .. }] = upper.written_again.as_slice() else {
        panic!("expected one call, got {:#?}", upper.written_again);
    };
    assert!(reads_only(&args[0], lower.output), "{args:#?}");
    assert_eq!(written_at(lower), vec![args[0].span()]);
    assert_eq!(slice_span(src, written_at(lower)[0]), Some("LOWER(name)"));
}

#[test]
fn a_key_written_out_beside_the_key_it_reads_is_that_key() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered(
        "SELECT COALESCE(status, 'none') AS s, COUNT(*) FROM users \
             GROUP BY ROLLUP(status, COALESCE(status, 'none'))",
    );
    let [status, coalesced] = block.keys() else {
        panic!("expected two keys, got {:#?}", block.grouping);
    };
    // The second key, not a computation over the first.
    assert!(
        reads_only(block.item(0), coalesced.output),
        "{:#?}",
        block.items
    );
    // The key itself reads the block's input.
    assert_eq!(columns_read(&coalesced.expr), columns_read(&status.expr));
}

#[test]
fn an_aggregate_argument_is_not_a_group_key() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered(
        "SELECT LOWER(name) AS k, COUNT(LOWER(name)) AS n FROM users GROUP BY LOWER(name)",
    );
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    let [count] = block.aggregates.as_slice() else {
        panic!("expected one aggregate, got {:#?}", block.aggregates);
    };
    // The argument is computed over each input row.
    assert!(
        matches!(count.args.as_slice(), [ScalarExpr::FuncCall { .. }]),
        "{count:#?}"
    );
    assert_eq!(columns_read(&count.args[0]), columns_read(&key.expr));
    assert!(reads_only(block.item(0), key.output), "{:#?}", block.items);
}

#[test]
fn having_and_order_by_read_a_written_out_key() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered(
        "SELECT COUNT(*) FROM users GROUP BY LOWER(name) \
             HAVING LOWER(name) <> 'x' ORDER BY LOWER(name)",
    );
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    let Some(ScalarExpr::BinOp { left, .. }) = &block.having else {
        panic!("expected a comparison in HAVING, got {:#?}", block.having);
    };
    assert!(reads_only(left, key.output), "{left:#?}");
    let [sort] = block.sort.as_slice() else {
        panic!("expected one sort key, got {:#?}", block.sort);
    };
    assert!(reads_only(&sort.expr, key.output), "{sort:#?}");
    assert_eq!(written_at(key), vec![left.span(), sort.expr.span()]);
}

// An aggregate or a window call written in ORDER BY is computed with
// the block's own, and the sort key reads its output.
#[test]
fn an_order_by_aggregate_or_window_call_is_the_blocks_own() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered(
        "SELECT name, COUNT(*) AS n FROM users GROUP BY name ORDER BY MAX(age) DESC",
    );
    let [_, max] = block.aggregates.as_slice() else {
        panic!("expected two aggregates, got {:#?}", block.aggregates);
    };
    let [sort] = block.sort.as_slice() else {
        panic!("expected one sort key, got {:#?}", block.sort);
    };
    assert!(reads_only(&sort.expr, max.output), "{sort:#?}");
    assert!(!sort.ascending);

    let block = GroupedBlock::lowered(
        "SELECT name, COUNT(*) AS n FROM users GROUP BY name \
             ORDER BY ROW_NUMBER() OVER (ORDER BY name)",
    );
    let [call] = block.windows.as_slice() else {
        panic!("expected one window call, got {:#?}", block.windows);
    };
    let [sort] = block.sort.as_slice() else {
        panic!("expected one sort key, got {:#?}", block.sort);
    };
    assert!(reads_only(&sort.expr, call.output), "{sort:#?}");
}

#[test]
fn qualify_distinct_on_and_window_operands_read_a_written_out_key() {
    let _folding = crate::ir::normalize::default_folding();
    let block = GroupedBlock::lowered(
        "SELECT status, SUM(COUNT(*)) OVER (PARTITION BY LOWER(name) ORDER BY LOWER(name)) AS w \
             FROM users GROUP BY status, LOWER(name)",
    );
    let [_, key] = block.keys() else {
        panic!("expected two keys, got {:#?}", block.grouping);
    };
    let [call] = block.windows.as_slice() else {
        panic!("expected one window call, got {:#?}", block.windows);
    };
    assert!(reads_only(&call.partition_by[0], key.output), "{call:#?}");
    assert!(reads_only(&call.order_by[0].expr, key.output), "{call:#?}");

    let plan = lower(
        "SELECT DISTINCT ON (LOWER(name)) COUNT(*) AS n FROM users GROUP BY LOWER(name) \
             QUALIFY LOWER(name) <> 'x'",
    );
    let RelPlan::Project {
        input, distinct_on, ..
    } = &plan
    else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter {
        input, predicate, ..
    } = input.as_ref()
    else {
        panic!("expected the QUALIFY filter, got {input:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate, got {input:#?}");
    };
    assert!(reads_only(&distinct_on[0], keys[0].output), "{plan:#?}");
    assert_eq!(columns_read(predicate), vec![keys[0].output], "{plan:#?}");
}

#[test]
fn a_read_by_alias_is_not_the_expression_written_again() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(name) AS k, k || '!' AS k2, COUNT(*) FROM users GROUP BY 1 \
                   HAVING LOWER(name) <> 'x'";
    let block = GroupedBlock::lowered(src);
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    // The item, its alias in the next item, and the copy in HAVING
    // all read the key; only the copy is listed.
    assert!(reads_only(block.item(0), key.output));
    assert_eq!(columns_read(block.item(1)), vec![key.output]);
    let Some(ScalarExpr::BinOp { left, .. }) = &block.having else {
        panic!("expected a comparison in HAVING, got {:#?}", block.having);
    };
    assert!(reads_only(left, key.output), "{left:#?}");
    assert_eq!(written_at(key), vec![left.span()]);
}

/// The block's `WHERE` filter, below its `Aggregate` or `Window`: the
/// items it computes and its predicate.
fn where_below(plan: &RelPlan) -> (&[ComputedItem], &ScalarExpr) {
    let mut at = plan;
    while let RelPlan::Project { input, .. }
    | RelPlan::Sort { input, .. }
    | RelPlan::Window { input, .. }
    | RelPlan::Aggregate { input, .. } = at
    {
        at = input;
    }
    let RelPlan::Filter {
        computed,
        predicate,
        kind: FilterKind::Where,
        ..
    } = at
    else {
        panic!("expected the WHERE filter below the block's calls, got {plan:#?}");
    };
    (computed, predicate)
}

/// The keys of the block's `Aggregate`.
fn block_keys(plan: &RelPlan) -> &[GroupKey] {
    let mut at = plan;
    while let RelPlan::Project { input, .. }
    | RelPlan::Sort { input, .. }
    | RelPlan::Window { input, .. } = at
    {
        at = input;
    }
    let RelPlan::Aggregate { grouping, .. } = at else {
        panic!("expected an Aggregate, got {plan:#?}");
    };
    match grouping {
        GroupingSpec::None => &[],
        GroupingSpec::Standard(keys)
        | GroupingSpec::Cube(keys)
        | GroupingSpec::Rollup(keys)
        | GroupingSpec::All { keys, .. } => keys,
        GroupingSpec::GroupingSets(sets) => &sets.keys,
    }
}

/// The calls `expr` makes to `name`, outside its nested plans.
fn calls_to(expr: &ScalarExpr, name: &str, catalog: &FunctionCatalog) -> usize {
    struct Calls<'n> {
        name: &'n str,
        catalog: &'n FunctionCatalog,
        found: usize,
    }
    impl<'a> ScalarExprVisitor<'a> for Calls<'_> {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::FuncCall { func, .. } = expr {
                let named = match func {
                    ResolvedFunc::Resolved { id, .. } => {
                        self.catalog.signature(*id).is_some_and(|signature| {
                            signature.display_name.eq_ignore_ascii_case(self.name)
                        })
                    }
                    ResolvedFunc::Unresolved { raw_name, .. } => {
                        raw_name.eq_ignore_ascii_case(self.name)
                    }
                };
                self.found += usize::from(named);
            }
            walk_scalar_expr_standalone(self, expr);
        }
    }
    let mut calls = Calls {
        name,
        catalog,
        found: 0,
    };
    calls.visit_scalar_expr(expr);
    calls.found
}

#[test]
fn a_where_alias_of_a_call_is_defined_once_at_the_filter() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(email) AS v, COUNT(*) AS n FROM users WHERE v IS NOT NULL GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert!(
        matches!(item.expr, ScalarExpr::FuncCall { .. }),
        "{plan:#?}"
    );
    assert_eq!(slice_span(src, item.expr.span()), Some("LOWER(email)"));
    // The predicate reads the column where the query wrote `v`.
    let ScalarExpr::UnaryOp { arg, .. } = predicate else {
        panic!("expected IS NOT NULL, got {predicate:#?}");
    };
    assert!(reads_only(arg, item.output), "{predicate:#?}");
    let at = src.find("WHERE v").expect("a WHERE") + "WHERE ".len();
    assert_eq!(arg.span().start as usize, at);
    assert_eq!(slice_span(src, arg.span()), Some("v"));
    // The key that took the item reads the column.
    let [key] = block_keys(&plan) else {
        panic!("expected one key, got {plan:#?}");
    };
    assert!(reads_only(&key.expr, item.output), "{key:#?}");
    let (plan, bindings) = lower_with_bindings(src);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

#[test]
fn a_bare_alias_in_where_reads_its_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT email AS e, COUNT(*) AS n FROM users WHERE e IS NOT NULL GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    assert!(computed.is_empty(), "{plan:#?}");
    let [key] = block_keys(&plan) else {
        panic!("expected one key, got {plan:#?}");
    };
    let ScalarExpr::Column { column: email, .. } = key.expr else {
        panic!("expected a key over the column, got {key:#?}");
    };
    let ScalarExpr::UnaryOp { arg, .. } = predicate else {
        panic!("expected IS NOT NULL, got {predicate:#?}");
    };
    assert!(reads_only(arg, email), "{predicate:#?}");
    let at = src.find("WHERE e").expect("a WHERE") + "WHERE ".len();
    assert_eq!(arg.span().start as usize, at);
    assert_eq!(slice_span(src, arg.span()), Some("e"));
}

#[test]
fn a_volatile_alias_is_written_out_per_reference() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT RANDOM() AS r, COUNT(*) AS n FROM users WHERE r > 5 AND r < 3 GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    assert!(computed.is_empty(), "{plan:#?}");
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    assert_eq!(calls_to(predicate, "RANDOM", &catalog), 2, "{predicate:#?}");
}

#[test]
fn a_plan_nested_in_the_where_reads_no_select_alias_of_the_block() {
    let _folding = crate::ir::normalize::default_folding();
    // Without a catalog `v` there may be a column of `blocked`; with
    // one, neither table has it, and it is a column of no source.
    let bare = "SELECT LOWER(email) AS v, COUNT(*) AS n FROM users u \
                    WHERE NOT EXISTS (SELECT 1 FROM blocked b WHERE b.e = v) \
                    AND v = 'a' AND v = 'b' GROUP BY 1";
    let listed = "SELECT LOWER(email) AS v, COUNT(*) AS n FROM analytics.public.users u \
                      WHERE NOT EXISTS (SELECT 1 FROM analytics.public.blocked b WHERE b.e = v) \
                      AND v = 'a' AND v = 'b' GROUP BY 1";
    let (bare_plan, bare_bindings) = lower_with_bindings(bare);
    let (listed_plan, _, listed_bindings) =
        lower_with_catalog_tables(listed, &[("USERS", &["ID", "EMAIL"]), ("BLOCKED", &["E"])]);
    for (plan, bindings) in [(bare_plan, bare_bindings), (listed_plan, listed_bindings)] {
        let (computed, predicate) = where_below(&plan);
        let [item] = computed else {
            panic!("expected one computed item, got {plan:#?}");
        };
        let RelPlan::Project { items, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let Some(ProjectItem::Expr(v)) = items.first() else {
            panic!("expected the item `v`, got {items:#?}");
        };
        // The conjuncts outside the nested plan read the column.
        assert_eq!(
            columns_read(predicate),
            vec![item.output, item.output],
            "{predicate:#?}"
        );
        struct Nested<'p>(Vec<(&'p RelPlan, &'p [ColumnId])>);
        impl<'a> ScalarExprVisitor<'a> for Nested<'a> {
            fn visit_scalar_subquery(
                &mut self,
                plan: &'a RelPlan,
                correlates_with: &'a [ColumnId],
            ) {
                self.0.push((plan, correlates_with));
            }
        }
        let mut nested = Nested(Vec::new());
        nested.visit_scalar_expr(predicate);
        let [(subquery, correlates_with)] = nested.0.as_slice() else {
            panic!("expected one nested plan, got {predicate:#?}");
        };
        struct Reads(Vec<ColumnId>);
        impl<'a> RelPlanVisitor<'a> for Reads {
            fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
                if let ScalarExpr::Column { column, .. } | ScalarExpr::OuterRef { column, .. } =
                    expr
                {
                    self.0.push(*column);
                }
                crate::ir::visitor::walk_scalar_expr(self, expr);
            }
        }
        let mut reads = Reads(Vec::new());
        reads.visit_rel_plan(subquery);
        for column in [item.output, v.output] {
            assert!(!reads.0.contains(&column), "{subquery:#?}");
            assert!(!correlates_with.contains(&column), "{plan:#?}");
        }
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
    }
}

#[test]
fn an_alias_of_a_statement_stable_call_is_defined_once() {
    let _folding = crate::ir::normalize::default_folding();
    // One value in a statement: defined, unlike a value per call.
    let src = "SELECT DATEADD(day, -1, CURRENT_DATE) AS cutoff, COUNT(*) AS n FROM users \
                   WHERE created_at > cutoff AND cutoff > '2024-01-01' GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(
        slice_span(src, item.expr.span()),
        Some("DATEADD(day, -1, CURRENT_DATE)")
    );
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    assert_eq!(
        calls_to(predicate, "CURRENT_DATE", &catalog),
        0,
        "{predicate:#?}"
    );
    assert_eq!(
        columns_read(predicate)
            .iter()
            .filter(|column| **column == item.output)
            .count(),
        2,
        "{predicate:#?}"
    );
}

#[test]
fn a_chain_defines_each_link() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(email) AS a, a || 'x' AS b, COUNT(*) AS n FROM users \
                   WHERE b = 'y' GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    let [first, second] = computed else {
        panic!("expected two computed items, got {plan:#?}");
    };
    assert_eq!(slice_span(src, first.expr.span()), Some("LOWER(email)"));
    // The second link reads the first by its column.
    assert_eq!(columns_read(&second.expr), vec![first.output], "{plan:#?}");
    assert_eq!(slice_span(src, second.expr.span()), Some("a || 'x'"));
    assert_eq!(
        columns_read(predicate),
        vec![second.output],
        "{predicate:#?}"
    );
}

#[test]
fn a_literal_alias_is_defined() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT 1 AS one, COUNT(*) AS n FROM users WHERE one = 2 AND one = 3 GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert!(
        matches!(
            &item.expr,
            ScalarExpr::Lit {
                value: Lit::Integer(text),
                ..
            } if text == "1"
        ),
        "{plan:#?}"
    );
    assert_eq!(
        columns_read(predicate),
        vec![item.output, item.output],
        "{predicate:#?}"
    );
}

#[test]
fn a_star_beside_a_where_alias_yields_no_computed_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT *, LOWER(email) AS v FROM users WHERE v IS NOT NULL GROUP BY ALL";
    let plan = lower(src);
    let (computed, _) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    // One key reads the column: `v`'s. The star yields no key, item
    // or position over it.
    let over_it: Vec<&GroupKey> = block_keys(&plan)
        .iter()
        .filter(|key| columns_read(&key.expr).contains(&item.output))
        .collect();
    let [key] = over_it.as_slice() else {
        panic!("expected one key over the column, got {plan:#?}");
    };
    assert!(reads_only(&key.expr, item.output), "{key:#?}");
    let RelPlan::Project { items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let reading: Vec<&ProjectItem> = items
        .iter()
        .filter(|listed| match listed {
            ProjectItem::Expr(e) => columns_read(&e.expr).contains(&item.output),
            ProjectItem::Star(_) => false,
        })
        .collect();
    assert!(reading.is_empty(), "{plan:#?}");
    assert!(!plan.positional_columns().known.contains(&item.output));
}

#[test]
fn a_volatile_link_of_a_chain_is_written_out_over_the_defined_link() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(email) AS a, a || RANDOM() AS b, COUNT(*) AS n FROM users \
                   WHERE a = 'x' AND b > 1 GROUP BY 1";
    let plan = lower(src);
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(slice_span(src, item.expr.span()), Some("LOWER(email)"));
    // `a` is read as the column, in its own conjunct and in the copy
    // of `b`.
    assert_eq!(
        columns_read(predicate),
        vec![item.output, item.output],
        "{predicate:#?}"
    );
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    assert_eq!(calls_to(predicate, "RANDOM", &catalog), 1, "{predicate:#?}");
}

#[test]
fn a_mysql_alias_no_key_takes_is_defined_at_the_filter() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    let src = "SELECT name AS n, LOWER(email) AS v, COUNT(*) FROM users \
                   WHERE v = 'a' GROUP BY name";
    let plan = lower_with_dialect(src, mysql.as_ref());
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(slice_span(src, item.expr.span()), Some("LOWER(email)"));
    assert_eq!(columns_read(predicate), vec![item.output], "{predicate:#?}");
    // The select item reads the column above the grouping.
    let RelPlan::Project { items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let Some(ProjectItem::Expr(v)) = items.get(1) else {
        panic!("expected the item `v`, got {items:#?}");
    };
    assert!(reads_only(&v.expr, item.output), "{items:#?}");
}

#[test]
fn a_key_written_twice_in_grouping_sets_is_one_key_column() {
    let _folding = crate::ir::normalize::default_folding();
    for by in [
        "GROUPING SETS ((LOWER(name)), (LOWER(name), status))",
        "ROLLUP(LOWER(name), LOWER(name))",
        "LOWER(name), ROLLUP(LOWER(name), status)",
    ] {
        let block = GroupedBlock::lowered(&format!(
            "SELECT LOWER(name) AS k, COUNT(*) FROM users GROUP BY {by}"
        ));
        let GroupingSpec::GroupingSets(sets) = &block.grouping else {
            panic!("{by}: expected grouping sets, got {:#?}", block.grouping);
        };
        let computed: Vec<&GroupKey> = sets
            .keys
            .iter()
            .filter(|key| matches!(key.expr, ScalarExpr::FuncCall { .. }))
            .collect();
        let [key] = computed.as_slice() else {
            panic!("{by}: expected one key over LOWER(name), got {sets:#?}");
        };
        assert!(sets.repeats.is_empty(), "{by}: {sets:#?}");
        assert!(reads_only(block.item(0), key.output), "{by}");
    }
    // Every key is grouped in every row of a plain grouping, which
    // is left as written; the read is of the first.
    let block = GroupedBlock::lowered(
        "SELECT LOWER(name) AS k, COUNT(*) FROM users GROUP BY LOWER(name), LOWER(name)",
    );
    let [first, second] = block.keys() else {
        panic!("expected two keys, got {:#?}", block.grouping);
    };
    assert_ne!(first.output, second.output);
    assert!(reads_only(block.item(0), first.output));
}

#[test]
fn an_item_named_after_its_expression_was_keyed_reads_that_key() {
    let _folding = crate::ir::normalize::default_folding();
    // Position 1 names the item whose expression the first set
    // already groups by: one key column, grouped in both sets.
    let block = GroupedBlock::lowered(
        "SELECT LOWER(name) AS k, COUNT(*) FROM users \
             GROUP BY GROUPING SETS ((LOWER(name)), (1, status))",
    );
    let GroupingSpec::GroupingSets(sets) = &block.grouping else {
        panic!("expected grouping sets, got {:#?}", block.grouping);
    };
    let [key, _status] = sets.keys.as_slice() else {
        panic!("expected two keys, got {sets:#?}");
    };
    assert!(reads_only(block.item(0), key.output), "{:#?}", block.items);
    assert!(
        sets.sets.iter().all(|set| set.keys.contains(&0)),
        "{sets:#?}"
    );
    assert!(key.written_again.is_empty(), "{key:#?}");
}

#[test]
fn what_is_not_the_same_expression_is_not_read_as_a_key() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        // A variable read twice.
        "SELECT COALESCE(name, :v) AS k, COUNT(*) FROM users GROUP BY COALESCE(name, :v)",
        // Another literal, another function, another column.
        "SELECT LEFT(name, 2) AS k, COUNT(*) FROM users GROUP BY LEFT(name, 1)",
        "SELECT UPPER(name) AS k, COUNT(*) FROM users GROUP BY LOWER(name)",
        "SELECT LOWER(email) AS k, COUNT(*) FROM users GROUP BY LOWER(name)",
        // Operands the other way round.
        "SELECT a - b AS k, COUNT(*) FROM t GROUP BY b - a",
    ] {
        let plan = lower(src);
        assert!(matches!(plan, RelPlan::Project { .. }), "{src}: {plan:#?}");
        let block = GroupedBlock::of(plan);
        let [key] = block.keys() else {
            panic!("{src}: expected one key, got {:#?}", block.grouping);
        };
        assert!(!columns_read(block.item(0)).contains(&key.output), "{src}");
        assert!(key.written_again.is_empty(), "{src}");
    }
    // Below the grouping, the expression reads the block's input.
    let plan = lower("SELECT COUNT(*) FROM users WHERE LOWER(name) <> 'x' GROUP BY LOWER(name)");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input,
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate, got {input:#?}");
    };
    let RelPlan::Filter { predicate, .. } = input.as_ref() else {
        panic!("expected the WHERE filter, got {input:#?}");
    };
    assert_eq!(columns_read(predicate), columns_read(&keys[0].expr));
}

#[test]
fn what_lowering_does_not_hold_is_never_the_same_expression() {
    let _folding = crate::ir::normalize::default_folding();
    // Each pair differs in something the lowered expression leaves
    // out: (dialect, one expression, the other).
    let pairs = [
        // A field of EXTRACT the dialect names no part.
        (
            "snowflake",
            "EXTRACT(nosuch FROM d)",
            "EXTRACT(other FROM d)",
        ),
        // A type's precision, scale or length.
        (
            "snowflake",
            "CAST(x AS NUMERIC(10,2))",
            "CAST(x AS NUMERIC(12,4))",
        ),
        (
            "mssql",
            "CONVERT(VARCHAR(10), s)",
            "CONVERT(VARCHAR(20), s)",
        ),
        (
            "snowflake",
            "CAST(s AS VARCHAR(3))",
            "CAST(s AS VARCHAR(10))",
        ),
        (
            "snowflake",
            "TRY_CAST(s AS NUMBER(10,2))",
            "TRY_CAST(s AS NUMBER(12,4))",
        ),
        ("postgresql", "x::NUMERIC(10,2)", "x::NUMERIC(12,4)"),
        ("snowflake", "x::NUMBER(10,2)", "x::NUMBER(12,4)"),
        (
            "bigquery",
            "SAFE_CAST(x AS NUMERIC(10,2))",
            "SAFE_CAST(x AS NUMERIC(12,4))",
        ),
        // The collation.
        ("snowflake", "s COLLATE 'de'", "s COLLATE 'en'"),
        // SYMMETRIC.
        (
            "postgresql",
            "x BETWEEN SYMMETRIC 5 AND 1",
            "x BETWEEN 5 AND 1",
        ),
        // FOR alone in SUBSTRING, held as FROM alone is.
        ("postgresql", "SUBSTRING(s FOR 2)", "SUBSTRING(s FROM 2)"),
        // The element type of a typed array.
        ("bigquery", "ARRAY<INT64>[x]", "ARRAY<FLOAT64>[x]"),
        // The currency sign of a money literal.
        ("mssql", "x + $5", "x + 5"),
        // The case of a quoted type name.
        ("snowflake", "x::\"MyType\"", "x::\"MYTYPE\""),
        (
            "snowflake",
            "CAST(x AS \"MyType\")",
            "CAST(x AS \"MYTYPE\")",
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, one, other) in pairs {
        let dialect = crate::dialect::dialect_from_name(name).expect("a known dialect");
        let grouped_block = |sql: &str| {
            let plan = lower_with_dialect(sql, dialect.as_ref());
            assert!(matches!(plan, RelPlan::Project { .. }), "{sql}: {plan:#?}");
            GroupedBlock::of(plan)
        };
        // Neither written above the other's grouping reads its key,
        // and neither is known to be the same as itself.
        for (item, key) in [(one, other), (other, one), (one, one)] {
            let sql = format!("SELECT {item} AS k, COUNT(*) FROM t GROUP BY {key}");
            let block = grouped_block(&sql);
            let read = block
                .keys()
                .iter()
                .any(|key| columns_read(block.item(0)).contains(&key.output));
            if block.keys().len() != 1 || read {
                failures.push(format!("{name}: {sql}"));
            }
        }
        // Written in one grouping by sets, they are two key columns.
        let sql = format!("SELECT COUNT(*) FROM t GROUP BY ROLLUP({one}, {other})");
        let block = grouped_block(&sql);
        if !matches!(&block.grouping, GroupingSpec::Rollup(keys) if keys.len() == 2) {
            failures.push(format!("{name}: {sql}"));
        }
        // An expression that holds one is no more the same than it is.
        let sql = format!(
            "SELECT COALESCE({one}, {one}) AS k, COUNT(*) FROM t \
                 GROUP BY COALESCE({other}, {other})"
        );
        let block = grouped_block(&sql);
        if block.keys().iter().any(|key| !key.written_again.is_empty()) {
            failures.push(format!("{name}: {sql}"));
        }
    }
    assert!(failures.is_empty(), "read as one expression: {failures:#?}");

    // A key written inside such an expression is still read there.
    let block = GroupedBlock::lowered(
        "SELECT EXTRACT(YEAR FROM DATE_TRUNC('month', d)) AS y, COUNT(*) FROM t \
             GROUP BY DATE_TRUNC('month', d)",
    );
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    assert_eq!(columns_read(block.item(0)), vec![key.output]);
}

#[test]
fn adjacent_strings_lower_to_one_string_of_their_joined_value() {
    let mysql = crate::dialect::dialect_from_name("mysql").expect("a known dialect");
    let _folding = crate::ir::normalize::set_normalization_dialect("mysql");
    let plan = lower_with_dialect("SELECT 'a' 'b''c' AS v", mysql.as_ref());
    let item = single_item_expr(&plan);
    let ScalarExpr::Lit {
        value: Lit::Str(text),
        ..
    } = item
    else {
        panic!("a string: {item:#?}");
    };
    assert_eq!(
        super::super::span_extract::decode_string_literal_text(text).as_deref(),
        Some("ab'c")
    );
}

#[test]
fn an_aliased_join_group_is_a_derived_table_over_the_join() {
    let _folding = crate::ir::normalize::default_folding();
    let pg = crate::dialect::dialect_from_name("postgresql").expect("a known dialect");
    let plan = lower_with_dialect(
        "SELECT j.c2 FROM (users u JOIN orders o ON u.id = o.user_id) AS j (c1, c2) \
             JOIN archive a ON a.id = j.c1",
        pg.as_ref(),
    );
    struct Derived(Option<(Option<IdentKey>, Vec<IdentKey>, bool)>);
    impl<'a> RelPlanVisitor<'a> for Derived {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::DerivedTable {
                alias,
                alias_columns,
                input,
                ..
            } = plan
            {
                self.0 = Some((
                    alias.as_ref().map(|a| a.name.clone()),
                    alias_columns.clone(),
                    matches!(
                        input.as_ref(),
                        RelPlan::Project { input, .. } if matches!(input.as_ref(), RelPlan::Join { .. })
                    ),
                ));
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut derived = Derived(None);
    derived.visit_rel_plan(&plan);
    let (alias, columns, over_join) = derived.0.expect("a derived table");
    assert_eq!(
        alias,
        Some(IdentKey::new_as("j", crate::dialect::NameKind::TableAlias))
    );
    assert_eq!(
        columns,
        vec![
            IdentKey::new_as("c1", crate::dialect::NameKind::Column),
            IdentKey::new_as("c2", crate::dialect::NameKind::Column)
        ]
    );
    assert!(over_join, "the body is `SELECT *` over the group's join");
}

#[test]
fn a_tail_after_a_parenthesised_query_sorts_and_limits_the_whole_query() {
    let _folding = crate::ir::normalize::default_folding();
    let pg = crate::dialect::dialect_from_name("postgresql").expect("a known dialect");
    // The query's own LIMIT inside, the tail's ORDER BY and LIMIT above it.
    let plan = lower_with_dialect(
        "(SELECT id FROM a LIMIT 10) ORDER BY 1 LIMIT 5",
        pg.as_ref(),
    );
    let RelPlan::Limit { input, .. } = &plan else {
        panic!("the tail's LIMIT on top: {plan:#?}");
    };
    let RelPlan::Sort { input, .. } = input.as_ref() else {
        panic!("the tail's ORDER BY under it: {input:#?}");
    };
    assert!(
        matches!(input.as_ref(), RelPlan::Limit { .. }),
        "the query's own LIMIT inside: {input:#?}"
    );
}

#[test]
fn a_value_a_keyword_introduces_is_read_and_a_name_is_none() {
    let _folding = crate::ir::normalize::default_folding();
    let pg = crate::dialect::dialect_from_name("postgresql").expect("a known dialect");
    let plan = lower_with_dialect("SELECT OVERLAY(a PLACING b FROM c) FROM t", pg.as_ref());
    assert_eq!(columns_read(single_item_expr(&plan)).len(), 3, "{plan:#?}");

    let mysql = crate::dialect::dialect_from_name("mysql").expect("a known dialect");
    let plan = lower_with_dialect("SELECT CONVERT(a USING utf8mb4) FROM t", mysql.as_ref());
    let item = single_item_expr(&plan);
    assert_eq!(columns_read(item).len(), 1, "{item:#?}");
    let ScalarExpr::FuncCall { non_values, .. } = item else {
        panic!("expected a call, got {item:#?}");
    };
    assert_eq!(
        non_values.as_slice(),
        [NonValueArg {
            position: 1,
            value: NonValue::Name(IdentKey::new_as(
                "utf8mb4",
                crate::dialect::NameKind::Column
            )),
        }]
    );
}

#[test]
fn a_call_is_one_expression_where_its_non_value_arguments_are() {
    let _folding = crate::ir::normalize::default_folding();
    // Each pair differs only in an argument that is no value:
    // (dialect, one expression, the other).
    let pairs = [
        ("mssql", "CONVERT(INT, s)", "CONVERT(BIGINT, s)"),
        (
            "mssql",
            "TRY_CONVERT(DATE, s, 23)",
            "TRY_CONVERT(TIME, s, 23)",
        ),
        ("mysql", "CONVERT(s, SIGNED)", "CONVERT(s, CHAR)"),
        ("redshift", "CONVERT(INTEGER, s)", "CONVERT(BIGINT, s)"),
        ("snowflake", "DATEADD(day, 1, d)", "DATEADD(month, 1, d)"),
        ("snowflake", "DATEADD(week, 1, d)", "DATEADD(quarter, 1, d)"),
        ("snowflake", "DATE_TRUNC(month, d)", "DATE_TRUNC(week, d)"),
        ("mssql", "DATEPART(dw, d)", "DATEPART(wk, d)"),
        (
            "bigquery",
            "DATE_TRUNC(d, WEEK(MONDAY))",
            "DATE_TRUNC(d, WEEK(SUNDAY))",
        ),
        ("bigquery", "NORMALIZE(s, NFC)", "NORMALIZE(s, NFKC)"),
        ("snowflake", "EXTRACT(YEAR FROM d)", "EXTRACT(MONTH FROM d)"),
        (
            "bigquery",
            "EXTRACT(WEEK(MONDAY) FROM d)",
            "EXTRACT(WEEK FROM d)",
        ),
        (
            "postgresql",
            "TRIM(LEADING 'x' FROM s)",
            "TRIM(TRAILING 'x' FROM s)",
        ),
        (
            "postgresql",
            "TRIM(LEADING FROM s)",
            "TRIM(TRAILING FROM s)",
        ),
        (
            "mysql",
            "MATCH(s) AGAINST ('a' IN BOOLEAN MODE)",
            "MATCH(s) AGAINST ('a' IN NATURAL LANGUAGE MODE)",
        ),
        (
            "mysql",
            "CONVERT(s USING utf8mb4)",
            "CONVERT(s USING latin1)",
        ),
        ("mysql", "CONVERT(s, SIGNED INTEGER)", "CONVERT(s, CHAR)"),
        (
            "mssql",
            "TRY_PARSE(s AS DATE USING 'en-US')",
            "TRY_PARSE(s AS TIME USING 'en-US')",
        ),
        (
            "postgresql",
            "XMLELEMENT(NAME a, s)",
            "XMLELEMENT(NAME b, s)",
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, one, other) in pairs {
        let dialect = crate::dialect::dialect_from_name(name).expect("a known dialect");
        for (item, key, reads_the_key) in [(one, one, true), (one, other, false)] {
            let sql = format!("SELECT {item} AS k, COUNT(*) FROM t GROUP BY {key}");
            let block = GroupedBlock::of(lower_with_dialect(&sql, dialect.as_ref()));
            let read = block
                .keys()
                .iter()
                .any(|key| columns_read(block.item(0)).contains(&key.output));
            if block.keys().len() != 1 || read != reads_the_key {
                failures.push(format!("{name}: {sql}"));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_regexp_match_is_an_rlike_match() {
    use crate::ir::scalar::LikeKind;
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::dialect_from_name("mysql").expect("a known dialect");
    for (sql, negated) in [
        ("SELECT s REGEXP 'a' AS m FROM t", false),
        ("SELECT s NOT REGEXP 'a' AS m FROM t", true),
    ] {
        let RelPlan::Project { items, .. } = lower_with_dialect(sql, mysql.as_ref()) else {
            panic!("expected Project: {sql}");
        };
        let [ProjectItem::Expr(item)] = items.as_slice() else {
            panic!("expected one item: {sql}");
        };
        let ScalarExpr::Like {
            kind, negated: n, ..
        } = &item.expr
        else {
            panic!("expected a pattern match: {:#?}", item.expr);
        };
        assert_eq!((*kind, *n), (LikeKind::RLike, negated), "{sql}");
    }
    // One expression with RLIKE, another than LIKE.
    let mut failures: Vec<String> = Vec::new();
    for (one, other, same) in [
        ("s REGEXP 'a'", "s RLIKE 'a'", true),
        ("s NOT REGEXP 'a'", "s NOT RLIKE 'a'", true),
        ("s REGEXP 'a'", "s LIKE 'a'", false),
        ("s NOT REGEXP 'a'", "s NOT LIKE 'a'", false),
    ] {
        for (key, reads_the_key) in [(one, true), (other, same)] {
            let sql = format!("SELECT {one} AS k, COUNT(*) FROM t GROUP BY {key}");
            let block = GroupedBlock::of(lower_with_dialect(&sql, mysql.as_ref()));
            let read = block
                .keys()
                .iter()
                .any(|key| columns_read(block.item(0)).contains(&key.output));
            if block.keys().len() != 1 || read != reads_the_key {
                failures.push(sql);
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_bare_name_is_a_call_only_of_a_function_that_holds_the_current_time() {
    let _folding = crate::ir::normalize::default_folding();
    let sql = "SELECT month AS m, year AS y, current_date AS c, sysdate AS s FROM t";
    let RelPlan::Project { items, .. } = lower(sql) else {
        panic!("expected Project: {sql}");
    };
    let kinds: Vec<&str> = items
        .iter()
        .map(|item| match item {
            ProjectItem::Expr(item) => match &item.expr {
                ScalarExpr::Column { .. } => "column",
                ScalarExpr::FuncCall { .. } => "call",
                other => panic!("unexpected {other:#?}"),
            },
            ProjectItem::Star(star) => panic!("unexpected {star:#?}"),
        })
        .collect();
    assert_eq!(kinds, ["column", "column", "call", "call"], "{sql}");
}

/// How a dialect reads a bare word that is also a function's name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BareReading {
    Always,
    UnlessColumn,
}

/// What each dialect documents as a function written with no
/// parentheses; any other word is a column when bare.
fn documented_bare_values() -> Vec<(&'static str, BareReading, &'static [&'static str])> {
    use BareReading::{Always, UnlessColumn};
    vec![
        (
            "snowflake",
            Always,
            &[
                "current_date",
                "current_time",
                "current_timestamp",
                "localtime",
                "localtimestamp",
                "current_user",
            ],
        ),
        (
            "mssql",
            Always,
            &[
                "current_timestamp",
                "current_date",
                "current_user",
                "session_user",
                "system_user",
                "user",
                "current_time",
            ],
        ),
        (
            "postgresql",
            Always,
            &[
                "current_date",
                "current_time",
                "current_timestamp",
                "localtime",
                "localtimestamp",
                "current_user",
                "session_user",
                "user",
                "current_role",
                "current_catalog",
                "current_schema",
                "system_user",
            ],
        ),
        (
            "mysql",
            Always,
            &[
                "current_date",
                "current_time",
                "current_timestamp",
                "localtime",
                "localtimestamp",
                "utc_date",
                "utc_time",
                "utc_timestamp",
                "current_user",
            ],
        ),
        (
            "redshift",
            Always,
            &[
                "sysdate",
                "current_date",
                "current_user",
                "user",
                "current_user_id",
                "session_user",
                "current_time",
                "current_timestamp",
                "localtime",
                "localtimestamp",
            ],
        ),
        (
            "bigquery",
            UnlessColumn,
            &[
                "current_date",
                "current_datetime",
                "current_time",
                "current_timestamp",
            ],
        ),
        (
            "databricks",
            UnlessColumn,
            &[
                "current_date",
                "current_timestamp",
                "current_user",
                "session_user",
                "user",
            ],
        ),
    ]
}

/// The kind of the one projected expression of `sql` under `dialect`,
/// lowered with the dialect's function catalog.
fn projected_kind(sql: &str, dialect: &dyn Dialect) -> &'static str {
    let (plan, _) = lower_with_functions_of(sql, dialect);
    let RelPlan::Project { items, .. } = plan else {
        return "not a projection";
    };
    match items.first() {
        Some(ProjectItem::Expr(item)) => {
            if matches!(item.expr, ScalarExpr::Column { .. }) {
                "column"
            } else if matches!(item.expr, ScalarExpr::FuncCall { .. }) {
                "call"
            } else {
                "other"
            }
        }
        Some(ProjectItem::Star(_)) | None => "not an expression",
    }
}

#[test]
fn a_bare_word_is_the_function_the_dialect_documents_and_otherwise_a_column() {
    let words: BTreeSet<&str> = documented_bare_values()
        .iter()
        .flat_map(|(_, _, words)| words.iter().copied())
        .chain([
            "year",
            "month",
            "day",
            "hour",
            "minute",
            "second",
            "now",
            "getdate",
            "sysdate",
            "localtime",
            "current_time",
            "current_role",
            "current_schema",
            "current_catalog",
            "user",
            "session_user",
            "system_user",
            "utc_date",
        ])
        .collect();
    let mut failures = Vec::new();
    for (name, quote_open, quote_close, upper) in [
        ("snowflake", '"', '"', true),
        ("mssql", '[', ']', true),
        ("postgresql", '"', '"', false),
        ("mysql", '`', '`', true),
        ("redshift", '"', '"', false),
        ("bigquery", '`', '`', true),
        ("databricks", '`', '`', false),
    ] {
        let dialect = crate::dialect::dialect_from_name(name).expect("a known dialect");
        let documented = documented_bare_values()
            .into_iter()
            .find(|(dialect, _, _)| *dialect == name)
            .expect("a row per dialect");
        for word in &words {
            let reading = documented.2.contains(word).then_some(documented.1);
            let folded = match upper {
                true => word.to_uppercase(),
                false => word.to_lowercase(),
            };
            let quoted = format!("{quote_open}{folded}{quote_close}");
            let cases = [
                (
                    format!("SELECT {word} AS x FROM t"),
                    reading.map_or("column", |_| "call"),
                ),
                (
                    format!("SELECT {word} AS x FROM (SELECT 1 AS {quoted}) s"),
                    match reading {
                        Some(BareReading::Always) => "call",
                        Some(BareReading::UnlessColumn) | None => "column",
                    },
                ),
                (format!("SELECT {quoted} AS x FROM t"), "column"),
                (format!("SELECT {word}() AS x FROM t"), "call"),
            ];
            for (sql, expected) in cases {
                let got = projected_kind(&sql, dialect.as_ref());
                if got != expected {
                    failures.push(format!("{name}: {sql}: {got}, expected {expected}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_lambda_parameter_named_like_a_function_is_the_parameter() {
    let databricks = crate::dialect::databricks();
    let sql = "SELECT transform(arr, current_date -> current_date + 1) AS f FROM u";
    let (plan, _) = lower_with_functions_of(sql, databricks.as_ref());
    let RelPlan::Project { items, .. } = plan else {
        panic!("expected Project: {sql}");
    };
    let ProjectItem::Expr(item) = &items[0] else {
        panic!("expected an expression item: {sql}");
    };
    // The array and the parameter, which the body reads.
    assert_eq!(columns_read(&item.expr).len(), 2, "{sql}: {:#?}", item.expr);
}

#[test]
fn a_declared_variable_named_like_a_function_is_the_variable() {
    let snowflake = crate::dialect::snowflake();
    let _folding = crate::ir::normalize::set_normalization_dialect(snowflake.name());
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Snowflake);
    let session = SessionContext::default();
    let name = IdentKey::new_as("current_user", crate::dialect::NameKind::Column);
    let declared = DeclaredNames::new(
        BTreeMap::from([(
            name,
            DeclaredName {
                scope: VariableScope::Batch(0),
                of_function: false,
            },
        )]),
        VariableScope::Batch(0),
        SessionVariables::SetAndDollar,
    );
    let mut kinds = Vec::new();
    for sql in [
        "SELECT current_user AS x FROM t",
        "SELECT current_date AS x FROM t",
    ] {
        let stmt = parse_one_with_dialect(sql, snowflake.as_ref());
        let (plan, ..) = lower_query_with_declared_names(
            &stmt,
            sql,
            StrictMode::Permissive,
            &catalog,
            &session,
            None,
            None,
            AroundStatement {
                declared: &declared,
                meaning: SyntaxMeaning::NOT_STATED,
                relations: RelationsAt::none(),
                holes: crate::template::TemplateHoles::default(),
            },
        )
        .expect("lower");
        let RelPlan::Project { items, .. } = plan else {
            panic!("expected Project: {sql}");
        };
        let ProjectItem::Expr(item) = &items[0] else {
            panic!("expected an expression item: {sql}");
        };
        kinds.push(match &item.expr {
            ScalarExpr::Lit {
                value: Lit::Variable { .. },
                ..
            } => "variable",
            ScalarExpr::FuncCall { .. } => "call",
            ScalarExpr::Column { .. } => "column",
            other => panic!("unexpected {other:#?}"),
        });
    }
    assert_eq!(kinds, ["variable", "call"]);
}

#[test]
fn a_bare_word_in_a_snowflake_scripting_value_is_never_the_function() {
    let snowflake = crate::dialect::snowflake();
    let _folding = crate::ir::normalize::set_normalization_dialect(snowflake.name());
    let session = SessionContext::default();
    let declared = DeclaredNames::new(
        BTreeMap::new(),
        VariableScope::Batch(0),
        SessionVariables::SetAndDollar,
    );
    let mut kinds = Vec::new();
    for (catalog_dialect, sql) in [
        (
            CatalogDialect::Snowflake,
            "BEGIN LET a := current_date; END;",
        ),
        (
            CatalogDialect::Snowflake,
            "BEGIN LET a := current_date(); END;",
        ),
        (
            CatalogDialect::PostgreSql,
            "BEGIN LET a := current_date; END;",
        ),
    ] {
        let catalog = FunctionCatalog::for_dialect(catalog_dialect);
        let AstStmt::Block(block) = parse_one_with_dialect(sql, snowflake.as_ref()) else {
            panic!("expected a block: {sql}");
        };
        let Some(AstStmt::Let { expr, .. }) = block.body.first() else {
            panic!("expected LET: {sql}");
        };
        let (lowered, _) = lower_values_outside_query(
            &[expr.as_ref()],
            sql,
            &catalog,
            &session,
            AroundStatement {
                declared: &declared,
                meaning: SyntaxMeaning::NOT_STATED,
                relations: RelationsAt::none(),
                holes: crate::template::TemplateHoles::default(),
            },
        );
        kinds.push(match lowered.first() {
            Some(Some(ScalarExpr::FuncCall { .. })) => "call",
            Some(Some(ScalarExpr::Column { .. })) => "column",
            other => panic!("unexpected {other:#?}: {sql}"),
        });
    }
    assert_eq!(kinds, ["column", "call", "call"]);
}

#[test]
fn a_date_part_argument_is_carried_typed_and_reads_no_column() {
    use crate::ast::DatePart;
    let _folding = crate::ir::normalize::default_folding();
    for (name, call, part) in [
        ("snowflake", "DATEADD(day, 1, d)", DatePart::Day),
        ("snowflake", "DATEADD(week, 1, d)", DatePart::Week),
        ("mssql", "DATEADD(m, 1, d)", DatePart::Month),
        ("redshift", "DATEADD(m, 1, d)", DatePart::Minute),
    ] {
        let dialect = crate::dialect::dialect_from_name(name).expect("a known dialect");
        let sql = format!("SELECT {call} AS x FROM t");
        let RelPlan::Project { items, .. } = lower_with_dialect(&sql, dialect.as_ref()) else {
            panic!("expected Project: {sql}");
        };
        let ProjectItem::Expr(item) = &items[0] else {
            panic!("expected an expression item: {sql}");
        };
        let ScalarExpr::FuncCall {
            args, non_values, ..
        } = &item.expr
        else {
            panic!("expected a call: {sql}: {:#?}", item.expr);
        };
        assert_eq!(
            non_values,
            &vec![NonValueArg {
                position: 0,
                value: NonValue::Unit(part),
            }],
            "{sql}"
        );
        // The value and the date, and no call or column for the part.
        assert_eq!(args.len(), 2, "{sql}: {args:#?}");
        assert!(
            matches!(&args[0], ScalarExpr::Lit { .. }),
            "{sql}: {args:#?}"
        );
        assert_eq!(columns_read(&item.expr).len(), 1, "{sql}");
    }
}

#[test]
fn a_key_holding_a_nested_plan_written_twice_is_two_plans() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
                   COUNT(*) FROM users u \
                   GROUP BY (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id)";
    let (plan, bindings) = lower_with_bindings(src);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
    let block = GroupedBlock::of(plan);
    let [key] = block.keys() else {
        panic!("expected one key, got {:#?}", block.grouping);
    };
    assert!(matches!(key.expr, ScalarExpr::ScalarSubquery { .. }));
    assert!(
        matches!(block.item(0), ScalarExpr::ScalarSubquery { .. }),
        "{:#?}",
        block.items
    );
    assert!(key.written_again.is_empty());
}

#[test]
fn group_by_alias_resolves_against_projection() {
    let _folding = crate::ir::normalize::default_folding();
    // `c_alias` is a projection alias, not a column of `t`. The
    // alias must resolve to the projection item's expression.
    let plan = lower("SELECT a AS c_alias, COUNT(*) FROM t GROUP BY c_alias");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate { grouping, .. } => {
            let keys = match grouping {
                GroupingSpec::Standard(k) => k,
                other => panic!("expected Standard, got {:?}", other),
            };
            assert_eq!(keys.len(), 1);
            // The alias resolved to the projection's `a` column
            // reference.
            assert!(matches!(keys[0].expr, ScalarExpr::Column { .. }));
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn group_by_all_resolves_non_aggregate_projection_items() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a, b, COUNT(*) FROM t GROUP BY ALL");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate { grouping, .. } => {
            let keys = match grouping {
                GroupingSpec::All { keys: k, .. } => k,
                other => panic!("expected All, got {:?}", other),
            };
            // `a` and `b` are non-aggregate; `COUNT(*)` is
            // aggregate-shaped and must be skipped.
            assert_eq!(keys.len(), 2);
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn group_by_all_skips_a_window_call_over_an_aggregate() {
    let _folding = crate::ir::normalize::default_folding();
    // `LAG(COUNT(*)) OVER …` uses an aggregate: `a` is the only key.
    for (sql, expected) in [
        (
            "SELECT a, LAG(COUNT(*)) OVER (PARTITION BY a ORDER BY a) AS prev FROM t GROUP BY ALL",
            1,
        ),
        (
            "SELECT a, SUM(SUM(x)) OVER (ORDER BY a ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t GROUP BY ALL",
            1,
        ),
    ] {
        let keys = match unwrap_project_agg(lower(sql)) {
            RelPlan::Window { input, .. } => match *input {
                RelPlan::Aggregate {
                    grouping: GroupingSpec::All { keys, .. },
                    ..
                } => keys,
                other => panic!("expected an Aggregate grouped by all, got {other:#?}"),
            },
            other => panic!("expected a Window, got {other:#?}"),
        };
        assert_eq!(keys.len(), expected, "{sql}: {keys:#?}");
    }
}

/// The keys of the `GROUP BY ALL` under the projection `plan`, and
/// whether the clause says they are all of its keys.
fn all_keys(plan: RelPlan) -> (Vec<GroupKey>, bool) {
    match unwrap_project_agg(plan) {
        RelPlan::Aggregate {
            grouping: GroupingSpec::All { keys, complete },
            ..
        } => (keys, complete),
        other => panic!("expected an Aggregate grouped by all, got {other:#?}"),
    }
}

#[test]
fn group_by_all_over_a_dropped_star_is_incomplete() {
    let _folding = crate::ir::normalize::default_folding();
    // The star's columns are keys, and no item lists them.
    let (keys, complete) = all_keys(lower(
        "SELECT u.*, name AS nm, COUNT(*) AS n FROM users u GROUP BY ALL",
    ));
    assert_eq!(keys.len(), 1, "{keys:#?}");
    assert!(!complete);
    let (keys, complete) = all_keys(lower("SELECT name, COUNT(*) FROM users GROUP BY ALL"));
    assert_eq!(keys.len(), 1, "{keys:#?}");
    assert!(complete);
    // A star whose columns are all items leaves no key out.
    let (keys, complete) = all_keys(lower(
        "SELECT d.*, COUNT(*) AS n FROM (SELECT id, name FROM users) d GROUP BY ALL",
    ));
    assert_eq!(keys.len(), 2, "{keys:#?}");
    assert!(complete);
    let (plan, _, _) = lower_with_catalog_tables(
        "SELECT u.*, COUNT(*) AS n FROM analytics.public.users u GROUP BY ALL",
        &[("USERS", &["ID", "NAME"])],
    );
    let (keys, complete) = all_keys(plan);
    assert_eq!(keys.len(), 2, "{keys:#?}");
    assert!(complete);
}

/// Nested plans reachable from `plan`, each counted once per place it
/// is held.
fn nested_plan_count(plan: &RelPlan) -> usize {
    use crate::ir::visitor::RelPlanVisitor;
    struct Count(usize);
    impl<'a> RelPlanVisitor<'a> for Count {
        fn visit_subquery(&mut self, plan: &'a RelPlan, _correlates_with: &'a [ColumnId]) {
            self.0 += 1;
            self.visit_rel_plan(plan);
        }
    }
    let mut count = Count(0);
    count.visit_rel_plan(plan);
    count.0
}

/// `GROUP BY <by>` names the subquery item `m`: the key holds the
/// subquery, and the item reads the key's output under an id of its own.
fn assert_the_item_reads_its_key(by: &str) {
    let src = format!(
        "SELECT (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
             COUNT(*) AS n FROM users u GROUP BY {by}"
    );
    let plan = lower(&src);
    assert_eq!(nested_plan_count(&plan), 1, "{plan:#?}");
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate { grouping, .. } = input.as_ref() else {
        panic!("expected Aggregate, got {input:#?}");
    };
    let (GroupingSpec::Standard(keys) | GroupingSpec::All { keys, .. }) = grouping else {
        panic!("expected one list of keys, got {grouping:#?}");
    };
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    let ProjectItem::Expr(item) = &items[0] else {
        panic!("expected an expression item, got {:#?}", items[0]);
    };
    assert!(
        matches!(item.expr, ScalarExpr::Column { column, .. } if column == key.output),
        "the item does not read the key's output: {plan:#?}"
    );
    assert_ne!(item.output, key.output, "{plan:#?}");
}

#[test]
fn a_group_by_ordinal_item_reads_its_key() {
    let _folding = crate::ir::normalize::default_folding();
    assert_the_item_reads_its_key("1");
}

#[test]
fn a_group_by_alias_item_reads_its_key() {
    let _folding = crate::ir::normalize::default_folding();
    assert_the_item_reads_its_key("m");
}

#[test]
fn a_group_by_all_item_reads_its_key() {
    let _folding = crate::ir::normalize::default_folding();
    assert_the_item_reads_its_key("ALL");
}

#[test]
fn an_alias_of_a_repeated_key_item_shares_its_key() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::plan_identity::{check_plan_identity, IdentityCheck};
    for by in ["ALL", "1, 2", "2, 1", "2"] {
        let src = format!(
            "SELECT (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
                 m AS m2, COUNT(*) AS n FROM users u GROUP BY {by}"
        );
        let (plan, bindings) = lower_with_bindings(&src);
        let copies = check_plan_identity(&plan, &bindings)
            .into_iter()
            .filter(|v| v.check == IdentityCheck::NoCopies)
            .count();
        assert_eq!(copies, 0, "GROUP BY {by}: {plan:#?}");
        assert_eq!(nested_plan_count(&plan), 1, "GROUP BY {by}: {plan:#?}");
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Aggregate { grouping, .. } = input.as_ref() else {
            panic!("expected Aggregate, got {input:#?}");
        };
        let (GroupingSpec::Standard(keys) | GroupingSpec::All { keys, .. }) = grouping else {
            panic!("expected one list of keys, got {grouping:#?}");
        };
        let [key] = keys.as_slice() else {
            panic!("GROUP BY {by}: expected one key, got {keys:#?}");
        };
        assert!(
            matches!(key.expr, ScalarExpr::ScalarSubquery { .. }),
            "GROUP BY {by}: the key does not hold the subquery: {key:#?}"
        );
        let (ProjectItem::Expr(m), ProjectItem::Expr(m2)) = (&items[0], &items[1]) else {
            panic!("expected two expression items, got {items:#?}");
        };
        for item in [m, m2] {
            assert!(
                matches!(item.expr, ScalarExpr::Column { column, .. } if column == key.output),
                "GROUP BY {by}: an item does not read the key: {plan:#?}"
            );
        }
        assert_ne!(m.output, m2.output, "GROUP BY {by}");
    }
}

/// Nested plans held twice in `src`, and the nested plans it holds.
fn copies_and_nested_plans(src: &str) -> (usize, usize) {
    use crate::ir::plan_identity::{check_plan_identity, IdentityCheck};
    let (plan, bindings) = lower_with_bindings(src);
    let copies = check_plan_identity(&plan, &bindings)
        .into_iter()
        .filter(|v| v.check == IdentityCheck::NoCopies)
        .count();
    (copies, nested_plan_count(&plan))
}

#[test]
fn a_subquery_item_in_two_grouping_sets_exists_once() {
    let _folding = crate::ir::normalize::default_folding();
    for by in [
        "GROUPING SETS ((1), (1, 2))",
        "1, ROLLUP(2)",
        "ROLLUP(1), CUBE(1, 2)",
        "ROLLUP(1, 1)",
        "CUBE(m, 1)",
        "1, 1",
    ] {
        let src = format!(
            "SELECT (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
                 status, COUNT(*) FROM users u GROUP BY {by}"
        );
        assert_eq!(copies_and_nested_plans(&src), (0, 1), "GROUP BY {by}");
    }
}

#[test]
fn an_alias_grouped_beside_its_item_holds_no_second_expression() {
    let _folding = crate::ir::normalize::default_folding();
    for by in [
        "ROLLUP(1, 2)",
        "ROLLUP(2, 1)",
        "CUBE(m, m2)",
        "1, ROLLUP(2)",
    ] {
        let src = format!(
            "SELECT (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
                 m AS m2, COUNT(*) AS n FROM users u GROUP BY {by}"
        );
        assert_eq!(copies_and_nested_plans(&src), (0, 1), "GROUP BY {by}");
    }
}

/// The grouping by sets, the output columns and the select items of
/// `src`, a `Project` over an `Aggregate`.
fn grouped_by_sets(src: &str) -> (GroupingSets, Vec<ColumnId>, Vec<ProjectItem>) {
    let plan = lower(src);
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::GroupingSets(sets),
        output_columns,
        ..
    } = *input
    else {
        panic!("expected Aggregate grouped by sets, got {input:#?}");
    };
    (sets, output_columns, items)
}

/// A grouping set of `keys` and `repeats`.
fn set_of(keys: &[usize], repeats: &[usize]) -> GroupingSet {
    GroupingSet {
        keys: keys.to_vec(),
        repeats: repeats.to_vec(),
    }
}

/// The column the expression item at `position` reads.
fn item_read(items: &[ProjectItem], position: usize) -> ColumnId {
    match &items[position] {
        ProjectItem::Expr(ProjectExpr {
            expr: ScalarExpr::Column { column, .. },
            ..
        }) => *column,
        other => panic!("expected an item that reads a column, got {other:#?}"),
    }
}

#[test]
fn grouping_sets_hold_each_key_once_and_name_it_by_index() {
    let _folding = crate::ir::normalize::default_folding();
    let (sets, outputs, items) = grouped_by_sets(
        "SELECT (SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
             status, COUNT(*) FROM users u GROUP BY GROUPING SETS ((1), (1, 2), ())",
    );
    assert_eq!(sets.keys.len(), 2, "{sets:#?}");
    assert!(sets.repeats.is_empty(), "{sets:#?}");
    assert_eq!(
        sets.sets,
        vec![set_of(&[0], &[]), set_of(&[0, 1], &[]), set_of(&[], &[])]
    );
    assert!(matches!(
        sets.keys[0].expr,
        ScalarExpr::ScalarSubquery { .. }
    ));
    assert_eq!(item_read(&items, 0), sets.keys[0].output);
    assert_eq!(item_read(&items, 1), sets.keys[1].output);
    assert_eq!(outputs[..2], [sets.keys[0].output, sets.keys[1].output]);
    // A column or an expression written in several sets, likewise.
    let (sets, _, _) = grouped_by_sets(
        "SELECT a, b, SUM(c) FROM t GROUP BY GROUPING SETS ((a), (a, b), (b, a, a))",
    );
    assert_eq!(sets.keys.len(), 2, "{sets:#?}");
    assert_eq!(
        sets.sets,
        vec![
            set_of(&[0], &[]),
            set_of(&[0, 1], &[]),
            set_of(&[1, 0], &[])
        ]
    );
}

#[test]
fn a_grouping_element_list_lowers_each_item_once() {
    let _folding = crate::ir::normalize::default_folding();
    let (sets, _, _) =
        grouped_by_sets("SELECT a + 1, b, c, SUM(d) FROM t GROUP BY a + 1, ROLLUP(b, c)");
    assert_eq!(sets.keys.len(), 3, "{sets:#?}");
    assert_eq!(
        sets.sets,
        vec![
            set_of(&[0, 1, 2], &[]),
            set_of(&[0, 1], &[]),
            set_of(&[0], &[])
        ]
    );
    let (sets, _, _) = grouped_by_sets(
        "SELECT a, b, c, SUM(d) FROM t GROUP BY CUBE(a, b), GROUPING SETS ((c), ())",
    );
    assert_eq!(sets.keys.len(), 3, "{sets:#?}");
    assert_eq!(
        sets.sets,
        vec![
            set_of(&[2], &[]),
            set_of(&[], &[]),
            set_of(&[0, 2], &[]),
            set_of(&[0], &[]),
            set_of(&[1, 2], &[]),
            set_of(&[1], &[]),
            set_of(&[0, 1, 2], &[]),
            set_of(&[0, 1], &[]),
        ]
    );
}

#[test]
fn an_alias_grouped_beside_its_item_is_a_key_column_over_the_items_key() {
    let _folding = crate::ir::normalize::default_folding();
    const ITEMS: &str = "(SELECT MAX(o.amount) FROM orders o WHERE o.user_id = u.id) AS m, \
                             m AS m2, COUNT(*) AS n";
    // The item named first has the key's output; the other repeats it.
    for (by, first, second) in [("ROLLUP(1, 2)", 0, 1), ("ROLLUP(m2, m)", 1, 0)] {
        let (sets, outputs, items) =
            grouped_by_sets(&format!("SELECT {ITEMS} FROM users u GROUP BY {by}"));
        let ([key], [repeat]) = (sets.keys.as_slice(), sets.repeats.as_slice()) else {
            panic!("GROUP BY {by}: expected one key and one repeat, got {sets:#?}");
        };
        assert!(
            matches!(key.expr, ScalarExpr::ScalarSubquery { .. }),
            "GROUP BY {by}: {key:#?}"
        );
        assert_eq!(repeat.key, 0, "GROUP BY {by}");
        assert_ne!(repeat.output, key.output, "GROUP BY {by}");
        assert_eq!(item_read(&items, first), key.output, "GROUP BY {by}");
        assert_eq!(item_read(&items, second), repeat.output, "GROUP BY {by}");
        assert_eq!(
            sets.sets,
            vec![set_of(&[0], &[0]), set_of(&[0], &[]), set_of(&[], &[])],
            "GROUP BY {by}"
        );
        assert_eq!(outputs[..2], [key.output, repeat.output], "GROUP BY {by}");
    }
    // Naming the alias alone makes no repeat: both items read the key.
    let plan = lower(&format!("SELECT {ITEMS} FROM users u GROUP BY ROLLUP(m2)"));
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::Rollup(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected a ROLLUP, got {input:#?}");
    };
    assert_eq!(keys.len(), 1, "{plan:#?}");
    assert_eq!(item_read(items, 0), keys[0].output);
    assert_eq!(item_read(items, 1), keys[0].output);
}

#[test]
fn a_grouping_past_the_set_cap_keeps_which_keys_every_set_has() {
    let _folding = crate::ir::normalize::default_folding();
    // 4,097 sets: `status` is in each, `name` and `email` are not.
    let grouped = |sets: usize| {
        let written = "(name), ".repeat(sets - 1) + "(email)";
        grouped_by_sets(&format!(
            "SELECT status, name, email, COUNT(*) FROM users \
                 GROUP BY status, GROUPING SETS ({written})"
        ))
    };
    let (sets, outputs, items) = grouped(4_097);
    assert_eq!(sets.keys.len(), 3, "{:#?}", sets.keys);
    assert_eq!(sets.sets, vec![set_of(&[0, 1, 2], &[]), set_of(&[0], &[])]);
    let reads: Vec<ColumnId> = (0..3).map(|position| item_read(&items, position)).collect();
    assert_eq!(outputs[..3], reads[..]);
    // At the cap the sets are written out.
    let (sets, _, _) = grouped(4_096);
    assert_eq!(sets.keys.len(), 3);
    assert_eq!(sets.sets.len(), 4_096);
    assert_eq!(sets.sets[0], set_of(&[0, 1], &[]));
    assert_eq!(sets.sets[4_095], set_of(&[0, 2], &[]));
    // A CUBE too wide to write out.
    let columns: Vec<String> = (1..=13).map(|i| format!("c{i}")).collect();
    let (sets, _, _) = grouped_by_sets(&format!(
        "SELECT status, {0}, COUNT(*) FROM t GROUP BY status, CUBE({0})",
        columns.join(", ")
    ));
    assert_eq!(sets.keys.len(), 14);
    assert_eq!(
        sets.sets,
        vec![set_of(&(0..14).collect::<Vec<_>>(), &[]), set_of(&[0], &[])]
    );
}

/// `SELECT c1 AS m, m AS m2, c2, …, c<columns> … GROUP BY ROLLUP(1, 2,
/// c2, …)`: a lone `ROLLUP` written out as its sets, of `columns + 1`
/// key columns.
fn rollup_beside_an_alias(columns: usize) -> GroupingSets {
    let rest: Vec<String> = (2..=columns).map(|i| format!("c{i}")).collect();
    let rest = rest.join(", ");
    grouped_by_sets(&format!(
        "SELECT c1 AS m, m AS m2, {rest}, COUNT(*) FROM t GROUP BY ROLLUP(1, 2, {rest})"
    ))
    .0
}

#[test]
fn a_wide_rollup_written_out_as_sets_lowers() {
    let _folding = crate::ir::normalize::default_folding();
    let sets = rollup_beside_an_alias(3_000);
    assert_eq!((sets.keys.len(), sets.repeats.len()), (3_000, 1));
    // One set per prefix of the 3,001 key columns, longest first.
    assert_eq!(sets.sets.len(), 3_002);
    let whole: Vec<usize> = (0..3_000).collect();
    assert_eq!(sets.sets[0], set_of(&whole, &[0]));
    assert_eq!(sets.sets[1], set_of(&whole[..2_999], &[0]));
    assert_eq!(sets.sets[2_999], set_of(&[0], &[0]));
    assert_eq!(sets.sets[3_000], set_of(&[0], &[]));
    assert_eq!(sets.sets[3_001], set_of(&[], &[]));
}

#[test]
fn a_rollup_too_wide_to_write_out_keeps_every_key_and_the_empty_set() {
    let _folding = crate::ir::normalize::default_folding();
    let sets = rollup_beside_an_alias(4_095);
    assert_eq!((sets.keys.len(), sets.repeats.len()), (4_095, 1));
    let whole: Vec<usize> = (0..4_095).collect();
    assert_eq!(sets.sets, vec![set_of(&whole, &[0]), set_of(&[], &[])]);
}

/// Lower `src` (grouped by `ALL`) and return its select items, its keys
/// and its aggregate calls.
fn grouped_by_all(src: &str) -> (Vec<ProjectItem>, Vec<GroupKey>, Vec<AggregateCall>) {
    let plan = lower(src);
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::All { keys, .. },
        aggregates,
        ..
    } = *input
    else {
        panic!("expected Aggregate grouped by all, got {input:#?}");
    };
    (items, keys, aggregates)
}

#[test]
fn an_alias_of_an_aggregate_is_no_key_under_group_by_all() {
    let _folding = crate::ir::normalize::default_folding();
    let (items, keys, aggregates) =
        grouped_by_all("SELECT a, SUM(x) AS s, s AS s2 FROM t GROUP BY ALL");
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert!(matches!(key.expr, ScalarExpr::Column { .. }), "{key:#?}");
    let (ProjectItem::Expr(s), ProjectItem::Expr(s2)) = (&items[1], &items[2]) else {
        panic!("expected expression items, got {items:#?}");
    };
    let sum = aggregates[0].output;
    assert!(
        matches!(s.expr, ScalarExpr::Column { column, .. } if column == sum),
        "`s` does not read the aggregate: {items:#?}"
    );
    assert!(
        matches!(s2.expr, ScalarExpr::Column { column, .. } if column == s.output),
        "`s2` does not read `s`: {items:#?}"
    );
}

#[test]
fn an_expression_over_an_aggregate_alias_is_no_key_under_group_by_all() {
    let _folding = crate::ir::normalize::default_folding();
    let (items, keys, _) =
        grouped_by_all("SELECT a, SUM(x) AS total, total / 2 AS half FROM t GROUP BY ALL");
    assert_eq!(keys.len(), 1, "{keys:#?}");
    let (ProjectItem::Expr(total), ProjectItem::Expr(half)) = (&items[1], &items[2]) else {
        panic!("expected expression items, got {items:#?}");
    };
    let ScalarExpr::BinOp { left, .. } = &half.expr else {
        panic!("expected `total / 2`, got {:#?}", half.expr);
    };
    assert!(
        matches!(left.as_ref(), ScalarExpr::Column { column, .. } if *column == total.output),
        "`half` does not read `total`: {items:#?}"
    );
}

#[test]
fn a_read_of_a_repeated_item_in_its_block_reads_the_key() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "SELECT LOWER(a) AS e, e || 'x' AS f, RANK() OVER (PARTITION BY e) AS r \
             FROM t GROUP BY 1",
    );
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Window { input, windows, .. } = input.as_ref() else {
        panic!("expected Window, got {input:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate with one key list, got {input:#?}");
    };
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert!(
        matches!(key.expr, ScalarExpr::FuncCall { .. }),
        "the key does not hold LOWER(a): {plan:#?}"
    );
    let reads_key =
        |e: &ScalarExpr| matches!(e, ScalarExpr::Column { column, .. } if *column == key.output);
    let ProjectItem::Expr(f) = &items[1] else {
        panic!("expected an expression item, got {:#?}", items[1]);
    };
    let ScalarExpr::BinOp { left, .. } = &f.expr else {
        panic!("expected `e || 'x'`, got {:#?}", f.expr);
    };
    assert!(reads_key(left), "`f` does not read the key: {plan:#?}");
    assert!(
        reads_key(&windows[0].partition_by[0]),
        "the window does not read the key: {plan:#?}"
    );
}

#[test]
fn a_key_expands_the_aliases_its_item_reads() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a AS e, UPPER(e) AS u FROM t GROUP BY 2");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input: scan,
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate with one key list, got {input:#?}");
    };
    let scan_columns = scan.output_schema();
    let ScalarExpr::FuncCall { args, .. } = &keys[0].expr else {
        panic!("expected UPPER(..), got {:#?}", keys[0].expr);
    };
    assert!(
        matches!(&args[0], ScalarExpr::Column { column, .. } if scan_columns.contains(column)),
        "the key does not read the input column: {plan:#?}"
    );
}

#[test]
fn a_key_too_deep_once_its_aliases_are_expanded_is_opaque() {
    let _folding = crate::ir::normalize::default_folding();
    let items: Vec<String> = std::iter::once("a AS x0".to_string())
        .chain((1..=MAX_LOWER_EXPR_DEPTH).map(|i| format!("x{} + 1 AS x{i}", i - 1)))
        .collect();
    // One key, the last item: deep, and well inside the size budget.
    let src = format!(
        "SELECT {} FROM t GROUP BY {}",
        items.join(", "),
        items.len()
    );
    let plan = lower(&src);
    assert!(
        matches!(
            plan,
            RelPlan::Opaque {
                reason: OpaqueReason::ExpressionTooDeep { .. },
                ..
            }
        ),
        "expected an over-deep key to make the statement opaque"
    );
}

/// `a || a AS x1, x1 || x1 AS x2, …` to `x<links>`, grouped by all
/// items. Writing out `x<k>` takes 2^(k+1) - 1 nodes, so the keys add
/// 2^(links+2) - 8 - 2(links-1) nodes in all: 65 502 for 14 links,
/// 131 036 for 15.
fn doubling_alias_chain(links: usize) -> String {
    let items: Vec<String> = std::iter::once("a || a AS x1".to_string())
        .chain((2..=links).map(|k| format!("x{0} || x{0} AS x{k}", k - 1)))
        .collect();
    format!("SELECT {} FROM t GROUP BY ALL", items.join(", "))
}

#[test]
fn a_doubling_alias_chain_past_the_budget_is_opaque() {
    let _folding = crate::ir::normalize::default_folding();
    let src = doubling_alias_chain(15);
    let plan = lower(&src);
    assert!(
        matches!(
            plan,
            RelPlan::Opaque {
                reason: OpaqueReason::ExpressionTooLarge { nodes },
                ..
            } if nodes > MAX_ALIAS_EXPANSION_NODES
        ),
        "expected the statement to be opaque as too large, got {plan:?}"
    );
    let stmt = parse_one(&src);
    let err = lower_query(&stmt, &src, StrictMode::Strict)
        .expect_err("strict lowering must refuse an oversized expansion");
    assert!(
        matches!(
            err.kind,
            LowerErrorKind::Opaque(OpaqueReason::ExpressionTooLarge { .. })
        ),
        "expected an oversized-expansion error, got {err:?}"
    );
}

#[test]
fn a_doubling_alias_chain_under_the_budget_lowers() {
    let _folding = crate::ir::normalize::default_folding();
    let src = doubling_alias_chain(14);
    let stmt = parse_one(&src);
    let plan = lower_query(&stmt, &src, StrictMode::Strict)
        .expect("a chain under the budget lowers in strict mode");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::All { keys, .. },
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate grouped by all, got {input:?}");
    };
    assert_eq!(keys.len(), 14);
}

#[test]
fn a_key_writes_out_an_alias_of_an_alias() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a AS x, x AS y, y AS z FROM t GROUP BY 3");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input: scan,
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate with one key list, got {input:#?}");
    };
    let scan_columns = scan.output_schema();
    assert!(
        matches!(&keys[0].expr, ScalarExpr::Column { column, .. } if scan_columns.contains(column)),
        "the key does not read the input column: {plan:#?}"
    );
}

#[test]
fn a_star_replace_expression_is_held_by_its_item() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "SELECT * REPLACE ((SELECT MAX(o.amount) FROM orders o) AS name) \
             FROM (SELECT id, name FROM users) u",
    );
    assert_eq!(nested_plan_count(&plan), 1, "{plan:#?}");
    let RelPlan::Project { items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let Some(ProjectItem::Star(star)) = items.last() else {
        panic!("expected the star last, got {items:#?}");
    };
    let [entry] = star.replace.as_slice() else {
        panic!("expected one REPLACE entry, got {:#?}", star.replace);
    };
    let holder = items.iter().find_map(|item| match item {
        ProjectItem::Expr(e) if matches!(e.expr, ScalarExpr::ScalarSubquery { .. }) => {
            Some(e.output)
        }
        ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
    });
    assert!(
        matches!(entry.expr, ScalarExpr::Column { column, .. } if Some(column) == holder),
        "the entry does not read the item holding its expression: {plan:#?}"
    );
}

#[test]
fn non_aggregate_function_call_in_projection_lowers() {
    let _folding = crate::ir::normalize::default_folding();
    // Generic FunctionCall lowering: a scalar call with
    // no aggregate shape and no GROUP BY must NOT synthesize an
    // Aggregate node.
    let plan = lower("SELECT UPPER(a) FROM t");
    match plan {
        RelPlan::Project { input, items, .. } => {
            assert_eq!(items.len(), 1);
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            assert!(matches!(e0.expr, ScalarExpr::FuncCall { .. }));
            // No aggregate wrapper.
            assert!(matches!(*input, RelPlan::Scan { .. }));
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn filter_modifier_promotes_to_aggregate() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT COUNT(*) FILTER (WHERE a > 0) FROM t");
    let agg = unwrap_project_agg(plan);
    match agg {
        RelPlan::Aggregate { aggregates, .. } => {
            assert_eq!(aggregates.len(), 1);
            assert!(aggregates[0].filter.is_some());
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

#[test]
fn strict_mode_accepts_group_by_with_aggregate() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT a, SUM(b) FROM t GROUP BY a HAVING SUM(b) > 10";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Strict).expect("strict lower");
    // Top-level shape is Project → Aggregate → Scan.
    match plan {
        RelPlan::Project { input, .. } => {
            assert!(matches!(*input, RelPlan::Aggregate { .. }));
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

// ── Windows + QUALIFY ─────────────────────────────────────────────

#[test]
fn projection_window_fn_lowers_to_window_stage() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) AS rn FROM t");
    match plan {
        RelPlan::Project { input, items, .. } => {
            assert_eq!(items.len(), 1);
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            let projected_col = match &e0.expr {
                ScalarExpr::Column { column, .. } => *column,
                other => panic!("expected projected Column, got {:?}", other),
            };
            match *input {
                RelPlan::Window {
                    input,
                    windows,
                    window_outputs,
                    ..
                } => {
                    assert_eq!(windows.len(), 1);
                    assert_eq!(windows[0].output, projected_col);
                    assert_eq!(window_outputs, vec![projected_col]);
                    assert!(matches!(*input, RelPlan::Scan { .. }));
                }
                other => panic!("expected Window input, got {:?}", other),
            }
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn qualify_desugars_to_filter_over_window() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1");
    match plan {
        RelPlan::Project { input, .. } => match *input {
            RelPlan::Filter {
                input, predicate, ..
            } => {
                assert!(matches!(predicate, ScalarExpr::BinOp { .. }));
                match *input {
                    RelPlan::Window { input, windows, .. } => {
                        assert_eq!(windows.len(), 1);
                        assert!(matches!(*input, RelPlan::Scan { .. }));
                    }
                    other => panic!("expected Window under QUALIFY filter, got {:?}", other),
                }
            }
            other => panic!("expected Filter under Project, got {:?}", other),
        },
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn window_function_in_where_is_opaque_in_permissive() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t WHERE ROW_NUMBER() OVER (ORDER BY a) = 1");
    assert!(matches!(
        plan,
        RelPlan::InvalidInput {
            kind: InvalidInputKind::WindowContext(
                WindowContextCategory::FunctionInDisallowedContext,
            ),
            ..
        }
    ));
}

#[test]
fn strict_mode_rejects_window_function_in_where() {
    let _folding = crate::ir::normalize::default_folding();
    // Window-in-WHERE is ill-formed input; lowers to a
    // typed `RelPlan::InvalidInput` terminal under every strict
    // mode.
    let src = "SELECT a FROM t WHERE ROW_NUMBER() OVER (ORDER BY a) = 1";
    let stmt = parse_one(src);
    let plan =
        lower_query(&stmt, src, StrictMode::Strict).expect("InvalidInput must lower under Strict");
    assert!(matches!(
        plan,
        RelPlan::InvalidInput {
            kind: InvalidInputKind::WindowContext(
                WindowContextCategory::FunctionInDisallowedContext,
            ),
            ..
        }
    ));
}

#[test]
fn named_window_clause_resolves_into_window_call() {
    let _folding = crate::ir::normalize::default_folding();
    // `OVER w` in the projection should resolve against
    // the `WINDOW w AS (...)` clause; the resulting `WindowCall`
    // carries the named-window key plus the merged ORDER BY.
    let pg = postgres();
    let plan = lower_with_dialect(
        "SELECT ROW_NUMBER() OVER w FROM t WINDOW w AS (ORDER BY a)",
        pg.as_ref(),
    );
    let win = match &plan {
        RelPlan::Project { input, .. } => match input.as_ref() {
            RelPlan::Window { windows, .. } => &windows[0],
            other => panic!("expected Window child, got {:?}", other),
        },
        other => panic!("expected Project, got {:?}", other),
    };
    assert!(
        win.named_window.is_some(),
        "named-window key must be populated"
    );
    assert_eq!(win.named_window.as_ref().map(|k| k.as_str()), Some("W"));
    assert_eq!(
        win.order_by.len(),
        1,
        "ORDER BY merged from the named WINDOW spec"
    );
}

#[test]
fn named_window_merges_inline_order_by_after_base() {
    let _folding = crate::ir::normalize::default_folding();
    // `OVER (w ORDER BY b)` extends the base spec's ORDER BY
    // (none here) with an inline ORDER BY. Order: base first,
    // inline appended.
    let pg = postgres();
    let plan = lower_with_dialect(
        "SELECT ROW_NUMBER() OVER (w ORDER BY b) FROM t WINDOW w AS (PARTITION BY a)",
        pg.as_ref(),
    );
    let win = match &plan {
        RelPlan::Project { input, .. } => match input.as_ref() {
            RelPlan::Window { windows, .. } => &windows[0],
            other => panic!("expected Window child, got {:?}", other),
        },
        other => panic!("expected Project, got {:?}", other),
    };
    assert_eq!(win.named_window.as_ref().map(|k| k.as_str()), Some("W"));
    assert_eq!(
        win.partition_by.len(),
        1,
        "PARTITION BY inherited from base spec"
    );
    assert_eq!(win.order_by.len(), 1, "inline ORDER BY appended");
}

#[test]
fn distinct_on_populates_distinct_on_field() {
    let _folding = crate::ir::normalize::default_folding();
    // `SELECT DISTINCT ON (e1, e2) ...` populates
    // `Project.distinct = true` AND `Project.distinct_on` with
    // the lowered key expressions.
    let pg = postgres();
    let plan = lower_with_dialect("SELECT DISTINCT ON (a, b) a, b FROM t", pg.as_ref());
    match &plan {
        RelPlan::Project {
            distinct,
            distinct_on,
            ..
        } => {
            assert!(*distinct, "DISTINCT ON implies DISTINCT");
            assert_eq!(distinct_on.len(), 2, "two key expressions: a, b");
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

#[test]
fn plain_distinct_keeps_distinct_on_empty() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT DISTINCT a FROM t");
    match &plan {
        RelPlan::Project {
            distinct,
            distinct_on,
            ..
        } => {
            assert!(*distinct);
            assert!(distinct_on.is_empty(), "no ON list => empty vec");
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

fn find_scan(plan: &RelPlan) -> &RelPlan {
    match plan {
        RelPlan::Scan { .. } => plan,
        RelPlan::Project { input, .. }
        | RelPlan::Filter { input, .. }
        | RelPlan::Aggregate { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::Unnest { input, .. }
        | RelPlan::Pivot { input, .. }
        | RelPlan::Unpivot { input, .. }
        | RelPlan::MatchRecognize { input, .. }
        | RelPlan::ConnectBy { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::DerivedTable { input, .. } => find_scan(input),
        RelPlan::WithScope { body, .. } => find_scan(body),
        RelPlan::Join { left, .. } => find_scan(left),
        RelPlan::SetOp { inputs, .. } => {
            let first = inputs
                .first()
                .unwrap_or_else(|| panic!("SetOp with no inputs"));
            find_scan(first)
        }
        RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Explain { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => {
            panic!("no Scan found; got {:?}", plan)
        }
        RelPlan::InvalidInput { .. } => {
            panic!("no Scan found; got {:?}", plan)
        }
    }
}

// ── Named args / lambdas / inline ORDER BY ──────────────────────────

/// Named arguments on a scalar function call flow through to the
/// IR's `named_args` slot, keyed by a normalized
/// `IdentKey`, not a raw string.
#[test]
fn named_args_round_trip_into_scalar_funccall() {
    let _folding = crate::ir::normalize::default_folding();
    // Snowflake-style named arg on a synthetic scalar call.
    let plan = lower("SELECT my_udf(INPUT => a, ROWCOUNT => 100) AS r FROM t");
    match plan {
        RelPlan::Project { items, .. } => {
            assert_eq!(items.len(), 1);
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            match &e0.expr {
                ScalarExpr::FuncCall {
                    args, named_args, ..
                } => {
                    assert!(args.is_empty(), "no positional args expected");
                    assert_eq!(named_args.len(), 2);
                    assert_eq!(
                        named_args[0].0,
                        IdentKey::new_as("INPUT", crate::dialect::NameKind::Column)
                    );
                    assert_eq!(
                        named_args[1].0,
                        IdentKey::new_as("ROWCOUNT", crate::dialect::NameKind::Column)
                    );
                }
                other => panic!("expected FuncCall, got {:?}", other),
            }
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

/// BigQuery's `STRUCT(expr AS alias)` aliased-arg spelling
/// normalizes into the same `named_args` slot as `name => value`.
#[test]
fn aliased_args_normalize_to_named_args() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT struct_like(1 AS x, 'hello' AS y) AS s FROM t");
    match plan {
        RelPlan::Project { items, .. } => {
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            match &e0.expr {
                ScalarExpr::FuncCall {
                    args, named_args, ..
                } => {
                    assert!(args.is_empty());
                    assert_eq!(named_args.len(), 2);
                    assert_eq!(
                        named_args[0].0,
                        IdentKey::new_as("x", crate::dialect::NameKind::Column)
                    );
                    assert_eq!(
                        named_args[1].0,
                        IdentKey::new_as("y", crate::dialect::NameKind::Column)
                    );
                }
                other => panic!("expected FuncCall, got {:?}", other),
            }
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

/// Lambdas lower into `ScalarExpr::Lambda` with fresh `ColumnId`s
/// bound for each parameter, available only inside the body.
#[test]
fn lambda_arg_lowers_to_scalar_lambda() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT filter_arr(arr, x -> x > 5) FROM t");
    match plan {
        RelPlan::Project { items, .. } => {
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            match &e0.expr {
                ScalarExpr::FuncCall { args, .. } => {
                    assert_eq!(args.len(), 2);
                    match &args[1] {
                        ScalarExpr::Lambda { params, body, .. } => {
                            assert_eq!(params.len(), 1);
                            assert_eq!(
                                params[0].name,
                                IdentKey::new_as("x", crate::dialect::NameKind::Column)
                            );
                            // The body references the lambda param by
                            // ColumnId — verify the body's leftmost
                            // column matches the param id.
                            match body.as_ref() {
                                ScalarExpr::BinOp { left, .. } => match left.as_ref() {
                                    ScalarExpr::Column { column, .. } => {
                                        assert_eq!(*column, params[0].id);
                                    }
                                    other => {
                                        panic!("expected lambda body LHS Column, got {:?}", other)
                                    }
                                },
                                other => panic!("expected lambda body BinOp, got {:?}", other),
                            }
                        }
                        other => panic!("expected Lambda arg, got {:?}", other),
                    }
                }
                other => panic!("expected FuncCall, got {:?}", other),
            }
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

/// Lambda parameters are lexically scoped: the binding must not
/// leak into the enclosing scope after the lambda body is lowered.
#[test]
fn lambda_params_do_not_leak_into_outer_scope() {
    let _folding = crate::ir::normalize::default_folding();
    // Reuse the same name `x` inside and outside the lambda to
    // expose any accidental leak.
    let src = "SELECT x, filter_arr(arr, x -> x > 5) FROM t";
    let plan = lower(src);
    match plan {
        RelPlan::Project { items, .. } => {
            assert_eq!(items.len(), 2);
            // The outer `x` (projection item 0) must resolve to
            // the scan's binding for `x`, not to the lambda's
            // fresh param ColumnId. We can't easily compare ids
            // here, but we can assert both items lower without
            // failure and produce Column refs.
            let ProjectItem::Expr(e0) = &items[0] else {
                panic!("expected ProjectItem::Expr, got {:?}", items[0]);
            };
            assert!(matches!(e0.expr, ScalarExpr::Column { .. }));
        }
        other => panic!("expected Project, got {:?}", other),
    }
}

/// PostgreSQL inline `ORDER BY` inside an aggregate's argument
/// list lowers into `AggregateCall::arg_order`, not
/// `within_group_order`.
#[test]
fn inline_order_by_lowers_into_arg_order() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT string_agg(x, ',' ORDER BY y DESC) FROM t";
    let plan = lower(src);
    let inner = unwrap_project_agg(plan);
    match inner {
        RelPlan::Aggregate { aggregates, .. } => {
            assert_eq!(aggregates.len(), 1);
            let agg = &aggregates[0];
            assert!(agg.within_group_order.is_empty());
            assert_eq!(agg.arg_order.len(), 1);
            assert!(!agg.arg_order[0].ascending);
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

/// Inline `ORDER BY` and `WITHIN GROUP` on the same call are
/// semantically disjoint — the lowerer must refuse rather than
/// silently drop one.
#[test]
fn inline_order_by_plus_within_group_is_rejected() {
    let _folding = crate::ir::normalize::default_folding();
    // Contrived: put both on one call. This is not valid real
    // SQL; the lowerer enforces the prohibition regardless.
    let src = "SELECT string_agg(x, ',' ORDER BY y) \
                   WITHIN GROUP (ORDER BY z) FROM t";
    let stmt = parse_one(src);
    // Permissive surfaces the single-reason InvalidInput.
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    assert!(matches!(
        plan,
        RelPlan::InvalidInput {
            kind: InvalidInputKind::ConflictingAggregateOrderings,
            ..
        }
    ));
}

/// Unknown functions in strict-IR mode surface as
/// `OpaqueReason::UnknownFunction`.
#[test]
fn strict_rejects_unknown_function_name() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT very_unlikely_function_name_xyz(a) FROM t";
    let stmt = parse_one(src);
    let err = lower_query(&stmt, src, StrictMode::Strict).unwrap_err();
    match err.kind {
        LowerErrorKind::Opaque(OpaqueReason::UnknownFunction { raw_name }) => {
            assert!(raw_name.eq_ignore_ascii_case("very_unlikely_function_name_xyz"));
        }
        other => panic!("expected UnknownFunction, got {:?}", other),
    }
}

/// Known aggregate names resolve through the catalog in both
/// permissive and strict modes without fabricating an aggregate
/// allowlist in the lowerer itself.
#[test]
fn catalog_resolved_count_is_aggregate_shape() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT COUNT(a) FROM t";
    let stmt = parse_one(src);
    let plan = lower_query(&stmt, src, StrictMode::Strict).expect("strict lower");
    let inner = unwrap_project_agg(plan);
    match inner {
        RelPlan::Aggregate { aggregates, .. } => {
            assert_eq!(aggregates.len(), 1);
            assert!(matches!(aggregates[0].func, ResolvedFunc::Resolved { .. }));
        }
        other => panic!("expected Aggregate, got {:?}", other),
    }
}

// ── ORDER BY / LIMIT / OFFSET / FETCH / TOP ───────────────────────

#[test]
fn order_by_wraps_project_in_sort() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t ORDER BY a");
    match plan {
        RelPlan::Sort { input, keys, .. } => {
            assert_eq!(keys.len(), 1);
            assert!(keys[0].ascending);
            assert!(keys[0].nulls_first.is_none());
            assert!(matches!(*input, RelPlan::Project { .. }));
        }
        other => panic!("expected Sort, got {:?}", other),
    }
}

#[test]
fn order_by_desc_nulls_last_captured() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t ORDER BY a DESC NULLS LAST");
    match plan {
        RelPlan::Sort { keys, .. } => {
            assert_eq!(keys.len(), 1);
            assert!(!keys[0].ascending);
            assert_eq!(keys[0].nulls_first, Some(false));
        }
        other => panic!("expected Sort, got {:?}", other),
    }
}

#[test]
fn order_by_multiple_keys_preserve_order() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a, b FROM t ORDER BY a ASC, b DESC NULLS FIRST");
    match plan {
        RelPlan::Sort { keys, .. } => {
            assert_eq!(keys.len(), 2);
            assert!(keys[0].ascending);
            assert!(!keys[1].ascending);
            assert_eq!(keys[1].nulls_first, Some(true));
        }
        other => panic!("expected Sort, got {:?}", other),
    }
}

#[test]
fn limit_wraps_project_in_limit() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t LIMIT 10");
    match plan {
        RelPlan::Limit {
            input,
            limit,
            offset,
            with_ties,
            ..
        } => {
            assert!(matches!(*input, RelPlan::Project { .. }));
            assert!(limit.is_some());
            assert!(offset.is_none());
            assert!(!with_ties);
        }
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn limit_offset_both_populated() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t LIMIT 10 OFFSET 5");
    match plan {
        RelPlan::Limit {
            limit,
            offset,
            with_ties,
            ..
        } => {
            assert!(limit.is_some());
            assert!(offset.is_some());
            assert!(!with_ties);
        }
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn order_by_and_limit_nest_limit_over_sort() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t ORDER BY a LIMIT 10");
    match plan {
        RelPlan::Limit { input, .. } => match *input {
            RelPlan::Sort { input, .. } => {
                assert!(matches!(*input, RelPlan::Project { .. }));
            }
            other => panic!("expected Sort under Limit, got {:?}", other),
        },
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn fetch_first_rows_only_lowers_as_limit() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t ORDER BY a FETCH FIRST 10 ROWS ONLY");
    match plan {
        RelPlan::Limit {
            input,
            limit,
            with_ties,
            ..
        } => {
            assert!(limit.is_some());
            assert!(!with_ties);
            assert!(matches!(*input, RelPlan::Sort { .. }));
        }
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn fetch_with_ties_sets_the_flag_wherever_fetch_is_written() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    for src in [
        "SELECT a FROM t ORDER BY a FETCH FIRST 1 ROW WITH TIES",
        "SELECT a FROM t UNION ALL SELECT b FROM u ORDER BY 1 FETCH FIRST 1 ROW WITH TIES",
        "VALUES (1), (2) ORDER BY 1 FETCH FIRST 1 ROW WITH TIES",
    ] {
        let (plan, _) = lower_as(src, postgres.as_ref());
        let RelPlan::Limit { with_ties, .. } = &plan else {
            panic!("{src}: expected Limit, got {plan:#?}");
        };
        assert!(*with_ties, "{src}");
    }
}

#[test]
fn offset_only_lowers_as_limit_with_no_row_count() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t OFFSET 5");
    match plan {
        RelPlan::Limit { limit, offset, .. } => {
            assert!(limit.is_none());
            assert!(offset.is_some());
        }
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn tsql_top_lowers_as_limit() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT TOP 10 a FROM t";
    let d = crate::dialect::mssql();
    let stmt = parse_one_with_dialect(src, d.as_ref());
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    match plan {
        RelPlan::Limit {
            limit,
            offset,
            with_ties,
            ..
        } => {
            assert!(limit.is_some());
            assert!(offset.is_none());
            assert!(!with_ties);
        }
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn tsql_top_with_ties_sets_flag() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT TOP 10 WITH TIES a FROM t ORDER BY a";
    let d = crate::dialect::mssql();
    let stmt = parse_one_with_dialect(src, d.as_ref());
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    match plan {
        RelPlan::Limit {
            with_ties, input, ..
        } => {
            assert!(with_ties);
            assert!(matches!(*input, RelPlan::Sort { .. }));
        }
        other => panic!("expected Limit, got {:?}", other),
    }
}

#[test]
fn tsql_top_percent_lowers_to_percent_limit() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT TOP 10 PERCENT a FROM t";
    let d = crate::dialect::mssql();
    let stmt = parse_one_with_dialect(src, d.as_ref());
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    match plan {
        RelPlan::Limit {
            kind,
            limit:
                Some(ScalarExpr::Lit {
                    value: Lit::Integer(ref s),
                    ..
                }),
            offset,
            with_ties,
            ..
        } => {
            assert_eq!(kind, LimitKind::Percent);
            assert_eq!(s, "10");
            assert!(offset.is_none());
            assert!(!with_ties);
        }
        other => panic!("expected percent Limit, got {:?}", other),
    }
}

#[test]
fn tsql_top_combined_with_limit_lowers_to_nested_limits() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT TOP 10 a FROM t LIMIT 5";
    let d = crate::dialect::mssql();
    let stmt = parse_one_with_dialect(src, d.as_ref());
    let plan = lower_query(&stmt, src, StrictMode::Permissive).expect("lower");
    match plan {
        RelPlan::Limit {
            kind: outer_kind,
            limit:
                Some(ScalarExpr::Lit {
                    value: Lit::Integer(ref outer),
                    ..
                }),
            input,
            ..
        } => {
            assert_eq!(outer_kind, LimitKind::Rows);
            assert_eq!(outer, "5");
            match *input {
                RelPlan::Limit {
                    kind: inner_kind,
                    limit:
                        Some(ScalarExpr::Lit {
                            value: Lit::Integer(ref inner),
                            ..
                        }),
                    ..
                } => {
                    assert_eq!(inner_kind, LimitKind::Rows);
                    assert_eq!(inner, "10");
                }
                other => panic!("expected inner TOP Limit, got {:?}", other),
            }
        }
        other => panic!("expected outer Limit, got {:?}", other),
    }
}

#[test]
fn limit_with_aggregate_in_expr_is_invalid_input() {
    let _folding = crate::ir::normalize::default_folding();
    // Aggregates in LIMIT are not valid SQL. The lowerer now
    // surfaces this as a typed `InvalidInput` rather than a
    // generic `Opaque`, preserving the error category for
    // downstream consumers.
    let plan = lower("SELECT a FROM t LIMIT COUNT(*)");
    assert!(
        matches!(
            plan,
            RelPlan::InvalidInput {
                kind: InvalidInputKind::AggregateContext(
                    AggregateContextCategory::InDisallowedContext
                ),
                ..
            }
        ),
        "expected InvalidInput(AggregateContext(InDisallowedContext)), got {:?}",
        plan
    );
}

#[test]
fn pre_limit_extension_clauses_lower_to_block_tail() {
    let _folding = crate::ir::normalize::default_folding();
    // Databricks DISTRIBUTE BY lowers onto the block's tail, with its
    // key; the SELECT is not rejected as opaque.
    let d = crate::dialect::databricks();
    let (_, tail) = lowered_block("SELECT a FROM t DISTRIBUTE BY a", d.as_ref());
    let partitioning = tail.expect("a tail").partitioning;
    assert_eq!(partitioning.len(), 1, "got: {partitioning:?}");
    assert_eq!(
        partitioning[0].kind,
        super::super::plan::PartitionKind::Distribute
    );
    assert_eq!(partitioning[0].keys.len(), 1);
}

// ── Set operations ──────────────────────────────────────────────────

#[test]
fn two_way_union_lowers_to_setop() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t UNION SELECT a FROM u");
    match plan {
        RelPlan::SetOp {
            op,
            inputs,
            columns,
            pairing,
            ..
        } => {
            assert_eq!(op, SetOpKind::UnionDistinct);
            assert_eq!(inputs.len(), 2);
            // Fresh ColumnIds allocated; arity should match the
            // first branch's projection (one column: `a`).
            assert_eq!(columns.len(), 1);
            assert_eq!(pairing, SetPairingKind::Position);
            for branch in &inputs {
                assert!(matches!(**branch, RelPlan::Project { .. }));
            }
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn union_all_maps_to_union_all_kind() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t UNION ALL SELECT a FROM u");
    match plan {
        RelPlan::SetOp { op, .. } => assert_eq!(op, SetOpKind::UnionAll),
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn union_distinct_modifier_is_distinct_kind() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT a FROM t UNION DISTINCT SELECT a FROM u");
    match plan {
        RelPlan::SetOp { op, .. } => {
            assert_eq!(op, SetOpKind::UnionDistinct);
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn intersect_and_except_map_to_their_kinds() {
    let _folding = crate::ir::normalize::default_folding();
    let p1 = lower("SELECT a FROM t INTERSECT SELECT a FROM u");
    match p1 {
        RelPlan::SetOp { op, .. } => {
            assert_eq!(op, SetOpKind::IntersectDistinct);
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
    let p2 = lower("SELECT a FROM t EXCEPT ALL SELECT a FROM u");
    match p2 {
        RelPlan::SetOp { op, .. } => {
            assert_eq!(op, SetOpKind::ExceptAll);
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn minus_is_synonym_for_except() {
    let _folding = crate::ir::normalize::default_folding();
    // Snowflake spells EXCEPT as MINUS. The IR collapses them so
    // downstream analyses don't need to branch on dialect spelling.
    let plan = lower("SELECT a FROM t MINUS SELECT a FROM u");
    match plan {
        RelPlan::SetOp { op, .. } => {
            assert_eq!(op, SetOpKind::ExceptDistinct);
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn three_way_same_op_flattens_to_n_ary() {
    let _folding = crate::ir::normalize::default_folding();
    // `a UNION b UNION c` parses left-deep; lowering flattens.
    let plan = lower("SELECT a FROM t UNION SELECT a FROM u UNION SELECT a FROM v");
    match plan {
        RelPlan::SetOp {
            op,
            inputs,
            columns,
            ..
        } => {
            assert_eq!(op, SetOpKind::UnionDistinct);
            assert_eq!(
                inputs.len(),
                3,
                "same-op spine must flatten to N-ary, got {} inputs",
                inputs.len()
            );
            assert_eq!(columns.len(), 1);
            // None of the flattened children are themselves
            // `SetOp` of the same kind — the flatten is complete.
            for branch in &inputs {
                if let RelPlan::SetOp { op: inner_op, .. } = &**branch {
                    assert_ne!(
                        *inner_op,
                        SetOpKind::UnionDistinct,
                        "flatten left a same-kind SetOp child"
                    );
                }
            }
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn mixed_modifier_does_not_flatten() {
    let _folding = crate::ir::normalize::default_folding();
    // `UNION ALL` and plain `UNION` are distinct `SetOpKind`s, so
    // `(a UNION ALL b) UNION c` must stay nested.
    let plan = lower("SELECT a FROM t UNION ALL SELECT a FROM u UNION SELECT a FROM v");
    match plan {
        RelPlan::SetOp { op, inputs, .. } => {
            // Left-deep parse: outer op is the *rightmost*
            // operator (`UNION` plain), inner is `UNION ALL`.
            assert_eq!(op, SetOpKind::UnionDistinct);
            assert_eq!(inputs.len(), 2);
            // The left child is the inner `UNION ALL` SetOp.
            match &*inputs[0] {
                RelPlan::SetOp {
                    op: inner_op,
                    inputs: inner_inputs,
                    ..
                } => {
                    assert_eq!(*inner_op, SetOpKind::UnionAll);
                    assert_eq!(inner_inputs.len(), 2);
                }
                other => {
                    panic!("expected nested SetOp on left, got {:?}", other)
                }
            }
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn mixed_operators_stay_nested() {
    let _folding = crate::ir::normalize::default_folding();
    // `a UNION b INTERSECT c` parses as `a UNION (b INTERSECT c)`;
    // operators differ, so the `INTERSECT` must remain a nested `SetOp`.
    let plan = lower("SELECT a FROM t UNION SELECT a FROM u INTERSECT SELECT a FROM v");
    match plan {
        RelPlan::SetOp { op, inputs, .. } => {
            assert_eq!(op, SetOpKind::UnionDistinct);
            assert_eq!(inputs.len(), 2);
            assert!(matches!(
                *inputs[1],
                RelPlan::SetOp {
                    op: SetOpKind::IntersectDistinct,
                    ..
                }
            ));
        }
        other => panic!("expected SetOp, got {:?}", other),
    }
}

#[test]
fn setop_inputs_contribute_all_tables_read() {
    let _folding = crate::ir::normalize::default_folding();
    // The derived-facts walker iterates SetOp.inputs; both
    // branches' base tables must surface. This also pins that
    // lowering did not accidentally drop a branch during flattening.
    use crate::ir::derived_facts::derive_facts_from_plan;
    let (plan, bindings) =
        lower_with_bindings("SELECT a FROM t1 UNION SELECT a FROM t2 UNION SELECT a FROM t3");
    let facts = derive_facts_from_plan(
        "",
        &plan,
        &bindings,
        &crate::ir::catalog::FunctionCatalog::empty(),
    );
    let names: Vec<&str> = facts.tables_read.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["t1", "t2", "t3"]);
}

#[test]
fn setop_over_star_branch_lowers_as_setop() {
    let _folding = crate::ir::normalize::default_folding();
    // A UNION branch containing
    // `SELECT *` is lowerable — the star promotes
    // to `ProjectItem::Star`, so the top-level plan is a clean
    // `RelPlan::SetOp`. Test kept as a regression anchor: if a
    // future change re-introduces an opaque fallback on a
    // star-bearing branch, this test catches it.
    let plan = lower("SELECT a FROM t UNION SELECT * FROM u");
    assert!(
        matches!(plan, RelPlan::SetOp { .. }),
        "expected SetOp, got {:?}",
        plan
    );
}

#[test]
fn strict_mode_accepts_union() {
    let _folding = crate::ir::normalize::default_folding();
    // Under Strict, set-ops over SELECTs must lower cleanly
    // without falling to Opaque.
    let src = "SELECT a FROM t UNION ALL SELECT a FROM u";
    let stmt = parse_one(src);
    let plan =
        lower_query(&stmt, src, StrictMode::Strict).expect("strict lower must accept set-op");
    assert!(matches!(plan, RelPlan::SetOp { .. }));
}

// ── CREATE … AS SELECT (CreateAsQuery) ──────────────────────────────

/// `CREATE VIEW v AS SELECT a FROM t` lowers to a
/// `CreateAsQuery::View` wrapping a lowered `Project → Scan` body.
/// Non-materialized views have `materialized=false`.
#[test]
fn create_view_lowers_to_create_as_query_view() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("CREATE VIEW v AS SELECT a FROM t");
    match plan {
        RelPlan::CreateAsQuery {
            kind,
            disposition,
            body,
            ..
        } => {
            match kind {
                CreateAsKind::View {
                    materialized,
                    recursive,
                    secure,
                    temp,
                } => {
                    assert!(!materialized);
                    assert!(!recursive);
                    assert!(!secure);
                    assert!(!temp);
                }
                other => panic!("expected View kind, got {:?}", other),
            }
            assert_eq!(disposition, crate::ir::CreateDisposition::Create);
            assert!(
                matches!(body.as_deref(), Some(RelPlan::Project { .. })),
                "body should be lowered SELECT, got {:?}",
                body
            );
        }
        other => panic!("expected CreateAsQuery, got {:?}", other),
    }
}

/// `CREATE MATERIALIZED VIEW` flips `materialized=true`. Exercises
/// the `materialized_span.is_some()` wiring in `lower_create_view`.
#[test]
fn create_materialized_view_sets_materialized_flag() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("CREATE MATERIALIZED VIEW mv AS SELECT a FROM t");
    match plan {
        RelPlan::CreateAsQuery { kind, .. } => match kind {
            CreateAsKind::View { materialized, .. } => assert!(materialized),
            other => panic!("expected View kind, got {:?}", other),
        },
        other => panic!("expected CreateAsQuery, got {:?}", other),
    }
}

/// `CREATE OR REPLACE SECURE VIEW` flips `or_replace=true` and
/// `secure=true`. Also checks `target` resolves the view name.
#[test]
fn create_or_replace_secure_view_flags() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("CREATE OR REPLACE SECURE VIEW v AS SELECT a FROM t");
    match plan {
        RelPlan::CreateAsQuery {
            kind,
            disposition,
            target,
            ..
        } => {
            assert_eq!(disposition, crate::ir::CreateDisposition::OrReplace);
            match kind {
                CreateAsKind::View { secure, .. } => assert!(secure),
                other => panic!("expected View kind, got {:?}", other),
            }
            assert_eq!(target.name, "v");
        }
        other => panic!("expected CreateAsQuery, got {:?}", other),
    }
}

/// `CREATE TABLE t AS SELECT …` (CTAS) lowers to
/// `CreateAsKind::Table`. Non-CTAS `CREATE TABLE` is covered by a
/// separate test.
#[test]
fn create_table_as_select_lowers_to_table_kind() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("CREATE TABLE t AS SELECT a FROM src");
    match plan {
        RelPlan::CreateAsQuery {
            kind, body, target, ..
        } => {
            match kind {
                CreateAsKind::Table {
                    transient, temp, ..
                } => {
                    assert!(!transient);
                    assert!(!temp);
                }
                other => panic!("expected Table kind, got {:?}", other),
            }
            assert_eq!(target.name, "t");
            assert!(matches!(body.as_deref(), Some(RelPlan::Project { .. })));
        }
        other => panic!("expected CreateAsQuery, got {:?}", other),
    }
}

/// Non-CTAS `CREATE TABLE` (here: `Plain` — column list only) routes to
/// `CreateTableForm` with `Plain` kind. Lowering lands all
/// non-CTAS variants as `RelPlan::CreateTableForm`.
#[test]
fn create_table_plain_routes_to_create_table_form() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("CREATE TABLE t (a INT)");
    match plan {
        RelPlan::CreateTableForm { kind, .. } => {
            assert_eq!(kind, CreateTableFormKind::Plain);
        }
        other => panic!("expected CreateTableForm, got {:?}", other),
    }
}

/// `CREATE DYNAMIC TABLE` with `TARGET_LAG` and `WAREHOUSE`
/// surfaces both as `CreateSideOption` entries. Exercises the
/// side-option span-collection path and the `or_replace` /
/// `transient` wiring.
#[test]
fn create_dynamic_table_captures_side_options() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "CREATE OR REPLACE TRANSIENT DYNAMIC TABLE dt \
             TARGET_LAG = '1 minute' WAREHOUSE = wh \
             AS SELECT a FROM src",
    );
    match plan {
        RelPlan::CreateAsQuery {
            kind,
            disposition,
            side_options,
            body,
            ..
        } => {
            match kind {
                CreateAsKind::DynamicTable { iceberg, transient } => {
                    assert!(!iceberg);
                    assert!(transient);
                }
                other => panic!("expected DynamicTable kind, got {:?}", other),
            }
            assert_eq!(disposition, crate::ir::CreateDisposition::OrReplace);
            let option_kinds: Vec<CreateSideOptionKind> =
                side_options.iter().map(|o| o.kind).collect();
            assert!(
                option_kinds.contains(&CreateSideOptionKind::TargetLag),
                "missing TargetLag in {:?}",
                option_kinds
            );
            assert!(
                option_kinds.contains(&CreateSideOptionKind::Warehouse),
                "missing Warehouse in {:?}",
                option_kinds
            );
            assert!(matches!(body.as_deref(), Some(RelPlan::Project { .. })));
        }
        other => panic!("expected CreateAsQuery, got {:?}", other),
    }
}

/// `CREATE MATERIALIZED VIEW … AS REPLICA OF v` (BigQuery): the
/// replica's rows are those of `v`, its body.
#[test]
fn create_view_replica_of_reads_the_view_it_replicates() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("CREATE MATERIALIZED VIEW mv AS REPLICA OF primary_db.public.mv");
    match plan {
        RelPlan::CreateAsQuery {
            kind,
            body,
            side_options,
            ..
        } => {
            match kind {
                CreateAsKind::View { materialized, .. } => assert!(materialized),
                other => panic!("expected View kind, got {:?}", other),
            }
            assert!(matches!(body.as_deref(), Some(RelPlan::Scan { .. })));
            let option_kinds: Vec<CreateSideOptionKind> =
                side_options.iter().map(|o| o.kind).collect();
            assert!(option_kinds.contains(&CreateSideOptionKind::ReplicaOf));
        }
        other => panic!("expected CreateAsQuery, got {:?}", other),
    }
}

/// The derived-facts walker must descend into `CreateAsQuery.body`
/// so base tables read by the body surface in `tables_read`. This
/// pins the `walk_rel_plan` arm.
#[test]
fn create_as_query_body_contributes_to_tables_read() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::ir::derived_facts::derive_facts_from_plan;
    let (plan, bindings) = lower_with_bindings("CREATE TABLE dst AS SELECT a FROM src");
    let facts = derive_facts_from_plan(
        "",
        &plan,
        &bindings,
        &crate::ir::catalog::FunctionCatalog::empty(),
    );
    let names: Vec<&str> = facts.tables_read.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["src"]);
}

// ── BindingTable side-table ─────────────────────────────────────

/// Collect every [`ColumnId`] reachable in a plan, walking both
/// relational structure and scalar expressions. Used by the
/// binding-coverage invariant test below.
fn collect_plan_column_ids(plan: &RelPlan) -> std::collections::BTreeSet<ColumnId> {
    use crate::ir::visitor::{walk_rel_plan, walk_scalar_expr, RelPlanVisitor};
    #[derive(Default)]
    struct Collect {
        ids: std::collections::BTreeSet<ColumnId>,
    }
    impl<'a> RelPlanVisitor<'a> for Collect {
        fn visit_rel_plan(&mut self, p: &'a RelPlan) {
            for id in p.output_schema() {
                self.ids.insert(id);
            }
            walk_rel_plan(self, p);
        }
        fn visit_scalar_expr(&mut self, e: &'a ScalarExpr) {
            if let ScalarExpr::Column { column, .. } = e {
                self.ids.insert(*column);
            }
            walk_scalar_expr(self, e);
        }
    }
    let mut c = Collect::default();
    c.visit_rel_plan(plan);
    c.ids
}

#[test]
fn bindings_populated_for_every_column_id() {
    let _folding = crate::ir::normalize::default_folding();
    // Exercises scan columns, projection outputs, aliases, a
    // filter referencing a column, and a derived-table wrapper.
    let src = "SELECT d.a AS aa, d.b FROM (SELECT a, b FROM t WHERE c = 1) d";
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _cat, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");

    let ids = collect_plan_column_ids(&plan);
    assert!(!ids.is_empty(), "plan must contain column ids");
    for id in &ids {
        assert!(
            bindings.get(*id).is_some(),
            "ColumnId {id:?} reachable in plan has no BindingTable entry"
        );
    }
    // Every recorded binding has a non-placeholder id (strictly
    // monotonic allocation invariant).
    for (id, b) in bindings.iter() {
        assert_eq!(*id, b.id, "binding table key must match binding.id");
    }

    // Meaningful display names: user-facing identifiers must be
    // recorded, not left empty. The outer projection alias `aa`,
    // the scan columns `a`, `b`, `c` all appear in the source
    // and must be recoverable from the binding table in their
    // normalized form (default Snowflake dialect → unquoted
    // identifiers fold to upper-case).
    let display_names: std::collections::BTreeSet<&str> = bindings
        .iter()
        .map(|(_, b)| b.display_name.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    for expected in ["AA", "A", "B", "C"] {
        assert!(
            display_names.contains(expected),
            "expected display_name `{expected}` missing from bindings; \
                 got: {display_names:?}"
        );
    }
}

/// The row shape and tail of the first SELECT block of `src`, lowered
/// in `dialect`.
fn lowered_block(
    src: &str,
    dialect: &dyn Dialect,
) -> (
    Option<super::super::plan::SelectAs>,
    Option<super::super::plan::BlockTail>,
) {
    struct FirstBlock(
        Option<(
            Option<super::super::plan::SelectAs>,
            Option<super::super::plan::BlockTail>,
        )>,
    );
    impl<'p> RelPlanVisitor<'p> for FirstBlock {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if self.0.is_some() {
                return;
            }
            if let RelPlan::Project {
                select_as, tail, ..
            } = plan
            {
                self.0 = Some((*select_as, tail.as_deref().cloned()));
                return;
            }
            walk_rel_plan(self, plan);
        }
    }
    let stmt = parse_one_with_dialect(src, dialect);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _, _, _) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    let mut first = FirstBlock(None);
    first.visit_rel_plan(&plan);
    first.0.expect("a SELECT block")
}

/// Every lock strength and wait form lowers onto the block's tail.
#[test]
fn for_update_clause_lowers_to_block_tail() {
    let _folding = crate::ir::normalize::default_folding();
    use super::super::plan::{RowLockStrength, RowLockWait};
    let pg = postgres();
    let lock = |src: &str| {
        let (_, tail) = lowered_block(src, pg.as_ref());
        let mut locking = tail.expect("a tail").locking;
        assert_eq!(locking.len(), 1, "{src}");
        locking.remove(0)
    };

    let plain = lock("SELECT a FROM t FOR UPDATE");
    assert_eq!(plain.strength, RowLockStrength::Update);
    assert!(matches!(plain.wait, RowLockWait::Wait));

    let share = lock("SELECT a FROM t FOR SHARE NOWAIT");
    assert_eq!(share.strength, RowLockStrength::Share);
    assert!(matches!(share.wait, RowLockWait::NoWait));

    let no_key = lock("SELECT a FROM t FOR NO KEY UPDATE SKIP LOCKED");
    assert_eq!(no_key.strength, RowLockStrength::NoKeyUpdate);
    assert!(matches!(no_key.wait, RowLockWait::SkipLocked));

    let key_share = lock("SELECT a FROM t FOR KEY SHARE OF t");
    assert_eq!(key_share.strength, RowLockStrength::KeyShare);
    assert_eq!(key_share.of.len(), 1, "OF clause table list must propagate");
}

/// A query that writes no clause after its rows has no tail.
#[test]
fn for_update_absent_yields_no_tail() {
    let _folding = crate::ir::normalize::default_folding();
    let pg = postgres();
    let (select_as, tail) = lowered_block("SELECT a FROM t", pg.as_ref());
    assert!(select_as.is_none());
    assert!(tail.is_none());
    assert!(lower_facts("SELECT 1").is_empty());
}

/// T-SQL `FOR JSON …` and `FOR XML …` lower onto the block's tail with
/// their format and mode.
#[test]
fn for_json_xml_clause_lowers_to_result_format() {
    let _folding = crate::ir::normalize::default_folding();
    use super::super::plan::{ResultFormatKind, ResultMode};
    let mssql = crate::dialect::mssql();
    let format = |src: &str| {
        let (_, tail) = lowered_block(src, mssql.as_ref());
        let format = tail.expect("a tail").result_format.expect("a format");
        (format.format, format.mode)
    };
    assert_eq!(
        format("SELECT a FROM t FOR JSON AUTO"),
        (ResultFormatKind::Json, Some(ResultMode::Auto))
    );
    assert_eq!(
        format("SELECT a FROM t FOR JSON PATH, ROOT('r'), INCLUDE_NULL_VALUES"),
        (ResultFormatKind::Json, Some(ResultMode::Path))
    );
    assert_eq!(
        format("SELECT a FROM t FOR XML RAW"),
        (ResultFormatKind::Xml, Some(ResultMode::Raw))
    );
    assert_eq!(
        format("SELECT a FROM t FOR XML PATH('row'), ELEMENTS"),
        (ResultFormatKind::Xml, Some(ResultMode::Path))
    );
}

/// A query with no FOR JSON/XML has no result format.
#[test]
fn for_json_xml_absent_yields_no_result_format() {
    let _folding = crate::ir::normalize::default_folding();
    let mssql = crate::dialect::mssql();
    let (_, tail) = lowered_block("SELECT a FROM t", mssql.as_ref());
    assert!(tail.and_then(|tail| tail.result_format).is_none());
}

/// `SELECT … INTO @v1, @v2` lowers each variable onto the block's tail.
#[test]
fn into_vars_lower_onto_block_tail() {
    let _folding = crate::ir::normalize::default_folding();
    let mssql = crate::dialect::mssql();
    let (_, tail) = lowered_block("SELECT a, b INTO @v1, @v2 FROM t", mssql.as_ref());
    let variables = tail.expect("a tail").into_variables;
    assert_eq!(
        variables.len(),
        2,
        "expected two INTO targets, got: {variables:?}"
    );
}

/// BigQuery `SELECT AS STRUCT` / `SELECT AS VALUE` lowers onto the
/// block.
#[test]
fn select_as_qualifier_lowers_onto_block() {
    let _folding = crate::ir::normalize::default_folding();
    use super::super::plan::SelectAs;
    let bq = crate::dialect::bigquery();
    let (select_as, _) = lowered_block("SELECT AS STRUCT a, b FROM t", bq.as_ref());
    assert_eq!(select_as, Some(SelectAs::Struct));
    let (select_as, _) = lowered_block("SELECT AS VALUE STRUCT(a, b) FROM t", bq.as_ref());
    assert_eq!(select_as, Some(SelectAs::Value));
}

/// Clause-level Jinja `{% if %} … {% endif %}`
/// fragments lower into
/// [`super::super::statement_facts::JinjaFragmentRef`] entries
/// preserving the AST `NodeId` and span. Uses the in-tree
/// fixture-style source — the parser's permissive Jinja
/// handling produces a `statement_fragments` list when the
/// fragment contains clause-level keywords.
#[test]
fn statement_fragments_lower_to_jinja_fragment_refs() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT a FROM t {% if cond %} WHERE a = 1 {% endif %}";
    let stmt = parse_one(src);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (_, _, _, facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    // The fragment is recorded only if the parser routed it as
    // a `statement_fragments` entry — which requires that the
    // Jinja block straddles a clause boundary the parser
    // recognizes. If the parser instead emitted opaque tokens
    // we accept that as a separate code path; this test
    // asserts the lowering propagates whatever the AST has.
    let ast_count = match &stmt {
        AstStmt::Select(s) => s.statement_fragments.len(),
        _ => 0,
    };
    assert_eq!(facts.jinja_fragments.len(), ast_count);
}

/// A query with neither partitioning nor query hints has none on its
/// block.
#[test]
fn partitioning_and_query_hints_absent_by_default() {
    let _folding = crate::ir::normalize::default_folding();
    let (_, tail) = lowered_block("SELECT a FROM t", crate::dialect::mssql().as_ref());
    assert!(tail.is_none());
}

// ─── Changes clause lowering ─────────────────────────────────────────

#[test]
fn changes_default_information_lowers_to_scan_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    // CHANGES(INFORMATION => DEFAULT) AT(TIMESTAMP => ...)
    let src = "SELECT * FROM t CHANGES(INFORMATION => DEFAULT) AT(TIMESTAMP => '2024-01-01')";
    let plan = lower(src);
    // Walk to the Scan through the Project wrapper.
    let scan = match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    };
    match scan {
        RelPlan::Scan { modifier, .. } => {
            let c = modifier.changes.expect("changes must be set");
            assert!(
                matches!(c.information, ChangesInformation::Default),
                "expected Default, got {:?}",
                c.information
            );
            assert!(c.at.is_some(), "at must be set");
            assert!(c.end.is_none(), "no END clause expected");
            assert!(
                matches!(
                    c.at,
                    Some(TimeTravel {
                        position: Some(crate::ir::plan::TimePosition::At),
                        point: Some(crate::ir::plan::TimePoint::Timestamp),
                        ..
                    })
                ),
                "expected AtTimestamp, got {:?}",
                c.at
            );
        }
        other => panic!("expected Scan, got {:?}", other),
    }
}

#[test]
fn changes_append_only_with_end_lowers_to_scan_modifier() {
    let _folding = crate::ir::normalize::default_folding();
    // CHANGES(INFORMATION => APPEND_ONLY) AT(...) END(...)
    let src = "SELECT * FROM t \
            CHANGES(INFORMATION => APPEND_ONLY) \
            AT(OFFSET => -3600) \
            END(STATEMENT => '8e5d0ca9-005e-44e6-b858-a8f5b37c5726')";
    let plan = lower(src);
    let scan = match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    };
    match scan {
        RelPlan::Scan { modifier, .. } => {
            let c = modifier.changes.expect("changes must be set");
            assert!(
                matches!(c.information, ChangesInformation::AppendOnly),
                "expected AppendOnly, got {:?}",
                c.information
            );
            assert!(
                matches!(
                    c.at,
                    Some(TimeTravel {
                        position: Some(crate::ir::plan::TimePosition::At),
                        point: Some(crate::ir::plan::TimePoint::Offset),
                        ..
                    })
                ),
                "expected AtOffset, got {:?}",
                c.at
            );
            assert!(
                matches!(
                    c.end,
                    Some(TimeTravel {
                        position: Some(crate::ir::plan::TimePosition::At),
                        point: Some(crate::ir::plan::TimePoint::Statement),
                        ..
                    })
                ),
                "expected AtStatement for end, got {:?}",
                c.end
            );
        }
        other => panic!("expected Scan, got {:?}", other),
    }
}

#[test]
fn changes_before_form_lowers_to_before_time_travel_variant() {
    let _folding = crate::ir::normalize::default_folding();
    // BEFORE(STATEMENT => ...) — the AT|BEFORE is_before flag
    let src = "SELECT * FROM t CHANGES(INFORMATION => DEFAULT) BEFORE(STATEMENT => '8e5d0ca9')";
    let plan = lower(src);
    let scan = match plan {
        RelPlan::Project { input, .. } => *input,
        other => panic!("expected Project, got {:?}", other),
    };
    match scan {
        RelPlan::Scan { modifier, .. } => {
            let c = modifier.changes.expect("changes must be set");
            assert!(
                matches!(
                    c.at,
                    Some(TimeTravel {
                        position: Some(crate::ir::plan::TimePosition::Before),
                        point: Some(crate::ir::plan::TimePoint::Statement),
                        ..
                    })
                ),
                "expected BeforeStatement, got {:?}",
                c.at
            );
        }
        other => panic!("expected Scan, got {:?}", other),
    }
}

#[test]
fn changes_strict_accepts_changes_clause() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM t CHANGES(INFORMATION => DEFAULT) AT(TIMESTAMP => '2024-01-01')";
    let stmt = parse_one(src);
    let plan =
        lower_query(&stmt, src, StrictMode::Strict).expect("Strict must accept CHANGES clause");
    assert!(matches!(plan, RelPlan::Project { .. }));
}

// ── Star catalog enumeration ───────────────────────────────────────

/// `SELECT * FROM t` with a catalog-index attached enumerates the
/// catalog columns into `ProjectItem::Expr` items during lowering.
/// The `Star` sentinel is preserved at the end of the items list.
/// `output_schema()` returns one `ColumnId` per catalog column.
#[test]
fn star_expands_from_catalog_unqualified() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::catalog::{
        CatalogColumn, CatalogDatabase, CatalogIdent, CatalogSchema, CatalogSnapshot, CatalogTable,
        CatalogTableKind,
    };

    let snapshot = CatalogSnapshot {
        definitions: Vec::new(),
        definitions_unread: Vec::new(),
        listed_at: None,
        schema_version: crate::CATALOG_SCHEMA_VERSION,
        listing: crate::catalog::CatalogListing::Inventory,
        generated_at: None,
        source: Some("star-catalog-test".to_string()),
        policies: vec![],
        policy_references: vec![],
        grants: None,
        provider: None,
        databases: vec![CatalogDatabase {
            name: CatalogIdent {
                name: "DB".to_string(),
            },
            schemas: vec![CatalogSchema {
                name: CatalogIdent {
                    name: "SCH".to_string(),
                },
                tables: vec![CatalogTable {
                    format: None,
                    name: CatalogIdent {
                        name: "ITEMS".to_string(),
                    },
                    kind: CatalogTableKind::Table,
                    columns: vec![
                        CatalogColumn {
                            declared: Default::default(),
                            name: CatalogIdent {
                                name: "ID".to_string(),
                            },
                            data_type: Some("NUMBER".to_string()),
                            nullable: Some(false),
                            tags: vec![],
                        },
                        CatalogColumn {
                            declared: Default::default(),
                            name: CatalogIdent {
                                name: "NAME".to_string(),
                            },
                            data_type: Some("VARCHAR".to_string()),
                            nullable: Some(true),
                            tags: vec![],
                        },
                        CatalogColumn {
                            declared: Default::default(),
                            name: CatalogIdent {
                                name: "PRICE".to_string(),
                            },
                            data_type: Some("NUMBER".to_string()),
                            nullable: Some(true),
                            tags: vec![],
                        },
                    ],
                    row_count_estimate: None,
                    row_count_estimate_as_of: None,
                    bytes_estimate: None,
                    bytes_estimate_as_of: None,
                    constraints: vec![],
                    comment: None,
                    tags: vec![],
                    columns_in_order: true,
                }],
            }],
        }],
    };
    let catalog = CatalogIndex::from_snapshot(snapshot).expect("valid catalog");

    let src = "SELECT * FROM DB.SCH.ITEMS";
    let stmt = parse_one(src);
    let catalog_fn = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog_fn,
        &session,
        Some(&catalog),
    )
    .expect("lower");

    let items = match &plan {
        RelPlan::Project { items, .. } => items,
        other => panic!("expected Project, got {:?}", other),
    };

    // Three Expr items + one Star sentinel.
    assert_eq!(
        items.len(),
        4,
        "expect 3 catalog-expanded Expr items + 1 Star sentinel"
    );
    let expr_items: Vec<_> = items
        .iter()
        .filter(|it| matches!(it, ProjectItem::Expr(_)))
        .collect();
    assert_eq!(expr_items.len(), 3, "expect 3 Expr items from catalog");
    assert!(
        matches!(items.last(), Some(ProjectItem::Star(_))),
        "Star sentinel must be last"
    );

    // output_schema() returns exactly the 3 catalog-expanded ColumnIds.
    let schema = plan.output_schema();
    assert_eq!(
        schema.len(),
        3,
        "output_schema() must return one id per catalog column"
    );

    // The binding table carries the catalog column names as display
    // names on the Expr outputs.
    let expr_display_names: Vec<String> = expr_items
        .iter()
        .map(|it| match it {
            ProjectItem::Expr(e) => bindings
                .get(e.output)
                .map(|b| b.display_name.to_string())
                .unwrap_or_default(),
            ProjectItem::Star(_) => unreachable!(),
        })
        .collect();
    assert_eq!(
        expr_display_names,
        vec!["ID", "NAME", "PRICE"],
        "catalog column names must appear as display names"
    );

    // The scan lists the catalog-allocated ids once the statement
    // is lowered.
    let scan_columns = match &plan {
        RelPlan::Project { input, .. } => match input.as_ref() {
            RelPlan::Scan { columns, .. } => columns.clone(),
            other => panic!("expected Scan under Project, got {:?}", other),
        },
        other => panic!("expected Project, got {:?}", other),
    };
    assert_eq!(
        scan_columns.len(),
        3,
        "Scan.columns must contain the 3 catalog-allocated ColumnIds"
    );
}

/// `SELECT t.* FROM DB.SCH.ITEMS t` with a qualifier expands only
/// that source's catalog columns.
#[test]
fn star_expands_from_catalog_qualified() {
    let _folding = crate::ir::normalize::default_folding();
    use crate::catalog::{
        CatalogColumn, CatalogDatabase, CatalogIdent, CatalogSchema, CatalogSnapshot, CatalogTable,
        CatalogTableKind,
    };

    let snapshot = CatalogSnapshot {
        definitions: Vec::new(),
        definitions_unread: Vec::new(),
        listed_at: None,
        schema_version: crate::CATALOG_SCHEMA_VERSION,
        listing: crate::catalog::CatalogListing::Inventory,
        generated_at: None,
        source: Some("star-catalog-qualified-test".to_string()),
        policies: vec![],
        policy_references: vec![],
        grants: None,
        provider: None,
        databases: vec![CatalogDatabase {
            name: CatalogIdent {
                name: "DB".to_string(),
            },
            schemas: vec![CatalogSchema {
                name: CatalogIdent {
                    name: "SCH".to_string(),
                },
                tables: vec![CatalogTable {
                    format: None,
                    name: CatalogIdent {
                        name: "ITEMS".to_string(),
                    },
                    kind: CatalogTableKind::Table,
                    columns: vec![
                        CatalogColumn {
                            declared: Default::default(),
                            name: CatalogIdent {
                                name: "ID".to_string(),
                            },
                            data_type: Some("NUMBER".to_string()),
                            nullable: None,
                            tags: vec![],
                        },
                        CatalogColumn {
                            declared: Default::default(),
                            name: CatalogIdent {
                                name: "LABEL".to_string(),
                            },
                            data_type: Some("VARCHAR".to_string()),
                            nullable: None,
                            tags: vec![],
                        },
                    ],
                    row_count_estimate: None,
                    row_count_estimate_as_of: None,
                    bytes_estimate: None,
                    bytes_estimate_as_of: None,
                    constraints: vec![],
                    comment: None,
                    tags: vec![],
                    columns_in_order: true,
                }],
            }],
        }],
    };
    let catalog = CatalogIndex::from_snapshot(snapshot).expect("valid catalog");

    let src = "SELECT t.* FROM DB.SCH.ITEMS AS t";
    let stmt = parse_one(src);
    let catalog_fn = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _ctx, _bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog_fn,
        &session,
        Some(&catalog),
    )
    .expect("lower");

    let items = match &plan {
        RelPlan::Project { items, .. } => items,
        other => panic!("expected Project, got {:?}", other),
    };

    // Two catalog columns + Star sentinel.
    assert_eq!(
        items.len(),
        3,
        "expect 2 catalog-expanded Expr items + 1 Star sentinel"
    );
    assert_eq!(
        items
            .iter()
            .filter(|it| matches!(it, ProjectItem::Expr(_)))
            .count(),
        2
    );
    assert!(matches!(items.last(), Some(ProjectItem::Star(_))));
    assert_eq!(
        plan.output_schema().len(),
        2,
        "output_schema() returns two ColumnIds for the two catalog columns"
    );
}

/// Without a catalog index, `SELECT *` still preserves the Star
/// sentinel.
#[test]
fn star_without_catalog_preserves_star_sentinel() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT * FROM t");
    let items = match &plan {
        RelPlan::Project { items, .. } => items,
        other => panic!("expected Project, got {:?}", other),
    };
    assert_eq!(items.len(), 1, "only Star sentinel without catalog");
    assert!(matches!(items[0], ProjectItem::Star(_)));
    assert!(
        plan.output_schema().is_empty(),
        "output_schema() must be empty without catalog enumeration"
    );
}

/// `src` lowered with a catalog that lists `ANALYTICS.PUBLIC.USERS`
/// (`ID`, `NAME`).
fn lower_with_users_catalog(src: &str) -> RelPlan {
    lower_with_users_catalog_and_bindings(src).0
}

/// As [`lower_with_users_catalog`], with the catalog sidecar and the
/// bindings.
fn lower_with_users_catalog_and_bindings(
    src: &str,
) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    lower_with_catalog_tables(src, &[("USERS", &["ID", "NAME"])])
}

/// `src` lowered with a catalog that lists each of `tables`, a name
/// and its columns, under `ANALYTICS.PUBLIC`.
fn lower_with_catalog_tables(
    src: &str,
    tables: &[(&str, &[&str])],
) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    lower_with_catalog_schemas(src, &SessionContext::default(), &[("PUBLIC", tables)])
}

/// A schema's name and its tables, each a name and its columns.
type SchemaSpec<'a> = (&'a str, &'a [(&'a str, &'a [&'a str])]);

/// `src` lowered under `session` with a catalog that lists each of
/// `schemas` of `ANALYTICS`, a name and its tables, each a name and
/// its columns.
fn lower_with_catalog_schemas(
    src: &str,
    session: &SessionContext,
    schemas: &[SchemaSpec<'_>],
) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    lower_stmt_with_catalog_schemas(&parse_one(src), src, session, schemas)
}

/// `stmt`, parsed from `src`, lowered as
/// [`lower_with_catalog_schemas`] lowers a statement.
fn lower_stmt_with_catalog_schemas(
    stmt: &AstStmt,
    src: &str,
    session: &SessionContext,
    schemas: &[SchemaSpec<'_>],
) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    use crate::catalog::{
        CatalogColumn, CatalogDatabase, CatalogIdent, CatalogSchema, CatalogSnapshot, CatalogTable,
        CatalogTableKind,
    };
    let column = |name: &str| CatalogColumn {
        declared: Default::default(),
        name: CatalogIdent {
            name: name.to_string(),
        },
        data_type: Some("NUMBER".to_string()),
        nullable: Some(true),
        tags: vec![],
    };
    let snapshot = CatalogSnapshot {
        definitions: Vec::new(),
        definitions_unread: Vec::new(),
        listed_at: None,
        schema_version: crate::CATALOG_SCHEMA_VERSION,
        listing: crate::catalog::CatalogListing::Inventory,
        generated_at: None,
        source: Some("star-sources-test".to_string()),
        policies: vec![],
        policy_references: vec![],
        grants: None,
        provider: None,
        databases: vec![CatalogDatabase {
            name: CatalogIdent {
                name: "ANALYTICS".to_string(),
            },
            schemas: schemas
                .iter()
                .map(|(schema, tables)| CatalogSchema {
                    name: CatalogIdent {
                        name: schema.to_string(),
                    },
                    tables: tables
                        .iter()
                        .map(|(name, columns)| CatalogTable {
                            format: None,
                            name: CatalogIdent {
                                name: name.to_string(),
                            },
                            kind: CatalogTableKind::Table,
                            columns: columns.iter().map(|name| column(name)).collect(),
                            row_count_estimate: None,
                            row_count_estimate_as_of: None,
                            bytes_estimate: None,
                            bytes_estimate_as_of: None,
                            constraints: vec![],
                            comment: None,
                            tags: vec![],
                            columns_in_order: true,
                        })
                        .collect(),
                })
                .collect(),
        }],
    };
    let catalog = CatalogIndex::from_snapshot(snapshot).expect("valid catalog");
    let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let (plan, catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        stmt,
        src,
        StrictMode::Permissive,
        &functions,
        session,
        Some(&catalog),
    )
    .expect("lower");
    (plan, catalog_ctx, bindings)
}

/// `src` lowered with the catalog made from the tag `pii` on
/// `analytics.app.users.email` alone, which names that one column.
fn lower_with_tag_catalog(src: &str) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    lower_with_tags(src, &[("analytics.app.users", "email")])
}

#[test]
fn a_catalog_of_named_columns_says_nothing_of_what_it_does_not_name() {
    use crate::ir::catalog_context::CatalogContext;
    let _folding = crate::ir::normalize::default_folding();
    // A table it does not name has no outcome.
    let (plan, catalog, _) = lower_with_tag_catalog("SELECT id FROM analytics.app.orders");
    let (_, input) = item_reads_and_input(&plan);
    let RelPlan::Scan { table, .. } = input else {
        panic!("expected a Scan, got {input:#?}");
    };
    assert_eq!(catalog.table_in_catalog(table), None, "{plan:#?}");
    // A table it names is there; no column of it has an outcome, and
    // the named one keeps its tag.
    let (plan, catalog, bindings) =
        lower_with_tag_catalog("SELECT id, email FROM analytics.app.users");
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::Scan { table, .. } = input else {
        panic!("expected a Scan, got {input:#?}");
    };
    assert_eq!(catalog.table_in_catalog(table), Some(true), "{plan:#?}");
    assert_eq!(display_names(&reads, &bindings), vec!["ID", "EMAIL"]);
    assert_eq!(catalog.column_in_catalog(reads[0]), None);
    assert_eq!(catalog.column_in_catalog(reads[1]), None);
    let tags = |column: ColumnId| -> Vec<String> {
        catalog
            .column_metadata(column)
            .map(|metadata| {
                metadata
                    .tags
                    .iter()
                    .map(|tag| tag.qualified_name.clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(tags(reads[0]), Vec::<String>::new());
    assert_eq!(tags(reads[1]), vec!["pii"]);
    // A star lists the one column it names, and no other.
    let plan = lower_with_tag_catalog("SELECT * FROM analytics.app.users").0;
    assert_eq!(plan.output_schema().len(), 1, "{plan:#?}");
    assert!(!the_star(&plan).complete, "{plan:#?}");
}

/// `src` lowered with the catalog made from the tag `pii` on each of
/// `tagged`, a table's full name and a column of it, which names
/// those columns alone.
fn lower_with_tags(
    src: &str,
    tagged: &[(&str, &str)],
) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    let overlay: Vec<crate::catalog::ColumnTagOverlay> = tagged
        .iter()
        .map(|(table, column)| crate::catalog::ColumnTagOverlay {
            full_ref: table.to_string(),
            column: column.to_string(),
            tag_names: vec!["pii".to_string()],
        })
        .collect();
    let snapshot = crate::catalog::CatalogSnapshot::from_source_column_tags(
        &overlay,
        None,
        &*crate::catalog::default_provider(),
    );
    let catalog = CatalogIndex::from_snapshot(snapshot).expect("valid catalog");
    let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let (plan, catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &parse_one(src),
        src,
        StrictMode::Permissive,
        &functions,
        &SessionContext::default(),
        Some(&catalog),
    )
    .expect("lower");
    (plan, catalog_ctx, bindings)
}

/// The tags the catalog sidecar `catalog` holds for `column`.
fn column_tags(catalog: &IndexedCatalogContext, column: ColumnId) -> Vec<String> {
    use crate::ir::catalog_context::CatalogContext;
    catalog
        .column_metadata(column)
        .map(|metadata| {
            metadata
                .tags
                .iter()
                .map(|tag| tag.qualified_name.clone())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_column_a_catalog_of_named_columns_names_is_its_tables() {
    let _folding = crate::ir::normalize::default_folding();
    const USERS: &str = "analytics.app.users";
    const CUSTOMERS: &str = "analytics.app.customers";
    // Read by its name alone beside a table it does not name, the
    // named column is its table's.
    for sql in [
        format!("SELECT email FROM {USERS} u JOIN {CUSTOMERS} c ON u.id = c.id"),
        format!("SELECT email FROM {USERS} u JOIN {CUSTOMERS} c USING (id)"),
        format!("SELECT email FROM {USERS} NATURAL JOIN {CUSTOMERS}"),
        format!("SELECT email FROM {CUSTOMERS} NATURAL LEFT JOIN {USERS}"),
    ] {
        let (plan, catalog, _) = lower_with_tags(&sql, &[(USERS, "email")]);
        let (reads, _) = item_reads_and_input(&plan);
        assert_eq!(
            column_tags(&catalog, reads[0]),
            vec!["pii"],
            "{sql}: {plan:#?}"
        );
        assert!(!catalog.column_is_ambiguous(reads[0]), "{sql}: {plan:#?}");
    }
    // Named on both sides, a `NATURAL` join merges it.
    let tagged = [(USERS, "email"), (CUSTOMERS, "email")];
    let sql = format!("SELECT email FROM {USERS} NATURAL JOIN {CUSTOMERS}");
    let (plan, catalog, bindings) = lower_with_tags(&sql, &tagged);
    let (reads, _) = item_reads_and_input(&plan);
    assert!(!catalog.column_is_ambiguous(reads[0]), "{plan:#?}");
    assert!(
        matches!(
            bindings.get(reads[0]).map(|binding| &binding.origin),
            Some(ColumnOrigin::Merged { .. })
        ),
        "{plan:#?}"
    );
    // Named on both sides and merged by neither, it is ambiguous.
    let sql = format!("SELECT email FROM {USERS} u JOIN {CUSTOMERS} c ON u.id = c.id");
    let (plan, catalog, _) = lower_with_tags(&sql, &tagged);
    let (reads, _) = item_reads_and_input(&plan);
    assert!(catalog.column_is_ambiguous(reads[0]), "{plan:#?}");
}

#[test]
fn a_catalog_of_named_columns_says_nothing_of_a_tables_kind() {
    let _folding = crate::ir::normalize::default_folding();
    let sql = "SELECT email FROM analytics.app.users";
    let (plan, catalog, _) = lower_with_tags(sql, &[("analytics.app.users", "email")]);
    let (_, input) = item_reads_and_input(&plan);
    let RelPlan::Scan { table, .. } = input else {
        panic!("expected a Scan, got {input:#?}");
    };
    assert_eq!(catalog.table_kind(table), None, "{plan:#?}");
    // An inventory says it.
    let (plan, catalog, _) =
        lower_with_users_catalog_and_bindings("SELECT name FROM analytics.public.users");
    let (_, input) = item_reads_and_input(&plan);
    let RelPlan::Scan { table, .. } = input else {
        panic!("expected a Scan, got {input:#?}");
    };
    assert_eq!(
        catalog.table_kind(table),
        Some(super::super::IrTableKind::Table),
        "{plan:#?}"
    );
}

/// The node of the last scan of a table named `name` in `plan`.
fn scan_of(plan: &RelPlan, name: &str) -> Option<crate::ast::NodeId> {
    struct Scans<'n>(&'n str, Option<crate::ast::NodeId>);
    impl<'a> RelPlanVisitor<'a> for Scans<'_> {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::Scan { table, node_id, .. } = plan {
                if table.name.eq_ignore_ascii_case(self.0) {
                    self.1 = Some(*node_id);
                }
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut scans = Scans(name, None);
    scans.visit_rel_plan(plan);
    scans.1
}

/// The expression items of the `Project` `plan`, in order.
fn expr_items(plan: &RelPlan) -> Vec<&ProjectExpr> {
    let RelPlan::Project { items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(item) => Some(item),
            ProjectItem::Star(_) => None,
        })
        .collect()
}

#[test]
fn a_star_over_a_table_whose_catalog_names_some_columns_lists_them_and_stays_open() {
    let _folding = crate::ir::normalize::default_folding();
    const USERS: &str = "analytics.app.users";
    let tagged = [("analytics.app.users", "email")];
    for (sql, items, unplaced, placed) in [
        (format!("SELECT * FROM {USERS}"), 1, 1, 0),
        (format!("SELECT u.* FROM {USERS} u"), 1, 1, 0),
        (format!("SELECT *, id FROM {USERS}"), 2, 1, 0),
        // A source that lists every column places its own, before the
        // table's; after it, nothing is placed.
        (
            format!("SELECT * FROM (SELECT 1 AS k) d JOIN {USERS} u ON TRUE"),
            2,
            1,
            1,
        ),
        (
            format!("SELECT * FROM {USERS} u JOIN (SELECT 1 AS k) d ON TRUE"),
            2,
            2,
            0,
        ),
    ] {
        let (plan, catalog, _) = lower_with_tags(&sql, &tagged);
        let star = the_star(&plan);
        assert!(!star.complete, "{sql}: {plan:#?}");
        assert_eq!(star.unplaced, unplaced, "{sql}: {plan:#?}");
        let users = scan_of(&plan, "users");
        assert!(
            users.is_some_and(|users| !star.enumerated.contains(&users)),
            "{sql}: {plan:#?}"
        );
        let expr_items = expr_items(&plan);
        assert_eq!(expr_items.len(), items, "{sql}: {plan:#?}");
        let tainted: Vec<Vec<String>> = expr_items
            .iter()
            .map(|item| {
                columns_read(&item.expr)
                    .into_iter()
                    .flat_map(|column| column_tags(&catalog, column))
                    .collect()
            })
            .collect();
        assert!(
            tainted.iter().filter(|tags| *tags == &["pii"]).count() == 1,
            "{sql}: {tainted:?}"
        );
        let positions = plan.positional_columns();
        assert!(positions.rest.is_open(), "{sql}: {positions:?}");
        assert_eq!(positions.known.len(), placed, "{sql}: {positions:?}");
    }
    // Left out by name, the named column leaves the star nothing it
    // knows of.
    let (plan, _, _) = lower_with_tags(&format!("SELECT * EXCLUDE (email) FROM {USERS}"), &tagged);
    assert!(expr_items(&plan).is_empty(), "{plan:#?}");
    assert!(!the_star(&plan).complete, "{plan:#?}");
    // A body over such a star lists the column and stays open.
    for sql in [
        format!("WITH c AS (SELECT * FROM {USERS}) SELECT * FROM c"),
        format!("SELECT * FROM (SELECT * FROM {USERS}) d"),
    ] {
        let (plan, _, _) = lower_with_tags(&sql, &tagged);
        let outer = match &plan {
            RelPlan::WithScope { body, .. } => body.as_ref(),
            other => other,
        };
        assert_eq!(expr_items(outer).len(), 1, "{sql}: {plan:#?}");
        assert!(!the_star(outer).complete, "{sql}: {plan:#?}");
    }
    // A set operation takes no arity from it, and no column of it at a
    // position.
    let sql = format!("SELECT * FROM {USERS} UNION ALL SELECT * FROM {USERS}");
    let (plan, _, _) = lower_with_tags(&sql, &tagged);
    let positions = plan.positional_columns();
    assert!(
        positions.known.is_empty() && positions.rest.is_open(),
        "{sql}: {positions:?}"
    );
    let sql = format!("SELECT * FROM {USERS} UNION ALL SELECT 'x'");
    let (plan, _, bindings) = lower_with_tags(&sql, &tagged);
    let [only] = plan.positional_columns().known[..] else {
        panic!("expected the closed branch's one column: {plan:#?}");
    };
    let inputs = match bindings.get(only).map(|binding| &binding.origin) {
        Some(ColumnOrigin::SetOp { inputs }) => inputs.len(),
        other => panic!("expected a set operation's column, got {other:#?}"),
    };
    assert_eq!(inputs, 1, "{plan:#?}");
    // An INSERT with no column list pairs no column of its target with
    // it.
    let sql = format!("INSERT INTO analytics.app.archive SELECT * FROM {USERS}");
    let (plan, _, _) = lower_with_tags(&sql, &[("analytics.app.archive", "contact"), tagged[0]]);
    let RelPlan::Insert {
        target_columns,
        source: InsertSource::Query(source),
        ..
    } = &plan
    else {
        panic!("expected an INSERT of a query, got {plan:#?}");
    };
    assert!(target_columns.is_empty(), "{plan:#?}");
    let positions = source.positional_columns();
    assert!(
        positions.known.is_empty() && positions.rest.is_open(),
        "{plan:#?}"
    );
}

/// The one star of the `Project` `plan`.
fn the_star(plan: &RelPlan) -> &ProjectStar {
    let RelPlan::Project { items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let mut stars = items.iter().filter_map(|item| match item {
        ProjectItem::Star(star) => Some(star),
        ProjectItem::Expr(_) => None,
    });
    match (stars.next(), stars.next()) {
        (Some(star), None) => star,
        (None, _) | (Some(_), Some(_)) => panic!("expected one star, got {items:#?}"),
    }
}

#[test]
fn a_catalog_expanded_star_records_its_source() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower_with_users_catalog("SELECT * FROM analytics.public.users");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Scan { node_id, .. } = input.as_ref() else {
        panic!("expected Scan under the Project, got {input:#?}");
    };
    assert_eq!(the_star(&plan).enumerated, vec![*node_id], "{plan:#?}");
}

#[test]
fn an_unexpanded_star_records_nothing() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT * FROM users");
    assert!(the_star(&plan).enumerated.is_empty(), "{plan:#?}");
}

#[test]
fn a_complete_star_says_so() {
    let _folding = crate::ir::normalize::default_folding();
    for complete in [
        "SELECT DISTINCT * FROM (SELECT name FROM users) d",
        "SELECT d.* FROM (SELECT name FROM users) d JOIN x ON x.name = d.name",
        "SELECT * EXCLUDE (name) FROM (SELECT id, name FROM users) d",
    ] {
        let plan = lower(complete);
        assert!(the_star(&plan).complete, "{complete}: {plan:#?}");
    }
    let plan = lower_with_users_catalog("SELECT * FROM analytics.public.users");
    assert!(the_star(&plan).complete, "{plan:#?}");
    for incomplete in [
        "SELECT DISTINCT * FROM users",
        "SELECT u.* FROM users u",
        "SELECT * FROM (SELECT name FROM users) d JOIN x ON x.name = d.name",
        "SELECT * FROM (SELECT a, * FROM t) d",
        "SELECT nobody.* FROM (SELECT name FROM users) d",
        "SELECT payload.* FROM (SELECT payload FROM users) d",
    ] {
        let plan = lower(incomplete);
        assert!(!the_star(&plan).complete, "{incomplete}: {plan:#?}");
    }
}

// A star over a table whose catalog lists every column without
// recording their order is complete, and places none of them: its
// columns are listed at positions the plan does not know, as is every
// item after it. Where the catalog records the order, it places them.
#[test]
fn a_star_over_a_table_whose_order_is_not_known_lists_its_columns_and_places_none() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT 1 AS one, *, 2 AS two FROM analytics.public.users";
    let (plan, _, bindings) =
        lower_with_unordered_catalog_tables(src, &[("USERS", &["ID", "NAME"])]);
    assert_identity(&plan, &bindings);
    let star = the_star(&plan);
    assert!(star.complete, "{plan:#?}");
    assert_eq!((star.unordered, star.unplaced), (2, 0), "{plan:#?}");
    let positions = plan.positional_columns();
    assert_eq!(positions.known.len(), 1, "{positions:?}");
    assert!(
        matches!(&positions.rest, Unplaced::Listed(listed) if listed.len() == 3),
        "{positions:?}"
    );
    assert!(positions.lists_every_column() && !positions.places_every_column());
    assert_eq!(positions.count(), Some(4));
    assert_eq!(positions.at(1), Position::Unknown);
    assert_eq!(positions.at(4), Position::Absent);
    let (plan, _, bindings) = lower_with_catalog_tables(src, &[("USERS", &["ID", "NAME"])]);
    assert_identity(&plan, &bindings);
    let star = the_star(&plan);
    assert_eq!((star.complete, star.unordered, star.unplaced), (true, 0, 0));
    let positions = plan.positional_columns();
    assert_eq!(positions.known.len(), 4, "{positions:?}");
    assert!(positions.places_every_column(), "{positions:?}");
}

#[test]
fn a_star_over_mixed_sources_records_the_ones_it_expanded() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower_with_users_catalog(
        "SELECT * FROM analytics.public.users u JOIN unknown_table x ON x.id = u.id",
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Join { left, .. } = input.as_ref() else {
        panic!("expected Join under the Project, got {input:#?}");
    };
    let RelPlan::Scan { node_id: users, .. } = left.as_ref() else {
        panic!("expected the users Scan on the left, got {left:#?}");
    };
    assert_eq!(the_star(&plan).enumerated, vec![*users], "{plan:#?}");
}

#[test]
fn a_star_does_not_record_a_reference_over_an_unexpanded_star() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("WITH c AS (SELECT a, * FROM t) SELECT * FROM c");
    let RelPlan::WithScope { body, .. } = &plan else {
        panic!("expected WithScope, got {plan:#?}");
    };
    assert!(the_star(body).enumerated.is_empty(), "{plan:#?}");
    let plan = lower("SELECT * FROM (SELECT a, * FROM t) d");
    assert!(the_star(&plan).enumerated.is_empty(), "{plan:#?}");
}

#[test]
fn a_star_records_a_closed_reference_beside_an_open_source() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT * FROM (SELECT a FROM t) d JOIN x ON d.a = x.a");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Join { left, .. } = input.as_ref() else {
        panic!("expected Join under the Project, got {input:#?}");
    };
    let RelPlan::DerivedTable {
        node_id: derived, ..
    } = left.as_ref()
    else {
        panic!("expected the DerivedTable on the left, got {left:#?}");
    };
    assert_eq!(the_star(&plan).enumerated, vec![*derived], "{plan:#?}");
}

#[test]
fn a_star_over_a_pivot_records_the_source_whose_columns_pass() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT * FROM (SELECT k, v, g FROM t) PIVOT (SUM(v) FOR k IN ('a', 'b')) p");
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Pivot { input, .. } = input.as_ref() else {
        panic!("expected Pivot under the Project, got {input:#?}");
    };
    let RelPlan::DerivedTable {
        node_id: derived, ..
    } = input.as_ref()
    else {
        panic!("expected a DerivedTable under the Pivot, got {input:#?}");
    };
    // `g`, the two pivot outputs, the star.
    assert_eq!(items.len(), 4, "{plan:#?}");
    assert_eq!(the_star(&plan).enumerated, vec![*derived], "{plan:#?}");
}

#[test]
fn a_star_over_a_match_recognize_records_its_input_source() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "SELECT * FROM (SELECT a, b FROM t) MATCH_RECOGNIZE (PARTITION BY a ORDER BY b \
             MEASURES COUNT(*) AS c ALL ROWS PER MATCH PATTERN (x+) DEFINE x AS b > 0)",
    );
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::MatchRecognize { input, .. } = input.as_ref() else {
        panic!("expected MatchRecognize under the Project, got {input:#?}");
    };
    let RelPlan::DerivedTable {
        node_id: derived, ..
    } = input.as_ref()
    else {
        panic!("expected a DerivedTable under the MatchRecognize, got {input:#?}");
    };
    // `a`, `b`, the measure, the star.
    assert_eq!(items.len(), 4, "{plan:#?}");
    assert_eq!(the_star(&plan).enumerated, vec![*derived], "{plan:#?}");
}

#[test]
fn a_star_whose_qualifier_names_no_source_of_its_block_is_unexpanded() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT * FROM a, LATERAL (SELECT a.*, b.k FROM b) d");
    assert!(the_star(&plan).enumerated.is_empty(), "{plan:#?}");
}

#[test]
fn a_star_does_not_record_a_recursive_bindings_reference_to_itself() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT * FROM r) SELECT * FROM r",
        "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL \
             SELECT * FROM r JOIN x ON x.n = r.n) SELECT * FROM r",
    ] {
        let plan = lower(src);
        let (ctes, body) = with_scope(&plan);
        let [binding] = ctes else {
            panic!("expected one binding, got {ctes:#?}");
        };
        let CteBody::Recursive { step, .. } = &binding.body else {
            panic!("expected a recursive body, got {:#?}", binding.body);
        };
        assert!(the_star(step).enumerated.is_empty(), "{plan:#?}");
        assert!(the_star(body).enumerated.is_empty(), "{plan:#?}");
    }
    // A step without a star leaves the body closed.
    let plan =
        lower("WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r) SELECT * FROM r");
    let (_, body) = with_scope(&plan);
    let RelPlan::Project { input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::CteRef {
        node_id: reference, ..
    } = input.as_ref()
    else {
        panic!("expected a CteRef under the Project, got {input:#?}");
    };
    assert_eq!(the_star(body).enumerated, vec![*reference], "{plan:#?}");
}

/// The predicate and the input of `plan`, a `WHERE` filter.
fn where_filter(plan: &RelPlan) -> (&ScalarExpr, &RelPlan) {
    let RelPlan::Filter {
        input,
        predicate,
        kind: FilterKind::Where,
        ..
    } = plan
    else {
        panic!("expected a WHERE Filter, got {plan:#?}");
    };
    (predicate, input)
}

/// The columns `plan`, a `Scan`, lists.
fn scanned(plan: &RelPlan) -> &[ColumnId] {
    let RelPlan::Scan { columns, .. } = plan else {
        panic!("expected a Scan, got {plan:#?}");
    };
    columns
}

#[test]
fn a_where_on_a_key_alias_stays_below_the_aggregate() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT status AS s, COUNT(*) FROM users WHERE s IS NOT NULL GROUP BY ROLLUP(status)",
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input,
        grouping: GroupingSpec::Rollup(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected a rollup Aggregate under the Project, got {input:#?}");
    };
    let (predicate, scan) = where_filter(input);
    let reads = columns_read(predicate);
    assert_eq!(
        display_names(&reads, &bindings),
        vec!["STATUS"],
        "{plan:#?}"
    );
    assert!(scanned(scan).contains(&reads[0]), "{plan:#?}");
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert_eq!(columns_read(&key.expr), reads, "{plan:#?}");
}

#[test]
fn a_where_on_an_alias_a_key_took_reads_the_keys_input() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT LOWER(email) AS e, COUNT(*) FROM users WHERE e = 'a' GROUP BY 1",
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let RelPlan::Aggregate { input, .. } = input.as_ref() else {
        panic!("expected Aggregate under the Project, got {input:#?}");
    };
    // The predicate reads the column the filter computes from the
    // key's input.
    let (predicate, scan) = where_filter(input);
    let (computed, _) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(columns_read(predicate), vec![item.output], "{plan:#?}");
    let reads = columns_read(&item.expr);
    assert_eq!(display_names(&reads, &bindings), vec!["EMAIL"], "{plan:#?}");
    assert!(scanned(scan).contains(&reads[0]), "{plan:#?}");
}

/// Checks that the root of `src`'s plan is a `WHERE` filter over the
/// block's `Project` that reads one column, an output of the
/// `Project`, and that the plan holds no nested plan twice.
fn assert_where_filters_the_output(src: &str) {
    let (plan, bindings) = lower_with_bindings(src);
    let (predicate, project) = where_filter(&plan);
    let RelPlan::Project { items, .. } = project else {
        panic!("{src}: expected Project under the Filter, got {plan:#?}");
    };
    let outputs: Vec<ColumnId> = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(e) => Some(e.output),
            ProjectItem::Star(_) => None,
        })
        .collect();
    let reads = columns_read(predicate);
    assert!(
        reads.len() == 1 && outputs.contains(&reads[0]),
        "{src}: {plan:#?}"
    );
    let copies: Vec<_> = crate::ir::plan_identity::check_plan_identity(&plan, &bindings)
        .into_iter()
        .filter(|v| v.check == crate::ir::plan_identity::IdentityCheck::NoCopies)
        .collect();
    assert!(copies.is_empty(), "{src}: {copies:?}\n{plan:#?}");
    assert!(nested_plan_count(&plan) <= 1, "{src}: {plan:#?}");
}

#[test]
fn a_where_on_an_alias_filters_the_output_where_nothing_stands_between() {
    let _folding = crate::ir::normalize::default_folding();
    // Neither an `Aggregate` nor a `Window` between the block's
    // input and its projection.
    for src in [
        "SELECT a + 1 AS x FROM t WHERE x > 0",
        "SELECT a AS x, x + 1 AS y FROM t WHERE y > 0",
        "SELECT (SELECT MAX(v) FROM u) AS m FROM t WHERE m > 0",
    ] {
        assert_where_filters_the_output(src);
    }
}

#[test]
fn a_where_on_an_alias_is_read_below_a_window() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT a + 1 AS x, ROW_NUMBER() OVER (ORDER BY a) AS rn FROM t WHERE x > 0",
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let RelPlan::Window { input, .. } = input.as_ref() else {
        panic!("expected Window under the Project, got {input:#?}");
    };
    // The predicate reads the column the filter computes from the
    // block's input.
    let (predicate, scan) = where_filter(input);
    let (computed, _) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(columns_read(predicate), vec![item.output], "{plan:#?}");
    let reads = columns_read(&item.expr);
    assert_eq!(display_names(&reads, &bindings), vec!["A"], "{plan:#?}");
    assert!(scanned(scan).contains(&reads[0]), "{plan:#?}");
}

#[test]
fn a_where_on_a_window_alias_stays_above_the_projection() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT ROW_NUMBER() OVER (ORDER BY a) AS rn FROM t WHERE rn = 1",
        // Through a later alias.
        "SELECT ROW_NUMBER() OVER (ORDER BY a) AS rn, rn + 1 AS rn2 FROM t WHERE rn2 = 2",
        // In a block that groups.
        "SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS rn, COUNT(*) AS c FROM t \
             WHERE rn = 1 GROUP BY a",
    ] {
        assert_where_filters_the_output(src);
    }
}

#[test]
fn a_where_on_an_aggregate_alias_stays_above_the_projection() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT a, SUM(b) AS total FROM t WHERE total > 10 GROUP BY a",
        "SELECT COUNT(*) AS c FROM t WHERE c > 0",
        // Through a later alias.
        "SELECT a, SUM(b) AS total, total * 2 AS twice FROM t WHERE twice > 10 GROUP BY a",
    ] {
        assert_where_filters_the_output(src);
    }
}

#[test]
fn a_where_on_a_subquery_alias_stays_above_the_projection_of_a_grouped_block() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT (SELECT MAX(x) FROM u) AS m, a, COUNT(*) FROM t WHERE m > 0 GROUP BY a",
        // The key holds the subquery.
        "SELECT (SELECT MAX(x) FROM u) AS m, COUNT(*) FROM t WHERE m > 0 GROUP BY 1",
        // Beside a window.
        "SELECT (SELECT MAX(x) FROM u) AS m, ROW_NUMBER() OVER (ORDER BY a) AS rn FROM t \
             WHERE m > 0",
    ] {
        assert_where_filters_the_output(src);
        assert_eq!(nested_plan_count(&lower(src)), 1, "{src}");
    }
}

#[test]
fn a_where_on_a_volatile_alias_is_written_out_below_the_calls() {
    let _folding = crate::ir::normalize::default_folding();
    // Each reference evaluates the call again, on the block's input.
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    for src in [
        "SELECT RANDOM() AS r, a, COUNT(*) FROM t WHERE r > 0.5 GROUP BY a",
        "SELECT RANDOM() + 1 AS r, ROW_NUMBER() OVER (ORDER BY a) AS rn FROM t WHERE r > 0.5",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let (computed, predicate) = where_below(&plan);
        assert!(computed.is_empty(), "{src}: {plan:#?}");
        assert_eq!(calls_to(predicate, "RANDOM", &catalog), 1, "{src}");
        let reads = columns_read(predicate);
        assert!(reads.is_empty(), "{src}: {predicate:#?}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn only_the_conjuncts_on_a_window_alias_go_above_the_projection() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT a + 1 AS x, ROW_NUMBER() OVER (ORDER BY a) AS rn FROM t \
             WHERE x > 0 AND rn = 1 AND b = 2",
    );
    let (above, project) = where_filter(&plan);
    assert_eq!(
        display_names(&columns_read(above), &bindings),
        vec!["RN"],
        "{plan:#?}"
    );
    let RelPlan::Project { input, .. } = project else {
        panic!("expected Project under the Filter, got {plan:#?}");
    };
    let RelPlan::Window { input, .. } = input.as_ref() else {
        panic!("expected Window under the Project, got {input:#?}");
    };
    // Below, `x` is the column the filter computes from `a`.
    let (below, scan) = where_filter(input);
    let RelPlan::Filter { computed, .. } = input.as_ref() else {
        panic!("expected the WHERE under the Window, got {input:#?}");
    };
    let [item] = computed.as_slice() else {
        panic!("expected one computed item, got {plan:#?}");
    };
    let reads = columns_read(below);
    assert_eq!(reads[0], item.output, "{plan:#?}");
    let input_reads: Vec<ColumnId> = columns_read(&item.expr)
        .into_iter()
        .chain(reads[1..].iter().copied())
        .collect();
    assert_eq!(
        display_names(&input_reads, &bindings),
        vec!["A", "B"],
        "{plan:#?}"
    );
    assert!(
        input_reads.iter().all(|read| scanned(scan).contains(read)),
        "{plan:#?}"
    );
}

/// `<first> AS x1, x1 || x1 AS x2, …` to `x<links>` in a block that
/// groups, filtered on the last: writing it out takes 2^(links+1) - 1
/// nodes where `first` has three.
fn doubling_alias_chain_in_where(first: &str, links: usize) -> String {
    let items: Vec<String> = std::iter::once(format!("{first} AS x1"))
        .chain((2..=links).map(|k| format!("x{0} || x{0} AS x{k}", k - 1)))
        .collect();
    format!(
        "SELECT {}, COUNT(*) FROM t WHERE x{links} = 'a' GROUP BY a",
        items.join(", ")
    )
}

#[test]
fn a_where_on_a_doubling_alias_chain_past_the_budget_is_opaque() {
    let _folding = crate::ir::normalize::default_folding();
    // A volatile chain is written out at the reference.
    let plan = lower(&doubling_alias_chain_in_where("RANDOM() || a", 16));
    assert!(
        matches!(
            plan,
            RelPlan::Opaque {
                reason: OpaqueReason::ExpressionTooLarge { nodes },
                ..
            } if nodes > MAX_ALIAS_EXPANSION_NODES
        ),
        "expected the statement to be opaque as too large, got {plan:?}"
    );
    let plan = lower(&doubling_alias_chain_in_where("RANDOM() || a", 14));
    assert!(matches!(plan, RelPlan::Project { .. }), "{plan:?}");
    // Any other chain is defined link by link.
    let plan = lower(&doubling_alias_chain_in_where("a || a", 16));
    let (computed, _) = where_below(&plan);
    assert_eq!(computed.len(), 16, "{plan:?}");
}

#[test]
fn a_where_beside_replace_reads_the_table_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * REPLACE ('x' AS status) FROM analytics.public.users WHERE status = 'A'";
    let (plain, plain_bindings) = lower_with_bindings(src);
    let (catalogued, _, catalogued_bindings) =
        lower_with_catalog_tables(src, &[("USERS", &["ID", "STATUS"])]);
    for (plan, bindings) in [
        (&plain, &plain_bindings),
        (&catalogued, &catalogued_bindings),
    ] {
        let RelPlan::Project { input, .. } = plan else {
            panic!("expected Project at the root, got {plan:#?}");
        };
        let (predicate, scan) = where_filter(input);
        let reads = columns_read(predicate);
        assert_eq!(display_names(&reads, bindings), vec!["STATUS"], "{plan:#?}");
        assert!(scanned(scan).contains(&reads[0]), "{plan:#?}");
    }
}

#[test]
fn a_later_item_beside_replace_reads_the_table_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("SELECT * REPLACE ('x' AS status), status AS was FROM users");
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let was = items.iter().find_map(|item| match item {
        ProjectItem::Expr(e)
            if e.alias == Some(IdentKey::new_as("was", crate::dialect::NameKind::Column)) =>
        {
            Some(&e.expr)
        }
        ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
    });
    let Some(was) = was else {
        panic!("expected an item named was, got {items:#?}");
    };
    let reads = columns_read(was);
    assert_eq!(
        display_names(&reads, &bindings),
        vec!["STATUS"],
        "{plan:#?}"
    );
    assert!(scanned(input).contains(&reads[0]), "{plan:#?}");
}

/// The column the only expression item of the root `Project` reads,
/// and the `MatchRecognize` under it, through joins.
fn item_read_and_match_recognize(plan: &RelPlan) -> (ColumnId, &RelPlan) {
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one expression item, got {items:#?}");
    };
    let [read] = columns_read(&item.expr)[..] else {
        panic!("expected the item to read one column: {item:#?}");
    };
    let mut at = input.as_ref();
    loop {
        match at {
            RelPlan::MatchRecognize { .. } => return (read, at),
            RelPlan::Join { right, .. } => at = right,
            other => panic!("expected a MatchRecognize, got {other:#?}"),
        }
    }
}

#[test]
fn an_outer_name_is_the_wrappers_output() {
    let _folding = crate::ir::normalize::default_folding();
    const BODY: &str = "MATCH_RECOGNIZE (PARTITION BY user_id ORDER BY id \
                            MEASURES SUM(a.amount) AS amount ONE ROW PER MATCH \
                            PATTERN (a+) DEFINE a AS amount > 0)";
    for from in ["orders", "users u, orders"] {
        let (plan, bindings) = lower_with_bindings(&format!("SELECT amount FROM {from} {BODY}"));
        let (read, wrapper) = item_read_and_match_recognize(&plan);
        let RelPlan::MatchRecognize { body, input, .. } = wrapper else {
            panic!("expected a MatchRecognize, got {wrapper:#?}");
        };
        let [measure] = body.measures.as_slice() else {
            panic!("expected one measure, got {body:#?}");
        };
        assert_eq!(read, measure.output, "FROM {from}: {plan:#?}");
        // Every name of the body is a column of the wrapper's input.
        let orders = scanned(input);
        let [define] = body.define.as_slice() else {
            panic!("expected one definition, got {body:#?}");
        };
        let body_reads = [&measure.expr, &define.predicate, &body.partition_by[0]]
            .into_iter()
            .flat_map(pattern_and_column_reads)
            .collect::<Vec<_>>();
        assert_eq!(
            display_names(&body_reads, &bindings),
            vec!["AMOUNT", "AMOUNT", "USER_ID"],
            "FROM {from}: {plan:#?}"
        );
        assert!(
            body_reads.iter().all(|read| orders.contains(read)),
            "FROM {from}: {body_reads:?} of {orders:?}\n{plan:#?}"
        );
    }
}

/// Every column `expr` reads, through a pattern variable or not, in
/// walk order; nested plans are not entered.
fn pattern_and_column_reads(expr: &ScalarExpr) -> Vec<ColumnId> {
    struct Reads(Vec<ColumnId>);
    impl<'a> ScalarExprVisitor<'a> for Reads {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::Column { column, .. } | ScalarExpr::PatternVarRef { column, .. } =
                expr
            {
                self.0.push(*column);
            }
            walk_scalar_expr_standalone(self, expr);
        }
    }
    let mut reads = Reads(Vec::new());
    reads.visit_scalar_expr(expr);
    reads.0
}

#[test]
fn a_wrapper_body_reads_no_name_the_block_cached() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT 1 FROM a JOIN b USING (id), c MATCH_RECOGNIZE (PARTITION BY id ORDER BY v \
             MEASURES COUNT(*) AS n ONE ROW PER MATCH PATTERN (x+) DEFINE x AS v > 0)",
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let RelPlan::Join { left, right, .. } = input.as_ref() else {
        panic!("expected a Join under the Project, got {input:#?}");
    };
    let RelPlan::Join { using, .. } = left.as_ref() else {
        panic!("expected the USING join on the left, got {left:#?}");
    };
    let RelPlan::MatchRecognize { body, input, .. } = right.as_ref() else {
        panic!("expected a MatchRecognize on the right, got {right:#?}");
    };
    let [key] = columns_read(&body.partition_by[0])[..] else {
        panic!("expected the partition key to read one column: {body:#?}");
    };
    assert_ne!(key, using[0].merged, "{plan:#?}");
    assert_eq!(display_names(&[key], &bindings), vec!["ID"], "{plan:#?}");
    assert!(scanned(input).contains(&key), "{plan:#?}");
}

#[test]
fn a_wrapper_bodys_names_are_columns_of_its_input() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT 1 FROM a, b PIVOT (SUM(v) FOR k IN ('x', 'y'))",
        "SELECT 1 FROM a, b MATCH_RECOGNIZE (PARTITION BY k ORDER BY v \
             MEASURES COUNT(*) AS n ONE ROW PER MATCH PATTERN (x+) DEFINE x AS v > 0)",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        assert!(matches!(plan, RelPlan::Project { .. }), "{plan:#?}");
        assert_eq!(unattributed(&bindings), vec![], "{src}: {plan:#?}");
        let [mut on_b] = scans_of(&plan, &bindings, "b")
            .try_into()
            .unwrap_or_else(|scans| panic!("{src}: expected one scan of b, got {scans:?}"));
        on_b.sort();
        assert_eq!(on_b, vec!["K", "V"], "{src}: {plan:#?}");
        assert_eq!(scans_of(&plan, &bindings, "a"), vec![Vec::<String>::new()]);
    }
}

/// The column the first sort key of the `Sort` at the root reads,
/// and the outputs of the `Project` under it.
fn sort_key_read_and_outputs(plan: &RelPlan) -> (ColumnId, Vec<ColumnId>) {
    let RelPlan::Sort { keys, input, .. } = plan else {
        panic!("expected Sort at the root, got {plan:#?}");
    };
    let RelPlan::Project { items, .. } = input.as_ref() else {
        panic!("expected Project under the Sort, got {input:#?}");
    };
    let [read] = columns_read(&keys[0].expr)[..] else {
        panic!("expected the sort key to read one column: {keys:#?}");
    };
    let outputs = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(e) => Some(e.output),
            ProjectItem::Star(_) => None,
        })
        .collect();
    (read, outputs)
}

#[test]
fn a_sort_key_reads_the_output_of_its_name() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        // A joined table has a registered column of the name.
        "SELECT d.x2 AS ups, nb.ups AS child FROM d LEFT JOIN nb ON nb.k = d.k ORDER BY ups",
        // The only table has a column of the name.
        "SELECT LOWER(name) AS name FROM t ORDER BY name",
        "SELECT name AS n, LOWER(name) AS name FROM t ORDER BY name",
    ] {
        let plan = lower(src);
        let (read, outputs) = sort_key_read_and_outputs(&plan);
        let named = if src.contains(" AS n,") { 1 } else { 0 };
        assert_eq!(read, outputs[named], "{src}: {plan:#?}");
    }
    // `DISTINCT ON` resolves as a sort key does.
    let pg = postgres();
    let plan = lower_with_dialect(
        "SELECT DISTINCT ON (name) LOWER(name) AS name FROM t",
        pg.as_ref(),
    );
    let RelPlan::Project {
        items, distinct_on, ..
    } = &plan
    else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one expression item, got {items:#?}");
    };
    assert_eq!(
        columns_read(&distinct_on[0]),
        vec![item.output],
        "{plan:#?}"
    );
}

#[test]
fn a_name_inside_a_sort_keys_expression_reads_the_source_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT LOWER(name) AS name FROM t ORDER BY name || 'x', name, (name), ((name))",
    );
    let RelPlan::Sort { keys, input, .. } = &plan else {
        panic!("expected Sort at the root, got {plan:#?}");
    };
    let RelPlan::Project { items, input, .. } = input.as_ref() else {
        panic!("expected Project under the Sort, got {input:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one expression item, got {items:#?}");
    };
    let reads: Vec<Vec<ColumnId>> = keys.iter().map(|key| columns_read(&key.expr)).collect();
    let [in_expression, alone, in_parentheses, in_two_pairs] = reads.as_slice() else {
        panic!("expected four sort keys, got {keys:#?}");
    };
    assert_eq!(
        display_names(in_expression, &bindings),
        vec!["NAME"],
        "{plan:#?}"
    );
    assert!(scanned(input).contains(&in_expression[0]), "{plan:#?}");
    assert_eq!(alone, &vec![item.output], "{plan:#?}");
    // Redundant parentheses leave the key a name alone.
    assert_eq!(in_parentheses, alone, "{plan:#?}");
    assert_eq!(in_two_pairs, alone, "{plan:#?}");

    // A name that is only an alias is the alias there too.
    let plan = lower("SELECT a + 1 AS x FROM t ORDER BY x * 2");
    let (read, outputs) = sort_key_read_and_outputs(&plan);
    assert_eq!(read, outputs[0], "{plan:#?}");
}

#[test]
fn a_set_operations_sort_key_reads_its_output() {
    let _folding = crate::ir::normalize::default_folding();
    for key in ["name", "name || 'x'"] {
        let src = format!("SELECT name FROM t UNION ALL SELECT name FROM u ORDER BY {key}");
        let plan = lower(&src);
        let RelPlan::Sort { keys, input, .. } = &plan else {
            panic!("{src}: expected Sort at the root, got {plan:#?}");
        };
        let RelPlan::SetOp { columns, .. } = input.as_ref() else {
            panic!("{src}: expected SetOp under the Sort, got {input:#?}");
        };
        assert_eq!(
            columns_read(&keys[0].expr),
            vec![columns[0].output],
            "{src}: {plan:#?}"
        );
    }
}

#[test]
fn a_where_reads_the_source_column_of_an_aliass_name() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) =
        lower_with_bindings("SELECT LOWER(name) AS name FROM t WHERE name = 'a' ORDER BY name");
    let (sorted_by, outputs) = sort_key_read_and_outputs(&plan);
    assert_eq!(sorted_by, outputs[0], "{plan:#?}");
    let RelPlan::Sort { input, .. } = &plan else {
        panic!("expected Sort at the root, got {plan:#?}");
    };
    let RelPlan::Project { input, .. } = input.as_ref() else {
        panic!("expected Project under the Sort, got {input:#?}");
    };
    let (predicate, scan) = where_filter(input);
    let reads = columns_read(predicate);
    assert_eq!(display_names(&reads, &bindings), vec!["NAME"], "{plan:#?}");
    assert!(scanned(scan).contains(&reads[0]), "{plan:#?}");
}

#[test]
fn a_sort_key_beside_replace_reads_the_replaced_output() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * REPLACE ('x' AS status) FROM analytics.public.users ORDER BY status";
    let plain = lower(src);
    let (catalogued, _, _) = lower_with_catalog_tables(src, &[("USERS", &["ID", "STATUS"])]);
    for plan in [&plain, &catalogued] {
        let (read, _) = sort_key_read_and_outputs(plan);
        let RelPlan::Sort { input, .. } = plan else {
            panic!("expected Sort at the root, got {plan:#?}");
        };
        let RelPlan::Project { items, .. } = input.as_ref() else {
            panic!("expected Project under the Sort, got {input:#?}");
        };
        let replaced = items.iter().find_map(|item| match item {
            ProjectItem::Expr(e) if matches!(e.expr, ScalarExpr::Lit { .. }) => Some(e.output),
            ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
        });
        assert_eq!(Some(read), replaced, "{plan:#?}");
    }
}

#[test]
fn a_group_key_beside_replace_reads_the_table_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * REPLACE ('x' AS status) FROM analytics.public.users GROUP BY status";
    let (plain, plain_bindings) = lower_with_bindings(src);
    let (catalogued, _, catalogued_bindings) =
        lower_with_catalog_tables(src, &[("USERS", &["ID", "STATUS"])]);
    for (plan, bindings) in [
        (&plain, &plain_bindings),
        (&catalogued, &catalogued_bindings),
    ] {
        let RelPlan::Project { input, .. } = plan else {
            panic!("expected Project at the root, got {plan:#?}");
        };
        let RelPlan::Aggregate {
            input,
            grouping: GroupingSpec::Standard(keys),
            ..
        } = input.as_ref()
        else {
            panic!("expected Aggregate under the Project, got {input:#?}");
        };
        let [key] = keys.as_slice() else {
            panic!("expected one key, got {keys:#?}");
        };
        let reads = columns_read(&key.expr);
        assert_eq!(display_names(&reads, bindings), vec!["STATUS"], "{plan:#?}");
        assert!(scanned(input).contains(&reads[0]), "{plan:#?}");
    }
}

#[test]
fn a_name_one_source_has_registered_wins_over_an_alias() {
    let _folding = crate::ir::normalize::default_folding();
    // `nb.ups` is read by qualifier, so the bare `ups` is that
    // column, not the alias of `d.x2`.
    let (plan, bindings) = lower_with_bindings(
        "SELECT d.x2 AS ups, nb.ups AS child FROM d LEFT JOIN nb ON nb.k = d.k \
             WHERE x2 != ups",
    );
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let (predicate, join) = where_filter(input);
    let RelPlan::Join { right, .. } = join else {
        panic!("expected a Join under the Filter, got {join:#?}");
    };
    let [ProjectItem::Expr(_), ProjectItem::Expr(child)] = items.as_slice() else {
        panic!("expected two expression items, got {items:#?}");
    };
    let ScalarExpr::BinOp { right: operand, .. } = predicate else {
        panic!("expected a comparison, got {predicate:#?}");
    };
    assert_eq!(
        columns_read(operand),
        columns_read(&child.expr),
        "{plan:#?}"
    );
    assert!(
        scanned(right).contains(&columns_read(operand)[0]),
        "{plan:#?}"
    );
    assert_eq!(
        display_names(&columns_read(operand), &bindings),
        vec!["UPS"],
        "{plan:#?}"
    );

    // `GROUP BY` reads the same column.
    let plan = lower(
        "SELECT d.x2 AS ups, nb.ups AS child, COUNT(*) FROM d LEFT JOIN nb ON nb.k = d.k \
             GROUP BY ups, d.x2",
    );
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input,
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected Aggregate under the Project, got {input:#?}");
    };
    let RelPlan::Join { right, .. } = input.as_ref() else {
        panic!("expected a Join under the Aggregate, got {input:#?}");
    };
    let [ProjectItem::Expr(_), ProjectItem::Expr(child), ProjectItem::Expr(_)] = items.as_slice()
    else {
        panic!("expected three expression items, got {items:#?}");
    };
    assert_eq!(
        columns_read(&keys[0].expr),
        columns_read(&child.expr),
        "{plan:#?}"
    );
    assert!(
        scanned(right).contains(&columns_read(&keys[0].expr)[0]),
        "{plan:#?}"
    );
}

#[test]
fn a_using_column_wins_over_the_columns_its_sides_list() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower(
        "WITH a AS (SELECT id FROM x), b AS (SELECT id FROM y) \
             SELECT id FROM a JOIN b USING (id)",
    );
    let (_, body) = with_scope(&plan);
    let RelPlan::Project { input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::Join {
        left, right, using, ..
    } = input.as_ref()
    else {
        panic!("expected Join under the Project, got {input:#?}");
    };
    let (RelPlan::CteRef { columns: on_a, .. }, RelPlan::CteRef { columns: on_b, .. }) =
        (left.as_ref(), right.as_ref())
    else {
        panic!("expected two CteRefs under the Join, got {input:#?}");
    };
    let [column] = using.as_slice() else {
        panic!("expected one USING column, got {using:#?}");
    };
    assert_eq!(
        columns_read(single_item_expr(body)),
        vec![column.merged],
        "{plan:#?}"
    );
    assert_eq!((on_a, on_b), (&vec![column.left], &vec![column.right]));
}

#[test]
fn an_unattributed_key_normalizes_each_qualifier_segment() {
    let _folding = crate::ir::normalize::default_folding();
    let named = |name: &str| WrittenColumn::Name(name.to_string());
    assert_eq!(
        unattributed_key(Some("\"A\".addr"), &named("zip")),
        unattributed_key(Some("a.ADDR"), &named("ZIP"))
    );
    assert_ne!(
        unattributed_key(Some("\"a\".addr"), &named("zip")),
        unattributed_key(Some("a.addr"), &named("zip"))
    );
    // A position is no name written alike.
    assert_ne!(
        unattributed_key(None, &named("\"$1\"")),
        unattributed_key(None, &WrittenColumn::Position(0))
    );
    assert_ne!(
        unattributed_key(Some("a"), &named("zip")),
        unattributed_key(None, &named("zip"))
    );
    // The block's column is one under it.
    assert_unattributed(
        "SELECT a.id FROM t a JOIN t b ON a.id = b.id \
             WHERE \"X\".addr.zip = 1 AND x.addr.zip > 0",
        &["\"X\".addr.zip"],
    );
}

#[test]
fn a_lambda_parameter_wins_over_a_listed_column_of_its_name() {
    let _folding = crate::ir::normalize::default_folding();
    let plan = lower("SELECT filter_arr(arr, x -> x > 5) FROM (SELECT x, arr FROM t) d");
    let ScalarExpr::FuncCall { args, .. } = single_item_expr(&plan) else {
        panic!("expected a call item, got {plan:#?}");
    };
    let Some(ScalarExpr::Lambda { params, body, .. }) = args.get(1) else {
        panic!("expected a lambda argument, got {args:#?}");
    };
    assert_eq!(columns_read(body), vec![params[0].id], "{plan:#?}");
}

#[test]
fn a_lambda_over_a_bindings_column_reads_only_columns_a_node_lists() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let mut wrong: Vec<String> = Vec::new();
    for src in [
        format!(
            "WITH w AS (UPDATE {users} SET name = email WHERE id = 1 RETURNING email, arr) \
                 SELECT filter_arr(arr, name -> name = email) AS f FROM w"
        ),
        format!(
            "WITH w AS (UPDATE {users} SET name = email WHERE id = 1 RETURNING email, arr) \
                 SELECT filter_arr(arr, x -> x = email) AS f FROM w"
        ),
        format!(
            "WITH w AS (SELECT email, arr FROM {users}) \
                 SELECT filter_arr(arr, name -> name = email) AS f FROM w"
        ),
        "SELECT filter_arr(arr, name -> name = email) AS f FROM t".to_string(),
        "SELECT filter_arr(arr, name -> name = email) AS f FROM (SELECT email, arr FROM t) d"
            .to_string(),
    ] {
        for tables in [THREE_TABLES, &[]] {
            let (plan, _, bindings) = lower_with_catalog_tables(&src, tables);
            let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
            let columns: Vec<_> = violations
                .iter()
                .filter_map(|violation| bindings.get(violation.column?))
                .collect();
            if !violations.is_empty() {
                wrong.push(format!("{src}: {violations:?} {columns:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The column each expression item of the root `Project` reads, and
/// the `Project`'s input.
fn item_reads_and_input(plan: &RelPlan) -> (Vec<ColumnId>, &RelPlan) {
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project at the root, got {plan:#?}");
    };
    let reads = items
        .iter()
        .map(|item| match item {
            ProjectItem::Expr(item) => match columns_read(&item.expr)[..] {
                [read] => read,
                _ => panic!("expected the item to read one column: {item:#?}"),
            },
            ProjectItem::Star(star) => panic!("expected an expression item, got {star:#?}"),
        })
        .collect();
    (reads, input)
}

#[test]
fn a_reference_by_a_result_alias_reads_the_wrapped_sources_column() {
    let _folding = crate::ir::normalize::default_folding();
    const PIVOT: &str = "PIVOT (SUM(amount) FOR user_id IN (1, 2)) AS p";
    for from in [
        format!("orders {PIVOT}"),
        format!("orders {PIVOT} JOIN users u ON u.id = p.id"),
    ] {
        let (plan, bindings) = lower_with_bindings(&format!("SELECT p.id FROM {from}"));
        let (reads, _) = item_reads_and_input(&plan);
        let RelPlan::Scan {
            columns, node_id, ..
        } = find_scan(&plan)
        else {
            panic!("expected a Scan, got {plan:#?}");
        };
        assert!(columns.contains(&reads[0]), "FROM {from}: {plan:#?}");
        assert_eq!(
            table_node_of(reads[0], &bindings),
            *node_id,
            "FROM {from}: {plan:#?}"
        );
        assert_eq!(unattributed(&bindings), vec![], "FROM {from}: {plan:#?}");
    }
    // Through a CTE reference the column is demanded from the body.
    let (plan, bindings) = lower_with_bindings(&format!(
        "WITH c AS (SELECT * FROM orders) SELECT p.id FROM c {PIVOT}"
    ));
    let (reads, input) = item_reads_and_input(with_scope(&plan).1);
    let RelPlan::Pivot { input, .. } = input else {
        panic!("expected a Pivot, got {input:#?}");
    };
    let RelPlan::CteRef { demanded, .. } = input.as_ref() else {
        panic!("expected a CteRef, got {input:#?}");
    };
    assert!(demanded.iter().any(|d| d.column == reads[0]), "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn a_reference_by_a_result_alias_reads_the_wrappers_own_column() {
    let _folding = crate::ir::normalize::default_folding();
    const PIVOT: &str = "PIVOT (SUM(amount) FOR user_id IN (1, 2)) AS p";
    for from in ["orders", "(SELECT * FROM orders)"] {
        let (plan, bindings) = lower_with_bindings(&format!("SELECT p.\"1\" FROM {from} {PIVOT}"));
        let (reads, input) = item_reads_and_input(&plan);
        let RelPlan::Pivot { output_columns, .. } = input else {
            panic!("expected a Pivot, got {input:#?}");
        };
        assert_eq!(reads[0], output_columns[0], "FROM {from}: {plan:#?}");
        assert_eq!(unattributed(&bindings), vec![], "FROM {from}: {plan:#?}");
    }
    let (plan, bindings) = lower_with_bindings(
        "SELECT u.val, u.col, u.id FROM orders \
             UNPIVOT (val FOR col IN (amount, user_id)) AS u",
    );
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::Unpivot {
        input,
        value_columns,
        name_column,
        ..
    } = input
    else {
        panic!("expected an Unpivot, got {input:#?}");
    };
    assert_eq!(reads[..2], [value_columns[0], *name_column], "{plan:#?}");
    assert!(scanned(input).contains(&reads[2]), "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let (plan, _bindings) = lower_with_bindings(
        "SELECT mr.total, mr.user_id FROM orders MATCH_RECOGNIZE (\
             PARTITION BY user_id ORDER BY id MEASURES SUM(a.amount) AS total \
             PATTERN (a+) DEFINE a AS amount > 0) AS mr",
    );
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::MatchRecognize {
        body,
        output_columns,
        ..
    } = input
    else {
        panic!("expected a MatchRecognize, got {input:#?}");
    };
    assert_eq!(reads[0], body.measures[0].output, "{plan:#?}");
    assert_eq!(reads[1], output_columns[0], "{plan:#?}");
}

/// The names each of three scans lists, one list per column read.
type ListedNames = [Vec<Vec<String>>; 3];

/// `src` lowered with a catalog in which `USERS` has `ID`, `NAME` and
/// `EMAIL`, `ORDERS` has `ID` and `USER_ID`, and `ITEMS` has `ID` and
/// `EMAIL`; then the outer references of the plan as (depth, name),
/// and the names each scan of `users`, `orders` and `items` lists.
fn outer_names_and_listed(src: &str) -> (Vec<(u32, String)>, ListedNames) {
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        src,
        &[
            ("USERS", &["ID", "NAME", "EMAIL"]),
            ("ORDERS", &["ID", "USER_ID"]),
            ("ITEMS", &["ID", "EMAIL"]),
        ],
    );
    let outer = outer_refs(&plan)
        .into_iter()
        .map(|(depth, column)| (depth, display_names(&[column], &bindings).remove(0)))
        .collect();
    let listed = ["users", "orders", "items"].map(|table| scans_of(&plan, &bindings, table));
    (outer, listed)
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn a_name_the_local_table_lacks_is_the_enclosing_tables_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (outer, [users, orders, _]) = outer_names_and_listed(
        "SELECT name FROM analytics.public.users u WHERE EXISTS \
             (SELECT 1 FROM analytics.public.orders o WHERE email = 'x')",
    );
    assert_eq!(outer, vec![(1, "EMAIL".to_string())]);
    assert_eq!(users, vec![names(&["NAME", "EMAIL"])]);
    assert_eq!(orders, vec![names(&[])]);
    // The innermost enclosing table that has the column.
    let (outer, [users, orders, items]) = outer_names_and_listed(
        "SELECT name FROM analytics.public.users u WHERE EXISTS \
             (SELECT 1 FROM analytics.public.items i WHERE EXISTS \
              (SELECT 1 FROM analytics.public.orders o WHERE email = 'x'))",
    );
    assert_eq!(outer, vec![(1, "EMAIL".to_string())]);
    assert_eq!(users, vec![names(&["NAME"])]);
    assert_eq!(items, vec![names(&["EMAIL"])]);
    assert_eq!(orders, vec![names(&[])]);
    // Two blocks out, past a table known to lack it.
    let (outer, [users, orders, _]) = outer_names_and_listed(
        "SELECT id FROM analytics.public.users u WHERE EXISTS \
             (SELECT 1 FROM analytics.public.orders a WHERE EXISTS \
              (SELECT 1 FROM analytics.public.orders b WHERE name = 'x'))",
    );
    assert_eq!(outer, vec![(2, "NAME".to_string())]);
    assert_eq!(users, vec![names(&["ID", "NAME"])]);
    assert_eq!(orders, vec![names(&[]), names(&[])]);
}

#[test]
fn a_name_no_enclosing_table_is_known_to_have_stays_the_local_tables() {
    let _folding = crate::ir::normalize::default_folding();
    // The local table has it.
    let (outer, [users, _, items]) = outer_names_and_listed(
        "SELECT name FROM analytics.public.users u WHERE EXISTS \
             (SELECT 1 FROM analytics.public.items i WHERE email = 'x')",
    );
    assert_eq!(outer, vec![]);
    assert_eq!(users, vec![names(&["NAME"])]);
    assert_eq!(items, vec![names(&["EMAIL"])]);
    // No table has it.
    let (outer, [_, orders, _]) = outer_names_and_listed(
        "SELECT name FROM analytics.public.users u WHERE EXISTS \
             (SELECT 1 FROM analytics.public.orders o WHERE nope = 'x')",
    );
    assert_eq!(outer, vec![]);
    assert_eq!(orders, vec![names(&["NOPE"])]);
    // Without a catalog the local table is taken to have it.
    let (plan, bindings) = lower_with_bindings(
        "SELECT name FROM users WHERE EXISTS (SELECT 1 FROM orders WHERE email IS NOT NULL)",
    );
    assert_eq!(outer_refs(&plan), vec![]);
    assert_eq!(
        scans_of(&plan, &bindings, "orders"),
        vec![names(&["EMAIL"])]
    );
}

/// `src` lowered with `USERS (ID, NAME, EMAIL)`, `ORDERS (ID, USER_ID)`
/// and `ITEMS (ID, EMAIL)`: its correlated reads, by depth and name;
/// its columns of no source, with whether each is recorded as
/// ambiguous; and what each scan of `orders` lists.
#[allow(clippy::type_complexity)] // one tuple, read once per case
fn outer_and_sourceless(src: &str) -> (Vec<(u32, String)>, Vec<(String, bool)>, Vec<Vec<String>>) {
    let (plan, catalog, bindings) = lower_with_catalog_tables(
        src,
        &[
            ("USERS", &["ID", "NAME", "EMAIL"]),
            ("ORDERS", &["ID", "USER_ID"]),
            ("ITEMS", &["ID", "EMAIL"]),
        ],
    );
    let outer = outer_refs(&plan)
        .into_iter()
        .map(|(depth, column)| (depth, display_names(&[column], &bindings).remove(0)))
        .collect();
    let sourceless = unattributed(&bindings)
        .into_iter()
        .map(|(column, name)| (name, catalog.column_is_ambiguous(column)))
        .collect();
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}");
    (outer, sourceless, scans_of(&plan, &bindings, "orders"))
}

#[test]
fn a_name_a_block_around_has_twice_or_could_have_is_not_the_local_tables() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    let items = "analytics.public.items";
    let nested = format!("EXISTS (SELECT 1 FROM {orders} o WHERE email = 'x')");
    let no_orders_column = vec![names(&[])];
    // Two tables of the block around it have the name: the read is
    // that block's column of no source, recorded as ambiguous.
    for from in [
        format!("{users} u JOIN {items} i ON i.id = u.id"),
        format!("{users} u, {items} i"),
    ] {
        let src = format!("SELECT u.name FROM {from} WHERE {nested}");
        let (outer, sourceless, listed) = outer_and_sourceless(&src);
        assert_eq!(outer, vec![(1, "EMAIL".to_string())], "{src}");
        assert_eq!(sourceless, vec![("email".to_string(), true)], "{src}");
        assert_eq!(listed, no_orders_column, "{src}");
    }
    // Several tables of it the catalog does not know could have the
    // name: the block's column of no source. The block's only such
    // table is taken to have it, as the block's own clauses take it.
    let src = format!("SELECT 1 FROM elsewhere e, other t WHERE {nested}");
    let (outer, sourceless, listed) = outer_and_sourceless(&src);
    assert_eq!(outer, vec![(1, "EMAIL".to_string())], "{src}");
    assert_eq!(sourceless, vec![("email".to_string(), false)], "{src}");
    assert_eq!(listed, no_orders_column, "{src}");
    let src = format!("SELECT 1 FROM elsewhere e WHERE {nested}");
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        &src,
        &[
            ("USERS", &["ID", "NAME", "EMAIL"]),
            ("ORDERS", &["ID", "USER_ID"]),
        ],
    );
    let [(1, email)] = outer_refs(&plan)[..] else {
        panic!("expected one correlated read: {plan:#?}");
    };
    assert_eq!(
        scans_of(&plan, &bindings, "elsewhere"),
        vec![names(&["EMAIL"])]
    );
    assert_eq!(display_names(&[email], &bindings), ["EMAIL"]);
    assert_eq!(unattributed(&bindings), vec![], "{src}");
    assert_eq!(scans_of(&plan, &bindings, "orders"), no_orders_column);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}");
}

/// The `correlates_with` of every subquery of `plan`, outermost first.
fn correlations(plan: &RelPlan) -> Vec<Vec<ColumnId>> {
    struct Found(Vec<Vec<ColumnId>>);
    impl<'p> RelPlanVisitor<'p> for Found {
        fn visit_subquery(&mut self, plan: &'p RelPlan, correlates_with: &'p [ColumnId]) {
            self.0.push(correlates_with.to_vec());
            self.visit_rel_plan(plan);
        }
    }
    let mut found = Found(Vec::new());
    found.visit_rel_plan(plan);
    found.0
}

#[test]
fn a_column_of_no_source_is_correlated_where_a_block_inside_reads_it_from_out() {
    let _folding = crate::ir::normalize::default_folding();
    let tables: &[(&str, &[&str])] = &[
        ("USERS", &["ID", "NAME", "EMAIL"]),
        ("ORDERS", &["ID", "USER_ID"]),
        ("ITEMS", &["ID", "EMAIL"]),
    ];
    let orders = "analytics.public.orders";
    let nested = format!("(SELECT MAX(o.id) FROM {orders} o WHERE email = 'x')");
    // (statement, ambiguous): the block around reads one column of
    // no source of the name, whichever block reads it first.
    for (src, ambiguous) in [
        (
            format!("SELECT email, {nested} AS v FROM elsewhere e, other t"),
            false,
        ),
        (
            format!("SELECT {nested} AS v, email FROM elsewhere e, other t"),
            false,
        ),
        (
            format!("SELECT {nested} AS v FROM analytics.public.users u, analytics.public.items i"),
            true,
        ),
    ] {
        let (plan, catalog, bindings) = lower_with_catalog_tables(&src, tables);
        let sourceless = unattributed(&bindings);
        let [(email, name)] = sourceless.as_slice() else {
            panic!("{src}: expected one column of no source, got {sourceless:?}");
        };
        assert_eq!(name, "email", "{src}");
        assert_eq!(catalog.column_is_ambiguous(*email), ambiguous, "{src}");
        assert_eq!(outer_refs(&plan), vec![(1, *email)], "{src}");
        assert_eq!(correlations(&plan), vec![vec![*email]], "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // A block's own column of no source is not correlated: no scope
    // has the name, or the block the subquery holds is its owner.
    for src in [
        format!(
            "SELECT (SELECT MAX(o.id) FROM {orders} o, analytics.public.items i \
                 WHERE nope = 1) AS v FROM analytics.public.users u"
        ),
        format!(
            "SELECT (SELECT {nested} FROM elsewhere e, other t) AS v \
                 FROM analytics.public.users u"
        ),
    ] {
        let (plan, _, bindings) = lower_with_catalog_tables(&src, tables);
        let sourceless: Vec<ColumnId> = unattributed(&bindings)
            .into_iter()
            .map(|(column, _)| column)
            .collect();
        assert_eq!(sourceless.len(), 1, "{src}");
        let outermost = correlations(&plan).into_iter().next();
        assert_eq!(outermost, Some(Vec::new()), "{src}");
    }
}

#[test]
fn a_nested_block_reads_the_target_of_the_statement_around_it() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    let nested = format!("SELECT o.id FROM {orders} o WHERE o.user_id = email");
    for src in [
        format!("UPDATE {users} SET name = 'x' WHERE id IN ({nested})"),
        format!("DELETE FROM {users} WHERE EXISTS ({nested})"),
        format!("UPDATE {users} SET name = 'x' WHERE id = 1 RETURNING ({nested}) AS n"),
        format!("UPDATE {users} SET name = 'x' FROM {orders} k WHERE EXISTS ({nested})"),
    ] {
        let (plan, _catalog, bindings) = lower_with_catalog_tables(
            &src,
            &[
                ("USERS", &["ID", "NAME", "EMAIL"]),
                ("ORDERS", &["ID", "USER_ID"]),
            ],
        );
        let (target_node, listed) = dml_target(&plan);
        let email: Vec<ColumnId> = listed
            .iter()
            .copied()
            .filter(|column| display_names(&[*column], &bindings) == ["EMAIL"])
            .collect();
        assert_eq!(email.len(), 1, "{src}: {plan:#?}");
        assert_eq!(table_node_of(email[0], &bindings), target_node, "{src}");
        assert_eq!(outer_refs(&plan), vec![(1, email[0])], "{src}");
        assert_eq!(unattributed(&bindings), vec![], "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // A name the target's table is known to lack, and no block has,
    // stays the nested block's table's.
    let src = format!(
        "UPDATE {users} SET name = 'x' \
             WHERE id IN (SELECT o.id FROM {orders} o WHERE o.user_id = nope)"
    );
    let (outer, sourceless, listed) = outer_and_sourceless(&src);
    assert_eq!(outer, vec![], "{src}");
    assert_eq!(sourceless, vec![], "{src}");
    assert_eq!(listed, vec![names(&["ID", "USER_ID", "NOPE"])], "{src}");
}

#[test]
fn a_nested_block_reads_a_select_alias_of_the_block_around_it_as_no_column_of_its_own() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    let src = format!(
        "SELECT id AS x FROM {users} WHERE EXISTS (SELECT 1 FROM {orders} o WHERE o.id <> x)"
    );
    let (outer, sourceless, listed) = outer_and_sourceless(&src);
    assert_eq!(outer, vec![], "{src}");
    assert_eq!(sourceless, vec![("x".to_string(), false)], "{src}");
    assert_eq!(listed, vec![names(&["ID"])], "{src}");
    // A column the block has read of its table shadows the alias of
    // its name.
    let src = format!(
        "SELECT email AS e, id AS email FROM {users} \
             WHERE EXISTS (SELECT 1 FROM {orders} o WHERE o.user_id = email)"
    );
    let (outer, sourceless, _) = outer_and_sourceless(&src);
    assert_eq!(outer, vec![(1, "EMAIL".to_string())], "{src}");
    assert_eq!(sourceless, vec![], "{src}");
}

#[test]
fn a_join_condition_reads_a_bare_name_among_the_sources_of_its_join() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    let items = "analytics.public.items";
    let joined =
        format!("{users} u JOIN {items} i USING (email) JOIN {orders} o ON o.user_id = email");
    // The merged column answers in the ON whatever stands before the
    // join by a comma, and is ambiguous with it in the select list.
    for (src, ambiguous) in [
        (format!("SELECT o.id FROM {users} k, {joined}"), false),
        (format!("SELECT o.id FROM {joined}, {users} k"), false),
        (format!("SELECT o.id, email FROM {users} k, {joined}"), true),
    ] {
        let (outer, sourceless, _) = outer_and_sourceless(&src);
        assert_eq!(outer, vec![], "{src}");
        let expected: Vec<(String, bool)> = match ambiguous {
            true => vec![("email".to_string(), true)],
            false => vec![],
        };
        assert_eq!(sourceless, expected, "{src}");
    }
    // With no join merging it, the name is the one table's in scope.
    let src = format!("SELECT o.id FROM {users} k, {items} i JOIN {orders} o ON o.user_id = email");
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        &src,
        &[
            ("USERS", &["ID", "NAME", "EMAIL"]),
            ("ORDERS", &["ID", "USER_ID"]),
            ("ITEMS", &["ID", "EMAIL"]),
        ],
    );
    assert_eq!(unattributed(&bindings), vec![], "{src}");
    assert_eq!(scans_of(&plan, &bindings, "items"), vec![names(&["EMAIL"])]);
    assert_eq!(scans_of(&plan, &bindings, "users"), vec![names(&[])]);
}

#[test]
fn a_join_condition_is_not_answered_what_the_block_remembers() {
    let _folding = crate::ir::normalize::default_folding();
    // The table function's argument is read over every source of the
    // block: neither uncatalogued table is chosen, and the block
    // remembers the name as a column of no source. The join's
    // condition reads the name among the join's own sources.
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        "SELECT k.id FROM elsewhere e, other z, TABLE(FLATTEN(input => email)) f \
             JOIN ( analytics.public.orders t JOIN analytics.public.users k \
             ON t.user_id = email ) ON true",
        &[
            ("USERS", &["ID", "NAME", "EMAIL"]),
            ("ORDERS", &["ID", "USER_ID"]),
        ],
    );
    assert_eq!(
        scans_of(&plan, &bindings, "users"),
        vec![names(&["EMAIL", "ID"])],
        "{plan:#?}"
    );
    let sourceless: Vec<String> = unattributed(&bindings)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(sourceless, vec!["email".to_string()], "{plan:#?}");
}

#[test]
fn with_no_catalog_a_dml_statement_reads_a_bare_name_by_its_clause() {
    let _folding = crate::ir::normalize::default_folding();
    // The only FROM item is taken to have it; in `RETURNING` the
    // target is; several FROM items leave it no source.
    let (plan, bindings) =
        lower_with_bindings("UPDATE users SET name = 'x' FROM orders o WHERE id = 1");
    assert_eq!(scans_of(&plan, &bindings, "orders"), vec![names(&["ID"])]);
    assert_eq!(dml_target(&plan).1, &[] as &[ColumnId], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");

    let (plan, bindings) =
        lower_with_bindings("UPDATE users SET name = 'x' FROM orders o WHERE o.k = 1 RETURNING id");
    assert_eq!(scans_of(&plan, &bindings, "orders"), vec![names(&["K"])]);
    assert_eq!(display_names(dml_target(&plan).1, &bindings), vec!["ID"]);

    let (plan, bindings) =
        lower_with_bindings("UPDATE users SET name = 'x' FROM orders o, items i WHERE id = 1");
    assert_eq!(dml_target(&plan).1, &[] as &[ColumnId], "{plan:#?}");
    let sourceless: Vec<String> = unattributed(&bindings)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(sourceless, vec!["id".to_string()], "{plan:#?}");

    // A FROM item's own condition reads no row of the target.
    let (plan, bindings) = lower_with_bindings(
        "UPDATE users SET name = 'x' FROM orders o JOIN items i ON i.k = o.k AND id = 1",
    );
    assert_eq!(dml_target(&plan).1, &[] as &[ColumnId], "{plan:#?}");
    assert_eq!(unattributed(&bindings).len(), 1, "{plan:#?}");
}

#[test]
fn a_merge_arm_reads_the_rows_that_exist_in_it() {
    let _folding = crate::ir::normalize::default_folding();
    let merge = "MERGE INTO users u USING accounts t ON u.id = t.id";
    // The target's columns each arm reads under a bare `email`, and
    // the source's.
    let read = |arm: &str| {
        let (plan, bindings) = lower_with_bindings(&format!("{merge} {arm}"));
        let target: Vec<String> = display_names(dml_target(&plan).1, &bindings)
            .into_iter()
            .filter(|name| name == "EMAIL")
            .collect();
        let source: Vec<String> = scans_of(&plan, &bindings, "accounts")
            .concat()
            .into_iter()
            .filter(|name| name == "EMAIL")
            .collect();
        (target.len(), source.len())
    };
    // A matched pair: the only source is taken to have the name.
    assert_eq!(read("WHEN MATCHED THEN UPDATE SET name = email"), (0, 1));
    assert_eq!(read("WHEN MATCHED AND email = 'x' THEN DELETE"), (0, 1));
    // No target row: the source's.
    assert_eq!(
        read("WHEN NOT MATCHED THEN INSERT (id, name) VALUES (t.id, email)"),
        (0, 1)
    );
    // No source row: the target's.
    assert_eq!(
        read("WHEN NOT MATCHED BY SOURCE THEN UPDATE SET name = email"),
        (1, 0)
    );
    assert_eq!(
        read("WHEN NOT MATCHED BY SOURCE AND email = 'x' THEN DELETE"),
        (1, 0)
    );
}

/// The columns of no source `src` reads, each with whether it is
/// recorded as ambiguous; what the statement's target lists; and
/// what each scan of `users` lists. Lowered with `USERS (ID, NAME,
/// EMAIL)` in `ANALYTICS.PUBLIC` and in `ANALYTICS.STAGING`, and
/// `ORDERS (ID, USER_ID)` in the first.
#[allow(clippy::type_complexity)] // one tuple, read once per case
fn sourceless_target_and_users(src: &str) -> (Vec<(String, bool)>, Vec<String>, Vec<Vec<String>>) {
    let users: (&str, &[&str]) = ("USERS", &["ID", "NAME", "EMAIL"]);
    let (plan, catalog, bindings) = lower_with_catalog_schemas(
        src,
        &SessionContext::default(),
        &[
            ("PUBLIC", &[users, ("ORDERS", &["ID", "USER_ID"])]),
            ("STAGING", &[users]),
        ],
    );
    let sourceless = unattributed(&bindings)
        .into_iter()
        .map(|(column, name)| (name, catalog.column_is_ambiguous(column)))
        .collect();
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}");
    (
        sourceless,
        display_names(dml_target(&plan).1, &bindings),
        scans_of(&plan, &bindings, "users"),
    )
}

#[test]
fn a_from_source_is_the_target_where_both_resolve_to_one_table() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    // One table written two ways is one instance: the FROM source
    // has the column and the target lists none.
    for (target, source) in [
        ("public.users", users),
        (users, "public.users"),
        (users, users),
    ] {
        let src = format!(
            "UPDATE {target} SET name = email FROM {source} u JOIN {orders} t ON t.id = u.id"
        );
        let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
        assert_eq!(sourceless, vec![], "{src}");
        assert_eq!(target_lists, names(&[]), "{src}");
        assert_eq!(scans, vec![names(&["ID", "EMAIL"])], "{src}");
    }
    // Two tables that share a name are two sources. Both declare the
    // name: ambiguous.
    let src = format!("UPDATE {users} SET name = email FROM analytics.staging.users");
    let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
    assert_eq!(sourceless, vec![("email".to_string(), true)], "{src}");
    assert_eq!(target_lists, names(&[]), "{src}");
    assert_eq!(scans, vec![names(&[])], "{src}");
    // One the catalog does not know is not known to declare it: the
    // name is the target's.
    let src = format!("UPDATE {users} SET name = email FROM elsewhere.users");
    let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
    assert_eq!(sourceless, vec![], "{src}");
    assert_eq!(target_lists, names(&["EMAIL"]), "{src}");
    assert_eq!(scans, vec![names(&[])], "{src}");
    // A source read under the alias the target is written as is the
    // target, whatever table it reads.
    let src = format!("UPDATE u SET name = email FROM {users} u JOIN {orders} t ON t.id = u.id");
    let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
    assert_eq!(sourceless, vec![], "{src}");
    assert_eq!(target_lists, names(&[]), "{src}");
    assert_eq!(scans, vec![names(&["ID", "EMAIL"])], "{src}");
}

#[test]
fn a_merge_source_is_never_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    // Two instances of one table: a name both declare is ambiguous.
    for merge in [
        format!("MERGE INTO {users} USING {users} s ON users.id = s.id"),
        format!("MERGE INTO {users} u USING {users} ON u.id = users.id"),
    ] {
        let src = format!("{merge} WHEN MATCHED AND email = 'x' THEN DELETE");
        let (sourceless, _, _) = sourceless_target_and_users(&src);
        assert_eq!(sourceless, vec![("email".to_string(), true)], "{src}");
    }
    // With no catalog the only source is taken to have the name.
    let (plan, bindings) = lower_with_bindings(
        "MERGE INTO users USING users s ON users.id = s.id \
             WHEN MATCHED AND email = 'x' THEN DELETE",
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    assert_eq!(
        scans_of(&plan, &bindings, "users"),
        vec![names(&["ID", "EMAIL"])],
        "{plan:#?}"
    );
    assert_eq!(
        display_names(dml_target(&plan).1, &bindings),
        names(&["ID"])
    );
}

#[test]
fn a_name_no_scope_has_is_charged_to_the_source_that_is_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    // The FROM source `u` is the target's row: it holds the name, in
    // every clause, and the target lists nothing.
    let from = format!("FROM {users} u JOIN {orders} t ON t.id = u.id");
    for src in [
        format!("UPDATE {users} SET name = 'x' {from} WHERE nosuch = 1"),
        format!("UPDATE {users} SET name = nosuch {from}"),
        format!("UPDATE public.users SET name = 'x' {from} WHERE nosuch = 1"),
        format!("DELETE FROM {users} {from} WHERE nosuch = 1"),
    ] {
        let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
        assert_eq!(sourceless, vec![], "{src}");
        assert_eq!(target_lists, names(&[]), "{src}");
        assert_eq!(scans, vec![names(&["ID", "NOSUCH"])], "{src}");
    }
    // A target that is a source of its own beside two tables holds it.
    let src = format!(
        "UPDATE {users} SET name = 'x' FROM {orders} t JOIN analytics.staging.users s \
             ON s.id = t.id WHERE nosuch = 1"
    );
    let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
    assert_eq!(sourceless, vec![], "{src}");
    assert_eq!(target_lists, names(&["NOSUCH"]), "{src}");
    assert_eq!(scans, vec![names(&["ID"])], "{src}");
}

#[test]
fn the_tables_listed_before_set_are_sources_and_the_first_is_the_targets_row() {
    let _folding = crate::ir::normalize::default_folding();
    let mysql = crate::dialect::mysql();
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    // The columns of no source with whether each is ambiguous, what
    // the target lists, what the scans of `users` and of `orders`
    // list, and whether the statement has a FROM plan.
    let read = |src: &str| {
        let stmt = parse_one_with_dialect(src, &*mysql);
        let (plan, catalog, bindings) = lower_stmt_with_catalog_schemas(
            &stmt,
            src,
            &SessionContext::default(),
            &[(
                "PUBLIC",
                &[
                    ("USERS", &["ID", "NAME", "EMAIL"]),
                    ("ORDERS", &["ID", "USER_ID", "NAME"]),
                ],
            )],
        );
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
        let RelPlan::Update { from, .. } = &plan else {
            panic!("expected an UPDATE, got {plan:#?}");
        };
        let sourceless: Vec<(String, bool)> = unattributed(&bindings)
            .into_iter()
            .map(|(column, name)| (name, catalog.column_is_ambiguous(column)))
            .collect();
        (
            sourceless,
            display_names(dml_target(&plan).1, &bindings),
            scans_of(&plan, &bindings, "users").concat(),
            scans_of(&plan, &bindings, "orders").concat(),
            from.is_some(),
        )
    };
    let join = format!("UPDATE {orders} o JOIN {users} u ON u.id = o.user_id");
    let comma = format!("UPDATE {orders} o, {users} u");
    // A name only the joined table declares is its column; the
    // first table is read as a source and the target lists nothing.
    for src in [
        format!("{join} SET o.user_id = 1 WHERE email = 'q'"),
        format!("{join} SET o.user_id = email"),
        format!("{comma} SET o.user_id = 1 WHERE u.id = o.user_id AND email = 'q'"),
        format!(
            "{join} SET o.user_id = 1 \
                 WHERE EXISTS (SELECT 1 FROM {orders} k WHERE k.user_id = email)"
        ),
        format!(
            "UPDATE {orders} JOIN {users} ON users.id = orders.user_id \
                 SET orders.user_id = 1 WHERE email = 'q'"
        ),
    ] {
        let (sourceless, target, users, orders, from) = read(&src);
        assert_eq!(sourceless, vec![], "{src}");
        assert_eq!(target, names(&[]), "{src}");
        assert!(users.contains(&"EMAIL".to_string()), "{src}: {users:?}");
        assert!(!orders.contains(&"EMAIL".to_string()), "{src}: {orders:?}");
        assert!(from, "{src}");
    }
    // A name two of the tables declare is ambiguous.
    for src in [
        format!("{join} SET o.user_id = 1 WHERE name = 'q'"),
        format!("{comma} SET o.user_id = 1 WHERE u.id = o.user_id AND name = 'q'"),
    ] {
        let (sourceless, target, ..) = read(&src);
        assert_eq!(sourceless, vec![("name".to_string(), true)], "{src}");
        assert_eq!(target, names(&[]), "{src}");
    }
    // One table before `SET`: the target is no FROM source.
    let src = format!("UPDATE {orders} o SET o.name = 'x' WHERE user_id = 2");
    let (sourceless, target, _, orders, from) = read(&src);
    assert_eq!(sourceless, vec![], "{src}");
    assert_eq!(target, names(&["USER_ID"]), "{src}");
    assert_eq!(orders, names(&[]), "{src}");
    assert!(!from, "{src}");
}

#[test]
fn a_bigquery_region_qualifier_is_part_of_the_project_path() {
    let scan_table = |plan: &RelPlan| -> TableRef {
        let RelPlan::Project { input, .. } = plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Scan { table, .. } = input.as_ref() else {
            panic!("expected Scan, got {plan:#?}");
        };
        table.clone()
    };
    {
        let _folding = crate::ir::normalize::set_normalization_dialect("bigquery");
        let (plan, _) = lower_as(
            "SELECT job_id FROM my-proj.region-us.INFORMATION_SCHEMA.JOBS",
            crate::dialect::bigquery().as_ref(),
        );
        let table = scan_table(&plan);
        assert_eq!(table.server, None, "{table:?}");
        assert_eq!(table.db.as_deref(), Some("my-proj.region-us"), "{table:?}");
        assert_eq!(
            table.schema.as_deref(),
            Some("INFORMATION_SCHEMA"),
            "{table:?}"
        );
    }
    // T-SQL's four parts name a linked server.
    let _folding = crate::ir::normalize::set_normalization_dialect("mssql");
    let (plan, _) = lower_as(
        "SELECT id FROM srv.db.dbo.t",
        crate::dialect::mssql().as_ref(),
    );
    let table = scan_table(&plan);
    assert_eq!(table.server.as_deref(), Some("srv"), "{table:?}");
    assert_eq!(table.db.as_deref(), Some("db"), "{table:?}");
}

#[test]
fn a_from_source_on_another_server_is_not_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let local = "analytics.public.users";
    let join = "JOIN analytics.public.orders t ON t.id = u.id";
    // Another server's table of the same name is a second source:
    // the name both declare is ambiguous.
    for (target, source) in [
        (local, "srv.analytics.public.users"),
        ("srv.analytics.public.users", local),
        ("s1.analytics.public.users", "s2.analytics.public.users"),
    ] {
        let src = format!("UPDATE {target} SET name = email FROM {source} u {join}");
        let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
        assert_eq!(sourceless, vec![("email".to_string(), true)], "{src}");
        assert_eq!(target_lists, names(&[]), "{src}");
        assert_eq!(scans, vec![names(&["ID"])], "{src}");
    }
    // One server written twice, in any case, is one table.
    for target in ["srv.analytics.public.users", "SRV.analytics.public.users"] {
        let src =
            format!("UPDATE {target} SET name = email FROM srv.analytics.public.users u {join}");
        let (sourceless, target_lists, scans) = sourceless_target_and_users(&src);
        assert_eq!(sourceless, vec![], "{src}");
        assert_eq!(target_lists, names(&[]), "{src}");
        assert_eq!(scans, vec![names(&["ID", "EMAIL"])], "{src}");
    }
}

#[test]
fn where_the_catalog_resolves_neither_reference_the_names_decide_before_the_server_parts() {
    let _folding = crate::ir::normalize::default_folding();
    // What the target lists and what the scan of `users` lists: a
    // `RETURNING` name nothing is known to hold is the target's, so
    // it is on the scan exactly where the scan is the target's row.
    let postgres = crate::dialect::postgres();
    let lists = |src: &str| {
        let stmt = parse_one_with_dialect(src, &*postgres);
        let (plan, _, bindings) = lower_stmt_with_catalog_schemas(
            &stmt,
            src,
            &SessionContext::default(),
            &[("PUBLIC", &[])],
        );
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
        let upper = |names: Vec<String>| -> Vec<String> {
            names.iter().map(|name| name.to_uppercase()).collect()
        };
        (
            upper(display_names(dml_target(&plan).1, &bindings)),
            upper(scans_of(&plan, &bindings, "users").concat()),
        )
    };
    let (none, email) = (names(&[]), names(&["EMAIL"]));
    let update = |target: &str, source: &str| {
        format!("UPDATE {target} SET name = 'x' FROM {source} RETURNING email")
    };
    let linked = "srv.analytics.public.users";
    // An unaliased source answers to the target's name: one table,
    // whatever server part either carries.
    for (target, source) in [("users", linked), (linked, "users"), ("users", "users")] {
        let src = update(target, source);
        assert_eq!(lists(&src), (none.clone(), email.clone()), "{src}");
    }
    // Under an alias it does not answer: one table only where the
    // two are written alike, server part included.
    let src = update(linked, &format!("{linked} u"));
    assert_eq!(lists(&src), (none.clone(), email.clone()), "{src}");
    for (target, source) in [
        ("users", format!("{linked} u")),
        (
            "s1.analytics.public.users",
            "s2.analytics.public.users u".to_string(),
        ),
    ] {
        let src = update(target, &source);
        assert_eq!(lists(&src), (email.clone(), none.clone()), "{src}");
    }
}

#[test]
fn a_table_the_catalog_lists_with_no_columns_could_have_any_name() {
    let _folding = crate::ir::normalize::default_folding();
    let emptyt = "analytics.public.emptyt";
    let users = "analytics.public.users";
    let accounts = "analytics.public.accounts";
    // What the scans of `emptyt`, `users`, `accounts` and the
    // uncatalogued `t` list, and what the statement's target lists.
    let lists = |src: &str| {
        let (plan, _, bindings) = lower_with_catalog_tables(
            src,
            &[
                ("EMPTYT", &[]),
                ("USERS", &["ID", "EMAIL"]),
                ("ACCOUNTS", &["ID", "OWNER"]),
            ],
        );
        let target = if let RelPlan::Update { .. } = &plan {
            display_names(dml_target(&plan).1, &bindings)
        } else {
            Vec::new()
        };
        let [emptyt, users, accounts, t] = ["emptyt", "users", "accounts", "t"]
            .map(|table| scans_of(&plan, &bindings, table).concat());
        (emptyt, users, accounts, t, target)
    };
    let none = names(&[]);
    // A nested block over such a table reads its own table's column:
    // the catalog does not say the table lacks the name.
    let src = format!("SELECT (SELECT email FROM {emptyt} e) AS v FROM {users} u");
    assert_eq!(lists(&src).0, names(&["EMAIL"]), "{src}");
    assert_eq!(lists(&src).1, none, "{src}");
    let src = format!(
        "SELECT u.id FROM {users} u WHERE EXISTS (SELECT 1 FROM {emptyt} e WHERE e.id = email)"
    );
    assert_eq!(lists(&src).0, names(&["ID", "EMAIL"]), "{src}");
    assert_eq!(lists(&src).1, names(&["ID"]), "{src}");
    // Such a table around a nested block could have the name its own
    // table lacks.
    let src = format!("SELECT (SELECT email FROM {accounts} t) AS v FROM {emptyt} e");
    assert_eq!(lists(&src).0, names(&["EMAIL"]), "{src}");
    assert_eq!(lists(&src).2, none, "{src}");
    // The target alike: in a `RETURNING` list a name it could have is
    // its own.
    let src = format!("UPDATE {emptyt} SET v = 1 FROM elsewhere.t WHERE t.id = 1 RETURNING email");
    let (_, _, _, t, target) = lists(&src);
    assert_eq!(t, names(&["ID"]), "{src}");
    assert_eq!(target, names(&["EMAIL"]), "{src}");
}

/// What holds the bare read of `name` written last in the `UPDATE`
/// `src`: `target`, `table <alias>`, `merged`, `listed` (a column a
/// derived table or CTE lists), `ambiguous` or `no source`. Lowered
/// with `USERS (ID, NAME, EMAIL)`, `ITEMS (ID, EMAIL)`, `ORDERS (ID,
/// USER_ID)` and `ACCOUNTS (ID, OWNER)`.
fn last_bare_read_holder(src: &str, name: &str) -> String {
    struct Reads<'p> {
        src: &'p str,
        name: &'p str,
        reads: BTreeMap<u32, ColumnId>,
        scans: Vec<(crate::ast::NodeId, String)>,
        target: Option<crate::ast::NodeId>,
    }
    impl<'p> RelPlanVisitor<'p> for Reads<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::Scan {
                node_id,
                alias,
                table,
                ..
            } = plan
            {
                let named = match alias {
                    Some(alias) => alias.as_str().to_string(),
                    None => table.name.clone(),
                };
                self.scans.push((*node_id, named));
            }
            if let RelPlan::Update { target_node, .. } = plan {
                self.target = Some(*target_node);
            }
            walk_rel_plan(self, plan);
        }
        fn visit_scalar_expr(&mut self, expr: &'p ScalarExpr) {
            if let ScalarExpr::Column { column, span } | ScalarExpr::OuterRef { column, span, .. } =
                expr
            {
                let written = slice_span(self.src, *span).unwrap_or("");
                let before = Span {
                    start: 0,
                    end: span.start,
                };
                let qualified = slice_span(self.src, before).is_some_and(|s| s.ends_with('.'));
                if written.eq_ignore_ascii_case(self.name) && !qualified {
                    self.reads.insert(span.start, *column);
                }
            }
            crate::ir::visitor::walk_scalar_expr(self, expr);
        }
    }
    let (plan, catalog, bindings) = lower_with_catalog_tables(
        src,
        &[
            ("USERS", &["ID", "NAME", "EMAIL"]),
            ("ITEMS", &["ID", "EMAIL"]),
            ("ORDERS", &["ID", "USER_ID"]),
            ("ACCOUNTS", &["ID", "OWNER"]),
        ],
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}");
    let mut found = Reads {
        src,
        name,
        reads: BTreeMap::new(),
        scans: Vec::new(),
        target: None,
    };
    found.visit_rel_plan(&plan);
    found
        .reads
        .values()
        .last()
        .map(|column| match bindings.get(*column).map(|b| &b.origin) {
            Some(ColumnOrigin::Table { table_node, .. }) if Some(*table_node) == found.target => {
                "target".to_string()
            }
            Some(ColumnOrigin::Table { table_node, .. }) => {
                let scan = found.scans.iter().find(|(node, _)| node == table_node);
                format!("table {}", scan.map_or("?", |(_, named)| named.as_str()))
            }
            Some(ColumnOrigin::Unattributed { .. }) => match catalog.column_is_ambiguous(*column) {
                true => "ambiguous".to_string(),
                false => "no source".to_string(),
            },
            Some(ColumnOrigin::Merged { .. }) => "merged".to_string(),
            Some(
                ColumnOrigin::Computed { .. }
                | ColumnOrigin::SetOp { .. }
                | ColumnOrigin::OuterRef { .. }
                | ColumnOrigin::RecursiveRef { .. }
                | ColumnOrigin::Variable { .. },
            ) => "listed".to_string(),
            None => "unbound".to_string(),
        })
        .unwrap_or_else(|| "not read".to_string())
}

#[test]
fn what_holds_a_name_is_the_same_in_every_clause_and_from_a_nested_block() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users";
    let items = "analytics.public.items";
    let orders = "analytics.public.orders";
    let accounts = "analytics.public.accounts";
    let listing = format!("(SELECT id, email FROM {items})");
    // (WITH list, target, written column, FROM, join, name, holder)
    let shapes: [(String, &str, &str, String, &str, &str, &str); 12] = [
        // Held by one table of the FROM list.
        (
            String::new(),
            orders,
            "user_id",
            format!("{users} u"),
            "u.id = t.id",
            "email",
            "table U",
        ),
        // Merged by a join: the target has no such column.
        (
            String::new(),
            orders,
            "user_id",
            format!("{users} u JOIN {items} i USING (email)"),
            "u.id = t.id",
            "email",
            "merged",
        ),
        (
            String::new(),
            orders,
            "user_id",
            format!("{users} u NATURAL JOIN {items} i"),
            "u.name = 'n'",
            "email",
            "merged",
        ),
        // Listed by a derived table, by a CTE.
        (
            String::new(),
            orders,
            "user_id",
            format!("{listing} d"),
            "d.id = t.id",
            "email",
            "listed",
        ),
        (
            format!("WITH c AS {listing} "),
            orders,
            "user_id",
            "c".to_string(),
            "c.id = t.id",
            "email",
            "listed",
        ),
        // Two tables of the FROM list declare it.
        (
            String::new(),
            orders,
            "user_id",
            format!("{users} u, {items} i"),
            "u.id = t.id",
            "email",
            "ambiguous",
        ),
        // The target alone declares it.
        (
            String::new(),
            users,
            "name",
            format!("{orders} o"),
            "o.user_id = t.id",
            "email",
            "target",
        ),
        // The target beside a table, a listing item, a merged column.
        (
            String::new(),
            users,
            "name",
            format!("{items} i"),
            "i.id = t.id",
            "email",
            "ambiguous",
        ),
        (
            String::new(),
            users,
            "name",
            format!("{listing} d"),
            "d.id = t.id",
            "email",
            "ambiguous",
        ),
        (
            format!("WITH c AS {listing} "),
            users,
            "name",
            "c".to_string(),
            "c.id = t.id",
            "email",
            "ambiguous",
        ),
        (
            String::new(),
            users,
            "name",
            format!("{items} i JOIN {accounts} a USING (id)"),
            "a.owner = t.name",
            "id",
            "ambiguous",
        ),
        (
            String::new(),
            users,
            "name",
            format!("{orders} o NATURAL JOIN {accounts} a"),
            "a.owner = t.name",
            "id",
            "ambiguous",
        ),
    ];
    for (with, target, written, from, join, name, holder) in &shapes {
        let update =
            format!("{with}UPDATE {target} t SET {written} = 'x' FROM {from} WHERE {join}");
        let reads = [
            // The statement's own clause, and a block nested in it.
            format!("{update} AND {name} = 'q'"),
            format!("{update} AND EXISTS (SELECT {name})"),
            // Directly in its RETURNING list, and nested there.
            format!("{update} RETURNING {name}"),
            format!("{update} RETURNING (SELECT {name}) AS v"),
        ];
        for src in &reads {
            assert_eq!(last_bare_read_holder(src, name), *holder, "{src}");
        }
    }
}

#[test]
fn a_from_table_and_a_target_are_found_through_the_sessions_default_schema() {
    let _folding = crate::ir::normalize::default_folding();
    // `users` and `items` are tables of both schemas, so their bare
    // names say which only through the session's default.
    let public: &[(&str, &[&str])] = &[
        ("USERS", &["ID", "NAME", "EMAIL"]),
        ("ITEMS", &["ID", "EMAIL"]),
        ("ORDERS", &["ID", "USER_ID"]),
    ];
    let staging: &[(&str, &[&str])] = &[("USERS", &["ID"]), ("ITEMS", &["ID"])];
    let session = SessionContext {
        db: Some("ANALYTICS".to_string()),
        schema: Some("PUBLIC".to_string()),
        search_path: Vec::new(),
        unknown: Vec::new(),
        making: None,
    };
    let lowered = |src: &str| {
        let (plan, catalog, bindings) =
            lower_with_catalog_schemas(src, &session, &[("PUBLIC", public), ("STAGING", staging)]);
        let sourceless: Vec<(String, bool)> = unattributed(&bindings)
            .into_iter()
            .map(|(column, name)| (name, catalog.column_is_ambiguous(column)))
            .collect();
        (sourceless, scans_of(&plan, &bindings, "users"))
    };
    // The one FROM table that declares the name has it.
    let (sourceless, users) = lowered("SELECT email FROM users u, orders o");
    assert_eq!(sourceless, vec![]);
    assert_eq!(users, vec![names(&["EMAIL"])]);
    // The target and a FROM table both declare it.
    let (sourceless, _) =
        lowered("UPDATE users SET name = 'x' FROM items i WHERE i.id = users.id AND email = 'y'");
    assert_eq!(sourceless, vec![("email".to_string(), true)]);
}

#[test]
fn a_name_an_enclosing_source_lists_is_that_sources_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (outer, [_, orders, _]) = outer_names_and_listed(
        "SELECT 1 FROM (SELECT 1 AS email) d WHERE EXISTS \
             (SELECT 1 FROM analytics.public.orders o WHERE email = 'x')",
    );
    assert_eq!(outer, vec![(1, "EMAIL".to_string())]);
    assert_eq!(orders, vec![names(&[])]);
}

#[test]
fn a_bare_name_in_a_derived_table_reads_no_sibling_from_item() {
    let _folding = crate::ir::normalize::default_folding();
    // `orders` has no `email` and `users` has: the name stays the
    // body's table's, in either order of the FROM items.
    for from in [
        "analytics.public.users u JOIN (SELECT email FROM analytics.public.orders) d ON 1 = 1",
        "(SELECT email FROM analytics.public.orders) d JOIN analytics.public.users u ON 1 = 1",
        "analytics.public.users u, (SELECT email FROM analytics.public.orders) d",
    ] {
        let (outer, [users, orders, _]) =
            outer_names_and_listed(&format!("SELECT u.id FROM {from}"));
        assert_eq!(outer, vec![], "FROM {from}");
        assert_eq!(orders, vec![names(&["EMAIL"])], "FROM {from}");
        assert_eq!(users, vec![names(&["ID"])], "FROM {from}");
    }
    // The blocks further out are still read, past the siblings.
    let (outer, [users, orders, items]) = outer_names_and_listed(
        "SELECT u.id FROM analytics.public.users u WHERE u.id IN \
             (SELECT i.id FROM analytics.public.items i, \
              (SELECT name FROM analytics.public.orders) d)",
    );
    assert_eq!(outer, vec![(2, "NAME".to_string())]);
    assert_eq!(users, vec![names(&["ID", "NAME"])]);
    assert_eq!(orders, vec![names(&[])]);
    assert_eq!(items, vec![names(&["ID"])]);
}

#[test]
fn a_bare_name_in_a_lateral_derived_table_reads_the_items_before_it() {
    let _folding = crate::ir::normalize::default_folding();
    for from in [
        "analytics.public.users u, LATERAL (SELECT email FROM analytics.public.orders) d",
        "analytics.public.users u JOIN LATERAL \
             (SELECT email FROM analytics.public.orders) d ON 1 = 1",
        "analytics.public.users u CROSS APPLY (SELECT email FROM analytics.public.orders) d",
    ] {
        let (outer, [users, orders, _]) =
            outer_names_and_listed(&format!("SELECT u.id FROM {from}"));
        assert_eq!(outer, vec![(1, "EMAIL".to_string())], "FROM {from}");
        assert_eq!(orders, vec![names(&[])], "FROM {from}");
        assert_eq!(users, vec![names(&["EMAIL", "ID"])], "FROM {from}");
    }
}

/// The column a field access reads and the fields of its path.
fn field_access(expr: &ScalarExpr) -> (&ScalarExpr, Vec<&str>) {
    let ScalarExpr::FieldAccess {
        base,
        path,
        cast: None,
        ..
    } = expr
    else {
        panic!("expected a field access, got {expr:#?}");
    };
    let fields = path
        .iter()
        .map(|step| match step {
            crate::ir::scalar::FieldStep::Field(field) => field.as_str(),
            other => panic!("expected a field step, got {other:#?}"),
        })
        .collect();
    (base, fields)
}

#[test]
fn a_struct_path_is_a_field_access_on_a_sources_column() {
    let _folding = crate::ir::normalize::default_folding();
    for (path, fields) in [
        ("u.name.first", vec!["first"]),
        ("u.name.first.initial", vec!["first", "initial"]),
    ] {
        let (plan, bindings) = lower_with_bindings(&format!("SELECT {path} FROM users u"));
        let (base, path_fields) = field_access(single_item_expr(&plan));
        assert_eq!(path_fields, fields, "{plan:#?}");
        let ScalarExpr::Column { column, .. } = base else {
            panic!("expected a column under the path, got {base:#?}");
        };
        assert_eq!(display_names(&[*column], &bindings), vec!["NAME"]);
        assert_eq!(scanned(find_scan(&plan)), [*column], "{plan:#?}");
        assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    }
    // A path and a plain reference to its column read one column.
    let (plan, _bindings) = lower_with_bindings("SELECT u.name.first, u.name FROM users u");
    let RelPlan::Project { items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let [ProjectItem::Expr(path), ProjectItem::Expr(plain)] = items.as_slice() else {
        panic!("expected two expression items, got {items:#?}");
    };
    assert_eq!(columns_read(&path.expr), columns_read(&plain.expr));
    // Through an enclosing block's source.
    let (plan, bindings) = lower_with_bindings(
        "SELECT 1 FROM users u WHERE EXISTS \
             (SELECT 1 FROM orders o WHERE o.buyer = u.name.first)",
    );
    let [(1, name)] = outer_refs(&plan)[..] else {
        panic!("expected one outer reference: {plan:#?}");
    };
    assert_eq!(scans_of(&plan, &bindings, "users"), vec![names(&["NAME"])]);
    assert_eq!(display_names(&[name], &bindings), vec!["NAME"]);
}

#[test]
fn a_dotted_path_ending_in_a_sources_name_is_that_sources_column() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT public.users.id FROM public.users",
        "SELECT analytics.public.users.id FROM analytics.public.users",
        "SELECT users.users.id FROM users.users",
        "SELECT u.orders.id FROM users u JOIN orders ON orders.user_id = u.id",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let ScalarExpr::Column { column, .. } = single_item_expr(&plan) else {
            panic!("{src}: expected a column, got {plan:#?}");
        };
        assert_eq!(display_names(&[*column], &bindings), vec!["ID"], "{src}");
        assert!(
            listed_by_sources(&plan).contains(column),
            "{src}: {plan:#?}"
        );
        assert_eq!(unattributed(&bindings), vec![], "{src}: {plan:#?}");
    }
}

#[test]
fn a_dotted_path_whose_head_names_no_source_stays_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    assert_unattributed("SELECT name.first FROM users u", &["name.first"]);
    assert_unattributed("SELECT x.name.first FROM users u", &["x.name.first"]);
}

#[test]
fn a_qualified_position_is_a_column_the_scan_lists() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT $1, u.$2, u.$2 + u.$1 AS both FROM users u");
    let RelPlan::Project { items, input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let [ProjectItem::Expr(bare), ProjectItem::Expr(second), ProjectItem::Expr(both)] =
        items.as_slice()
    else {
        panic!("expected three expression items, got {items:#?}");
    };
    let [bare] = columns_read(&bare.expr)[..] else {
        panic!("expected the item to read one column, got {bare:#?}");
    };
    let [second] = columns_read(&second.expr)[..] else {
        panic!("expected the item to read one column, got {second:#?}");
    };
    let [again, first] = columns_read(&both.expr)[..] else {
        panic!("expected the item to read two columns, got {both:#?}");
    };
    assert_eq!(again, second, "{plan:#?}");
    let RelPlan::Scan {
        columns, node_id, ..
    } = input.as_ref()
    else {
        panic!("expected a Scan, got {input:#?}");
    };
    // The bare position is the one source's column too.
    assert_eq!(bare, first, "{plan:#?}");
    assert_eq!(columns, &vec![first, second], "{plan:#?}");
    assert_eq!(display_names(columns, &bindings), vec!["$1", "$2"]);
    assert_eq!(table_node_of(second, &bindings), *node_id);
    // Read from a nested query, it is the enclosing source's.
    let (plan, bindings) = lower_with_bindings(
        "SELECT 1 FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.id = u.$1)",
    );
    let [(1, first)] = outer_refs(&plan)[..] else {
        panic!("expected one outer reference: {plan:#?}");
    };
    assert_eq!(display_names(&[first], &bindings), vec!["$1"]);
    assert_eq!(scans_of(&plan, &bindings, "users"), vec![names(&["$1"])]);
    // A qualifier that names no source leaves it unattributed.
    assert_unattributed("SELECT x.$1 FROM users u", &["x.$1"]);
}

#[test]
fn a_qualified_position_is_the_sources_column_at_that_position() {
    let _folding = crate::ir::normalize::default_folding();
    // A VALUES list.
    let (plan, bindings) = lower_with_bindings("SELECT v.$2 FROM (VALUES (1, 'a')) v");
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::Values { columns, .. } = input else {
        panic!("expected Values, got {input:#?}");
    };
    assert_eq!(columns.len(), 2, "{plan:#?}");
    assert_eq!(reads, vec![columns[1]], "{plan:#?}");
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    // A derived table and a CTE whose columns are all known.
    let (plan, _bindings) =
        lower_with_bindings("SELECT d.$2, d.name FROM (SELECT id, name FROM users) d");
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::DerivedTable { columns, .. } = input else {
        panic!("expected a DerivedTable, got {input:#?}");
    };
    assert_eq!(reads, vec![columns[1], columns[1]], "{plan:#?}");
    let (plan, _bindings) =
        lower_with_bindings("WITH c AS (SELECT id, name FROM users) SELECT c.$1 FROM c");
    let (reads, input) = item_reads_and_input(with_scope(&plan).1);
    let RelPlan::CteRef { columns, .. } = input else {
        panic!("expected a CteRef, got {input:#?}");
    };
    assert_eq!(reads, vec![columns[0]], "{plan:#?}");
    // A position past the known columns names none of them.
    assert_unattributed("SELECT v.$3 FROM (VALUES (1, 'a')) v", &["v.$3"]);
}

/// `src` lowered with a catalog that lists `USERS` as `EMAIL`, `ID`:
/// sorted by name, as a snapshot that does not record the order of a
/// table's columns holds them.
fn lower_with_name_sorted_users(src: &str) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    lower_with_unordered_catalog_tables(src, &[("USERS", &["EMAIL", "ID"])])
}

/// A catalog that lists each of `tables`, a name and its columns, under
/// `ANALYTICS.PUBLIC`, recording the order of their columns where
/// `in_order` says so.
fn catalog_of_tables(tables: &[(&str, &[&str])], in_order: bool) -> CatalogIndex {
    let tables: Vec<serde_json::Value> = tables
        .iter()
        .map(|(name, columns)| {
            let columns: Vec<serde_json::Value> = columns
                .iter()
                .map(|column| {
                    serde_json::json!({ "name": column, "data_type": "NUMBER", "nullable": true })
                })
                .collect();
            serde_json::json!({
                "name": name,
                "kind": "Table",
                "columns": columns,
                "columns_in_order": in_order
            })
        })
        .collect();
    let snapshot: crate::catalog::CatalogSnapshot = serde_json::from_value(serde_json::json!({
        "schema_version": crate::CATALOG_SCHEMA_VERSION,
        "databases": [{ "name": "ANALYTICS", "schemas": [{ "name": "PUBLIC", "tables": tables }]}]
    }))
    .expect("snapshot parses");
    CatalogIndex::from_snapshot(snapshot).expect("valid catalog")
}

/// `src`, read as `dialect` reads it, lowered under what `dialect`
/// states its syntax means, with [`catalog_of_tables`].
fn lower_under_with_catalog_tables(
    src: &str,
    dialect: &dyn Dialect,
    tables: &[(&str, &[&str])],
    in_order: bool,
) -> (RelPlan, BindingTable) {
    let catalog = catalog_of_tables(tables, in_order);
    let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let (plan, _catalog_ctx, bindings, _facts, _policy) = lower_query_with_declared_names(
        &parse_one_with_dialect(src, dialect),
        src,
        StrictMode::Permissive,
        &functions,
        &SessionContext::default(),
        Some(&catalog),
        None,
        AroundStatement::under(dialect.syntax_meaning()),
    )
    .expect("lower");
    (plan, bindings)
}

/// `src` lowered with a catalog that lists each of `tables`, a name and
/// its columns, under `ANALYTICS.PUBLIC`, without recording the order
/// of their columns.
fn lower_with_unordered_catalog_tables(
    src: &str,
    tables: &[(&str, &[&str])],
) -> (RelPlan, IndexedCatalogContext, BindingTable) {
    let catalog = catalog_of_tables(tables, false);
    let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let (plan, catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &parse_one(src),
        src,
        StrictMode::Permissive,
        &functions,
        &SessionContext::default(),
        Some(&catalog),
    )
    .expect("lower");
    (plan, catalog_ctx, bindings)
}

// Where the catalog lists a table's columns in their order, a position
// reads the column declared there: `$1` and an alias list's first name
// are the column a read by name is.
#[test]
fn a_position_takes_the_column_an_ordered_catalog_declares_there() {
    let _folding = crate::ir::normalize::default_folding();
    let snapshot: crate::catalog::CatalogSnapshot = serde_json::from_value(serde_json::json!({
        "schema_version": crate::CATALOG_SCHEMA_VERSION,
        "databases": [{ "name": "ANALYTICS", "schemas": [{ "name": "PUBLIC", "tables": [{
            "name": "USERS",
            "columns_in_order": true,
            "columns": ["ID", "EMAIL"]
        }]}]}]
    }))
    .expect("snapshot parses");
    let catalog = CatalogIndex::from_snapshot(snapshot).expect("valid catalog");
    let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
    for src in [
        "SELECT u.$1, u.id, u.$2, u.email FROM analytics.public.users u",
        "SELECT u.a, u.id, u.b, u.email FROM analytics.public.users AS u(a, b)",
    ] {
        let (plan, catalog_ctx, _bindings, _facts) = lower_query_full_with_bindings(
            &parse_one(src),
            src,
            StrictMode::Permissive,
            &functions,
            &SessionContext::default(),
            Some(&catalog),
        )
        .expect("lower");
        let (reads, _) = item_reads_and_input(&plan);
        assert_eq!(reads[0], reads[1], "{src}: {plan:#?}");
        assert_eq!(reads[2], reads[3], "{src}: {plan:#?}");
        assert_eq!(catalog_ctx.column_in_catalog(reads[0]), Some(true), "{src}");
    }
}

#[test]
fn a_position_takes_no_column_from_the_catalogs_list() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, catalog, bindings) = lower_with_name_sorted_users(
        "SELECT u.$1, u.email, u.id, u.$1 AS again FROM analytics.public.users u",
    );
    let (reads, input) = item_reads_and_input(&plan);
    assert_eq!(
        display_names(&reads, &bindings),
        vec!["$1", "EMAIL", "ID", "$1"],
        "{plan:#?}"
    );
    assert_eq!(reads[0], reads[3], "{plan:#?}");
    assert_ne!(reads[0], reads[1], "{plan:#?}");
    assert_ne!(reads[0], reads[2], "{plan:#?}");
    assert_eq!(scanned(input), &reads[..3], "{plan:#?}");
    // A position the catalog does not place is in it where the table
    // has a column there.
    assert_eq!(catalog.column_in_catalog(reads[0]), Some(true));
    assert_eq!(catalog.column_in_catalog(reads[1]), Some(true));
    // Nor does a star the catalog expanded fix an order: the position
    // is the table's column there, which may be any it lists.
    let (plan, catalog, bindings) = lower_with_name_sorted_users(
        "SELECT d.$1, d.email, d.id FROM (SELECT * FROM analytics.public.users) d",
    );
    let (reads, input) = item_reads_and_input(&plan);
    assert_eq!(
        display_names(&reads, &bindings),
        vec!["$1", "EMAIL", "ID"],
        "{plan:#?}"
    );
    assert_ne!(reads[0], reads[1], "{plan:#?}");
    assert_ne!(reads[0], reads[2], "{plan:#?}");
    let RelPlan::DerivedTable {
        columns,
        body_columns,
        ..
    } = input
    else {
        panic!("expected a DerivedTable, got {input:#?}");
    };
    let at = columns.iter().position(|column| *column == reads[0]);
    let first = at.and_then(|at| body_columns[at].column());
    assert_eq!(
        scans_of(&plan, &bindings, "users"),
        vec![names(&["EMAIL", "ID", "$1"])],
        "{plan:#?}"
    );
    let first = first.unwrap_or_else(|| panic!("`d.$1` is paired with none: {plan:#?}"));
    assert_eq!(display_names(&[first], &bindings), vec!["$1"], "{plan:#?}");
    assert_eq!(catalog.column_in_catalog(reads[0]), None);
    assert_eq!(catalog.column_in_catalog(first), Some(true));
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn a_position_through_a_star_reads_the_stars_source_and_none_through_a_wrapper() {
    let _folding = crate::ir::normalize::default_folding();
    // A CTE whose body is a star: the reference's own column `$1`,
    // paired with the table's column at the position.
    let (plan, bindings) =
        lower_with_bindings("WITH c AS (SELECT * FROM users) SELECT c.$1 FROM c");
    let (reads, input) = item_reads_and_input(with_scope(&plan).1);
    let RelPlan::CteRef { demanded, .. } = input else {
        panic!("expected a CteRef, got {input:#?}");
    };
    assert!(demanded.iter().any(|d| d.column == reads[0]), "{plan:#?}");
    assert_eq!(scans_of(&plan, &bindings, "users"), vec![names(&["$1"])]);
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    // A set operation of itemized branches fixes the order; one
    // branch with a star does not, and the position is demanded of
    // the body.
    let (plan, _bindings) = lower_with_bindings(
        "SELECT d.$2 FROM (SELECT id, name FROM users UNION ALL SELECT id, name FROM old) d",
    );
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::DerivedTable { columns, .. } = input else {
        panic!("expected a DerivedTable, got {input:#?}");
    };
    assert_eq!(reads, vec![columns[1]], "{plan:#?}");
    let (plan, bindings) = lower_with_bindings(
        "SELECT d.$2 FROM (SELECT id, name FROM users UNION ALL SELECT * FROM old) d",
    );
    let (reads, _) = item_reads_and_input(&plan);
    assert_eq!(display_names(&reads, &bindings), vec!["$2"], "{plan:#?}");
    // The alias of a wrapper names the wrapper's output, whose order
    // nothing fixes.
    assert_unattributed(
        "SELECT p.$1 FROM (SELECT a, b, c FROM t) PIVOT (SUM(a) FOR b IN (1, 2)) AS p",
        &["p.$1"],
    );
    assert_unattributed(
        "SELECT p.$1 FROM orders PIVOT (SUM(amount) FOR user_id IN (1, 2)) AS p",
        &["p.$1"],
    );
}

/// The `CteRef`s under `plan`, in the order walked.
fn cte_refs(plan: &RelPlan) -> Vec<&RelPlan> {
    struct Refs<'p>(Vec<&'p RelPlan>);
    impl<'p> RelPlanVisitor<'p> for Refs<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::CteRef { .. } = plan {
                self.0.push(plan);
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut refs = Refs(Vec::new());
    refs.visit_rel_plan(plan);
    refs.0
}

/// The slot of its binding at which `reference`, a `CteRef`, lists
/// `column` among the columns demanded through it.
fn slot_demanded_at(reference: &RelPlan, column: ColumnId) -> usize {
    let RelPlan::CteRef { demanded, .. } = reference else {
        panic!("expected a CteRef, got {reference:#?}");
    };
    demanded
        .iter()
        .find(|d| d.column == column)
        .map(|d| d.slot as usize)
        .unwrap_or_else(|| panic!("{column:?} is not demanded: {reference:#?}"))
}

fn assert_identity(plan: &RelPlan, bindings: &BindingTable) {
    let violations = crate::ir::plan_identity::check_plan_identity(plan, bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

// `$1` folds to itself: a column named `$1` and the first column are
// two columns of a source, over a table, through an alias list and
// through a reference.
#[test]
fn a_column_named_like_a_position_is_no_position() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT \"$1\", $1 FROM t");
    let (reads, input) = item_reads_and_input(&plan);
    let [named, first] = reads[..] else {
        panic!("expected two reads, got {plan:#?}");
    };
    assert_ne!(named, first, "{plan:#?}");
    assert_eq!(scanned(input), &[named, first], "{plan:#?}");
    assert!(
        matches!(
            bindings.get(named).map(|b| &b.origin),
            Some(ColumnOrigin::Table { column: WrittenColumn::Name(name), .. })
                if name == "\"$1\""
        ),
        "{plan:#?}"
    );
    assert!(
        matches!(
            bindings.get(first).map(|b| &b.origin),
            Some(ColumnOrigin::Table {
                column: WrittenColumn::Position(0),
                ..
            })
        ),
        "{plan:#?}"
    );
    assert_identity(&plan, &bindings);
    // An alias list's name is the column at its position; a quoted
    // `$1` is the column of that name.
    for (src, dialect) in [
        ("SELECT s.a, s.\"$1\" FROM t AS s(a)", postgres()),
        (
            "SELECT s.a, s.`$1` FROM t AS s(a)",
            crate::dialect::databricks(),
        ),
    ] {
        let (plan, bindings) = lower_as(src, dialect.as_ref());
        let (reads, input) = item_reads_and_input(&plan);
        let [a, named] = reads[..] else {
            panic!("expected two reads, got {plan:#?}");
        };
        assert_ne!(a, named, "{plan:#?}");
        assert_eq!(scanned(input), &[a, named], "{plan:#?}");
        assert_identity(&plan, &bindings);
    }
    // Through a reference, a name read of `"$1"` is demanded in a slot
    // of its own, paired with the table's column of that name, and the
    // position with the table's first column.
    let (plan, bindings) =
        lower_with_bindings("WITH c AS (SELECT * FROM t) SELECT x.$1, y.\"$1\" FROM c x, c y");
    let (ctes, body) = with_scope(&plan);
    let (reads, _) = item_reads_and_input(body);
    let [x_read, y_read] = reads[..] else {
        panic!("expected two reads, got {plan:#?}");
    };
    let [x, y] = cte_refs(body)[..] else {
        panic!("expected two references, got {plan:#?}");
    };
    let (x_slot, y_slot) = (slot_demanded_at(x, x_read), slot_demanded_at(y, y_read));
    assert_ne!(x_slot, y_slot, "{plan:#?}");
    let scan = only_scan_columns(&plan);
    let [Some(first), Some(named)] =
        [x_slot, y_slot].map(|slot| ctes[0].slot_columns[slot].column())
    else {
        panic!("expected both slots paired, got {plan:#?}");
    };
    assert_ne!(first, named, "{plan:#?}");
    assert_eq!(scan, &[first, named], "{plan:#?}");
    assert!(
        matches!(
            bindings.get(named).map(|b| &b.origin),
            Some(ColumnOrigin::Table { column: WrittenColumn::Name(name), .. })
                if name == "\"$1\""
        ),
        "{plan:#?}"
    );
    assert_identity(&plan, &bindings);
}

// A name demanded of a body that may hold more columns than it lists
// is not known: a star over several sources none known to have it, a
// set operation of stars, a pivot of any values. One a body listing
// every column lacks is none of it. The same through a `CteRef` and a
// `DerivedTable`.
#[test]
fn a_name_an_open_body_may_hold_is_not_known() {
    let _folding = crate::ir::normalize::default_folding();
    let tables: &[(&str, &[&str])] = &[("ORDERS", &["ID", "USER_ID", "QUARTER", "AMOUNT"])];
    for (body, name, expected) in [
        ("SELECT * FROM a, b", "foo", SlotColumn::Unknown),
        (
            "SELECT * FROM a UNION ALL SELECT * FROM b",
            "foo",
            SlotColumn::Unknown,
        ),
        // The catalog declares no `Q1` for `orders`: it may be a value
        // the pivot yields a column for.
        (
            "SELECT * FROM analytics.public.orders \
                 PIVOT (SUM(amount) FOR quarter IN (ANY)) p",
            "\"Q1\"",
            SlotColumn::Unknown,
        ),
        ("SELECT id FROM users", "foo", SlotColumn::Absent),
    ] {
        let sql = format!("WITH c AS ({body}) SELECT r.{name} FROM c r");
        let (plan, _catalog, bindings) = lower_with_catalog_tables(&sql, tables);
        assert_identity(&plan, &bindings);
        let (ctes, query) = with_scope(&plan);
        let (reads, _) = item_reads_and_input(query);
        let [r] = cte_refs(query)[..] else {
            panic!("{sql}: expected one reference, got {plan:#?}");
        };
        let slot = slot_demanded_at(r, reads[0]);
        assert_eq!(
            ctes[0].slot_columns.get(slot),
            Some(&expected),
            "{sql}\n{plan:#?}"
        );
        let sql = format!("SELECT r.{name} FROM ({body}) r");
        let (plan, _catalog, bindings) = lower_with_catalog_tables(&sql, tables);
        assert_identity(&plan, &bindings);
        let (reads, input) = item_reads_and_input(&plan);
        let RelPlan::DerivedTable {
            columns,
            body_columns,
            ..
        } = input
        else {
            panic!("{sql}: expected a DerivedTable, got {input:#?}");
        };
        let at = columns.iter().position(|column| *column == reads[0]);
        assert_eq!(
            at.map(|at| body_columns[at]),
            Some(expected),
            "{sql}\n{plan:#?}"
        );
    }
}

// The catalog side's columns of a scan keep a column named `$1` and
// the first column apart: the name is keyed by name, the position by
// none, and both are listed.
#[test]
fn a_scans_columns_key_a_position_by_no_name() {
    use crate::ir::CatalogContext;
    let _folding = crate::ir::normalize::default_folding();
    let (plan, catalog, bindings) = lower_with_unordered_catalog_tables(
        "SELECT \"$1\", $1 FROM analytics.public.users",
        &[("USERS", &["ID", "$1"])],
    );
    let (reads, input) = item_reads_and_input(&plan);
    let [named, first] = reads[..] else {
        panic!("expected two reads, got {plan:#?}");
    };
    assert_ne!(named, first, "{plan:#?}");
    let RelPlan::Scan { table, .. } = input else {
        panic!("expected a Scan, got {input:#?}");
    };
    let columns = catalog
        .resolve_table_columns(table)
        .unwrap_or_else(|| panic!("no columns for the scan: {plan:#?}"));
    assert_eq!(columns.by_position, vec![named, first], "{plan:#?}");
    let by_name: Vec<ColumnId> = columns.by_name.values().copied().collect();
    assert_eq!(by_name, vec![named], "{plan:#?}");
    assert_eq!(
        catalog.column_origin(first).map(|(_, key)| key),
        Some(&ColumnKey::Position(0))
    );
    assert_eq!(catalog.column_in_catalog(named), Some(true));
    assert_eq!(catalog.column_in_catalog(first), Some(true));
    assert_identity(&plan, &bindings);
}

// A position read through a reference is the body's column there: the
// column a star that ends the body's select list holds there, of its
// one source, through every reference down to a table; the same
// through a `CteRef` and a `DerivedTable`.
#[test]
fn a_position_read_through_a_reference_is_the_body_column_there() {
    let _folding = crate::ir::normalize::default_folding();
    let source_of = |sql: &str| -> (Vec<Option<ColumnId>>, RelPlan, BindingTable) {
        let (plan, bindings) = lower_with_bindings(sql);
        assert_identity(&plan, &bindings);
        let sources = plan
            .output_schema()
            .into_iter()
            .map(|output| super::super::pairing::source_column(&plan, output))
            .collect();
        (sources, plan, bindings)
    };
    for sql in [
        "WITH c AS (SELECT * FROM users) SELECT x.$1 FROM c x",
        "SELECT x.$1 FROM (SELECT * FROM users) x",
        "WITH a AS (SELECT * FROM users), b AS (SELECT * FROM a) SELECT x.$1 FROM b x",
        "SELECT y.$1 FROM (SELECT * FROM (SELECT * FROM users) x) y",
        "WITH c AS (SELECT * FROM users) SELECT x.p FROM c AS x(p)",
        "SELECT d.p FROM (SELECT * FROM users) AS d(p)",
        "WITH c(p) AS (SELECT * FROM users) SELECT p FROM c",
    ] {
        let (sources, plan, bindings) = source_of(sql);
        let first = scan_column(only_scan_columns(&plan), &bindings, "$1");
        assert_eq!(sources, vec![Some(first)], "{sql}\n{plan:#?}");
    }
    // Items before the star come first; the star's columns follow,
    // less those items.
    let (sources, plan, bindings) =
        source_of("WITH c AS (SELECT id, * FROM users) SELECT x.$1, x.$2, x.$3 FROM c x");
    let scan = only_scan_columns(&plan);
    let expected = ["ID", "$1", "$2"].map(|name| Some(scan_column(scan, &bindings, name)));
    assert_eq!(sources, expected, "{plan:#?}");
    // A name past an alias list on a reference is still the body's
    // column of that name.
    let (sources, plan, bindings) =
        source_of("WITH c AS (SELECT * FROM users) SELECT x.p, x.name FROM c AS x(p)");
    let scan = only_scan_columns(&plan);
    let expected = ["$1", "NAME"].map(|name| Some(scan_column(scan, &bindings, name)));
    assert_eq!(sources, expected, "{plan:#?}");
}

// A set operation's output reads the position in each branch, as the
// set operation pairs them; where it has no output there, nothing
// fixes the column.
#[test]
fn a_position_read_through_a_set_operation_body_is_its_output_there() {
    let _folding = crate::ir::normalize::default_folding();
    for sql in [
        "WITH c AS (SELECT id, email FROM users UNION ALL SELECT * FROM staff) \
             SELECT x.$2 FROM c x",
        "SELECT d.$2 FROM (SELECT id, email FROM users UNION ALL SELECT * FROM staff) d",
    ] {
        let (plan, bindings) = lower_with_bindings(sql);
        assert_identity(&plan, &bindings);
        let (in_scope, query): (Vec<&CteBinding>, &RelPlan) =
            if let RelPlan::WithScope { ctes, body, .. } = &plan {
                (ctes.iter().collect(), body)
            } else {
                (Vec::new(), &plan)
            };
        let (reads, input) = item_reads_and_input(query);
        let paired = super::super::pairing::body_column(input, reads[0], &in_scope)
            .unwrap_or_else(|| panic!("{sql}: the read is paired with none: {plan:#?}"));
        let Some(ColumnOrigin::SetOp { inputs }) = bindings.get(paired).map(|b| &b.origin) else {
            panic!("{sql}: expected a set operation's output, got {plan:#?}");
        };
        assert_eq!(
            upper_names(inputs, &bindings),
            upper(&["email"]),
            "{sql}\n{plan:#?}"
        );
    }
    let (plan, bindings) = lower_with_bindings(
        "WITH c AS (SELECT * FROM users UNION ALL SELECT * FROM staff) SELECT x.$1 FROM c x",
    );
    assert_identity(&plan, &bindings);
    let (ctes, _) = with_scope(&plan);
    assert_eq!(ctes[0].slot_columns, [SlotColumn::Unknown], "{plan:#?}");
}

// A position nothing fixes is not known, never a column of no source:
// after a star of unknown width, in a star over several sources, under
// a modifier that drops columns. The same through a derived table.
#[test]
fn a_position_nothing_fixes_through_a_reference_is_not_known() {
    let _folding = crate::ir::normalize::default_folding();
    for body in [
        "SELECT *, 1 AS one FROM users",
        "SELECT * FROM users, orders",
        "SELECT * EXCLUDE (id) FROM users",
    ] {
        let sql = format!("WITH c AS ({body}) SELECT x.$1 FROM c x");
        let (plan, bindings) = lower_with_bindings(&sql);
        assert_identity(&plan, &bindings);
        let (ctes, query) = with_scope(&plan);
        let (reads, _) = item_reads_and_input(query);
        let [x] = cte_refs(query)[..] else {
            panic!("expected one reference, got {plan:#?}");
        };
        let slot = slot_demanded_at(x, reads[0]);
        assert_eq!(
            ctes[0].slot_columns.get(slot),
            Some(&SlotColumn::Unknown),
            "{sql}\n{plan:#?}"
        );
        assert_eq!(
            super::super::pairing::slot_positions(&ctes[0]).get(slot),
            Some(&Position::Unknown),
            "{sql}"
        );
        let sql = format!("SELECT x.$1 FROM ({body}) x");
        let (plan, bindings) = lower_with_bindings(&sql);
        assert_identity(&plan, &bindings);
        let (reads, input) = item_reads_and_input(&plan);
        let RelPlan::DerivedTable {
            columns,
            body_columns,
            ..
        } = input
        else {
            panic!("expected a DerivedTable, got {input:#?}");
        };
        let at = columns.iter().position(|column| *column == reads[0]);
        assert_eq!(
            at.map(|at| body_columns[at]),
            Some(SlotColumn::Unknown),
            "{sql}\n{plan:#?}"
        );
    }
}

#[test]
fn a_permuted_column_list_is_no_run() {
    let ids = |raw: &[u32]| raw.iter().map(|id| ColumnId::new(*id)).collect::<Vec<_>>();
    let run = ColumnRun::of(&ids(&[5, 6, 7, 8])).expect("a run");
    assert_eq!(run.get(1), Some(ColumnId::new(6)));
    assert_eq!(run.get(4), None);
    // First and last as far apart as a run's, in another order.
    assert!(ColumnRun::of(&ids(&[5, 7, 6, 8])).is_none());
    assert!(ColumnRun::of(&ids(&[5, 6, 6, 8])).is_none());
    assert!(ColumnRun::of(&ids(&[8, 7, 6, 5])).is_none());
    let empty = ColumnRun::of(&[]).expect("an empty run");
    assert_eq!(empty.get(0), None);
}

/// `src` lowered as `dialect` reads it, with its bindings.
fn lower_as(src: &str, dialect: &dyn Dialect) -> (RelPlan, BindingTable) {
    let stmt = parse_one_with_dialect(src, dialect);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
    let session = SessionContext::default();
    let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    (plan, bindings)
}

#[test]
fn a_bare_positional_column_is_its_one_sources() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT $1 FROM @stage/path");
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::Scan {
        table,
        columns,
        node_id,
        ..
    } = input
    else {
        panic!("expected a Scan, got {input:#?}");
    };
    // A stage is read as the stage its name names.
    assert_eq!(table.name, "stage");
    assert_eq!(
        table.unknown,
        Some(crate::context::node_metadata::UnknownName::Stage)
    );
    assert_eq!(columns, &reads, "{plan:#?}");
    assert_eq!(display_names(&reads, &bindings), vec!["$1"]);
    assert_eq!(table_node_of(reads[0], &bindings), *node_id);
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    // Bare or qualified, a position of a source is one column, and a
    // negated one reads it.
    let (plan, bindings) = lower_with_bindings("SELECT $1, t.$1, -$1, $2 FROM t WHERE $2 > 0");
    let (reads, _) = item_reads_and_input(&plan);
    assert_eq!(reads[..3], [reads[0]; 3], "{plan:#?}");
    assert_eq!(
        scans_of(&plan, &bindings, "t"),
        vec![names(&["$1", "$2"])],
        "{plan:#?}"
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    // As a sort key.
    let (plan, bindings) = lower_with_bindings("SELECT name FROM t ORDER BY $3");
    assert_eq!(
        scans_of(&plan, &bindings, "t"),
        vec![names(&["NAME", "$3"])],
        "{plan:#?}"
    );
    // Where the plan fixes the order it is the column at the position.
    let (plan, _bindings) = lower_with_bindings("SELECT $2 FROM (SELECT id, name FROM users) d");
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::DerivedTable { columns, .. } = input else {
        panic!("expected a DerivedTable, got {input:#?}");
    };
    assert_eq!(reads, vec![columns[1]], "{plan:#?}");
    // The catalog's list fixes none.
    let (plan, catalog, bindings) =
        lower_with_name_sorted_users("SELECT $1, email FROM analytics.public.users");
    let (reads, input) = item_reads_and_input(&plan);
    assert_eq!(display_names(&reads, &bindings), vec!["$1", "EMAIL"]);
    assert_eq!(scanned(input), &reads[..], "{plan:#?}");
    assert_eq!(catalog.column_in_catalog(reads[0]), Some(true));
    // A wrapper's output has no order, and no source has none.
    assert_unattributed(
        "SELECT $1 FROM orders PIVOT (SUM(amount) FOR user_id IN (1, 2)) AS p",
        &["$1"],
    );
    assert_unattributed("SELECT $1", &["$1"]);
}

#[test]
fn a_postgres_parameter_is_no_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM t WHERE id = $1";
    let (plan, bindings) = lower_as(src, postgres().as_ref());
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter {
        input, predicate, ..
    } = input.as_ref()
    else {
        panic!("expected Filter under the Project, got {input:#?}");
    };
    let ScalarExpr::BinOp { left, right, .. } = predicate else {
        panic!("expected a comparison, got {predicate:#?}");
    };
    assert!(matches!(**right, ScalarExpr::Lit { .. }), "{right:#?}");
    assert_eq!(scanned(input), &columns_read(left)[..], "{plan:#?}");
    assert_eq!(display_names(scanned(input), &bindings), vec!["ID"]);
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    // The same text where `$1` is a column by position.
    let (plan, bindings) = lower_as(src, crate::dialect::snowflake().as_ref());
    assert_eq!(
        scans_of(&plan, &bindings, "t"),
        vec![names(&["ID", "$1"])],
        "{plan:#?}"
    );
}

#[test]
fn a_bare_positional_column_over_two_sources_is_unattributed() {
    let _folding = crate::ir::normalize::default_folding();
    assert_unattributed("SELECT $1 FROM a, b", &["$1"]);
    // One column of the block, however often it is written.
    let (plan, bindings) = assert_unattributed(
        "SELECT $1, $1 + 1 AS next FROM a JOIN b ON a.k = b.k",
        &["$1"],
    );
    let (reads, _) = item_reads_and_input(&plan);
    assert_eq!(reads, vec![unattributed(&bindings)[0].0; 2], "{plan:#?}");
}

#[test]
fn a_positional_column_is_a_group_key() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT t.$1, COUNT(*) FROM t GROUP BY t.$1");
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input, grouping, ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate under the Project, got {input:#?}");
    };
    let GroupingSpec::Standard(keys) = grouping else {
        panic!("expected plain keys, got {grouping:#?}");
    };
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert_eq!(scanned(input), &columns_read(&key.expr)[..], "{plan:#?}");
    assert_eq!(display_names(scanned(input), &bindings), vec!["$1"]);
    let [ProjectItem::Expr(first), _] = items.as_slice() else {
        panic!("expected two items, got {items:#?}");
    };
    assert_eq!(columns_read(&first.expr), vec![key.output], "{plan:#?}");
    // A bare one is the source's column too, not the select item at
    // that position.
    let (plan, bindings) = lower_with_bindings("SELECT COUNT(*), $2 FROM t GROUP BY $2");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        input, grouping, ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate under the Project, got {input:#?}");
    };
    let GroupingSpec::Standard(keys) = grouping else {
        panic!("expected plain keys, got {grouping:#?}");
    };
    let [key] = keys.as_slice() else {
        panic!("expected one key, got {keys:#?}");
    };
    assert_eq!(scanned(input), &columns_read(&key.expr)[..], "{plan:#?}");
    assert_eq!(display_names(scanned(input), &bindings), vec!["$2"]);
    // As a sort key.
    let (plan, bindings) = lower_with_bindings("SELECT t.name FROM t ORDER BY t.$1");
    assert_eq!(
        scans_of(&plan, &bindings, "t"),
        vec![names(&["NAME", "$1"])],
        "{plan:#?}"
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn a_stage_alias_names_its_source() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT src.$1 FROM @stage/path/ src");
    let (reads, input) = item_reads_and_input(&plan);
    let RelPlan::Scan {
        table,
        columns,
        alias,
        ..
    } = input
    else {
        panic!("expected a Scan, got {input:#?}");
    };
    // A stage is read as the stage its name names.
    assert_eq!(table.name, "stage");
    assert_eq!(
        table.unknown,
        Some(crate::context::node_metadata::UnknownName::Stage)
    );
    assert_eq!(alias.as_ref().map(IdentKey::as_str), Some("SRC"));
    assert_eq!(columns, &reads, "{plan:#?}");
    assert_eq!(display_names(&reads, &bindings), vec!["$1"]);
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
}

#[test]
fn an_unqualified_struct_path_is_a_field_of_the_one_sources_column() {
    let _folding = crate::ir::normalize::default_folding();
    const USERS: (&str, &[&str]) = ("USERS", &["ADDR", "ID"]);
    const ORDERS: (&str, &[&str]) = ("ORDERS", &["USER_ID"]);
    let unattributed_in = |src: &str| -> Vec<String> {
        let (_plan, _catalog, bindings) = lower_with_catalog_tables(src, &[USERS, ORDERS]);
        let found = unattributed(&bindings);
        found.into_iter().map(|(_, name)| name).collect()
    };
    for (path, fields) in [
        ("addr.zip", vec!["zip"]),
        ("addr.geo.lat", vec!["geo", "lat"]),
    ] {
        let (plan, catalog, bindings) = lower_with_catalog_tables(
            &format!("SELECT {path} FROM analytics.public.users"),
            &[USERS],
        );
        let (base, path_fields) = field_access(single_item_expr(&plan));
        assert_eq!(path_fields, fields, "{plan:#?}");
        let ScalarExpr::Column { column, .. } = base else {
            panic!("expected a column under the path, got {base:#?}");
        };
        assert_eq!(display_names(&[*column], &bindings), vec!["ADDR"]);
        assert_eq!(scanned(find_scan(&plan)), [*column], "{plan:#?}");
        assert_eq!(catalog.column_in_catalog(*column), Some(true));
        assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    }
    // The path, the bare name and the qualified name read one column.
    let (plan, _catalog, _bindings) = lower_with_catalog_tables(
        "SELECT addr.zip, addr, u.addr FROM analytics.public.users u",
        &[USERS],
    );
    let (reads, _) = item_reads_and_input(&plan);
    assert_eq!(reads, vec![reads[0]; 3], "{plan:#?}");
    // A head the catalog does not declare is no column of the table.
    assert_eq!(
        unattributed_in("SELECT seq.nextval FROM analytics.public.users"),
        ["seq.nextval"]
    );
    // Without a catalog nothing says the head is a column.
    assert_unattributed("SELECT addr.zip FROM t", &["addr.zip"]);
    assert_unattributed("SELECT my_seq.nextval FROM src", &["my_seq.nextval"]);
    assert_unattributed("SELECT 1 FROM items WHERE items.id = NEW.id", &["NEW.id"]);
    // Several sources: no one of them is chosen, nor is the one row
    // of a FROM-less block.
    assert_eq!(
        unattributed_in(
            "SELECT addr.zip FROM analytics.public.users u \
                 JOIN analytics.public.orders o ON o.user_id = u.id"
        ),
        ["addr.zip"]
    );
    assert_unattributed("SELECT seq.nextval", &["seq.nextval"]);
    // In a query that can read an enclosing source the name may be
    // that source's; a CTE body, a derived table and the query an
    // INSERT takes its rows from read none.
    assert_eq!(
        unattributed_in(
            "SELECT 1 FROM analytics.public.orders o WHERE EXISTS \
                 (SELECT 1 FROM analytics.public.users WHERE addr.zip = 1)"
        ),
        ["addr.zip"]
    );
    for src in [
        "WITH c AS (SELECT addr.zip AS zip FROM analytics.public.users) SELECT c.zip FROM c",
        "SELECT d.zip FROM analytics.public.orders o, \
             (SELECT addr.zip AS zip FROM analytics.public.users) d",
        "INSERT INTO t (z) SELECT addr.zip FROM analytics.public.users",
    ] {
        let (plan, _catalog, bindings) = lower_with_catalog_tables(src, &[USERS, ORDERS]);
        assert_eq!(
            scans_of(&plan, &bindings, "users"),
            vec![names(&["ADDR"])],
            "{src}"
        );
        assert_eq!(unattributed(&bindings), vec![], "{src}\n{plan:#?}");
    }
    // Where a DML target is readable the qualifier may name one of
    // its rows.
    assert_eq!(
        unattributed_in("UPDATE t SET a = addr.zip FROM analytics.public.users"),
        ["addr.zip"]
    );
}

#[test]
fn a_path_through_a_lambda_parameter_is_a_field_access() {
    let _folding = crate::ir::normalize::default_folding();
    for from in ["t", "t JOIN u ON t.id = u.id"] {
        let src = format!("SELECT filter_arr(t.arr, x -> x.name = 'a') FROM {from}");
        let (plan, bindings) = lower_with_bindings(&src);
        let ScalarExpr::FuncCall { args, .. } = single_item_expr(&plan) else {
            panic!("{src}: expected a function call, got {plan:#?}");
        };
        let [_, ScalarExpr::Lambda { params, body, .. }] = args.as_slice() else {
            panic!("{src}: expected a lambda argument, got {args:#?}");
        };
        let ScalarExpr::BinOp { left, .. } = body.as_ref() else {
            panic!("{src}: expected a comparison, got {body:#?}");
        };
        let (base, fields) = field_access(left);
        assert_eq!(fields, vec!["name"], "{src}");
        assert_eq!(columns_read(base), vec![params[0].id], "{src}\n{plan:#?}");
        assert_eq!(unattributed(&bindings), vec![], "{src}\n{plan:#?}");
    }
}

#[test]
fn a_money_literal_is_a_number() {
    let _folding = crate::ir::normalize::default_folding();
    let tsql = crate::dialect::mssql();
    for (amount, expected) in [
        ("$100", Lit::Integer("100".to_string())),
        ("$1.50", Lit::Float("1.50".to_string())),
    ] {
        let src = format!("SELECT name FROM items WHERE price > {amount}");
        let (plan, bindings) = lower_as(&src, tsql.as_ref());
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Filter {
            input, predicate, ..
        } = input.as_ref()
        else {
            panic!("expected Filter under the Project, got {input:#?}");
        };
        let ScalarExpr::BinOp { right, .. } = predicate else {
            panic!("expected a comparison, got {predicate:#?}");
        };
        let ScalarExpr::Lit { value, span } = right.as_ref() else {
            panic!("{src}: expected a literal, got {right:#?}");
        };
        assert_eq!(format!("{value:?}"), format!("{expected:?}"), "{src}");
        // The literal's text is the number, without the currency sign.
        assert_eq!(slice_span(&src, *span), Some(&amount[1..]), "{src}");
        assert_eq!(
            display_names(scanned(input), &bindings),
            vec!["NAME", "PRICE"],
            "{src}"
        );
        assert_eq!(unattributed(&bindings), vec![], "{src}\n{plan:#?}");
    }
}

/// The calls of the `Window` under the root `Project`, and the
/// outputs of the projection's items.
fn window_calls_and_item_outputs(plan: &RelPlan) -> (&[WindowCall], Vec<ColumnId>) {
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Window { windows, .. } = input.as_ref() else {
        panic!("expected a Window under the Project, got {input:#?}");
    };
    let outputs = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(item) => Some(item.output),
            ProjectItem::Star(_) => None,
        })
        .collect();
    (windows, outputs)
}

/// Every column the operands of `call` read.
fn window_call_reads(call: &WindowCall) -> Vec<ColumnId> {
    call.args
        .iter()
        .chain(&call.partition_by)
        .chain(call.order_by.iter().map(|key| &key.expr))
        .flat_map(columns_read)
        .collect()
}

/// The one `TableFunction` of `plan`, outside nested plans.
fn the_table_function(plan: &RelPlan) -> &RelPlan {
    struct Functions<'p>(Vec<&'p RelPlan>);
    impl<'a> RelPlanVisitor<'a> for Functions<'a> {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::TableFunction { .. } = plan {
                self.0.push(plan);
            }
            walk_rel_plan(self, plan);
        }
        fn visit_subquery(&mut self, _plan: &'a RelPlan, _correlates_with: &'a [ColumnId]) {}
    }
    let mut functions = Functions(Vec::new());
    functions.visit_rel_plan(plan);
    match functions.0.as_slice() {
        [function] => function,
        _ => panic!("expected one table function, got {plan:#?}"),
    }
}

#[test]
fn an_unnest_alias_is_the_functions_column() {
    let _folding = crate::ir::normalize::default_folding();
    let bigquery = crate::dialect::bigquery();
    let postgres = crate::dialect::postgres();
    let cases: [(&str, &dyn Dialect, &str); 8] = [
        // The alias is the element.
        (
            "SELECT e FROM t, UNNEST(t.arr) AS e",
            bigquery.as_ref(),
            "E",
        ),
        (
            "SELECT e FROM t CROSS JOIN UNNEST(t.arr) AS e",
            bigquery.as_ref(),
            "E",
        ),
        // A one-column table whose column the alias names.
        (
            "SELECT e FROM t, UNNEST(t.arr) AS e",
            postgres.as_ref(),
            "E",
        ),
        (
            "SELECT e FROM t CROSS JOIN LATERAL UNNEST(t.arr) AS e",
            postgres.as_ref(),
            "E",
        ),
        // The alias's column list names the column.
        (
            "SELECT v FROM t, UNNEST(t.arr) AS e(v)",
            postgres.as_ref(),
            "V",
        ),
        // Another function that returns a set of single values: after a
        // comma where the front end reads the call there, and written
        // `LATERAL` otherwise.
        (
            "SELECT g FROM t, generate_series(1, t.n) AS g",
            postgres.as_ref(),
            "G",
        ),
        (
            "SELECT e FROM t, LATERAL jsonb_array_elements(t.doc) AS e",
            postgres.as_ref(),
            "E",
        ),
        (
            "SELECT e FROM t CROSS JOIN LATERAL jsonb_array_elements(t.doc) AS e",
            postgres.as_ref(),
            "E",
        ),
    ];
    for (src, dialect, name) in cases {
        let (plan, bindings) = lower_as(src, dialect);
        let read = columns_read(single_item_expr(&plan));
        let RelPlan::TableFunction {
            output_columns,
            node_id,
            ..
        } = the_table_function(&plan)
        else {
            unreachable!("the_table_function returns one");
        };
        assert_eq!(&read, output_columns, "{src}\n{plan:#?}");
        assert_eq!(display_names(&read, &bindings), vec![name], "{src}");
        let origin = bindings.get(read[0]).map(|binding| &binding.origin);
        assert!(
            matches!(origin, Some(ColumnOrigin::Table { table_node, .. }) if table_node == node_id),
            "{src}: {origin:?}"
        );
        assert_eq!(unattributed(&bindings), vec![], "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn an_alias_names_no_column_of_a_function_that_yields_rows_of_its_own() {
    let _folding = crate::ir::normalize::default_folding();
    // `f` is no output of `FLATTEN`, and `t` may have a column `f`.
    let snowflake = crate::dialect::snowflake();
    let (plan, bindings) = lower_as(
        "SELECT f FROM t, LATERAL FLATTEN(input => t.x) f",
        snowflake.as_ref(),
    );
    let read = columns_read(single_item_expr(&plan));
    let names: Vec<String> = unattributed(&bindings)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(names, vec!["f"], "{plan:#?}");
    assert_eq!(read, vec![unattributed(&bindings)[0].0]);
    // A generator that yields columns of its own: the alias names the
    // table, and a bare read of it is the row, which is no column of
    // the function.
    let databricks = crate::dialect::databricks();
    let postgres = crate::dialect::postgres();
    let rows: [(&str, &dyn Dialect); 3] = [
        (
            "SELECT e FROM t, LATERAL posexplode(t.arr) AS e",
            databricks.as_ref(),
        ),
        (
            "SELECT e FROM t, LATERAL stack(2, t.a, t.b) AS e",
            databricks.as_ref(),
        ),
        (
            "SELECT e FROM t CROSS JOIN LATERAL json_each(t.doc) AS e",
            postgres.as_ref(),
        ),
    ];
    for (src, dialect) in rows {
        let (plan, bindings) = lower_as(src, dialect);
        let names: Vec<String> = unattributed(&bindings)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        assert_eq!(names, vec!["e"], "{src}\n{plan:#?}");
        let RelPlan::TableFunction { output_columns, .. } = the_table_function(&plan) else {
            unreachable!("the_table_function returns one");
        };
        assert_eq!(output_columns, &[], "{src}");
    }
    // Nor does a name of a column list read the alias's column.
    let (_plan, bindings) = lower_as("SELECT e FROM t, UNNEST(t.arr) AS e(v)", postgres.as_ref());
    assert_eq!(unattributed(&bindings).len(), 1);
}

/// `src` lowered under `dialect` with the dialect's function catalog.
fn lower_with_functions_of(src: &str, dialect: &dyn Dialect) -> (RelPlan, BindingTable) {
    let _folding = crate::ir::normalize::set_normalization_dialect(dialect.name());
    let stmt = parse_one_with_dialect(src, dialect);
    let catalog = FunctionCatalog::for_dialect(CatalogDialect::from_dialect_name(dialect.name()));
    let session = SessionContext::default();
    let (plan, _catalog_ctx, bindings, _facts) = lower_query_full_with_bindings(
        &stmt,
        src,
        StrictMode::Permissive,
        &catalog,
        &session,
        None,
    )
    .expect("lower");
    (plan, bindings)
}

// A set operation written BY NAME pairs each output column with every
// branch's column of its name; one written without pairs by position.
#[test]
fn a_set_operation_by_name_pairs_columns_by_name() {
    let snowflake = crate::dialect::snowflake();
    let inputs_of = |src: &str| -> Vec<Vec<String>> {
        let (plan, bindings) = lower_with_functions_of(src, snowflake.as_ref());
        let RelPlan::SetOp {
            columns, inputs, ..
        } = &plan
        else {
            panic!("a set operation: {plan:#?}");
        };
        // Each branch's output column as `branch.name`.
        let place = |column: ColumnId| -> String {
            inputs
                .iter()
                .position(|branch| branch.output_schema().contains(&column))
                .map(|at| {
                    let name = bindings.get(column).map_or("", |b| b.display_name.as_str());
                    format!("{at}.{name}")
                })
                .unwrap_or_default()
        };
        columns
            .iter()
            .map(
                |column| match bindings.get(column.output).map(|b| &b.origin) {
                    Some(ColumnOrigin::SetOp { inputs }) => {
                        inputs.iter().map(|&column| place(column)).collect()
                    }
                    other => panic!("a set column: {other:?}"),
                },
            )
            .collect()
    };
    assert_eq!(
        inputs_of("SELECT a, b FROM t UNION ALL BY NAME SELECT b, a FROM u"),
        [["0.a", "1.a"], ["0.b", "1.b"]]
    );
    assert_eq!(
        inputs_of("SELECT a, b FROM t UNION ALL SELECT b, a FROM u"),
        [["0.a", "1.b"], ["0.b", "1.a"]]
    );
    // Each output column states each branch's column of its name.
    let (plan, _) = lower_with_functions_of(
        "SELECT a, b FROM t UNION ALL BY NAME SELECT b, a FROM u",
        snowflake.as_ref(),
    );
    let RelPlan::SetOp {
        inputs,
        pairing: SetPairingKind::Name { mode: None },
        columns: paired,
        ..
    } = &plan
    else {
        panic!("a set operation paired by name: {plan:#?}");
    };
    let (first, second) = (
        inputs[0].positional_columns().known,
        inputs[1].positional_columns().known,
    );
    assert_eq!(
        paired
            .iter()
            .map(|column| column.branches.clone())
            .collect::<Vec<_>>(),
        [
            [Position::Column(first[0]), Position::Column(second[1])],
            [Position::Column(first[1]), Position::Column(second[0])],
        ],
        "{plan:#?}"
    );
    // Snowflake's plain `BY NAME` keeps every column of every branch,
    // NULL where one lacks it.
    assert_eq!(
        inputs_of("SELECT a FROM t UNION ALL BY NAME SELECT b FROM u"),
        [vec!["0.a"], vec!["1.b"]]
    );
    // BigQuery's keeps the first branch's, which every branch must have:
    // one lacking a name has no column of it.
    let bigquery = crate::dialect::bigquery();
    let (plan, _) = lower_with_functions_of(
        "SELECT a, b FROM t UNION ALL BY NAME SELECT a FROM u",
        bigquery.as_ref(),
    );
    let RelPlan::SetOp {
        inputs,
        pairing: SetPairingKind::Name { mode: None },
        columns: paired,
        ..
    } = &plan
    else {
        panic!("a set operation paired by name: {plan:#?}");
    };
    assert_eq!(inputs[1].positional_columns().known.len(), 1, "{plan:#?}");
    assert_eq!(paired.len(), 2, "{plan:#?}");
    assert_eq!(paired[1].branches[1], Position::Absent, "{plan:#?}");
    // `CORRESPONDING` keeps the columns every branch has; `BY (…)` those
    // listed, in its order; `STRICT CORRESPONDING` every column.
    assert_eq!(
        inputs_of("SELECT a, b FROM t UNION ALL CORRESPONDING SELECT b, c FROM u"),
        [["0.b", "1.b"]]
    );
    assert_eq!(
        inputs_of("SELECT a, b, c FROM t UNION ALL CORRESPONDING BY (c, a) SELECT a, c FROM u"),
        [["0.c", "1.c"], ["0.a", "1.a"]]
    );
    assert_eq!(
        inputs_of("SELECT a, b FROM t UNION ALL STRICT CORRESPONDING SELECT b, a FROM u"),
        [["0.a", "1.a"], ["0.b", "1.b"]]
    );
    // BigQuery's modes: `FULL` keeps every column, `LEFT` the first
    // branch's, `INNER` those both have, `ON (…)` the list. A branch
    // lacking a kept column reads NULL for it, which is no column.
    assert_eq!(
        inputs_of("SELECT a FROM t FULL OUTER UNION ALL BY NAME SELECT a, b FROM u"),
        [vec!["0.a", "1.a"], vec!["1.b"]]
    );
    assert_eq!(
        inputs_of("SELECT a, b FROM t LEFT UNION ALL BY NAME SELECT a, c FROM u"),
        [vec!["0.a", "1.a"], vec!["0.b"]]
    );
    assert_eq!(
        inputs_of("SELECT a, b FROM t INNER UNION ALL BY NAME SELECT b, c FROM u"),
        [["0.b", "1.b"]]
    );
    assert_eq!(
        inputs_of("SELECT a, b FROM t FULL UNION ALL BY NAME ON (b) SELECT b FROM u"),
        [["0.b", "1.b"]]
    );
    // A padded branch is read as written; the set operation holds NULL
    // for the name it lacks.
    let (plan, _) = lower_with_functions_of(
        "SELECT a FROM t FULL UNION ALL BY NAME SELECT a, b FROM u",
        snowflake.as_ref(),
    );
    let RelPlan::SetOp {
        inputs, columns, ..
    } = &plan
    else {
        panic!("a set operation: {plan:#?}");
    };
    assert!(
        matches!(inputs[0].as_ref(), RelPlan::Project { items, .. } if items.len() == 1),
        "{:#?}",
        inputs[0]
    );
    assert_eq!(columns[1].branches[0], Position::Null, "{plan:#?}");
}

// A pipe query's later blocks read an earlier one under the table name it
// carries: every column a qualified name reads is a source's column.
#[test]
fn a_pipe_query_reads_a_column_under_the_name_its_table_carries() {
    let databricks = crate::dialect::databricks();
    let bigquery = crate::dialect::bigquery();
    for dialect in [databricks.as_ref(), bigquery.as_ref()] {
        for src in [
            "FROM t |> EXTEND a + 1 AS b |> WHERE t.c = 2",
            "FROM t AS x |> DROP a |> WHERE x.c = 2 |> SELECT x.c",
            "FROM t |> AS u |> SELECT u.c",
            "FROM t |> WHERE t.c > 0 |> AGGREGATE SUM(t.d) AS total GROUP BY t.e",
            "FROM t |> UNPIVOT (v FOR q IN (a, b)) AS p |> SELECT p.v",
        ] {
            let (_, bindings) = lower_with_functions_of(src, dialect);
            assert_eq!(unattributed(&bindings), vec![], "{src}");
        }
        // A set operation's result has no table name.
        let src = "FROM t |> UNION ALL (SELECT * FROM u) |> WHERE t.x > 0";
        let (_, bindings) = lower_with_functions_of(src, dialect);
        let names: Vec<String> = unattributed(&bindings)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        assert_eq!(names, vec!["t.x"], "{src}");
        // A block that reads several tables keeps each one's name, through
        // as many blocks as keep them.
        for src in [
            "FROM a |> JOIN b USING (id) |> EXTEND a.x + b.x AS s |> WHERE a.x > b.x",
            "FROM a |> JOIN b USING (id) |> EXTEND 1 AS e |> AGGREGATE SUM(a.x) AS s GROUP BY b.k",
            "FROM a |> JOIN b USING (id) |> EXTEND 1 AS e |> WHERE e > 0 |> EXTEND 2 AS f \
                 |> WHERE a.x > f |> SELECT b.k",
        ] {
            let (_, bindings) = lower_with_functions_of(src, dialect);
            assert_eq!(unattributed(&bindings), vec![], "{src}");
        }
    }
    // `a.id` and `b.id` read through the block are two columns, each the
    // one its table has.
    let src = "FROM a |> JOIN b ON a.id = b.id |> EXTEND 1 AS one |> SELECT a.id, b.id, one";
    let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let RelPlan::Project { items, input, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    let RelPlan::DerivedTable {
        columns,
        body_columns,
        input: body,
        ..
    } = input.as_ref()
    else {
        panic!("a derived table: {input:#?}");
    };
    let read: Vec<ColumnId> = items[..2]
        .iter()
        .map(|item| match item {
            ProjectItem::Expr(expr) => columns_read(&expr.expr)[0],
            ProjectItem::Star(star) => panic!("{star:#?}"),
        })
        .collect();
    assert_ne!(read[0], read[1], "{plan:#?}");
    // The table each one's body column is a column of.
    let tables: Vec<String> = read
        .iter()
        .map(|column| {
            let at = columns.iter().position(|listed| listed == column);
            let body_column = at.and_then(|at| body_columns[at].column()).expect("paired");
            let mut table = None;
            struct Scans<'s>(&'s mut Vec<(crate::ast::NodeId, String)>);
            impl<'a> crate::ir::visitor::RelPlanVisitor<'a> for Scans<'_> {
                fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
                    if let RelPlan::Scan { table, node_id, .. } = plan {
                        self.0.push((*node_id, table.name.clone()));
                    }
                    crate::ir::visitor::walk_rel_plan(self, plan);
                }
            }
            let mut scans = Vec::new();
            crate::ir::visitor::RelPlanVisitor::visit_rel_plan(&mut Scans(&mut scans), body);
            let mut column = body_column;
            // Through the body's item to the scan column it reads.
            if let Some((_, items)) = body.naming_select_at_root() {
                for item in items {
                    if let ProjectItem::Expr(expr) = item {
                        if expr.output == column {
                            column = columns_read(&expr.expr)[0];
                        }
                    }
                }
            }
            if let Some(ColumnOrigin::Table { table_node, .. }) =
                bindings.get(column).map(|binding| &binding.origin)
            {
                table = scans
                    .iter()
                    .find(|(node, _)| node == table_node)
                    .map(|(_, name)| name.clone());
            }
            table.unwrap_or_default()
        })
        .collect();
    assert_eq!(tables, ["a", "b"], "{plan:#?}");
    // Where the block's columns are listed, a name the block carries
    // answers the listed column: `a.x` and `x` are one column.
    let src = "FROM analytics.public.a |> JOIN analytics.public.b ON a.id = b.id \
                   |> EXTEND 1 AS e |> SELECT a.x, x, b.k";
    let stmt = parse_one_with_dialect(src, databricks.as_ref());
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _, bindings) = lower_stmt_with_catalog_schemas(
        &stmt,
        src,
        &SessionContext::default(),
        &[("PUBLIC", &[("A", &["ID", "X"]), ("B", &["ID", "K"])])],
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let RelPlan::Project { items, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    let read: Vec<ColumnId> = items
        .iter()
        .map(|item| match item {
            ProjectItem::Expr(expr) => columns_read(&expr.expr)[0],
            ProjectItem::Star(star) => panic!("{star:#?}"),
        })
        .collect();
    assert_eq!(read[0], read[1], "{plan:#?}");
    assert_ne!(read[0], read[2], "{plan:#?}");
    // A carried name's star is its table's columns.
    let src = "FROM analytics.public.a |> JOIN analytics.public.b ON a.id = b.id \
                   |> EXTEND 1 AS e |> SELECT a.*, e";
    let stmt = parse_one_with_dialect(src, databricks.as_ref());
    let (plan, _, bindings) = lower_stmt_with_catalog_schemas(
        &stmt,
        src,
        &SessionContext::default(),
        &[("PUBLIC", &[("A", &["ID", "X"]), ("B", &["ID", "K"])])],
    );
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let names: Vec<String> = plan
        .output_schema()
        .iter()
        .filter_map(|&column| {
            bindings
                .get(column)
                .map(|b| b.display_name.to_ascii_lowercase())
        })
        .collect();
    assert_eq!(names, ["id", "x", "e"], "{plan:#?}");
    // Over a `USING` join, each table's star holds its own column of the
    // merged name.
    for (star, expected) in [("a.*", ["id", "x"]), ("b.*", ["id", "k"])] {
        let src = format!(
            "FROM analytics.public.a |> JOIN analytics.public.b USING (id) \
                 |> EXTEND 1 AS e |> SELECT {star}"
        );
        let stmt = parse_one_with_dialect(&src, databricks.as_ref());
        let (plan, _, bindings) = lower_stmt_with_catalog_schemas(
            &stmt,
            &src,
            &SessionContext::default(),
            &[("PUBLIC", &[("A", &["ID", "X"]), ("B", &["ID", "K"])])],
        );
        assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
        let names: Vec<String> = plan
            .output_schema()
            .iter()
            .filter_map(|&column| {
                bindings
                    .get(column)
                    .map(|b| b.display_name.to_ascii_lowercase())
            })
            .collect();
        assert_eq!(names, expected, "{star}: {plan:#?}");
    }
    // After `SET` or `DROP`, the table's name still reads the table's
    // column as the block read it; the bare name reads the block's.
    for src in [
        "FROM t |> SET x = x + 1 |> WHERE t.x > 0 |> SELECT x, t.x",
        "FROM t |> DROP x |> SELECT t.x, t.x",
    ] {
        let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
        assert_eq!(unattributed(&bindings), vec![], "{src}: {plan:#?}");
        let RelPlan::Project { items, input, .. } = &plan else {
            panic!("a Project: {plan:#?}");
        };
        // Through every derived table to the column it is paired with.
        fn paired(plan: &RelPlan, column: ColumnId) -> Option<ColumnId> {
            let mut cursor = plan;
            let mut column = column;
            loop {
                if let RelPlan::DerivedTable {
                    input,
                    columns,
                    body_columns,
                    ..
                } = cursor
                {
                    let at = columns.iter().position(|listed| *listed == column)?;
                    column = body_columns[at].column()?;
                    cursor = input;
                    continue;
                }
                if let RelPlan::Filter { input, .. } | RelPlan::Project { input, .. } = cursor {
                    cursor = input;
                    continue;
                }
                return matches!(cursor, RelPlan::Scan { .. }).then_some(column);
            }
        }
        let read: Vec<ColumnId> = items
            .iter()
            .map(|item| match item {
                ProjectItem::Expr(expr) => columns_read(&expr.expr)[0],
                ProjectItem::Star(star) => panic!("{star:#?}"),
            })
            .collect();
        let table_read = paired(input, read[1]);
        let RelPlan::Scan { columns, .. } = scan_under(input) else {
            panic!("{plan:#?}");
        };
        assert!(
            table_read.is_some_and(|column| columns.contains(&column)),
            "{src}: {plan:#?}"
        );
        if src.contains("SET") {
            assert_ne!(read[0], read[1], "{src}: {plan:#?}");
        }
    }
}

// Every pipe operator, alone and in chains, lowers to a plan with one id
// per column of each source and no node lowered twice.
#[test]
fn every_pipe_form_keeps_column_identity() {
    let databricks = crate::dialect::databricks();
    let bigquery = crate::dialect::bigquery();
    let common = [
        "FROM t |> SELECT a, b",
        "FROM t |> SELECT DISTINCT a",
        "FROM t |> EXTEND a + 1 AS b, c * 2 AS d",
        "FROM t |> SET a = a + 1, b = a * 2",
        "FROM t |> DROP a, b",
        "FROM t |> RENAME a AS x, b y",
        "FROM t |> AS u |> SELECT u.c",
        "FROM t |> WHERE a > 0 AND b < 10 |> WHERE c = 1",
        "FROM t |> LIMIT 10 OFFSET 5",
        "FROM t |> AGGREGATE COUNT(*) AS n",
        "FROM t |> AGGREGATE SUM(x) AS s, MAX(y) AS m GROUP BY k, j",
        "FROM t |> AGGREGATE SUM(x) AS s GROUP BY k AS key",
        "FROM t |> AGGREGATE SUM(x) AS s GROUP AND ORDER BY k",
        "FROM t |> AGGREGATE SUM(x) DESC GROUP BY k",
        "FROM t |> AGGREGATE SUM(x) AS s ASC NULLS LAST GROUP BY k DESC",
        "FROM t |> AGGREGATE SUM(x) AS s GROUP AND ORDER BY f(k)",
        "FROM t |> AGGREGATE SUM(x) AS s GROUP BY ROLLUP (k, j)",
        "FROM t |> AGGREGATE SUM(x) AS s GROUP AND ORDER BY CUBE (k, j)",
        "FROM t |> AGGREGATE GROUP BY k",
        "FROM t |> DISTINCT",
        "FROM t |> ORDER BY a DESC, b",
        "FROM t |> LEFT OUTER JOIN u ON t.id = u.id |> WHERE u.x IS NULL",
        "FROM t |> FULL OUTER JOIN u USING (id)",
        "FROM t |> CROSS JOIN u",
        "FROM t |> JOIN u ON t.id = u.id JOIN v ON u.k = v.k",
        "FROM t |> WHERE a > 0 |> JOIN u USING (id)",
        "FROM t |> UNION ALL (SELECT * FROM u)",
        "FROM t |> UNION DISTINCT (SELECT * FROM u), (SELECT * FROM v)",
        "FROM t |> UNION ALL BY NAME (SELECT * FROM u)",
        "FROM t |> UNION ALL (SELECT * FROM u) |> UNION ALL (SELECT * FROM v)",
        "FROM t |> WITH c AS (SELECT 1 AS k) |> JOIN c USING (k)",
        "WITH a AS (SELECT 1 AS x) SELECT * FROM t |> JOIN a USING (x)",
        "WITH a AS (SELECT 1 AS x) SELECT * FROM a |> UNION ALL (SELECT * FROM a)",
        "FROM t |> WHERE a > 1 |> CALL ds.tvf(1) AS x |> SELECT x.b",
        "FROM t |> PIVOT (SUM(v) FOR q IN ('a', 'b')) AS p |> SELECT p.a",
        "FROM t |> UNPIVOT (v FOR q IN (a, b)) AS p |> SELECT p.v",
        "FROM a JOIN b ON a.id = b.id |> EXTEND a.x + b.x AS s |> WHERE a.x > b.x",
        "FROM a |> JOIN b USING (id) |> EXTEND 1 AS e |> WHERE e > 0 |> EXTEND 2 AS f \
             |> WHERE a.x > f |> SELECT b.k",
        "FROM t |> SET x = x + 1 |> WHERE t.x > 0 |> SELECT x, t.x",
        "FROM a, b |> WHERE a.id = b.id |> SELECT a.x, b.y",
        "SELECT a, b FROM t WHERE c > 0 |> AGGREGATE SUM(a) AS s GROUP BY b",
        "SELECT a FROM t UNION ALL SELECT a FROM u |> WHERE a > 0",
        "TABLE t |> WHERE a > 0",
        "SELECT * FROM t WHERE a IN (FROM u |> SELECT a)",
        "FROM t |> WHERE a > 0 |> SELECT a, b |> ORDER BY a |> LIMIT 5 |> WHERE b > 1 \
             |> EXTEND a * b AS ab |> AGGREGATE SUM(ab) AS s GROUP BY a |> ORDER BY s DESC",
        "FROM t |> EXTEND ROW_NUMBER() OVER (PARTITION BY k ORDER BY v) AS rn |> WHERE rn = 1",
        "FROM t |> WHERE EXISTS (FROM u |> WHERE u.id = t.id)",
    ];
    for dialect in [databricks.as_ref(), bigquery.as_ref()] {
        for src in common {
            let (plan, bindings) = lower_with_functions_of(src, dialect);
            let _folding = crate::ir::normalize::set_normalization_dialect(dialect.name());
            let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
            assert!(
                violations.is_empty(),
                "{}: {src}: {violations:?}",
                dialect.name()
            );
        }
    }
}

// An `AGGREGATE` item a direction is written after is computed once: the
// sort reads the item's output.
#[test]
fn a_sorted_pipe_aggregate_is_computed_once() {
    let databricks = crate::dialect::databricks();
    let src = "FROM t |> AGGREGATE SUM(x) DESC GROUP BY k";
    let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
    let RelPlan::Sort { input, keys, .. } = &plan else {
        panic!("a sort: {plan:#?}");
    };
    let RelPlan::Project { input, items, .. } = input.as_ref() else {
        panic!("a project: {input:#?}");
    };
    let RelPlan::Aggregate { aggregates, .. } = input.as_ref() else {
        panic!("an aggregate: {input:#?}");
    };
    assert_eq!(aggregates.len(), 1, "{plan:#?}");
    let ProjectItem::Expr(sum) = &items[1] else {
        panic!("the aggregate's item: {items:#?}");
    };
    assert_eq!(columns_read(&keys[0].expr), [sum.output], "{plan:#?}");
    assert!(!keys[0].ascending, "{plan:#?}");
    let _folding = crate::ir::normalize::set_normalization_dialect(databricks.name());
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

// Under `ROLLUP`, `CUBE` or `GROUPING SETS` an `AGGREGATE` returns an
// item per key first, each reading its key's output; `GROUP AND ORDER
// BY` sorts by them.
#[test]
fn a_pipe_aggregate_returns_each_key_of_a_shared_grouping_first() {
    let bigquery = crate::dialect::bigquery();
    for src in [
        "FROM t |> AGGREGATE SUM(x) AS s GROUP BY ROLLUP (k, j)",
        "FROM t |> AGGREGATE SUM(x) AS s GROUP AND ORDER BY CUBE (k, j)",
    ] {
        let (plan, bindings) = lower_with_functions_of(src, bigquery.as_ref());
        let (project, sort_keys) = if let RelPlan::Sort { input, keys, .. } = &plan {
            (input.as_ref(), Some(keys))
        } else {
            (&plan, None)
        };
        let RelPlan::Project { input, items, .. } = project else {
            panic!("{src}: a project: {plan:#?}");
        };
        let RelPlan::Aggregate { grouping, .. } = input.as_ref() else {
            panic!("{src}: an aggregate: {input:#?}");
        };
        let (GroupingSpec::Rollup(keys) | GroupingSpec::Cube(keys)) = grouping else {
            panic!("{src}: {grouping:#?}");
        };
        let keys: Vec<ColumnId> = keys.iter().map(|key| key.output).collect();
        let read: Vec<ColumnId> = items[..2]
            .iter()
            .map(|item| match item {
                ProjectItem::Expr(item) => columns_read(&item.expr)[0],
                ProjectItem::Star(star) => panic!("{star:#?}"),
            })
            .collect();
        assert_eq!(read, keys, "{src}: {plan:#?}");
        if let Some(sort_keys) = sort_keys {
            let sorted: Vec<ColumnId> = sort_keys
                .iter()
                .map(|key| columns_read(&key.expr)[0])
                .collect();
            let outputs: Vec<ColumnId> = items[..2]
                .iter()
                .filter_map(|item| match item {
                    ProjectItem::Expr(item) => Some(item.output),
                    ProjectItem::Star(_) => None,
                })
                .collect();
            assert_eq!(sorted, outputs, "{src}: {plan:#?}");
        }
        let _folding = crate::ir::normalize::set_normalization_dialect(bigquery.name());
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

// A Databricks `AGGREGATE` key written as an integer is the input's
// column at that position: the column the catalog declares there where
// it records the order, else the table's column by position.
#[test]
fn an_integer_pipe_aggregate_key_is_the_inputs_column_at_that_position() {
    let databricks = crate::dialect::databricks();
    let key_column = |plan: &RelPlan, bindings: &BindingTable, src: &str| {
        let [key] = block_keys(plan) else {
            panic!("{src}: one key: {plan:#?}");
        };
        let Some(ColumnOrigin::Table { column, .. }) =
            bindings.get(key.output).map(|binding| &binding.origin)
        else {
            panic!("{src}: a table's column: {plan:#?}");
        };
        column.clone()
    };
    let src = "FROM t |> AGGREGATE COUNT(*) AS n GROUP BY 2";
    let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
    assert_eq!(
        key_column(&plan, &bindings, src),
        WrittenColumn::Position(1),
        "{plan:#?}"
    );
    let src = "FROM analytics.public.a |> AGGREGATE COUNT(*) AS n GROUP BY 2";
    let stmt = parse_one_with_dialect(src, databricks.as_ref());
    let _folding = crate::ir::normalize::set_normalization_dialect(databricks.name());
    let (plan, _, bindings) = lower_stmt_with_catalog_schemas(
        &stmt,
        src,
        &SessionContext::default(),
        &[("PUBLIC", &[("A", &["ID", "X"])])],
    );
    assert_eq!(
        key_column(&plan, &bindings, src),
        WrittenColumn::Name("X".to_string()),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

// Databricks runs a pipe `SET`'s assignments in order: one that reads a
// column an earlier one sets reads it from a block over the earlier
// ones. BigQuery reads the input's column.
#[test]
fn a_pipe_set_reads_what_the_dialect_says_earlier_assignments_set() {
    let src = "FROM t |> SET a = a + 1, b = a * 2";
    // What the root `Project` of `plan` computes `name` from: the item
    // that holds its replacement where one is emitted, else the star's
    // entry.
    fn defining_reads(plan: &RelPlan, name: &str) -> Option<Vec<ColumnId>> {
        let RelPlan::Project { items, .. } = plan else {
            return None;
        };
        let entry = items.iter().find_map(|item| match item {
            ProjectItem::Star(star) => star
                .replace
                .iter()
                .find(|replace| replace.column.as_str().eq_ignore_ascii_case(name)),
            ProjectItem::Expr(_) => None,
        })?;
        let reads = columns_read(&entry.expr);
        let held = items.iter().find_map(|item| match item {
            ProjectItem::Expr(item) if reads == [item.output] => Some(columns_read(&item.expr)),
            ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
        });
        Some(held.unwrap_or(reads))
    }
    let bigquery = crate::dialect::bigquery();
    let (plan, _) = lower_with_functions_of(src, bigquery.as_ref());
    let RelPlan::Project { input, .. } = &plan else {
        panic!("a project: {plan:#?}");
    };
    let RelPlan::Scan { columns, .. } = input.as_ref() else {
        panic!("one block over the table: {plan:#?}");
    };
    assert_eq!(
        defining_reads(&plan, "a"),
        Some(columns.clone()),
        "{plan:#?}"
    );
    assert_eq!(
        defining_reads(&plan, "b"),
        Some(columns.clone()),
        "{plan:#?}"
    );
    let databricks = crate::dialect::databricks();
    let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
    let RelPlan::Project { input, .. } = &plan else {
        panic!("a project: {plan:#?}");
    };
    let RelPlan::DerivedTable {
        columns,
        body_columns,
        input: below,
        ..
    } = input.as_ref()
    else {
        panic!("b reads a block over a's: {input:#?}");
    };
    assert_eq!(defining_reads(&plan, "a"), None, "{plan:#?}");
    let reads = defining_reads(&plan, "b").expect("b's replacement");
    let [read] = reads.as_slice() else {
        panic!("b reads one column: {plan:#?}");
    };
    // The derived table's column b reads is the one the block below sets
    // as a.
    let at = columns
        .iter()
        .position(|column| column == read)
        .expect("a column of the derived table");
    let RelPlan::Project {
        items: below_items, ..
    } = below.as_ref()
    else {
        panic!("the block below: {below:#?}");
    };
    let a_output = below_items.iter().find_map(|item| match item {
        ProjectItem::Expr(item) if !columns_read(&item.expr).is_empty() => Some(item.output),
        ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
    });
    assert_eq!(body_columns[at].column(), a_output, "{plan:#?}");
    assert!(defining_reads(below, "a").is_some(), "{below:#?}");
    let _folding = crate::ir::normalize::set_normalization_dialect(databricks.name());
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
    drop(_folding);
    // A query the assignment holds that reads `a` by name reads it from
    // the block over `a`'s too.
    for (src, over_a) in [
        (
            "FROM t |> SET a = a + 1, b = (SELECT MAX(x) FROM u WHERE u.k = a)",
            true,
        ),
        ("FROM t |> SET a = a + 1, b = (SELECT MAX(x) FROM u)", false),
    ] {
        let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
        let RelPlan::Project { input, .. } = &plan else {
            panic!("{src}: a project: {plan:#?}");
        };
        assert_eq!(
            matches!(input.as_ref(), RelPlan::DerivedTable { .. }),
            over_a,
            "{src}: {plan:#?}"
        );
        let _folding = crate::ir::normalize::set_normalization_dialect(databricks.name());
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

/// The one scan under `plan`, through the plans a pipe query's blocks
/// make.
fn scan_under(plan: &RelPlan) -> &RelPlan {
    let mut cursor = plan;
    while let RelPlan::DerivedTable { input, .. }
    | RelPlan::Filter { input, .. }
    | RelPlan::Project { input, .. } = cursor
    {
        cursor = input;
    }
    cursor
}

// PostgreSQL's select-list set-returning functions: one is a lateral
// table function under the `Project`; several run in lockstep, a
// `Lockstep` of their table functions at a node of its own.
#[test]
fn postgres_set_returning_items_run_in_lockstep() {
    let postgres = crate::dialect::postgres();
    // The output columns and node of each table function under the
    // lateral join, in order: the one function, or each of a lockstep.
    fn functions(plan: &RelPlan) -> Vec<(&Vec<ColumnId>, crate::ast::NodeId)> {
        fn one(plan: &RelPlan) -> (&Vec<ColumnId>, crate::ast::NodeId) {
            let RelPlan::TableFunction {
                output_columns,
                ordinality: None,
                node_id,
                ..
            } = plan
            else {
                panic!("an unnumbered table function: {plan:#?}");
            };
            (output_columns, *node_id)
        }
        if let RelPlan::Lockstep {
            functions,
            ordinality,
            ..
        } = plan
        {
            assert!(ordinality.is_none() && functions.len() > 1, "{plan:#?}");
            return functions.iter().map(one).collect();
        }
        vec![one(plan)]
    }
    for (src, count) in [
        ("SELECT id, unnest(tags) FROM t", 1),
        (
            "SELECT unnest(a) AS ordinality, generate_series(1, 3) FROM t",
            2,
        ),
        (
            "SELECT unnest(a), unnest(b) AS y, generate_series(1, n) FROM t",
            3,
        ),
    ] {
        let (plan, bindings) = lower_with_functions_of(src, postgres.as_ref());
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("a Project: {plan:#?}");
        };
        let RelPlan::Join {
            kind: JoinKind::Cross,
            lateral: true,
            right,
            node_id: join_node,
            ..
        } = input.as_ref()
        else {
            panic!("{src}: a lateral join under the Project: {input:#?}");
        };
        let outputs = functions(right);
        assert_eq!(outputs.len(), count, "{src}");
        // Each function yields its value alone: no row number.
        for (columns, _) in &outputs {
            assert_eq!(columns.len(), 1, "{src}: {plan:#?}");
        }
        // The lockstep is a node of its own, as the join over it is.
        if count > 1 {
            let lockstep = right.node_id();
            assert_ne!(lockstep, *join_node, "{src}");
            assert!(
                outputs.iter().all(|(_, node)| *node != lockstep),
                "{src}: {right:#?}"
            );
        }
        // Each item past the plain columns reads its function's value,
        // and names it with its function.
        let generated: Vec<GeneratedColumn> = items
            .iter()
            .filter_map(|item| match item {
                ProjectItem::Expr(expr) => match expr.generated.as_slice() {
                    [] => None,
                    [one] => {
                        assert_eq!(columns_read(&expr.expr), [one.column], "{src}");
                        Some(*one)
                    }
                    several => panic!("{src}: one call an item: {several:?}"),
                },
                ProjectItem::Star(_) => None,
            })
            .collect();
        let expected: Vec<GeneratedColumn> = outputs
            .iter()
            .map(|(columns, node)| GeneratedColumn {
                column: columns[0],
                generator: *node,
            })
            .collect();
        assert_eq!(generated, expected, "{src}");
        assert!(unattributed(&bindings).is_empty(), "{src}");
    }
    // A call nested in an item's expression is taken too: the item
    // reads the function's value, and is written with the call.
    for src in [
        "SELECT unnest(a) + 1 FROM t",
        "SELECT jsonb_array_elements(j) ->> 'id' FROM t",
    ] {
        let (plan, _) = lower_with_functions_of(src, postgres.as_ref());
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("a Project: {plan:#?}");
        };
        let RelPlan::Join {
            kind: JoinKind::Cross,
            lateral: true,
            right,
            ..
        } = input.as_ref()
        else {
            panic!("{src}: a lateral join under the Project: {input:#?}");
        };
        let RelPlan::TableFunction { output_columns, .. } = right.as_ref() else {
            panic!("{src}: a table function: {right:#?}");
        };
        let [ProjectItem::Expr(item)] = items.as_slice() else {
            panic!("{src}: one item: {items:#?}");
        };
        assert_eq!(columns_read(&item.expr), [output_columns[0]], "{src}");
        // The item names the column it reads in place of the call, and
        // the call's function.
        assert_eq!(
            item.generated,
            [GeneratedColumn {
                column: output_columns[0],
                generator: right.node_id(),
            }],
            "{src}"
        );
    }
    // A call reading another's value runs once per row of it: the
    // calls that read none are paired, and the one reading theirs is
    // joined laterally over them.
    let src = "SELECT jsonb_object_keys(jsonb_array_elements(j)), unnest(a) FROM t";
    let (plan, bindings) = lower_with_functions_of(src, postgres.as_ref());
    let RelPlan::Project { input, items, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    let RelPlan::Join {
        kind: JoinKind::Cross,
        lateral: true,
        left,
        right,
        ..
    } = input.as_ref()
    else {
        panic!("a lateral join under the Project: {input:#?}");
    };
    let RelPlan::TableFunction {
        call: outer,
        output_columns: outer_columns,
        node_id: outer_node,
        ..
    } = right.as_ref()
    else {
        panic!("the outer call alone: {right:#?}");
    };
    let RelPlan::Join {
        kind: JoinKind::Cross,
        lateral: true,
        right: paired,
        ..
    } = left.as_ref()
    else {
        panic!("a lateral join below it: {left:#?}");
    };
    let inner = functions(paired);
    assert_eq!(inner.len(), 2, "{paired:#?}");
    // The outer call reads the inner call's value.
    assert_eq!(columns_read(outer), [inner[0].0[0]], "{outer:#?}");
    let [ProjectItem::Expr(keys), ProjectItem::Expr(elements)] = items.as_slice() else {
        panic!("two items: {items:#?}");
    };
    let generated = |(columns, node): &(&Vec<ColumnId>, crate::ast::NodeId)| GeneratedColumn {
        column: columns[0],
        generator: *node,
    };
    assert_eq!(
        keys.generated,
        [
            generated(&inner[0]),
            GeneratedColumn {
                column: outer_columns[0],
                generator: *outer_node,
            }
        ],
        "{keys:#?}"
    );
    assert_eq!(elements.generated, [generated(&inner[1])], "{elements:#?}");
    assert!(unattributed(&bindings).is_empty());
    // A call in a scalar subquery is that block's, not the item's.
    let (plan, _) = lower_with_functions_of(
        "SELECT (SELECT max(x) FROM (SELECT unnest(b) AS x FROM u) s) FROM t",
        postgres.as_ref(),
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    assert!(!matches!(input.as_ref(), RelPlan::Join { .. }), "{plan:#?}");
}

// PostgreSQL `ROWS FROM (…)`: a derived table over its functions in
// lockstep, with an item per declared column, a star over a function
// whose columns are unknown, and the row number under `WITH ORDINALITY`.
#[test]
fn rows_from_is_a_derived_table_over_its_functions_in_lockstep() {
    let postgres = crate::dialect::postgres();
    let src = "SELECT t.a, t.b, t.o FROM ROWS FROM (json_to_record('{}') AS (a int, b text), \
                   generate_series(1, 3)) WITH ORDINALITY AS t (a, b, n, o)";
    let (plan, bindings) = lower_with_functions_of(src, postgres.as_ref());
    assert_eq!(unattributed(&bindings), vec![], "{plan:#?}");
    let RelPlan::Project { items, input, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    let RelPlan::DerivedTable {
        input: body,
        columns,
        body_columns,
        ..
    } = input.as_ref()
    else {
        panic!("a derived table: {input:#?}");
    };
    let RelPlan::Project {
        items: body_items,
        input: lockstep,
        ..
    } = body.as_ref()
    else {
        panic!("a Project body: {body:#?}");
    };
    let RelPlan::Lockstep {
        functions,
        ordinality: Some(ordinality),
        ..
    } = lockstep.as_ref()
    else {
        panic!("the functions in lockstep, numbered: {lockstep:#?}");
    };
    let [RelPlan::TableFunction {
        ordinality: None, ..
    }, RelPlan::TableFunction {
        node_id: series,
        ordinality: None,
        ..
    }] = functions.as_slice()
    else {
        panic!("two unnumbered table functions: {functions:#?}");
    };
    // `a`, `b`, a star over `generate_series`, then the row number,
    // which the lockstep counts.
    assert!(
        matches!(
            body_items.as_slice(),
            [
                ProjectItem::Expr(_),
                ProjectItem::Expr(_),
                ProjectItem::Star(ProjectStar { qualifier: StarQualifier::Source(node), .. }),
                ProjectItem::Expr(ProjectExpr {
                    expr: ScalarExpr::Column { column, .. },
                    ..
                }),
            ] if node == series && *column == ordinality.output
        ),
        "{body_items:#?}"
    );
    assert!(
        matches!(
            bindings.get(ordinality.output).map(|binding| &binding.origin),
            Some(ColumnOrigin::Computed { producing_node, .. })
                if *producing_node == lockstep.node_id()
        ),
        "{lockstep:#?}"
    );
    // `t.a` reads the derived table's column paired with the body's `a`.
    let ProjectItem::Expr(first) = &items[0] else {
        panic!("an item: {items:#?}");
    };
    let ProjectItem::Expr(body_a) = &body_items[0] else {
        panic!("an item: {body_items:#?}");
    };
    let read = columns_read(&first.expr)[0];
    let at = columns.iter().position(|column| *column == read);
    assert_eq!(
        at.and_then(|at| body_columns[at].column()),
        Some(body_a.output),
        "{plan:#?}"
    );
    // One function, numbered: the row number is its own.
    let (plan, _) = lower_with_functions_of(
        "SELECT t.x, t.n FROM ROWS FROM (unnest(arr)) WITH ORDINALITY AS t (x, n)",
        postgres.as_ref(),
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    let RelPlan::DerivedTable { input: body, .. } = input.as_ref() else {
        panic!("a derived table: {input:#?}");
    };
    let RelPlan::Project { items, input, .. } = body.as_ref() else {
        panic!("a Project body: {body:#?}");
    };
    let RelPlan::TableFunction {
        output_columns,
        ordinality: Some(ordinality),
        ..
    } = input.as_ref()
    else {
        panic!("one numbered table function: {input:#?}");
    };
    let Some(ProjectItem::Expr(number)) = items.last() else {
        panic!("the row number: {items:#?}");
    };
    assert_eq!(columns_read(&number.expr), [ordinality.output], "{plan:#?}");
    assert!(!output_columns.contains(&ordinality.output), "{plan:#?}");
    // A function after a table reads that table's columns, correlated.
    let (plan, _) = lower_with_functions_of(
        "SELECT t.x FROM u, LATERAL ROWS FROM (unnest(u.arr)) AS t (x)",
        postgres.as_ref(),
    );
    let mut outer = false;
    struct OuterRefs<'o>(&'o mut bool);
    impl<'a> crate::ir::visitor::RelPlanVisitor<'a> for OuterRefs<'_> {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::OuterRef { .. } = expr {
                *self.0 = true;
            }
            crate::ir::visitor::walk_scalar_expr(self, expr);
        }
    }
    crate::ir::visitor::RelPlanVisitor::visit_rel_plan(&mut OuterRefs(&mut outer), &plan);
    assert!(outer, "{plan:#?}");
}

// A table function's `WITH ORDINALITY` row number is its own
// `ordinality`, apart from the columns of its call, where its columns
// are known: named `ordinality`, or by the alias list's name past them.
#[test]
fn a_table_functions_row_number_is_typed_where_its_columns_are_known() {
    let postgres = crate::dialect::postgres();
    for src in [
        "SELECT t.k, t.n FROM jsonb_each('{}') WITH ORDINALITY AS t (k, v, n)",
        "SELECT key, ordinality FROM jsonb_each('{}') WITH ORDINALITY",
    ] {
        let (plan, bindings) = lower_with_functions_of(src, postgres.as_ref());
        assert!(unattributed(&bindings).is_empty(), "{src}: {plan:#?}");
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("a Project: {plan:#?}");
        };
        let RelPlan::TableFunction {
            output_columns,
            ordinality: Some(ordinality),
            ..
        } = input.as_ref()
        else {
            panic!("{src}: a numbered table function: {input:#?}");
        };
        assert!(!output_columns.contains(&ordinality.output), "{src}");
        let [ProjectItem::Expr(key), ProjectItem::Expr(number)] = items.as_slice() else {
            panic!("{src}: two items: {items:#?}");
        };
        assert_eq!(columns_read(&number.expr), [ordinality.output], "{src}");
        assert!(
            output_columns.contains(&columns_read(&key.expr)[0]),
            "{src}: {plan:#?}"
        );
    }
    // Where the function's columns are not known, neither is which
    // column the row number is.
    let (plan, _) = lower_with_functions_of(
        "SELECT t.x, t.n FROM unnest(ARRAY[1]) WITH ORDINALITY AS t (x, n)",
        postgres.as_ref(),
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    assert!(
        matches!(
            input.as_ref(),
            RelPlan::TableFunction {
                ordinality: None,
                ..
            }
        ),
        "{plan:#?}"
    );
}

// A Databricks select item calling a generator is a lateral table
// function joined under the block's `Project`: one item per column it
// yields, each reading that column of the function.
#[test]
fn a_generator_in_a_databricks_select_list_is_a_lateral_source() {
    let databricks = crate::dialect::databricks();
    for (src, names) in [
        (
            "SELECT id, posexplode(tags) AS (pos, tag) FROM t",
            vec!["id", "pos", "tag"],
        ),
        (
            "SELECT explode(tags) AS tag FROM t WHERE id > 1",
            vec!["tag"],
        ),
        (
            "SELECT k, explode(collect_list(v)) AS x FROM t GROUP BY k",
            vec!["k", "x"],
        ),
    ] {
        let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("a Project: {plan:#?}");
        };
        let RelPlan::Join {
            kind: JoinKind::Cross,
            lateral: true,
            right,
            node_id: join_node,
            ..
        } = input.as_ref()
        else {
            panic!("{src}: a lateral join under the Project: {input:#?}");
        };
        let RelPlan::TableFunction {
            output_columns,
            node_id,
            ..
        } = right.as_ref()
        else {
            panic!("{src}: a table function: {right:#?}");
        };
        // The join is a node of its own, which no AST node stands for.
        assert_ne!(join_node, node_id, "{src}");
        let aliases: Vec<String> = items
            .iter()
            .map(|item| match item {
                ProjectItem::Expr(expr) => expr.alias.as_ref().map_or_else(
                    || {
                        bindings
                            .get(expr.output)
                            .map_or(String::new(), |b| b.display_name.to_string())
                    },
                    |alias| alias.as_str().to_string(),
                ),
                ProjectItem::Star(_) => panic!("{src}: no star"),
            })
            .collect();
        assert_eq!(aliases, names, "{src}");
        let generated: Vec<ColumnId> = items
            .iter()
            .filter_map(|item| match item {
                ProjectItem::Expr(expr) => match &expr.expr {
                    ScalarExpr::Column { column, .. } if output_columns.contains(column) => {
                        Some(*column)
                    }
                    _ => None,
                },
                ProjectItem::Star(_) => None,
            })
            .collect();
        assert_eq!(&generated, output_columns, "{src}");
        for column in output_columns {
            assert!(
                matches!(
                    bindings.get(*column).map(|binding| &binding.origin),
                    Some(ColumnOrigin::Table { table_node, .. }) if table_node == node_id
                ),
                "{src}"
            );
        }
    }
    // Columns neither the statement nor the catalog names: the item is
    // a star over the generator, whose columns are not known, and the
    // block's columns are open from it on.
    for (src, before) in [
        ("SELECT id, explode(tags) FROM t", 1),
        ("SELECT inline(arr), id FROM t", 0),
        ("SELECT stack(2, a, b) FROM t WHERE a > 0", 0),
    ] {
        let (plan, _) = lower_with_functions_of(src, databricks.as_ref());
        let RelPlan::Project { input, items, .. } = &plan else {
            panic!("a Project: {plan:#?}");
        };
        let RelPlan::Join {
            kind: JoinKind::Cross,
            lateral: true,
            right,
            ..
        } = input.as_ref()
        else {
            panic!("{src}: a lateral join under the Project: {input:#?}");
        };
        let RelPlan::TableFunction { node_id, call, .. } = right.as_ref() else {
            panic!("{src}: a table function: {right:#?}");
        };
        let ProjectItem::Star(star) = &items[before] else {
            panic!("{src}: a star: {items:#?}");
        };
        assert!(
            matches!(star.qualifier, StarQualifier::Source(source) if source == *node_id),
            "{src}: {star:#?}"
        );
        assert!(!star.complete && star.enumerated.is_empty(), "{src}");
        assert!(
            crate::ir::derived_facts::written_again_keys(&plan)
                .star_call(star)
                .is_some_and(|found| std::ptr::eq(found, call)),
            "{src}"
        );
        let positions = plan.positional_columns();
        assert!(
            positions.rest.is_open() && positions.known.len() == before,
            "{src}: {positions:?}"
        );
    }
    // A name read through a reference to the block is the generator's
    // column of that name.
    let (plan, bindings) = lower_with_functions_of(
        "WITH c AS (SELECT id, explode(m) FROM t) SELECT key FROM c",
        databricks.as_ref(),
    );
    let generator = bindings
        .iter()
        .find_map(|(_, binding)| match &binding.origin {
            ColumnOrigin::Table { table_node, .. } if binding.display_name.as_str() == "key" => {
                Some(*table_node)
            }
            ColumnOrigin::Table { .. }
            | ColumnOrigin::Computed { .. }
            | ColumnOrigin::Merged { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Variable { .. }
            | ColumnOrigin::Unattributed { .. } => None,
        });
    struct Functions(Vec<crate::ast::NodeId>);
    impl<'a> crate::ir::visitor::RelPlanVisitor<'a> for Functions {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::TableFunction { node_id, .. } = plan {
                self.0.push(*node_id);
            }
            crate::ir::visitor::walk_rel_plan(self, plan);
        }
    }
    let mut functions = Functions(Vec::new());
    crate::ir::visitor::RelPlanVisitor::visit_rel_plan(&mut functions, &plan);
    assert!(
        generator.is_some_and(|node| functions.0.contains(&node)),
        "{plan:#?}"
    );
    // Snowflake reads no generator in its select list.
    let snowflake = crate::dialect::snowflake();
    let (plan, _) =
        lower_with_functions_of("SELECT explode(tags) AS tag FROM t", snowflake.as_ref());
    let RelPlan::Project { input, .. } = &plan else {
        panic!("a Project: {plan:#?}");
    };
    assert!(!matches!(input.as_ref(), RelPlan::Join { .. }), "{plan:#?}");
}

#[test]
fn a_bare_name_of_a_column_a_table_function_yields_reads_the_call() {
    let snowflake = crate::dialect::snowflake();
    let mssql = crate::dialect::mssql();
    let postgres = crate::dialect::postgres();
    let databricks = crate::dialect::databricks();
    let mysql = crate::dialect::mysql();
    let cases: [(&str, &dyn Dialect); 18] = [
        // The columns a column-definition list declares.
        (
            "SELECT b FROM t, json_to_record(t.c) AS x(a int, b text)",
            postgres.as_ref(),
        ),
        // The row number WITH ORDINALITY adds: named by the alias's
        // column list past the function's own, else `ordinality`.
        (
            "SELECT n FROM t, jsonb_each(t.c) WITH ORDINALITY AS e(k, v, n)",
            postgres.as_ref(),
        ),
        (
            "SELECT ordinality FROM t, jsonb_each(t.c) WITH ORDINALITY",
            postgres.as_ref(),
        ),
        // The columns the call declares.
        (
            "SELECT a FROM t CROSS APPLY OPENJSON(t.c) WITH (a INT '$.a')",
            mssql.as_ref(),
        ),
        (
            "SELECT b FROM t CROSS APPLY OPENJSON(t.c) WITH (a INT '$.a', b INT) j",
            mssql.as_ref(),
        ),
        (
            "SELECT a FROM t, JSON_TABLE(t.c, '$[*]' COLUMNS (a INT PATH '$')) AS j",
            mysql.as_ref(),
        ),
        (
            "SELECT value FROM t, LATERAL FLATTEN(input => t.c)",
            snowflake.as_ref(),
        ),
        (
            "SELECT value FROM t, LATERAL FLATTEN(input => t.c) f",
            snowflake.as_ref(),
        ),
        (
            "SELECT index FROM t, TABLE(FLATTEN(t.c))",
            snowflake.as_ref(),
        ),
        (
            "SELECT value FROM t, TABLE(SPLIT_TO_TABLE(t.c, ','))",
            snowflake.as_ref(),
        ),
        (
            "SELECT value FROM t CROSS APPLY STRING_SPLIT(t.c, ',')",
            mssql.as_ref(),
        ),
        (
            "SELECT [value] FROM t CROSS APPLY OPENJSON(t.c)",
            mssql.as_ref(),
        ),
        (
            "SELECT value FROM t, jsonb_array_elements(t.c)",
            postgres.as_ref(),
        ),
        (
            "SELECT value FROM t, jsonb_array_elements(t.c) AS e",
            postgres.as_ref(),
        ),
        ("SELECT key FROM t, jsonb_each(t.c)", postgres.as_ref()),
        // Written with no alias, the one value column takes the
        // function's name.
        ("SELECT unnest FROM t, unnest(t.c)", postgres.as_ref()),
        (
            "SELECT col FROM t LATERAL VIEW explode(t.c)",
            databricks.as_ref(),
        ),
        (
            "SELECT pos FROM t LATERAL VIEW posexplode(t.c) v",
            databricks.as_ref(),
        ),
    ];
    for (src, dialect) in cases {
        let (plan, bindings) = lower_with_functions_of(src, dialect);
        let read = columns_read(single_item_expr(&plan));
        let RelPlan::TableFunction {
            output_columns,
            ordinality,
            node_id,
            ..
        } = the_table_function(&plan)
        else {
            unreachable!("the_table_function returns one");
        };
        // Its columns, then its row number.
        let yielded: Vec<ColumnId> = output_columns
            .iter()
            .copied()
            .chain(ordinality.as_deref().map(|ordinality| ordinality.output))
            .collect();
        assert_eq!(read, yielded, "{src}\n{plan:#?}");
        let origin = bindings.get(read[0]).map(|binding| &binding.origin);
        assert!(
            matches!(origin, Some(ColumnOrigin::Table { table_node, .. }) if table_node == node_id),
            "{src}: {origin:?}"
        );
        assert_eq!(unattributed(&bindings), vec![], "{src}");
    }
    // A name a call whose every column is known does not yield (a
    // column-definition list, a schema clause, the catalog's names, a
    // column list's name in place of the catalog's) is no column of
    // it: `t`, the only other FROM item, is the one that could hold it.
    let elsewhere: [(&str, &dyn Dialect); 5] = [
        (
            "SELECT nope FROM t, json_to_record(t.c) AS x(a int)",
            postgres.as_ref(),
        ),
        // The list names the number: `ordinality` is no column.
        (
            "SELECT ordinality FROM t, jsonb_each(t.c) WITH ORDINALITY AS e(k, v, n)",
            postgres.as_ref(),
        ),
        (
            "SELECT nope FROM t, LATERAL FLATTEN(input => t.c)",
            snowflake.as_ref(),
        ),
        (
            "SELECT value FROM t CROSS APPLY OPENJSON(t.c) WITH (a INT '$.a')",
            mssql.as_ref(),
        ),
        (
            "SELECT seq FROM t, TABLE(FLATTEN(t.c)) f(s, k)",
            snowflake.as_ref(),
        ),
    ];
    for (src, dialect) in elsewhere {
        let (plan, bindings) = lower_with_functions_of(src, dialect);
        let read = columns_read(single_item_expr(&plan));
        let origin = read
            .first()
            .and_then(|column| bindings.get(*column))
            .map(|binding| &binding.origin);
        let t = scan_of(&plan, "t");
        assert!(
            matches!(origin, Some(ColumnOrigin::Table { table_node, .. }) if Some(*table_node) == t),
            "{src}: {origin:?}\n{plan:#?}"
        );
        assert_eq!(unattributed(&bindings), vec![], "{src}");
    }
    // A function the dialect's catalog names no column of, or one whose
    // columns are not all known, could hold the name as `t` could: of
    // no source.
    let unknown: [(&str, &dyn Dialect, &str); 2] = [
        (
            "SELECT value FROM t, TABLE(string_split(t.c, ','))",
            snowflake.as_ref(),
            "value",
        ),
        (
            "SELECT unnest FROM t, unnest(t.c) AS u",
            postgres.as_ref(),
            "unnest",
        ),
    ];
    for (src, dialect, name) in unknown {
        let (plan, bindings) = lower_with_functions_of(src, dialect);
        let names: Vec<String> = unattributed(&bindings)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        assert_eq!(names, vec![name], "{src}\n{plan:#?}");
    }
}

#[test]
fn a_star_lists_the_columns_of_a_table_function_whose_every_column_is_known() {
    let snowflake = crate::dialect::snowflake();
    let mssql = crate::dialect::mssql();
    let postgres = crate::dialect::postgres();
    // Every column the catalog names, in its order; the star covers the
    // call through them.
    for (src, dialect, expected) in [
        (
            "SELECT * FROM TABLE(FLATTEN(input => x)) f",
            snowflake.as_ref(),
            vec!["SEQ", "KEY", "PATH", "INDEX", "VALUE", "THIS"],
        ),
        (
            "SELECT * EXCLUDE (seq, key) FROM TABLE(FLATTEN(input => x)) f",
            snowflake.as_ref(),
            vec!["PATH", "INDEX", "VALUE", "THIS"],
        ),
        (
            "SELECT * FROM TABLE(FLATTEN(input => x)) f(a, b)",
            snowflake.as_ref(),
            vec!["A", "B", "PATH", "INDEX", "VALUE", "THIS"],
        ),
        (
            "SELECT * FROM json_to_record(x) AS r(a int, b text)",
            postgres.as_ref(),
            vec!["A", "B"],
        ),
        (
            "SELECT * FROM jsonb_each(x) WITH ORDINALITY",
            postgres.as_ref(),
            vec!["KEY", "VALUE", "ORDINALITY"],
        ),
        (
            "SELECT * FROM jsonb_each(x) WITH ORDINALITY AS e(k, v, n)",
            postgres.as_ref(),
            vec!["K", "V", "N"],
        ),
    ] {
        let (plan, bindings) = lower_with_functions_of(src, dialect);
        let RelPlan::TableFunction { node_id, .. } = the_table_function(&plan) else {
            unreachable!("the_table_function returns one");
        };
        let star = the_star(&plan);
        assert_eq!(star.enumerated, vec![*node_id], "{src}");
        assert!(star.complete, "{src}");
        let RelPlan::Project { items, .. } = &plan else {
            unreachable!("the_star found the Project");
        };
        let reads: Vec<ColumnId> = items
            .iter()
            .filter_map(|item| match item {
                ProjectItem::Expr(item) => Some(columns_read(&item.expr)),
                ProjectItem::Star(_) => None,
            })
            .flatten()
            .collect();
        assert_eq!(upper_names(&reads, &bindings), upper(&expected), "{src}");
    }
    // A call that may yield columns the catalog does not name is not
    // enumerated: the star stays open over it.
    let (plan, _) = lower_with_functions_of(
        "SELECT * FROM t CROSS APPLY STRING_SPLIT(t.c, ',') s",
        mssql.as_ref(),
    );
    let star = the_star(&plan);
    assert!(star.enumerated.is_empty(), "{plan:#?}");
    assert!(!star.complete);
}

/// The column each expression item of the root `Project` reads, where
/// each is a bare read, and the items' names.
fn bare_item_reads(plan: &RelPlan, bindings: &BindingTable) -> (Vec<ColumnId>, Vec<String>) {
    let RelPlan::Project { items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let mut reads = Vec::new();
    let mut outputs = Vec::new();
    for item in items {
        let ProjectItem::Expr(item) = item else {
            continue;
        };
        let ScalarExpr::Column { column, .. } = &item.expr else {
            panic!("expected a bare read, got {item:#?}");
        };
        reads.push(*column);
        outputs.push(item.output);
    }
    (reads, display_names(&outputs, bindings))
}

#[test]
fn a_star_over_a_pivot_is_recorded_and_not_doubled() {
    let _folding = crate::ir::normalize::default_folding();
    let wrapped: [(&str, &[&str]); 3] = [
        (
            "SELECT * FROM t PIVOT (SUM(amount) FOR quarter IN ('Q1', 'Q2')) p",
            &["\"Q1\"", "\"Q2\""],
        ),
        (
            "SELECT * FROM t UNPIVOT (v FOR name IN (a, b))",
            &["name", "v"],
        ),
        (
            "SELECT * FROM t MATCH_RECOGNIZE (PARTITION BY k ORDER BY ts \
                 MEASURES COUNT(*) AS n ONE ROW PER MATCH PATTERN (a+) DEFINE a AS x > 0)",
            &["K", "N"],
        ),
    ];
    for (src, names) in wrapped {
        let (plan, bindings) = lower_with_bindings(src);
        let (reads, outputs) = bare_item_reads(&plan, &bindings);
        assert_eq!(outputs, names, "{src}");
        // The star made an item of each, and says so; the scan under
        // the wrapper is open and is not enumerated.
        let star = the_star(&plan);
        assert_eq!(star.itemized, reads, "{src}\n{plan:#?}");
        assert_eq!(star.enumerated, vec![], "{src}");
        assert!(!star.complete, "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_star_over_a_pivot_of_a_known_table_lists_group_columns_then_values() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        "SELECT * FROM analytics.public.orders \
             PIVOT (SUM(amount) FOR quarter IN ('Q1', 'Q2')) p",
        &[("ORDERS", &["ID", "USER_ID", "QUARTER", "AMOUNT"])],
    );
    let (reads, outputs) = bare_item_reads(&plan, &bindings);
    assert_eq!(outputs, vec!["ID", "USER_ID", "\"Q1\"", "\"Q2\""]);
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Pivot {
        input: scan,
        output_columns,
        ..
    } = input.as_ref()
    else {
        panic!("expected a Pivot under the Project, got {input:#?}");
    };
    let RelPlan::Scan {
        columns, node_id, ..
    } = scan.as_ref()
    else {
        panic!("expected a Scan under the Pivot, got {scan:#?}");
    };
    // The scan lists every column the pivot reads: the two it
    // consumes and the two it groups by.
    assert_eq!(
        display_names(columns, &bindings),
        vec!["AMOUNT", "QUARTER", "ID", "USER_ID"]
    );
    assert_eq!(reads[..2], columns[2..]);
    assert_eq!(&reads[2..], output_columns);
    // The star enumerated the scan and made items of the pivot's own.
    let star = the_star(&plan);
    assert_eq!(star.enumerated, vec![*node_id]);
    assert_eq!(&star.itemized, output_columns);
    assert!(star.complete);
    assert_eq!(input.output_schema(), reads);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_star_enumerates_a_source_it_leaves_out_whole() {
    let _folding = crate::ir::normalize::default_folding();
    let tables: [(&str, &[&str]); 2] = [
        ("USERS", &["ID", "EMAIL", "NAME"]),
        ("ORDERS", &["ID", "AMOUNT"]),
    ];
    let users = "analytics.public.users";
    let orders = "analytics.public.orders";
    // The star, how many sources it enumerates, and the block's
    // columns: the star's items, then the item written after it.
    let closed: [(String, usize, &[&str]); 4] = [
        (
            format!("SELECT * EXCLUDE (id, email, name), email AS x FROM {users}"),
            1,
            &["X"],
        ),
        (format!("SELECT * ILIKE 'zz%' FROM {users}"), 1, &[]),
        (
            format!(
                "SELECT * EXCLUDE (id, email, name, amount), u.email AS x \
                     FROM {users} u JOIN {orders} o ON o.id = u.id"
            ),
            2,
            &["X"],
        ),
        (
            format!(
                "SELECT u.* EXCLUDE (id, email, name), o.id AS x \
                     FROM {users} u JOIN {orders} o ON o.id = u.id"
            ),
            1,
            &["X"],
        ),
    ];
    for (src, enumerated, columns) in closed {
        let (plan, _catalog, bindings) = lower_with_catalog_tables(&src, &tables);
        let star = the_star(&plan);
        assert_eq!(star.enumerated.len(), enumerated, "{src}");
        assert!(star.complete && star.unplaced == 0, "{src}");
        assert_eq!(
            display_names(&plan.output_schema(), &bindings),
            columns,
            "{src}"
        );
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // The columns of a table the catalog does not know are not known
    // to be left out.
    let src = "SELECT * EXCLUDE (id, email, name), email AS x FROM elsewhere";
    let (plan, _catalog, _bindings) = lower_with_catalog_tables(src, &tables);
    let star = the_star(&plan);
    assert!(star.enumerated.is_empty() && !star.complete, "{plan:#?}");
}

#[test]
fn a_star_over_a_pivot_with_unnamed_values_is_not_complete() {
    let _folding = crate::ir::normalize::default_folding();
    let tables: [(&str, &[&str]); 1] = [("ORDERS", &["ID", "USER_ID", "QUARTER", "AMOUNT"])];
    for values in [
        "ANY",
        "SELECT DISTINCT quarter FROM analytics.public.orders",
    ] {
        let src = format!(
            "SELECT * FROM analytics.public.orders \
                 PIVOT (SUM(amount) FOR quarter IN ({values})) p"
        );
        let (plan, _catalog, bindings) = lower_with_catalog_tables(&src, &tables);
        // The columns it groups by have items; its value columns
        // have none, so the star is not all it yields.
        let (reads, outputs) = bare_item_reads(&plan, &bindings);
        assert_eq!(outputs, vec!["ID", "USER_ID"], "{src}");
        let star = the_star(&plan);
        assert!(!star.complete, "{src}");
        assert_eq!(star.enumerated, vec![], "{src}");
        assert_eq!(star.itemized, reads, "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // A name the table does not declare may be a value column: it is
    // no column of the table.
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        "SELECT \"Q1\", id FROM analytics.public.orders \
             PIVOT (SUM(amount) FOR quarter IN (ANY)) p",
        &tables,
    );
    let names: Vec<String> = unattributed(&bindings)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(names, vec!["\"Q1\""], "{plan:#?}");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Pivot { input: scan, .. } = input.as_ref() else {
        panic!("expected a Pivot under the Project, got {input:#?}");
    };
    assert_eq!(
        display_names(scanned(scan), &bindings),
        vec!["AMOUNT", "QUARTER", "ID", "USER_ID"]
    );
    // Demanded through a reference, it pairs with no body column, and
    // the pivot may yield it: the slot is not known.
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        "WITH c AS (SELECT * FROM analytics.public.orders \
             PIVOT (SUM(amount) FOR quarter IN (ANY)) p) SELECT \"Q1\" FROM c",
        &tables,
    );
    let RelPlan::WithScope { ctes, .. } = &plan else {
        panic!("expected WithScope, got {plan:#?}");
    };
    assert_eq!(
        ctes[0].slot_columns.last(),
        Some(&SlotColumn::Unknown),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_possible_value_column_of_a_pivot_is_no_sources_column_for_every_reader() {
    let _folding = crate::ir::normalize::default_folding();
    let tables: &[(&str, &[&str])] = &[
        ("ORDERS", &["ID", "USER_ID", "QUARTER", "AMOUNT"]),
        ("USERS", &["ID", "NAME"]),
    ];
    let pivot = "analytics.public.orders PIVOT (SUM(amount) FOR quarter IN (ANY)) pv";
    let users = "analytics.public.users";
    // Such a column is named by its value as a literal writes it,
    // quotes included: a quoted name.
    let value = "\"'x'\"";
    let qualified = format!("pv.{value}");
    // (statement, the name as its one column of no source is written)
    let cases = [
        (format!("SELECT {value} FROM {pivot}"), value),
        (format!("SELECT {qualified} FROM {pivot}"), qualified.as_str()),
        (
            format!(
                "SELECT (SELECT MAX(u.name) FROM {users} u WHERE u.id = {value}) FROM {pivot}"
            ),
            value,
        ),
        (
            format!(
                "SELECT (SELECT MAX(u.name) FROM {users} u WHERE u.id = {qualified}) FROM {pivot}"
            ),
            qualified.as_str(),
        ),
        (
            format!(
                "SELECT pv.id FROM {pivot} WHERE EXISTS (SELECT 1 FROM {users} u WHERE u.id = {value})"
            ),
            value,
        ),
        (
            format!(
                "SELECT (SELECT MAX(u.name) FROM {users} u WHERE u.id = {value}) FROM {pivot}, {users} k"
            ),
            value,
        ),
    ];
    let charged = |plan: &RelPlan, bindings: &BindingTable, table: &str| {
        scans_of(plan, bindings, table)
            .iter()
            .flatten()
            .any(|listed| listed.to_ascii_lowercase().contains('x'))
    };
    for (sql, written) in cases {
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, tables);
        let found = unattributed(&bindings);
        let [(column, name)] = found.as_slice() else {
            panic!("{sql}: expected one column of no source, got {found:?}\n{plan:#?}");
        };
        assert_eq!(name, written, "{sql}");
        assert!(!catalog_ctx.column_is_ambiguous(*column), "{sql}");
        // No table is charged with the name.
        for table in ["orders", "users"] {
            assert!(
                !charged(&plan, &bindings, table),
                "{sql}: {table} lists the name\n{plan:#?}"
            );
        }
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{sql}: {violations:?}");
    }
    // A bare name is no value column: the pivoted table, which lacks
    // it, is charged with it.
    for sql in [
        format!("SELECT x FROM {pivot}"),
        format!("SELECT pv.x FROM {pivot}"),
    ] {
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, tables);
        assert_eq!(unattributed(&bindings), vec![], "{sql}");
        assert!(charged(&plan, &bindings, "orders"), "{sql}\n{plan:#?}");
    }
}

#[test]
fn a_pivot_value_written_as_an_identifier_is_no_column() {
    let _folding = crate::ir::normalize::default_folding();
    let tsql = crate::dialect::mssql();
    let (plan, bindings) = lower_as(
        "SELECT * FROM orders PIVOT (SUM(amount) FOR quarter IN ([Q1], [Q2])) p",
        tsql.as_ref(),
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Pivot {
        input: scan,
        pivot_values,
        output_columns,
        ..
    } = input.as_ref()
    else {
        panic!("expected a Pivot under the Project, got {input:#?}");
    };
    let PivotValues::ValueList(values) = pivot_values else {
        panic!("expected a value list, got {pivot_values:#?}");
    };
    assert!(
        values
            .iter()
            .all(|value| matches!(value, ScalarExpr::Lit { .. })),
        "{values:#?}"
    );
    assert_eq!(output_columns.len(), 2);
    assert_eq!(
        display_names(scanned(scan), &bindings),
        vec!["AMOUNT", "QUARTER"]
    );
}

#[test]
fn a_pivot_value_is_the_name_its_identifier_denotes() {
    // However it is delimited: the literal a quoted value of that
    // name is. Identifiers are read as T-SQL reads them.
    let tsql = crate::dialect::mssql();
    let _folding = crate::ir::set_normalization_dialect("mssql");
    for written in ["[Q1]", "\"Q1\"", "Q1", "'Q1'"] {
        let src = format!("SELECT * FROM orders PIVOT (SUM(amount) FOR quarter IN ({written})) p");
        let (plan, _bindings) = lower_as(&src, tsql.as_ref());
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Pivot { pivot_values, .. } = input.as_ref() else {
            panic!("expected a Pivot under the Project, got {input:#?}");
        };
        let PivotValues::ValueList(values) = pivot_values else {
            panic!("expected a value list, got {pivot_values:#?}");
        };
        let [ScalarExpr::Lit {
            value: Lit::Str(held),
            ..
        }] = values.as_slice()
        else {
            panic!("{src}: expected one string literal, got {values:#?}");
        };
        assert_eq!(held, "'Q1'", "{src}");
    }
}

#[test]
fn a_pivot_of_a_known_table_reads_its_group_columns_without_a_star() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _catalog, bindings) = lower_with_catalog_tables(
        "SELECT p.id FROM analytics.public.orders \
             PIVOT (SUM(amount) FOR quarter IN ('Q1', 'Q2')) p",
        &[("ORDERS", &["ID", "USER_ID", "QUARTER", "AMOUNT"])],
    );
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Pivot { input: scan, .. } = input.as_ref() else {
        panic!("expected a Pivot under the Project, got {input:#?}");
    };
    assert_eq!(
        display_names(scanned(scan), &bindings),
        vec!["AMOUNT", "QUARTER", "ID", "USER_ID"]
    );
    assert_eq!(
        columns_read(single_item_expr(&plan)),
        vec![scanned(scan)[2]]
    );
}

/// The column each `RETURNING` item of the `UPDATE` or `DELETE`
/// `plan` reads, each a bare read, with the statement's target node,
/// the target's columns it reads and its `FROM` / `USING` scan's.
fn returned_and_listed(
    plan: &RelPlan,
) -> (Vec<ColumnId>, crate::ast::NodeId, &[ColumnId], &[ColumnId]) {
    let (returning, target_node, target_read, source) = match plan {
        RelPlan::Update {
            returning,
            target_node,
            target_read_columns,
            from,
            ..
        } => (returning, target_node, target_read_columns, from),
        RelPlan::Delete {
            returning,
            target_node,
            target_read_columns,
            using,
            ..
        } => (returning, target_node, target_read_columns, using),
        other => panic!("expected an UPDATE or a DELETE, got {other:#?}"),
    };
    let Some(returning) = returning else {
        panic!("expected a RETURNING list, got {plan:#?}");
    };
    let reads = returning
        .items
        .iter()
        .map(|item| match item {
            ReturningItem::Expr {
                expr: ScalarExpr::Column { column, .. },
                ..
            } => *column,
            other => panic!("expected a bare read, got {other:#?}"),
        })
        .collect();
    let Some(source) = source else {
        panic!("expected a FROM or USING source, got {plan:#?}");
    };
    (reads, *target_node, target_read, scanned(source))
}

#[test]
fn returning_reads_the_target_before_a_from_item() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    for src in [
        "UPDATE users SET name = 'x' FROM orders o WHERE users.id = o.user_id \
             RETURNING id, o.total",
        "DELETE FROM users USING orders o WHERE users.id = o.user_id RETURNING id, o.total",
    ] {
        let (plan, bindings) = lower_as(src, postgres.as_ref());
        let (reads, target, target_read, scan) = returned_and_listed(&plan);
        let [id, total] = reads.as_slice() else {
            panic!("expected two items, got {reads:?}");
        };
        // The bare name is the target's column, the one the predicate
        // reads; the qualified one is the FROM item's.
        let origin = bindings.get(*id).map(|binding| &binding.origin);
        assert!(
            matches!(origin, Some(ColumnOrigin::Table { table_node, .. }) if *table_node == target),
            "{src}: {origin:?}"
        );
        assert_eq!(target_read, &[*id], "{src}\n{plan:#?}");
        assert_eq!(
            display_names(scan, &bindings),
            vec!["USER_ID", "TOTAL"],
            "{src}"
        );
        assert_eq!(scan[1], *total, "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

/// The outputs of the `RETURNING` items of the `INSERT`, `UPDATE` or
/// `DELETE` `plan`, in order.
fn returned_outputs(plan: &RelPlan) -> Vec<ColumnId> {
    let (RelPlan::Insert { returning, .. }
    | RelPlan::Update { returning, .. }
    | RelPlan::Delete { returning, .. }) = plan
    else {
        panic!("expected an INSERT, an UPDATE or a DELETE, got {plan:#?}");
    };
    let Some(returning) = returning else {
        panic!("expected a RETURNING list, got {plan:#?}");
    };
    returning
        .items
        .iter()
        .map(|item| match item {
            ReturningItem::Expr {
                output: Some(output),
                ..
            } => *output,
            other => panic!("expected an item with a column, got {other:#?}"),
        })
        .collect()
}

/// The one binding of `plan`, the columns its body returns and the
/// statement's body.
fn writing_binding(plan: &RelPlan) -> (&CteBinding, Vec<ColumnId>, &RelPlan) {
    let (ctes, body) = with_scope(plan);
    let [binding] = ctes else {
        panic!("expected one binding, got {ctes:#?}");
    };
    let CteBody::NonRecursive(cte_body) = &binding.body else {
        panic!("expected a non-recursive body, got {plan:#?}");
    };
    (binding, returned_outputs(cte_body), body)
}

/// The reference a `Project` reads, with its listed and its demanded
/// columns.
fn projected_reference(body: &RelPlan) -> (&[ColumnId], &[DemandedColumn]) {
    let RelPlan::Project { input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::CteRef {
        columns, demanded, ..
    } = input.as_ref()
    else {
        panic!("expected a CteRef under the Project, got {input:#?}");
    };
    (columns, demanded)
}

#[test]
fn a_returned_item_is_named_by_its_alias_its_column_or_its_text() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    let (plan, bindings) = lower_as(
        "DELETE FROM users WHERE id = 1 \
             RETURNING email AS e, users.name, id, upper(email), id + 1",
        postgres.as_ref(),
    );
    assert_eq!(
        display_names(&returned_outputs(&plan), &bindings),
        vec!["E", "NAME", "ID", "upper(email)", "id + 1"],
        "{plan:#?}"
    );
    // A select item with no alias is named by its text too.
    let (plan, bindings) = lower_as("SELECT upper(email), id + 1 FROM users", postgres.as_ref());
    assert_eq!(
        display_names(&plan.output_schema(), &bindings),
        vec!["upper(email)", "id + 1"],
        "{plan:#?}"
    );
    // A column the statement writes is named as one it reads is.
    let (plan, bindings) = lower_as(
        "UPDATE users SET name = email RETURNING name, id",
        postgres.as_ref(),
    );
    assert_eq!(
        display_names(&returned_outputs(&plan), &bindings),
        vec!["NAME", "ID"],
        "{plan:#?}"
    );
}

#[test]
fn a_data_modifying_cte_has_a_slot_for_each_item_it_returns() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    for src in [
        "WITH w AS (UPDATE users SET name = email RETURNING name, id) \
             SELECT name, id FROM w",
        "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING users.name, id) \
             SELECT name, id FROM w",
        "WITH w AS (INSERT INTO users (id, name) SELECT o.id, o.note FROM orders o \
             RETURNING name, id) SELECT name, id FROM w",
    ] {
        let (plan, bindings) = lower_as(src, postgres.as_ref());
        let (binding, returned, body) = writing_binding(&plan);
        let slots: Vec<SlotColumn> = returned.iter().copied().map(SlotColumn::Column).collect();
        assert_eq!(binding.slot_columns, slots, "{src}\n{plan:#?}");
        assert_eq!(
            display_names(&binding.output_columns, &bindings),
            vec!["NAME", "ID"],
            "{src}"
        );
        // The reference lists both, and the query reads them there.
        let (columns, demanded) = projected_reference(body);
        assert!(demanded.is_empty(), "{src}\n{plan:#?}");
        let RelPlan::Project { items, .. } = body else {
            panic!("expected Project, got {body:#?}");
        };
        let reads: Vec<ColumnId> = items
            .iter()
            .flat_map(|item| match item {
                ProjectItem::Expr(item) => columns_read(&item.expr),
                ProjectItem::Star(_) => Vec::new(),
            })
            .collect();
        assert_eq!(reads, columns, "{src}\n{plan:#?}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_declared_list_renames_what_a_data_modifying_cte_returns() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    let returning = "DELETE FROM users WHERE id = 1 RETURNING id, email";
    let cases: [(&str, &[&str], usize); 3] = [
        ("w(a, b)", &["A", "B"], 2),
        // Columns past the names keep the body's.
        ("w(a)", &["A", "EMAIL"], 2),
        // A name past the items is no column of the body.
        ("w(a, b, c)", &["A", "B", "C"], 3),
    ];
    for (declared, names, arity) in cases {
        let src = format!("WITH {declared} AS ({returning}) SELECT a FROM w");
        let (plan, bindings) = lower_as(&src, postgres.as_ref());
        let (binding, returned, body) = writing_binding(&plan);
        assert_eq!(
            display_names(&binding.output_columns, &bindings),
            names,
            "{src}"
        );
        let slots: Vec<SlotColumn> = (0..arity)
            .map(|slot| {
                returned
                    .get(slot)
                    .copied()
                    .map_or(SlotColumn::Absent, SlotColumn::Column)
            })
            .collect();
        assert_eq!(binding.slot_columns, slots, "{src}\n{plan:#?}");
        let (columns, demanded) = projected_reference(body);
        assert_eq!(display_names(columns, &bindings), names, "{src}");
        assert!(demanded.is_empty(), "{src}\n{plan:#?}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_name_demanded_of_a_data_modifying_cte_is_the_returned_item_of_that_name() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    // The declared list hides the items' own names: `id` is demanded.
    let (plan, bindings) = lower_as(
        "WITH w(a, b) AS (DELETE FROM users WHERE id = 1 RETURNING id, email) \
             SELECT id FROM w",
        postgres.as_ref(),
    );
    let (binding, returned, body) = writing_binding(&plan);
    let (_, demanded) = projected_reference(body);
    let [demand] = demanded else {
        panic!("expected one demanded column, got {plan:#?}");
    };
    assert_eq!(
        binding.slot_columns.get(demand.slot as usize),
        Some(&SlotColumn::Column(returned[0])),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
    // A name no item has is paired with none.
    let (plan, bindings) = lower_as(
        "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING id, email AS e) \
             SELECT email FROM w",
        postgres.as_ref(),
    );
    let (binding, returned, body) = writing_binding(&plan);
    let (_, demanded) = projected_reference(body);
    let [demand] = demanded else {
        panic!("expected one demanded column, got {plan:#?}");
    };
    assert_eq!(
        binding.slot_columns,
        vec![
            SlotColumn::Column(returned[0]),
            SlotColumn::Column(returned[1]),
            SlotColumn::Absent
        ],
        "{plan:#?}"
    );
    assert_eq!(demand.slot, 2, "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_star_over_a_data_modifying_cte_lists_what_it_returns() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    let (plan, bindings) = lower_as(
        "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING id, email) SELECT * FROM w",
        postgres.as_ref(),
    );
    let (binding, returned, body) = writing_binding(&plan);
    assert_eq!(
        binding.slot_columns,
        vec![
            SlotColumn::Column(returned[0]),
            SlotColumn::Column(returned[1])
        ],
        "{plan:#?}"
    );
    let (columns, demanded) = projected_reference(body);
    assert!(demanded.is_empty(), "{plan:#?}");
    let RelPlan::Project { items, input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let [ProjectItem::Expr(id), ProjectItem::Expr(email), ProjectItem::Star(star)] =
        items.as_slice()
    else {
        panic!("expected two items and the star, got {items:#?}");
    };
    assert_eq!(columns_read(&id.expr), vec![columns[0]]);
    assert_eq!(columns_read(&email.expr), vec![columns[1]]);
    assert_eq!(star.enumerated, vec![input.node_id()], "{plan:#?}");
    assert!(star.complete, "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_statement_that_is_no_bindings_body_has_no_output_schema() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    let (plan, _) = lower_as(
        "DELETE FROM users WHERE id = 1 RETURNING id, email",
        postgres.as_ref(),
    );
    assert!(plan.output_schema().is_empty(), "{plan:#?}");
    assert_eq!(plan.cte_visible_output_schema(), returned_outputs(&plan));
    // A binding over a statement that returns nothing has no slot.
    let (plan, _) = lower_as(
        "WITH w AS (DELETE FROM users WHERE id = 1) SELECT 1",
        postgres.as_ref(),
    );
    let (ctes, _) = with_scope(&plan);
    assert!(ctes[0].slot_columns.is_empty(), "{plan:#?}");
    assert!(ctes[0].output_columns.is_empty(), "{plan:#?}");
}

/// What a star over the one binding of `src` reads: the names of the
/// binding's columns, of the reference's, the reference's column
/// each item before the star reads, and whether the star is every
/// column.
fn star_over_binding(src: &str) -> (Vec<String>, Vec<String>, Vec<Option<usize>>, bool) {
    let (plan, bindings) = lower_as(src, crate::dialect::postgres().as_ref());
    let (ctes, body) = with_scope(&plan);
    let [binding] = ctes else {
        panic!("expected one binding, got {ctes:#?}");
    };
    let (columns, demanded) = projected_reference(body);
    assert!(demanded.is_empty(), "{src}\n{plan:#?}");
    let RelPlan::Project { items, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let Some((ProjectItem::Star(star), listed)) = items.split_last() else {
        panic!("expected the star last, got {items:#?}");
    };
    let reads = listed
        .iter()
        .map(|item| match item {
            ProjectItem::Expr(item) => match columns_read(&item.expr).as_slice() {
                [read] => columns.iter().position(|column| column == read),
                _ => None,
            },
            ProjectItem::Star(_) => None,
        })
        .collect();
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}");
    (
        display_names(&binding.output_columns, &bindings),
        display_names(columns, &bindings),
        reads,
        star.complete,
    )
}

#[test]
fn a_star_over_a_data_modifying_cte_lists_an_item_with_no_alias_in_its_place() {
    let _folding = crate::ir::normalize::default_folding();
    let cases: [(&str, &[&str]); 3] = [
        ("upper(email), id", &["upper(email)", "ID"]),
        ("id, upper(name), email", &["ID", "upper(name)", "EMAIL"]),
        ("id + 1, id + 1", &["id + 1", "id + 1"]),
    ];
    for (list, names) in cases {
        let returned = star_over_binding(&format!(
            "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING {list}) SELECT * FROM w"
        ));
        let (binding, reference, reads, complete) = &returned;
        assert_eq!(binding, names, "{list}");
        assert_eq!(reference, names, "{list}");
        // One item per returned column, at the column's position.
        let positions: Vec<Option<usize>> = (0..names.len()).map(Some).collect();
        assert_eq!(reads, &positions, "{list}");
        assert!(complete, "{list}");
        // A binding over a query that selects the same list reads
        // alike, its names in the case they are written in.
        let selected = star_over_binding(&format!(
            "WITH w AS (SELECT {list} FROM users WHERE id = 1) SELECT * FROM w"
        ));
        let upper = |names: &[String]| -> Vec<String> {
            names.iter().map(|name| name.to_uppercase()).collect()
        };
        assert_eq!(upper(&selected.0), upper(binding), "{list}");
        assert_eq!(upper(&selected.1), upper(reference), "{list}");
        assert_eq!((&selected.2, selected.3), (reads, *complete), "{list}");
    }
}

/// The `RETURNING` list of the statement the one binding of `plan`
/// holds.
fn returned_list(plan: &RelPlan) -> (&CteBinding, &[ReturningItem]) {
    let (ctes, _) = with_scope(plan);
    let [binding] = ctes else {
        panic!("expected one binding, got {ctes:#?}");
    };
    let CteBody::NonRecursive(body) = &binding.body else {
        panic!("expected a non-recursive body, got {plan:#?}");
    };
    let (RelPlan::Insert { returning, .. }
    | RelPlan::Update { returning, .. }
    | RelPlan::Delete { returning, .. }) = body.as_ref()
    else {
        panic!("expected an INSERT, an UPDATE or a DELETE, got {body:#?}");
    };
    let Some(returning) = returning else {
        panic!("expected a RETURNING list, got {body:#?}");
    };
    (binding, &returning.items)
}

/// The body of the one binding of `plan`.
fn body_of_the_binding(plan: &RelPlan) -> &RelPlan {
    let (ctes, _) = with_scope(plan);
    let [CteBinding {
        body: CteBody::NonRecursive(body),
        ..
    }] = ctes
    else {
        panic!("expected one non-recursive binding, got {ctes:#?}");
    };
    body
}

/// The column each item before the one star of `items` reads and
/// the item's own, and the star.
fn items_of_the_star(items: &[ReturningItem]) -> (Vec<(ColumnId, ColumnId)>, &ReturnedStar) {
    let Some((ReturningItem::Star(star), listed)) = items.split_last() else {
        panic!("expected the star last, got {items:#?}");
    };
    let listed = listed
        .iter()
        .map(|item| match item {
            ReturningItem::Expr {
                expr: ScalarExpr::Column { column, .. },
                alias: None,
                output: Some(output),
            } => (*column, *output),
            ReturningItem::Expr { .. } | ReturningItem::Star(_) => {
                panic!("expected a bare column item, got {item:#?}")
            }
        })
        .collect();
    (listed, star)
}

#[test]
fn a_name_demanded_through_a_returned_star_is_an_item_before_it() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    let (plan, bindings) = lower_as(
        "WITH w AS (UPDATE users SET name = email RETURNING *) \
             SELECT name, id, name FROM w WHERE id > 0",
        postgres.as_ref(),
    );
    let (binding, items) = returned_list(&plan);
    // One item per name, in the order demanded, at positions the
    // plan does not know.
    let (listed, star) = items_of_the_star(items);
    let [(name_read, name), (id_read, id)] = listed[..] else {
        panic!("expected two items, got {items:#?}");
    };
    assert_eq!(star.range, ReturnedStarRange::Statement, "{plan:#?}");
    assert!(!star.complete, "{plan:#?}");
    assert_eq!(star.unplaced, 2, "{plan:#?}");
    assert_eq!(display_names(&[name, id], &bindings), vec!["NAME", "ID"]);
    // Each demand slot is paired with its item.
    assert_eq!(
        binding.slot_columns,
        vec![SlotColumn::Column(name), SlotColumn::Column(id)],
        "{plan:#?}"
    );
    let RelPlan::Update {
        assignments,
        target_node,
        target_read_columns,
        ..
    } = body_of_the_binding(&plan)
    else {
        panic!("expected an UPDATE, got {plan:#?}");
    };
    // `name` is what the statement wrote; `id` is the target's, read
    // of it.
    assert_eq!(name_read, written_by(assignments)[0], "{plan:#?}");
    assert_eq!(table_node_of(id_read, &bindings), *target_node, "{plan:#?}");
    assert!(target_read_columns.contains(&id_read), "{plan:#?}");
    assert!(!target_read_columns.contains(&name_read), "{plan:#?}");
    // The body places no column and may hold more.
    let positions = body_of_the_binding(&plan).positional_columns();
    assert_eq!(
        (positions.known.len(), positions.rest.is_open()),
        (0, true),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

/// What `demanded` reads through the list `returning` of `statement`
/// (`{returning}` in `statement`), by [`returned_reads_of`]'s kinds.
fn demanded_through(statement: &str, returning: &str, demanded: &str) -> (Returned, RelPlan) {
    let (kind, plan) = demanded_through_stars(statement, returning, demanded);
    let kind = kind.unwrap_or_else(|| panic!("expected one item, got {plan:#?}"));
    (kind, plan)
}

/// [`demanded_through`] over a list of any number of stars; `None`
/// where the name is paired with no column and no item is made.
fn demanded_through_stars(
    statement: &str,
    returning: &str,
    demanded: &str,
) -> (Option<Returned>, RelPlan) {
    let src = format!(
        "WITH w AS ({}) SELECT {demanded} FROM w",
        statement.replace("{returning}", returning)
    );
    let (plan, bindings) = lower_as(&src, crate::dialect::postgres().as_ref());
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}\n{plan:#?}");
    let (binding, items) = returned_list(&plan);
    let listed: Vec<(ColumnId, ColumnId)> = items
        .iter()
        .filter_map(|item| match item {
            ReturningItem::Expr {
                expr: ScalarExpr::Column { column, .. },
                alias: None,
                output: Some(output),
            } => Some((*column, *output)),
            ReturningItem::Expr { .. } => {
                panic!("{src}: expected a bare column item, got {item:#?}")
            }
            ReturningItem::Star(_) => None,
        })
        .collect();
    let (read, output) = match listed[..] {
        // The list's star may hold the name: its slot is not known.
        [] => {
            assert_eq!(
                binding.slot_columns,
                vec![SlotColumn::Unknown],
                "{src}\n{plan:#?}"
            );
            return (None, plan);
        }
        [(read, output)] => (read, output),
        [_, _, ..] => panic!("{src}: expected one item, got {items:#?}"),
    };
    assert_eq!(
        binding.slot_columns,
        vec![SlotColumn::Column(output)],
        "{src}\n{plan:#?}"
    );
    let (RelPlan::Insert {
        target_node,
        target_read_columns,
        ..
    }
    | RelPlan::Update {
        target_node,
        target_read_columns,
        ..
    }
    | RelPlan::Delete {
        target_node,
        target_read_columns,
        ..
    }) = body_of_the_binding(&plan)
    else {
        panic!("{src}: expected an INSERT, an UPDATE or a DELETE, got {plan:#?}");
    };
    let kind = match bindings.get(read).map(|binding| &binding.origin) {
        Some(ColumnOrigin::Table {
            table_node, column, ..
        }) if table_node == target_node => {
            assert!(target_read_columns.contains(&read), "{src}\n{plan:#?}");
            Returned::Stored(column.text().to_uppercase())
        }
        Some(ColumnOrigin::Table { .. }) => Returned::Other,
        Some(ColumnOrigin::Unattributed { qualifier, .. }) => {
            Returned::Unattributed(qualifier.clone())
        }
        Some(ColumnOrigin::Computed { .. }) => Returned::Written(read),
        Some(
            ColumnOrigin::SetOp { .. }
            | ColumnOrigin::Merged { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Variable { .. },
        )
        | None => panic!("{src}: unexpected origin of the column the item reads"),
    };
    (Some(kind), plan)
}

#[test]
fn a_name_demanded_through_a_returned_star_reads_what_the_star_names() {
    let _folding = crate::ir::normalize::default_folding();
    const UPDATE: &str = "UPDATE users u SET name = email WHERE id = 1 RETURNING {returning}";
    const DELETE: &str = "DELETE FROM users WHERE id = 1 RETURNING {returning}";
    const FROM: &str =
        "UPDATE users SET name = o.user_id FROM orders o WHERE o.id = 1 RETURNING {returning}";
    let stored = |name: &str| Returned::Stored(name.to_string());
    // A column the statement does not write is the target's, through
    // a bare star, the target's alias or either version of the row.
    for star in ["*", "u.*", "old.*", "new.*"] {
        let (read, plan) = demanded_through(UPDATE, star, "email");
        assert_eq!(read, stored("EMAIL"), "{star}\n{plan:#?}");
    }
    // A written column is what the statement wrote, but in the
    // stored version of the row.
    for star in ["*", "u.*", "new.*"] {
        let (read, plan) = demanded_through(UPDATE, star, "name");
        assert!(
            matches!(read, Returned::Written(_)),
            "{star}: {read:?}\n{plan:#?}"
        );
    }
    let (read, plan) = demanded_through(UPDATE, "old.*", "name");
    assert_eq!(read, stored("NAME"), "{plan:#?}");
    // A deleted row is the stored one, and has no version after.
    for star in ["*", "users.*", "old.*"] {
        let (read, plan) = demanded_through(DELETE, star, "email");
        assert_eq!(read, stored("EMAIL"), "{star}\n{plan:#?}");
    }
    let (read, plan) = demanded_through(DELETE, "new.*", "email");
    let new = Returned::Unattributed(Some("new".to_string()));
    assert_eq!(read, new, "{plan:#?}");
    // Another source's star yields that source's column. Through a
    // bare star over the target and that source, a name the
    // statement writes is what it wrote.
    let (read, plan) = demanded_through(FROM, "o.*", "user_id");
    assert_eq!(read, Returned::Other, "{plan:#?}");
    for star in ["*", "users.*, o.*", "o.*, users.*"] {
        let (read, plan) = demanded_through_stars(FROM, star, "name");
        assert!(
            matches!(read, Some(Returned::Written(_))),
            "{star}: {read:?}\n{plan:#?}"
        );
    }
}

#[test]
fn a_name_no_source_is_known_to_own_is_no_column_of_a_returned_star() {
    let _folding = crate::ir::normalize::default_folding();
    const DELETE: &str =
        "DELETE FROM users u USING orders o WHERE o.id = u.id RETURNING {returning}";
    let postgres = crate::dialect::postgres();
    // With no catalog neither table is known to have the name: it is
    // paired with no column, as through a query's stars over the
    // same sources, which may hold it: not known.
    for stars in ["*", "u.*, o.*", "o.*, u.*"] {
        for name in ["email", "user_id"] {
            let (read, plan) = demanded_through_stars(DELETE, stars, name);
            assert_eq!(read, None, "{stars} / {name}\n{plan:#?}");
            let (_, items) = returned_list(&plan);
            let untouched = items.iter().all(|item| match item {
                ReturningItem::Star(star) => star.unplaced == 0,
                ReturningItem::Expr { .. } => false,
            });
            assert!(untouched, "{stars} / {name}\n{plan:#?}");
            let selected = format!(
                "WITH w AS (SELECT {stars} FROM users u, orders o WHERE o.id = u.id) \
                     SELECT {name} FROM w"
            );
            let (plan, _) = lower_as(&selected, postgres.as_ref());
            let (ctes, _) = with_scope(&plan);
            assert_eq!(
                ctes[0].slot_columns,
                vec![SlotColumn::Unknown],
                "{selected}\n{plan:#?}"
            );
        }
    }
    // A star over one source: the name is that source's.
    let (read, plan) = demanded_through_stars(DELETE, "u.*", "email");
    assert_eq!(
        read,
        Some(Returned::Stored("EMAIL".to_string())),
        "{plan:#?}"
    );
    let (read, plan) = demanded_through_stars(DELETE, "o.*", "email");
    assert_eq!(read, Some(Returned::Other), "{plan:#?}");
}

/// What a column read in a `RETURNING` list is, as the statement's
/// sources hold it.
#[derive(Debug, PartialEq)]
enum HeldRead {
    Target,
    Other,
    Merged,
}

/// What `column`, read in the `RETURNING` list of the DML statement
/// `statement`, is.
fn held_read(statement: &RelPlan, bindings: &BindingTable, column: ColumnId) -> HeldRead {
    let (RelPlan::Update { target_node, .. } | RelPlan::Delete { target_node, .. }) = statement
    else {
        panic!("expected an UPDATE or a DELETE, got {statement:#?}");
    };
    match bindings.get(column).map(|binding| &binding.origin) {
        Some(ColumnOrigin::Table { table_node, .. }) if table_node == target_node => {
            HeldRead::Target
        }
        Some(ColumnOrigin::Table { .. }) => HeldRead::Other,
        Some(ColumnOrigin::Merged { .. }) => HeldRead::Merged,
        Some(
            ColumnOrigin::Unattributed { .. }
            | ColumnOrigin::Computed { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Variable { .. },
        )
        | None => panic!(
            "unexpected origin of the column read: {:?}",
            bindings.get(column)
        ),
    }
}

#[test]
fn a_name_read_through_a_returned_star_is_held_as_a_bare_name_of_the_list_is() {
    let _folding = crate::ir::normalize::default_folding();
    let tables = [CATALOGUED_USERS, CATALOGUED_ORDERS];
    // (statement with `{returning}`, demanded name, what both read)
    let cases = [
        // A name a join of the statement's sources merges.
        (
            "DELETE FROM nowhere u USING elsewhere o JOIN otherplace a USING (email) \
                 WHERE o.id = u.id RETURNING {returning}",
            "email",
            HeldRead::Merged,
        ),
        // A name only the target could have.
        (
            "UPDATE elsewhere e SET name = 'x' FROM analytics.public.orders o \
                 WHERE o.id = e.id RETURNING {returning}",
            "email",
            HeldRead::Target,
        ),
    ];
    for (statement, name, expected) in cases {
        // Read directly in the list.
        let direct = statement.replace("{returning}", name);
        let (plan, _, bindings) = lower_with_catalog_tables(&direct, &tables);
        let (RelPlan::Update {
            returning: Some(returning),
            ..
        }
        | RelPlan::Delete {
            returning: Some(returning),
            ..
        }) = &plan
        else {
            panic!("{direct}: expected a RETURNING list, got {plan:#?}");
        };
        let [ReturningItem::Expr {
            expr: ScalarExpr::Column { column, .. },
            ..
        }] = returning.items.as_slice()
        else {
            panic!("{direct}: expected one column read, got {plan:#?}");
        };
        assert_eq!(held_read(&plan, &bindings, *column), expected, "{direct}");
        // Read through a star of the list.
        let src = format!(
            "WITH w AS ({}) SELECT {name} FROM w",
            statement.replace("{returning}", "*")
        );
        let (plan, _, bindings) = lower_with_catalog_tables(&src, &tables);
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
        // The item made for the name, among those the star lists.
        let (_, items) = returned_list(&plan);
        let read = items.iter().find_map(|item| match item {
            ReturningItem::Expr {
                expr: ScalarExpr::Column { column, .. },
                output: Some(output),
                ..
            } if bindings
                .get(*output)
                .is_some_and(|output| output.display_name.eq_ignore_ascii_case(name)) =>
            {
                Some(*column)
            }
            ReturningItem::Expr { .. } | ReturningItem::Star(_) => None,
        });
        let read = read.unwrap_or_else(|| panic!("{src}: no item reads the name\n{plan:#?}"));
        let statement = body_of_the_binding(&plan);
        assert_eq!(held_read(statement, &bindings, read), expected, "{src}");
    }
}

#[test]
fn a_name_read_through_a_complete_source_star_is_no_position_of_the_list() {
    let _folding = crate::ir::normalize::default_folding();
    // The catalog lists every column of `orders` and none is `name`:
    // the name is read of `orders`, as through a query's `o.*`, by an
    // item that is no column of the star.
    let src = "WITH w AS (UPDATE analytics.public.users u SET name = 'x' \
                   FROM analytics.public.orders o WHERE o.id = u.id \
                   RETURNING o.*, u.email AS e) SELECT name, e FROM w";
    let tables = [CATALOGUED_USERS, CATALOGUED_ORDERS];
    let (plan, _, bindings) = lower_with_catalog_tables(src, &tables);
    let (binding, items) = returned_list(&plan);
    let [ReturningItem::Expr {
        output: Some(id), ..
    }, ReturningItem::Expr {
        output: Some(user_id),
        ..
    }, ReturningItem::Expr {
        expr: ScalarExpr::Column { column: read, .. },
        output: Some(name),
        ..
    }, ReturningItem::Star(star), ReturningItem::Expr {
        output: Some(e), ..
    }] = items
    else {
        panic!("expected two columns, the name, the star and an item, got {items:#?}");
    };
    assert!(star.complete && star.unplaced == 1, "{plan:#?}");
    let RelPlan::Update {
        from: Some(from), ..
    } = body_of_the_binding(&plan)
    else {
        panic!("expected an UPDATE with another source, got {plan:#?}");
    };
    assert_eq!(table_node_of(*read, &bindings), from.node_id(), "{plan:#?}");
    // The item after the star keeps the third position.
    let positions = body_of_the_binding(&plan).positional_columns();
    assert_eq!(
        (positions.known, positions.rest.is_open()),
        (vec![*id, *user_id, *e], false),
        "{plan:#?}"
    );
    assert_eq!(
        binding.slot_columns.last(),
        Some(&SlotColumn::Column(*name)),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

#[test]
fn a_returned_star_of_the_row_yields_no_column_the_target_is_known_to_lack() {
    let _folding = crate::ir::normalize::default_folding();
    const USERS: (&str, &[&str]) = ("USERS", &["ID", "EMAIL", "NAME"]);
    let read_of = |returning: &str| {
        let src = format!(
            "WITH w AS (UPDATE analytics.public.users SET name = 'x' FROM orders o \
                 WHERE o.id = 1 RETURNING {returning}) SELECT user_id FROM w"
        );
        let (plan, _, bindings) = lower_with_catalog_tables(&src, &[USERS]);
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}\n{plan:#?}");
        let (binding, items) = returned_list(&plan);
        let RelPlan::Update {
            from: Some(from),
            target_read_columns,
            ..
        } = body_of_the_binding(&plan)
        else {
            panic!("{src}: expected an UPDATE with other sources, got {plan:#?}");
        };
        let Some(SlotColumn::Column(slot)) = binding.slot_columns.last().copied() else {
            panic!("{src}: expected a paired slot, got {binding:#?}");
        };
        let read = items.iter().find_map(|item| match item {
            ReturningItem::Expr {
                expr: ScalarExpr::Column { column, .. },
                output,
                ..
            } if *output == Some(slot) => Some(*column),
            ReturningItem::Expr { .. } | ReturningItem::Star(_) => None,
        });
        let read = read.unwrap_or_else(|| panic!("{src}: no item for the slot\n{plan:#?}"));
        assert!(!target_read_columns.contains(&read), "{src}\n{plan:#?}");
        (table_node_of(read, &bindings), from.node_id())
    };
    // The catalog lists the target's columns and `user_id` is none of
    // them: it is the other source's, through its own star and
    // through a bare one.
    for returning in ["users.*, o.*", "new.*, o.*", "*"] {
        let (read_of_node, orders) = read_of(returning);
        assert_eq!(read_of_node, orders, "{returning}");
    }
}

#[test]
fn a_name_demanded_through_a_returned_star_of_an_insert_reads_the_proposed_row() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    // An updating conflict action: the name is the merge of what the
    // inserted row and the updated one hold, listed on the node.
    let (plan, bindings) = lower_as(
        "WITH w AS (INSERT INTO users (id, name) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING *) \
             SELECT name FROM w",
        postgres.as_ref(),
    );
    let (_, items) = returned_list(&plan);
    let (listed, _) = items_of_the_star(items);
    let [(read, _)] = listed[..] else {
        panic!("expected one item, got {items:#?}");
    };
    let RelPlan::Insert {
        target_columns,
        on_conflict: Some(conflict),
        returned_merges,
        ..
    } = body_of_the_binding(&plan)
    else {
        panic!("expected an upsert, got {plan:#?}");
    };
    let ConflictAction::DoUpdate { assignments, .. } = &conflict.action else {
        panic!("expected DO UPDATE, got {conflict:#?}");
    };
    let [merge] = returned_merges.as_slice() else {
        panic!("expected one merge, got {returned_merges:#?}");
    };
    assert_eq!(merge.column, read, "{plan:#?}");
    assert_eq!(
        merge.alternatives,
        vec![target_columns[1], written_by(assignments)[0]],
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
    // No column list: the name is the unplaced column of the name,
    // listed on the node.
    let (plan, bindings) = lower_as(
        "WITH w AS (INSERT INTO users SELECT id, user_id FROM orders RETURNING *) \
             SELECT name FROM w",
        postgres.as_ref(),
    );
    let (_, items) = returned_list(&plan);
    let (listed, _) = items_of_the_star(items);
    let [(read, _)] = listed[..] else {
        panic!("expected one item, got {items:#?}");
    };
    let RelPlan::Insert {
        unplaced_columns, ..
    } = body_of_the_binding(&plan)
    else {
        panic!("expected an INSERT, got {plan:#?}");
    };
    assert_eq!(unplaced_columns, &vec![read], "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

const CATALOGUED_USERS: (&str, &[&str]) = ("USERS", &["ID", "EMAIL", "NAME"]);
const CATALOGUED_ORDERS: (&str, &[&str]) = ("ORDERS", &["ID", "USER_ID"]);

/// The names of the columns `columns` are, where each is a column of
/// the table at `node`.
fn columns_of_table(
    columns: &[ColumnId],
    node: crate::ast::NodeId,
    bindings: &BindingTable,
) -> Vec<String> {
    columns
        .iter()
        .map(|column| match bindings.get(*column).map(|b| &b.origin) {
            Some(ColumnOrigin::Table {
                table_node, column, ..
            }) if *table_node == node => column.text().to_uppercase(),
            other => panic!("expected a column of the table, got {other:?}"),
        })
        .collect()
}

#[test]
fn a_returned_star_lists_the_columns_the_catalog_declares_for_the_target() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "WITH w AS (UPDATE analytics.public.users SET name = email WHERE id = 1 \
                   RETURNING *) SELECT * FROM w";
    let (plan, _, bindings) = lower_with_catalog_tables(src, &[CATALOGUED_USERS]);
    let (binding, items) = returned_list(&plan);
    let (listed, star) = items_of_the_star(items);
    // Every column, in the catalog's order, at known positions.
    assert_eq!(star.range, ReturnedStarRange::Statement, "{plan:#?}");
    assert!(star.complete && star.unplaced == 0, "{plan:#?}");
    let outputs: Vec<ColumnId> = listed.iter().map(|(_, output)| *output).collect();
    assert_eq!(
        display_names(&outputs, &bindings),
        vec!["ID", "EMAIL", "NAME"]
    );
    let RelPlan::Update {
        assignments,
        target_node,
        target_read_columns,
        ..
    } = body_of_the_binding(&plan)
    else {
        panic!("expected an UPDATE, got {plan:#?}");
    };
    // Each reads what its name listed would: the stored column, read
    // of the target, and what the statement wrote under `name`.
    let [(id, _), (email, _), (name, _)] = listed[..] else {
        panic!("expected three items, got {items:#?}");
    };
    assert_eq!(
        columns_of_table(&[id, email], *target_node, &bindings),
        vec!["ID", "EMAIL"]
    );
    assert!(
        target_read_columns.contains(&id) && target_read_columns.contains(&email),
        "{plan:#?}"
    );
    assert_eq!(name, written_by(assignments)[0], "{plan:#?}");
    // The binding has one slot per column and its body is closed: a
    // star over the reference lists every column.
    let slots: Vec<SlotColumn> = outputs.iter().copied().map(SlotColumn::Column).collect();
    assert_eq!(binding.slot_columns, slots, "{plan:#?}");
    let positions = body_of_the_binding(&plan).positional_columns();
    assert_eq!(
        (positions.known, positions.rest.is_open()),
        (outputs, false)
    );
    let (_, body) = with_scope(&plan);
    let (columns, demanded) = projected_reference(body);
    assert_eq!(
        display_names(columns, &bindings),
        vec!["ID", "EMAIL", "NAME"]
    );
    assert!(demanded.is_empty(), "{plan:#?}");
    let RelPlan::Project { items, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    assert!(
        matches!(items.as_slice(), [.., ProjectItem::Star(over)] if over.complete),
        "{plan:#?}"
    );
    assert_eq!(items.len(), 4, "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

#[test]
fn a_returned_star_of_a_row_version_lists_that_version() {
    let _folding = crate::ir::normalize::default_folding();
    let returned = |star: &str| {
        let src =
            format!("UPDATE analytics.public.users SET name = email WHERE id = 1 RETURNING {star}");
        let (plan, _, bindings) = lower_with_catalog_tables(&src, &[CATALOGUED_USERS]);
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}\n{plan:#?}");
        let RelPlan::Update {
            assignments,
            target_node,
            returning: Some(returning),
            ..
        } = &plan
        else {
            panic!("{src}: expected an UPDATE with a RETURNING list, got {plan:#?}");
        };
        let (listed, star) = items_of_the_star(&returning.items);
        assert!(star.complete, "{src}\n{plan:#?}");
        let [(_, _), (_, _), (name, _)] = listed[..] else {
            panic!("{src}: expected three items, got {returning:#?}");
        };
        let stored = matches!(
            bindings.get(name).map(|binding| &binding.origin),
            Some(ColumnOrigin::Table { table_node, .. }) if table_node == target_node
        );
        (star.range, stored, name == written_by(assignments)[0])
    };
    // `name` is what the statement wrote, but in the stored version.
    assert_eq!(returned("*"), (ReturnedStarRange::Statement, false, true));
    assert_eq!(returned("users.*"), (ReturnedStarRange::Row, false, true));
    assert_eq!(returned("new.*"), (ReturnedStarRange::Written, false, true));
    assert_eq!(returned("old.*"), (ReturnedStarRange::Stored, true, false));
}

/// The names of the items made for the one star of the list
/// `returning` of an `UPDATE` of `users` that also reads `orders o`,
/// with what the star says of them, and the same of the star of a
/// query that selects `returning` over the two tables; the catalog
/// holds `tables`.
fn returned_and_selected_star(
    returning: &str,
    tables: &[(&str, &[&str])],
) -> [(Vec<String>, bool, usize); 2] {
    let src = format!(
        "UPDATE analytics.public.users SET name = 'x' FROM analytics.public.orders o \
             WHERE o.id = users.id RETURNING {returning}"
    );
    let (plan, _, bindings) = lower_with_catalog_tables(&src, tables);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}\n{plan:#?}");
    let RelPlan::Update {
        returning: Some(list),
        ..
    } = &plan
    else {
        panic!("{src}: expected an UPDATE with a RETURNING list, got {plan:#?}");
    };
    let Some((ReturningItem::Star(star), listed)) = list.items.split_last() else {
        panic!("{src}: expected the star last, got {list:#?}");
    };
    let outputs: Vec<ColumnId> = listed
        .iter()
        .filter_map(|item| match item {
            ReturningItem::Expr { output, .. } => *output,
            ReturningItem::Star(_) => None,
        })
        .collect();
    let returned = (
        display_names(&outputs, &bindings),
        star.complete,
        star.unplaced,
    );
    let src = format!(
        "SELECT {returning} FROM analytics.public.users, analytics.public.orders o \
             WHERE o.id = users.id"
    );
    let (plan, _, bindings) = lower_with_catalog_tables(&src, tables);
    let RelPlan::Project { items, .. } = &plan else {
        panic!("{src}: expected Project, got {plan:#?}");
    };
    let Some((ProjectItem::Star(star), listed)) = items.split_last() else {
        panic!("{src}: expected the star last, got {items:#?}");
    };
    let outputs: Vec<ColumnId> = listed
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(item) => Some(item.output),
            ProjectItem::Star(_) => None,
        })
        .collect();
    let selected = (
        display_names(&outputs, &bindings),
        star.complete,
        star.unplaced,
    );
    [returned, selected]
}

#[test]
fn a_returned_star_lists_the_catalogs_columns_of_every_source_it_ranges_over() {
    let _folding = crate::ir::normalize::default_folding();
    let names = |names: &[&str]| -> Vec<String> { names.iter().map(|n| n.to_string()).collect() };
    // The row's columns, then the other source's, at known positions:
    // what a query's star over the same sources lists.
    let both = [CATALOGUED_USERS, CATALOGUED_ORDERS];
    let every = names(&["ID", "EMAIL", "NAME", "ID", "USER_ID"]);
    let [returned, selected] = returned_and_selected_star("*", &both);
    assert_eq!(returned, (every, true, 0));
    assert_eq!(returned, selected);
    let [returned, selected] = returned_and_selected_star("users.*", &both);
    assert_eq!(returned, (names(&["ID", "EMAIL", "NAME"]), true, 0));
    assert_eq!(returned, selected);
    let [returned, selected] = returned_and_selected_star("o.*", &both);
    assert_eq!(returned, (names(&["ID", "USER_ID"]), true, 0));
    assert_eq!(returned, selected);
    // The target unknown to the catalog lists nothing: the source's
    // columns follow columns the plan does not know.
    let orders = [CATALOGUED_ORDERS];
    let [returned, selected] = returned_and_selected_star("*", &orders);
    assert_eq!(returned, (names(&["ID", "USER_ID"]), false, 2));
    assert_eq!(returned, selected);
    // The source's columns are read of the source.
    let src = "UPDATE analytics.public.users SET name = 'x' FROM analytics.public.orders o \
                   WHERE o.id = users.id RETURNING *";
    let (plan, _, bindings) = lower_with_catalog_tables(src, &both);
    let RelPlan::Update {
        from: Some(from),
        returning: Some(list),
        ..
    } = &plan
    else {
        panic!("expected an UPDATE with another source, got {plan:#?}");
    };
    let (listed, _) = items_of_the_star(&list.items);
    let [.., (id, _), (user_id, _)] = listed[..] else {
        panic!("expected five items, got {list:#?}");
    };
    assert_eq!(
        columns_of_table(&[id, user_id], from.node_id(), &bindings),
        vec!["ID", "USER_ID"]
    );
}

#[test]
fn a_returned_star_of_an_expression_lists_no_column_of_a_source() {
    let _folding = crate::ir::normalize::default_folding();
    // `(d).*` unpacks the value of `d`: it ranges over no source the
    // statement reads, as `(d).*` in a select list does, though `d`
    // lists its columns.
    let src = "UPDATE analytics.public.users SET name = 'x' \
                   FROM (SELECT id, user_id FROM analytics.public.orders) d \
                   WHERE d.user_id = users.id RETURNING (d).*";
    let both = [CATALOGUED_USERS, CATALOGUED_ORDERS];
    let (plan, _, bindings) = lower_with_catalog_tables(src, &both);
    let RelPlan::Update {
        returning: Some(list),
        ..
    } = &plan
    else {
        panic!("expected an UPDATE with a RETURNING list, got {plan:#?}");
    };
    let (listed, star) = items_of_the_star(&list.items);
    assert!(listed.is_empty(), "{list:#?}");
    assert_eq!(star.range, ReturnedStarRange::Unresolved);
    assert!(!star.complete);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

/// The items of the one star of `DELETE FROM users … RETURNING
/// {returning}`, the star last: each one's name and the name of the
/// column it reads (`-` for an item with no column of its own), and
/// the star. The catalog holds `users` where `catalogued`.
fn modified_star(returning: &str, catalogued: bool) -> (Vec<(String, String)>, ReturnedStar) {
    let src = format!("DELETE FROM analytics.public.users WHERE id = 1 RETURNING {returning}");
    let tables: &[(&str, &[&str])] = match catalogued {
        true => &[CATALOGUED_USERS],
        false => &[],
    };
    let (plan, _, bindings) = lower_with_catalog_tables(&src, tables);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}\n{plan:#?}");
    let RelPlan::Delete {
        returning: Some(list),
        ..
    } = &plan
    else {
        panic!("{src}: expected a DELETE with a RETURNING list, got {plan:#?}");
    };
    let Some((ReturningItem::Star(star), listed)) = list.items.split_last() else {
        panic!("{src}: expected the star last, got {list:#?}");
    };
    let name = |column: ColumnId| display_names(&[column], &bindings).remove(0);
    let listed = listed
        .iter()
        .map(|item| match item {
            ReturningItem::Expr {
                expr: ScalarExpr::Column { column, .. },
                output,
                ..
            } => (output.map_or("-".to_string(), name), name(*column)),
            ReturningItem::Expr { .. } | ReturningItem::Star(_) => {
                panic!("{src}: expected a column read, got {item:#?}")
            }
        })
        .collect();
    (listed, star.clone())
}

#[test]
fn a_returned_star_yields_its_columns_under_its_modifiers() {
    let _folding = crate::ir::normalize::default_folding();
    let pairs = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(item, read)| (item.to_string(), read.to_string()))
            .collect()
    };
    // With the catalog: a column left out, one renamed, one replaced
    // by another column's value, each at its place.
    for star in ["* EXCLUDE (email)", "users.* EXCLUDE (email)"] {
        let (listed, star) = modified_star(star, true);
        assert_eq!(listed, pairs(&[("ID", "ID"), ("NAME", "NAME")]));
        assert!(star.complete && star.unplaced == 0, "{star:#?}");
        assert_eq!(star.exclude.len(), 1, "{star:#?}");
    }
    let (listed, star) = modified_star("* RENAME (email AS e)", true);
    let renamed = pairs(&[("ID", "ID"), ("E", "EMAIL"), ("NAME", "NAME")]);
    assert_eq!(listed, renamed);
    assert!(star.complete && star.rename.len() == 1, "{star:#?}");
    let (listed, star) = modified_star("* REPLACE (name AS email)", true);
    let replaced = pairs(&[("ID", "ID"), ("EMAIL", "NAME"), ("NAME", "NAME")]);
    assert_eq!(listed, replaced);
    assert!(star.complete && star.unplaced == 0, "{star:#?}");
    assert_eq!(
        star.replaced,
        vec![IdentKey::new_as("email", crate::dialect::NameKind::Column)],
        "{star:#?}"
    );
    // A replacement of a name the star does not list is read and is
    // no column: the star's own keep their positions.
    let (listed, star) = modified_star("* REPLACE (name AS nosuch)", true);
    let unlisted = pairs(&[
        ("ID", "ID"),
        ("EMAIL", "EMAIL"),
        ("NAME", "NAME"),
        ("-", "NAME"),
    ]);
    assert_eq!(listed, unlisted);
    assert!(star.complete && star.unplaced == 1, "{star:#?}");
    // With no catalog the star lists nothing: a renamed and a
    // replaced column are the items the modifiers name.
    let (listed, star) = modified_star("* EXCLUDE (email)", false);
    assert!(listed.is_empty() && !star.complete, "{listed:?} {star:#?}");
    let (listed, star) = modified_star("* RENAME (email AS e)", false);
    assert_eq!(listed, pairs(&[("E", "EMAIL")]));
    assert!(!star.complete && star.unplaced == 1, "{star:#?}");
    let (listed, star) = modified_star("* REPLACE (name AS email)", false);
    assert_eq!(listed, pairs(&[("EMAIL", "NAME")]));
    assert!(!star.complete && star.unplaced == 1, "{star:#?}");
}

#[test]
fn a_name_a_returned_stars_modifier_hides_is_no_column_of_it() {
    let _folding = crate::ir::normalize::default_folding();
    const DELETE: &str = "DELETE FROM users WHERE id = 1 RETURNING {returning}";
    let stored = |name: &str| Some(Returned::Stored(name.to_string()));
    // With no catalog a name is asked of the star: one it leaves
    // out, renames away or replaces is not the target's column.
    let (read, plan) = demanded_through_stars(DELETE, "* EXCLUDE (email)", "email");
    assert_eq!(read, None, "{plan:#?}");
    let (read, plan) = demanded_through_stars(DELETE, "* EXCLUDE (email)", "name");
    assert_eq!(read, stored("NAME"), "{plan:#?}");
    let (read, plan) = demanded_through_stars(DELETE, "old.* EXCLUDE (email)", "email");
    assert_eq!(read, None, "{plan:#?}");
}

#[test]
fn a_returned_star_of_an_upsert_lists_what_each_name_listed_reads() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _, bindings) = lower_with_catalog_tables(
        "INSERT INTO analytics.public.users (id, name) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING *",
        &[CATALOGUED_USERS],
    );
    let RelPlan::Insert {
        target_node,
        target_read_columns,
        returning: Some(returning),
        returned_merges,
        ..
    } = &plan
    else {
        panic!("expected an upsert with a RETURNING list, got {plan:#?}");
    };
    let (listed, star) = items_of_the_star(&returning.items);
    assert!(star.complete, "{plan:#?}");
    let [(id, _), (email, _), (name, _)] = listed[..] else {
        panic!("expected three items, got {returning:#?}");
    };
    // `id` and `name` are merges of what the two rows hold; `email`
    // is the stored column either way.
    let merged: Vec<ColumnId> = returned_merges.iter().map(|merge| merge.column).collect();
    assert_eq!(merged, vec![id, name], "{plan:#?}");
    assert_eq!(
        columns_of_table(&[email], *target_node, &bindings),
        vec!["EMAIL"]
    );
    // What the statement reads of its target are columns it has.
    let mut read = columns_of_table(target_read_columns, *target_node, &bindings);
    read.sort();
    assert_eq!(read, vec!["EMAIL", "ID"], "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

#[test]
fn a_declared_name_past_a_returned_star_is_paired_by_position() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _, bindings) = lower_with_catalog_tables(
        "WITH w(a, b) AS (DELETE FROM analytics.public.users WHERE id = 1 \
             RETURNING *, upper(email) AS u) SELECT a, b FROM w",
        &[CATALOGUED_USERS],
    );
    let (binding, items) = returned_list(&plan);
    let outputs: Vec<ColumnId> = items
        .iter()
        .filter_map(|item| match item {
            ReturningItem::Expr { output, .. } => *output,
            ReturningItem::Star(_) => None,
        })
        .collect();
    assert_eq!(
        display_names(&outputs, &bindings),
        vec!["ID", "EMAIL", "NAME", "U"]
    );
    // The declared names take the star's first two columns.
    assert_eq!(
        display_names(&binding.output_columns, &bindings),
        vec!["A", "B", "NAME", "U"]
    );
    let slots: Vec<SlotColumn> = outputs.iter().copied().map(SlotColumn::Column).collect();
    assert_eq!(binding.slot_columns, slots, "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}\n{plan:#?}");
}

#[test]
fn a_returned_star_beside_an_item_leaves_its_binding_open() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    for (star, range) in [
        ("*", ReturnedStarRange::Statement),
        ("users.*", ReturnedStarRange::Row),
    ] {
        let src = format!(
            "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING {star}, upper(email) AS u) \
                 SELECT * FROM w"
        );
        let (plan, bindings) = lower_as(&src, postgres.as_ref());
        let (binding, items) = returned_list(&plan);
        let [ReturningItem::Star(listed), ReturningItem::Expr {
            output: Some(u), ..
        }] = items
        else {
            panic!("expected the star and one item, got {items:#?}");
        };
        assert_eq!(listed.range, range, "{src}");
        assert!(!listed.complete && listed.unplaced == 0, "{src}\n{plan:#?}");
        // The star has no slot: the binding's one column is the item's.
        assert_eq!(
            binding.slot_columns,
            vec![SlotColumn::Column(*u)],
            "{src}\n{plan:#?}"
        );
        assert_eq!(
            display_names(&binding.output_columns, &bindings),
            vec!["U"],
            "{src}"
        );
        // A star over the reference lists the column the body names
        // and does not say it is every column.
        let (_, reference, reads, complete) = star_over_binding(&src);
        assert_eq!(reference, vec!["U"], "{src}");
        assert_eq!(reads, vec![Some(0)], "{src}");
        assert!(!complete, "{src}\n{plan:#?}");
        // As over a query that selects a star beside an item.
        let selected = star_over_binding(&format!(
            "WITH w AS (SELECT {star}, upper(email) AS u FROM users WHERE id = 1) \
                 SELECT * FROM w"
        ));
        assert_eq!(star_over_binding(&src), selected, "{src}");
    }
}

/// The column the one item of the `Project` `body` reads, and the
/// columns of the reference under it.
fn one_read_of_the_reference(body: &RelPlan) -> (ColumnId, &[ColumnId]) {
    let (columns, _) = projected_reference(body);
    let RelPlan::Project { items, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let [ProjectItem::Expr(item)] = items.as_slice() else {
        panic!("expected one item, got {items:#?}");
    };
    let [read] = columns_read(&item.expr)[..] else {
        panic!("expected one column read, got {item:#?}");
    };
    (read, columns)
}

#[test]
fn a_position_read_through_a_data_modifying_cte_is_the_item_at_that_position() {
    let _folding = crate::ir::normalize::default_folding();
    let snowflake = crate::dialect::snowflake();
    let (plan, bindings) = lower_as(
        "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING id, email) SELECT $2 FROM w",
        snowflake.as_ref(),
    );
    let (_, body) = with_scope(&plan);
    let (read, columns) = one_read_of_the_reference(body);
    assert_eq!(display_names(columns, &bindings), vec!["ID", "EMAIL"]);
    assert_eq!(read, columns[1], "{plan:#?}");
    // A list that holds a star fixes no position: the first column
    // is not the one item the list names.
    let (plan, _) = lower_as(
        "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING *, id) SELECT $1 FROM w",
        snowflake.as_ref(),
    );
    let (_, body) = with_scope(&plan);
    let (read, columns) = one_read_of_the_reference(body);
    assert_eq!(columns.len(), 1, "{plan:#?}");
    assert!(!columns.contains(&read), "{plan:#?}");
}

#[test]
fn of_two_returned_items_of_one_name_a_reference_reads_the_first() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = crate::dialect::postgres();
    for list in ["email AS id, id", "id, email AS id"] {
        let src =
            format!("WITH w AS (DELETE FROM users WHERE id = 1 RETURNING {list}) SELECT id FROM w");
        let (plan, bindings) = lower_as(&src, postgres.as_ref());
        let (binding, returned, body) = writing_binding(&plan);
        assert_eq!(
            binding.slot_columns,
            vec![
                SlotColumn::Column(returned[0]),
                SlotColumn::Column(returned[1])
            ],
            "{src}\n{plan:#?}"
        );
        let (read, columns) = one_read_of_the_reference(body);
        assert_eq!(read, columns[0], "{src}\n{plan:#?}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
        // A star lists both, in the list's order.
        let (names, _, reads, complete) = star_over_binding(&format!(
            "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING {list}) SELECT * FROM w"
        ));
        assert_eq!(names, vec!["ID", "ID"], "{list}");
        assert_eq!(reads, vec![Some(0), Some(1)], "{list}");
        assert!(complete, "{list}");
    }
}

#[test]
fn a_plan_nested_in_a_query_reads_what_a_data_modifying_cte_returns() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_as(
        "WITH w AS (DELETE FROM users WHERE id = 1 RETURNING id, email) \
             SELECT o.id FROM orders o WHERE o.user_id IN (SELECT email FROM w)",
        crate::dialect::postgres().as_ref(),
    );
    let (binding, returned, _) = writing_binding(&plan);
    assert_eq!(
        binding.slot_columns,
        vec![
            SlotColumn::Column(returned[0]),
            SlotColumn::Column(returned[1])
        ],
        "{plan:#?}"
    );
    // The nested plan's reference lists both columns and its item
    // reads the second; nothing is demanded.
    struct Nested<'p>(Vec<&'p RelPlan>);
    impl<'p> RelPlanVisitor<'p> for Nested<'p> {
        fn visit_subquery(&mut self, plan: &'p RelPlan, _: &'p [ColumnId]) {
            self.0.push(plan);
            self.visit_rel_plan(plan);
        }
    }
    let mut nested = Nested(Vec::new());
    nested.visit_rel_plan(&plan);
    let [subquery] = nested.0.as_slice() else {
        panic!("expected one nested plan, got {plan:#?}");
    };
    let (_, demanded) = projected_reference(subquery);
    assert!(demanded.is_empty(), "{plan:#?}");
    let (read, columns) = one_read_of_the_reference(subquery);
    assert_eq!(display_names(columns, &bindings), vec!["ID", "EMAIL"]);
    assert_eq!(read, columns[1], "{plan:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

/// What a column a `RETURNING` item reads is.
#[derive(Debug, PartialEq)]
enum Returned {
    /// The target's stored column of this name, among the columns
    /// the statement reads of its target.
    Stored(String),
    /// A column the statement itself defines: one it writes, or a
    /// merge of what its two writes leave.
    Written(ColumnId),
    /// A column of no source, written under this qualifier.
    Unattributed(Option<String>),
    /// A column of another table.
    Other,
}

/// What each item of the `RETURNING` list of the statement `src`
/// reads, in order, with the statement's plan.
fn returned_reads_of(src: &str) -> (Vec<Returned>, RelPlan) {
    let (plan, bindings) = lower_as(src, crate::dialect::postgres().as_ref());
    let (RelPlan::Insert {
        node_id,
        target_node,
        target_read_columns,
        returning: Some(returning),
        ..
    }
    | RelPlan::Update {
        node_id,
        target_node,
        target_read_columns,
        returning: Some(returning),
        ..
    }
    | RelPlan::Delete {
        node_id,
        target_node,
        target_read_columns,
        returning: Some(returning),
        ..
    }
    | RelPlan::Merge {
        node_id,
        target_node,
        target_read_columns,
        returning: Some(returning),
        ..
    }) = &plan
    else {
        panic!("expected a statement with a RETURNING list, got {plan:#?}");
    };
    let reads = returning
        .items
        .iter()
        .map(|item| {
            let ReturningItem::Expr { expr, .. } = item else {
                panic!("expected an expression item, got {item:#?}");
            };
            let [column] = columns_read(expr)[..] else {
                panic!("expected one column read, got {expr:#?}");
            };
            match bindings.get(column).map(|binding| &binding.origin) {
                Some(ColumnOrigin::Table {
                    table_node,
                    column: read_as,
                    ..
                }) if table_node == target_node && target_read_columns.contains(&column) => {
                    Returned::Stored(read_as.text().to_uppercase())
                }
                Some(ColumnOrigin::Computed { producing_node, .. })
                    if producing_node == node_id =>
                {
                    Returned::Written(column)
                }
                Some(ColumnOrigin::Unattributed { qualifier, .. }) => {
                    Returned::Unattributed(qualifier.clone())
                }
                Some(_) | None => Returned::Other,
            }
        })
        .collect();
    (reads, plan)
}

#[test]
fn a_merge_usings_alias_list_renames_the_subquerys_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _) = lower_as(
        "MERGE INTO archive USING (SELECT email, id FROM users) s (p, q) ON archive.id = s.q \
             WHEN MATCHED THEN UPDATE SET email = s.p",
        crate::dialect::postgres().as_ref(),
    );
    let RelPlan::Merge {
        source, branches, ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    let RelPlan::DerivedTable {
        columns,
        alias_columns,
        ..
    } = source.as_ref()
    else {
        panic!("expected the derived table, got {plan:#?}");
    };
    let names: Vec<String> = alias_columns
        .iter()
        .map(|name| name.as_str().to_ascii_lowercase())
        .collect();
    assert_eq!(names, ["p", "q"], "{plan:#?}");
    let MergeAction::Update { assignments } = &branches[0].action else {
        panic!("expected an update, got {plan:#?}");
    };
    let AssignedValue::Row(values) = &assignments[0].value else {
        panic!("expected a value, got {plan:#?}");
    };
    assert_eq!(columns_read(&values[0]), [columns[0]], "{plan:#?}");
}

#[test]
fn a_conflict_update_row_assignment_writes_each_column_from_its_position() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _) = lower_as(
        "INSERT INTO users (id, name) VALUES (1, 'x') ON CONFLICT (id) \
             DO UPDATE SET (name, email) = (SELECT name, email FROM staging LIMIT 1), id = 2",
        crate::dialect::postgres().as_ref(),
    );
    let RelPlan::Insert {
        on_conflict: Some(on_conflict),
        ..
    } = &plan
    else {
        panic!("expected Insert with ON CONFLICT, got {plan:#?}");
    };
    let ConflictAction::DoUpdate { assignments, .. } = &on_conflict.action else {
        panic!("expected DO UPDATE, got {on_conflict:#?}");
    };
    let [row, single] = assignments.as_slice() else {
        panic!("expected two assignments, got {assignments:#?}");
    };
    assert_eq!(row.columns.len(), 2, "{assignments:#?}");
    assert!(
        matches!(row.value, AssignedValue::Query { .. }),
        "{assignments:#?}"
    );
    assert_eq!(single.columns.len(), 1, "{assignments:#?}");
    assert!(
        matches!(&single.value, AssignedValue::Row(values) if values.len() == 1),
        "{assignments:#?}"
    );
}

#[test]
fn a_merge_returns_what_the_branch_that_ran_leaves() {
    let _folding = crate::ir::normalize::default_folding();
    // Both branches write the name: one of their two columns.
    let (reads, plan) = returned_reads_of(
        "MERGE INTO users u USING staging s ON u.id = s.id \
             WHEN MATCHED THEN UPDATE SET name = s.name \
             WHEN NOT MATCHED THEN INSERT (id, name) VALUES (s.id, s.email) \
             RETURNING name, new.name, old.name, s.email",
    );
    let RelPlan::Merge {
        returned_merges,
        branches,
        ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    let [bare, new, before, source] = &reads[..] else {
        panic!("expected four items, got {plan:#?}");
    };
    let Returned::Written(merged) = bare else {
        panic!("expected the merged column, got {bare:?}\n{plan:#?}");
    };
    let [merge] = returned_merges.as_slice() else {
        panic!("expected one merge, got {plan:#?}");
    };
    assert_eq!(merge.column, *merged, "{plan:#?}");
    assert_eq!(new, bare, "{plan:#?}");
    let MergeAction::Update { assignments } = &branches[0].action else {
        panic!("expected an update, got {plan:#?}");
    };
    let MergeAction::Insert { target_columns, .. } = &branches[1].action else {
        panic!("expected an insert, got {plan:#?}");
    };
    assert_eq!(
        merge.alternatives,
        [assignments[0].columns[0], target_columns[1]],
        "{plan:#?}"
    );
    assert_eq!(*before, Returned::Stored("NAME".to_string()), "{plan:#?}");
    assert_eq!(*source, Returned::Other, "{plan:#?}");

    // A branch that deletes, or updates other columns, leaves the
    // stored column.
    let src = "MERGE INTO users u USING staging s ON u.id = s.id \
             WHEN MATCHED AND s.gone THEN DELETE \
             WHEN MATCHED THEN UPDATE SET name = s.name \
             RETURNING name";
    let (reads, plan) = returned_reads_of(src);
    let RelPlan::Merge {
        returned_merges,
        branches,
        target_node,
        ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    let MergeAction::Update { assignments } = &branches[1].action else {
        panic!("expected an update, got {plan:#?}");
    };
    let [merge] = returned_merges.as_slice() else {
        panic!("expected one merge, got {plan:#?}");
    };
    assert_eq!(reads, [Returned::Written(merge.column)], "{plan:#?}");
    let [updated, stored] = merge.alternatives[..] else {
        panic!("expected two alternatives, got {plan:#?}");
    };
    assert_eq!(updated, assignments[0].columns[0], "{plan:#?}");
    let (_, bindings) = lower_as(src, crate::dialect::postgres().as_ref());
    assert!(
        matches!(
            bindings.get(stored).map(|binding| &binding.origin),
            Some(ColumnOrigin::Table { table_node, .. }) if table_node == target_node
        ),
        "{plan:#?}"
    );

    // A name one branch writes and no other branch leaves: that
    // branch's column, no merge.
    let (reads, plan) = returned_reads_of(
        "MERGE INTO users u USING staging s ON u.id = s.id \
             WHEN NOT MATCHED THEN INSERT (id, name) VALUES (s.id, s.name) \
             RETURNING name, email",
    );
    let RelPlan::Merge {
        returned_merges, ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    assert!(returned_merges.is_empty(), "{plan:#?}");
    assert!(matches!(reads[0], Returned::Written(_)), "{plan:#?}");
    assert_eq!(reads[1], Returned::Stored("EMAIL".to_string()), "{plan:#?}");

    // A branch that does nothing returns no row: the update's column
    // alone, no stored one.
    let (reads, plan) = returned_reads_of(
        "MERGE INTO users u USING staging s ON u.id = s.id \
             WHEN MATCHED THEN UPDATE SET name = s.name \
             WHEN NOT MATCHED THEN DO NOTHING \
             RETURNING name",
    );
    let RelPlan::Merge {
        returned_merges,
        branches,
        ..
    } = &plan
    else {
        panic!("expected Merge, got {plan:#?}");
    };
    assert!(
        matches!(branches[1].action, MergeAction::DoNothing),
        "{plan:#?}"
    );
    assert!(returned_merges.is_empty(), "{plan:#?}");
    let MergeAction::Update { assignments } = &branches[0].action else {
        panic!("expected an update, got {plan:#?}");
    };
    assert_eq!(
        reads,
        [Returned::Written(assignments[0].columns[0])],
        "{plan:#?}"
    );
}

#[test]
fn old_in_a_returning_list_is_the_targets_stored_column() {
    let _folding = crate::ir::normalize::default_folding();
    let stored = |name: &str| Returned::Stored(name.to_string());
    // Whether or not the statement writes the column.
    let (reads, plan) = returned_reads_of(
        "UPDATE users SET name = email WHERE id = 1 RETURNING old.name, old.email, name",
    );
    let RelPlan::Update { assignments, .. } = &plan else {
        panic!("expected Update, got {plan:#?}");
    };
    let written = Returned::Written(written_by(assignments)[0]);
    assert_eq!(
        reads,
        [stored("NAME"), stored("EMAIL"), written],
        "{plan:#?}"
    );
    let (reads, plan) =
        returned_reads_of("DELETE FROM users WHERE id = 1 RETURNING old.email, email");
    assert_eq!(reads, [stored("EMAIL"), stored("EMAIL")], "{plan:#?}");
    // The row an upsert's update replaced.
    let (reads, plan) = returned_reads_of(
        "INSERT INTO users (id, name) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING old.name, old.email",
    );
    assert_eq!(reads, [stored("NAME"), stored("EMAIL")], "{plan:#?}");
}

#[test]
fn new_in_a_returning_list_reads_what_the_bare_name_reads() {
    let _folding = crate::ir::normalize::default_folding();
    let stored = |name: &str| Returned::Stored(name.to_string());
    for src in [
        "UPDATE users SET name = email WHERE id = 1 RETURNING new.name, name",
        "UPDATE users SET name = 'x' WHERE id = 1 RETURNING new.email, email",
        "INSERT INTO users (id, name) VALUES (1, 'a') RETURNING new.name, name",
        "INSERT INTO users (id, name) VALUES (1, 'a') RETURNING new.email, email",
        "INSERT INTO users SELECT * FROM staging RETURNING new.email, email",
        "INSERT INTO users (id, name) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING new.name, name",
        "INSERT INTO users (id, name) VALUES (1, 'a') \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING new.email, email",
    ] {
        let (reads, plan) = returned_reads_of(src);
        let [qualified, bare] = &reads[..] else {
            panic!("expected two items, got {plan:#?}");
        };
        assert_eq!(qualified, bare, "{src}\n{plan:#?}");
        assert_ne!(*bare, Returned::Other, "{src}\n{plan:#?}");
    }
    // The written column, and the target's where the statement
    // writes none.
    let (reads, plan) =
        returned_reads_of("UPDATE users SET name = 'x' WHERE id = 1 RETURNING new.name");
    assert!(matches!(reads[..], [Returned::Written(_)]), "{plan:#?}");
    let (reads, plan) =
        returned_reads_of("UPDATE users SET name = 'x' WHERE id = 1 RETURNING new.email");
    assert_eq!(reads, [stored("EMAIL")], "{plan:#?}");
}

#[test]
fn a_row_version_a_statement_does_not_have_claims_no_column() {
    let _folding = crate::ir::normalize::default_folding();
    let no_column = |qualifier: &str| Returned::Unattributed(Some(qualifier.to_string()));
    // An inserted row had no version before, with a column list or
    // none, and where a conflict leaves the stored row alone.
    for src in [
        "INSERT INTO users (id, email) VALUES (1, 'a') RETURNING old.email",
        "INSERT INTO users SELECT * FROM staging RETURNING old.email",
        "INSERT INTO users (id, email) VALUES (1, 'a') \
             ON CONFLICT DO NOTHING RETURNING old.email",
    ] {
        let (reads, plan) = returned_reads_of(src);
        assert_eq!(reads, [no_column("old")], "{src}\n{plan:#?}");
    }
    // A deleted row has none after.
    let (reads, plan) = returned_reads_of("DELETE FROM users WHERE id = 1 RETURNING new.email");
    assert_eq!(reads, [no_column("new")], "{plan:#?}");
}

#[test]
fn a_returning_list_reads_the_versions_under_the_names_it_gives_them() {
    let _folding = crate::ir::normalize::default_folding();
    let (reads, plan) = returned_reads_of(
        "UPDATE users SET name = email WHERE id = 1 \
             RETURNING WITH (OLD AS o, NEW AS n) o.name, n.name, old.name, zz.name",
    );
    let [before, after, renamed, unknown] = &reads[..] else {
        panic!("expected four items, got {plan:#?}");
    };
    assert_eq!(*before, Returned::Stored("NAME".to_string()), "{plan:#?}");
    assert!(matches!(after, Returned::Written(_)), "{plan:#?}");
    // A version renamed is no longer read under its default name: the
    // name reads as any qualifier that names nothing in scope does.
    assert_eq!(renamed, unknown, "{plan:#?}");
    assert_ne!(renamed, before, "{plan:#?}");
}

#[test]
fn a_target_or_source_named_old_hides_the_row_version() {
    let _folding = crate::ir::normalize::default_folding();
    // The target's alias: the written column, as any qualifier that
    // names the target reads.
    let (reads, plan) =
        returned_reads_of("UPDATE users AS old SET name = email WHERE id = 1 RETURNING old.name");
    let RelPlan::Update { assignments, .. } = &plan else {
        panic!("expected Update, got {plan:#?}");
    };
    assert_eq!(
        reads,
        [Returned::Written(written_by(assignments)[0])],
        "{plan:#?}"
    );
    // A source's alias: the source's column.
    let (reads, plan) = returned_reads_of(
        "UPDATE users SET name = 'x' FROM orders new WHERE new.id = 1 RETURNING new.name",
    );
    assert_eq!(reads, [Returned::Other], "{plan:#?}");
    // A qualifier that names nothing and is neither reads the
    // written column.
    let (reads, plan) =
        returned_reads_of("UPDATE users SET name = email WHERE id = 1 RETURNING zzz.name");
    let RelPlan::Update { assignments, .. } = &plan else {
        panic!("expected Update, got {plan:#?}");
    };
    assert_eq!(
        reads,
        [Returned::Written(written_by(assignments)[0])],
        "{plan:#?}"
    );
}

#[test]
fn a_query_nested_in_a_returning_list_reads_a_row_version_as_an_outer_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (written, subquery, bindings) = update_returning_subquery(
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(x) FROM s WHERE s.k = old.a AND s.j = new.a)",
    );
    let [(1, old), (1, new)] = outer_refs(&subquery)[..] else {
        panic!("expected two outer references, got {subquery:#?}");
    };
    assert_eq!(new, written[0], "{subquery:#?}");
    assert!(
        matches!(
            bindings.get(old).map(|binding| &binding.origin),
            Some(ColumnOrigin::Table { column, .. }) if column.name() == Some("a")
        ),
        "{subquery:#?}"
    );
    // A source of the nested query named `old` is what the name reads.
    let (_, subquery, _) = update_returning_subquery(
        "UPDATE t SET a = 1 RETURNING (SELECT MAX(old.x) FROM s old WHERE old.a = 2)",
    );
    assert_eq!(outer_refs(&subquery), vec![], "{subquery:#?}");
}

#[test]
fn returning_reads_a_from_item_for_a_name_the_target_is_known_to_lack() {
    let _folding = crate::ir::normalize::default_folding();
    let tables: [(&str, &[&str]); 2] = [
        ("USERS", &["ID", "NAME", "EMAIL"]),
        ("ORDERS", &["ID", "USER_ID"]),
    ];
    // The catalog declares `user_id` for `orders` alone, `email` for
    // `users` alone, `id` for both.
    let (plan, catalog, bindings) = lower_with_catalog_tables(
        "UPDATE analytics.public.users SET name = 'x' FROM analytics.public.orders o \
             WHERE users.id = o.user_id RETURNING user_id, email, id",
        &tables,
    );
    let (reads, target, target_read, scan) = returned_and_listed(&plan);
    let [user_id, email, id] = reads.as_slice() else {
        panic!("expected three items, got {reads:?}");
    };
    assert_eq!(display_names(scan, &bindings), vec!["USER_ID"]);
    assert_eq!(scan[0], *user_id);
    assert_eq!(table_node_of(*email, &bindings), target);
    // The predicate's `users.id`, then the returned `email`.
    assert_eq!(display_names(target_read, &bindings), vec!["ID", "EMAIL"]);
    // A name both declare is neither's: it is ambiguous.
    assert_eq!(unattributed(&bindings), vec![(*id, "id".to_string())]);
    assert!(catalog.column_is_ambiguous(*id), "{plan:#?}");
}

/// The aggregates of the `Aggregate` under the root `Project`, with
/// the outputs of the projection's items and the columns the
/// `Aggregate`'s input yields.
fn aggregates_items_and_input(plan: &RelPlan) -> (&[AggregateCall], Vec<ColumnId>, Vec<ColumnId>) {
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        aggregates, input, ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate under the Project, got {input:#?}");
    };
    let outputs = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(item) => Some(item.output),
            ProjectItem::Star(_) => None,
        })
        .collect();
    (aggregates, outputs, input.output_schema())
}

#[test]
fn an_alias_read_in_an_aggregate_call_reads_the_column_computed_for_it() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, computed_items, read) in [
        ("SELECT x + 1 AS y, SUM(y) AS s FROM t", 1, vec!["X"]),
        // In a `FILTER`, and through an alias of an alias: each link
        // is computed, the second over the first.
        (
            "SELECT x + 1 AS y, y * 2 AS z, COUNT(*) FILTER (WHERE z > 0) AS n FROM t",
            2,
            vec!["X"],
        ),
        // Beside a key: the item reads the key's column, which is `a`
        // itself, the key's expression being that bare column.
        (
            "SELECT a AS k, k + b AS y, MAX(y) AS m FROM t GROUP BY k",
            1,
            vec!["A", "B"],
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let (computed, _, _) = computed_items_and_input(&plan);
        assert_eq!(computed.len(), computed_items, "{src}: {computed:#?}");
        let outputs: Vec<ColumnId> = computed.iter().map(|item| item.output).collect();
        let (aggregates, item_outputs, below) = aggregates_items_and_input(&plan);
        let [call] = aggregates else {
            panic!("{src}: expected one aggregate, got {aggregates:#?}");
        };
        let reads: Vec<ColumnId> = call
            .args
            .iter()
            .chain(call.filter.iter())
            .flat_map(columns_read)
            .collect();
        // The call reads the last link's column.
        assert_eq!(reads, outputs[outputs.len() - 1..], "{src}\n{plan:#?}");
        // What the links read that none computes: the input, or the
        // key.
        let keys: Vec<ColumnId> = block_keys(&plan).iter().map(|key| key.output).collect();
        let from_below: Vec<ColumnId> = computed
            .iter()
            .flat_map(|item| columns_read(&item.expr))
            .filter(|column| !outputs.contains(column))
            .collect();
        assert_eq!(
            upper_names(&from_below, &bindings),
            read,
            "{src}\n{plan:#?}"
        );
        for column in &from_below {
            assert!(below.contains(column) || keys.contains(column), "{src}");
            assert!(!item_outputs.contains(column), "{src}");
        }
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

// A key whose expression is a bare column is that column, whether the
// query names it by the column, by position, by `ALL` or by an alias, or
// a pipe `AGGREGATE` writes it.
#[test]
fn a_key_over_a_bare_column_is_the_column_however_it_is_named() {
    let keyed = |plan: &RelPlan, bindings: &BindingTable, src: &str| {
        let [key] = block_keys(plan) else {
            panic!("{src}: one key: {plan:#?}");
        };
        assert_eq!(columns_read(&key.expr), [key.output], "{src}: {plan:#?}");
        assert!(
            matches!(
                bindings.get(key.output).map(|binding| &binding.origin),
                Some(ColumnOrigin::Table { .. })
            ),
            "{src}: {plan:#?}"
        );
        let violations = crate::ir::plan_identity::check_plan_identity(plan, bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    };
    {
        let _folding = crate::ir::normalize::default_folding();
        for src in [
            "SELECT k, COUNT(*) AS n FROM t GROUP BY k",
            "SELECT k, COUNT(*) AS n FROM t GROUP BY 1",
            "SELECT k, COUNT(*) AS n FROM t GROUP BY ALL",
            "SELECT k AS v, COUNT(*) AS n FROM t GROUP BY v",
        ] {
            let (plan, bindings) = lower_with_bindings(src);
            keyed(&plan, &bindings, src);
        }
    }
    let databricks = crate::dialect::databricks();
    let src = "FROM t |> AGGREGATE COUNT(*) AS n GROUP BY k";
    let (plan, bindings) = lower_with_functions_of(src, databricks.as_ref());
    let _folding = crate::ir::normalize::set_normalization_dialect(databricks.name());
    keyed(&plan, &bindings, src);
}

/// The items the root `Project`'s input computes before its calls,
/// with the projection's items and that input.
fn computed_items_and_input(plan: &RelPlan) -> (&[ComputedItem], &[ProjectItem], &RelPlan) {
    let RelPlan::Project { input, items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let computed = match input.as_ref() {
        RelPlan::Window { computed, .. } | RelPlan::Aggregate { computed, .. } => computed,
        other => panic!("expected a Window or an Aggregate under the Project, got {other:#?}"),
    };
    (computed, items, input)
}

/// How many nested plans, and how many calls written `RANDOM(`, the
/// statement's plan holds, nested plans included.
fn nested_plans_and_random_calls(plan: &RelPlan, src: &str) -> (usize, usize) {
    use crate::ir::visitor::{walk_scalar_expr, RelPlanVisitor};

    struct Held<'s> {
        src: &'s str,
        nested: usize,
        random: usize,
    }

    impl<'a> RelPlanVisitor<'a> for Held<'_> {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::FuncCall { span, .. } = expr {
                let written = slice_span(self.src, *span).unwrap_or("");
                if written.to_ascii_uppercase().starts_with("RANDOM(") {
                    self.random += 1;
                }
            }
            walk_scalar_expr(self, expr);
        }

        fn visit_subquery(&mut self, plan: &'a RelPlan, _correlates_with: &'a [ColumnId]) {
            self.nested += 1;
            self.visit_rel_plan(plan);
        }
    }

    let mut held = Held {
        src,
        nested: 0,
        random: 0,
    };
    held.visit_rel_plan(plan);
    (held.nested, held.random)
}

/// The column the block of `plan` computes for its first select item
/// before its calls: the only one it computes. The item is a bare
/// read of it, it carries the item's name, and it is a column of the
/// node's output and no output of the projection.
fn first_item_computed_first(plan: &RelPlan, bindings: &BindingTable, src: &str) -> ColumnId {
    let (computed, items, node) = computed_items_and_input(plan);
    let [computed] = computed else {
        panic!("{src}: expected one computed item, got {computed:#?}");
    };
    let Some(ProjectItem::Expr(first)) = items.first() else {
        panic!("{src}: expected an expression item, got {items:#?}");
    };
    assert!(
        matches!(&first.expr, ScalarExpr::Column { column, .. } if *column == computed.output),
        "{src}: {first:#?}"
    );
    assert_ne!(first.output, computed.output, "{src}");
    assert_eq!(
        display_names(&[computed.output], bindings),
        display_names(&[first.output], bindings),
        "{src}"
    );
    assert!(node.output_schema().contains(&computed.output), "{src}");
    let violations = crate::ir::plan_identity::check_plan_identity(plan, bindings);
    assert!(violations.is_empty(), "{src}: {violations:?}");
    computed.output
}

#[test]
fn an_alias_that_holds_a_nested_plan_is_computed_before_an_aggregate_call() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT (SELECT MAX(z) FROM u) AS s, MAX(s) AS m FROM t",
        "SELECT x IN (SELECT z FROM u) AS f, COUNT(f) AS n FROM t",
        "SELECT EXISTS (SELECT 1 FROM u WHERE u.z = t.x) AS f, COUNT(f) AS n FROM t",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let computed = first_item_computed_first(&plan, &bindings, src);
        let (aggregates, _, _) = aggregates_items_and_input(&plan);
        let [call] = aggregates else {
            panic!("{src}: expected one aggregate, got {aggregates:#?}");
        };
        assert_eq!(columns_read(&call.args[0]), vec![computed], "{src}");
        // The plan is in the statement once.
        assert_eq!(nested_plans_and_random_calls(&plan, src), (1, 0), "{src}");
    }
}

#[test]
fn an_alias_that_holds_a_nested_plan_is_computed_before_a_window_call() {
    let _folding = crate::ir::normalize::default_folding();
    for src in [
        "SELECT (SELECT MAX(z) FROM u) AS m, SUM(m) OVER (ORDER BY d) FROM t",
        "SELECT x IN (SELECT z FROM u) AS f, COUNT(f) OVER (ORDER BY d) FROM t",
        "SELECT EXISTS (SELECT 1 FROM u WHERE u.z = t.x) AS f, \
             COUNT(f) OVER (ORDER BY d) FROM t",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let computed = first_item_computed_first(&plan, &bindings, src);
        let (windows, _) = window_calls_and_item_outputs(&plan);
        let [call] = windows else {
            panic!("{src}: expected one call, got {windows:#?}");
        };
        assert_eq!(columns_read(&call.args[0]), vec![computed], "{src}");
        assert_eq!(nested_plans_and_random_calls(&plan, src), (1, 0), "{src}");
    }
}

#[test]
fn a_volatile_alias_is_computed_once() {
    let _folding = crate::ir::normalize::default_folding();
    // In an aggregate's argument and in a window call's.
    for src in [
        "SELECT RANDOM() AS r, SUM(r) AS s FROM t",
        "SELECT RANDOM() AS r, SUM(r) OVER (ORDER BY d) FROM t",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let computed = first_item_computed_first(&plan, &bindings, src);
        let (_, _, node) = computed_items_and_input(&plan);
        let argument = match node {
            RelPlan::Aggregate { aggregates, .. } => &aggregates[0].args[0],
            RelPlan::Window { windows, .. } => &windows[0].args[0],
            other => panic!("{src}: expected an Aggregate or a Window, got {other:#?}"),
        };
        assert_eq!(columns_read(argument), vec![computed], "{src}");
        assert_eq!(nested_plans_and_random_calls(&plan, src), (0, 1), "{src}");
    }
}

#[test]
fn a_computed_item_that_reads_another_makes_it_computed_too() {
    let _folding = crate::ir::normalize::default_folding();
    // The second item holds a volatile call of its own, or holds
    // one through its alias of the first.
    for (src, held) in [
        (
            "SELECT (SELECT MAX(z) FROM u) AS m, m + RANDOM() AS r, SUM(r) AS s FROM t",
            (1, 1),
        ),
        (
            "SELECT (SELECT MAX(z) FROM u) AS m, m + RANDOM() AS r, \
                 SUM(r) OVER (ORDER BY d) FROM t",
            (1, 1),
        ),
        (
            "SELECT RANDOM() AS m, m + 1 AS r, SUM(r) AS s FROM t",
            (0, 1),
        ),
        (
            "SELECT RANDOM() AS m, m + 1 AS r, SUM(r) OVER (ORDER BY d) FROM t",
            (0, 1),
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let (computed, items, node) = computed_items_and_input(&plan);
        let [m, r] = computed else {
            panic!("{src}: expected two computed items, got {computed:#?}");
        };
        // In select-list order; the second reads the first.
        assert!(columns_read(&m.expr).is_empty(), "{src}");
        assert_eq!(columns_read(&r.expr), vec![m.output], "{src}");
        let [ProjectItem::Expr(first), ProjectItem::Expr(second), _] = items else {
            panic!("{src}: expected three items, got {items:#?}");
        };
        assert_eq!(columns_read(&first.expr), vec![m.output], "{src}");
        assert_eq!(columns_read(&second.expr), vec![r.output], "{src}");
        let argument = match node {
            RelPlan::Aggregate { aggregates, .. } => &aggregates[0].args[0],
            RelPlan::Window { windows, .. } => &windows[0].args[0],
            other => panic!("{src}: expected an Aggregate or a Window, got {other:#?}"),
        };
        assert_eq!(columns_read(argument), vec![r.output], "{src}");
        assert_eq!(nested_plans_and_random_calls(&plan, src), held, "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn an_item_computed_before_the_calls_stays_computed_where_only_its_alias_is_read() {
    let _folding = crate::ir::normalize::default_folding();
    // `r` is read by no call; `q`, which the call reads, reads it.
    let src = "SELECT RANDOM() AS r, r + 1 AS q, x AS y, SUM(q + y) AS s FROM t";
    let (plan, bindings) = lower_with_bindings(src);
    let (computed, _, node) = computed_items_and_input(&plan);
    let [r, q] = computed else {
        panic!("expected two computed items, got {computed:#?}");
    };
    assert_eq!(columns_read(&q.expr), vec![r.output]);
    let RelPlan::Aggregate {
        aggregates, input, ..
    } = node
    else {
        panic!("expected an Aggregate, got {node:#?}");
    };
    // `y` is written out: the call reads `q`'s column and `x`.
    let reads = columns_read(&aggregates[0].args[0]);
    assert_eq!(reads.len(), 2, "{reads:?}");
    assert_eq!(reads[0], q.output);
    assert!(input.output_schema().contains(&reads[1]));
    assert_eq!(display_names(&reads[1..], &bindings), vec!["X"]);
    assert_eq!(nested_plans_and_random_calls(&plan, src), (0, 1));
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn an_item_both_kinds_of_call_read_is_computed_by_the_aggregate() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT RANDOM() AS r, SUM(r) AS s, MAX(r) OVER (ORDER BY 1) AS w FROM t";
    let (plan, bindings) = lower_with_bindings(src);
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Window {
        input,
        windows,
        computed: before_windows,
        ..
    } = input.as_ref()
    else {
        panic!("expected a Window, got {input:#?}");
    };
    let RelPlan::Aggregate {
        aggregates,
        computed,
        ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate under the Window, got {input:#?}");
    };
    let [r] = computed.as_slice() else {
        panic!("expected one computed item, got {computed:#?}");
    };
    assert!(before_windows.is_empty(), "{before_windows:#?}");
    assert_eq!(columns_read(&aggregates[0].args[0]), vec![r.output]);
    // The window call reads the aggregate's column from its input.
    assert_eq!(columns_read(&windows[0].args[0]), vec![r.output]);
    assert!(input.output_schema().contains(&r.output));
    assert_eq!(nested_plans_and_random_calls(&plan, src), (0, 1));
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn an_alias_of_a_volatile_key_is_computed_over_the_key() {
    let _folding = crate::ir::normalize::default_folding();
    // The key took `r`'s expression: `r` is not computed beside it,
    // and `q` reads the key's column.
    let src = "SELECT RANDOM() AS r, r + 1 AS q, SUM(q) AS s FROM t GROUP BY r";
    let (plan, bindings) = lower_with_bindings(src);
    let (computed, _, node) = computed_items_and_input(&plan);
    let [q] = computed else {
        panic!("expected one computed item, got {computed:#?}");
    };
    let RelPlan::Aggregate {
        aggregates,
        grouping: GroupingSpec::Standard(keys),
        ..
    } = node
    else {
        panic!("expected an Aggregate with one key list, got {node:#?}");
    };
    assert_eq!(columns_read(&q.expr), vec![keys[0].output]);
    assert_eq!(columns_read(&aggregates[0].args[0]), vec![q.output]);
    assert_eq!(nested_plans_and_random_calls(&plan, src), (0, 1));
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn an_alias_of_an_aggregate_stays_a_read() {
    let _folding = crate::ir::normalize::default_folding();
    // An aggregate of an aggregate, which no engine accepts, alone
    // and under a volatile call.
    for src in [
        "SELECT SUM(x) AS s, MAX(s) AS m FROM t",
        "SELECT SUM(x) * RANDOM() AS s, MAX(s) AS m FROM t",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let (computed, _, _) = computed_items_and_input(&plan);
        assert!(computed.is_empty(), "{src}: {computed:#?}");
        let (aggregates, item_outputs, _) = aggregates_items_and_input(&plan);
        let Some(max) = aggregates.last() else {
            panic!("{src}: expected an aggregate");
        };
        assert_eq!(columns_read(&max.args[0]), vec![item_outputs[0]], "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_volatile_item_over_a_window_output_stays_a_read_in_a_window_call() {
    let _folding = crate::ir::normalize::default_folding();
    // It cannot be computed before the call it reads, and is not
    // copied.
    let src = "SELECT RANDOM() + LAG(x) OVER (ORDER BY d) AS r, \
                   SUM(r) OVER (ORDER BY d) FROM t";
    let (plan, bindings) = lower_with_bindings(src);
    let (computed, _, _) = computed_items_and_input(&plan);
    assert!(computed.is_empty(), "{computed:#?}");
    let (windows, item_outputs) = window_calls_and_item_outputs(&plan);
    let [_, sum] = windows else {
        panic!("expected two calls, got {windows:#?}");
    };
    assert_eq!(columns_read(&sum.args[0]), vec![item_outputs[0]]);
    assert_eq!(nested_plans_and_random_calls(&plan, src), (0, 1));
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_volatile_alias_read_by_where_and_by_a_call() {
    let _folding = crate::ir::normalize::default_folding();
    // The conjunct filters the input and evaluates the call again; the
    // call's operand reads what the node computed.
    for src in [
        "SELECT RANDOM() AS r, SUM(r) AS s FROM t WHERE r > 0.5",
        "SELECT RANDOM() AS r, SUM(r) OVER (ORDER BY d) FROM t WHERE r > 0.5",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let computed = first_item_computed_first(&plan, &bindings, src);
        let (_, _, node) = computed_items_and_input(&plan);
        let (argument, input) = match node {
            RelPlan::Aggregate {
                aggregates, input, ..
            } => (&aggregates[0].args[0], input),
            RelPlan::Window { windows, input, .. } => (&windows[0].args[0], input),
            other => panic!("{src}: expected an Aggregate or a Window, got {other:#?}"),
        };
        assert_eq!(columns_read(argument), vec![computed], "{src}");
        let (predicate, scan) = where_filter(input);
        assert!(matches!(scan, RelPlan::Scan { .. }), "{src}");
        assert!(columns_read(predicate).is_empty(), "{src}: {predicate:#?}");
        assert_eq!(nested_plans_and_random_calls(&plan, src), (0, 2), "{src}");
    }
}

#[test]
fn a_window_call_reads_another_windows_output_by_its_id() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "SELECT x, LAG(x) OVER (ORDER BY d) AS lag_x, \
             SUM(x - lag_x) OVER (ORDER BY d) AS run FROM t",
    );
    let (windows, item_outputs) = window_calls_and_item_outputs(&plan);
    let [lag, sum] = windows else {
        panic!("expected two calls, got {windows:#?}");
    };
    // The call that is read is listed before the one that reads it.
    let reads = columns_read(&sum.args[0]);
    assert_eq!(
        display_names(&reads, &bindings),
        vec!["X", "LAG(x) OVER (ORDER BY d)"]
    );
    assert_eq!(reads[1], lag.output);
    for call in windows {
        for column in window_call_reads(call) {
            assert!(!item_outputs.contains(&column), "{call:#?}");
        }
    }
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn an_alias_of_an_expression_read_in_a_window_call_reads_the_column_computed_for_it() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT x + 1 AS y, SUM(y) OVER (ORDER BY d) FROM t";
    let (plan, bindings) = lower_with_bindings(src);
    // The item reads the column too.
    let computed = first_item_computed_first(&plan, &bindings, src);
    let (computed_items, _, _) = computed_items_and_input(&plan);
    assert!(
        matches!(
            computed_items[0].expr,
            ScalarExpr::BinOp {
                op: BinOpKind::Add,
                ..
            }
        ),
        "{plan:#?}"
    );
    assert_eq!(
        display_names(&columns_read(&computed_items[0].expr), &bindings),
        vec!["X"]
    );
    let (windows, item_outputs) = window_calls_and_item_outputs(&plan);
    let [sum] = windows else {
        panic!("expected one call, got {windows:#?}");
    };
    let reads = window_call_reads(sum);
    assert_eq!(reads[0], computed, "{sum:#?}");
    assert_eq!(display_names(&reads[1..], &bindings), vec!["D"]);
    assert!(reads.iter().all(|column| !item_outputs.contains(column)));
}

#[test]
fn a_window_call_above_a_grouping_reads_the_key_an_alias_names() {
    let _folding = crate::ir::normalize::default_folding();
    // `k` is a key; `y` is computed before the call over the key's
    // column.
    let (plan, bindings) = lower_with_bindings(
        "SELECT a AS k, k + 1 AS y, SUM(y) OVER (ORDER BY k) FROM t GROUP BY k",
    );
    let (windows, item_outputs) = window_calls_and_item_outputs(&plan);
    let [sum] = windows else {
        panic!("expected one call, got {windows:#?}");
    };
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Window {
        input, computed, ..
    } = input.as_ref()
    else {
        panic!("expected a Window, got {input:#?}");
    };
    let [y] = computed.as_slice() else {
        panic!("expected one computed item, got {computed:#?}");
    };
    let grouped = input.output_schema();
    let [key] = columns_read(&y.expr)[..] else {
        panic!("expected a read of the key, got {y:#?}");
    };
    assert!(grouped.contains(&key), "{y:#?}\n{grouped:?}");
    assert_eq!(window_call_reads(sum), vec![y.output, key], "{sum:#?}");
    assert!(!item_outputs.contains(&key));
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_computed_item_reads_an_alias_by_reference() {
    let _folding = crate::ir::normalize::default_folding();
    // `y` is computed too, a bare read of `x`; the second item reads
    // its column where the alias was written.
    for src in [
        "SELECT x AS y, (SELECT MAX(z) FROM u) + y AS m, SUM(m) AS s FROM t",
        "SELECT x AS y, RANDOM() + y AS m, SUM(m) OVER (ORDER BY d) AS s FROM t",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let (computed, items, node) = computed_items_and_input(&plan);
        let [y, m] = computed else {
            panic!("{src}: expected two computed items, got {computed:#?}");
        };
        let ScalarExpr::Column { column: x, .. } = &y.expr else {
            panic!("{src}: expected a bare read, got {:#?}", y.expr);
        };
        assert_eq!(display_names(&[*x], &bindings), vec!["X"], "{src}");
        let alias = src.find("+ y").expect("the alias read") + 2;
        let alias = u32::try_from(alias).expect("an offset in a short statement");
        let ScalarExpr::BinOp { right, .. } = &m.expr else {
            panic!("{src}: expected a sum, got {:#?}", m.expr);
        };
        assert!(
            matches!(
                right.as_ref(),
                ScalarExpr::Column { column, span }
                    if *column == y.output && span.start == alias && span.end == alias + 1
            ),
            "{src}: {right:#?}"
        );
        assert_eq!(display_names(&[y.output], &bindings), vec!["Y"], "{src}");
        // Both select items read their columns.
        let [ProjectItem::Expr(first), ProjectItem::Expr(second), _] = items else {
            panic!("{src}: expected three items, got {items:#?}");
        };
        assert_eq!(columns_read(&first.expr), vec![y.output], "{src}");
        assert_eq!(columns_read(&second.expr), vec![m.output], "{src}");
        let argument = match node {
            RelPlan::Aggregate { aggregates, .. } => &aggregates[0].args[0],
            RelPlan::Window { windows, .. } => &windows[0].args[0],
            other => panic!("{src}: expected an Aggregate or a Window, got {other:#?}"),
        };
        assert_eq!(columns_read(argument), vec![m.output], "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_windows_computed_item_reads_an_alias_of_an_aggregate_by_reference() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT k, SUM(x) AS sx, (SELECT MAX(z) FROM u) + sx AS m, \
                   MAX(m) OVER (ORDER BY k) AS w FROM t GROUP BY k";
    let (plan, bindings) = lower_with_bindings(src);
    let (computed, _, node) = computed_items_and_input(&plan);
    let [sx, m] = computed else {
        panic!("expected two computed items, got {computed:#?}");
    };
    let RelPlan::Window { input, windows, .. } = node else {
        panic!("expected a Window, got {node:#?}");
    };
    let RelPlan::Aggregate {
        aggregates,
        computed: below,
        ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate under the Window, got {input:#?}");
    };
    assert!(below.is_empty(), "{below:#?}");
    // `sx` is a bare read of the aggregate; `m` reads `sx`'s column.
    assert_eq!(columns_read(&sx.expr), vec![aggregates[0].output]);
    assert_eq!(columns_read(&m.expr), vec![sx.output]);
    assert_eq!(display_names(&[sx.output], &bindings), vec!["SX"]);
    assert_eq!(columns_read(&windows[0].args[0]), vec![m.output]);
    assert_eq!(nested_plans_and_random_calls(&plan, src), (1, 0));
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn an_alias_of_what_the_aggregate_computed_is_computed_by_the_window() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, held) in [
        (
            "SELECT RANDOM() AS r, SUM(r) AS s, r + 1 AS q, \
                 SUM(q) OVER (ORDER BY 1) AS w FROM t",
            (0, 1),
        ),
        (
            "SELECT (SELECT MAX(z) FROM u) AS r, SUM(r) AS s, r + 1 AS q, \
                 SUM(q) OVER () AS w FROM t",
            (1, 0),
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let (computed, _, node) = computed_items_and_input(&plan);
        let [q] = computed else {
            panic!("{src}: expected one computed item, got {computed:#?}");
        };
        let RelPlan::Window { input, windows, .. } = node else {
            panic!("{src}: expected a Window, got {node:#?}");
        };
        let RelPlan::Aggregate {
            computed: below, ..
        } = input.as_ref()
        else {
            panic!("{src}: expected an Aggregate under the Window, got {input:#?}");
        };
        let [r] = below.as_slice() else {
            panic!("{src}: expected one item under the Window, got {below:#?}");
        };
        // `q` is not written out into the call: it reads `r`'s column.
        assert_eq!(columns_read(&q.expr), vec![r.output], "{src}");
        assert_eq!(columns_read(&windows[0].args[0]), vec![q.output], "{src}");
        assert_eq!(nested_plans_and_random_calls(&plan, src), held, "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn an_alias_of_a_call_the_catalog_does_not_resolve_is_computed_once() {
    let _folding = crate::ir::normalize::default_folding();
    // In a window call's argument and in an aggregate's: the call is
    // not copied into the operand.
    for src in [
        "SELECT NEWID() AS r, MAX(r) OVER (ORDER BY d) AS s FROM t",
        "SELECT my_udf(x) AS r, MAX(r) AS s FROM t",
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let computed = first_item_computed_first(&plan, &bindings, src);
        let (items, _, node) = computed_items_and_input(&plan);
        assert!(
            matches!(
                &items[0].expr,
                ScalarExpr::FuncCall {
                    func: ResolvedFunc::Unresolved { .. },
                    ..
                }
            ),
            "{src}: {items:#?}"
        );
        let argument = match node {
            RelPlan::Aggregate { aggregates, .. } => &aggregates[0].args[0],
            RelPlan::Window { windows, .. } => &windows[0].args[0],
            other => panic!("{src}: expected an Aggregate or a Window, got {other:#?}"),
        };
        let alias = src.find("(r)").expect("the alias read") + 1;
        let alias = u32::try_from(alias).expect("an offset in a short statement");
        assert!(
            matches!(
                argument,
                ScalarExpr::Column { column, span }
                    if *column == computed && span.start == alias && span.end == alias + 1
            ),
            "{src}: {argument:#?}"
        );
    }
}

#[test]
fn a_where_alias_of_an_unresolved_call_is_computed_once_at_the_filter() {
    let _folding = crate::ir::normalize::default_folding();
    // The filter computes the item for the rows the aggregate reads;
    // its conjunct, the aggregate's call and the item read that column.
    let src = "SELECT my_udf(x) AS r, MAX(r) AS s FROM t WHERE r > 0";
    let (plan, bindings) = lower_with_bindings(src);
    let (nothing, items, node) = computed_items_and_input(&plan);
    assert!(nothing.is_empty(), "{plan:#?}");
    let RelPlan::Aggregate {
        aggregates, input, ..
    } = node
    else {
        panic!("expected an Aggregate, got {node:#?}");
    };
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert!(
        matches!(
            &item.expr,
            ScalarExpr::FuncCall {
                func: ResolvedFunc::Unresolved { .. },
                ..
            }
        ),
        "{plan:#?}"
    );
    let (_, filtered) = where_filter(input);
    assert!(matches!(filtered, RelPlan::Scan { .. }), "{plan:#?}");
    assert_eq!(columns_read(predicate), vec![item.output], "{predicate:#?}");
    assert_eq!(columns_read(&aggregates[0].args[0]), vec![item.output]);
    let Some(ProjectItem::Expr(r)) = items.first() else {
        panic!("expected an expression item, got {items:#?}");
    };
    assert!(reads_only(&r.expr, item.output), "{items:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

/// Whether `expr` is a read of `column` where `src` wrote `written`
/// at byte `at`.
fn reads_at(expr: &ScalarExpr, column: ColumnId, src: &str, at: usize, written: &str) -> bool {
    reads_only(expr, column)
        && expr.span().start as usize == at
        && slice_span(src, expr.span()) == Some(written)
}

#[test]
fn an_aggregate_argument_reads_the_where_aliases_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(email) AS v, COUNT(v) AS n FROM users WHERE v <> 'x'";
    let (plan, bindings) = lower_with_bindings(src);
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(slice_span(src, item.expr.span()), Some("LOWER(email)"));
    assert_eq!(columns_read(predicate), vec![item.output], "{predicate:#?}");
    // The aggregate computes nothing of its own: its argument is the
    // filter's column, where the query wrote `v`.
    let (nothing, items, _) = computed_items_and_input(&plan);
    assert!(nothing.is_empty(), "{plan:#?}");
    let (aggregates, _, _) = aggregates_items_and_input(&plan);
    let [count] = aggregates else {
        panic!("expected one aggregate, got {aggregates:#?}");
    };
    let at = src.find("COUNT(v)").expect("the call") + "COUNT(".len();
    let [argument] = count.args.as_slice() else {
        panic!("expected one argument, got {count:#?}");
    };
    assert!(
        reads_at(argument, item.output, src, at, "v"),
        "{argument:#?}"
    );
    let Some(ProjectItem::Expr(v)) = items.first() else {
        panic!("expected the item `v`, got {items:#?}");
    };
    assert!(reads_only(&v.expr, item.output), "{items:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn an_unaliased_where_alias_read_by_count_is_a_computed_item() {
    let _folding = crate::ir::normalize::default_folding();
    // With no `WHERE`, the node of the call computes the item once.
    for (src, call) in [
        (
            "SELECT LOWER(email) AS v, COUNT(v) AS n FROM users",
            "COUNT(v)",
        ),
        (
            "SELECT LOWER(email) AS v, COUNT(v) OVER (ORDER BY id) AS n FROM users",
            "COUNT(v)",
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let computed = first_item_computed_first(&plan, &bindings, src);
        let (defined, _, node) = computed_items_and_input(&plan);
        assert_eq!(
            slice_span(src, defined[0].expr.span()),
            Some("LOWER(email)"),
            "{src}"
        );
        let argument = match node {
            RelPlan::Aggregate { aggregates, .. } => &aggregates[0].args[0],
            RelPlan::Window { windows, .. } => &windows[0].args[0],
            other => panic!("{src}: expected an Aggregate or a Window, got {other:#?}"),
        };
        let at = src.find(call).expect("the call") + "COUNT(".len();
        assert!(
            reads_at(argument, computed, src, at, "v"),
            "{src}: {argument:#?}"
        );
    }
}

#[test]
fn a_window_partition_reads_the_where_aliases_column() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT LOWER(email) AS v, ROW_NUMBER() OVER (PARTITION BY v ORDER BY id) AS rn \
                   FROM users WHERE v <> 'x'";
    let (plan, bindings) = lower_with_bindings(src);
    let (computed, predicate) = where_below(&plan);
    let [item] = computed else {
        panic!("expected one computed item, got {plan:#?}");
    };
    assert_eq!(slice_span(src, item.expr.span()), Some("LOWER(email)"));
    // One column: read by the predicate, the partition and the item.
    assert_eq!(columns_read(predicate), vec![item.output], "{predicate:#?}");
    let (nothing, items, _) = computed_items_and_input(&plan);
    assert!(nothing.is_empty(), "{plan:#?}");
    let (windows, _) = window_calls_and_item_outputs(&plan);
    let [row_number] = windows else {
        panic!("expected one call, got {windows:#?}");
    };
    let at = src.find("BY v").expect("the partition") + "BY ".len();
    let [partition] = row_number.partition_by.as_slice() else {
        panic!("expected one partition key, got {row_number:#?}");
    };
    assert!(
        reads_at(partition, item.output, src, at, "v"),
        "{partition:#?}"
    );
    let Some(ProjectItem::Expr(v)) = items.first() else {
        panic!("expected the item `v`, got {items:#?}");
    };
    assert!(reads_only(&v.expr, item.output), "{items:#?}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

/// The names of the columns `plan` places, and whether it is open.
fn placed(plan: &RelPlan, bindings: &BindingTable) -> (Vec<String>, bool) {
    let positions = plan.positional_columns();
    (
        upper_names(&positions.known, bindings),
        positions.rest.is_open(),
    )
}

/// The display names of `columns`, in upper case.
fn upper_names(columns: &[ColumnId], bindings: &BindingTable) -> Vec<String> {
    display_names(columns, bindings)
        .iter()
        .map(|name| name.to_ascii_uppercase())
        .collect()
}

fn upper(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_ascii_uppercase()).collect()
}

const USERS_AND_ARCHIVE: &[(&str, &[&str])] = &[
    ("USERS", &["ID", "EMAIL", "NAME"]),
    ("ARCHIVE", &["ID", "NAME"]),
];

#[test]
fn a_projection_places_its_items_up_to_its_first_incomplete_star() {
    let _folding = crate::ir::normalize::default_folding();
    let open = |names: &[&str]| (upper(names), true);
    let closed = |names: &[&str]| (upper(names), false);
    for (src, expected) in [
        ("SELECT id, email FROM users", closed(&["id", "email"])),
        ("SELECT *, upper(email) AS u FROM users", open(&[])),
        ("SELECT * FROM users", open(&[])),
        ("SELECT email, * FROM users", open(&["email"])),
        ("SELECT id, *, name FROM users", open(&["id"])),
        ("SELECT u.*, 1 AS one FROM users u", open(&[])),
        ("SELECT id FROM users ORDER BY id LIMIT 3", closed(&["id"])),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        assert_eq!(placed(&plan, &bindings), expected, "{src}\n{plan:#?}");
        if !expected.1 {
            assert_eq!(
                plan.positional_columns().known,
                plan.output_schema(),
                "{src}"
            );
        }
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // A star the catalog lists is every column, in the catalog's order.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "SELECT *, upper(name) AS u FROM analytics.public.users",
        USERS_AND_ARCHIVE,
    );
    assert_eq!(
        placed(&plan, &bindings),
        closed(&["ID", "EMAIL", "NAME", "u"]),
        "{plan:#?}"
    );
    assert_eq!(plan.positional_columns().known, plan.output_schema());
    // A complete star has no item at a position the plan does not know.
    assert_eq!(the_star(&plan).unplaced, 0);
}

#[test]
fn a_star_places_the_columns_of_its_leading_sources() {
    let _folding = crate::ir::normalize::default_folding();
    let closed = "WITH c AS (SELECT email FROM users)";
    let open = "WITH c AS (SELECT id, * FROM users)";
    for (src, expected, unplaced) in [
        // A source that lists every column, written first.
        (
            format!("{closed} SELECT * FROM c JOIN orders o ON o.user_id = c.email"),
            vec!["email"],
            0,
        ),
        (
            format!("{closed} SELECT * FROM c, generate_series(1, 3) g"),
            vec!["email"],
            0,
        ),
        // Written second: the first source's columns come before it.
        (
            format!("{closed} SELECT * FROM orders o JOIN c ON o.user_id = c.email"),
            vec![],
            1,
        ),
        // Two that list every column, then one that lists none.
        (
            "WITH c AS (SELECT id FROM users), d AS (SELECT email FROM users) \
                 SELECT * FROM c JOIN d ON 1 = 1 JOIN orders o ON o.id = c.id"
                .to_string(),
            vec!["id", "email"],
            0,
        ),
        // A first source that places one column and may hold more:
        // the next source's columns follow columns the plan does not
        // know.
        (
            format!("{open}, d AS (SELECT email FROM users) SELECT * FROM c JOIN d ON 1 = 1"),
            vec!["id"],
            1,
        ),
        (
            format!("{open} SELECT * FROM c, generate_series(1, 2) g"),
            vec!["id"],
            0,
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(&src);
        let (_, body) = with_scope(&plan);
        assert_eq!(placed(body, &bindings), (upper(&expected), true), "{src}");
        let star = the_star(body);
        assert!(!star.complete, "{src}");
        assert_eq!(star.unplaced, unplaced, "{src}\n{plan:#?}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // A qualified star among joins is the columns of its source.
    let (plan, bindings) = lower_with_bindings(&format!(
        "{closed} SELECT c.* FROM orders o JOIN c ON o.user_id = c.email"
    ));
    let (_, body) = with_scope(&plan);
    assert_eq!(placed(body, &bindings), (upper(&["email"]), false));
    assert!(the_star(body).complete, "{plan:#?}");
    // With a catalog, a listed table before one the catalog lacks.
    let (plan, _, bindings) = lower_with_catalog_tables(
        "SELECT * FROM analytics.public.archive a JOIN elsewhere e ON e.id = a.id",
        USERS_AND_ARCHIVE,
    );
    assert_eq!(placed(&plan, &bindings), (upper(&["id", "name"]), true));
    assert_eq!(the_star(&plan).unplaced, 0, "{plan:#?}");
}

#[test]
fn a_star_that_drops_or_rewrites_columns_keeps_the_places_of_the_rest() {
    let _folding = crate::ir::normalize::default_folding();
    let snowflake = crate::dialect::snowflake();
    let closed = "WITH c AS (SELECT id, email, name FROM users)";
    let open = "WITH c AS (SELECT id, email, * FROM users)";
    for (src, expected, is_open) in [
        (
            format!("{closed} SELECT * EXCLUDE (email) FROM c"),
            vec!["id", "name"],
            false,
        ),
        (
            format!("{closed} SELECT * EXCLUDE (email) FROM c JOIN orders o ON o.id = c.id"),
            vec!["id", "name"],
            true,
        ),
        (
            format!("{closed} SELECT * ILIKE '%m%' FROM c"),
            vec!["email", "name"],
            false,
        ),
        (
            format!("{closed} SELECT * RENAME (email AS mail) FROM c"),
            vec!["id", "mail", "name"],
            false,
        ),
        (
            format!("{closed} SELECT * REPLACE (upper(email) AS email) FROM c"),
            vec!["id", "email", "name"],
            false,
        ),
        // Over a reference that places two columns and may hold more.
        (
            format!("{open} SELECT * EXCLUDE (secret) FROM c"),
            vec!["id", "email"],
            true,
        ),
        (
            format!("{open} SELECT * EXCLUDE (id) FROM c"),
            vec!["email"],
            true,
        ),
        (
            format!("{open} SELECT * ILIKE '%mail%' FROM c"),
            vec!["email"],
            true,
        ),
        (format!("{open} SELECT * ILIKE '%zz%' FROM c"), vec![], true),
        (
            format!("{open} SELECT * RENAME (id AS user_id) FROM c"),
            vec!["user_id", "email"],
            true,
        ),
        (
            format!("{open} SELECT * REPLACE (upper(email) AS email) FROM c"),
            vec!["id", "email"],
            true,
        ),
    ] {
        let (plan, bindings) = lower_as(&src, snowflake.as_ref());
        let (_, body) = with_scope(&plan);
        assert_eq!(
            placed(body, &bindings),
            (upper(&expected), is_open),
            "{src}\n{plan:#?}"
        );
        assert_eq!(the_star(body).unplaced, 0, "{src}");
    }
}

/// The names of the columns the items of the projection `plan` read.
fn item_sources(plan: &RelPlan, bindings: &BindingTable) -> Vec<String> {
    let RelPlan::Project { items, .. } = plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let read: Vec<ColumnId> = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(item) => Some(columns_read(&item.expr)),
            ProjectItem::Star(_) => None,
        })
        .flatten()
        .collect();
    upper_names(&read, bindings)
}

#[test]
fn a_star_over_a_using_join_lists_the_merged_column_once_and_first() {
    let _folding = crate::ir::normalize::default_folding();
    let c = "WITH c AS (SELECT id, email FROM users), d AS (SELECT id, name FROM archive)";
    let (plan, bindings) = lower_with_bindings(&format!("{c} SELECT * FROM c JOIN d USING (id)"));
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["id", "email", "name"]), false),
        "{plan:#?}"
    );
    assert!(the_star(body).complete);
    assert_eq!(the_star(body).enumerated.len(), 2);
    // The first item reads the column the join merges.
    let RelPlan::Project { items, input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::Join { using, .. } = input.as_ref() else {
        panic!("expected Join, got {input:#?}");
    };
    let ProjectItem::Expr(first) = &items[0] else {
        panic!("expected an item, got {items:#?}");
    };
    assert_eq!(columns_read(&first.expr), vec![using[0].merged]);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");

    // The merged column comes first wherever its sides hold it.
    let late = "WITH c AS (SELECT email, id FROM users), d AS (SELECT name, id FROM archive)";
    let (plan, bindings) =
        lower_with_bindings(&format!("{late} SELECT * FROM c JOIN d USING (id)"));
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["id", "email", "name"]), false)
    );

    // A second join merges the first one's column again: once, first.
    let three = format!("{c}, e AS (SELECT id, quarter FROM orders)");
    let (plan, bindings) = lower_with_bindings(&format!(
        "{three} SELECT * FROM c JOIN d USING (id) JOIN e USING (id)"
    ));
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["id", "email", "name", "quarter"]), false),
        "{plan:#?}"
    );

    // A source written before the join keeps its place.
    let (plan, bindings) =
        lower_with_bindings(&format!("{three} SELECT * FROM e, c JOIN d USING (id)"));
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["id", "quarter", "id", "email", "name"]), false),
        "{plan:#?}"
    );

    // A qualified star lists its source's own columns.
    let (plan, bindings) = lower_with_bindings(&format!("{c} SELECT d.* FROM c JOIN d USING (id)"));
    let (_, body) = with_scope(&plan);
    assert_eq!(placed(body, &bindings), (upper(&["id", "name"]), false));
    assert_eq!(item_sources(body, &bindings), upper(&["id", "name"]));
}

#[test]
fn a_star_over_a_using_join_of_catalogued_tables_merges_the_declared_column() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, _, bindings) = lower_with_catalog_tables(
        "SELECT * FROM analytics.public.users u JOIN analytics.public.archive a USING (id)",
        USERS_AND_ARCHIVE,
    );
    assert_eq!(
        placed(&plan, &bindings),
        (upper(&["id", "email", "name", "name"]), false),
        "{plan:#?}"
    );
    assert!(the_star(&plan).complete);
}

#[test]
fn a_catalogued_table_lists_its_columns_beside_a_source_that_lists_its_own() {
    let _folding = crate::ir::normalize::default_folding();
    let c = "WITH c AS (SELECT email FROM analytics.public.users)";
    let archive = "analytics.public.archive a";
    let cases: [(String, &[&str]); 4] = [
        // The table written first, and written second.
        (
            format!("{c} SELECT * FROM {archive}, c"),
            &["id", "name", "email"],
        ),
        (
            format!("{c} SELECT * FROM c JOIN {archive} ON TRUE"),
            &["email", "id", "name"],
        ),
        // A `USING` column of the table is listed through the merged one.
        (
            format!("{c}, d AS (SELECT id FROM analytics.public.users) SELECT * FROM {archive} JOIN d USING (id)"),
            &["id", "name"],
        ),
        // A `NATURAL` join merges the names the table declares and
        // the other side lists, in the left side's order.
        (
            format!("{c}, d AS (SELECT name, id FROM analytics.public.users) SELECT * FROM d NATURAL JOIN {archive}"),
            &["name", "id"],
        ),
    ];
    for (sql, columns) in cases {
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, USERS_AND_ARCHIVE);
        let (_, body) = with_scope(&plan);
        assert_eq!(
            placed(body, &bindings),
            (upper(columns), false),
            "{sql}\n{plan:#?}"
        );
        assert!(the_star(body).complete, "{sql}");
    }
    // A table the catalog does not know lists none: nothing after it
    // is placed.
    let (plan, _, bindings) = lower_with_catalog_tables(
        &format!("{c} SELECT * FROM analytics.public.elsewhere e, c"),
        USERS_AND_ARCHIVE,
    );
    let (_, body) = with_scope(&plan);
    assert_eq!(placed(body, &bindings), (Vec::new(), true), "{plan:#?}");
}

#[test]
fn a_star_over_one_row_per_match_places_what_the_match_places() {
    let _folding = crate::ir::normalize::default_folding();
    let matched = |keys: &str| {
        format!(
            "SELECT * FROM users MATCH_RECOGNIZE ({keys} ORDER BY id MEASURES FIRST(email) AS fe \
                 ONE ROW PER MATCH PATTERN (up+) DEFINE up AS id > 0)"
        )
    };
    for (keys, columns) in [
        ("", &["fe"][..]),
        ("PARTITION BY name", &["name", "fe"][..]),
    ] {
        let (plan, bindings) = lower_with_bindings(&matched(keys));
        assert_eq!(
            placed(&plan, &bindings),
            (upper(columns), true),
            "{plan:#?}"
        );
    }
}

const THREE_TABLES: &[(&str, &[&str])] = &[
    ("USERS", &["ID", "EMAIL", "NAME"]),
    ("ARCHIVE", &["ID", "NAME"]),
    ("ACCOUNTS", &["ID", "OWNER"]),
];

#[test]
fn a_merged_name_a_source_outside_the_join_also_has_is_ambiguous() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users u";
    let archive = "analytics.public.archive a";
    let accounts = "analytics.public.accounts k";
    // `accounts` declares an `id` the join does not merge.
    for (sql, ambiguous) in [
        (
            format!(
                "SELECT id FROM {users} NATURAL JOIN {archive} JOIN {accounts} ON k.owner = u.email"
            ),
            "id",
        ),
        (
            format!(
                "SELECT id FROM {users} JOIN {archive} USING (id) JOIN {accounts} ON k.owner = u.email"
            ),
            "id",
        ),
        (
            format!("SELECT id FROM {users} JOIN {archive} USING (id), {accounts}"),
            "id",
        ),
        (
            format!(
                "SELECT id FROM {accounts} JOIN ({users} NATURAL JOIN {archive}) ON k.owner = u.email"
            ),
            "id",
        ),
        // The join's sides are tables the catalog does not know: the
        // name is still the join's column and the table's.
        (
            format!("SELECT email FROM elsewhere e JOIN other o USING (email), {users}"),
            "email",
        ),
        // A subquery outside the join lists the name.
        (
            format!(
                "SELECT id FROM {users} JOIN {archive} USING (id), \
                     (SELECT id FROM analytics.public.accounts) z"
            ),
            "id",
        ),
    ] {
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let found = unattributed(&bindings);
        let [(id, name)] = found.as_slice() else {
            panic!("{sql}: expected one column of no source, got {found:?}\n{plan:#?}");
        };
        assert_eq!(name, ambiguous, "{sql}");
        assert!(catalog_ctx.column_is_ambiguous(*id), "{sql}");
    }
    // A later join that merges the name again, a source that lacks
    // the name, a qualified name and a source the catalog does not
    // declare the name on leave it one column.
    for sql in [
        format!("SELECT id FROM {users} JOIN {archive} USING (id), analytics.public.elsewhere z"),
        format!("SELECT id FROM {users} JOIN {archive} USING (id) JOIN {accounts} USING (id)"),
        format!("SELECT id FROM {users} NATURAL JOIN {archive} NATURAL JOIN {accounts}"),
        format!(
            "SELECT name FROM {users} NATURAL JOIN {archive} JOIN {accounts} ON k.owner = u.email"
        ),
        format!(
            "SELECT u.id FROM {users} NATURAL JOIN {archive} JOIN {accounts} ON k.owner = u.email"
        ),
    ] {
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        assert!(unattributed(&bindings).is_empty(), "{sql}\n{plan:#?}");
    }
}

#[test]
fn a_natural_join_over_a_join_merges_the_names_both_sides_list() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users u";
    let archive = "analytics.public.archive a";
    let accounts = "analytics.public.accounts k";
    let cases: [(String, &[&str]); 4] = [
        (
            format!("SELECT * FROM {users} NATURAL JOIN {archive} NATURAL JOIN {accounts}"),
            &["id", "name", "email", "owner"],
        ),
        // The second join merges two names, one of them merged before.
        (
            format!("SELECT * FROM {users} NATURAL JOIN {accounts} NATURAL JOIN {archive}"),
            &["id", "name", "email", "owner"],
        ),
        // A join on the right side.
        (
            format!("SELECT * FROM {accounts} NATURAL JOIN ({users} NATURAL JOIN {archive})"),
            &["id", "owner", "name", "email"],
        ),
        // A `USING` join on the left side.
        (
            format!("SELECT * FROM {users} JOIN {accounts} USING (id) NATURAL JOIN {archive}"),
            &["id", "name", "email", "owner"],
        ),
    ];
    for (sql, columns) in cases {
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        assert_eq!(
            placed(&plan, &bindings),
            (upper(columns), false),
            "{sql}\n{plan:#?}"
        );
        assert!(the_star(&plan).complete, "{sql}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{sql}: {violations:?}");
    }
    // A side with a table the catalog does not know has columns the
    // plan does not: nothing is merged, nothing placed.
    let (plan, _, bindings) = lower_with_catalog_tables(
        &format!("SELECT * FROM {users} NATURAL JOIN elsewhere e NATURAL JOIN {archive}"),
        THREE_TABLES,
    );
    assert_eq!(placed(&plan, &bindings), (Vec::new(), true), "{plan:#?}");
}

#[test]
fn a_join_merges_no_name_a_side_has_several_columns_of() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users u";
    let archive = "analytics.public.archive a";
    let accounts = "analytics.public.accounts k";
    // `users` and `archive` joined on `name` hold two columns `id`.
    for from in [
        format!("{users} JOIN {archive} USING (name) NATURAL JOIN {accounts}"),
        format!("{accounts} NATURAL JOIN ({users} JOIN {archive} USING (name))"),
        format!("{users} JOIN {archive} ON u.name = a.name NATURAL JOIN {accounts}"),
        format!("{accounts} JOIN ({users} NATURAL JOIN {archive}) ON k.owner = u.email NATURAL JOIN {accounts}2"),
        format!("{users} JOIN {archive} USING (name) JOIN {accounts} USING (id)"),
    ] {
        // Every holder keeps the name: read bare, it is ambiguous.
        let sql = format!("SELECT id, id FROM {from}");
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let found = unattributed(&bindings);
        let [(id, name)] = found.as_slice() else {
            panic!("{sql}: expected one column of no source, got {found:?}\n{plan:#?}");
        };
        assert_eq!(name, "id", "{sql}");
        assert!(catalog_ctx.column_is_ambiguous(*id), "{sql}");
        // A star over the join is not complete and places nothing.
        let sql = format!("SELECT * FROM {from}");
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        assert_eq!(
            placed(&plan, &bindings),
            (Vec::new(), true),
            "{sql}\n{plan:#?}"
        );
        assert!(!the_star(&plan).complete, "{sql}");
    }
}

#[test]
fn a_natural_join_merges_the_names_no_side_has_several_columns_of() {
    let _folding = crate::ir::normalize::default_folding();
    // `users` and `archive` joined on `name` hold two columns `id`
    // and one `name`; a second `users` has both, and `email`.
    let from = "analytics.public.users u JOIN analytics.public.archive a USING (name) \
                    NATURAL JOIN analytics.public.users k";
    let sql = format!("SELECT name, email, id, id FROM {from} WHERE email IS NOT NULL");
    let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
    // `id` alone is ambiguous: one column of no source.
    let found = unattributed(&bindings);
    let [(id, name)] = found.as_slice() else {
        panic!("expected one column of no source, got {found:?}\n{plan:#?}");
    };
    assert_eq!(name, "id");
    assert!(catalog_ctx.column_is_ambiguous(*id));
    // The join merges the two other names, in the left side's order.
    let RelPlan::Project { items, input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Filter { input: joined, .. } = input.as_ref() else {
        panic!("expected Filter, got {input:#?}");
    };
    let RelPlan::Join {
        using,
        natural: true,
        ..
    } = joined.as_ref()
    else {
        panic!("expected a NATURAL join, got {joined:#?}");
    };
    let merged: Vec<ColumnId> = using.iter().map(|column| column.merged).collect();
    assert_eq!(
        upper_names(&merged, &bindings),
        upper(&["name", "email"]),
        "{plan:#?}"
    );
    let reads: Vec<Vec<ColumnId>> = items
        .iter()
        .filter_map(|item| match item {
            ProjectItem::Expr(item) => Some(columns_read(&item.expr)),
            ProjectItem::Star(_) => None,
        })
        .collect();
    assert_eq!(
        reads,
        vec![vec![merged[0]], vec![merged[1]], vec![*id], vec![*id]],
        "{plan:#?}"
    );
    assert_eq!(
        columns_read(filter_under_projection(&plan)),
        vec![merged[1]],
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
    // A star over the join is not complete and places nothing.
    let sql = format!("SELECT * FROM {from}");
    let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
    assert_eq!(placed(&plan, &bindings), (Vec::new(), true), "{plan:#?}");
    assert!(!the_star(&plan).complete);
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn a_bare_name_two_sources_list_is_ambiguous_with_no_catalog() {
    let _folding = crate::ir::normalize::default_folding();
    let lowered = |sql: &str| {
        let stmt = parse_one(sql);
        let functions = FunctionCatalog::for_dialect(CatalogDialect::Snowflake);
        let (plan, catalog_ctx, bindings, _) = lower_query_full_with_bindings(
            &stmt,
            sql,
            StrictMode::Permissive,
            &functions,
            &SessionContext::default(),
            None,
        )
        .expect("lower");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{sql}: {violations:?}");
        let sourceless: Vec<(String, bool)> = unattributed(&bindings)
            .into_iter()
            .map(|(column, name)| (name, catalog_ctx.column_is_ambiguous(column)))
            .collect();
        (plan, sourceless)
    };
    let a = "(VALUES (1, 2)) AS a (id, x)";
    let b = "(VALUES (1, 3)) AS b (id, y)";
    // Two sources list the name: one column of no source, ambiguous.
    let cases: [(String, &str); 12] = [
        (format!("SELECT id FROM {a} JOIN {b} ON a.x = b.y"), "id"),
        (format!("SELECT a.x FROM {a}, {b} WHERE id = 1"), "id"),
        (
            "SELECT id FROM (SELECT 1 AS id, 2 AS x) d, (SELECT 1 AS id) e".to_string(),
            "id",
        ),
        (
            "WITH c1 AS (SELECT 1 AS id), c2 AS (SELECT 2 AS id) SELECT id FROM c1, c2".to_string(),
            "id",
        ),
        (
            format!("SELECT id FROM {a} JOIN (SELECT 1 AS id) e ON a.x = e.id"),
            "id",
        ),
        // A merged name another source outside the join lists.
        (
            format!("SELECT id FROM {a} JOIN {b} USING (id), (VALUES (5)) AS c (id)"),
            "id",
        ),
        (
            format!("SELECT id FROM {a} NATURAL JOIN {b} JOIN (SELECT 1 AS id) e ON a.x = 1"),
            "id",
        ),
        // Two table functions known to yield it.
        (
            "SELECT value FROM TABLE(FLATTEN(input => parse_json('[1]'))) f, \
                 TABLE(FLATTEN(input => parse_json('[2]'))) g"
                .to_string(),
            "value",
        ),
        (
            "SELECT value FROM analytics.public.t, LATERAL FLATTEN(input => t.arr) f, \
                 LATERAL FLATTEN(input => f.value) g"
                .to_string(),
            "value",
        ),
        // A source whose alias's column list names it, beside a listing.
        (
            format!("SELECT id FROM {a} JOIN analytics.public.t AS t (id, z) ON a.x = t.z"),
            "id",
        ),
        // A sort key two select items output, each a column of its own.
        (format!("SELECT a.id, b.id FROM {a}, {b} ORDER BY id"), "id"),
        (format!("SELECT * FROM {a}, {b} ORDER BY id"), "id"),
    ];
    for (sql, name) in cases {
        let (plan, sourceless) = lowered(&sql);
        assert_eq!(
            sourceless,
            vec![(name.to_string(), true)],
            "{sql}\n{plan:#?}"
        );
    }
    // A qualified name, a name one source lists, a name a join merges
    // that nothing outside it has, and a name a nested block lists
    // read there: no column of no source.
    for sql in [
        format!("SELECT a.id FROM {a} JOIN {b} ON a.x = b.y"),
        format!("SELECT x FROM {a}, {b}"),
        format!("SELECT id FROM {a} JOIN {b} USING (id)"),
        format!("SELECT id FROM {a} NATURAL JOIN {b}"),
        format!("SELECT (SELECT id FROM {b}) FROM {a}"),
        "SELECT value FROM analytics.public.t, LATERAL FLATTEN(input => t.arr) f".to_string(),
        // A sort key that is the name of one unaliased column item reads
        // that item's column.
        format!("SELECT a.id FROM {a}, {b} ORDER BY id"),
        format!("SELECT a.id, a.id FROM {a}, {b} ORDER BY id"),
    ] {
        let (plan, sourceless) = lowered(&sql);
        assert_eq!(sourceless, vec![], "{sql}\n{plan:#?}");
    }
}

#[test]
fn a_using_name_reads_in_each_side_what_a_bare_read_there_holds() {
    let _folding = crate::ir::normalize::default_folding();
    let users = "analytics.public.users u";
    // What the left and the right column of the join's one `USING`
    // name are: a table's column, a listed one, or no source's, and
    // then absent from the catalog where the side reads a table. A
    // column of no source is no column of its side's input.
    let sides = |from: &str| {
        let sql = format!("SELECT 1 FROM {from} USING (email)");
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let violations: Vec<crate::ir::plan_identity::IdentityCheck> =
            crate::ir::plan_identity::check_plan_identity(&plan, &bindings)
                .into_iter()
                .map(|violation| violation.check)
                .collect();
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Join { using, .. } = input.as_ref() else {
            panic!("expected a join, got {input:#?}");
        };
        let [column] = using.as_slice() else {
            panic!("expected one USING column, got {using:#?}");
        };
        let kind = |id: ColumnId| match bindings.get(id).map(|binding| &binding.origin) {
            Some(ColumnOrigin::Table { .. }) => "table",
            Some(ColumnOrigin::Computed { .. }) => "listed",
            Some(ColumnOrigin::Unattributed { .. }) => match catalog_ctx.column_in_catalog(id) {
                Some(false) => "absent",
                Some(true) | None => "no source",
            },
            Some(
                ColumnOrigin::Merged { .. }
                | ColumnOrigin::SetOp { .. }
                | ColumnOrigin::OuterRef { .. }
                | ColumnOrigin::RecursiveRef { .. }
                | ColumnOrigin::Variable { .. },
            )
            | None => "other",
        };
        let found = (kind(column.left), kind(column.right));
        let undefined = match found {
            ("table" | "listed", "table" | "listed") => Vec::new(),
            _ => vec![crate::ir::plan_identity::IdentityCheck::UsingDefined],
        };
        assert_eq!(violations, undefined, "{sql}");
        found
    };
    // A side that cannot have the name: a table the catalog knows
    // without it, a derived table that lists every column it has.
    for (from, expected) in [
        (
            format!("analytics.public.accounts k JOIN {users}"),
            ("absent", "table"),
        ),
        (
            format!("(SELECT id FROM analytics.public.users) d JOIN {users}"),
            ("no source", "table"),
        ),
        (
            format!("{users} JOIN analytics.public.accounts k"),
            ("table", "absent"),
        ),
        // A side that has it, or could.
        (
            format!("(SELECT id, email FROM analytics.public.users) d JOIN {users}"),
            ("listed", "table"),
        ),
        (format!("elsewhere e JOIN {users}"), ("table", "table")),
    ] {
        assert_eq!(sides(&from), expected, "{from}");
    }
}

#[test]
fn a_natural_join_over_a_side_whose_order_is_not_known_merges_its_names() {
    let _folding = crate::ir::normalize::default_folding();
    // What the outermost join of `from` merges, and the columns of
    // no source `SELECT name, email, id FROM <from>` reads.
    let read = |from: &str| {
        let sql = format!("SELECT name, email, id FROM {from}");
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{sql}: {violations:?}");
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Join {
            using,
            natural: true,
            ..
        } = input.as_ref()
        else {
            panic!("expected a NATURAL join, got {input:#?}");
        };
        let merged: Vec<ColumnId> = using.iter().map(|column| column.merged).collect();
        let sourceless: Vec<(String, bool)> = unattributed(&bindings)
            .into_iter()
            .map(|(column, name)| (name, catalog_ctx.column_is_ambiguous(column)))
            .collect();
        (upper_names(&merged, &bindings), sourceless)
    };
    let users = "analytics.public.users";
    let archive = "analytics.public.archive";
    let id_alone = vec![("id".to_string(), true)];
    // The inner `NATURAL` join leaves `id` unmerged, so the order of
    // its side is not known: the outer one merges `name` and `email`.
    let inner = format!("{users} u JOIN {archive} a USING (name) NATURAL JOIN {users} k");
    let (merged, sourceless) = read(&format!("{inner} NATURAL JOIN {users} z"));
    assert_eq!(merged, upper(&["name", "email"]));
    assert_eq!(sourceless, id_alone);
    // The same side on the right.
    let (merged, sourceless) = read(&format!("{users} z NATURAL JOIN ({inner})"));
    assert_eq!(merged, upper(&["email", "name"]));
    assert_eq!(sourceless, id_alone);
    // A `USING` list in another order than its left side's.
    let (merged, sourceless) = read(&format!(
        "{users} u JOIN {users} a USING (name, email) NATURAL JOIN {users} k"
    ));
    assert_eq!(merged, upper(&["name", "email"]));
    assert_eq!(sourceless, id_alone);
    // A star over either chain places nothing.
    for from in [
        format!("{inner} NATURAL JOIN {users} z"),
        format!("{users} u JOIN {users} a USING (name, email) NATURAL JOIN {users} k"),
    ] {
        let sql = format!("SELECT * FROM {from}");
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        assert_eq!(placed(&plan, &bindings), (Vec::new(), true), "{sql}");
        assert!(!the_star(&plan).complete, "{sql}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{sql}: {violations:?}");
    }
}

#[test]
fn a_natural_join_merges_the_names_a_side_with_an_unlisted_source_has_merged() {
    let _folding = crate::ir::normalize::default_folding();
    // What the outermost join of `from` merges, the columns of no
    // source `SELECT <items> FROM <from>` reads, and what each scan
    // of `accounts` lists.
    let read = |items: &str, from: &str| {
        let sql = format!("SELECT {items} FROM {from}");
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{sql}: {violations:?}");
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let RelPlan::Join {
            using,
            natural: true,
            ..
        } = input.as_ref()
        else {
            panic!("expected a NATURAL join, got {input:#?}");
        };
        let merged: Vec<ColumnId> = using.iter().map(|column| column.merged).collect();
        let sourceless: Vec<(String, bool)> = unattributed(&bindings)
            .into_iter()
            .map(|(column, name)| (name, catalog_ctx.column_is_ambiguous(column)))
            .collect();
        (
            upper_names(&merged, &bindings),
            sourceless,
            scans_of(&plan, &bindings, "accounts"),
        )
    };
    let users = "analytics.public.users";
    let archive = "analytics.public.archive";
    let accounts = "analytics.public.accounts";
    let id_alone = vec![("id".to_string(), true)];
    // `elsewhere` is no table of the catalog. Its join with `archive`
    // holds `name` once whatever else it declares: `users` has one
    // `name`, and the outer join merges the two. `id`, which
    // `archive` and `users` declare, is in no merged list.
    for from in [
        format!("elsewhere e JOIN {archive} a USING (name) NATURAL JOIN {users} k"),
        format!("{archive} a JOIN elsewhere e USING (name) NATURAL JOIN {users} k"),
        format!("(SELECT * FROM elsewhere) e JOIN {archive} a USING (name) NATURAL JOIN {users} k"),
        format!("{users} k NATURAL JOIN (elsewhere e JOIN {archive} a USING (name))"),
        format!("{users} k NATURAL JOIN ({archive} a JOIN elsewhere e USING (name))"),
    ] {
        let (merged, sourceless, _) = read("name, id", &from);
        assert_eq!(merged, upper(&["name"]), "{from}");
        assert_eq!(sourceless, id_alone, "{from}");
    }
    // Both sides hold an unlisted source and merge the name.
    let side = format!("elsewhere e JOIN {archive} a USING (name)");
    let (merged, sourceless, _) = read(
        "name",
        &format!("{side} NATURAL JOIN (otherplace z JOIN {users} k USING (name))"),
    );
    assert_eq!(merged, upper(&["name"]));
    assert_eq!(sourceless, Vec::new());
    // A side that holds the name twice does not have it merged.
    let (merged, sourceless, _) = read(
        "name",
        &format!("{side} CROSS JOIN {archive} z NATURAL JOIN {users} k"),
    );
    assert_eq!(merged, Vec::<String>::new());
    assert_eq!(sourceless, vec![("name".to_string(), true)]);
    // A table known to lack the name is not joined on it, and no
    // read of the name is charged to it.
    let (merged, sourceless, listed) = read("name", &format!("{side} NATURAL JOIN {accounts} k"));
    assert_eq!(merged, Vec::<String>::new());
    assert_eq!(sourceless, Vec::new());
    assert_eq!(listed, vec![Vec::<String>::new()]);
    // A star over the chain places nothing.
    let sql = format!("SELECT * FROM {side} NATURAL JOIN {users} k");
    let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
    assert_eq!(placed(&plan, &bindings), (Vec::new(), true), "{sql}");
    assert!(!the_star(&plan).complete, "{sql}");
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{sql}: {violations:?}");
}

#[test]
fn an_ambiguous_merged_name_is_one_column_at_every_read() {
    let _folding = crate::ir::normalize::default_folding();
    let c = "(SELECT id FROM analytics.public.users) c";
    let d = "(SELECT id FROM analytics.public.archive) d";
    let accounts = "analytics.public.accounts k";
    for sql in [
        format!("SELECT id, id FROM {c} JOIN {d} USING (id), {accounts} WHERE id IS NOT NULL"),
        format!("SELECT id, id FROM {c} NATURAL JOIN {d}, {accounts} WHERE id IS NOT NULL"),
    ] {
        let (plan, catalog_ctx, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let found = unattributed(&bindings);
        let [(id, _)] = found.as_slice() else {
            panic!("{sql}: expected one column of no source, got {found:?}\n{plan:#?}");
        };
        assert!(catalog_ctx.column_is_ambiguous(*id), "{sql}");
        let RelPlan::Project { items, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        let mut reads = columns_read(filter_under_projection(&plan));
        for item in items {
            match item {
                ProjectItem::Expr(item) => reads.extend(columns_read(&item.expr)),
                ProjectItem::Star(_) => {}
            }
        }
        assert_eq!(reads, vec![*id; 3], "{sql}\n{plan:#?}");
    }
}

#[test]
fn a_nested_block_reads_the_merged_column_of_an_enclosing_block() {
    let _folding = crate::ir::normalize::default_folding();
    let from = "analytics.public.users u JOIN analytics.public.archive a USING (name)";
    let nested = "SELECT MAX(k.owner) FROM analytics.public.accounts k WHERE k.owner = name";
    for sql in [
        format!("SELECT ({nested}) FROM {from}"),
        format!("SELECT u.id FROM {from} WHERE EXISTS ({nested})"),
    ] {
        let (plan, _, bindings) = lower_with_catalog_tables(&sql, THREE_TABLES);
        let merged: Vec<ColumnId> = bindings
            .iter()
            .filter(|(_, binding)| {
                binding.display_name.eq_ignore_ascii_case("name")
                    && matches!(binding.origin, ColumnOrigin::Merged { .. })
            })
            .map(|(id, _)| *id)
            .collect();
        let [merged] = merged.as_slice() else {
            panic!("{sql}: expected one merged column, got {merged:?}\n{plan:#?}");
        };
        assert_eq!(outer_refs(&plan), vec![(1, *merged)], "{sql}\n{plan:#?}");
        // `accounts` gains no column `name`.
        assert_eq!(
            scans_of(&plan, &bindings, "accounts"),
            vec![vec!["OWNER".to_string()]],
            "{sql}\n{plan:#?}"
        );
    }
}

#[test]
fn a_pivot_of_unlisted_values_is_open_after_the_columns_it_passes() {
    let _folding = crate::ir::normalize::default_folding();
    let snowflake = crate::dialect::snowflake();
    let pivot = |values: &str| format!("PIVOT (SUM(amount) FOR quarter IN ({values})) AS pv");
    for values in ["ANY", "SELECT quarter FROM orders"] {
        // Over a reference and a later source: the later source's
        // columns follow value columns the plan cannot count.
        let src = format!(
            "WITH c AS (SELECT id, user_id, quarter, amount FROM orders) \
                 SELECT * FROM c {}, (SELECT email FROM users) e",
            pivot(values)
        );
        let (plan, bindings) = lower_as(&src, snowflake.as_ref());
        let (_, body) = with_scope(&plan);
        assert_eq!(
            placed(body, &bindings),
            (upper(&["id", "user_id"]), true),
            "{src}\n{plan:#?}"
        );
        assert!(!the_star(body).complete, "{src}");
        // The pivot's own node says so over an input that lists
        // every column.
        let src = format!(
            "SELECT * FROM (SELECT id, user_id, quarter, amount FROM orders) {}",
            pivot(values)
        );
        let (plan, bindings) = lower_as(&src, snowflake.as_ref());
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected Project, got {plan:#?}");
        };
        assert_eq!(
            placed(input, &bindings),
            (upper(&["id", "user_id"]), true),
            "{src}\n{plan:#?}"
        );
        assert_eq!(
            placed(&plan, &bindings),
            (upper(&["id", "user_id"]), true),
            "{src}"
        );
    }
    // Listed values are counted: the star is complete.
    let src = format!(
        "SELECT * FROM (SELECT id, user_id, quarter, amount FROM orders) {}",
        pivot("'Q1', 'Q2'")
    );
    let (plan, _) = lower_as(&src, snowflake.as_ref());
    let positions = plan.positional_columns();
    assert_eq!(
        (positions.known.len(), positions.rest.is_open()),
        (4, false),
        "{plan:#?}"
    );
    assert!(the_star(&plan).complete);
}

// Each wrapper drops the first column its input places: `id` is the
// first column of its rows.
#[test]
fn a_star_over_a_pivot_places_what_the_pivot_places() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM (SELECT quarter, id, * FROM orders) \
                   PIVOT (SUM(amount) FOR quarter IN ('Q1', 'Q2')) AS pv";
    let (plan, bindings) = lower_as(src, crate::dialect::snowflake().as_ref());
    assert_eq!(
        placed(&plan, &bindings),
        (upper(&["id"]), true),
        "{plan:#?}"
    );
}

#[test]
fn a_star_over_an_unpivot_places_what_the_unpivot_places() {
    let _folding = crate::ir::normalize::default_folding();
    let src = "SELECT * FROM (SELECT amount, id, * FROM orders) \
                   UNPIVOT (v FOR n IN (amount, user_id))";
    let (plan, bindings) = lower_as(src, crate::dialect::snowflake().as_ref());
    assert_eq!(
        placed(&plan, &bindings),
        (upper(&["id"]), true),
        "{plan:#?}"
    );
}

/// The plan under the projections at the root of `plan`.
fn under_projections(plan: &RelPlan) -> &RelPlan {
    match plan {
        RelPlan::Project { input, .. } => under_projections(input),
        RelPlan::Values { .. }
        | RelPlan::Scan { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Explain { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => plan,
    }
}

/// The input of the `PIVOT` or `UNPIVOT` `plan`.
fn wrapped_input(plan: &RelPlan) -> &RelPlan {
    let (RelPlan::Pivot { input, .. } | RelPlan::Unpivot { input, .. }) = plan else {
        panic!("expected a PIVOT or an UNPIVOT, got {plan:#?}");
    };
    input
}

// A PIVOT or UNPIVOT written after a join that merges `USING (id, name)`,
// or the names a NATURAL join's sides share, stands directly over the
// join and passes its columns as a star over the join places them: the
// merged columns first, placed where their order is known, and listed,
// with every later column, where only which they are is.
#[test]
fn a_wrapper_over_a_merging_join_places_what_the_join_places() {
    let _folding = crate::ir::normalize::default_folding();
    let databricks = crate::dialect::databricks();
    const TABLES: &[(&str, &[&str])] = &[
        ("USERS", &["ID", "EMAIL", "NAME"]),
        ("ARCHIVE", &["ID", "NAME", "NOTE"]),
    ];
    let users = "(SELECT id, email, name FROM analytics.public.users) u";
    let archive = "(SELECT id, name, note FROM analytics.public.archive) a";
    let pivot = "PIVOT (MAX(note) FOR email IN ('x' AS x, 'y' AS y)) AS p";
    let unpivot = "UNPIVOT (v FOR k IN (email, note)) AS q";
    // Each join with whether the plan knows the merged columns' order.
    let joins = [
        (format!("{users} JOIN {archive} USING (id, name)"), true),
        (format!("{users} NATURAL JOIN {archive}"), true),
        // Databricks states no order: another than the left side's is
        // not known.
        (format!("{users} JOIN {archive} USING (name, id)"), false),
        // The left side lists its columns without placing them.
        (
            format!("(SELECT * FROM analytics.public.users) u NATURAL JOIN {archive}"),
            false,
        ),
    ];
    for (join, ordered) in &joins {
        for (wrapper, own) in [(pivot, ["x", "y"]), (unpivot, ["k", "v"])] {
            let src = format!("SELECT * FROM {join} {wrapper}");
            let (plan, bindings) =
                lower_under_with_catalog_tables(&src, databricks.as_ref(), TABLES, false);
            let wrapped = under_projections(&plan);
            let RelPlan::Join { merges, .. } = wrapped_input(wrapped) else {
                panic!("{src}: the wrapper is not directly over the join\n{plan:#?}");
            };
            let positions = wrapped.positional_columns();
            let expected = upper(&["id", "name", own[0], own[1]]);
            match ordered {
                true => {
                    assert!(
                        matches!(merges, JoinMerges::Ordered(_)),
                        "{src}: {merges:?}"
                    );
                    assert_eq!(
                        (upper_names(&positions.known, &bindings), positions.rest),
                        (expected, Unplaced::Nothing),
                        "{src}"
                    );
                }
                false => {
                    assert!(
                        matches!(merges, JoinMerges::Unordered(_)),
                        "{src}: {merges:?}"
                    );
                    assert!(positions.known.is_empty(), "{src}: {positions:?}");
                    let listed: Vec<ColumnId> = positions.columns().collect();
                    let mut names = upper_names(&listed, &bindings);
                    names.sort();
                    let mut expected = expected;
                    expected.sort();
                    assert_eq!(names, expected, "{src}");
                }
            }
        }
    }
    // Over tables: the merged columns are placed where the catalog
    // records the order, and nothing past them, a scan placing none.
    for in_order in [true, false] {
        for join in [
            "analytics.public.users u JOIN analytics.public.archive a USING (id, name)",
            "analytics.public.users u NATURAL JOIN analytics.public.archive a",
        ] {
            let src = format!("SELECT * FROM {join} {pivot}");
            let (plan, bindings) =
                lower_under_with_catalog_tables(&src, databricks.as_ref(), TABLES, in_order);
            let wrapped = under_projections(&plan);
            assert!(
                matches!(wrapped_input(wrapped), RelPlan::Join { .. }),
                "{src}"
            );
            let placed = match in_order {
                true => upper(&["id", "name"]),
                false => Vec::new(),
            };
            assert_eq!(
                upper_names(&wrapped.positional_columns().known, &bindings),
                placed,
                "{src}"
            );
        }
    }
}

// T-SQL pivots a parenthesized join group: the pivot stands directly
// over the join, whose columns are its sides'.
#[test]
fn a_pivot_over_a_parenthesized_join_group_wraps_the_join() {
    let _folding = crate::ir::normalize::default_folding();
    let mssql = crate::dialect::mssql();
    let src = "SELECT * FROM (SELECT id, email FROM users) u JOIN \
                   (SELECT id, note FROM archive) a ON u.id = a.id \
                   PIVOT (MAX(note) FOR email IN ([x], [y])) AS p";
    let grouped = "SELECT * FROM ((SELECT id, email FROM users) u JOIN \
                       (SELECT id, note FROM archive) a ON u.id = a.id) \
                       PIVOT (MAX(note) FOR email IN ([x], [y])) AS p";
    for src in [src, grouped] {
        let (plan, bindings) = lower_as(src, mssql.as_ref());
        let wrapped = under_projections(&plan);
        let RelPlan::Join { merges, .. } = wrapped_input(wrapped) else {
            panic!("{src}: the pivot is not over the join\n{plan:#?}");
        };
        assert_eq!(merges, &JoinMerges::none(), "{src}");
        assert_eq!(
            placed(wrapped, &bindings),
            (upper(&["id", "id", "[x]", "[y]"]), false),
            "{src}"
        );
    }
}

// A MATCH_RECOGNIZE with all rows per match over a join that merges
// `USING (id)` passes the columns a star over the join lists: the merged
// `id` once, not each side's.
#[test]
fn match_recognize_over_a_merging_join_passes_what_a_star_lists() {
    let _folding = crate::ir::normalize::default_folding();
    let snowflake = crate::dialect::snowflake();
    let src = "SELECT * FROM (SELECT id, ts FROM a) x JOIN (SELECT id, v FROM b) y \
                   USING (id) MATCH_RECOGNIZE (PARTITION BY id ORDER BY ts \
                   ALL ROWS PER MATCH PATTERN (s) DEFINE s AS v > 0) AS m";
    let (plan, bindings) = lower_as(src, snowflake.as_ref());
    let RelPlan::MatchRecognize {
        input,
        output_columns,
        ..
    } = under_projections(&plan)
    else {
        panic!("expected a MATCH_RECOGNIZE\n{plan:#?}");
    };
    assert!(matches!(input.as_ref(), RelPlan::Join { .. }), "{plan:#?}");
    assert_eq!(
        upper_names(output_columns, &bindings),
        upper(&["id", "ts", "v"])
    );
}

#[test]
fn a_star_over_merged_columns_in_an_order_the_plan_does_not_know_places_none() {
    let _folding = crate::ir::normalize::default_folding();
    let c = "WITH c AS (SELECT id, email, name FROM users), \
                 d AS (SELECT id, email, quarter FROM orders)";
    // Several columns in the order the left side holds them: every
    // dialect lists them so.
    let (plan, bindings) =
        lower_with_bindings(&format!("{c} SELECT * FROM c JOIN d USING (id, email)"));
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["id", "email", "name", "quarter"]), false),
        "{plan:#?}"
    );
    // A `NATURAL` join of sources that list every column merges the
    // names both list, in the left side's order.
    let (plan, bindings) = lower_with_bindings(&format!("{c} SELECT * FROM c NATURAL JOIN d"));
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["id", "email", "name", "quarter"]), false),
        "{plan:#?}"
    );
    let RelPlan::Project { input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::Join { using, natural, .. } = input.as_ref() else {
        panic!("expected Join, got {input:#?}");
    };
    assert!(*natural && using.len() == 2, "{input:#?}");
    // `USING` columns in another order than the left side's: the star
    // lists every column and places none of them.
    let src = format!("{c} SELECT * FROM c JOIN d USING (email, id)");
    let (plan, bindings) = lower_with_bindings(&src);
    let (_, body) = with_scope(&plan);
    assert_eq!(placed(body, &bindings), (vec![], false), "{plan:#?}");
    let star = the_star(body);
    assert_eq!((star.complete, star.unordered, star.unplaced), (true, 4, 0));
    assert!(
        matches!(&body.positional_columns().rest, Unplaced::Listed(listed) if listed.len() == 4),
        "{plan:#?}"
    );
    assert_identity(&plan, &bindings);
    // A `NATURAL` join over a source that does not list every column:
    // the star lists what it can and places none of it.
    let open = "WITH c AS (SELECT id, email, name FROM users), d AS (SELECT * FROM orders)";
    let src = format!("{open} SELECT * FROM c NATURAL JOIN d");
    let (plan, bindings) = lower_with_bindings(&src);
    let (_, body) = with_scope(&plan);
    assert_eq!(placed(body, &bindings), (vec![], true), "{plan:#?}");
    let star = the_star(body);
    assert_eq!(
        (star.complete, star.unordered, star.unplaced),
        (false, 0, 3)
    );
    assert_eq!(body.output_schema().len(), 3);
    // A source before such a join is placed; the join's columns are
    // not.
    for (src, open) in [
        (
            format!("{open}, e AS (SELECT amount FROM orders) SELECT * FROM e, c NATURAL JOIN d"),
            true,
        ),
        (
            format!(
                "{c}, e AS (SELECT amount FROM orders) SELECT * FROM e, c JOIN d USING (email, id)"
            ),
            false,
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(&src);
        let (_, body) = with_scope(&plan);
        assert_eq!(
            placed(body, &bindings),
            (upper(&["amount"]), open),
            "{src}\n{plan:#?}"
        );
    }
}

/// The names of the columns the star over `plan`, a select list, places;
/// whether it is complete; and how many of its items it lists at
/// positions the plan does not know.
fn star_placement(plan: &RelPlan, bindings: &BindingTable) -> (Vec<String>, bool, usize) {
    let star = the_star(plan);
    let (names, _) = placed(plan, bindings);
    (names, star.complete, star.unordered)
}

// A bare star over a `USING` join of several columns lists every column
// of the join. It places the merged columns in the order the dialect
// states: as written (Snowflake), in the left side's order (MySQL), or,
// where it states none, only where the written order is the left
// side's. The left side's order is known only where the catalog records
// its table's order; otherwise none of the merged columns, nor any
// after them, is placed.
#[test]
fn a_star_over_several_using_columns_places_them_only_in_an_order_the_plan_knows() {
    let _folding = crate::ir::normalize::default_folding();
    let (snowflake, mysql) = (crate::dialect::snowflake(), crate::dialect::mysql());
    let databricks = crate::dialect::databricks();
    let join = |names: &str| {
        format!(
            "SELECT * FROM analytics.public.users u \
                 JOIN analytics.public.archive a USING ({names})"
        )
    };
    let every = ["id", "name", "email"].len();
    // (dialect, the catalog records the order, USING list, placed, unordered)
    type Case<'d> = (&'d dyn Dialect, bool, &'d str, &'d [&'d str], usize);
    let cases: [Case<'_>; 9] = [
        (
            databricks.as_ref(),
            true,
            "id, name",
            &["id", "name", "email"],
            0,
        ),
        (databricks.as_ref(), true, "name, id", &[], every),
        (
            mysql.as_ref(),
            true,
            "name, id",
            &["id", "name", "email"],
            0,
        ),
        (
            snowflake.as_ref(),
            true,
            "name, id",
            &["name", "id", "email"],
            0,
        ),
        (databricks.as_ref(), false, "id, name", &[], every),
        (databricks.as_ref(), false, "name, id", &[], every),
        (mysql.as_ref(), false, "name, id", &[], every),
        // The merged columns are placed as written; the table's own
        // columns are not.
        (snowflake.as_ref(), false, "name, id", &["name", "id"], 1),
        (snowflake.as_ref(), false, "id, name", &["id", "name"], 1),
    ];
    for (dialect, in_order, names, placed_names, unordered) in cases {
        let src = join(names);
        let (plan, bindings) =
            lower_under_with_catalog_tables(&src, dialect, USERS_AND_ARCHIVE, in_order);
        assert_identity(&plan, &bindings);
        assert_eq!(
            star_placement(&plan, &bindings),
            (upper(placed_names), true, unordered),
            "{} {in_order} {src}\n{plan:#?}",
            dialect.name()
        );
        let positions = plan.positional_columns();
        assert!(
            positions.lists_every_column() && positions.count() == Some(every),
            "{} {in_order} {src}: {positions:?}",
            dialect.name()
        );
    }
    // A reference over a table whose order is not known lists its
    // columns without placing them: neither are the merged columns.
    let src = "WITH c AS (SELECT * FROM analytics.public.users) \
                   SELECT * FROM c JOIN analytics.public.archive a USING (id, name)";
    let (plan, bindings) =
        lower_under_with_catalog_tables(src, databricks.as_ref(), USERS_AND_ARCHIVE, false);
    assert_identity(&plan, &bindings);
    let (_, body) = with_scope(&plan);
    assert_eq!(
        star_placement(body, &bindings),
        (vec![], true, every),
        "{plan:#?}"
    );
    // A left side that does not list its columns: the order of the
    // merged columns is not known.
    let src = "WITH c AS (SELECT * FROM t) \
                   SELECT * FROM c JOIN analytics.public.archive a USING (name, id)";
    let (plan, bindings) =
        lower_under_with_catalog_tables(src, mysql.as_ref(), USERS_AND_ARCHIVE, true);
    let (_, body) = with_scope(&plan);
    assert_eq!(placed(body, &bindings), (vec![], true), "{plan:#?}");
    assert!(!the_star(body).complete, "{plan:#?}");
}

// A `NATURAL` join lists the names both sides hold in the left side's
// order, in every dialect: a star places them where the catalog
// records that order. Where the plan knows which columns the join
// merges, the star over it is complete; where a side's columns are
// not all known, it is not.
#[test]
fn a_star_over_a_natural_join_places_its_merged_columns_only_in_an_order_the_plan_knows() {
    let _folding = crate::ir::normalize::default_folding();
    let (snowflake, databricks) = (crate::dialect::snowflake(), crate::dialect::databricks());
    let users = "analytics.public.users u";
    let archive = "analytics.public.archive a";
    let accounts = "analytics.public.accounts k";
    // (dialect, the catalog records the order, FROM, placed, unordered)
    type Case<'d> = (&'d dyn Dialect, bool, String, &'d [&'d str], usize);
    let cases: [Case<'_>; 5] = [
        (
            databricks.as_ref(),
            true,
            format!("{users} NATURAL JOIN {archive}"),
            &["id", "name", "email"],
            0,
        ),
        (
            databricks.as_ref(),
            false,
            format!("{users} NATURAL JOIN {archive}"),
            &[],
            3,
        ),
        (
            snowflake.as_ref(),
            false,
            format!("{users} NATURAL JOIN {archive}"),
            &[],
            3,
        ),
        // The left side's merged columns are not in an order the plan
        // knows: the join's columns are known, their order is not.
        (
            databricks.as_ref(),
            true,
            format!("{users} JOIN {archive} USING (name, id) NATURAL JOIN {accounts}"),
            &[],
            4,
        ),
        (
            snowflake.as_ref(),
            true,
            format!("{users} JOIN {archive} USING (name, id) NATURAL JOIN {accounts}"),
            &["id", "name", "email", "owner"],
            0,
        ),
    ];
    for (dialect, in_order, from, placed_names, unordered) in cases {
        let src = format!("SELECT * FROM {from}");
        let (plan, bindings) =
            lower_under_with_catalog_tables(&src, dialect, THREE_TABLES, in_order);
        assert_identity(&plan, &bindings);
        assert_eq!(
            star_placement(&plan, &bindings),
            (upper(placed_names), true, unordered),
            "{} {in_order} {src}\n{plan:#?}",
            dialect.name()
        );
    }
    // A side with a table the catalog does not know: which columns
    // the join merges is not known, and the star is not complete.
    for in_order in [true, false] {
        let src = format!("SELECT * FROM {users} NATURAL JOIN elsewhere e");
        let (plan, bindings) =
            lower_under_with_catalog_tables(&src, databricks.as_ref(), THREE_TABLES, in_order);
        assert_identity(&plan, &bindings);
        let star = the_star(&plan);
        assert!(!star.complete && star.unordered == 0, "{src}\n{plan:#?}");
        assert_eq!(placed(&plan, &bindings), (vec![], true), "{src}");
    }
}

// A name read through a binding or a derived table over a star that
// lists every column of a merging join, in whatever order, is no
// column of the body where the star does not list it. Over a `NATURAL`
// join with a table the catalog does not know, a name the other side
// is known to lack is that table's column.
#[test]
fn a_name_a_star_over_a_merging_join_does_not_list_is_no_column_of_the_body() {
    let _folding = crate::ir::normalize::default_folding();
    let databricks = crate::dialect::databricks();
    let users = "analytics.public.users u";
    let archive = "analytics.public.archive a";
    let slot = |body: &str, name: &str, in_order: bool| {
        let sql = format!("WITH c AS ({body}) SELECT r.{name} FROM c r");
        let (plan, bindings) =
            lower_under_with_catalog_tables(&sql, databricks.as_ref(), THREE_TABLES, in_order);
        assert_identity(&plan, &bindings);
        let (ctes, query) = with_scope(&plan);
        let (reads, _) = item_reads_and_input(query);
        let [r] = cte_refs(query)[..] else {
            panic!("{sql}: expected one reference, got {plan:#?}");
        };
        let RelPlan::CteRef { columns, .. } = r else {
            panic!("{sql}: expected a CteRef, got {r:#?}");
        };
        // A column the reference lists is at its slot; any other is
        // demanded through it.
        let at = columns
            .iter()
            .position(|column| *column == reads[0])
            .unwrap_or_else(|| slot_demanded_at(r, reads[0]));
        let through_binding = ctes[0].slot_columns.get(at).copied();
        let sql = format!("SELECT r.{name} FROM ({body}) r");
        let (plan, bindings) =
            lower_under_with_catalog_tables(&sql, databricks.as_ref(), THREE_TABLES, in_order);
        assert_identity(&plan, &bindings);
        let (reads, input) = item_reads_and_input(&plan);
        let RelPlan::DerivedTable {
            columns,
            body_columns,
            ..
        } = input
        else {
            panic!("{sql}: expected a DerivedTable, got {input:#?}");
        };
        let through_derived = columns
            .iter()
            .position(|column| *column == reads[0])
            .and_then(|at| body_columns.get(at).copied());
        assert_eq!(through_binding, through_derived, "{body} {name} {in_order}");
        through_binding
    };
    for in_order in [true, false] {
        for body in [
            format!("SELECT * FROM {users} JOIN {archive} USING (name, id)"),
            format!("SELECT * FROM {users} JOIN {archive} USING (id, name)"),
            format!("SELECT * FROM {users} NATURAL JOIN {archive}"),
        ] {
            assert_eq!(
                slot(&body, "nosuch", in_order),
                Some(SlotColumn::Absent),
                "{body} {in_order}"
            );
            assert!(
                matches!(slot(&body, "email", in_order), Some(SlotColumn::Column(_))),
                "{body} {in_order}"
            );
        }
        // The catalog lists every column of `users`, without `nosuch`:
        // `elsewhere` is the only FROM item of the body that could hold
        // it, through a binding as through a derived table.
        let body = format!("SELECT * FROM {users} NATURAL JOIN elsewhere e");
        let of_elsewhere = |plan: &RelPlan, bindings: &BindingTable, slot: Option<SlotColumn>| {
            let origin = slot
                .and_then(SlotColumn::column)
                .and_then(|column| bindings.get(column))
                .map(|binding| &binding.origin);
            matches!(origin, Some(ColumnOrigin::Table { table_node, column, .. })
                if Some(*table_node) == scan_of(plan, "elsewhere")
                    && column.text().eq_ignore_ascii_case("nosuch"))
        };
        let sql = format!("WITH c AS ({body}) SELECT r.nosuch FROM c r");
        let (plan, bindings) =
            lower_under_with_catalog_tables(&sql, databricks.as_ref(), THREE_TABLES, in_order);
        assert_identity(&plan, &bindings);
        let (ctes, query) = with_scope(&plan);
        let (reads, _) = item_reads_and_input(query);
        let [r] = cte_refs(query)[..] else {
            panic!("{sql}: expected one reference, got {plan:#?}");
        };
        let RelPlan::CteRef { columns, .. } = r else {
            panic!("{sql}: expected a CteRef, got {r:#?}");
        };
        let at = columns
            .iter()
            .position(|column| *column == reads[0])
            .unwrap_or_else(|| slot_demanded_at(r, reads[0]));
        let through_binding = ctes[0].slot_columns.get(at).copied();
        assert!(
            of_elsewhere(&plan, &bindings, through_binding),
            "{sql} {in_order}\n{plan:#?}"
        );
        let sql = format!("SELECT r.nosuch FROM ({body}) r");
        let (plan, bindings) =
            lower_under_with_catalog_tables(&sql, databricks.as_ref(), THREE_TABLES, in_order);
        assert_identity(&plan, &bindings);
        let (reads, input) = item_reads_and_input(&plan);
        let RelPlan::DerivedTable {
            columns,
            body_columns,
            ..
        } = input
        else {
            panic!("{sql}: expected a DerivedTable, got {input:#?}");
        };
        let through_derived = columns
            .iter()
            .position(|column| *column == reads[0])
            .and_then(|at| body_columns.get(at).copied());
        assert!(
            of_elsewhere(&plan, &bindings, through_derived),
            "{sql} {in_order}\n{plan:#?}"
        );
    }
}

#[test]
fn a_star_over_rows_wider_than_their_alias_list_is_not_complete() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings("SELECT * FROM (VALUES (1, 'a', 'b')) v(x)");
    assert_eq!(placed(&plan, &bindings), (upper(&["x"]), true), "{plan:#?}");
    let star = the_star(&plan);
    assert!(!star.complete && star.unplaced == 0, "{plan:#?}");
    // Every column named: the star is complete.
    let (plan, bindings) = lower_with_bindings("SELECT * FROM (VALUES (1, 'a')) v(x, y)");
    assert_eq!(placed(&plan, &bindings), (upper(&["x", "y"]), false));
    assert!(the_star(&plan).complete);
}

#[test]
fn a_connect_by_block_places_what_its_select_list_places() {
    let _folding = crate::ir::normalize::default_folding();
    let snowflake = crate::dialect::snowflake();
    let tail = "START WITH id = 1 CONNECT BY PRIOR id = id";
    for (src, expected) in [
        (
            format!("SELECT id, email FROM users {tail}"),
            (upper(&["id", "email"]), false),
        ),
        (
            format!("SELECT *, upper(email) AS u FROM users {tail}"),
            (vec![], true),
        ),
        (
            format!("SELECT id, * FROM users {tail}"),
            (upper(&["id"]), true),
        ),
    ] {
        let (plan, bindings) = lower_as(&src, snowflake.as_ref());
        // The traversal stands over the FROM, below the select list.
        assert!(
            matches!(
                &plan,
                RelPlan::Project { input, .. } if matches!(input.as_ref(), RelPlan::ConnectBy { .. })
            ),
            "{src}\n{plan:#?}"
        );
        assert_eq!(placed(&plan, &bindings), expected, "{src}");
    }
    // A declared name over the block is paired with no column the
    // block does not place.
    let (plan, _) = lower_as(
        &format!("WITH c(p) AS (SELECT *, upper(email) AS u FROM users {tail}) SELECT p FROM c"),
        snowflake.as_ref(),
    );
    let (ctes, _) = with_scope(&plan);
    assert_eq!(ctes[0].slot_columns[0], SlotColumn::Unknown, "{plan:#?}");
}

#[test]
fn the_items_an_incomplete_star_produced_are_not_placed() {
    let _folding = crate::ir::normalize::default_folding();
    let snowflake = crate::dialect::snowflake();
    for src in [
        "SELECT * RENAME (id AS user_id), name FROM users",
        "SELECT * REPLACE (upper(email) AS email), name FROM users",
    ] {
        let (plan, bindings) = lower_as(src, snowflake.as_ref());
        let star = the_star(&plan);
        assert!(!star.complete, "{src}");
        assert_eq!(star.unplaced, 1, "{src}\n{plan:#?}");
        assert_eq!(plan.output_schema().len(), 2, "{src}\n{plan:#?}");
        assert_eq!(placed(&plan, &bindings), (vec![], true), "{src}");
    }
    // A star over a table and a binding lists the binding's columns
    // only, wherever the table's fall.
    let (plan, bindings) = lower_with_bindings(
        "WITH c AS (SELECT email AS m FROM archive) \
             SELECT * FROM users u JOIN c ON c.m = u.email",
    );
    let (_, body) = with_scope(&plan);
    let star = the_star(body);
    assert!(!star.complete && star.unplaced == 1, "{plan:#?}");
    assert_eq!(placed(body, &bindings), (vec![], true), "{plan:#?}");
    assert_eq!(placed(&plan, &bindings), (vec![], true));
}

#[test]
fn a_star_over_one_reference_places_the_columns_the_reference_places() {
    let _folding = crate::ir::normalize::default_folding();
    // `c` places `id`; what its own star yields follows.
    let c = "WITH c AS (SELECT id, * FROM users)";
    for (src, expected, unplaced) in [
        (format!("{c} SELECT * FROM c"), vec!["id"], 0),
        (format!("{c} SELECT c.*, 1 AS one FROM c"), vec!["id"], 0),
        (
            format!("{c} SELECT 1 AS one, * FROM c"),
            vec!["one", "id"],
            0,
        ),
        // A source written after `c` cannot move what `c` places.
        (
            format!("{c} SELECT * FROM c JOIN archive a ON a.id = c.id"),
            vec!["id"],
            0,
        ),
        (format!("{c} SELECT * EXCLUDE (id) FROM c"), vec![], 0),
    ] {
        let (plan, bindings) = lower_as(&src, crate::dialect::snowflake().as_ref());
        let (_, body) = with_scope(&plan);
        assert_eq!(placed(body, &bindings), (upper(&expected), true), "{src}");
        assert_eq!(the_star(body).unplaced, unplaced, "{src}\n{plan:#?}");
    }
    let (plan, bindings) = lower_with_bindings("SELECT * FROM (SELECT email, * FROM users) d(a)");
    assert_eq!(placed(&plan, &bindings), (upper(&["a"]), true), "{plan:#?}");
    // A declared name is the column at its position, whatever the
    // body's column there.
    let (plan, bindings) =
        lower_with_bindings("WITH c(p, q) AS (SELECT id, * FROM users) SELECT * FROM c");
    let (_, body) = with_scope(&plan);
    assert_eq!(
        placed(body, &bindings),
        (upper(&["p", "q"]), true),
        "{plan:#?}"
    );
}

#[test]
fn a_plan_of_each_kind_places_its_columns() {
    let _folding = crate::ir::normalize::default_folding();
    let postgres = postgres();
    let (plan, bindings) = lower_with_bindings("VALUES (1, 2)");
    let (names, open) = placed(&plan, &bindings);
    assert_eq!((names.len(), open), (2, false), "{plan:#?}");
    // A set operation has a column per position; it is open where
    // every branch is.
    for (src, columns, open) in [
        (
            "SELECT id, name FROM archive UNION ALL SELECT *, upper(email) AS u FROM users",
            vec!["id", "name"],
            false,
        ),
        (
            "SELECT *, upper(email) AS u FROM users UNION ALL SELECT id, name FROM archive",
            vec!["id", "name"],
            false,
        ),
        (
            "SELECT * FROM users UNION ALL SELECT id, name FROM archive",
            vec!["id", "name"],
            false,
        ),
        (
            "SELECT * FROM users UNION ALL SELECT * FROM archive",
            vec![],
            true,
        ),
        (
            "SELECT email, * FROM users UNION ALL SELECT name, * FROM archive",
            vec!["email"],
            true,
        ),
        (
            "SELECT id FROM archive UNION ALL SELECT id FROM users",
            vec!["id"],
            false,
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        assert_eq!(
            placed(&plan, &bindings),
            (upper(&columns), open),
            "{src}\n{plan:#?}"
        );
    }
    // A `RETURNING` list places its items up to its first star.
    for (list, columns, open) in [
        ("id, email", vec!["id", "email"], false),
        ("id, *, email", vec!["id"], true),
        ("*, id", vec![], true),
    ] {
        let src = format!("DELETE FROM users WHERE id = 1 RETURNING {list}");
        let (plan, bindings) = lower_as(&src, postgres.as_ref());
        assert_eq!(placed(&plan, &bindings), (upper(&columns), open), "{src}");
    }
    // A derived table places its alias names and its body's columns.
    for (from, columns, open) in [
        (
            "(SELECT id, email FROM users) d",
            vec!["id", "email"],
            false,
        ),
        (
            "(SELECT id, email FROM users) d(a)",
            vec!["a", "email"],
            false,
        ),
        (
            "(SELECT *, upper(email) AS u FROM users) d(p)",
            vec!["p"],
            true,
        ),
        ("(SELECT *, upper(email) AS u FROM users) d", vec![], true),
        ("(SELECT email, * FROM users) d", vec!["email"], true),
    ] {
        let src = format!("SELECT 1 FROM {from}");
        let (plan, bindings) = lower_with_bindings(&src);
        let RelPlan::Project { input, .. } = &plan else {
            panic!("expected a projection: {plan:#?}");
        };
        assert_eq!(
            placed(input, &bindings),
            (upper(&columns), open),
            "{src}\n{plan:#?}"
        );
    }
    // A source lists what was read of it, in the order read.
    let (plan, bindings) = lower_with_bindings("SELECT name, id FROM users");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected a projection: {plan:#?}");
    };
    assert_eq!(placed(input, &bindings), (vec![], true));
}

/// The inputs of each output column of the set operation `plan`, by
/// display name.
fn set_operation_inputs(plan: &RelPlan, bindings: &BindingTable) -> Vec<Vec<String>> {
    let RelPlan::SetOp { columns, .. } = plan else {
        panic!("expected SetOp, got {plan:#?}");
    };
    columns
        .iter()
        .map(|column| column.output)
        .map(|column| {
            let Some(ColumnOrigin::SetOp { inputs }) = bindings.get(column).map(|b| &b.origin)
            else {
                panic!("expected a set-operation column: {plan:#?}");
            };
            upper_names(inputs, bindings)
        })
        .collect()
}

#[test]
fn a_set_operation_pairs_its_branches_by_the_positions_they_place() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, inputs) in [
        (
            "SELECT id, name FROM archive UNION ALL SELECT *, upper(email) AS u FROM users",
            vec![vec!["id"], vec!["name"]],
        ),
        (
            "SELECT *, upper(email) AS u FROM users UNION ALL SELECT id, name FROM archive",
            vec![vec!["id"], vec!["name"]],
        ),
        (
            "SELECT id, name FROM archive UNION ALL SELECT *, upper(email) AS u FROM users \
                 UNION ALL SELECT id, email FROM users",
            vec![vec!["id", "id"], vec!["name", "email"]],
        ),
        (
            "SELECT email FROM archive UNION ALL SELECT email, * FROM users",
            vec![vec!["email", "email"]],
        ),
        (
            "SELECT id, name FROM archive EXCEPT SELECT id, email FROM users",
            vec![vec!["id", "id"], vec!["name", "email"]],
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let expected: Vec<Vec<String>> = inputs.iter().map(|i| upper(i)).collect();
        assert_eq!(
            set_operation_inputs(&plan, &bindings),
            expected,
            "{src}\n{plan:#?}"
        );
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_set_operation_has_as_many_columns_as_its_first_branch_that_lists_them_all() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, arity, open) in [
        // The second branch lists every column: one, though the
        // first places two.
        (
            "SELECT id, name, * FROM users UNION ALL SELECT id FROM archive",
            1,
            false,
        ),
        // The first that does decides, not the widest.
        (
            "SELECT * FROM users UNION ALL SELECT id FROM archive \
                 UNION ALL SELECT id, name FROM archive",
            1,
            false,
        ),
        // No branch lists every column: as many as any branch places.
        (
            "SELECT id, * FROM users UNION ALL SELECT id, name, * FROM archive",
            2,
            true,
        ),
    ] {
        let (plan, bindings) = lower_with_bindings(src);
        let positions = plan.positional_columns();
        assert_eq!(
            (positions.known.len(), positions.rest.is_open()),
            (arity, open),
            "{src}\n{plan:#?}"
        );
        assert_eq!(set_operation_inputs(&plan, &bindings).len(), arity, "{src}");
    }
}

#[test]
fn an_ordinal_names_a_column_a_star_takes_from_a_reference_that_places_it() {
    let _folding = crate::ir::normalize::default_folding();
    // The star's first column is the first column of `c`, which `c`
    // places: `GROUP BY 1` names it.
    let (plan, _) = lower_with_bindings(
        "WITH c AS (SELECT id, * FROM users) SELECT *, count(*) AS n FROM c GROUP BY 1",
    );
    let (_, body) = with_scope(&plan);
    let RelPlan::Project { input, .. } = body else {
        panic!("expected Project, got {body:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate, got {input:#?}");
    };
    assert!(
        matches!(
            keys[..],
            [GroupKey {
                expr: ScalarExpr::Column { .. },
                ..
            }]
        ),
        "{plan:#?}"
    );
    // A star whose first source places none names no column.
    let (plan, _) = lower_with_bindings("SELECT *, count(*) AS n FROM users GROUP BY 1");
    let RelPlan::Project { input, .. } = &plan else {
        panic!("expected Project, got {plan:#?}");
    };
    let RelPlan::Aggregate {
        grouping: GroupingSpec::Standard(keys),
        ..
    } = input.as_ref()
    else {
        panic!("expected an Aggregate, got {input:#?}");
    };
    assert!(
        matches!(
            keys[..],
            [GroupKey {
                expr: ScalarExpr::Opaque { .. },
                ..
            }]
        ),
        "{plan:#?}"
    );
}

/// The slots of the first binding of `src`: each one's name and the
/// name of the body column it is paired with.
fn binding_slots(src: &str) -> (Vec<(String, Option<String>)>, RelPlan, BindingTable) {
    let (plan, bindings) = lower_as(src, postgres().as_ref());
    let (ctes, _) = with_scope(&plan);
    let binding = &ctes[0];
    let slots = binding
        .output_columns
        .iter()
        .zip(&binding.slot_columns)
        .map(|(output, body)| {
            let name = |column: ColumnId| upper_names(&[column], &bindings).remove(0);
            (name(*output), body.column().map(name))
        })
        .collect();
    (slots, plan, bindings)
}

fn slot(name: &str, body: Option<&str>) -> (String, Option<String>) {
    (name.to_ascii_uppercase(), body.map(str::to_ascii_uppercase))
}

#[test]
fn a_declared_name_takes_the_body_column_at_its_position() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, expected) in [
        (
            "WITH c(a, b) AS (SELECT id, email FROM users) SELECT a FROM c",
            vec![slot("a", Some("id")), slot("b", Some("email"))],
        ),
        // The position of `u` is not known: no name takes it, and it
        // stays readable under its own.
        (
            "WITH c(p) AS (SELECT *, upper(email) AS u FROM users) SELECT p FROM c",
            vec![slot("p", None), slot("u", Some("u"))],
        ),
        // A name at a position the star holds is the star's source's
        // column there, past the item before it.
        (
            "WITH c(a, b) AS (SELECT email, * FROM users) SELECT a FROM c",
            vec![slot("a", Some("email")), slot("b", Some("$1"))],
        ),
        (
            "WITH c AS (SELECT *, upper(email) AS u FROM users) SELECT u FROM c",
            vec![slot("u", Some("u"))],
        ),
        (
            "WITH w(a, b) AS (DELETE FROM users WHERE id = 1 RETURNING *, upper(email) AS u) \
                 SELECT a, b FROM w",
            vec![slot("a", None), slot("b", None), slot("u", Some("u"))],
        ),
        (
            "WITH w(a, b) AS (DELETE FROM users WHERE id = 1 RETURNING email, *) \
                 SELECT a, b FROM w",
            vec![slot("a", Some("email")), slot("b", None)],
        ),
        (
            "WITH c(a, b, c) AS (SELECT id FROM users) SELECT a FROM c",
            vec![slot("a", Some("id")), slot("b", None), slot("c", None)],
        ),
    ] {
        let (slots, plan, bindings) = binding_slots(src);
        assert_eq!(slots, expected, "{src}\n{plan:#?}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_recursive_binding_pairs_its_anchor_and_its_step_by_position() {
    let _folding = crate::ir::normalize::default_folding();
    for (src, expected, stepped) in [
        (
            "WITH RECURSIVE r(p, q) AS (SELECT id, email FROM users \
                 UNION ALL SELECT p, q FROM r) SELECT p FROM r",
            vec![slot("p", Some("id")), slot("q", Some("email"))],
            vec![Some("p"), Some("q")],
        ),
        (
            "WITH RECURSIVE r(p) AS (SELECT *, upper(email) AS u FROM users \
                 UNION ALL SELECT p FROM r) SELECT p FROM r",
            vec![slot("p", None)],
            vec![Some("p")],
        ),
        // `u` is kept by name: the step's first column is not it.
        (
            "WITH RECURSIVE r AS (SELECT *, upper(email) AS u FROM users \
                 UNION ALL SELECT u FROM r) SELECT u FROM r",
            vec![slot("u", Some("u"))],
            vec![None],
        ),
        (
            "WITH RECURSIVE r(p, q) AS (SELECT id, name FROM archive \
                 UNION ALL SELECT u2.*, upper(u2.email) AS u FROM users u2 JOIN r ON r.p = u2.id) \
                 SELECT p FROM r",
            vec![slot("p", Some("id")), slot("q", Some("name"))],
            vec![None, None],
        ),
    ] {
        let (slots, plan, bindings) = binding_slots(src);
        let (ctes, _) = with_scope(&plan);
        let explicit = expected.len();
        assert_eq!(slots[..explicit], expected[..], "{src}\n{plan:#?}");
        let step: Vec<Option<String>> = crate::ir::pairing::step_columns(&ctes[0])
            .into_iter()
            .map(|column| column.map(|c| upper_names(&[c], &bindings).remove(0)))
            .collect();
        let stepped: Vec<Option<String>> = stepped
            .iter()
            .map(|s| s.map(str::to_ascii_uppercase))
            .collect();
        assert_eq!(step[..explicit], stepped[..], "{src}\n{plan:#?}");
        // No name these statements demand is a column the anchor
        // places: such a slot has no step column.
        assert!(step[explicit..].iter().all(Option::is_none), "{src}");
        // The inputs of a slot's column are the columns paired.
        for (at, output) in ctes[0].output_columns[..explicit].iter().enumerate() {
            let Some(ColumnOrigin::SetOp { inputs }) = bindings.get(*output).map(|b| &b.origin)
            else {
                panic!("expected a set-operation column: {plan:#?}");
            };
            let paired: Vec<String> = [expected[at].1.clone(), stepped[at].clone()]
                .into_iter()
                .flatten()
                .collect();
            assert_eq!(upper_names(inputs, &bindings), paired, "{src} slot {at}");
        }
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_step_column_is_not_paired_with_a_demanded_slot_by_index() {
    let _folding = crate::ir::normalize::default_folding();
    let (plan, bindings) = lower_with_bindings(
        "WITH RECURSIVE r AS (SELECT * FROM users UNION ALL SELECT 1 AS one, email FROM r) \
             SELECT name FROM r",
    );
    let (ctes, _) = with_scope(&plan);
    assert_eq!(
        upper_names(&ctes[0].output_columns, &bindings),
        upper(&["email", "name"]),
        "{plan:#?}"
    );
    assert_eq!(crate::ir::pairing::step_columns(&ctes[0]), vec![None, None]);
}

#[test]
fn a_name_demanded_of_a_recursive_binding_is_the_position_its_anchor_places_it_at() {
    let _folding = crate::ir::normalize::default_folding();
    let named = |columns: &[Option<ColumnId>], bindings: &BindingTable| -> Vec<Option<String>> {
        columns
            .iter()
            .map(|column| column.map(|c| upper_names(&[c], bindings).remove(0)))
            .collect()
    };
    let slots = |binding: &CteBinding| -> Vec<Option<ColumnId>> {
        binding
            .slot_columns
            .iter()
            .map(|slot| slot.column())
            .collect()
    };
    let some = |name: &str| Some(name.to_ascii_uppercase());
    let step = "SELECT u2.id, upper(u2.email) AS shouted FROM users u2 JOIN r ON r.p = u2.id";

    // `name` is the anchor's second column: the slot is that position.
    let (plan, bindings) = lower_with_bindings(&format!(
        "WITH RECURSIVE r(p) AS (SELECT id, name FROM archive UNION ALL {step}) \
             SELECT name FROM r"
    ));
    let (ctes, _) = with_scope(&plan);
    assert_eq!(
        upper_names(&ctes[0].output_columns, &bindings),
        upper(&["p", "name"]),
        "{plan:#?}"
    );
    assert_eq!(
        named(&slots(&ctes[0]), &bindings),
        [some("id"), some("name")],
        "{plan:#?}"
    );
    assert_eq!(
        named(&crate::ir::pairing::step_columns(&ctes[0]), &bindings),
        [some("id"), some("shouted")],
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");

    // Only the anchor's star could expose `name`: it has no position,
    // and the open anchor may hold it, so its slot is not known. The
    // declared name is the star's first column, of `archive`.
    let (plan, bindings) = lower_with_bindings(&format!(
        "WITH RECURSIVE r(p) AS (SELECT * FROM archive UNION ALL {step}) SELECT name FROM r"
    ));
    let (ctes, _) = with_scope(&plan);
    assert_eq!(
        named(&slots(&ctes[0]), &bindings),
        [some("$1"), None],
        "{plan:#?}"
    );
    assert_eq!(ctes[0].slot_columns[1], SlotColumn::Unknown, "{plan:#?}");
    assert_eq!(
        named(&crate::ir::pairing::step_columns(&ctes[0]), &bindings),
        [some("id"), None],
        "{plan:#?}"
    );
}

/// The columns of the one derived table of `plan`, each with the
/// name of the body column it is paired with.
fn derived_columns(plan: &RelPlan, bindings: &BindingTable) -> Vec<(String, Option<String>)> {
    struct Derived<'p>(Vec<&'p RelPlan>);
    impl<'p> RelPlanVisitor<'p> for Derived<'p> {
        fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
            if let RelPlan::DerivedTable { .. } = plan {
                self.0.push(plan);
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut found = Derived(Vec::new());
    found.visit_rel_plan(plan);
    let [RelPlan::DerivedTable {
        columns,
        body_columns,
        ..
    }] = found.0[..]
    else {
        panic!("expected one derived table: {plan:#?}");
    };
    let name = |column: ColumnId| upper_names(&[column], bindings).remove(0);
    columns
        .iter()
        .zip(body_columns)
        .map(|(column, body)| (name(*column), body.column().map(name)))
        .collect()
}

#[test]
fn a_derived_table_alias_takes_the_body_column_at_its_position() {
    let _folding = crate::ir::normalize::default_folding();
    let body = "(SELECT *, upper(email) AS u FROM users)";
    for (src, expected) in [
        (
            "SELECT d.a FROM (SELECT id, email FROM users) AS d(a, b)".to_string(),
            vec![slot("a", Some("id")), slot("b", Some("email"))],
        ),
        (
            format!("SELECT d.p FROM {body} d(p)"),
            vec![slot("p", None), slot("u", Some("u"))],
        ),
        (
            format!("SELECT d.u FROM {body} d"),
            vec![slot("u", Some("u"))],
        ),
        // A name at a position the star holds is the star's source's
        // column there, past the item before it.
        (
            "SELECT d.a FROM (SELECT email, * FROM users) AS d(a, b)".to_string(),
            vec![slot("a", Some("email")), slot("b", Some("$1"))],
        ),
        (
            format!("SELECT l.p FROM archive a, LATERAL {body} l(p)"),
            vec![slot("p", None), slot("u", Some("u"))],
        ),
        (
            format!(
                "MERGE INTO archive USING {body} s ON archive.id = 1 \
                     WHEN MATCHED THEN UPDATE SET name = s.u"
            ),
            vec![slot("u", Some("u"))],
        ),
    ] {
        let (plan, bindings) = lower_as(&src, crate::dialect::snowflake().as_ref());
        assert_eq!(
            derived_columns(&plan, &bindings),
            expected,
            "{src}\n{plan:#?}"
        );
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
}

#[test]
fn a_position_and_an_ordinal_past_an_incomplete_star_name_no_item() {
    let _folding = crate::ir::normalize::default_folding();
    // `GROUP BY 1` names the item before the star; `GROUP BY 3` is
    // past it.
    let (plan, bindings) =
        lower_with_bindings("SELECT email, *, count(*) AS n FROM users GROUP BY 1");
    let keys = |plan: &RelPlan| -> Vec<ScalarExpr> {
        struct Keys(Vec<ScalarExpr>);
        impl<'p> RelPlanVisitor<'p> for Keys {
            fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
                if let RelPlan::Aggregate {
                    grouping: GroupingSpec::Standard(keys),
                    ..
                } = plan
                {
                    self.0.extend(keys.iter().map(|key| key.expr.clone()));
                }
                walk_rel_plan(self, plan);
            }
        }
        let mut found = Keys(Vec::new());
        found.visit_rel_plan(plan);
        found.0
    };
    let first = keys(&plan);
    assert!(
        matches!(first[..], [ScalarExpr::Column { .. }]),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
    let (plan, _) = lower_with_bindings("SELECT email, *, name FROM users GROUP BY 3");
    assert!(
        matches!(keys(&plan)[..], [ScalarExpr::Opaque { .. }]),
        "{plan:#?}"
    );
    // `$1` over a body with a star, complete or not, names no column
    // of it.
    let snowflake = crate::dialect::snowflake();
    for src in [
        "SELECT $1 FROM (SELECT id, * FROM users)",
        "WITH c AS (SELECT id, name FROM archive), d AS (SELECT * FROM c) SELECT $1 FROM d",
    ] {
        let (plan, bindings) = lower_as(src, snowflake.as_ref());
        let read = upper_names(&plan.output_schema(), &bindings);
        assert_eq!(read, upper(&["$1"]), "{src}\n{plan:#?}");
    }
}

#[test]
fn a_write_keeps_the_source_that_is_its_target_row() {
    let _folding = crate::ir::normalize::default_folding();
    let ms = crate::dialect::MsSqlDialect;
    // The FROM source the target is named by.
    for src in [
        "UPDATE e SET e.Addr = s.Email FROM dbo.EmailList e JOIN stg.CustomerImport s ON s.CustomerImportId = e.Id",
        "DELETE e FROM dbo.EmailList e JOIN stg.Blocked b ON b.Id = e.Id",
    ] {
        let (plan, bindings) = lower_as(src, &ms);
        let (sources, row) = if let RelPlan::Update {
            from, target_row, ..
        } = &plan
        {
            (from.as_deref(), *target_row)
        } else if let RelPlan::Delete {
            using, target_row, ..
        } = &plan
        {
            (using.as_deref(), *target_row)
        } else {
            panic!("expected a write, got {plan:#?}");
        };
        let row = row.unwrap_or_else(|| panic!("{src}: no target row\n{plan:#?}"));
        let Some(RelPlan::Scan { table, .. }) = sources.and_then(|s| s.joined_source(row))
        else {
            panic!("{src}: the target row is no scan\n{plan:#?}");
        };
        assert_eq!(table.name, "EmailList", "{src}");
        let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
        assert!(violations.is_empty(), "{src}: {violations:?}");
    }
    // A derived table the target is named by: its query's table is the
    // one written.
    let src = "UPDATE x SET Status = 1 FROM (SELECT TOP 10 * FROM dbo.Orders ORDER BY Id) x";
    let (plan, bindings) = lower_as(src, &ms);
    let RelPlan::Update {
        target,
        from: Some(from),
        target_row: Some(row),
        ..
    } = &plan
    else {
        panic!("expected an Update with a target row, got {plan:#?}");
    };
    assert_eq!(target.name, "Orders", "{plan:#?}");
    assert!(
        matches!(from.joined_source(*row), Some(RelPlan::DerivedTable { .. })),
        "{plan:#?}"
    );
    let violations = crate::ir::plan_identity::check_plan_identity(&plan, &bindings);
    assert!(violations.is_empty(), "{violations:?}");
    // A target beside its FROM list has no source for a row.
    let (plan, _) = lower_with_bindings("UPDATE t SET a = s.a FROM s");
    assert!(
        matches!(
            plan,
            RelPlan::Update {
                target_row: None,
                ..
            }
        ),
        "{plan:#?}"
    );
}
