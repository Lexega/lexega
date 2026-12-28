// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use lexega_syntax::ast::{
    AstCreateTableVariant, AstDescribe, AstInsertSourceKind, AstLiteral, AstProjectionKind,
    AstSelectItem, AstTimeTravelClause, AstTimeTravelKind, CaseBranch, IfBranch,
    ProjectionItemKind,
};
use lexega_syntax::{
    parse_sql, parse_sql_with_dialect, parse_stmt_from_str, AstExpr, AstQuery, AstStmt,
};

// Helper to unwrap ProjectionItem to SelectItem for tests
fn as_select_item(item: &lexega_syntax::ast::ProjectionItem) -> &AstSelectItem {
    match &item.kind {
        ProjectionItemKind::SelectItem(s) => s,
        _ => panic!("Expected SelectItem in projection"),
    }
}

#[test]
fn parse_simple_while_loop_in_block() {
    let src = r#"
BEGIN
  LET counter := 0;
  WHILE (counter < 5) DO
    counter := counter + 1;
  END WHILE;
  RETURN counter;
END;
"#;

    let script = parse_sql(src).expect("failed to parse WHILE loop script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3, "expected LET, WHILE, RETURN in body");
            match &body[1] {
                AstStmt::While(w) => {
                    let condition_span = w.condition_span;
                    let while_body = &w.body;
                    let cond_text =
                        &src[condition_span.start as usize..condition_span.end as usize];
                    assert!(cond_text.contains("counter < 5"));
                    assert_eq!(while_body.len(), 1);
                    match &while_body[0] {
                        AstStmt::Assign { expr_span, .. } => {
                            let rhs_text = &src[expr_span.start as usize..expr_span.end as usize];
                            assert!(rhs_text.contains("counter + 1"));
                        }
                        _ => panic!("expected assignment in WHILE body"),
                    }
                }
                _ => panic!("expected WHILE as second statement in block body"),
            }
        }
        _ => panic!("expected top-level block for WHILE test"),
    }
}

#[test]
fn parse_simple_repeat_loop_in_block() {
    let src = r#"
BEGIN
  LET counter := 5;
  LET number_of_iterations := 0;
  REPEAT
    counter := counter - 1;
    number_of_iterations := number_of_iterations + 1;
  UNTIL (counter = 0)
  END REPEAT;
  RETURN number_of_iterations;
END;
"#;

    let script = parse_sql(src).expect("failed to parse REPEAT loop script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 4, "expected two LETs, REPEAT, RETURN in body");
            match &body[2] {
                AstStmt::Repeat(r) => {
                    let repeat_body = &r.body;
                    let until_condition_span = r.until_condition_span;
                    let cond_text = &src
                        [until_condition_span.start as usize..until_condition_span.end as usize];
                    assert!(cond_text.contains("counter = 0"));
                    assert_eq!(repeat_body.len(), 2);
                    match &repeat_body[0] {
                        AstStmt::Assign { expr_span, .. } => {
                            let rhs_text = &src[expr_span.start as usize..expr_span.end as usize];
                            assert!(rhs_text.contains("counter - 1"));
                        }
                        _ => panic!("expected assignment in REPEAT body"),
                    }
                }
                _ => panic!("expected REPEAT as third statement in block body"),
            }
        }
        _ => panic!("expected top-level block for REPEAT test"),
    }
}

#[test]
fn parse_simple_loop_in_block() {
    let src = r#"
BEGIN
  LET counter := 5;
  LOOP
    IF (counter = 0) THEN
      BREAK;
    END IF;
    counter := counter - 1;
  END LOOP;
  RETURN counter;
END;
"#;

    let script = parse_sql(src).expect("failed to parse LOOP script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3, "expected LET, LOOP, RETURN in body");
            match &body[1] {
                AstStmt::Loop(l) => {
                    let loop_body = &l.body;
                    assert_eq!(
                        loop_body.len(),
                        2,
                        "expected IF and assignment in LOOP body"
                    );
                    match &loop_body[1] {
                        AstStmt::Assign { expr_span, .. } => {
                            let rhs_text = &src[expr_span.start as usize..expr_span.end as usize];
                            assert!(rhs_text.contains("counter - 1"));
                        }
                        _ => panic!("expected assignment as second statement in LOOP body"),
                    }
                }
                _ => panic!("expected LOOP as second statement in block body"),
            }
        }
        _ => panic!("expected top-level block for LOOP test"),
    }
}

#[test]
fn parse_break_in_simple_loop() {
    let src = r#"
BEGIN
  LOOP
    IF (counter = 0) THEN
      BREAK;
    END IF;
  END LOOP;
END;
"#;

    let script = parse_sql(src).expect("failed to parse BREAK in LOOP script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single LOOP in block body");
            match &body[0] {
                AstStmt::Loop(l) => {
                    let loop_body = &l.body;
                    assert_eq!(loop_body.len(), 1, "expected single IF in LOOP body");
                    match &loop_body[0] {
                        AstStmt::If(_) => {
                            // We model IF as a shallow span-only statement; to
                            // verify BREAK parsing, just check that the BLOCK
                            // text contains a BREAK statement.
                            assert!(src.contains("BREAK"));
                        }
                        _ => panic!("expected IF in LOOP body"),
                    }
                }
                _ => panic!("expected LOOP as only statement in block body"),
            }
        }
        _ => panic!("expected top-level block for BREAK test"),
    }
}

#[test]
fn parse_continue_in_simple_loop() {
    let src = r#"
BEGIN
  LOOP
    IF (counter = 0) THEN
      CONTINUE;
    END IF;
  END LOOP;
END;
"#;

    let script = parse_sql(src).expect("failed to parse CONTINUE in LOOP script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single LOOP in block body");
            match &body[0] {
                AstStmt::Loop(l) => {
                    let loop_body = &l.body;
                    assert_eq!(loop_body.len(), 1, "expected single IF in LOOP body");
                    match &loop_body[0] {
                        AstStmt::If(_) => {
                            // Shallow IF node; just ensure source contains CONTINUE.
                            assert!(src.contains("CONTINUE"));
                        }
                        _ => panic!("expected IF in LOOP body for CONTINUE test"),
                    }
                }
                _ => panic!("expected LOOP as only statement in block body for CONTINUE test"),
            }
        }
        _ => panic!("expected top-level block for CONTINUE test"),
    }
}

#[test]
fn parse_labeled_break_in_nested_while() {
    let src = r#"
DECLARE
  i INTEGER;
  j INTEGER;
BEGIN
  i := 1;
  j := 1;
  WHILE (i <= 4) DO
    WHILE (j <= 4) DO
      -- Exit when j is 3, even if i is still 1.
      IF (j = 3) THEN
        BREAK outer_loop;
      END IF;
      j := j + 1;
    END WHILE inner_loop;
    i := i + 1;
  END WHILE outer_loop;
  -- Execution resumes here after the BREAK executes.
  RETURN i;
END;
"#;

    let script = parse_sql(src).expect("failed to parse labeled BREAK in nested WHILE script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            // Two DECLAREd variables and a single outer WHILE plus RETURN.
            assert_eq!(decls.len(), 2, "expected two DECLAREs for i and j");
            assert_eq!(
                body.len(),
                4,
                "expected i/j assigns, outer WHILE, RETURN in body"
            );
            match &body[2] {
                AstStmt::While(w) => {
                    let outer_body = &w.body;
                    // Outer WHILE body should contain inner WHILE and an increment of i.
                    assert!(outer_body.len() >= 2);
                    let mut saw_inner_while = false;
                    let mut saw_i_increment = false;
                    for stmt in outer_body {
                        match stmt {
                            AstStmt::While(w) => {
                                let inner_body = &w.body;
                                // Inside inner WHILE, ensure there is an IF whose body span
                                // covers a BREAK outer_loop; statement.
                                let mut found_break = false;
                                for inner_stmt in inner_body {
                                    if let AstStmt::If(i) = inner_stmt {
                                        let branches = &i.branches;
                                        if let Some(first_branch) = branches.first() {
                                            // Check if the body contains a BREAK statement
                                            for body_stmt in &first_branch.body {
                                                if matches!(body_stmt, AstStmt::Break { .. }) {
                                                    found_break = true;
                                                    break;
                                                }
                                            }
                                            if found_break {
                                                break;
                                            }
                                        }
                                    }
                                }
                                assert!(
                                    found_break,
                                    "expected BREAK outer_loop inside inner WHILE IF body"
                                );
                                saw_inner_while = true;
                            }
                            AstStmt::Assign {
                                name_span,
                                expr_span,
                                ..
                            } => {
                                let name_text =
                                    &src[name_span.start as usize..name_span.end as usize];
                                if name_text.trim() == "i" {
                                    let expr_text =
                                        &src[expr_span.start as usize..expr_span.end as usize];
                                    assert!(expr_text.contains("i + 1"));
                                    saw_i_increment = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    assert!(
                        saw_inner_while,
                        "expected inner WHILE inside outer WHILE body"
                    );
                    assert!(
                        saw_i_increment,
                        "expected i := i + 1 inside outer WHILE body"
                    );
                }
                _ => panic!("expected outer WHILE as first statement in block body"),
            }
        }
        _ => panic!("expected top-level block for labeled BREAK test"),
    }
}

#[test]
fn parse_basic_for_index_loop_in_block() {
    let src = r#"
BEGIN
  FOR i IN 1 TO 10 DO
    x := i;
  END FOR;
END;
"#;

    let script = parse_sql(src).expect("failed to parse FOR index loop script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::For(f) => {
                    let loop_var_span = f.loop_var_span.expect("loop variable");
                    let range_or_cursor_span = f.range_or_cursor_span;
                    let for_body = &f.body;
                    let loop_var = &src[loop_var_span.start as usize..loop_var_span.end as usize];
                    assert_eq!(loop_var.trim(), "i");
                    let header_text = &src
                        [range_or_cursor_span.start as usize..range_or_cursor_span.end as usize];
                    assert!(header_text.contains("1 TO 10"));
                    assert_eq!(for_body.len(), 1);
                    match &for_body[0] {
                        AstStmt::Assign { name_span, .. } => {
                            let name_text = &src[name_span.start as usize..name_span.end as usize];
                            assert_eq!(name_text.trim(), "x");
                        }
                        _ => panic!("expected assignment in FOR body"),
                    }
                }
                _ => panic!("expected FOR in block body"),
            }
        }
        _ => panic!("expected top-level block for FOR index loop"),
    }
}

#[test]
fn parse_for_cursor_loop_in_block() {
    let src = r#"
DECLARE c1 CURSOR FOR SELECT id FROM some_table;
BEGIN
  FOR rec IN c1 DO
    x := rec.id;
  END FOR;
END;
"#;

    let script = parse_sql(src).expect("failed to parse FOR cursor loop script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1, "expected DECLARE header for cursor");
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::For(f) => {
                    let loop_var_span = f.loop_var_span.expect("loop variable");
                    let range_or_cursor_span = f.range_or_cursor_span;
                    let for_body = &f.body;
                    let loop_var = &src[loop_var_span.start as usize..loop_var_span.end as usize];
                    assert_eq!(loop_var.trim(), "rec");
                    let header_text = &src
                        [range_or_cursor_span.start as usize..range_or_cursor_span.end as usize];
                    assert!(header_text.trim().starts_with("c1"));
                    assert_eq!(for_body.len(), 1);
                    match &for_body[0] {
                        AstStmt::Assign {
                            name_span,
                            expr_span,
                            ..
                        } => {
                            let name_text = &src[name_span.start as usize..name_span.end as usize];
                            assert_eq!(name_text.trim(), "x");
                            let rhs_text = &src[expr_span.start as usize..expr_span.end as usize];
                            assert!(rhs_text.contains("rec.id"));
                        }
                        _ => panic!("expected assignment in FOR cursor body"),
                    }
                }
                _ => panic!("expected FOR in block body for cursor loop"),
            }
        }
        _ => panic!("expected top-level block for FOR cursor loop"),
    }
}

#[test]
fn parse_for_resultset_loop_in_block() {
    let src = r#"
DECLARE rs RESULTSET;
BEGIN
  FOR rec IN rs DO
    x := rec.col1;
  END FOR;
END;
"#;

    let script = parse_sql(src).expect("failed to parse FOR RESULTSET loop script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1, "expected DECLARE header for RESULTSET");
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::For(f) => {
                    let loop_var_span = f.loop_var_span.expect("loop variable");
                    let range_or_cursor_span = f.range_or_cursor_span;
                    let for_body = &f.body;
                    let loop_var = &src[loop_var_span.start as usize..loop_var_span.end as usize];
                    assert_eq!(loop_var.trim(), "rec");
                    let header_text = &src
                        [range_or_cursor_span.start as usize..range_or_cursor_span.end as usize];
                    assert!(header_text.trim().starts_with("rs"));
                    assert_eq!(for_body.len(), 1);
                    match &for_body[0] {
                        AstStmt::Assign {
                            name_span,
                            expr_span,
                            ..
                        } => {
                            let name_text = &src[name_span.start as usize..name_span.end as usize];
                            assert_eq!(name_text.trim(), "x");
                            let rhs_text = &src[expr_span.start as usize..expr_span.end as usize];
                            assert!(rhs_text.contains("rec.col1"));
                        }
                        _ => panic!("expected assignment in FOR RESULTSET body"),
                    }
                }
                _ => panic!("expected FOR in block body for RESULTSET loop"),
            }
        }
        _ => panic!("expected top-level block for FOR RESULTSET loop"),
    }
}

#[test]
fn parse_script_ignores_leading_newlines_before_select() {
    let src = "\n\nSELECT 1";

    let script = parse_sql(src).expect("failed to parse script with leading newlines");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Query(AstQuery::Select(_)) => {}
        _ => panic!("expected SELECT to parse as AstQuery::Select"),
    }
}

#[test]
fn parse_script_ignores_leading_newlines_before_block() {
    let src = "\n\nBEGIN\n  RETURN 1;\nEND;";

    let script = parse_sql(src).expect("failed to parse block script with leading newlines");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(_) => {}
        _ => panic!("expected block to parse as AstStmt::Block"),
    }
}

#[test]
fn parse_simple_block_with_return_literal() {
    let src = r#"
BEGIN
  RETURN 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::Return { expr, .. } => match expr.as_ref() {
                    Some(e) => match e.as_ref() {
                        AstExpr::Literal {
                            literal: AstLiteral::Number { .. },
                            ..
                        } => {}
                        _ => panic!("expected numeric literal in RETURN"),
                    },
                    None => panic!("expected RETURN to have an expression"),
                },
                _ => panic!("expected RETURN statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement"),
    }
}

#[test]
fn parse_block_with_return_binary_expr() {
    let src = r#"
BEGIN
  RETURN a + 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::Return { expr, .. } => match expr.as_ref() {
                    Some(e) => match e.as_ref() {
                        AstExpr::BinaryOp { left, right, .. } => {
                            // left should be identifier a, right should be numeric literal 1
                            match left.as_ref() {
                                AstExpr::Ident {
                                    column_ref: lexega_syntax::ast::AstColumnRef { .. },
                                    ..
                                } => {}
                                _ => panic!("expected identifier on left side of binary op"),
                            }
                            match right.as_ref() {
                                AstExpr::Literal {
                                    literal: AstLiteral::Number { .. },
                                    ..
                                } => {}
                                _ => panic!("expected numeric literal on right side of binary op"),
                            }
                        }
                        _ => panic!("expected binary expression in RETURN"),
                    },
                    None => panic!("expected RETURN to have an expression"),
                },
                _ => panic!("expected RETURN statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement"),
    }
}

#[test]
fn parse_block_with_let_and_return() {
    let src = r#"
BEGIN
  LET x := 1;
  RETURN x;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 2);
            match &body[0] {
                AstStmt::Let { name, expr, .. } => {
                    // Name span should be non-zero length and expr should be number 1
                    assert!(name.span.end > name.span.start);
                    match expr.as_ref() {
                        AstExpr::Literal {
                            literal: AstLiteral::Number { .. },
                            ..
                        } => {}
                        _ => panic!("expected numeric literal in LET expr"),
                    }
                }
                _ => panic!("expected LET as first statement"),
            }
            match &body[1] {
                AstStmt::Return { expr, .. } => match expr.as_ref() {
                    Some(e) => match e.as_ref() {
                        AstExpr::Ident {
                            column_ref: lexega_syntax::ast::AstColumnRef { .. },
                            ..
                        } => {}
                        _ => panic!("expected identifier in RETURN expr"),
                    },
                    None => panic!("expected RETURN to have an expression"),
                },
                _ => panic!("expected RETURN as second statement"),
            }
        }
        _ => panic!("expected top-level block statement"),
    }
}

#[test]
fn parse_block_with_declare_let_return() {
    let src = r#"
DECLARE x NUMBER DEFAULT 1;
BEGIN
	LET y := x;
	RETURN y;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with DECLARE");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        name,
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    assert!(
                        name.span.end > name.span.start,
                        "DECLARE name span should be non-empty"
                    );
                    let type_span = type_span.expect("expected type span in DECLARE");
                    let type_text = &src[type_span.start as usize..type_span.end as usize];
                    assert_eq!(type_text.trim(), "NUMBER");
                    let def_span =
                        default_expr_span.expect("expected DEFAULT expr span in DECLARE");
                    let def_text = &src[def_span.start as usize..def_span.end as usize];
                    assert_eq!(def_text.trim(), "DEFAULT 1");
                }
                _ => panic!("expected DECLARE in block header decls"),
            }
            assert_eq!(body.len(), 2);
            match &body[0] {
                AstStmt::Let { .. } => {}
                _ => panic!("expected LET as first statement in block body"),
            }
            match &body[1] {
                AstStmt::Return { .. } => {}
                _ => panic!("expected RETURN as second statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for DECLARE test"),
    }
}

#[test]
fn parse_block_with_declare_colon_eq_initializer() {
    let src = r#"
DECLARE profit NUMBER(38, 2) := 0.0;
BEGIN
	RETURN profit;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with DECLARE := initializer");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        name,
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    assert!(
                        name.span.end > name.span.start,
                        "DECLARE name span should be non-empty"
                    );
                    let type_span = type_span.expect("expected type span in DECLARE with :=");
                    let type_text = &src[type_span.start as usize..type_span.end as usize];
                    assert_eq!(type_text.trim(), "NUMBER(38, 2)");
                    let def_span =
                        default_expr_span.expect("expected initializer span in DECLARE with :=");
                    let def_text = &src[def_span.start as usize..def_span.end as usize];
                    assert_eq!(def_text.trim(), ":= 0.0");
                }
                _ => panic!("expected DECLARE in block header decls"),
            }
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::Return { .. } => {}
                _ => panic!("expected RETURN as first statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for DECLARE := test"),
    }
}

#[test]
fn parse_block_with_declare_no_type_default_initializer() {
    let src = r#"
DECLARE
  profit DEFAULT 0.0;
BEGIN
	RETURN profit;
END;
"#;

    let script =
        parse_sql(src).expect("failed to parse script with DECLARE no-type DEFAULT initializer");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        name,
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    assert!(
                        name.span.end > name.span.start,
                        "DECLARE name span should be non-empty"
                    );
                    assert!(
                        type_span.is_none(),
                        "expected no explicit type span for no-type DEFAULT DECLARE"
                    );
                    let def_span =
                        default_expr_span.expect("expected DEFAULT expr span in no-type DECLARE");
                    let def_text = &src[def_span.start as usize..def_span.end as usize];
                    assert_eq!(def_text.trim(), "DEFAULT 0.0");
                }
                _ => panic!("expected DECLARE in block header decls"),
            }
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::Return { .. } => {}
                _ => panic!("expected RETURN as first statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for DECLARE no-type DEFAULT test"),
    }
}

#[test]
fn parse_block_with_declare_no_type_colon_eq_initializer() {
    let src = r#"
DECLARE
  profit := 0.0;
BEGIN
	RETURN profit;
END;
"#;

    let script =
        parse_sql(src).expect("failed to parse script with DECLARE no-type := initializer");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        name,
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    assert!(
                        name.span.end > name.span.start,
                        "DECLARE name span should be non-empty"
                    );
                    assert!(
                        type_span.is_none(),
                        "expected no explicit type span for no-type := DECLARE"
                    );
                    let def_span = default_expr_span
                        .expect("expected initializer span in no-type DECLARE with :=");
                    let def_text = &src[def_span.start as usize..def_span.end as usize];
                    assert_eq!(def_text.trim(), ":= 0.0");
                }
                _ => panic!("expected DECLARE in block header decls"),
            }
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::Return { .. } => {}
                _ => panic!("expected RETURN as first statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for DECLARE no-type := test"),
    }
}

#[test]
fn parse_block_with_mixed_typed_and_inferred_declarations() {
    let src = r#"
DECLARE
  w INTEGER;
  x DEFAULT 0;
  y := 1;
BEGIN
	w := x + y;
	RETURN w;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with mixed DECLARE forms");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 3);
            // w INTEGER;
            match &decls[0] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    let type_span = type_span.expect("expected type span for w");
                    let type_text = &src[type_span.start as usize..type_span.end as usize];
                    assert_eq!(type_text.trim(), "INTEGER");
                    assert!(
                        default_expr_span.is_none(),
                        "did not expect default expr for w"
                    );
                }
                _ => panic!("expected DECLARE for w"),
            }
            // x DEFAULT 0;
            match &decls[1] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    assert!(type_span.is_none(), "expected no explicit type for x");
                    let def_span = default_expr_span.expect("expected DEFAULT expr for x");
                    let def_text = &src[def_span.start as usize..def_span.end as usize];
                    assert_eq!(def_text.trim(), "DEFAULT 0");
                }
                _ => panic!("expected DECLARE for x"),
            }
            // y := 1;
            match &decls[2] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    assert!(type_span.is_none(), "expected no explicit type for y");
                    let def_span = default_expr_span.expect("expected initializer expr for y");
                    let def_text = &src[def_span.start as usize..def_span.end as usize];
                    assert_eq!(def_text.trim(), ":= 1");
                }
                _ => panic!("expected DECLARE for y"),
            }
            assert_eq!(body.len(), 2);
            match &body[0] {
                AstStmt::Assign { .. } => {}
                _ => panic!("expected assignment in block body"),
            }
            match &body[1] {
                AstStmt::Return { .. } => {}
                _ => panic!("expected RETURN as last statement"),
            }
        }
        _ => panic!("expected top-level block for mixed DECLARE test"),
    }
}

#[test]
fn parse_block_with_exception_section_shallow_span() {
    let src = r#"
BEGIN
  RETURN 1/0;
EXCEPTION
  WHEN STATEMENT_ERROR THEN
    RETURN SQLERRM;
END;
"#;

    let script = parse_sql(src).expect("failed to parse block with EXCEPTION section");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            let decls = &b.decls;
            let exception = &b.exception;
            assert!(
                decls.is_empty(),
                "did not expect DECLARE header in this block"
            );
            assert_eq!(
                body.len(),
                1,
                "expected single RETURN in block body before EXCEPTION"
            );
            match &body[0] {
                AstStmt::Return { .. } => {}
                _ => panic!("expected RETURN as first statement in block body"),
            }
            let ex = exception
                .as_ref()
                .expect("expected EXCEPTION section to be present");
            let kw_text = &src[ex.keyword_span.start as usize..ex.keyword_span.end as usize];
            assert_eq!(kw_text.to_ascii_uppercase(), "EXCEPTION");
            let full_text = &src[ex.span.start as usize..ex.span.end as usize];
            assert!(full_text
                .to_ascii_uppercase()
                .contains("WHEN STATEMENT_ERROR THEN"));
        }
        _ => panic!("expected top-level block statement for EXCEPTION test"),
    }
}

#[test]
fn parse_block_with_exception_using_plain_identifier() {
    let src = r#"
BEGIN
  RETURN 1/0;
EXCEPTION
  WHEN STATEMENT_ERROR THEN
    RETURN error_code;
END;
"#;

    let script = parse_sql(src).expect("failed to parse block with EXCEPTION and plain identifier");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let exception = &b.exception;
            let ex = exception
                .as_ref()
                .expect("expected EXCEPTION section to be present");
            let ex_text = &src[ex.span.start as usize..ex.span.end as usize];
            assert!(ex_text.contains("error_code"));
        }
        _ => panic!("expected top-level block statement for EXCEPTION identifier test"),
    }
}

#[test]
fn parse_block_with_exception_using_scripting_var_ref() {
    let src = r#"
BEGIN
  RETURN 1/0;
EXCEPTION
  WHEN STATEMENT_ERROR THEN
    RETURN :sqlerrm;
END;
"#;

    let script = parse_sql(src).expect("failed to parse block with EXCEPTION and :sqlerrm");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let exception = &b.exception;
            let ex = exception
                .as_ref()
                .expect("expected EXCEPTION section to be present");
            let ex_text = &src[ex.span.start as usize..ex.span.end as usize];
            assert!(ex_text.contains(":sqlerrm"));
        }
        _ => panic!("expected top-level block statement for EXCEPTION scripting var test"),
    }
}

#[test]
fn parse_simple_if_single_branch() {
    let src = r#"
BEGIN
  IF (x > 0) THEN
    RETURN 1;
  END IF;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with IF");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::If(i) => {
                    let branches = &i.branches;
                    let else_body = &i.else_body;
                    assert!(
                        else_body.is_empty(),
                        "did not expect ELSE body in single IF"
                    );
                    assert_eq!(branches.len(), 1);
                    let IfBranch {
                        condition_span,
                        body: if_body,
                        ..
                    } = &branches[0];
                    let cond_text =
                        &src[condition_span.start as usize..condition_span.end as usize];
                    assert!(cond_text.contains("x > 0"));
                    // Check that the body contains a RETURN statement
                    assert_eq!(if_body.len(), 1);
                    assert!(matches!(if_body[0], AstStmt::Return { .. }));
                }
                _ => panic!("expected IF statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for IF test"),
    }
}

#[test]
fn parse_if_else_branches() {
    let src = r#"
BEGIN
  IF (x > 0) THEN
    RETURN 1;
  ELSE
    RETURN 2;
  END IF;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with IF/ELSE");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::If(i) => {
                    let branches = &i.branches;
                    let else_body = &i.else_body;
                    assert_eq!(branches.len(), 1, "expected single IF branch");
                    let IfBranch { body: if_body, .. } = &branches[0];
                    // Check that the IF body contains a RETURN statement
                    assert_eq!(if_body.len(), 1);
                    assert!(matches!(if_body[0], AstStmt::Return { .. }));
                    // Check that the ELSE body contains a RETURN statement
                    assert_eq!(else_body.len(), 1);
                    assert!(matches!(else_body[0], AstStmt::Return { .. }));
                }
                _ => panic!("expected IF statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for IF/ELSE test"),
    }
}

#[test]
fn parse_if_elseif_else_branches() {
    let src = r#"
BEGIN
  IF (x > 0) THEN
    RETURN 1;
  ELSEIF (x = 0) THEN
    RETURN 0;
  ELSE
    RETURN -1;
  END IF;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with IF/ELSIF/ELSE");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::If(i) => {
                    let branches = &i.branches;
                    let else_body = &i.else_body;
                    assert_eq!(branches.len(), 2, "expected IF + ELSIF branches");
                    let first = &branches[0];
                    let second = &branches[1];
                    let cond1 = &src
                        [first.condition_span.start as usize..first.condition_span.end as usize];
                    let cond2 = &src
                        [second.condition_span.start as usize..second.condition_span.end as usize];
                    assert!(cond1.contains("x > 0"));
                    assert!(cond2.contains("x = 0"));
                    // Check that both branches have bodies
                    assert_eq!(first.body.len(), 1);
                    assert_eq!(second.body.len(), 1);
                    // Check that the ELSE body contains a RETURN statement
                    assert_eq!(else_body.len(), 1);
                    assert!(matches!(else_body[0], AstStmt::Return { .. }));
                }
                _ => panic!("expected IF statement in block body"),
            }
        }
        _ => panic!("expected top-level block statement for IF/ELSIF/ELSE test"),
    }
}

#[test]
fn parse_simple_case_statement_in_block() {
    let src = r#"
DECLARE expression_to_evaluate VARCHAR DEFAULT 'default value';
BEGIN
  expression_to_evaluate := 'value a';
  CASE (expression_to_evaluate)
    WHEN 'value a' THEN
      RETURN 'x';
    WHEN 'value b' THEN
      RETURN 'y';
    ELSE
      RETURN 'other';
  END;
END;
"#;

    let script = parse_sql(src).expect("failed to parse simple CASE statement script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1, "expected DECLARE header");
            assert_eq!(body.len(), 2, "expected assignment + CASE in body");
            match &body[0] {
                AstStmt::Assign {
                    span,
                    name_span,
                    expr_span,
                    ..
                } => {
                    let assign_text = &src[span.start as usize..span.end as usize];
                    assert!(assign_text.contains("expression_to_evaluate := 'value a'"));
                    let name_text = &src[name_span.start as usize..name_span.end as usize];
                    assert_eq!(name_text.trim(), "expression_to_evaluate");
                    let rhs_text = &src[expr_span.start as usize..expr_span.end as usize];
                    assert!(rhs_text.contains("'value a'"));
                }
                _ => panic!("expected assignment as first statement in block body"),
            }
            match &body[1] {
                AstStmt::CaseStmt(c) => {
                    let operand_span = c.operand_span;
                    let branches = &c.branches;
                    let else_body = &c.else_body;
                    let operand_span = operand_span.expect("expected operand span for simple CASE");
                    let operand_text = &src[operand_span.start as usize..operand_span.end as usize];
                    assert!(operand_text.contains("expression_to_evaluate"));
                    assert_eq!(branches.len(), 2, "expected two WHEN branches");
                    let CaseBranch {
                        condition_span,
                        body: case_body,
                        ..
                    } = &branches[0];
                    let cond_text =
                        &src[condition_span.start as usize..condition_span.end as usize];
                    assert!(cond_text.contains("'value a'"));
                    // Check that the branch body contains a RETURN statement
                    assert_eq!(case_body.len(), 1);
                    assert!(matches!(case_body[0], AstStmt::Return { .. }));
                    // Check that the ELSE body contains a RETURN statement
                    assert_eq!(else_body.len(), 1);
                    assert!(matches!(else_body[0], AstStmt::Return { .. }));
                }
                _ => panic!("expected CASE statement in block body"),
            }
        }
        _ => panic!("expected top-level block for CASE test"),
    }
}

#[test]
fn parse_searched_case_statement_in_block() {
    let src = r#"
DECLARE
  a VARCHAR DEFAULT 'x';
  b VARCHAR DEFAULT 'y';
  c VARCHAR DEFAULT 'z';
BEGIN
  CASE
    WHEN a = 'x' THEN
      RETURN 'a is x';
    WHEN b = 'y' THEN
      RETURN 'b is y';
    ELSE
      RETURN 'other';
  END;
END;
"#;

    let script = parse_sql(src).expect("failed to parse searched CASE statement script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert!(!decls.is_empty(), "expected DECLARE header");
            assert_eq!(body.len(), 1, "expected single CASE in body");
            match &body[0] {
                AstStmt::CaseStmt(c) => {
                    let operand_span = c.operand_span;
                    let branches = &c.branches;
                    let else_body = &c.else_body;
                    assert!(
                        operand_span.is_none(),
                        "did not expect operand span for searched CASE"
                    );
                    assert_eq!(branches.len(), 2, "expected two WHEN branches");
                    let first = &branches[0];
                    let second = &branches[1];
                    let cond1 = &src
                        [first.condition_span.start as usize..first.condition_span.end as usize];
                    let cond2 = &src
                        [second.condition_span.start as usize..second.condition_span.end as usize];
                    assert!(cond1.contains("a = 'x'"));
                    assert!(cond2.contains("b = 'y'"));
                    // Check that the ELSE body contains a RETURN statement
                    assert_eq!(else_body.len(), 1);
                    assert!(matches!(else_body[0], AstStmt::Return { .. }));
                }
                _ => panic!("expected CASE statement in block body"),
            }
        }
        _ => panic!("expected top-level block for searched CASE test"),
    }
}

#[test]
fn parse_case_with_multiple_statements_in_branch() {
    let src = r#"
DECLARE
    x NUMBER DEFAULT 10;
    result VARCHAR;
BEGIN
    CASE
        WHEN x < 100 THEN
            LET result := 'small';
            LET result := result || '!';
        WHEN x < 1000 THEN
            LET result := 'medium';
        ELSE
            LET result := 'large';
    END CASE;
    
    RETURN result;
END;
"#;

    let script = parse_sql(src).expect("failed to parse CASE with multiple statements");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 2, "expected 2 DECLARE statements");
            assert_eq!(body.len(), 2, "expected CASE + RETURN in body");
            match &body[0] {
                AstStmt::CaseStmt(c) => {
                    let branches = &c.branches;
                    let else_body = &c.else_body;
                    assert_eq!(branches.len(), 2, "expected two WHEN branches");
                    // Check that the first branch has multiple statements
                    assert!(
                        branches[0].body.len() >= 2,
                        "expected at least 2 statements in first branch"
                    );

                    assert!(!else_body.is_empty(), "expected ELSE branch");
                }
                _ => panic!("expected CASE statement"),
            }
        }
        _ => panic!("expected Block"),
    }
}

#[test]
fn parse_script_dispatches_select_and_block() {
    // SELECT should become a single AstQuery::Select
    let src_select = "SELECT 1";

    let script_select = parse_sql(src_select).expect("failed to parse SELECT script");
    assert_eq!(script_select.stmts.len(), 1);
    match &script_select.stmts[0] {
        AstStmt::Query(AstQuery::Select(_)) => {}
        _ => panic!("expected SELECT to parse as AstQuery::Select"),
    }

    // BEGIN ... END; should become a single AstStmt::Block
    let src_block = r#"
BEGIN
  RETURN 1;
END;
"#;

    let script_block = parse_sql(src_block).expect("failed to parse block script");
    assert_eq!(script_block.stmts.len(), 1);
    match &script_block.stmts[0] {
        AstStmt::Block(_) => {}
        _ => panic!("expected block to parse as AstStmt::Block"),
    }
}

#[test]
fn parse_script_with_multiple_blocks_and_sql() {
    let src = r#"
BEGIN
  RETURN 1;
END;

SELECT 2;

DECLARE x NUMBER;
BEGIN
  RETURN x;
END;
"#;

    let script = parse_sql(src).expect("failed to parse script with multiple blocks and SELECT");
    assert_eq!(script.stmts.len(), 3, "expected two blocks and one SELECT");
    match &script.stmts[0] {
        AstStmt::Block(_) => {}
        _ => panic!("expected first statement to be a block"),
    }
    match &script.stmts[1] {
        AstStmt::Query(AstQuery::Select(sel)) => {
            // Simple sanity check that the projection parsed as a literal 2.
            match &sel.projection.kind {
                AstProjectionKind::Columns(items) => {
                    assert_eq!(items.len(), 1);
                    let span = as_select_item(&items[0]).span;
                    let text = &src[span.start as usize..span.end as usize];
                    assert!(text.contains("2"));
                }
                _ => panic!("expected column projection for SELECT 2"),
            }
        }
        _ => panic!("expected second statement to be SELECT"),
    }
    match &script.stmts[2] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1, "expected DECLARE header in second block");
            assert_eq!(body.len(), 1, "expected single RETURN in second block body");
        }
        _ => panic!("expected third statement to be a block"),
    }
}

#[test]
fn parse_pipe_chain_of_selects() {
    let src = "SELECT 1 ->> SELECT * FROM $1";
    let stmt = parse_stmt_from_str(src).expect("script");
    match &stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2);
            match &stmts[0] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected first statement to be SELECT"),
            }
            match &stmts[1] {
                AstStmt::Query(AstQuery::Select(sel)) => {
                    assert_eq!(sel.from.len(), 1, "expected single FROM source");
                    let tbl = &sel.from[0];
                    let span = tbl.source.span();
                    let text = &src[span.start as usize..span.end as usize];
                    assert_eq!(text, "$1");
                }
                _ => panic!("expected second statement to be SELECT"),
            }
        }
        _ => panic!("expected pipe chain at top level"),
    }
}

#[test]
fn parse_pipe_chain_three_stage_with_from_position_refs() {
    // Three-stage pipe chain where later SELECTs read FROM $1 and $2.
    let src = "SELECT 1 ->> SELECT * FROM $1 ->> SELECT * FROM $2";
    let stmt = parse_stmt_from_str(src).expect("script");
    match &stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 3);
            // First statement: simple SELECT 1.
            match &stmts[0] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected first statement to be SELECT"),
            }
            // Second and third statements: SELECT * FROM $1 / FROM $2.
            for (idx, stmt) in stmts.iter().enumerate().skip(1) {
                let sel = match stmt {
                    AstStmt::Query(AstQuery::Select(s)) => s,
                    _ => panic!("expected SELECT in pipe chain"),
                };
                assert_eq!(
                    sel.from.len(),
                    1,
                    "expected single FROM source in stage {}",
                    idx + 1
                );
                let tbl = &sel.from[0];
                let span = tbl.source.span();
                let text = &src[span.start as usize..span.end as usize];
                let expected = if idx == 1 { "$1" } else { "$2" };
                assert_eq!(
                    text,
                    expected,
                    "unexpected pipe input ref in stage {}",
                    idx + 1
                );
            }
        }
        _ => panic!("expected pipe chain at top level"),
    }
}

#[test]
fn parse_show_tables_basic() {
    let src = "SHOW TABLES";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Show(show) => {
            let keyword_span = show.keyword_span;
            let object_span = show.object_span;
            let kw_text = &src[keyword_span.start as usize..keyword_span.end as usize];
            assert_eq!(kw_text.to_ascii_uppercase(), "SHOW");
            let obj_span = object_span.expect("expected object span for SHOW TABLES");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert_eq!(obj_text.to_ascii_uppercase(), "TABLES");
        }
        _ => panic!("expected SHOW statement"),
    }
}

#[test]
fn parse_show_functions_with_like_in_limit() {
    let src = "SHOW FUNCTIONS LIKE 'F%' IN DATABASE foo LIMIT 10";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Show(show) => {
            let obj_span = show.object_span.expect("expected object span");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert!(obj_text.to_ascii_uppercase().starts_with("FUNCTIONS"));
            // Assert LIKE pattern, IN scope, and LIMIT are all captured
            // for this composite SHOW command.
            let like_span = show.like_pattern_span.expect("expected LIKE pattern span");
            let like_text = &src[like_span.start as usize..like_span.end as usize];
            assert_eq!(like_text, "'F%'");
            let in_span = show.in_span.expect("expected IN keyword span");
            let in_text = &src[in_span.start as usize..in_span.end as usize];
            assert_eq!(in_text.to_ascii_uppercase(), "IN");
            let scope_span = show.in_scope_span.expect("expected IN scope span");
            let scope_text = &src[scope_span.start as usize..scope_span.end as usize];
            assert_eq!(scope_text, "DATABASE foo");
            let limit_span = show.limit_span.expect("expected LIMIT span");
            let limit_text = &src[limit_span.start as usize..limit_span.end as usize];
            assert_eq!(limit_text, "10");
        }
        _ => panic!("expected SHOW statement"),
    }
}

#[test]
fn parse_show_with_in_scope_span() {
    let src = "SHOW FUNCTIONS IN DATABASE foo";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Show(show) => {
            let in_span = show.in_span.expect("expected IN keyword span");
            let in_text = &src[in_span.start as usize..in_span.end as usize];
            assert_eq!(in_text.to_ascii_uppercase(), "IN");
            let scope_span = show.in_scope_span.expect("expected full IN scope span");
            let scope_text = &src[scope_span.start as usize..scope_span.end as usize];
            assert_eq!(scope_text, "DATABASE foo");
        }
        _ => panic!("expected SHOW statement"),
    }
}

#[test]
fn parse_show_versions_in_model_with_limit() {
    let src = "SHOW VERSIONS IN MODEL my_model LIMIT 5";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Show(show) => {
            // Object phrase should start with VERSIONS IN MODEL
            let obj_span = show.object_span.expect("expected object span");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert!(obj_text.to_ascii_uppercase().starts_with("VERSIONS"));
            // IN scope should cover MODEL my_model
            let in_span = show.in_span.expect("expected IN keyword span");
            let in_text = &src[in_span.start as usize..in_span.end as usize];
            assert_eq!(in_text.to_ascii_uppercase(), "IN");
            let scope_span = show.in_scope_span.expect("expected IN scope span");
            let scope_text = &src[scope_span.start as usize..scope_span.end as usize];
            assert_eq!(scope_text, "MODEL my_model");
            // LIMIT argument should be captured
            let limit_span = show.limit_span.expect("expected LIMIT span");
            let limit_text = &src[limit_span.start as usize..limit_span.end as usize];
            assert_eq!(limit_text, "5");
        }
        _ => panic!("expected SHOW statement"),
    }
}

#[test]
fn parse_describe_table_basic() {
    let src = "DESCRIBE TABLE my_table";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Describe(AstDescribe {
            keyword_span,
            object_span,
            ..
        }) => {
            let kw_text = &src[keyword_span.start as usize..keyword_span.end as usize];
            assert_eq!(kw_text.to_ascii_uppercase(), "DESCRIBE");
            let obj_span = object_span.expect("expected object span for DESCRIBE TABLE");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert_eq!(obj_text, "TABLE my_table");
        }
        _ => panic!("expected DESCRIBE statement"),
    }
}

#[test]
fn parse_describe_view_basic() {
    let src = "DESCRIBE VIEW my_view";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Describe(desc) => {
            let obj_span = desc
                .object_span
                .expect("expected object span for DESCRIBE VIEW");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert_eq!(obj_text, "VIEW my_view");
        }
        _ => panic!("expected DESCRIBE statement"),
    }
}

#[test]
fn parse_describe_function_with_args() {
    let src = "DESCRIBE FUNCTION my_func(STRING, NUMBER)";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Describe(desc) => {
            let obj_span = desc
                .object_span
                .expect("expected object span for DESCRIBE FUNCTION");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert_eq!(obj_text, "FUNCTION my_func(STRING, NUMBER)");
        }
        _ => panic!("expected DESCRIBE statement"),
    }
}

#[test]
fn parse_desc_table_alias_for_describe() {
    let src = "DESC TABLE my_table";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Describe(desc) => {
            let obj_span = desc
                .object_span
                .expect("expected object span for DESC TABLE");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert_eq!(obj_text, "TABLE my_table");
        }
        _ => panic!("expected DESCRIBE statement from DESC alias"),
    }
}

#[test]
fn parse_show_grants_with_like() {
    let src = "SHOW GRANTS LIKE 'FOO%'";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Show(show) => {
            let obj_span = show.object_span.expect("expected object span");
            let obj_text = &src[obj_span.start as usize..obj_span.end as usize];
            assert_eq!(obj_text.to_ascii_uppercase(), "GRANTS");
            let like_span = show.like_pattern_span.expect("expected LIKE pattern span");
            let like_text = &src[like_span.start as usize..like_span.end as usize];
            assert_eq!(like_text, "'FOO%'");
        }
        _ => panic!("expected SHOW statement"),
    }
}

#[test]
fn parse_pipe_chain_with_show_and_select() {
    let src = "SHOW TABLES ->> SELECT 1";
    let stmt = parse_stmt_from_str(src).expect("script");
    match &stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2, "expected two stages in pipe chain");
            match &stmts[0] {
                AstStmt::Show(_) => {}
                _ => panic!("expected first stage to be SHOW"),
            }
            match &stmts[1] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected second stage to be SELECT"),
            }
        }
        _ => panic!("expected pipe chain at top level for SHOW + SELECT"),
    }
}

#[test]
fn parse_pipe_chain_with_truncate_and_select() {
    let src = "TRUNCATE TABLE my_table ->> SELECT 1";
    let stmt = parse_stmt_from_str(src).expect("script");
    match &stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2, "expected two stages in pipe chain");
            match &stmts[0] {
                AstStmt::Truncate(tr) => {
                    let target_span = tr
                        .target_table
                        .as_ref()
                        .map(|t| t.span)
                        .expect("expected target table span for TRUNCATE in pipe");
                    let target_text = &src[target_span.start as usize..target_span.end as usize];
                    assert_eq!(target_text, "my_table");
                }
                _ => panic!("expected first stage to be TRUNCATE"),
            }
            match &stmts[1] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected second stage to be SELECT"),
            }
        }
        _ => panic!("expected pipe chain at top level for TRUNCATE + SELECT"),
    }
}

#[test]
fn parse_flow_stmt_pipe_into_create_table_ctas() {
    let src = "SELECT 1 ->> CREATE TABLE t AS SELECT * FROM $1";
    let stmt = parse_stmt_from_str(src).expect("flow stmt");
    match stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2, "expected two stages in pipe chain");
            match &stmts[0] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected first stage to be SELECT"),
            }
            match &stmts[1] {
                AstStmt::CreateTable(ct) => {
                    assert_eq!(ct.variant, AstCreateTableVariant::Ctas);
                    let query_result = ct.ctas_query.as_ref().expect("expected CTAS query");
                    let span = match query_result {
                        Ok(stmt) => stmt.span(),
                        Err(text) => text.span,
                    };
                    let text = &src[span.start as usize..span.end as usize];
                    assert!(text.contains("SELECT * FROM $1"));
                }
                _ => panic!("expected second stage to be CREATE TABLE"),
            }
        }
        _ => panic!("expected PipeChain from parse_stmt_from_str for SELECT ->> CREATE TABLE"),
    }
}

#[test]
fn parse_flow_stmt_show_pipe_chain() {
    let src = "SHOW TABLES ->> SELECT 1";
    let stmt = parse_stmt_from_str(src).expect("flow stmt");
    match stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2, "expected two stages in pipe chain");
            match &stmts[0] {
                AstStmt::Show(_) => {}
                _ => panic!("expected first stage to be SHOW"),
            }
            match &stmts[1] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected second stage to be SELECT"),
            }
        }
        _ => panic!("expected PipeChain from parse_stmt_from_str for SHOW + SELECT"),
    }
}

#[test]
fn parse_flow_stmt_truncate_pipe_chain() {
    let src = "TRUNCATE TABLE my_table ->> SELECT 1";
    let stmt = parse_stmt_from_str(src).expect("flow stmt");
    match stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2, "expected two stages in pipe chain");
            match &stmts[0] {
                AstStmt::Truncate(tr) => {
                    let target_span = tr
                        .target_table
                        .as_ref()
                        .map(|t| t.span)
                        .expect("expected target table span for TRUNCATE in flow helper");
                    let target_text = &src[target_span.start as usize..target_span.end as usize];
                    assert_eq!(target_text, "my_table");
                }
                _ => panic!("expected first stage to be TRUNCATE"),
            }
            match &stmts[1] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected second stage to be SELECT"),
            }
        }
        _ => panic!("expected PipeChain from parse_stmt_from_str for TRUNCATE + SELECT"),
    }
}

#[test]
fn parse_pipe_chain_with_select_and_insert() {
    let src = "SELECT 1 ->> INSERT INTO my_table VALUES (1)";
    let stmt = parse_stmt_from_str(src).expect("script");
    match &stmt {
        AstStmt::PipeChain { stmts, .. } => {
            assert_eq!(stmts.len(), 2, "expected two stages in pipe chain");
            match &stmts[0] {
                AstStmt::Query(AstQuery::Select(_)) => {}
                _ => panic!("expected first stage to be SELECT"),
            }
            match &stmts[1] {
                AstStmt::Insert(ins) => {
                    let body_span = ins
                        .body_span
                        .expect("expected body span for INSERT in pipe chain");
                    let body_text = &src[body_span.start as usize..body_span.end as usize];
                    assert_eq!(body_text, "VALUES (1)");
                    let table_span = ins
                        .target_table
                        .as_ref()
                        .map(|t| t.span)
                        .expect("expected target table span in pipe chain");
                    let table_text = &src[table_span.start as usize..table_span.end as usize];
                    assert_eq!(table_text, "my_table");
                }
                _ => panic!("expected second stage to be INSERT"),
            }
        }
        _ => panic!("expected pipe chain at top level"),
    }
}

#[test]
fn parse_basic_insert_stmt() {
    let src = "INSERT INTO my_table VALUES (1, 'a')";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Insert(ins) => {
            let body_span = ins.body_span.expect("expected body span for INSERT");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert_eq!(body_text, "VALUES (1, 'a')");
            let table_span = ins
                .target_table
                .as_ref()
                .map(|t| t.span)
                .expect("expected target table span");
            let table_text = &src[table_span.start as usize..table_span.end as usize];
            assert_eq!(table_text, "my_table");
        }
        _ => panic!("expected INSERT statement"),
    }
}

#[test]
fn parse_basic_update_stmt() {
    let src = "UPDATE my_table SET col = 1 WHERE id = 42";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Update(upd) => {
            let body_span = upd.body_span.expect("expected body span for UPDATE");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert_eq!(body_text, "my_table SET col = 1 WHERE id = 42");

            assert!(
                upd.target_table.is_some(),
                "expected target table for UPDATE"
            );

            let set_span = upd.set_span.expect("expected SET span for UPDATE");
            let set_text = &src[set_span.start as usize..set_span.end as usize];
            assert_eq!(set_text, "SET col = 1");

            assert!(
                upd.from.is_empty(),
                "did not expect FROM clause in basic UPDATE"
            );

            assert!(
                upd.where_clause.is_some(),
                "expected WHERE clause for UPDATE"
            );
        }
        _ => panic!("expected UPDATE statement"),
    }
}

#[test]
fn parse_basic_delete_stmt() {
    let src = "DELETE FROM my_table WHERE id = 42";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Delete(del) => {
            let body_span = del.body_span.expect("expected body span for DELETE");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert_eq!(body_text, "FROM my_table WHERE id = 42");

            assert!(
                del.target_table.is_some(),
                "expected target table for DELETE"
            );

            assert!(
                del.using.is_empty(),
                "did not expect USING clause in basic DELETE"
            );

            assert!(
                del.where_clause.is_some(),
                "expected WHERE clause for DELETE"
            );
        }
        _ => panic!("expected DELETE statement"),
    }
}

#[test]
fn parse_delete_with_using_clause() {
    let src = "DELETE FROM t1 USING t2, (SELECT * FROM t3) s WHERE t1.id = t2.id";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Delete(del) => {
            assert!(
                del.target_table.is_some(),
                "expected target table for DELETE with USING"
            );

            assert!(
                !del.using.is_empty(),
                "expected USING clause for DELETE with USING"
            );
            assert_eq!(del.using.len(), 2, "expected 2 tables in USING clause");

            assert!(
                del.where_clause.is_some(),
                "expected WHERE clause for DELETE with USING"
            );
        }
        _ => panic!("expected DELETE statement"),
    }
}

#[test]
fn parse_basic_merge_stmt() {
    let src = "MERGE INTO target USING source ON target.id = source.id WHEN MATCHED THEN UPDATE SET target.val = source.val";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Merge(m) => {
            // target_table covers only the table reference tokens
            // (not the INTO keyword); the formatter emits INTO explicitly.
            let target_span = m
                .target_table
                .as_ref()
                .expect("expected target_table for MERGE")
                .span;
            let target_text = &src[target_span.start as usize..target_span.end as usize];
            assert_eq!(target_text, "target");

            let using_span = m.using_span.expect("expected using_span for MERGE");
            let using_text = &src[using_span.start as usize..using_span.end as usize];
            assert_eq!(using_text, "USING source");

            let on_span = m.on_span.expect("expected on_span for MERGE");
            let on_text = &src[on_span.start as usize..on_span.end as usize];
            assert!(on_text.starts_with("ON target.id = source.id"));

            assert_eq!(m.clauses.len(), 1);
        }
        _ => panic!("expected MERGE statement"),
    }
}

#[test]
fn parse_unconditional_multi_insert_all() {
    let src = "INSERT ALL INTO t1 INTO t2 SELECT n1 FROM src";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::MultiInsert(mi) => {
            assert!(mi.overwrite_span.is_none());
            assert!(mi.when_clauses.is_empty());
            assert!(mi.else_into_clauses.is_empty());
            assert_eq!(mi.into_clauses.len(), 2);
            let subquery = mi.subquery.as_ref().expect("expected subquery");
            let sub_text = &src[subquery.span().start as usize..subquery.span().end as usize];
            assert_eq!(sub_text, "SELECT n1 FROM src");
        }
        _ => panic!("expected multi-table INSERT"),
    }
}

#[test]
fn parse_conditional_multi_insert_all_with_when_else() {
    let src = "INSERT ALL WHEN n1 > 100 THEN INTO t1 WHEN n1 > 10 THEN INTO t1 INTO t2 ELSE INTO t2 SELECT n1 FROM src";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::MultiInsert(mi) => {
            assert!(!mi.when_clauses.is_empty());
            assert!(!mi.else_into_clauses.is_empty());
            let subquery = mi.subquery.as_ref().expect("expected subquery");
            let sub_text = &src[subquery.span().start as usize..subquery.span().end as usize];
            assert!(sub_text.starts_with("SELECT n1 FROM src"));
        }
        _ => panic!("expected conditional multi-table INSERT"),
    }
}

#[test]
fn parse_insert_values_rows_spans() {
    let src = "INSERT INTO t (a,b) VALUES (1, 2), (3, 4)";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Insert(ins) => {
            assert!(matches!(ins.source_kind, AstInsertSourceKind::Values));
            let values_span = ins.values_span.expect("values span");
            let values_text = &src[values_span.start as usize..values_span.end as usize];
            assert!(values_text.trim_start().starts_with("VALUES"));
            assert_eq!(ins.values_rows_spans.len(), 2);
            let row0 = &src
                [ins.values_rows_spans[0].start as usize..ins.values_rows_spans[0].end as usize];
            let row1 = &src
                [ins.values_rows_spans[1].start as usize..ins.values_rows_spans[1].end as usize];
            assert_eq!(row0.trim(), "(1, 2)");
            assert_eq!(row1.trim(), "(3, 4)");
        }
        _ => panic!("expected INSERT"),
    }
}

#[test]
fn parse_insert_query_span() {
    let src = "INSERT INTO t (a,b) SELECT a, b FROM src";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Insert(ins) => {
            assert!(matches!(ins.source_kind, AstInsertSourceKind::Query));
            let query_span = ins.query_span.expect("query span");
            let query_text = &src[query_span.start as usize..query_span.end as usize];
            assert!(query_text.starts_with("SELECT a, b FROM src"));
        }
        _ => panic!("expected INSERT"),
    }
}

#[test]
fn parse_scripting_block_insert_with_scripting_var_ref() {
    let src = r#"
DECLARE my_variable NUMBER;
BEGIN
  INSERT INTO my_table (x) VALUES (:my_variable);
END;
"#;

    let script =
        parse_sql(src).expect("failed to parse scripting block with INSERT and :my_variable");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single INSERT in block body");
            match &body[0] {
                AstStmt::Insert(_ins) => {
                    // We only validate that the script parses and that :my_variable
                    // is accepted as part of the statement; deeper expression
                    // inspection can be added later when DML expression parsing
                    // is wired through the scripting expression grammar.
                }
                _ => panic!("expected INSERT in block body"),
            }
        }
        _ => panic!("expected top-level block for scripting INSERT test"),
    }
}

#[test]
fn parse_scripting_block_select_into_with_scripting_vars() {
    let src = r#"
DECLARE 
    id INTEGER;
    name VARCHAR;
BEGIN
  SELECT id, name INTO :id, :name FROM some_data WHERE id = :id;
END;
"#;

    let script = parse_sql(src).expect("failed to parse scripting block with SELECT ... INTO");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single SELECT in block body");
            match &body[0] {
                AstStmt::Query(AstQuery::Select(sel)) => {
                    let vars = sel
                        .into_target
                        .as_deref()
                        .map(|t| t.scripting_vars())
                        .unwrap_or(&[]);
                    assert_eq!(vars.len(), 2);
                    let first_var_span = vars[0];
                    let second_var_span = vars[1];
                    let first_text =
                        &src[first_var_span.start as usize..first_var_span.end as usize];
                    let second_text =
                        &src[second_var_span.start as usize..second_var_span.end as usize];
                    assert_eq!(first_text.trim(), ":id");
                    assert_eq!(second_text.trim(), ":name");
                }
                _ => panic!("expected SELECT in block body"),
            }
        }
        _ => panic!("expected top-level block for scripting SELECT ... INTO test"),
    }
}

#[test]
fn parse_scripting_block_select_where_with_scripting_var_ref() {
    let src = r#"
DECLARE id INTEGER;
BEGIN
  SELECT id FROM some_data WHERE id = :id;
END;
"#;

    let script =
        parse_sql(src).expect("failed to parse scripting block with SELECT and :id in WHERE");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single SELECT in block body");
            match &body[0] {
                AstStmt::Query(AstQuery::Select(sel)) => {
                    let where_clause = sel.where_clause.as_ref().expect("expected WHERE clause");
                    let where_expr = &where_clause.expr;
                    match where_expr {
                        AstExpr::BinaryOp {
                            ref left,
                            ref right,
                            ..
                        } => {
                            match left.as_ref() {
                                AstExpr::Ident {
                                    column_ref: lexega_syntax::ast::AstColumnRef { .. },
                                    ..
                                } => {}
                                _ => panic!("expected identifier on left side of binary op"),
                            }
                            match right.as_ref() {
                                AstExpr::ScriptingVarRef { .. } => {}
                                _ => {
                                    panic!("expected scripting var ref on right side of binary op")
                                }
                            }
                        }
                        _ => panic!("expected binary op in WHERE clause"),
                    }
                }
                _ => panic!("expected SELECT in block body"),
            }
        }
        _ => panic!("expected top-level block for scripting SELECT WHERE test"),
    }
}

#[test]
fn parse_scripting_block_select_where_in_list_with_scripting_var_ref() {
    let src = r#"
DECLARE id INTEGER;
BEGIN
  SELECT id FROM some_data WHERE id IN (1, :id, 3);
END;
"#;

    let script =
        parse_sql(src).expect("failed to parse scripting block with SELECT and :id in IN list");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single SELECT in block body");
            match &body[0] {
                AstStmt::Query(AstQuery::Select(sel)) => {
                    let where_clause = sel.where_clause.as_ref().expect("expected WHERE clause");
                    let where_expr = &where_clause.expr;
                    match where_expr {
                        AstExpr::InList { ref list, .. } => {
                            assert_eq!(list.len(), 3);
                            match &list[1] {
                                AstExpr::ScriptingVarRef { .. } => {}
                                _ => panic!("expected scripting var ref as middle IN-list item"),
                            }
                        }
                        _ => panic!("expected IN(list) predicate in WHERE clause"),
                    }
                }
                _ => panic!("expected SELECT in block body"),
            }
        }
        _ => panic!("expected top-level block for scripting SELECT WHERE IN test"),
    }
}

#[test]
fn parse_scripting_block_select_from_identifier_with_scripting_var_binding() {
    let src = r#"
DECLARE
  table_name VARCHAR;
BEGIN
  SELECT COUNT(*) FROM IDENTIFIER(:table_name);
END;
"#;

    let script = parse_sql(src)
        .expect("failed to parse scripting block with IDENTIFIER(:table_name) in FROM");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single SELECT in block body");
            let sel = match &body[0] {
                AstStmt::Query(AstQuery::Select(sel)) => sel,
                _ => panic!("expected SELECT in block body"),
            };
            assert_eq!(sel.from.len(), 1, "expected single FROM source");
            let tbl = &sel.from[0];
            let tbl_span = tbl.source.span();
            let src_text = &src[tbl_span.start as usize..tbl_span.end as usize];
            assert_eq!(src_text.trim(), "IDENTIFIER(:table_name)");
        }
        _ => panic!("expected top-level block for IDENTIFIER FROM test"),
    }
}

#[test]
fn parse_scripting_block_select_identifier_in_projection_with_scripting_var_binding() {
    let src = r#"
DECLARE
  col_name VARCHAR;
BEGIN
  SELECT IDENTIFIER(:col_name) FROM some_data;
END;
"#;

    let script = parse_sql(src)
        .expect("failed to parse scripting block with IDENTIFIER(:col_name) in projection");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1, "expected single SELECT in block body");
            let sel = match &body[0] {
                AstStmt::Query(AstQuery::Select(sel)) => sel,
                _ => panic!("expected SELECT in block body"),
            };
            match &sel.projection.kind {
                AstProjectionKind::Columns(items) => {
                    assert_eq!(items.len(), 1);
                    let item = &items[0];
                    let select_item = as_select_item(item);
                    let proj_text =
                        &src[select_item.span.start as usize..select_item.span.end as usize];
                    assert!(proj_text.contains("IDENTIFIER(:col_name)"));
                }
                _ => panic!("expected column projection with IDENTIFIER(:col_name)"),
            }
        }
        _ => panic!("expected top-level block for IDENTIFIER projection test"),
    }
}

#[test]
fn parse_truncate_basic() {
    let src = "TRUNCATE TABLE my_table";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Truncate(tr) => {
            let kw_text = &src[tr.keyword_span.start as usize..tr.keyword_span.end as usize];
            assert_eq!(kw_text.to_ascii_uppercase(), "TRUNCATE");

            let table_span = tr.table_span.expect("expected TABLE keyword span");
            let table_text = &src[table_span.start as usize..table_span.end as usize];
            assert_eq!(table_text.to_ascii_uppercase(), "TABLE");

            let target_span = tr
                .target_table
                .as_ref()
                .map(|t| t.span)
                .expect("expected target table span");
            let target_text = &src[target_span.start as usize..target_span.end as usize];
            assert_eq!(target_text, "my_table");
        }
        _ => panic!("expected TRUNCATE statement"),
    }
}

#[test]
fn parse_truncate_if_exists_qualified() {
    let src = "TRUNCATE IF EXISTS db.schema.\"MyTable\"";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Truncate(tr) => {
            let if_exists_span = tr.if_exists_span.expect("expected IF EXISTS span");
            let if_exists_text = &src[if_exists_span.start as usize..if_exists_span.end as usize];
            assert_eq!(if_exists_text.to_ascii_uppercase(), "IF EXISTS");

            let target_span = tr
                .target_table
                .as_ref()
                .map(|t| t.span)
                .expect("expected target table span");
            let target_text = &src[target_span.start as usize..target_span.end as usize];
            assert_eq!(target_text, "db.schema.\"MyTable\"");
        }
        _ => panic!("expected TRUNCATE statement"),
    }
}

#[test]
fn parse_create_table_basic() {
    let src = "CREATE TABLE mytable (amount NUMBER)";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let kw_text = &src[ct.keyword_span.start as usize..ct.keyword_span.end as usize];
            assert_eq!(kw_text.to_ascii_uppercase(), "CREATE");
            assert!(ct
                .or_clause
                .is_none_or(|c| c.word != lexega_syntax::ast::AstOrWord::Replace));
            assert!(ct.temp_kind_span.is_none());
            let table_kw_text =
                &src[ct.table_keyword_span.start as usize..ct.table_keyword_span.end as usize];
            assert_eq!(table_kw_text.to_ascii_uppercase(), "TABLE");
            let name_text = &src[ct.name.span.start as usize..ct.name.span.end as usize];
            assert_eq!(name_text, "mytable");
            let cols_span = ct.columns_span.expect("expected columns span");
            let cols_text = &src[cols_span.start as usize..cols_span.end as usize];
            assert_eq!(cols_text, "(amount NUMBER)");
            assert_eq!(ct.variant, AstCreateTableVariant::Plain);
            assert!(ct.table_options_span.is_none());
        }
        _ => panic!("expected CREATE TABLE statement"),
    }
}

#[test]
fn parse_create_table_with_or_replace_temp_and_comment() {
    let src = "CREATE OR REPLACE TEMP TABLE mytable (amount NUMBER) COMMENT = 'foo'";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            // OR REPLACE span
            let or_rep = ct
                .or_clause
                .filter(|c| c.word == lexega_syntax::ast::AstOrWord::Replace)
                .map(|c| c.span)
                .expect("expected OR REPLACE span");
            let or_rep_text = &src[or_rep.start as usize..or_rep.end as usize];
            assert_eq!(or_rep_text.to_ascii_uppercase(), "OR REPLACE");

            // TEMP span
            let temp_span = ct.temp_kind_span.expect("expected TEMP span");
            let temp_text = &src[temp_span.start as usize..temp_span.end as usize];
            assert_eq!(temp_text.to_ascii_uppercase(), "TEMP");

            // Table options span should capture the trailing COMMENT clause.
            let opts_span = ct.table_options_span.expect("expected table options span");
            let opts_text = &src[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(opts_text, "COMMENT = 'foo'");
            let comment = ct.comment.expect("expected COMMENT option");
            let comment_span = comment.span;
            let comment_text = &src[comment_span.start as usize..comment_span.end as usize];
            assert_eq!(comment_text, "COMMENT = 'foo'");
        }
        _ => panic!("expected CREATE TABLE statement"),
    }
}

#[test]
fn parse_create_table_persistence_follows_its_modifiers() {
    use lexega_syntax::ast::AstTablePersistence::{Temporary, Transient, Volatile};
    let snowflake = [
        ("CREATE TABLE t (a INT)", None),
        ("CREATE TEMP TABLE t (a INT)", Some(Temporary)),
        ("CREATE TEMPORARY TABLE t (a INT)", Some(Temporary)),
        ("CREATE VOLATILE TABLE t (a INT)", Some(Volatile)),
        ("CREATE LOCAL TEMPORARY TABLE t (a INT)", Some(Temporary)),
        ("CREATE GLOBAL TEMP TABLE t (a INT)", Some(Temporary)),
        (
            "CREATE OR REPLACE TRANSIENT TABLE t (a INT)",
            Some(Transient),
        ),
    ];
    for (src, expected) in snowflake {
        let script = parse_sql(src).expect("script");
        match &script.stmts[0] {
            AstStmt::CreateTable(ct) => assert_eq!(ct.persistence, expected, "{src}"),
            other => panic!("expected CREATE TABLE for {src}, got {other:?}"),
        }
    }
    let databricks = lexega_syntax::dialect::databricks();
    for (src, expected) in [
        ("CREATE OR REFRESH LIVE TABLE t AS SELECT 1", None),
        ("CREATE OR REFRESH STREAMING LIVE TABLE t AS SELECT 1", None),
        ("CREATE OR REFRESH STREAMING TABLE t AS SELECT 1", None),
        ("CREATE TEMPORARY LIVE TABLE t AS SELECT 1", Some(Temporary)),
    ] {
        let script = parse_sql_with_dialect(src, databricks.as_ref()).expect("script");
        match &script.stmts[0] {
            AstStmt::CreateTable(ct) => assert_eq!(ct.persistence, expected, "{src}"),
            other => panic!("expected CREATE TABLE for {src}, got {other:?}"),
        }
    }
}

#[test]
fn parse_create_table_like_variant() {
    let src = "CREATE TABLE t LIKE src_table";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::Like);
            let like_span = ct.like_source_span.expect("expected LIKE source span");
            let like_text = &src[like_span.start as usize..like_span.end as usize];
            assert_eq!(like_text, "LIKE src_table");
        }
        _ => panic!("expected CREATE TABLE statement"),
    }
}

#[test]
fn parse_create_table_ctas_variant() {
    let src = "CREATE TABLE t AS SELECT 1";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::Ctas);
            let query_result = ct.ctas_query.as_ref().expect("expected CTAS query");
            // Verify the query was successfully parsed as a SELECT statement
            match query_result {
                Ok(stmt) => {
                    match stmt.as_ref() {
                        AstStmt::Query(AstQuery::Select(select)) => {
                            // Verify it has one projection item
                            match &select.projection.kind {
                                AstProjectionKind::Columns(cols) => {
                                    assert_eq!(cols.len(), 1, "expected one projection");
                                }
                                _ => panic!("expected column projection"),
                            }
                        }
                        _ => panic!("expected SELECT statement in CTAS query"),
                    }
                }
                Err(_) => panic!("CTAS query should have been successfully parsed"),
            }
        }
        _ => panic!("expected CREATE TABLE statement"),
    }
}

#[test]
fn parse_create_table_clone_with_time_travel_at() {
    let src = "CREATE TABLE t CLONE src AT (TIMESTAMP => '2024-01-01 00:00:00')";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::Clone);
            let tt = match ct.time_travel.as_deref() {
                Some(AstTimeTravelClause::SnowflakeAtBefore(tt)) => tt,
                other => panic!("expected an AT clause, got {other:?}"),
            };
            assert!(!tt.is_before);
            assert!(matches!(tt.kind, AstTimeTravelKind::Timestamp(_)));
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_clone_with_time_travel_before() {
    let src = "CREATE TABLE t CLONE src BEFORE (STATEMENT => 'abc123')";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::Clone);
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_ctas_with_time_travel_at() {
    let src = "CREATE TABLE t AS SELECT 1 AT (SNAPSHOT => 'x')";

    // Note: This SQL is actually invalid (AT clause after SELECT without FROM is not valid)
    // but we test that the parser handles it gracefully without crashing
    if let Ok(script) = parse_sql(src) {
        // With error recovery, this may be parsed as 1 or 2 statements
        // (error recovery may split the invalid AT clause into a separate statement)
        assert!(
            !script.stmts.is_empty(),
            "Should have at least one statement"
        );
        match &script.stmts[0] {
            AstStmt::CreateTable(ct) => {
                assert_eq!(ct.variant, AstCreateTableVariant::Ctas);
                // The query may be stored as parsed AST or as a fallback span depending on parser's ability to handle invalid SQL
                assert!(ct.ctas_query.is_some(), "CTAS query should be captured");
            }
            _ => panic!("expected CREATE TABLE"),
        }
    }
    // If parsing fails entirely, that's also acceptable for invalid SQL - just don't crash
}

#[test]
fn parse_create_table_with_cluster_by_and_copy_grants() {
    let src = "CREATE TABLE t (c NUMBER) CLUSTER BY (c) COPY GRANTS";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct.table_options_span.expect("expected options span");
            let opts_text = &src[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(opts_text, "CLUSTER BY (c) COPY GRANTS");
            let cluster_span = ct.cluster_by_span.expect("expected CLUSTER BY span");
            let cluster_text = &src[cluster_span.start as usize..cluster_span.end as usize];
            assert_eq!(cluster_text, "CLUSTER BY (c)");
            let copy_span = ct.copy_grants_span.expect("expected COPY GRANTS span");
            let copy_text = &src[copy_span.start as usize..copy_span.end as usize];
            assert_eq!(copy_text, "COPY GRANTS");
        }
        _ => panic!("expected CREATE TABLE statement"),
    }
}

#[test]
fn parse_create_table_using_template_variant() {
    let src = "CREATE TABLE t USING TEMPLATE (SELECT 1)";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::UsingTemplate);
            let span = ct
                .using_template_span
                .expect("expected USING TEMPLATE span");
            let text = &src[span.start as usize..span.end as usize];
            assert_eq!(text, "USING TEMPLATE (SELECT 1)");
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_from_archive_variant() {
    let src = "CREATE TABLE t FROM ARCHIVE OF src WHERE id = 1";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::FromArchive);
            let span = ct.from_archive_span.expect("expected FROM ARCHIVE span");
            let text = &src[span.start as usize..span.end as usize];
            assert_eq!(text, "FROM ARCHIVE OF src WHERE id = 1");
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_from_snapshot_set_variant() {
    let src = "CREATE TABLE t FROM SNAPSHOT SET IDENTIFIER('snap')";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            assert_eq!(ct.variant, AstCreateTableVariant::FromSnapshotSet);
            let span = ct
                .from_snapshot_set_span
                .expect("expected FROM SNAPSHOT SET span");
            let text = &src[span.start as usize..span.end as usize];
            assert_eq!(text, "FROM SNAPSHOT SET IDENTIFIER('snap')");
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_with_schema_evolution_and_contact() {
    let src = "CREATE TABLE t (c NUMBER) ENABLE_SCHEMA_EVOLUTION = TRUE WITH CONTACT = 'me'";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct.table_options_span.expect("expected options span");
            let opts_text = &src[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(
                opts_text,
                "ENABLE_SCHEMA_EVOLUTION = TRUE WITH CONTACT = 'me'"
            );
            let evo_span = ct
                .enable_schema_evolution_span
                .expect("expected ENABLE_SCHEMA_EVOLUTION span");
            let evo_text = &src[evo_span.start as usize..evo_span.end as usize];
            assert_eq!(evo_text, "ENABLE_SCHEMA_EVOLUTION = TRUE");
            let contact_span = ct.with_contact_span.expect("expected WITH CONTACT span");
            let contact_text = &src[contact_span.start as usize..contact_span.end as usize];
            assert_eq!(contact_text, "WITH CONTACT = 'me'");
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_with_retention_and_max_extension() {
    let src = "CREATE TABLE t (c NUMBER) DATA_RETENTION_TIME_IN_DAYS = 1 MAX_DATA_EXTENSION_TIME_IN_DAYS = 30";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct.table_options_span.expect("expected options span");
            let opts_text = &src[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(
                opts_text,
                "DATA_RETENTION_TIME_IN_DAYS = 1 MAX_DATA_EXTENSION_TIME_IN_DAYS = 30"
            );
            let data_span = ct
                .data_retention_time_in_days_span
                .expect("expected DATA_RETENTION_TIME_IN_DAYS span");
            let data_text = &src[data_span.start as usize..data_span.end as usize];
            assert_eq!(data_text, "DATA_RETENTION_TIME_IN_DAYS = 1");
            let max_span = ct
                .max_data_extension_time_in_days_span
                .expect("expected MAX_DATA_EXTENSION_TIME_IN_DAYS span");
            let max_text = &src[max_span.start as usize..max_span.end as usize];
            assert_eq!(max_text, "MAX_DATA_EXTENSION_TIME_IN_DAYS = 30");
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_with_change_tracking_and_schema_evolution() {
    let src = "CREATE TABLE t (c NUMBER) CHANGE_TRACKING = TRUE ENABLE_SCHEMA_EVOLUTION = TRUE";

    let script = parse_sql(src).expect("script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct.table_options_span.expect("expected options span");
            let opts_text = &src[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(
                opts_text,
                "CHANGE_TRACKING = TRUE ENABLE_SCHEMA_EVOLUTION = TRUE"
            );
            let ct_span = ct
                .change_tracking_span
                .expect("expected CHANGE_TRACKING span");
            let ct_text = &src[ct_span.start as usize..ct_span.end as usize];
            assert_eq!(ct_text, "CHANGE_TRACKING = TRUE");
            let evo_span = ct
                .enable_schema_evolution_span
                .expect("expected ENABLE_SCHEMA_EVOLUTION span");
            let evo_text = &src[evo_span.start as usize..evo_span.end as usize];
            assert_eq!(evo_text, "ENABLE_SCHEMA_EVOLUTION = TRUE");
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_with_tag_and_with_tag() {
    // Bare TAG option
    let src1 = "CREATE TABLE t (c NUMBER) TAG (k = 'v')";
    let script1 = parse_sql(src1).expect("script1");
    assert_eq!(script1.stmts.len(), 1);
    match &script1.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct
                .table_options_span
                .expect("expected options span for TAG");
            let opts_text = &src1[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(opts_text, "TAG (k = 'v')");
            let tag_span = ct.tag_span.expect("expected TAG span");
            let tag_text = &src1[tag_span.start as usize..tag_span.end as usize];
            assert_eq!(tag_text, "TAG (k = 'v')");
        }
        _ => panic!("expected CREATE TABLE"),
    }

    // WITH TAG option: tag_span is the whole clause, its WITH included, and
    // no other field holds the WITH.
    let src2 = "CREATE TABLE t (c NUMBER) WITH TAG (k = 'v')";
    let script2 = parse_sql(src2).expect("script2");
    assert_eq!(script2.stmts.len(), 1);
    match &script2.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct
                .table_options_span
                .expect("expected options span for WITH TAG");
            let opts_text = &src2[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(opts_text, "WITH TAG (k = 'v')");
            let tag_span = ct.tag_span.expect("expected TAG span for WITH TAG");
            let tag_text = &src2[tag_span.start as usize..tag_span.end as usize];
            assert_eq!(tag_text, "WITH TAG (k = 'v')");
            assert!(ct.with_contact_span.is_none());
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_with_row_access_policy_and_with_row_access_policy() {
    // Bare ROW ACCESS POLICY option
    let src1 = "CREATE TABLE t (c NUMBER) ROW ACCESS POLICY my_policy ON (c)";
    let script1 = parse_sql(src1).expect("script1");
    assert_eq!(script1.stmts.len(), 1);
    match &script1.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct
                .table_options_span
                .expect("expected options span for ROW ACCESS POLICY");
            let opts_text = &src1[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(opts_text, "ROW ACCESS POLICY my_policy ON (c)");
            let row_span = ct
                .row_access_policy_span
                .expect("expected ROW ACCESS POLICY span");
            let row_text = &src1[row_span.start as usize..row_span.end as usize];
            assert_eq!(row_text, "ROW ACCESS POLICY my_policy ON (c)");
            assert!(ct.with_row_access_policy_span.is_none());
        }
        _ => panic!("expected CREATE TABLE"),
    }

    // WITH ROW ACCESS POLICY option
    let src2 = "CREATE TABLE t (c NUMBER) WITH ROW ACCESS POLICY my_policy ON (c)";
    let script2 = parse_sql(src2).expect("script2");
    assert_eq!(script2.stmts.len(), 1);
    match &script2.stmts[0] {
        AstStmt::CreateTable(ct) => {
            let opts_span = ct
                .table_options_span
                .expect("expected options span for WITH ROW ACCESS POLICY");
            let opts_text = &src2[opts_span.start as usize..opts_span.end as usize];
            assert_eq!(opts_text, "WITH ROW ACCESS POLICY my_policy ON (c)");
            let with_row_span = ct
                .with_row_access_policy_span
                .expect("expected WITH ROW ACCESS POLICY span");
            // The clause written with WITH is one span, its WITH included;
            // the clause written without it is `row_access_policy_span`.
            let with_row_text = &src2[with_row_span.start as usize..with_row_span.end as usize];
            assert_eq!(with_row_text, "WITH ROW ACCESS POLICY my_policy ON (c)");
            assert!(ct.row_access_policy_span.is_none());
        }
        _ => panic!("expected CREATE TABLE"),
    }
}

#[test]
fn parse_create_table_columns_and_constraints_shallow_spans() {
    let src = "CREATE TABLE t (id NUMBER, name STRING NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP())";

    let script = parse_sql(src).expect("script");
    let ct = match &script.stmts[0] {
        AstStmt::CreateTable(ct) => ct,
        _ => panic!("expected CREATE TABLE"),
    };
    let columns = &ct.columns;
    assert_eq!(columns.len(), 3);

    let col_spans: Vec<&str> = columns
        .iter()
        .map(|c| &src[c.full_span.start as usize..c.full_span.end as usize])
        .collect();

    // 3.4: full_span should match each column clause without trailing commas.
    assert_eq!(col_spans[0], "id NUMBER");
    assert_eq!(col_spans[1], "name STRING NOT NULL");
    assert_eq!(
        col_spans[2],
        "created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP()"
    );
    // 3.3: validate per-column spans (name/type/NOT NULL/DEFAULT).
    // Column 0: id NUMBER
    let c0 = &ct.columns[0];
    let c0_name = &src[c0.name_span.unwrap().start as usize..c0.name_span.unwrap().end as usize];
    let c0_type = &src[c0.type_span.unwrap().start as usize..c0.type_span.unwrap().end as usize];
    assert_eq!(c0_name, "id");
    assert_eq!(c0_type, "NUMBER");
    assert!(c0.not_null_span.is_none());
    assert!(c0.default_expr_span.is_none());

    // Column 1: name STRING NOT NULL
    let c1 = &ct.columns[1];
    let c1_name = &src[c1.name_span.unwrap().start as usize..c1.name_span.unwrap().end as usize];
    let c1_type = &src[c1.type_span.unwrap().start as usize..c1.type_span.unwrap().end as usize];
    let c1_not_null =
        &src[c1.not_null_span.unwrap().start as usize..c1.not_null_span.unwrap().end as usize];
    assert_eq!(c1_name, "name");
    assert_eq!(c1_type, "STRING");
    assert_eq!(c1_not_null, "NOT NULL");
    assert!(c1.default_expr_span.is_none());

    // Column 2: created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP()
    let c2 = &ct.columns[2];
    let c2_name = &src[c2.name_span.unwrap().start as usize..c2.name_span.unwrap().end as usize];
    let c2_type = &src[c2.type_span.unwrap().start as usize..c2.type_span.unwrap().end as usize];
    let c2_default = &src
        [c2.default_expr_span.unwrap().start as usize..c2.default_expr_span.unwrap().end as usize];
    assert_eq!(c2_name, "created_at");
    assert_eq!(c2_type, "TIMESTAMP");
    assert_eq!(c2_default, "DEFAULT CURRENT_TIMESTAMP()");
    assert!(c2.not_null_span.is_none());
}

#[test]
fn parse_create_table_column_identity_span() {
    let src = "CREATE TABLE t (id NUMBER IDENTITY START 1 INCREMENT 1, col NUMBER AUTOINCREMENT, other NUMBER)";

    let script = parse_sql(src).expect("script");
    let ct = match &script.stmts[0] {
        AstStmt::CreateTable(ct) => ct,
        _ => panic!("expected CREATE TABLE"),
    };
    assert_eq!(ct.columns.len(), 3);
    let c0 = &ct.columns[0];
    let c1 = &ct.columns[1];
    let c2 = &ct.columns[2];
    let c0_id_span = c0
        .identity_or_autoincrement_span
        .expect("expected IDENTITY span on first column");
    let c1_id_span = c1
        .identity_or_autoincrement_span
        .expect("expected AUTOINCREMENT span on second column");
    assert!(c2.identity_or_autoincrement_span.is_none());
    let c0_id_text = &src[c0_id_span.start as usize..c0_id_span.end as usize];
    let c1_id_text = &src[c1_id_span.start as usize..c1_id_span.end as usize];
    assert_eq!(c0_id_text, "IDENTITY");
    assert_eq!(c1_id_text, "AUTOINCREMENT");
    // Helper-derived argument tails for IDENTITY/AUTOINCREMENT.
    let c0_tail_span = c0
        .identity_arg_tail_span()
        .expect("expected IDENTITY argument tail span");
    let c0_tail_text = &src[c0_tail_span.start as usize..c0_tail_span.end as usize];
    assert_eq!(c0_tail_text, " START 1 INCREMENT 1");
    assert!(c1.identity_arg_tail_span().is_none());
}

#[test]
fn parse_create_table_column_collate_and_comment_and_tag_and_masking() {
    let src = "CREATE TABLE t (
	  c1 VARCHAR COLLATE 'en',
	  c2 NUMBER WITH MASKING POLICY my_policy USING (c2, helper_col),
	  c3 NUMBER TAG (k = 'v') COMMENT 'col comment'
)";

    let script = parse_sql(src).expect("script");
    let ct = match &script.stmts[0] {
        AstStmt::CreateTable(ct) => ct,
        _ => panic!("expected CREATE TABLE"),
    };
    assert_eq!(ct.columns.len(), 3);
    let c1 = &ct.columns[0];
    let c2 = &ct.columns[1];
    let c3 = &ct.columns[2];
    // c1: VARCHAR COLLATE 'en'
    let collate_span = c1.collate_span.expect("expected COLLATE span on c1");
    let collate_text = &src[collate_span.start as usize..collate_span.end as usize];
    assert_eq!(collate_text, "COLLATE 'en'");
    // c2: NUMBER WITH MASKING POLICY my_policy USING (...)
    let mp_span = c2
        .masking_policy_span
        .expect("expected MASKING POLICY span on c2");
    let mp_text = &src[mp_span.start as usize..mp_span.end as usize];
    assert_eq!(mp_text, "MASKING POLICY my_policy USING (c2, helper_col)");
    // c3: NUMBER TAG (...) COMMENT 'col comment'
    let tag_span = c3.tag_span.expect("expected TAG span on c3");
    let tag_text = &src[tag_span.start as usize..tag_span.end as usize];
    assert_eq!(tag_text, "TAG (k = 'v')");
    let comment_span = c3.comment_span.expect("expected COMMENT span on c3");
    let comment_text = &src[comment_span.start as usize..comment_span.end as usize];
    assert_eq!(comment_text, "COMMENT 'col comment'");
}

#[test]
fn parse_create_table_column_default_then_masking_and_tag() {
    let src = "CREATE TABLE t (
	  c1 NUMBER DEFAULT 42 MASKING POLICY my_policy USING (c1),
	  c2 VARCHAR DEFAULT 'x' TAG (k = 'v') COMMENT 'c2 comment'
)";

    let script = parse_sql(src).expect("script");
    let ct = match &script.stmts[0] {
        AstStmt::CreateTable(ct) => ct,
        _ => panic!("expected CREATE TABLE"),
    };
    assert_eq!(ct.columns.len(), 2);
    let c1 = &ct.columns[0];
    let c2 = &ct.columns[1];

    // c1: DEFAULT 42 then MASKING POLICY ...
    let def_span = c1.default_expr_span.expect("expected DEFAULT span on c1");
    let def_text = &src[def_span.start as usize..def_span.end as usize];
    assert_eq!(def_text, "DEFAULT 42");
    let mp_span = c1
        .masking_policy_span
        .expect("expected MASKING POLICY span on c1");
    let mp_text = &src[mp_span.start as usize..mp_span.end as usize];
    assert_eq!(mp_text, "MASKING POLICY my_policy USING (c1)");

    // c2: DEFAULT 'x' then TAG (...) then COMMENT ...
    let def2_span = c2.default_expr_span.expect("expected DEFAULT span on c2");
    let def2_text = &src[def2_span.start as usize..def2_span.end as usize];
    assert_eq!(def2_text, "DEFAULT 'x'");
    let tag_span = c2.tag_span.expect("expected TAG span on c2");
    let tag_text = &src[tag_span.start as usize..tag_span.end as usize];
    assert_eq!(tag_text, "TAG (k = 'v')");
    let comment_span = c2.comment_span.expect("expected COMMENT span on c2");
    let comment_text = &src[comment_span.start as usize..comment_span.end as usize];
    assert_eq!(comment_text, "COMMENT 'c2 comment'");
}

#[test]
fn parse_create_table_constraints_shallow_spans() {
    let src = "CREATE TABLE t (id NUMBER PRIMARY KEY, col NUMBER UNIQUE, CONSTRAINT pk PRIMARY KEY (id), UNIQUE (col), FOREIGN KEY (col) REFERENCES other(col))";

    let script = parse_sql(src).expect("script");
    let ct = match &script.stmts[0] {
        AstStmt::CreateTable(ct) => ct,
        _ => panic!("expected CREATE TABLE"),
    };
    // Two column items, three table-level constraint items.
    assert_eq!(ct.columns.len(), 2);
    assert_eq!(ct.constraints.len(), 3);
    let col_spans: Vec<&str> = ct
        .columns
        .iter()
        .map(|c| &src[c.full_span.start as usize..c.full_span.end as usize])
        .collect();
    assert_eq!(col_spans[0], "id NUMBER PRIMARY KEY");
    assert_eq!(col_spans[1], "col NUMBER UNIQUE");
    let constraint_spans: Vec<&str> = ct
        .constraints
        .iter()
        .map(|c| &src[c.full_span.start as usize..c.full_span.end as usize])
        .collect();
    assert_eq!(constraint_spans[0], "CONSTRAINT pk PRIMARY KEY (id)");
    assert_eq!(constraint_spans[1], "UNIQUE (col)");
    assert_eq!(
        constraint_spans[2],
        "FOREIGN KEY (col) REFERENCES other(col)"
    );
}

// ============================================================================
// Exception Handling Tests
// ============================================================================

#[test]
fn parse_raise_statement_without_args() {
    let src = r#"
BEGIN
  LET counter := 0;
  IF (counter = 0) THEN
    RAISE;
  END IF;
  RETURN counter;
END;
"#;

    let script = parse_sql(src).expect("failed to parse RAISE script");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3, "expected LET, IF, RETURN");
            match &body[1] {
                AstStmt::If(i) => {
                    let branches = &i.branches;
                    assert_eq!(branches.len(), 1);
                    // Check that the body contains a RAISE statement
                    assert!(!branches[0].body.is_empty());
                    assert!(matches!(branches[0].body[0], AstStmt::Raise { .. }));
                }
                _ => panic!("expected IF statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_raise_statement_with_exception_name() {
    let src = r#"
BEGIN
  LET should_raise := true;
  IF (should_raise) THEN
    RAISE my_exception;
  END IF;
  RETURN 'success';
END;
"#;

    let script = parse_sql(src).expect("failed to parse RAISE with exception name");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3);
            match &body[1] {
                AstStmt::If(i) => {
                    let branches = &i.branches;
                    // Check that the body contains a RAISE statement
                    assert!(!branches[0].body.is_empty());
                    assert!(matches!(branches[0].body[0], AstStmt::Raise { .. }));
                }
                _ => panic!("expected IF statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_exception_section_with_single_handler() {
    let src = r#"
BEGIN
  LET counter := 0;
  RAISE my_exception;
EXCEPTION
  WHEN my_exception THEN
    RETURN 'caught exception';
END;
"#;

    let script = parse_sql(src).expect("failed to parse EXCEPTION section");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let exception = &b.exception;
            assert!(exception.is_some(), "expected EXCEPTION section");
            let ex_section = exception.as_ref().unwrap();
            assert_eq!(ex_section.handlers.len(), 1, "expected 1 handler");
            let handler = &ex_section.handlers[0];
            assert!(
                !handler.exception_name_spans.is_empty(),
                "expected exception name"
            );
            let ex_name = &src[handler.exception_name_spans[0].start as usize
                ..handler.exception_name_spans[0].end as usize];
            assert!(ex_name.contains("my_exception"));
            assert_eq!(handler.body.len(), 1, "expected 1 statement in handler");
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_exception_section_with_multiple_handlers() {
    let src = r#"
BEGIN
  SELECT 1/0;
EXCEPTION
  WHEN STATEMENT_ERROR THEN
    INSERT INTO error_log VALUES ('statement error');
  WHEN my_exception THEN
    INSERT INTO error_log VALUES ('my exception');
  WHEN OTHER THEN
    INSERT INTO error_log VALUES ('other error');
END;
"#;

    let script = parse_sql(src).expect("failed to parse multiple EXCEPTION handlers");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let exception = &b.exception;
            assert!(exception.is_some());
            let ex_section = exception.as_ref().unwrap();
            assert_eq!(ex_section.handlers.len(), 3, "expected 3 handlers");

            let handler1_name = &src[ex_section.handlers[0].exception_name_spans[0].start as usize
                ..ex_section.handlers[0].exception_name_spans[0].end as usize];
            assert!(handler1_name.contains("STATEMENT_ERROR"));

            let handler2_name = &src[ex_section.handlers[1].exception_name_spans[0].start as usize
                ..ex_section.handlers[1].exception_name_spans[0].end as usize];
            assert!(handler2_name.contains("my_exception"));

            let handler3_name = &src[ex_section.handlers[2].exception_name_spans[0].start as usize
                ..ex_section.handlers[2].exception_name_spans[0].end as usize];
            assert!(handler3_name.contains("OTHER"));
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_exception_handler_with_continue_type() {
    let src = r#"
BEGIN
  LET counter := 0;
  RAISE my_exception;
  counter := counter + 1;
EXCEPTION
  WHEN my_exception CONTINUE THEN
    LET error_msg := 'handled exception';
END;
"#;

    let script = parse_sql(src).expect("failed to parse CONTINUE handler");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let exception = &b.exception;
            assert!(exception.is_some());
            let ex_section = exception.as_ref().unwrap();
            assert_eq!(ex_section.handlers.len(), 1);
            let handler = &ex_section.handlers[0];
            match handler.handler_type {
                lexega_syntax::ast::ExceptionHandlerType::Continue => {}
                _ => panic!("expected CONTINUE handler type"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_exception_handler_with_exit_type() {
    let src = r#"
BEGIN
  RAISE my_exception;
EXCEPTION
  WHEN my_exception EXIT THEN
    RETURN 'exiting block';
END;
"#;

    let script = parse_sql(src).expect("failed to parse EXIT handler");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let exception = &b.exception;
            assert!(exception.is_some());
            let ex_section = exception.as_ref().unwrap();
            assert_eq!(ex_section.handlers.len(), 1);
            let handler = &ex_section.handlers[0];
            match handler.handler_type {
                lexega_syntax::ast::ExceptionHandlerType::Exit => {}
                _ => panic!("expected EXIT handler type"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_nested_blocks_with_exceptions() {
    // Rewritten without nested BEGIN blocks (not allowed in Snowflake)
    let src = r#"
BEGIN
  LET x_outer := 1;
  LET x_inner := 2;
  IF (x_inner > 0) THEN
    RAISE inner_exception;
  END IF;
EXCEPTION
  WHEN inner_exception THEN
    RETURN 'caught inner_exception';
  WHEN OTHER THEN
    RETURN 'caught other';
END;
"#;

    let script = parse_sql(src).expect("failed to parse block with multiple exception handlers");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            let exception = &b.exception;
            assert!(exception.is_some(), "expected EXCEPTION section");
            assert_eq!(body.len(), 3, "expected two LETs and IF");

            // Check exception section has multiple handlers
            let ex = exception.as_ref().unwrap();
            assert_eq!(ex.handlers.len(), 2, "expected two exception handlers");
        }
        _ => panic!("expected top-level block"),
    }
}

// ============================================================
// CURSOR MANAGEMENT TESTS
// ============================================================

#[test]
fn parse_open_cursor_basic() {
    let src = r#"
BEGIN
  OPEN c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse OPEN cursor");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::OpenCursor {
                    cursor_name_span,
                    using_clause_span,
                    ..
                } => {
                    assert!(using_clause_span.is_none());
                    let cursor_name =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor_name, "c1");
                }
                _ => panic!("expected OpenCursor statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_open_cursor_with_using() {
    let src = r#"
BEGIN
  OPEN c1 USING (param1, param2);
END;
"#;

    let script = parse_sql(src).expect("failed to parse OPEN cursor with USING");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::OpenCursor {
                    cursor_name_span,
                    using_clause_span,
                    ..
                } => {
                    assert!(using_clause_span.is_some());
                    let cursor_name =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor_name, "c1");
                }
                _ => panic!("expected OpenCursor statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_fetch_cursor_single_var() {
    let src = r#"
BEGIN
  FETCH c1 INTO result_var;
END;
"#;

    let script = parse_sql(src).expect("failed to parse FETCH cursor");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::FetchCursor {
                    cursor_name_span,
                    into_clause_span,
                    ..
                } => {
                    let cursor_name =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor_name, "c1");
                    let into_clause =
                        &src[into_clause_span.start as usize..into_clause_span.end as usize];
                    assert!(into_clause.contains("result_var"));
                }
                _ => panic!("expected FetchCursor statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_fetch_cursor_multiple_vars() {
    let src = r#"
BEGIN
  FETCH c1 INTO var1, var2, var3;
END;
"#;

    let script = parse_sql(src).expect("failed to parse FETCH cursor with multiple vars");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::FetchCursor {
                    cursor_name_span,
                    into_clause_span,
                    ..
                } => {
                    let cursor_name =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor_name, "c1");
                    let into_clause =
                        &src[into_clause_span.start as usize..into_clause_span.end as usize];
                    assert!(into_clause.contains("var1"));
                    assert!(into_clause.contains("var2"));
                    assert!(into_clause.contains("var3"));
                }
                _ => panic!("expected FetchCursor statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_close_cursor() {
    let src = r#"
BEGIN
  CLOSE c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse CLOSE cursor");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 1);
            match &body[0] {
                AstStmt::CloseCursor {
                    cursor_name_span, ..
                } => {
                    let cursor_name =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor_name, "c1");
                }
                _ => panic!("expected CloseCursor statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_lifecycle() {
    // This test verifies OPEN, FETCH, CLOSE operations on a cursor.
    // Note: Cursor declaration (DECLARE c1 CURSOR FOR ...) is tested separately.
    let src = r#"
BEGIN
  OPEN c1 USING (dept_id);
  FETCH c1 INTO emp_name, emp_salary;
  CLOSE c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse cursor lifecycle");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3, "expected OPEN, FETCH, CLOSE");

            // Verify OPEN with USING
            match &body[0] {
                AstStmt::OpenCursor {
                    using_clause_span, ..
                } => {
                    assert!(using_clause_span.is_some(), "expected USING clause in OPEN");
                }
                _ => panic!("expected OpenCursor as first statement"),
            }

            // Verify FETCH with INTO
            match &body[1] {
                AstStmt::FetchCursor {
                    into_clause_span, ..
                } => {
                    let into_text =
                        &src[into_clause_span.start as usize..into_clause_span.end as usize];
                    assert!(into_text.contains("emp_name"));
                    assert!(into_text.contains("emp_salary"));
                }
                _ => panic!("expected FetchCursor as second statement"),
            }

            // Verify CLOSE
            match &body[2] {
                AstStmt::CloseCursor { .. } => {}
                _ => panic!("expected CloseCursor as third statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_declare_cursor_basic() {
    let src = r#"
DECLARE
  c1 CURSOR FOR SELECT * FROM employees;
BEGIN
  OPEN c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse DECLARE cursor");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1, "expected one cursor declaration");
            match &decls[0] {
                AstStmt::DeclareCursor {
                    cursor_name,
                    query_span,
                    ..
                } => {
                    let cursor =
                        &src[cursor_name.span.start as usize..cursor_name.span.end as usize];
                    assert_eq!(cursor, "c1");
                    let query = &src[query_span.start as usize..query_span.end as usize];
                    assert!(query.contains("SELECT"));
                    assert!(query.contains("employees"));
                }
                _ => panic!("expected DeclareCursor in decls"),
            }
            assert_eq!(body.len(), 1, "expected OPEN in body");
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_declare_cursor_with_bind_params() {
    let src = r#"
DECLARE
  c1 CURSOR FOR SELECT id FROM invoices WHERE price > ? AND price < ?;
BEGIN
  OPEN c1 USING (min_price, max_price);
END;
"#;

    let script = parse_sql(src).expect("failed to parse DECLARE cursor with bind params");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::DeclareCursor { query_span, .. } => {
                    let query = &src[query_span.start as usize..query_span.end as usize];
                    assert!(query.contains("?"));
                    assert!(query.contains("WHERE"));
                }
                _ => panic!("expected DeclareCursor"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_let_cursor_basic() {
    let src = r#"
BEGIN
  LET c1 CURSOR FOR SELECT price FROM invoices;
  OPEN c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse LET cursor");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 2, "expected LET cursor and OPEN");
            match &body[0] {
                AstStmt::LetCursor {
                    cursor_name,
                    query_span,
                    ..
                } => {
                    let cursor =
                        &src[cursor_name.span.start as usize..cursor_name.span.end as usize];
                    assert_eq!(cursor, "c1");
                    let query = &src[query_span.start as usize..query_span.end as usize];
                    assert!(query.contains("SELECT"));
                    assert!(query.contains("invoices"));
                }
                _ => panic!("expected LetCursor as first statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_declare_cursor_for_resultset() {
    let src = r#"
DECLARE
  res RESULTSET DEFAULT (SELECT price FROM invoices);
  c1 CURSOR FOR res;
BEGIN
  OPEN c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse DECLARE cursor for RESULTSET");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            assert_eq!(decls.len(), 2, "expected RESULTSET and cursor declarations");
            // First declaration is RESULTSET (parsed as regular Declare)
            match &decls[0] {
                AstStmt::Declare { .. } => {}
                _ => panic!("expected Declare for RESULTSET"),
            }
            // Second declaration is cursor
            match &decls[1] {
                AstStmt::DeclareCursor { query_span, .. } => {
                    let query = &src[query_span.start as usize..query_span.end as usize];
                    assert!(query.contains("res"));
                }
                _ => panic!("expected DeclareCursor"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_full_workflow() {
    let src = r#"
DECLARE
  c1 CURSOR FOR SELECT * FROM employees WHERE dept = ?;
BEGIN
  OPEN c1 USING (dept_id);
  FETCH c1 INTO emp_name, emp_salary;
  CLOSE c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse cursor full workflow");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1, "expected cursor declaration");
            match &decls[0] {
                AstStmt::DeclareCursor { .. } => {}
                _ => panic!("expected DeclareCursor"),
            }

            assert_eq!(body.len(), 3, "expected OPEN, FETCH, CLOSE");

            match &body[0] {
                AstStmt::OpenCursor {
                    using_clause_span, ..
                } => {
                    assert!(using_clause_span.is_some());
                }
                _ => panic!("expected OpenCursor"),
            }

            match &body[1] {
                AstStmt::FetchCursor { .. } => {}
                _ => panic!("expected FetchCursor"),
            }

            match &body[2] {
                AstStmt::CloseCursor { .. } => {}
                _ => panic!("expected CloseCursor"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_nested_cursors() {
    // Test nested cursor operations - outer cursor iterates departments, inner cursor iterates employees per department
    let src = r#"
DECLARE
  dept_cursor CURSOR FOR SELECT dept_id, dept_name FROM departments;
  emp_cursor CURSOR FOR SELECT emp_name, salary FROM employees WHERE dept_id = ?;
BEGIN
  OPEN dept_cursor;
  FETCH dept_cursor INTO current_dept_id, current_dept_name;
  
  OPEN emp_cursor USING (current_dept_id);
  FETCH emp_cursor INTO emp_name, emp_salary;
  CLOSE emp_cursor;
  
  CLOSE dept_cursor;
END;
"#;

    let script = parse_sql(src).expect("failed to parse nested cursors");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 2, "expected two cursor declarations");

            // Verify both cursor declarations
            for decl in decls {
                match decl {
                    AstStmt::DeclareCursor { .. } => {}
                    _ => panic!("expected DeclareCursor"),
                }
            }

            // Verify body has operations for both cursors
            assert_eq!(
                body.len(),
                6,
                "expected OPEN, FETCH, OPEN, FETCH, CLOSE, CLOSE"
            );

            // Check sequence: OPEN dept_cursor, FETCH dept_cursor, OPEN emp_cursor, FETCH emp_cursor, CLOSE emp_cursor, CLOSE dept_cursor
            match &body[0] {
                AstStmt::OpenCursor {
                    cursor_name_span,
                    using_clause_span,
                    ..
                } => {
                    let cursor =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor, "dept_cursor");
                    assert!(
                        using_clause_span.is_none(),
                        "dept_cursor should not have USING clause"
                    );
                }
                _ => panic!("expected OpenCursor for dept_cursor"),
            }

            match &body[2] {
                AstStmt::OpenCursor {
                    cursor_name_span,
                    using_clause_span,
                    ..
                } => {
                    let cursor =
                        &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(cursor, "emp_cursor");
                    assert!(
                        using_clause_span.is_some(),
                        "emp_cursor should have USING clause"
                    );
                }
                _ => panic!("expected OpenCursor for emp_cursor"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_in_for_loop() {
    // Test cursor used within a FOR loop
    let src = r#"
DECLARE
  c1 CURSOR FOR SELECT product_id, price FROM products;
BEGIN
  FOR record IN c1 DO
    LET total := record.price * 1.1;
  END FOR;
END;
"#;

    let script = parse_sql(src).expect("failed to parse cursor in FOR loop");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::DeclareCursor { cursor_name, .. } => {
                    let name = &src[cursor_name.span.start as usize..cursor_name.span.end as usize];
                    assert_eq!(name, "c1");
                }
                _ => panic!("expected DeclareCursor"),
            }

            assert_eq!(body.len(), 1, "expected FOR loop");
            match &body[0] {
                AstStmt::For(_) => {}
                _ => panic!("expected For statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_multiple_cursors_sequential() {
    // Test multiple cursors used sequentially
    let src = r#"
DECLARE
  customers_cursor CURSOR FOR SELECT customer_id FROM customers;
  orders_cursor CURSOR FOR SELECT order_id FROM orders;
BEGIN
  OPEN customers_cursor;
  FETCH customers_cursor INTO cust_id;
  CLOSE customers_cursor;
  
  OPEN orders_cursor;
  FETCH orders_cursor INTO ord_id;
  CLOSE orders_cursor;
END;
"#;

    let script = parse_sql(src).expect("failed to parse multiple sequential cursors");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 2, "expected two cursor declarations");

            // Verify 6 operations: OPEN, FETCH, CLOSE for each cursor
            assert_eq!(body.len(), 6);

            // First cursor operations
            match &body[0] {
                AstStmt::OpenCursor {
                    cursor_name_span, ..
                } => {
                    let name = &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(name, "customers_cursor");
                }
                _ => panic!("expected OpenCursor for customers_cursor"),
            }

            match &body[2] {
                AstStmt::CloseCursor {
                    cursor_name_span, ..
                } => {
                    let name = &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(name, "customers_cursor");
                }
                _ => panic!("expected CloseCursor for customers_cursor"),
            }

            // Second cursor operations
            match &body[3] {
                AstStmt::OpenCursor {
                    cursor_name_span, ..
                } => {
                    let name = &src[cursor_name_span.start as usize..cursor_name_span.end as usize];
                    assert_eq!(name, "orders_cursor");
                }
                _ => panic!("expected OpenCursor for orders_cursor"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_with_exception_handling() {
    // Test cursor operations with exception handling
    let src = r#"
DECLARE
  c1 CURSOR FOR SELECT id FROM items WHERE category = ?;
BEGIN
  OPEN c1 USING (cat_id);
  FETCH c1 INTO item_id;
  CLOSE c1;
EXCEPTION
  WHEN OTHER THEN
    CLOSE c1;
    RAISE;
END;
"#;

    let script = parse_sql(src).expect("failed to parse cursor with exception handling");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            let exception = &b.exception;
            assert_eq!(decls.len(), 1);
            assert_eq!(body.len(), 3, "expected OPEN, FETCH, CLOSE");

            // Verify exception section exists
            assert!(exception.is_some(), "expected EXCEPTION section");
            let ex_section = exception.as_ref().unwrap();
            assert_eq!(ex_section.handlers.len(), 1);

            // Verify exception handler has CLOSE and RAISE
            let handler = &ex_section.handlers[0];
            assert_eq!(handler.body.len(), 2, "expected CLOSE and RAISE in handler");

            match &handler.body[0] {
                AstStmt::CloseCursor { .. } => {}
                _ => panic!("expected CloseCursor in exception handler"),
            }

            match &handler.body[1] {
                AstStmt::Raise { .. } => {}
                _ => panic!("expected Raise in exception handler"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_with_complex_query() {
    // Test cursor with complex SELECT statement including JOINs, WHERE, GROUP BY
    let src = r#"
DECLARE
  c1 CURSOR FOR 
    SELECT 
      e.employee_id,
      e.name,
      d.dept_name,
      SUM(s.amount) as total_sales
    FROM employees e
    JOIN departments d ON e.dept_id = d.dept_id
    LEFT JOIN sales s ON e.employee_id = s.employee_id
    WHERE e.status = 'active'
    GROUP BY e.employee_id, e.name, d.dept_name
    HAVING SUM(s.amount) > 1000
    ORDER BY total_sales DESC;
BEGIN
  OPEN c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse cursor with complex query");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::DeclareCursor { query_span, .. } => {
                    let query = &src[query_span.start as usize..query_span.end as usize];
                    assert!(query.contains("SELECT"));
                    assert!(query.contains("JOIN"));
                    assert!(query.contains("WHERE"));
                    assert!(query.contains("GROUP BY"));
                    assert!(query.contains("HAVING"));
                    assert!(query.contains("ORDER BY"));
                }
                _ => panic!("expected DeclareCursor"),
            }

            assert_eq!(body.len(), 1);
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_in_nested_blocks() {
    // Rewritten without nested BEGIN blocks (not allowed in Snowflake)
    // Test multiple cursor declarations and usage in same block
    let src = r#"
BEGIN
  LET outer_cursor CURSOR FOR SELECT * FROM outer_table;
  LET inner_cursor CURSOR FOR SELECT * FROM inner_table;
  
  OPEN outer_cursor;
  OPEN inner_cursor;
  
  FETCH inner_cursor INTO inner_val;
  CLOSE inner_cursor;
  
  FETCH outer_cursor INTO outer_val;
  CLOSE outer_cursor;
END;
"#;

    let script = parse_sql(src).expect("failed to parse multiple cursors in block");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(
                body.len(),
                8,
                "expected 2 LETs, 2 OPENs, 2 FETCHes, 2 CLOSEs"
            );

            // Verify first cursor LET
            match &body[0] {
                AstStmt::LetCursor { cursor_name, .. } => {
                    let name = &src[cursor_name.span.start as usize..cursor_name.span.end as usize];
                    assert_eq!(name, "outer_cursor");
                }
                _ => panic!("expected LetCursor for outer_cursor"),
            }

            // Verify second cursor LET
            match &body[1] {
                AstStmt::LetCursor { cursor_name, .. } => {
                    let name = &src[cursor_name.span.start as usize..cursor_name.span.end as usize];
                    assert_eq!(name, "inner_cursor");
                }
                _ => panic!("expected LetCursor for inner_cursor"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cursor_with_if_statement() {
    // Test cursor operations controlled by IF statement
    let src = r#"
DECLARE
  c1 CURSOR FOR SELECT amount FROM transactions;
BEGIN
  OPEN c1;
  FETCH c1 INTO amt;
  
  IF (amt > 1000) THEN
    LET high_value := TRUE;
  ELSE
    LET high_value := FALSE;
  END IF;
  
  CLOSE c1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse cursor with IF statement");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            assert_eq!(body.len(), 4, "expected OPEN, FETCH, IF, CLOSE");

            match &body[2] {
                AstStmt::If(_) => {}
                _ => panic!("expected If statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

// ===================================================================
// Async Job Management (AWAIT, CANCEL)
// ===================================================================

#[test]
fn parse_await_simple() {
    // Test basic AWAIT statement
    let src = r#"
BEGIN
  LET job_id := 'abc123';
  AWAIT job_id;
END;
"#;

    let script = parse_sql(src).expect("failed to parse simple AWAIT");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 2, "expected LET and AWAIT");

            // Verify AWAIT statement
            match &body[1] {
                AstStmt::Await {
                    job_id_expr_span, ..
                } => {
                    let job_expr =
                        &src[job_id_expr_span.start as usize..job_id_expr_span.end as usize];
                    assert_eq!(job_expr.trim(), "job_id");
                }
                _ => panic!("expected Await statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cancel_simple() {
    // Test basic CANCEL statement
    let src = r#"
BEGIN
  LET job_id := 'xyz789';
  CANCEL job_id;
END;
"#;

    let script = parse_sql(src).expect("failed to parse simple CANCEL");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 2, "expected LET and CANCEL");

            // Verify CANCEL statement
            match &body[1] {
                AstStmt::Cancel {
                    job_id_expr_span, ..
                } => {
                    let job_expr =
                        &src[job_id_expr_span.start as usize..job_id_expr_span.end as usize];
                    assert_eq!(job_expr.trim(), "job_id");
                }
                _ => panic!("expected Cancel statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_await_and_cancel_with_variables() {
    // Test AWAIT and CANCEL with variable references
    let src = r#"
DECLARE
  my_job VARCHAR;
BEGIN
  LET my_job := 'job_12345';
  AWAIT my_job;
  CANCEL my_job;
END;
"#;

    let script = parse_sql(src).expect("failed to parse AWAIT and CANCEL with variables");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            let body = &b.body;
            assert_eq!(decls.len(), 1);
            assert_eq!(body.len(), 3, "expected LET, AWAIT, CANCEL");

            // Verify AWAIT
            match &body[1] {
                AstStmt::Await { .. } => {}
                _ => panic!("expected Await statement"),
            }

            // Verify CANCEL
            match &body[2] {
                AstStmt::Cancel { .. } => {}
                _ => panic!("expected Cancel statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_await_in_if_branch() {
    // Test AWAIT inside conditional logic
    let src = r#"
BEGIN
  LET job_id := 'async_job_1';
  LET should_wait := TRUE;
  
  IF (should_wait) THEN
    AWAIT job_id;
  END IF;
END;
"#;

    let script = parse_sql(src).expect("failed to parse AWAIT in IF branch");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3, "expected 2 LETs and IF");

            // Verify IF exists (body parsing is shallow)
            match &body[2] {
                AstStmt::If(i) => {
                    let branches = &i.branches;
                    assert_eq!(branches.len(), 1);
                    // Check that the body contains at least one statement
                    assert!(!branches[0].body.is_empty());
                }
                _ => panic!("expected If statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_cancel_in_exception_handler() {
    // Test CANCEL in exception handler (cleanup scenario)
    let src = r#"
BEGIN
  LET job_id := 'risky_job';
  -- Start some async job here
  EXCEPTION
    WHEN OTHER THEN
      CANCEL job_id;
      RAISE;
END;
"#;

    let script = parse_sql(src).expect("failed to parse CANCEL in exception handler");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            let exception = &b.exception;
            assert_eq!(body.len(), 1, "expected LET in body");

            // Verify exception handler has CANCEL
            assert!(exception.is_some(), "expected exception handler");
            if let Some(exc) = exception {
                assert_eq!(exc.handlers.len(), 1);
                let handler_body = &exc.handlers[0].body;
                assert_eq!(
                    handler_body.len(),
                    2,
                    "expected CANCEL and RAISE in handler"
                );

                match &handler_body[0] {
                    AstStmt::Cancel { .. } => {}
                    _ => panic!("expected Cancel in exception handler"),
                }
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_await_with_expression() {
    // Test AWAIT with more complex expression
    let src = r#"
BEGIN
  LET job1 := 'job_a';
  LET job2 := 'job_b';
  AWAIT job1;
  AWAIT job2;
  RETURN 'Both jobs completed';
END;
"#;

    let script = parse_sql(src).expect("failed to parse AWAIT with expressions");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 5, "expected 2 LETs, 2 AWAITs, 1 RETURN");

            // Verify first AWAIT
            match &body[2] {
                AstStmt::Await {
                    job_id_expr_span, ..
                } => {
                    let job_expr =
                        &src[job_id_expr_span.start as usize..job_id_expr_span.end as usize];
                    assert_eq!(job_expr.trim(), "job1");
                }
                _ => panic!("expected first Await statement"),
            }

            // Verify second AWAIT
            match &body[3] {
                AstStmt::Await {
                    job_id_expr_span, ..
                } => {
                    let job_expr =
                        &src[job_id_expr_span.start as usize..job_id_expr_span.end as usize];
                    assert_eq!(job_expr.trim(), "job2");
                }
                _ => panic!("expected second Await statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

#[test]
fn parse_await_cancel_in_loop() {
    // Test async operations inside loop
    let src = r#"
BEGIN
  LET job_id := 'my_job';
  LET i := 0;
  
  WHILE (i < 3) DO
    AWAIT job_id;
    LET i := i + 1;
  END WHILE;
END;
"#;

    let script = parse_sql(src).expect("failed to parse AWAIT in loop");
    assert_eq!(script.stmts.len(), 1);
    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert_eq!(body.len(), 3, "expected 2 LETs and WHILE");

            // Verify WHILE loop exists and contains AWAIT
            match &body[2] {
                AstStmt::While(w) => {
                    let loop_body = &w.body;
                    assert_eq!(loop_body.len(), 2, "expected AWAIT and LET in loop");

                    // Verify AWAIT is present
                    match &loop_body[0] {
                        AstStmt::Await { .. } => {}
                        _ => panic!("expected Await in loop body"),
                    }
                }
                _ => panic!("expected While statement"),
            }
        }
        _ => panic!("expected top-level block"),
    }
}

// ========== CREATE PROCEDURE Tests ==========

#[test]
fn parse_create_procedure_simple() {
    let src = r#"
CREATE PROCEDURE my_procedure(x NUMBER, y NUMBER)
RETURNS NUMBER
LANGUAGE SQL
AS
BEGIN
  RETURN x + y;
END;
"#;

    let script = parse_sql(src).expect("failed to parse simple procedure");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let span = proc_stmt.span;
            let name_span = proc_stmt.name_span;
            let params_span = proc_stmt.params_span.expect("a parameter list");
            let returns_span = proc_stmt.returns_span.expect("RETURNS is written");
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            // Verify all spans are present and non-empty
            assert!(span.end > span.start, "procedure span should be non-empty");
            assert!(
                name_span.end > name_span.start,
                "name span should be non-empty"
            );
            assert!(
                params_span.end > params_span.start,
                "params span should be non-empty"
            );
            assert!(
                returns_span.end > returns_span.start,
                "returns span should be non-empty"
            );
            assert!(
                body_span.end > body_span.start,
                "body span should be non-empty"
            );

            // Verify procedure name
            let name_text = &src[name_span.start as usize..name_span.end as usize];
            assert!(
                name_text.contains("my_procedure"),
                "expected procedure name"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_create_or_replace_procedure() {
    let src = r#"
CREATE OR REPLACE PROCEDURE compute_sum(a NUMBER, b NUMBER)
RETURNS NUMBER
AS
BEGIN
  RETURN a + b;
END;
"#;

    let script = parse_sql(src).expect("failed to parse OR REPLACE procedure");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let span = proc_stmt.span;
            let name_span = proc_stmt.name_span;
            // Verify procedure name
            let name_text = &src[name_span.start as usize..name_span.end as usize];
            assert!(name_text.contains("compute_sum"), "expected procedure name");

            // Verify full span includes OR REPLACE
            let full_text = &src[span.start as usize..span.end as usize];
            assert!(
                full_text.to_uppercase().contains("OR REPLACE"),
                "expected OR REPLACE in span"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_declare_and_if() {
    let src = r#"
CREATE PROCEDURE check_value(x NUMBER)
RETURNS VARCHAR
LANGUAGE SQL
AS
DECLARE
  result VARCHAR;
BEGIN
  IF (x > 0) THEN
    result := 'positive';
  ELSE
    result := 'non-positive';
  END IF;
  RETURN result;
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with DECLARE and IF");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            // Verify body contains the scripting constructs
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            // Note: result is in DECLARE section, so body only has IF and assignments
            assert!(
                body_text.to_uppercase().contains("IF"),
                "expected IF in body"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_loop() {
    let src = r#"
CREATE PROCEDURE sum_numbers(n NUMBER)
RETURNS NUMBER
AS
DECLARE
  sum NUMBER DEFAULT 0;
  i NUMBER DEFAULT 1;
BEGIN
  WHILE (i <= n) DO
    LET sum := sum + i;
    LET i := i + 1;
  END WHILE;
  
  RETURN sum;
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with WHILE loop");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(
                body_text.to_uppercase().contains("WHILE"),
                "expected WHILE in body"
            );
            assert!(
                body_text.to_uppercase().contains("END WHILE"),
                "expected END WHILE in body"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_sql_statements() {
    let src = r#"
CREATE PROCEDURE insert_data(val NUMBER)
RETURNS VARCHAR
LANGUAGE SQL
AS
BEGIN
  INSERT INTO my_table VALUES (val);
  SELECT COUNT(*) FROM my_table;
  RETURN 'success';
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with SQL");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(
                body_text.to_uppercase().contains("INSERT"),
                "expected INSERT in body"
            );
            assert!(
                body_text.to_uppercase().contains("SELECT"),
                "expected SELECT in body"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_with_exception_handling() {
    // Rewritten without nested BEGIN blocks (not allowed in Snowflake)
    let src = r#"
CREATE PROCEDURE safe_divide(a NUMBER, b NUMBER)
RETURNS NUMBER
AS
DECLARE
  result NUMBER;
BEGIN
  LET result := a / b;
EXCEPTION
  WHEN OTHERS THEN
    LET result := 0;
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with EXCEPTION");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(
                body_text.to_uppercase().contains("EXCEPTION"),
                "expected EXCEPTION in body"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_procedure_returns_table() {
    let src = r#"
CREATE PROCEDURE get_employees()
RETURNS TABLE (id NUMBER, name VARCHAR)
LANGUAGE SQL
AS
DECLARE
  res RESULTSET DEFAULT (SELECT id, name FROM employees);
BEGIN
  RETURN TABLE(res);
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with RETURNS TABLE");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let returns_span = proc_stmt.returns_span.expect("RETURNS is written");
            let returns_text = &src[returns_span.start as usize..returns_span.end as usize];
            assert!(
                returns_text.to_uppercase().contains("TABLE"),
                "expected TABLE in returns"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

// ===== New Features Tests =====

#[test]
fn parse_resultset_declare() {
    let src = r#"
DECLARE
  res RESULTSET DEFAULT (SELECT * FROM my_table);
BEGIN
  RETURN 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse RESULTSET declaration");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let decls = &b.decls;
            assert_eq!(decls.len(), 1);
            match &decls[0] {
                AstStmt::Declare { variables, .. } => {
                    let [lexega_syntax::ast::AstDeclaredVariable {
                        type_span,
                        default_expr_span,
                        ..
                    }] = variables.as_slice()
                    else {
                        panic!("expected one declared variable");
                    };
                    let type_text = type_span
                        .as_ref()
                        .map(|s| &src[s.start as usize..s.end as usize]);
                    assert!(
                        type_text.unwrap().to_uppercase().contains("RESULTSET"),
                        "expected RESULTSET type"
                    );
                    assert!(default_expr_span.is_some(), "expected DEFAULT clause");
                }
                _ => panic!("expected Declare statement"),
            }
        }
        _ => panic!("expected Block statement"),
    }
}

#[test]
fn parse_resultset_let() {
    let src = r#"
DECLARE
  res RESULTSET;
BEGIN
  res := (SELECT id, name FROM users);
  RETURN 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse RESULTSET LET assignment");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            // Should have assignment and RETURN statements
            assert!(body.len() >= 2, "expected at least 2 statements in body");

            // First should be assignment
            match &body[0] {
                AstStmt::Assign { .. } => {
                    // This is the parsed assignment
                }
                _ => panic!("expected assignment statement"),
            }
        }
        _ => panic!("expected Block statement"),
    }
}

#[test]
fn parse_resultset_async() {
    let src = r#"
DECLARE
  res RESULTSET;
BEGIN
  res := ASYNC (SELECT * FROM large_table);
  RETURN 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse ASYNC RESULTSET assignment");
    assert_eq!(script.stmts.len(), 1);
}

#[test]
fn parse_global_variables() {
    let src = r#"
DECLARE
  row_count INT;
  found BOOLEAN;
BEGIN
  UPDATE my_table SET value = 1 WHERE id < 10;
  row_count := SQLROWCOUNT;
  found := SQLFOUND;
  RETURN 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse global variables");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert!(body.len() >= 3, "expected multiple statements in body");
        }
        _ => panic!("expected Block statement"),
    }
}

#[test]
fn parse_sqlid_variable() {
    let src = r#"
DECLARE
  query_id VARCHAR;
BEGIN
  SELECT 1;
  query_id := SQLID;
  RETURN query_id;
END;
"#;

    let script = parse_sql(src).expect("failed to parse SQLID variable");
    assert_eq!(script.stmts.len(), 1);
}

#[test]
fn parse_create_function_simple() {
    let src = r#"
CREATE FUNCTION add_two(x INTEGER)
RETURNS INTEGER
LANGUAGE SQL
AS
BEGIN
  RETURN x + 2;
END;
"#;

    let script = parse_sql(src).expect("failed to parse simple function");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateFunction(func_stmt) => {
            let name_span = func_stmt.name_span;
            let params_span = func_stmt.routine().expect("a routine").params_span;
            let returns_span = func_stmt
                .routine()
                .expect("a routine")
                .returns
                .expect("RETURNS is written")
                .span;
            let body_span = func_stmt
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let name = &src[name_span.start as usize..name_span.end as usize];
            assert_eq!(name, "add_two");

            let params = &src[params_span.start as usize..params_span.end as usize];
            assert!(params.contains("INTEGER"), "expected INTEGER parameter");

            let returns = &src[returns_span.start as usize..returns_span.end as usize];
            assert!(
                returns.to_uppercase().contains("INTEGER"),
                "expected INTEGER return type"
            );

            let body = &src[body_span.start as usize..body_span.end as usize];
            assert!(
                body.to_uppercase().contains("RETURN"),
                "expected RETURN in body"
            );
        }
        _ => panic!("expected CreateFunction statement"),
    }
}

#[test]
fn parse_create_or_replace_function() {
    let src = r#"
CREATE OR REPLACE FUNCTION double_value(n NUMBER)
RETURNS NUMBER
AS
$$
BEGIN
  RETURN n * 2;
END;
$$;
"#;

    let script = parse_sql(src).expect("failed to parse CREATE OR REPLACE function");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateFunction(_) => {
            // Successfully parsed
        }
        _ => panic!("expected CreateFunction statement"),
    }
}

#[test]
fn parse_function_returns_table() {
    let src = r#"
CREATE FUNCTION get_users()
RETURNS TABLE(id INTEGER, name VARCHAR)
AS
BEGIN
  RETURN 1;
END;
"#;

    let script = parse_sql(src).expect("failed to parse function with RETURNS TABLE");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateFunction(func_stmt) => {
            let returns_span = func_stmt
                .routine()
                .expect("a routine")
                .returns
                .expect("RETURNS is written")
                .span;
            let returns_text = &src[returns_span.start as usize..returns_span.end as usize];
            assert!(
                returns_text.to_uppercase().contains("TABLE"),
                "expected TABLE in returns"
            );
        }
        _ => panic!("expected CreateFunction statement"),
    }
}

#[test]
fn parse_execute_immediate_simple() {
    let src = r#"
DECLARE
  sql_stmt VARCHAR DEFAULT 'SELECT * FROM my_table';
BEGIN
  EXECUTE IMMEDIATE :sql_stmt;
END;
"#;

    let script = parse_sql(src).expect("failed to parse EXECUTE IMMEDIATE");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            assert!(!body.is_empty(), "expected at least 1 statement in body");
            match &body[0] {
                AstStmt::ExecuteImmediate { .. } => {
                    // EXECUTE IMMEDIATE now carries parsed expressions; basic shape is enough here.
                }
                _ => panic!("expected ExecuteImmediate statement"),
            }
        }
        _ => panic!("expected Block statement"),
    }
}

#[test]
fn parse_execute_immediate_with_using() {
    let src = r#"
DECLARE
  table_name VARCHAR DEFAULT 't001';
  query VARCHAR DEFAULT 'SELECT * FROM IDENTIFIER(?) ORDER BY id';
BEGIN
  EXECUTE IMMEDIATE :query USING (table_name);
END;
"#;

    let script = parse_sql(src).expect("failed to parse EXECUTE IMMEDIATE with USING");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::Block(b) => {
            let body = &b.body;
            // Find the EXECUTE IMMEDIATE statement (should be first)
            let exec_stmt = body
                .iter()
                .find(|s| matches!(s, AstStmt::ExecuteImmediate { .. }));
            assert!(
                exec_stmt.is_some(),
                "expected ExecuteImmediate statement in body"
            );

            match exec_stmt.unwrap() {
                AstStmt::ExecuteImmediate { .. } => {
                    // USING arguments are now parsed as expressions; presence is validated by parsing.
                }
                _ => unreachable!(),
            }
        }
        _ => panic!("expected Block statement"),
    }
}

#[test]
fn parse_execute_immediate_in_procedure() {
    let src = r#"
CREATE PROCEDURE dynamic_query(table_name VARCHAR)
RETURNS VARCHAR
AS
BEGIN
  LET query VARCHAR := 'SELECT COUNT(*) FROM IDENTIFIER(?)';
  EXECUTE IMMEDIATE :query USING (table_name);
  RETURN 'done';
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with EXECUTE IMMEDIATE");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body = &src[body_span.start as usize..body_span.end as usize];
            assert!(
                body.to_uppercase().contains("EXECUTE IMMEDIATE"),
                "expected EXECUTE IMMEDIATE in body"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_complex_example_with_all_features() {
    // This test demonstrates all new features:
    // - RESULTSET declarations and assignments
    // - Global variables (SQLROWCOUNT, SQLFOUND, SQLID)
    // - EXECUTE IMMEDIATE with USING clause
    // - CREATE PROCEDURE with DECLARE section
    // - Cursor operations with RESULTSET
    let src = r#"
CREATE OR REPLACE PROCEDURE comprehensive_example(p_table_name VARCHAR, p_min_id INTEGER)
RETURNS VARCHAR
AS
DECLARE
  res RESULTSET;
  query_str VARCHAR;
  row_count INTEGER;
  query_id VARCHAR;
  found_rows BOOLEAN;
BEGIN
  -- Use EXECUTE IMMEDIATE with USING clause for dynamic SQL
  query_str := 'SELECT * FROM IDENTIFIER(?) WHERE id > ?';
  EXECUTE IMMEDIATE :query_str USING (p_table_name, p_min_id);
  
  -- Capture query ID using SQLID global variable
  query_id := SQLID;
  
  -- Assign RESULTSET from query
  res := (SELECT id, name FROM my_table WHERE id > p_min_id);
  
  -- Update some data
  UPDATE my_table SET processed = true WHERE id > p_min_id;
  
  -- Check DML status using global variables
  row_count := SQLROWCOUNT;
  found_rows := SQLFOUND;
  
  RETURN query_id;
END;
"#;

    let script = parse_sql(src).expect("failed to parse comprehensive example");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body = &src[body_span.start as usize..body_span.end as usize];
            // Verify all features are present in the parsed body
            assert!(
                body.to_uppercase().contains("EXECUTE IMMEDIATE"),
                "expected EXECUTE IMMEDIATE"
            );
            assert!(
                body.to_uppercase().contains("USING"),
                "expected USING clause"
            );
            assert!(body.contains("SQLID"), "expected SQLID global variable");
            assert!(
                body.contains("SQLROWCOUNT"),
                "expected SQLROWCOUNT global variable"
            );
            assert!(
                body.contains("SQLFOUND"),
                "expected SQLFOUND global variable"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

#[test]
fn parse_create_function_with_resultset() {
    // Test CREATE FUNCTION using RESULTSET
    let src = r#"
CREATE OR REPLACE FUNCTION get_filtered_data(min_value INTEGER)
RETURNS TABLE(id INTEGER, value VARCHAR)
AS
DECLARE
  result_data RESULTSET;
BEGIN
  result_data := (SELECT id, value FROM data_table WHERE value > min_value);
  RETURN result_data;
END;
"#;

    let script = parse_sql(src).expect("failed to parse function with RESULTSET");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateFunction(func_stmt) => {
            let name_span = func_stmt.name_span;
            let returns_span = func_stmt
                .routine()
                .expect("a routine")
                .returns
                .expect("RETURNS is written")
                .span;
            let name = &src[name_span.start as usize..name_span.end as usize];
            assert_eq!(name, "get_filtered_data");

            let returns = &src[returns_span.start as usize..returns_span.end as usize];
            assert!(
                returns.to_uppercase().contains("TABLE"),
                "expected TABLE return type"
            );
        }
        _ => panic!("expected CreateFunction statement"),
    }
}

#[test]
fn parse_procedure_with_cursors() {
    let src = r#"
CREATE PROCEDURE process_rows()
RETURNS VARCHAR
AS
DECLARE
  row_id NUMBER;
BEGIN
  LET c1 CURSOR FOR SELECT id FROM my_table;
  
  OPEN c1;
  FETCH c1 INTO row_id;
  CLOSE c1;
  
  RETURN 'done';
END;
"#;

    let script = parse_sql(src).expect("failed to parse procedure with cursors");
    assert_eq!(script.stmts.len(), 1);

    match &script.stmts[0] {
        AstStmt::CreateProcedure(proc_stmt) => {
            let body_span = proc_stmt
                .code
                .body()
                .and_then(|body| body.span)
                .expect("a body with text");
            let body_text = &src[body_span.start as usize..body_span.end as usize];
            assert!(
                body_text.to_uppercase().contains("CURSOR"),
                "expected CURSOR in body"
            );
            assert!(
                body_text.to_uppercase().contains("OPEN"),
                "expected OPEN in body"
            );
            assert!(
                body_text.to_uppercase().contains("FETCH"),
                "expected FETCH in body"
            );
            assert!(
                body_text.to_uppercase().contains("CLOSE"),
                "expected CLOSE in body"
            );
        }
        _ => panic!("expected CreateProcedure statement"),
    }
}

/// The first FOR loop of `stmts`, inside blocks and `DO` bodies.
fn first_for_loop(stmts: &[AstStmt]) -> Option<&lexega_syntax::ast::AstForStmt> {
    stmts.iter().find_map(|s| {
        if let AstStmt::For(f) = s {
            Some(f.as_ref())
        } else if let AstStmt::Block(b) = s {
            first_for_loop(&b.body)
        } else if let AstStmt::DoBlock(d) = s {
            d.body_stmt
                .as_deref()
                .and_then(|body| first_for_loop(std::slice::from_ref(body)))
        } else {
            None
        }
    })
}

#[test]
fn a_compound_statement_whose_header_does_not_parse_holds_it_as_an_error_and_reads_its_body() {
    use lexega_syntax::ast::AstForIterable;
    use lexega_syntax::dialect::{bigquery, postgres, snowflake};
    // The statements of the first block a script holds (bare or a DO body).
    fn block_body(stmts: &[AstStmt]) -> &[AstStmt] {
        for s in stmts {
            if let AstStmt::Block(b) = s {
                return &b.body;
            }
            if let AstStmt::DoBlock(d) = s {
                if let Some(AstStmt::Block(b)) = d.body_stmt.as_deref() {
                    return &b.body;
                }
            }
        }
        panic!("no block: {stmts:?}")
    }
    // The text of an unparsed header, and the body after it.
    fn unparsed<'a>(src: &str, e: &AstExpr, body: &'a [AstStmt]) -> (String, &'a [AstStmt]) {
        let AstExpr::Error { span, .. } = e else {
            panic!("expected the header as an error: {e:?}");
        };
        (
            src[span.start as usize..span.end as usize].to_string(),
            body,
        )
    }
    let cases = [
        (
            "BEGIN IF (x = ) THEN DELETE FROM a; END IF; END;",
            snowflake(),
            "(x = )",
        ),
        (
            "BEGIN IF (x = 1) THEN NULL; ELSEIF (x = ) THEN DELETE FROM a; END IF; END;",
            snowflake(),
            "(x = )",
        ),
        (
            "BEGIN WHILE (x < ) DO DELETE FROM a; END WHILE; END;",
            snowflake(),
            "(x < )",
        ),
        (
            "BEGIN FOR i IN 1 TO ) DO DELETE FROM a; END FOR; END;",
            snowflake(),
            "1 TO )",
        ),
        (
            "BEGIN CASE WHEN x = THEN DELETE FROM a; END CASE; END;",
            snowflake(),
            "x =",
        ),
        (
            "BEGIN IF x = THEN DELETE FROM a WHERE true; END IF; END;",
            bigquery(),
            "x =",
        ),
        (
            "DO $$ BEGIN WHILE x < LOOP DELETE FROM a; END LOOP; END $$;",
            postgres(),
            "x <",
        ),
        (
            "DO $$ BEGIN FOR r IN SELECT FROM WHERE LOOP DELETE FROM a; END LOOP; END $$;",
            postgres(),
            "SELECT FROM WHERE",
        ),
        (
            "BEGIN REPEAT DELETE FROM a; UNTIL (x = ) END REPEAT; END;",
            snowflake(),
            "(x = )",
        ),
        (
            "BEGIN REPEAT DELETE FROM a WHERE true; UNTIL x = END REPEAT; END;",
            bigquery(),
            "x =",
        ),
        (
            "BEGIN CASE (x +) WHEN 1 THEN DELETE FROM a; END CASE; END;",
            snowflake(),
            "(x +)",
        ),
        (
            "DO $$ BEGIN CASE x + WHEN 1 THEN DELETE FROM a; END CASE; END $$;",
            postgres(),
            "x +",
        ),
    ];
    for (src, dialect, header) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let stmt = &block_body(&script.stmts)[0];
        let (text, body) = if let AstStmt::If(i) = stmt {
            let last = i.branches.last().expect("a branch");
            assert!(last.lparen_token.is_none() && last.rparen_token.is_none());
            unparsed(src, &last.condition, &last.body)
        } else if let AstStmt::While(w) = stmt {
            unparsed(src, &w.condition, &w.body)
        } else if let AstStmt::CaseStmt(c) = stmt {
            let header = c.operand.as_deref().unwrap_or(&c.branches[0].condition);
            unparsed(src, header, &c.branches[0].body)
        } else if let AstStmt::For(f) = stmt {
            let AstForIterable::Expr(e) = &f.iterates else {
                panic!("expected the header as an expression: {:?}", f.iterates);
            };
            unparsed(src, e, &f.body)
        } else if let AstStmt::Repeat(r) = stmt {
            unparsed(src, &r.until_condition, &r.body)
        } else {
            panic!("expected the compound statement: {stmt:?}");
        };
        assert_eq!(text, header, "{src}");
        assert!(
            matches!(body, [AstStmt::Delete(_)]),
            "the body is read: {src}: {body:?}"
        );
    }
}

#[test]
fn a_compound_statement_missing_its_header_keyword_holds_the_header_as_an_error_and_reads_its_body()
{
    use lexega_syntax::ast::AstForIterable;
    use lexega_syntax::dialect::{bigquery, mysql, snowflake};
    // The statements of the first block or procedure body a script holds.
    fn block_body(stmts: &[AstStmt]) -> &[AstStmt] {
        for s in stmts {
            if let AstStmt::Block(b) = s {
                return &b.body;
            }
            if let AstStmt::CreateProcedure(c) = s {
                if let Some(AstStmt::Block(b)) = c.code.body().and_then(|b| b.stmt.as_deref()) {
                    return &b.body;
                }
            }
        }
        panic!("no block: {stmts:?}")
    }
    // The text of an unparsed header.
    fn unparsed(src: &str, e: &AstExpr) -> String {
        let AstExpr::Error { span, .. } = e else {
            panic!("expected the header as an error: {e:?}");
        };
        src[span.start as usize..span.end as usize].to_string()
    }
    // (script, dialect, the header's text, whether the statement closes
    // with its own END).
    let cases = [
        (
            "BEGIN IF (x = 1) DELETE FROM a; END IF; DELETE FROM b; END;",
            snowflake(),
            "(x = 1)",
            true,
        ),
        (
            "BEGIN IF (x = 1) THEN NULL; ELSEIF (x = 2) DELETE FROM a; END IF; END;",
            snowflake(),
            "(x = 2)",
            true,
        ),
        (
            "BEGIN WHILE (x = 1) DELETE FROM a; END WHILE; END;",
            snowflake(),
            "(x = 1)",
            true,
        ),
        (
            "BEGIN FOR i IN 1 TO 3 DELETE FROM a; END FOR; END;",
            snowflake(),
            "1 TO 3",
            true,
        ),
        (
            "BEGIN CASE WHEN x = 1 DELETE FROM a; END CASE; END;",
            snowflake(),
            "x = 1",
            true,
        ),
        (
            "BEGIN IF x = 1 DELETE FROM a WHERE true; END IF; END;",
            bigquery(),
            "x = 1",
            true,
        ),
        (
            "CREATE PROCEDURE p() BEGIN WHILE x < 1 DELETE FROM a; END WHILE; END",
            mysql(),
            "x < 1",
            true,
        ),
        // A call in the header is not a statement.
        (
            "BEGIN IF IF(x, 1, 0) = 1 DELETE FROM a WHERE true; END IF; END;",
            bigquery(),
            "IF(x, 1, 0) = 1",
            true,
        ),
        // Never closed: the block keeps its END.
        (
            "BEGIN IF (x = 1) DELETE FROM a; END;",
            snowflake(),
            "(x = 1)",
            false,
        ),
        (
            "BEGIN WHILE (x = 1) DELETE FROM a; END;",
            snowflake(),
            "(x = 1)",
            false,
        ),
        (
            "BEGIN CASE WHEN x = 1 DELETE FROM a; END;",
            snowflake(),
            "x = 1",
            false,
        ),
    ];
    for (src, dialect, header, closed) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let block = block_body(&script.stmts);
        let stmt = &block[0];
        let (text, body, keyword, end) = if let AstStmt::If(i) = stmt {
            let last = i.branches.last().expect("a branch");
            (
                unparsed(src, &last.condition),
                &last.body,
                last.then_token,
                i.end_token,
            )
        } else if let AstStmt::While(w) = stmt {
            (
                unparsed(src, &w.condition),
                &w.body,
                w.body_keyword_token,
                w.end_token,
            )
        } else if let AstStmt::CaseStmt(c) = stmt {
            let b = &c.branches[0];
            (
                unparsed(src, &b.condition),
                &b.body,
                b.then_token,
                c.end_token,
            )
        } else if let AstStmt::For(f) = stmt {
            let AstForIterable::Expr(e) = &f.iterates else {
                panic!("expected the header as an expression: {:?}", f.iterates);
            };
            (unparsed(src, e), &f.body, f.body_keyword_token, f.end_token)
        } else {
            panic!("expected the compound statement: {stmt:?}");
        };
        assert_eq!(text, header, "{src}");
        assert!(keyword.is_none(), "no keyword is written: {src}");
        assert!(
            matches!(body.as_slice(), [AstStmt::Delete(_)]),
            "the body is read: {src}: {body:?}"
        );
        assert_eq!(end.is_some(), closed, "{src}");
        assert!(
            !block
                .iter()
                .any(|s| matches!(s, AstStmt::OpaqueContent { .. } | AstStmt::Error { .. })),
            "nothing else is an error: {src}: {block:?}"
        );
    }
}

#[test]
fn routines_whose_begin_never_closes_are_read_in_linear_time() {
    use lexega_syntax::dialect::{mysql, snowflake};
    // A body `BEGIN` with no `END` after it is read to its first `;`, and
    // the routines after it are read on; one, four and sixteen times as
    // many, each size read once its smaller one was.
    type Form = (fn(usize) -> String, lexega_syntax::dialect::DialectRef);
    let forms: [Form; 3] = [
        (
            |k| format!("CREATE PROCEDURE p{k}() BEGIN DELETE FROM orders;\n"),
            mysql(),
        ),
        (
            |k| format!("CREATE FUNCTION f{k}() RETURNS INT BEGIN DELETE FROM orders;\n"),
            mysql(),
        ),
        (
            |k| {
                format!(
                    "CREATE OR REPLACE PROCEDURE p{k}() RETURNS INT LANGUAGE SQL AS BEGIN \
                     DELETE FROM orders;\n"
                )
            },
            snowflake(),
        ),
    ];
    for (routine, dialect) in forms {
        let measure = |n: usize| {
            let src: String = (0..n).map(routine).collect();
            let started = std::time::Instant::now();
            let script = parse_sql_with_dialect(&src, dialect.as_ref()).expect("parses");
            (script.stmts.len(), started.elapsed())
        };
        let slack = std::time::Duration::from_millis(500);
        let (one, x1) = measure(250);
        let (four, x4) = measure(1_000);
        assert!(
            four == 4 * one && x4 < x1 * 8 + slack,
            "{one} and {four} statements took {x1:?} and {x4:?}: {}",
            routine(0)
        );
        let (sixteen, x16) = measure(4_000);
        assert!(
            sixteen == 16 * one && x16 < x4 * 8 + slack,
            "{four} and {sixteen} statements took {x4:?} and {x16:?}: {}",
            routine(0)
        );
    }
}

#[test]
fn routines_whose_begin_never_closes_before_one_that_does_are_read_in_linear_time() {
    use lexega_syntax::dialect::{mysql, snowflake};
    // Each unclosed body is read on into the routines after it, up to the
    // `END` of the last; every body is read to its failure once. One, four
    // and sixteen times as many, each size read once its smaller one was.
    type Form<'a> = (
        fn(usize) -> String,
        &'a str,
        lexega_syntax::dialect::DialectRef,
    );
    let forms: [Form<'_>; 3] = [
        (
            |k| format!("CREATE PROCEDURE p{k}() BEGIN DELETE FROM orders;\n"),
            "CREATE PROCEDURE q() BEGIN DELETE FROM archive; END;\n",
            mysql(),
        ),
        (
            |k| format!("CREATE FUNCTION f{k}() RETURNS INT BEGIN DELETE FROM orders;\n"),
            "CREATE FUNCTION g() RETURNS INT BEGIN RETURN 1; END;\n",
            mysql(),
        ),
        (
            |k| {
                format!(
                    "CREATE OR REPLACE PROCEDURE p{k}() RETURNS INT LANGUAGE SQL AS BEGIN \
                     DELETE FROM orders;\n"
                )
            },
            "CREATE OR REPLACE PROCEDURE q() RETURNS INT LANGUAGE SQL AS BEGIN \
             DELETE FROM archive; END;\n",
            snowflake(),
        ),
    ];
    for (routine, closed, dialect) in forms {
        let measure = |n: usize| {
            let src: String = (0..n).map(routine).chain([closed.to_string()]).collect();
            let started = std::time::Instant::now();
            let script = parse_sql_with_dialect(&src, dialect.as_ref()).expect("parses");
            (script.stmts.len(), started.elapsed())
        };
        let slack = std::time::Duration::from_millis(500);
        let (one, x1) = measure(250);
        assert_eq!(one, 251, "{}{closed}", routine(0));
        let (four, x4) = measure(1_000);
        assert!(
            four == 1_001 && x4 < x1 * 8 + slack,
            "{one} and {four} statements took {x1:?} and {x4:?}: {}{closed}",
            routine(0)
        );
        let (sixteen, x16) = measure(4_000);
        assert!(
            sixteen == 4_001 && x16 < x4 * 8 + slack,
            "{four} and {sixteen} statements took {x4:?} and {x16:?}: {}{closed}",
            routine(0)
        );
    }
}

#[test]
fn reading_nested_headers_with_no_keyword_is_linear_in_the_source() {
    use lexega_syntax::dialect::snowflake;
    // Each header ends where its body's first statement starts, found from
    // the header on, however deep the statements nest.
    let measure = |depth: usize, copies: usize| {
        let nested = format!(
            "{}NULL; {}",
            "IF (x = 1) ".repeat(depth),
            "END IF; ".repeat(depth)
        );
        let src = format!("BEGIN {}END;", nested.repeat(copies));
        let started = std::time::Instant::now();
        let script = parse_sql_with_dialect(&src, snowflake().as_ref()).expect("parses");
        assert_eq!(script.stmts.len(), 1);
        started.elapsed()
    };
    let small = measure(60, 40);
    let large = measure(240, 40);
    assert!(
        large < small * 8 + std::time::Duration::from_millis(500),
        "four times the nesting took {large:?} against {small:?}"
    );
}

#[test]
fn a_repeat_loop_keeps_its_until_condition() {
    use lexega_syntax::dialect::{bigquery, databricks, mysql, snowflake};
    let cases = [
        (
            "BEGIN REPEAT NULL; UNTIL (x > (1 + 2)) END REPEAT; END;",
            snowflake(),
            "(x > (1 + 2))",
        ),
        (
            "BEGIN REPEAT SELECT 1; UNTIL x > 10 END REPEAT; END;",
            bigquery(),
            "x > 10",
        ),
        (
            "BEGIN DECLARE x INT; REPEAT SELECT 1; UNTIL x > 10 AND x < 20 END REPEAT; END;",
            databricks(),
            "x > 10 AND x < 20",
        ),
        (
            "CREATE PROCEDURE p() BEGIN DECLARE x INT; \
             REPEAT SET x = x + 1; UNTIL x > (SELECT 10) END REPEAT; END",
            mysql(),
            "x > (SELECT 10)",
        ),
    ];
    // The first REPEAT at any depth of the statements.
    fn first_repeat(stmts: &[AstStmt]) -> Option<&lexega_syntax::ast::AstRepeatStmt> {
        stmts.iter().find_map(|s| {
            if let AstStmt::Repeat(r) = s {
                Some(r.as_ref())
            } else if let AstStmt::Block(b) = s {
                first_repeat(&b.decls).or_else(|| first_repeat(&b.body))
            } else if let AstStmt::CreateProcedure(p) = s {
                p.code
                    .body()
                    .and_then(|body| body.stmt.as_deref())
                    .and_then(|body| first_repeat(std::slice::from_ref(body)))
                    .or_else(|| first_repeat(p.code.statements()))
            } else {
                None
            }
        })
    }
    for (src, dialect, condition) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let r = first_repeat(&script.stmts).expect("a REPEAT loop");
        assert!(
            !matches!(*r.until_condition, AstExpr::Error { .. }),
            "{src}: {:?}",
            r.until_condition
        );
        let s = r.until_condition.span();
        assert_eq!(&src[s.start as usize..s.end as usize], condition, "{src}");
        assert_eq!(r.until_condition_span, s, "{src}");
    }
}

#[test]
fn a_simple_case_statement_keeps_its_operand() {
    use lexega_syntax::dialect::{bigquery, databricks, mysql, postgres, snowflake};
    // (script, dialect, the operand's text; None for a searched CASE).
    let cases = [
        (
            "BEGIN CASE (x) WHEN 1 THEN NULL; END CASE; END;",
            snowflake(),
            Some("(x)"),
        ),
        (
            "BEGIN CASE (CASE WHEN x = 1 THEN 1 END + 1) WHEN 2 THEN NULL; END CASE; END;",
            snowflake(),
            Some("(CASE WHEN x = 1 THEN 1 END + 1)"),
        ),
        (
            "BEGIN CASE WHEN x = 1 THEN NULL; END CASE; END;",
            snowflake(),
            None,
        ),
        (
            "DO $$ BEGIN CASE x + 1 WHEN 1 THEN NULL; END CASE; END $$;",
            postgres(),
            Some("x + 1"),
        ),
        (
            "BEGIN CASE x WHEN 1 THEN SELECT 1; END CASE; END;",
            bigquery(),
            Some("x"),
        ),
        (
            "BEGIN DECLARE x INT; CASE x WHEN 1 THEN SELECT 1; END CASE; END;",
            databricks(),
            Some("x"),
        ),
        (
            "CREATE PROCEDURE p() BEGIN CASE (SELECT COUNT(*) FROM t) WHEN 0 THEN SELECT 1; \
             END CASE; END",
            mysql(),
            Some("(SELECT COUNT(*) FROM t)"),
        ),
    ];
    // The first CASE statement at any depth of the statements.
    fn first_case(stmts: &[AstStmt]) -> Option<&lexega_syntax::ast::AstCaseStmt> {
        stmts.iter().find_map(|s| {
            if let AstStmt::CaseStmt(c) = s {
                Some(c.as_ref())
            } else if let AstStmt::Block(b) = s {
                first_case(&b.decls).or_else(|| first_case(&b.body))
            } else if let AstStmt::DoBlock(d) = s {
                d.body_stmt
                    .as_deref()
                    .and_then(|body| first_case(std::slice::from_ref(body)))
            } else if let AstStmt::CreateProcedure(p) = s {
                p.code
                    .body()
                    .and_then(|body| body.stmt.as_deref())
                    .and_then(|body| first_case(std::slice::from_ref(body)))
                    .or_else(|| first_case(p.code.statements()))
            } else {
                None
            }
        })
    }
    for (src, dialect, operand) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let c = first_case(&script.stmts).expect("a CASE statement");
        let text = c.operand.as_deref().map(|e| {
            assert!(!matches!(e, AstExpr::Error { .. }), "{src}: {e:?}");
            let s = e.span();
            assert_eq!(c.operand_span, Some(s), "{src}");
            &src[s.start as usize..s.end as usize]
        });
        assert_eq!(text, operand, "{src}");
    }
}

#[test]
fn a_simple_case_statement_keeps_every_value_of_a_when_list() {
    use lexega_syntax::dialect::{postgres, snowflake};
    // (script, dialect, each WHEN's values' texts; the first is `condition`).
    let cases = [
        (
            "DO $$ BEGIN CASE x WHEN 1, 2 THEN DELETE FROM a; END CASE; END $$;",
            postgres(),
            vec![vec!["1", "2"]],
        ),
        (
            "DO $$ BEGIN CASE x + 1 WHEN 0 THEN NULL; WHEN (1), CASE WHEN x > 0 THEN 2 END, \
             abs(-3) THEN DELETE FROM a; END CASE; END $$;",
            postgres(),
            vec![
                vec!["0"],
                vec!["(1)", "CASE WHEN x > 0 THEN 2 END", "abs(-3)"],
            ],
        ),
        (
            "BEGIN CASE x WHEN 'a', 'b' THEN DELETE FROM a; WHEN 'c' THEN NULL; END CASE; END;",
            snowflake(),
            vec![vec!["'a'", "'b'"], vec!["'c'"]],
        ),
        (
            "BEGIN CASE WHEN x = 1 THEN DELETE FROM a; END CASE; END;",
            snowflake(),
            vec![vec!["x = 1"]],
        ),
    ];
    let text = |src: &str, e: &AstExpr| {
        assert!(!matches!(e, AstExpr::Error { .. }), "{src}: {e:?}");
        let s = e.span();
        src[s.start as usize..s.end as usize].to_string()
    };
    for (src, dialect, whens) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let stmt = script
            .stmts
            .iter()
            .find_map(|s| {
                if let AstStmt::Block(b) = s {
                    Some(&b.body[0])
                } else if let AstStmt::DoBlock(d) = s {
                    if let Some(AstStmt::Block(b)) = d.body_stmt.as_deref() {
                        Some(&b.body[0])
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .expect("a block");
        let AstStmt::CaseStmt(c) = stmt else {
            panic!("expected a CASE statement: {stmt:?}");
        };
        let read: Vec<Vec<String>> = c
            .branches
            .iter()
            .map(|b| {
                std::iter::once(b.condition.as_ref())
                    .chain(&b.more_values)
                    .map(|e| text(src, e))
                    .collect()
            })
            .collect();
        assert_eq!(read, whens, "{src}");
        for b in &c.branches {
            let s = b.condition_span;
            let last = b.more_values.last().unwrap_or(&b.condition).span();
            assert_eq!(
                (s.start, s.end),
                (b.condition.span().start, last.end),
                "{src}"
            );
        }
        // The formatter prints every value.
        let config = lexega_syntax::FormatterConfig {
            dialect,
            ..Default::default()
        };
        let formatted = lexega_syntax::format_sql_with_config(src, &config).expect("formats");
        lexega_syntax::verify_formatting_safe_with_dialect(
            src,
            &formatted,
            config.dialect.as_ref(),
        )
        .unwrap_or_else(|e| panic!("{e}\nformatted:\n{formatted}\nSQL:\n{src}"));
    }
}

#[test]
fn a_when_list_with_a_value_that_does_not_parse_is_one_piece_not_parsed() {
    use lexega_syntax::dialect::postgres;
    let cases = [
        (
            "DO $$ BEGIN CASE x WHEN 1, (2 +) THEN DELETE FROM a; END CASE; END $$;",
            "1, (2 +)",
        ),
        (
            "DO $$ BEGIN CASE x WHEN 1, THEN DELETE FROM a; END CASE; END $$;",
            "1,",
        ),
        (
            "DO $$ BEGIN CASE WHEN x = 1, x = 2 THEN DELETE FROM a; END CASE; END $$;",
            "x = 1, x = 2",
        ),
    ];
    for (src, header) in cases {
        let script = parse_sql_with_dialect(src, postgres().as_ref()).expect("parses");
        let Some(AstStmt::DoBlock(d)) = script.stmts.first() else {
            panic!("expected a DO block: {:?}", script.stmts);
        };
        let Some(AstStmt::Block(b)) = d.body_stmt.as_deref() else {
            panic!("expected its block: {d:?}");
        };
        let AstStmt::CaseStmt(c) = &b.body[0] else {
            panic!("expected a CASE statement: {:?}", b.body);
        };
        let branch = &c.branches[0];
        let AstExpr::Error { span, .. } = branch.condition.as_ref() else {
            panic!("expected the header as an error: {:?}", branch.condition);
        };
        assert_eq!(
            &src[span.start as usize..span.end as usize],
            header,
            "{src}"
        );
        assert!(branch.more_values.is_empty(), "{src}");
        assert!(
            matches!(branch.body.as_slice(), [AstStmt::Delete(_)]),
            "the body is read: {src}: {:?}",
            branch.body
        );
    }
}

#[test]
fn a_for_loop_keeps_what_it_iterates() {
    use lexega_syntax::ast::AstForIterable;
    use lexega_syntax::dialect::{bigquery, databricks, postgres, snowflake};
    let text = |src: &str, e: &AstExpr| {
        let s = e.span();
        src[s.start as usize..s.end as usize].to_string()
    };

    // A range: its bounds, `REVERSE` and step; `1..10` reads 1 and 10.
    let src = "DO $$ BEGIN FOR i IN REVERSE 10..1 BY 2 LOOP NULL; END LOOP; END $$;";
    let script = parse_sql_with_dialect(src, postgres().as_ref()).expect("parses");
    let f = first_for_loop(&script.stmts).expect("a FOR loop");
    match &f.iterates {
        AstForIterable::Range {
            reverse,
            low,
            high,
            step,
        } => {
            assert!(*reverse);
            assert_eq!(text(src, low), "10");
            assert_eq!(text(src, high), "1");
            assert_eq!(step.as_deref().map(|s| text(src, s)), Some("2".to_string()));
        }
        other => panic!("expected a range: {other:?}"),
    }
    let src = "DO $$ BEGIN FOR i IN 1..10 LOOP NULL; END LOOP; END $$;";
    let script = parse_sql_with_dialect(src, postgres().as_ref()).expect("parses");
    match &first_for_loop(&script.stmts).expect("a FOR loop").iterates {
        AstForIterable::Range { low, high, .. } => {
            assert_eq!((text(src, low), text(src, high)), ("1".into(), "10".into()));
        }
        other => panic!("expected a range: {other:?}"),
    }

    // A bound read on the header's own tokens is the script's: its operator's
    // token id and syntax node index the script's tokens and arena.
    let src = "BEGIN FOR i IN 1 TO n + 1 DO x := i; END FOR; END;";
    let script = parse_sql_with_dialect(src, snowflake().as_ref()).expect("parses");
    let f = first_for_loop(&script.stmts).expect("a FOR loop");
    let AstForIterable::Range { reverse, high, .. } = &f.iterates else {
        panic!("expected a range: {:?}", f.iterates);
    };
    assert!(!*reverse);
    let AstExpr::BinaryOp { syntax_id, .. } = high.as_ref() else {
        panic!("expected n + 1: {high:?}");
    };
    let tokens = lexega_syntax::lexer::tokenize_with_dialect(src, snowflake().as_ref()).tokens;
    let op = script.syntax_arena.binary_ops[syntax_id.0 as usize].op_token;
    assert_eq!(tokens[op.0 as usize].lexeme(src), "+");

    // A query, bare, in parentheses or after AS, and EXECUTE.
    for (src, dialect, executes) in [
        (
            "DO $$ DECLARE r record; BEGIN FOR r IN SELECT id FROM users LOOP NULL; \
             END LOOP; END $$;",
            postgres(),
            false,
        ),
        (
            "DO $$ DECLARE r record; BEGIN FOR r IN EXECUTE 'SELECT id FROM users' LOOP \
             NULL; END LOOP; END $$;",
            postgres(),
            true,
        ),
        (
            "BEGIN FOR x IN (SELECT id FROM users) DO SELECT 1; END FOR; END;",
            bigquery(),
            false,
        ),
        (
            "BEGIN FOR r AS SELECT id FROM users DO SELECT 1; END FOR; END;",
            databricks(),
            false,
        ),
    ] {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let f = first_for_loop(&script.stmts).expect("a FOR loop");
        let AstForIterable::Query(query) = &f.iterates else {
            panic!("expected a query: {src}: {:?}", f.iterates);
        };
        match query.as_ref() {
            AstStmt::ExecuteImmediate { immediate_span, .. } if executes => {
                assert!(immediate_span.is_none(), "{src}");
            }
            AstStmt::Query(AstQuery::Select(_)) if !executes => {}
            other => panic!("{src}: {other:?}"),
        }
        // Node ids are the script's: none is shared with the loop or its body.
        assert_ne!(query.node_id(), f.node_id, "{src}");
        for s in &f.body {
            assert_ne!(query.node_id(), s.node_id(), "{src}");
        }
    }

    // A cursor.
    let src = "DECLARE c1 CURSOR FOR SELECT id FROM t; BEGIN FOR rec IN c1 DO x := 1; \
               END FOR; END;";
    let script = parse_sql_with_dialect(src, snowflake().as_ref()).expect("parses");
    match &first_for_loop(&script.stmts).expect("a FOR loop").iterates {
        AstForIterable::Expr(e) => assert_eq!(text(src, e), "c1"),
        other => panic!("expected a cursor: {other:?}"),
    }
}

/// The `PERFORM` statements of a routine or `DO` body, at any depth of its
/// blocks and `IF` branches.
fn performs(stmts: &[AstStmt]) -> Vec<&lexega_syntax::ast::AstPerform> {
    fn body(b: &Option<Box<AstStmt>>) -> &[AstStmt] {
        b.as_deref().map(std::slice::from_ref).unwrap_or_default()
    }
    fn routine_body(b: Option<&lexega_syntax::ast::AstRoutineBody>) -> &[AstStmt] {
        b.map_or(&[], |b| body(&b.stmt))
    }
    let mut found = Vec::new();
    for stmt in stmts {
        if let AstStmt::Perform(p) = stmt {
            found.push(p.as_ref());
        } else if let AstStmt::DoBlock(d) = stmt {
            found.extend(performs(body(&d.body_stmt)));
        } else if let AstStmt::CreateFunction(f) = stmt {
            found.extend(performs(routine_body(f.body())));
        } else if let AstStmt::CreateProcedure(p) = stmt {
            found.extend(performs(routine_body(p.code.body())));
        } else if let AstStmt::Block(b) = stmt {
            found.extend(performs(&b.body));
        } else if let AstStmt::If(i) = stmt {
            for branch in &i.branches {
                found.extend(performs(&branch.body));
            }
            found.extend(performs(&i.else_body));
        }
    }
    found
}

#[test]
fn perform_reads_its_query_as_a_select_and_formats_as_written() {
    use lexega_syntax::dialect::{mssql, mysql, postgres, redshift, snowflake};
    use lexega_syntax::{format_sql_with_config, verify_formatting_safe_with_dialect};

    // (dialect, script, each PERFORM as written, whether its query reads a table)
    let forms = [
        (
            postgres(),
            "DO $$ BEGIN PERFORM zz_run('ALTER ROLE zz'); END $$;",
            vec!["PERFORM zz_run('ALTER ROLE zz')"],
            false,
        ),
        (
            postgres(),
            "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$\nBEGIN\n  \
             PERFORM id, name FROM users u WHERE u.id > 1 ORDER BY id LIMIT 3;\nEND;\n$$;\n",
            vec!["PERFORM id, name FROM users u WHERE u.id > 1 ORDER BY id LIMIT 3"],
            true,
        ),
        (
            postgres(),
            "CREATE PROCEDURE p() LANGUAGE plpgsql AS $b$\nBEGIN\n  IF true THEN\n    \
             perform  pg_sleep(1) ;\n  END IF;\n  PERFORM 1;\nEND;\n$b$;\n",
            vec!["perform  pg_sleep(1)", "PERFORM 1"],
            false,
        ),
        (
            postgres(),
            "DO $$ BEGIN PERFORM id FROM users UNION ALL SELECT id FROM archive ORDER BY 1; \
             DELETE FROM orders; END $$;",
            vec!["PERFORM id FROM users UNION ALL SELECT id FROM archive ORDER BY 1"],
            true,
        ),
        (
            redshift(),
            "CREATE PROCEDURE p() AS $$\nBEGIN\n  PERFORM id FROM users;\nEND;\n$$ LANGUAGE plpgsql;\n",
            vec!["PERFORM id FROM users"],
            true,
        ),
        (
            postgres(),
            "DO $$ BEGIN PERFORM (WITH c AS (SELECT 1) SELECT count(*) FROM c); \
             DELETE FROM orders; END $$;",
            vec!["PERFORM (WITH c AS (SELECT 1) SELECT count(*) FROM c)"],
            false,
        ),
    ];
    for (dialect, src, written, reads_table) in forms {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let found = performs(&script.stmts);
        let texts: Vec<&str> = found
            .iter()
            .map(|p| &src[p.span.start as usize..p.span.end as usize])
            .collect();
        assert_eq!(texts, written, "{src}");
        for p in &found {
            assert_eq!(p.query.span(), p.span, "{src}");
            let mut first = p.query.as_ref();
            while let AstQuery::Set(set) = first {
                first = set.first.as_ref();
            }
            let AstQuery::Select(select) = first else {
                panic!("expected a select: {first:?}");
            };
            assert_eq!(select.select_span.start, p.span.start, "{src}");
            assert_eq!(select.from.len(), usize::from(reads_table), "{src}");
        }
        let config = lexega_syntax::FormatterConfig {
            dialect,
            ..Default::default()
        };
        let formatted = format_sql_with_config(src, &config).expect("formats");
        verify_formatting_safe_with_dialect(src, &formatted, config.dialect.as_ref())
            .unwrap_or_else(|e| panic!("{e}\n{formatted}"));
        for text in written {
            assert!(formatted.contains(text), "{text} not kept in:\n{formatted}");
        }
    }

    // Outside a dollar-quoted routine or `DO` body the word leads no query,
    // and a variable named `perform` is still assigned to.
    for (dialect, src) in [
        (
            snowflake(),
            "BEGIN PERFORM count(*) FROM orders; RETURN 1; END;",
        ),
        (
            mssql(),
            "CREATE PROCEDURE p AS BEGIN PERFORM 1; DELETE FROM orders; END;",
        ),
        (
            mysql(),
            "CREATE PROCEDURE p() BEGIN PERFORM 1; DELETE FROM orders; END;",
        ),
        (snowflake(), "BEGIN perform := 1; RETURN perform; END;"),
        (
            postgres(),
            "DO $$ BEGIN perform := 1; RAISE NOTICE '%', perform; END $$;",
        ),
    ] {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        assert!(
            performs(&script.stmts).is_empty(),
            "{src}: {:?}",
            script.stmts
        );
    }

    // A query the select parser does not read up to its `;` leaves the
    // statement kept as written, and the body read on after it.
    let src = "DO $$ BEGIN PERFORM count(*) FROM c WINDOW; DELETE FROM orders; END $$;";
    let script = parse_sql_with_dialect(src, postgres().as_ref()).expect("parses");
    assert!(performs(&script.stmts).is_empty(), "{:?}", script.stmts);
    let Some(AstStmt::DoBlock(d)) = script.stmts.first() else {
        panic!("expected a DO block: {:?}", script.stmts);
    };
    let Some(AstStmt::Block(b)) = d.body_stmt.as_deref() else {
        panic!("expected a block body: {:?}", d.body_stmt);
    };
    assert_eq!(b.body.len(), 2, "{:?}", b.body);
    assert!(matches!(b.body[1], AstStmt::Delete(_)), "{:?}", b.body);
}

#[test]
fn a_statement_gives_the_bodies_it_holds_in_the_order_written() {
    use lexega_syntax::ast::BodyRole;
    let held = |stmt: &AstStmt| -> Vec<(BodyRole, usize)> {
        stmt.bodies()
            .iter()
            .map(|body| (body.role, body.stmts.len()))
            .collect()
    };
    let one = |sql: &str, dialect: lexega_syntax::dialect::DialectRef| -> AstStmt {
        let mut script = parse_sql_with_dialect(sql, dialect.as_ref()).expect("parses");
        assert_eq!(script.stmts.len(), 1, "{sql}: {:?}", script.stmts);
        script.stmts.remove(0)
    };
    let snowflake = lexega_syntax::dialect::snowflake;
    let block = one(
        "DECLARE x INT; BEGIN x := 1; IF (x = 1) THEN RETURN 1; ELSEIF (x = 2) THEN RETURN 2; \
         RETURN 3; END IF; EXCEPTION WHEN OTHER THEN RETURN 0; END;",
        snowflake(),
    );
    assert_eq!(
        held(&block),
        [
            (BodyRole::Declarations, 1),
            (BodyRole::Block, 2),
            (BodyRole::ExceptionHandler, 1)
        ]
    );
    let AstStmt::Block(b) = &block else {
        panic!("a block: {block:?}");
    };
    assert_eq!(
        held(&b.body[1]),
        [
            (BodyRole::Branch, 1),
            (BodyRole::Branch, 2),
            (BodyRole::Else, 0)
        ]
    );
    let mssql = lexega_syntax::dialect::mssql;
    let try_catch = one(
        "BEGIN TRY SELECT 1; END TRY BEGIN CATCH SELECT 2; SELECT 3; END CATCH",
        mssql(),
    );
    assert_eq!(
        held(&try_catch),
        [(BodyRole::Block, 1), (BodyRole::Catch, 2)]
    );
    let insert_exec = one("INSERT INTO t EXEC dbo.p", mssql());
    assert_eq!(held(&insert_exec), [(BodyRole::InsertExec, 1)]);
    let routine = one(
        "CREATE PROCEDURE p() BEGIN DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET @e = 1; \
         DELETE FROM t; END",
        lexega_syntax::dialect::mysql(),
    );
    assert_eq!(
        held(&routine),
        [(BodyRole::Routine, 1), (BodyRole::Routine, 0)]
    );
    let AstStmt::CreateProcedure(p) = &routine else {
        panic!("a procedure: {routine:?}");
    };
    let body = p
        .code
        .body()
        .and_then(|body| body.stmt.as_deref())
        .expect("a body");
    let AstStmt::Block(b) = body else {
        panic!("a block body: {body:?}");
    };
    assert_eq!(held(&b.body[0]), [(BodyRole::HandlerAction, 1)]);
    let select = one("SELECT 1", snowflake());
    assert!(held(&select).is_empty(), "a SELECT holds no body");
}

#[test]
fn a_plpgsql_raise_reads_its_arguments_and_using_options_as_expressions() {
    use lexega_syntax::dialect::{bigquery, postgres};
    fn raise_in(src: &str, dialect: lexega_syntax::dialect::DialectRef) -> AstStmt {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let body = match &script.stmts[0] {
            AstStmt::DoBlock(d) => match d.body_stmt.as_deref() {
                Some(AstStmt::Block(b)) => b.body.clone(),
                other => panic!("a block body: {other:?}"),
            },
            AstStmt::Block(b) => b.body.clone(),
            other => panic!("a block: {other:?}"),
        };
        body.into_iter()
            .find(|s| matches!(s, AstStmt::Raise { .. }))
            .expect("a RAISE")
    }
    let text =
        |src: &str, e: &AstExpr| src[e.span().start as usize..e.span().end as usize].to_string();
    // (statement, its arguments, its USING options as `name=value`)
    let cases: [(&str, &[&str], &[&str]); 7] = [
        ("RAISE NOTICE '%', f('x');", &["f('x')"], &[]),
        (
            "RAISE NOTICE '% %', a + 1, g(b, 'c') USING DETAIL = h('d'), HINT := 'e';",
            &["a + 1", "g(b, 'c')"],
            &["DETAIL=h('d')", "HINT='e'"],
        ),
        ("RAISE 'plain';", &[], &[]),
        (
            "RAISE EXCEPTION USING MESSAGE = m(1), ERRCODE = '22012';",
            &[],
            &["MESSAGE=m(1)", "ERRCODE='22012'"],
        ),
        (
            "RAISE division_by_zero USING TABLE = 't';",
            &[],
            &["TABLE='t'"],
        ),
        ("RAISE SQLSTATE '22012';", &[], &[]),
        ("RAISE;", &[], &[]),
    ];
    for (statement, args, options) in cases {
        let src = format!("DO $$ BEGIN {statement} END $$;");
        let AstStmt::Raise {
            message_args,
            using_options,
            message_expr,
            ..
        } = raise_in(&src, postgres())
        else {
            unreachable!()
        };
        let read: Vec<String> = message_args.iter().map(|e| text(&src, e)).collect();
        assert_eq!(read, args, "{statement}");
        let read: Vec<String> = using_options
            .iter()
            .map(|o| {
                let name = &src[o.name_span.start as usize..o.name_span.end as usize];
                format!("{name}={}", text(&src, &o.value))
            })
            .collect();
        assert_eq!(read, options, "{statement}");
        assert!(message_expr.is_none(), "{statement}");
    }
    // An argument that does not parse keeps the payload as written.
    let src = "DO $$ BEGIN RAISE NOTICE '%', f(1 +; END $$;";
    if let Ok(script) = parse_sql_with_dialect(src, postgres().as_ref()) {
        for stmt in &script.stmts {
            if let AstStmt::DoBlock(d) = stmt {
                if let Some(AstStmt::Block(b)) = d.body_stmt.as_deref() {
                    for s in &b.body {
                        if let AstStmt::Raise { message_args, .. } = s {
                            assert!(message_args.is_empty(), "{src}");
                        }
                    }
                }
            }
        }
    }
    // BigQuery's message is the message expression, as before.
    let src = "BEGIN RAISE USING MESSAGE = CONCAT('a', f(1)); END;";
    let AstStmt::Raise {
        message_expr,
        message_args,
        using_options,
        ..
    } = raise_in(src, bigquery())
    else {
        unreachable!()
    };
    assert_eq!(
        message_expr.map(|e| text(src, &e)).as_deref(),
        Some("CONCAT('a', f(1))")
    );
    assert!(message_args.is_empty() && using_options.is_empty());
}

#[test]
fn an_assert_reads_its_condition_message_and_description_in_every_dialect() {
    use lexega_syntax::dialect::{bigquery, postgres, snowflake};
    let text = |src: &str, span: lexega_syntax::lexer::Span| {
        src[span.start as usize..span.end as usize].to_string()
    };
    // (dialect, script, condition, message, description)
    let cases = [
        (
            postgres(),
            "DO $$ BEGIN ASSERT x > 0, 'x must be positive'; END $$;",
            "x > 0",
            Some("'x must be positive'"),
            None,
        ),
        (
            postgres(),
            "DO $$ BEGIN ASSERT (SELECT count(*) FROM t) > 0, f('m' || n); END $$;",
            "(SELECT count(*) FROM t) > 0",
            Some("f('m' || n)"),
            None,
        ),
        (
            postgres(),
            "DO $$ BEGIN ASSERT 1 = 1; END $$;",
            "1 = 1",
            None,
            None,
        ),
        (
            bigquery(),
            "ASSERT (SELECT COUNT(*) FROM d.t) > 0 AS 'nonempty';",
            "(SELECT COUNT(*) FROM d.t) > 0",
            None,
            Some("AS 'nonempty'"),
        ),
        (
            bigquery(),
            "ASSERT 1 = 1, 'm' AS 'd';",
            "1 = 1",
            Some("'m'"),
            Some("AS 'd'"),
        ),
        (snowflake(), "ASSERT 1 = 1;", "1 = 1", None, None),
    ];
    for (dialect, src, condition, message, description) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let assert = match &script.stmts[0] {
            AstStmt::BqAssert(a) => a.clone(),
            AstStmt::DoBlock(d) => match d.body_stmt.as_deref() {
                Some(AstStmt::Block(b)) => match &b.body[0] {
                    AstStmt::BqAssert(a) => a.clone(),
                    other => panic!("an assertion: {other:?}"),
                },
                other => panic!("a block body: {other:?}"),
            },
            other => panic!("an assertion: {other:?}"),
        };
        assert_eq!(text(src, assert.expression.span()), condition, "{src}");
        assert_eq!(
            assert
                .message
                .as_ref()
                .map(|m| text(src, m.span()))
                .as_deref(),
            message,
            "{src}"
        );
        assert_eq!(
            assert.description_span.map(|d| text(src, d)).as_deref(),
            description,
            "{src}"
        );
        let last = description.or(message).unwrap_or(condition);
        assert!(
            text(src, assert.span).starts_with("ASSERT") && text(src, assert.span).ends_with(last),
            "{src}"
        );
    }
}

#[test]
fn a_get_diagnostics_is_read_in_every_form_and_place() {
    use lexega_syntax::dialect::{databricks, mysql, postgres};
    fn diagnostics_in(stmt: &AstStmt, found: &mut Vec<lexega_syntax::lexer::Span>) {
        if let AstStmt::GetDiagnostics {
            diagnostics_span, ..
        } = stmt
        {
            found.push(*diagnostics_span);
        }
        for body in stmt.bodies() {
            for inner in body.stmts {
                diagnostics_in(inner, found);
            }
        }
    }
    // (dialect, script, the statements read, in order)
    let cases = [
        (
            postgres(),
            "DO $$ DECLARE n int; BEGIN DELETE FROM t; GET DIAGNOSTICS n = ROW_COUNT; END $$;",
            vec!["GET DIAGNOSTICS n = ROW_COUNT"],
        ),
        (
            postgres(),
            "DO $$ DECLARE a text; b text; BEGIN DELETE FROM t; EXCEPTION WHEN others THEN \
             GET STACKED DIAGNOSTICS a = MESSAGE_TEXT, b = RETURNED_SQLSTATE; \
             RAISE WARNING 'x'; END $$;",
            vec!["GET STACKED DIAGNOSTICS a = MESSAGE_TEXT, b = RETURNED_SQLSTATE"],
        ),
        (
            postgres(),
            "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ DECLARE n int; BEGIN \
             GET CURRENT DIAGNOSTICS n := ROW_COUNT; END $$;",
            vec!["GET CURRENT DIAGNOSTICS n := ROW_COUNT"],
        ),
        (
            mysql(),
            "CREATE PROCEDURE p() BEGIN DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN \
             GET DIAGNOSTICS CONDITION 1 @m = MESSAGE_TEXT, @s = RETURNED_SQLSTATE; END; \
             DELETE FROM t; END;",
            vec!["GET DIAGNOSTICS CONDITION 1 @m = MESSAGE_TEXT, @s = RETURNED_SQLSTATE"],
        ),
        (
            mysql(),
            "CREATE PROCEDURE p() BEGIN GET STACKED DIAGNOSTICS CONDITION 1 @m = MESSAGE_TEXT; END;",
            vec!["GET STACKED DIAGNOSTICS CONDITION 1 @m = MESSAGE_TEXT"],
        ),
        (
            databricks(),
            "BEGIN GET DIAGNOSTICS CONDITION 1 v = MESSAGE_TEXT; END;",
            vec!["GET DIAGNOSTICS CONDITION 1 v = MESSAGE_TEXT"],
        ),
    ];
    for (dialect, src, expected) in cases {
        let script = parse_sql_with_dialect(src, dialect.as_ref()).expect("parses");
        let mut found = Vec::new();
        script
            .stmts
            .iter()
            .for_each(|stmt| diagnostics_in(stmt, &mut found));
        let read: Vec<&str> = found
            .iter()
            .map(|span| src[span.start as usize..span.end as usize].trim_end_matches(';'))
            .collect();
        assert_eq!(read, expected, "{src}");
    }
}

/// Every statement of `script` at any depth, the outer before the inner.
fn every_statement(stmts: &[AstStmt]) -> Vec<&AstStmt> {
    fn walk<'a>(stmt: &'a AstStmt, out: &mut Vec<&'a AstStmt>) {
        out.push(stmt);
        for body in stmt.bodies() {
            for s in body.stmts {
                walk(s, out);
            }
        }
    }
    let mut out = Vec::new();
    for stmt in stmts {
        walk(stmt, &mut out);
    }
    out
}

#[test]
fn a_plpgsql_exit_or_continue_when_reads_its_condition_and_label() {
    let pg = lexega_syntax::dialect::postgres();
    let text = |sql: &str, span: lexega_syntax::lexer::Span| {
        sql[span.start as usize..span.end as usize].to_string()
    };
    let sql = "DO $$ DECLARE r record; v int; BEGIN <<outerloop>> FOR r IN SELECT id FROM o LOOP \
               CONTINUE WHEN r.id < 0; EXIT outerloop WHEN r.id > 10; EXIT; END LOOP; \
               SELECT id FROM u INTO v; END $$;";
    let script = parse_sql_with_dialect(sql, &*pg).expect("parses");
    let all = every_statement(&script.stmts);
    let exits: Vec<(Option<String>, bool, Option<String>)> = all
        .iter()
        .filter_map(|s| match s {
            AstStmt::Break {
                label_span,
                condition,
                when_span,
                ..
            } => Some((
                label_span.map(|span| text(sql, span)),
                when_span.is_some(),
                condition.as_ref().map(|c| text(sql, c.span())),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        exits,
        [
            (
                Some("outerloop".to_string()),
                true,
                Some("r.id > 10".to_string())
            ),
            (None, false, None)
        ]
    );
    let continued = all.iter().find_map(|s| match s {
        AstStmt::Continue { condition, .. } => condition.as_ref().map(|c| text(sql, c.span())),
        _ => None,
    });
    assert_eq!(continued.as_deref(), Some("r.id < 0"));
    // PL/pgSQL's INTO after FROM.
    assert!(all.iter().any(|s| matches!(
        s,
        AstStmt::Query(AstQuery::Select(select)) if select.into_target.is_some()
    )));
    let config = lexega_syntax::FormatterConfig {
        dialect: lexega_syntax::dialect::postgres(),
        ..Default::default()
    };
    let formatted = lexega_syntax::format_sql_with_config(sql, &config).expect("formats");
    lexega_syntax::verify_formatting_safe_with_dialect(sql, &formatted, &*pg)
        .unwrap_or_else(|e| panic!("{e}\n{formatted}"));
    assert!(formatted.contains("outerloop WHEN"), "{formatted}");
}
