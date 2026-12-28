// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Every `UnreadText` the AST can hold reaches `AstStmt::unread`: each type
//! that holds one, directly or through another such type, implements
//! `HoldsUnread` and reads each of its members that holds one, and each
//! statement variant holding one is listed among the unread variants of
//! `impl_ast_accessors!`. Statements and expressions nested in a node are
//! counted on their own, so holding one does not make a type hold unread
//! text.

use std::collections::{BTreeMap, BTreeSet};

/// A type the AST defines: its kind and the text between its braces or
/// parentheses.
struct Definition {
    is_enum: bool,
    body: String,
}

/// Each `pub struct` / `pub enum` of `source`, by name. A type with a
/// lifetime borrows nodes, and a statement, which has none, holds no such
/// type.
fn definitions(source: &str) -> BTreeMap<String, Definition> {
    let mut out = BTreeMap::new();
    for (keyword, is_enum) in [("pub struct ", false), ("pub enum ", true)] {
        let mut from = 0;
        while let Some(at) = source[from..].find(keyword) {
            let start = from + at;
            from = start + keyword.len();
            // Only a definition at the start of a line.
            if start > 0 && !source[..start].ends_with('\n') {
                continue;
            }
            let rest = &source[from..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if rest[name.len()..].starts_with("<'") {
                continue;
            }
            let Some(open) = rest.find(['{', '(', ';']) else {
                continue;
            };
            if rest.as_bytes()[open] == b';' {
                continue;
            }
            let body_start = from + open;
            let body = enclosed(source, body_start);
            out.insert(name, Definition { is_enum, body });
        }
    }
    out
}

/// The text inside the bracket at `open` of `source`, through its match.
fn enclosed(source: &str, open: usize) -> String {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    for (i, b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return source[open + 1..i].to_string();
                }
            }
            _ => {}
        }
    }
    String::new()
}

/// Whether `text` names `word` as a whole identifier.
fn names(text: &str, word: &str) -> bool {
    let mut from = 0;
    while let Some(at) = text[from..].find(word) {
        let start = from + at;
        let end = start + word.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        let boundary = |c: Option<char>| !c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary(before) && boundary(after) {
            return true;
        }
        from = end;
    }
    false
}

/// `body` without its comments.
fn code(body: &str) -> String {
    body.lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The members of a struct or enum `body` at its top level: each field or
/// variant's name and text.
fn members(body: &str) -> Vec<(String, String)> {
    let body = code(body);
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut piece = String::new();
    for c in body.chars() {
        match c {
            '{' | '(' | '[' | '<' => depth += 1,
            '}' | ')' | ']' | '>' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(std::mem::take(&mut piece));
        } else {
            piece.push(c);
        }
    }
    out.push(piece);
    out.into_iter()
        .filter_map(|piece| {
            // Attributes stand before the member.
            let text = piece
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n");
            let trimmed = text
                .trim()
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            let name: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some((name, text))
        })
        .collect()
}

/// The text of `impl HoldsUnread for <name>` in `source`, where there is one.
fn holds_unread_impl(source: &str, name: &str) -> Option<String> {
    let head = format!("impl HoldsUnread for {name} {{");
    let at = source.find(&head)?;
    Some(enclosed(source, at + head.len() - 1))
}

/// The names listed in the `impl_ast_accessors!(AstStmt, …)` list `list`.
fn accessor_list(source: &str, list: &str) -> String {
    let invocation = source
        .find("impl_ast_accessors!(AstStmt,")
        .expect("the AstStmt accessor invocation");
    let head = format!("{list}: [");
    let at = invocation
        + source[invocation..]
            .find(&head)
            .unwrap_or_else(|| panic!("the {list} list"));
    enclosed(source, at + head.len() - 1)
}

/// The source of the AST types: every file of their module.
fn ast_types_source() -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ast/types");
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .expect("the AST types' module")
        .map(|entry| entry.expect("an entry of the AST types' module").path())
        .collect();
    files.sort();
    files
        .iter()
        .map(|file| std::fs::read_to_string(file).expect("an AST types source file"))
        .collect()
}

#[test]
fn every_unread_text_reaches_its_statement() {
    let source = &ast_types_source();
    let defs = definitions(source);
    // Nested statements and expressions are counted on their own.
    let boundary = ["AstStmt", "AstExpr", "UnreadText"];

    // The types holding unread text, directly or through another.
    let mut holding: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = holding.len();
        for (name, def) in &defs {
            if boundary.contains(&name.as_str()) || holding.contains(name) {
                continue;
            }
            let body = code(&def.body);
            if names(&body, "UnreadText") || holding.iter().any(|held| names(&body, held)) {
                holding.insert(name.clone());
            }
        }
        if holding.len() == before {
            break;
        }
    }
    assert!(holding.contains("AstGrant"), "{holding:?}");

    let expr = code(&defs["AstExpr"].body);
    assert!(
        !names(&expr, "UnreadText") && !holding.iter().any(|held| names(&expr, held)),
        "an expression holds unread text: statements holding expressions must then read theirs"
    );

    for name in &holding {
        let Some(read) = holds_unread_impl(source, name) else {
            panic!("{name} holds unread text and does not implement HoldsUnread");
        };
        let def = &defs[name];
        for (member, text) in members(&def.body) {
            let holds = names(&text, "UnreadText") || holding.iter().any(|held| names(&text, held));
            if holds {
                assert!(
                    names(&read, &member),
                    "{name}'s HoldsUnread does not read its {} {member}",
                    if def.is_enum { "variant" } else { "field" }
                );
            }
        }
    }

    // A statement variant whose type holds unread text is listed as such.
    let unread_structs = accessor_list(source, "unread_struct_variants");
    let unread_inline = accessor_list(source, "unread_inline_variants");
    for (variant, text) in members(&defs["AstStmt"].body) {
        let holds_type = holding.iter().any(|held| names(&text, held));
        let holds_inline = text.contains('{') && names(&text, "UnreadText");
        if holds_type && !text.contains('{') {
            assert!(
                names(&unread_structs, &variant),
                "AstStmt::{variant} holds unread text and is not in unread_struct_variants"
            );
        }
        if holds_inline || (holds_type && text.contains('{')) {
            assert!(
                names(&unread_inline, &variant),
                "AstStmt::{variant} holds unread text and is not in unread_inline_variants"
            );
        }
    }
}
