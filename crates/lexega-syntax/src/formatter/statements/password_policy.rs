// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Formatter for PASSWORD POLICY statements.
//!
//! Implements formatting for:
//! - `CREATE [OR REPLACE] PASSWORD POLICY [IF NOT EXISTS] name [properties]`
//! - `ALTER PASSWORD POLICY [IF EXISTS] name { RENAME TO | SET | UNSET }`
//! - `DROP PASSWORD POLICY [IF EXISTS] name`

use crate::ast::{
    AstAlterPasswordPolicy, AstCreatePasswordPolicy, AstDropPasswordPolicy,
    AstPasswordPolicyChange, CreatePolicyProperty,
};
use crate::formatter::printer::Printer;
use crate::formatter::FormatterError;
use crate::lexer::Span;

/// Format a list of CREATE policy properties with equals-sign alignment.
fn format_create_properties(printer: &mut Printer, properties: &[CreatePolicyProperty]) {
    if properties.is_empty() {
        return;
    }
    let max_name_len = properties.iter().map(|p| p.name_len()).max().unwrap_or(0);
    printer.newline();
    printer.indent_up();
    for prop in properties {
        printer.push_span(prop.name_span);
        printer.push_alignment_padding(max_name_len + 1 - prop.name_len());
        printer.push_span(prop.eq_span);
        printer.space();
        printer.push_span(prop.value_span);
        printer.newline();
    }
    printer.indent_down();
}

/// Format CREATE PASSWORD POLICY statement.
pub fn format_create_password_policy(
    printer: &mut Printer,
    stmt: &AstCreatePasswordPolicy,
) -> Result<(), FormatterError> {
    let syntax = stmt
        .syntax_id
        .and_then(|id| printer.get_create_password_policy(id));
    if let Some(s) = syntax {
        // CREATE keyword
        printer.push_keyword_token_id(s.create_keyword);

        printer.push_or_clause(stmt.or_clause);

        // PASSWORD (Identifier token)
        printer.space();
        printer.push_token_id(s.password_token);

        // POLICY keyword
        printer.space();
        printer.push_keyword_token_id(s.policy_keyword);

        // IF NOT EXISTS
        if let Some(if_kw) = s.if_keyword {
            printer.space();
            printer.push_keyword_token_id(if_kw);
            if let Some(not_kw) = s.not_keyword {
                printer.space();
                printer.push_keyword_token_id(not_kw);
            }
            if let Some(exists_kw) = s.exists_keyword {
                printer.space();
                printer.push_keyword_token_id(exists_kw);
            }
        }

        // Policy name
        printer.space();
        printer.push_identifier_span_v2(s.policy_name_span);

        // Properties with alignment (from CST)
        format_create_properties(printer, &s.properties);

        // Extras (unknown properties - preserve as-is, from AST)
        for extra in &stmt.extras {
            printer.push_span(extra.text.span);
        }

        return Ok(());
    }

    // Fallback: span-based
    printer.push_keyword_span(stmt.create_span);
    printer.push_or_clause(stmt.or_clause);
    printer.space();
    printer.push_span(stmt.password_span);
    printer.space();
    printer.push_span(stmt.policy_span);
    if let Some(if_not_exists_span) = stmt.if_not_exists_span {
        printer.space();
        printer.push_span(if_not_exists_span);
    }
    printer.space();
    printer.push_identifier_span_v2(stmt.policy_name_span);
    format_create_properties(printer, &stmt.properties);
    for extra in &stmt.extras {
        printer.push_span(extra.text.span);
    }
    Ok(())
}

/// Format ALTER PASSWORD POLICY statement.
pub fn format_alter_password_policy(
    printer: &mut Printer,
    stmt: &AstAlterPasswordPolicy,
) -> Result<(), FormatterError> {
    // Emit header: ALTER PASSWORD POLICY [IF EXISTS] <name>
    let syntax = stmt
        .syntax_id
        .and_then(|id| printer.get_alter_password_policy_stmt(id));
    if let Some(s) = syntax {
        printer.push_keyword_token_id(s.alter_keyword);
        printer.space();
        printer.push_token_id(s.password_token); // PASSWORD is Identifier
        printer.space();
        printer.push_keyword_token_id(s.policy_keyword);
        if let Some(if_kw) = s.if_keyword {
            printer.space();
            printer.push_keyword_token_id(if_kw);
            if let Some(exists_kw) = s.exists_keyword {
                printer.space();
                printer.push_keyword_token_id(exists_kw);
            }
        }
        printer.space();
        printer.push_identifier_span_v2(s.name_span);
    } else {
        printer.push_keyword_span(stmt.alter_span);
        printer.space();
        printer.push_span(stmt.password_span);
        printer.space();
        printer.push_span(stmt.policy_span);
        if let Some(if_exists_span) = stmt.if_exists_span {
            printer.space();
            printer.push_span(if_exists_span);
        }
        printer.space();
        printer.push_identifier_span_v2(stmt.name_span);
    }

    // Pre-compute alignment info for SET properties
    let width = |span: Span| (span.end - span.start) as usize;
    let changes: Vec<AstPasswordPolicyChange<'_>> =
        stmt.actions.iter().map(|a| a.kind.change()).collect();
    let mut set_prefix_len = 0;
    let mut max_set_prop_len = 0;
    for change in &changes {
        match change {
            AstPasswordPolicyChange::Set {
                set_span,
                property_span,
                ..
            } => {
                if let (Some(set_span), 0) = (set_span, set_prefix_len) {
                    set_prefix_len = width(*set_span) + 1; // "SET" + 1 space
                }
                max_set_prop_len = max_set_prop_len.max(property_span.map_or(0, width));
            }
            AstPasswordPolicyChange::Rename { .. }
            | AstPasswordPolicyChange::Unset { .. }
            | AstPasswordPolicyChange::SetTag { .. }
            | AstPasswordPolicyChange::UnsetTag { .. } => {}
        }
    }

    // Format actions
    if !stmt.actions.is_empty() {
        printer.newline();
        printer.indent_up();
    }
    // A word and the space after it.
    let push_word = |printer: &mut Printer, word: Option<Span>| {
        if let Some(word) = word {
            printer.push_span(word);
            printer.space();
        }
    };
    for (index, change) in changes.into_iter().enumerate() {
        if index > 0 {
            printer.newline();
        }

        match change {
            AstPasswordPolicyChange::Rename {
                rename_span,
                to_span,
                new_name_span,
            } => {
                push_word(printer, rename_span);
                push_word(printer, to_span);
                printer.push_identifier_span_v2(new_name_span);
            }
            AstPasswordPolicyChange::Set {
                set_span,
                property_span,
                eq_span,
                value_span,
            } => {
                push_word(printer, set_span);
                if set_span.is_none() && set_prefix_len > 0 {
                    printer.push_alignment_padding(set_prefix_len);
                }
                if let Some(property_span) = property_span {
                    printer.push_span(property_span);
                    printer.push_alignment_padding(max_set_prop_len + 1 - width(property_span));
                }
                if let Some(eq_span) = eq_span {
                    printer.push_span(eq_span);
                }
                printer.space();
                printer.push_span(value_span);
            }
            AstPasswordPolicyChange::Unset {
                unset_span,
                property_span,
            } => {
                push_word(printer, unset_span);
                if let Some(property_span) = property_span {
                    printer.push_span(property_span);
                }
            }
            AstPasswordPolicyChange::SetTag {
                set_span,
                tag_span,
                assignments_span,
                tags: _, // printed from the assignments as written
            } => {
                push_word(printer, set_span);
                push_word(printer, tag_span);
                printer.push_span(assignments_span);
            }
            AstPasswordPolicyChange::UnsetTag {
                unset_span,
                tag_span,
                tags_span,
                tags: _, // printed as written
            } => {
                push_word(printer, unset_span);
                push_word(printer, tag_span);
                printer.push_span(tags_span);
            }
        }
    }
    if !stmt.actions.is_empty() {
        printer.indent_down();
    }

    Ok(())
}

/// Format DROP PASSWORD POLICY statement.
pub fn format_drop_password_policy(
    printer: &mut Printer,
    stmt: &AstDropPasswordPolicy,
) -> Result<(), FormatterError> {
    let syntax = stmt
        .syntax_id
        .and_then(|id| printer.get_drop_password_policy(id));
    if let Some(s) = syntax {
        printer.push_keyword_token_id(s.drop_keyword);
        printer.space();
        printer.push_token_id(s.password_token); // PASSWORD is Identifier
        printer.space();
        printer.push_keyword_token_id(s.policy_keyword);
        if let Some(if_kw) = s.if_keyword {
            printer.space();
            printer.push_keyword_token_id(if_kw);
            if let Some(exists_kw) = s.exists_keyword {
                printer.space();
                printer.push_keyword_token_id(exists_kw);
            }
        }
        printer.space();
        printer.push_identifier_span_v2(s.policy_name_span);
        return Ok(());
    }

    // Fallback: span-based
    printer.push_keyword_span(stmt.drop_span);
    printer.space();
    printer.push_span(stmt.password_span);
    printer.space();
    printer.push_span(stmt.policy_span);
    if let Some(if_exists_span) = stmt.if_exists_span {
        printer.space();
        printer.push_span(if_exists_span);
    }
    printer.space();
    printer.push_identifier_span_v2(stmt.policy_name_span);
    Ok(())
}
