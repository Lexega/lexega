// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The secrets of a script: in its text, in the values it references and
//! binds, and in the SQL text it runs as literals, and the text as every
//! source display quotes it.

use crate::dynamic_bodies::{bound_values, BindKey, DynamicBodies};
use crate::facts::reasoning::ScriptFold;
use crate::flatten::flat_stmts_for_rules;
use crate::pipeline::analyze_for_comparison;
use crate::{analyzer, ast, dialect, facts, ir, lexer, parse_to_read, template};
use lexega_syntax::secrets::{Naming, SecretPlace};

/// `sql`, read under `dialect`, as every source-display surface quotes it:
/// what a recognition analysis of `sql` in `dialect` masks in its report,
/// each text of `withheld` among it, overwritten. Where the text does not
/// parse or its analysis fails, every string literal of it is masked, and
/// every secret the parse records.
pub fn redact_secrets_for_display(
    sql: &str,
    dialect: &dialect::DialectRef,
    withheld: &template::WithheldTexts,
) -> String {
    let every_literal = |script: Option<&ast::AstScript>| {
        text_secrets(script, sql, dialect.as_ref(), None, withheld).quote_fixed(sql)
    };
    let Ok(script) = parse_to_read(sql, dialect.as_ref(), &[]) else {
        return every_literal(None);
    };
    let config = analyzer::AnalysisConfig {
        dialect: Some(dialect.clone()),
        ..analyzer::AnalysisConfig::default()
    };
    analyze_for_comparison(
        &template::RenderArtifacts {
            withheld: withheld.clone(),
            ..template::RenderArtifacts::raw(sql.to_string())
        },
        &script,
        &config,
        None,
        None,
        None,
        None,
        &facts::reasoning::RecognitionOnly,
    )
    .map_or_else(
        |_| every_literal(Some(&script)),
        |analysis| analysis.masked_sql,
    )
}

/// The secrets `src`, read under `dialect`, gives evidence of before any
/// statement's plan is read ([`facts::secrets::Secrets`]): each value the
/// parser records as a secret (`script`, the parse of `src`); each secret
/// of the SQL text a statement runs that `runs` read, and of the query an
/// `UNLOAD` writes as a string; each value of `withheld` where `src` uses
/// it as a value, inside a string or as a number, never as a name.
pub fn text_secrets(
    script: Option<&ast::AstScript>,
    src: &str,
    dialect: &dyn dialect::Dialect,
    runs: Option<&DynamicBodies>,
    withheld: &template::WithheldTexts,
) -> facts::secrets::Secrets {
    use lexer::{LiteralKind, TokenKind};
    let src = script.map_or(src, |script| script.text(src));
    let lexed = crate::ir::normalize::tokenize_in_force(src, dialect);
    let read_bodies: &[lexer::token::Span] = script.map_or(&[], |script| &script.read_bodies);
    // Where the text holds a value: a string's text, a dollar-quoted
    // string's that is no routine body read as statements, a number.
    let mut values: Vec<lexer::token::Span> = lexed
        .dollar_quotes
        .iter()
        .filter(|quote| {
            read_bodies
                .binary_search_by_key(&quote.span.start, |body| body.start)
                .is_err()
        })
        .map(|quote| quote.content)
        .collect();
    let mut strings: Vec<lexer::token::Span> = Vec::new();
    for tok in &lexed.tokens {
        match &tok.kind {
            TokenKind::Literal(LiteralKind::String | LiteralKind::StringFragment) => {
                strings.push(tok.span);
                values.push(lexega_syntax::secrets::string_literal_content(
                    tok.span, src, dialect,
                ));
            }
            // A string or a dollar-quoted text left open.
            TokenKind::Literal(LiteralKind::Number) | TokenKind::Unknown => values.push(tok.span),
            TokenKind::Keyword(_)
            | TokenKind::Identifier { .. }
            | TokenKind::Literal(_)
            | TokenKind::Operator(_)
            | TokenKind::Punctuation(_)
            | TokenKind::LineComment
            | TokenKind::BlockComment
            | TokenKind::JinjaComment
            | TokenKind::JinjaExprOpen
            | TokenKind::JinjaExprClose
            | TokenKind::JinjaStmtOpen
            | TokenKind::JinjaStmtClose
            | TokenKind::JinjaPipe
            | TokenKind::JinjaTilde
            | TokenKind::JinjaDoubleStar
            | TokenKind::JinjaDoubleSlash
            | TokenKind::JinjaDoubleEq
            | TokenKind::JinjaAnd
            | TokenKind::JinjaOr
            | TokenKind::JinjaNot
            | TokenKind::JinjaIn
            | TokenKind::JinjaIs
            | TokenKind::JinjaTrue
            | TokenKind::JinjaFalse
            | TokenKind::JinjaNull
            | TokenKind::JinjaIf
            | TokenKind::JinjaElif
            | TokenKind::JinjaElse
            | TokenKind::JinjaEndIf
            | TokenKind::JinjaFor
            | TokenKind::JinjaEndFor
            | TokenKind::JinjaSet
            | TokenKind::JinjaEndSet
            | TokenKind::JinjaDocs
            | TokenKind::JinjaEndDocs
            | TokenKind::JinjaFilter
            | TokenKind::JinjaEndFilter
            | TokenKind::JinjaCall
            | TokenKind::JinjaEndCall
            | TokenKind::Placeholder
            | TokenKind::Eof => {}
        }
    }
    let mut spans: Vec<lexer::token::Span> = Vec::new();
    if let Some(script) = script {
        spans.extend_from_slice(&script.redaction_spans);
        for stmt in flat_stmts_for_rules(script) {
            if let Some(masked) = unload_query_literal(stmt, &strings)
                .and_then(|query| statements_literal_masked(query, src, dialect, withheld))
            {
                spans.extend(masked);
            }
        }
    }
    for (_, masked) in runs.into_iter().flat_map(DynamicBodies::run_texts) {
        spans.extend_from_slice(masked);
    }
    spans.extend(withheld.spans_in(src).into_iter().filter(|found| {
        values
            .iter()
            .any(|value| value.start <= found.start && found.end <= value.end)
    }));
    facts::secrets::Secrets::new(
        src,
        script.and_then(|script| script.as_read.clone()),
        lexed.tokens.iter().map(|tok| tok.span).collect(),
        &spans,
    )
}

/// The text of each string literal, and each number, written in `src`,
/// read under `dialect`, at `at`.
pub fn literals_written(
    src: &str,
    dialect: &dyn dialect::Dialect,
    at: lexer::token::Span,
) -> Vec<lexer::token::Span> {
    let Some(text) = src.get(at.start as usize..at.end as usize) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for token in crate::ir::normalize::tokenize_in_force(text, dialect).tokens {
        let span = lexer::token::Span {
            start: at.start + token.span.start,
            end: at.start + token.span.end,
        };
        if matches!(
            token.kind,
            lexer::TokenKind::Literal(
                lexer::LiteralKind::String | lexer::LiteralKind::StringFragment
            )
        ) {
            out.push(lexega_syntax::secrets::string_literal_content(
                span, src, dialect,
            ));
        } else if matches!(
            token.kind,
            lexer::TokenKind::Literal(lexer::LiteralKind::Number)
        ) {
            out.push(span);
        }
    }
    out
}

/// The secrets `script`, parsed from `src` and read under `dialect`, gives
/// evidence of, with those of the SQL text it runs as `bodies` read it
/// ([`text_secrets`]), and those the variables written where a secret's
/// value goes hold as `fold` reads them ([`reference_secrets`]).
pub fn script_secrets(
    script: &ast::AstScript,
    src: &str,
    dialect: &dyn dialect::Dialect,
    bodies: &DynamicBodies,
    fold: &dyn ScriptFold,
    withheld: &template::WithheldTexts,
) -> std::rc::Rc<facts::secrets::Secrets> {
    let secrets = std::rc::Rc::new(text_secrets(
        Some(script),
        src,
        dialect,
        Some(bodies),
        withheld,
    ));
    secrets.add(&reference_secrets(script, src, dialect, bodies, fold));
    secrets
}

/// The secrets held where `script`, the parse of `src` read under
/// `dialect`, writes a variable or a placeholder in a secret's place: what
/// a variable the parser reads there holds ([`ScriptFold::literals_held_at`]),
/// and the value a statement binds where the SQL text it runs takes one
/// ([`DynamicBodies::run_binds`]): each literal of it, or what the variable
/// it names holds.
pub(crate) fn reference_secrets(
    script: &ast::AstScript,
    src: &str,
    dialect: &dyn dialect::Dialect,
    runs: &DynamicBodies,
    fold: &dyn ScriptFold,
) -> Vec<lexer::token::Span> {
    let mut out: Vec<lexer::token::Span> = script
        .secret_places
        .iter()
        .copied()
        .chain(command_password_places(fold))
        .flat_map(|place| secrets_held_at(fold, src, dialect, place))
        .collect();
    out.extend(
        fold.command_passwords()
            .all()
            .flat_map(|password| &password.literals),
    );
    // An argument bound to a parameter that takes a secret.
    out.extend(fold.secret_parameter_arguments(src, dialect));
    for value in bound_secret_values(script, src, runs, fold) {
        out.extend(
            literals_written(src, dialect, value.at)
                .into_iter()
                .filter(|literal| facts::secrets::holds_secret(value.naming, src, *literal)),
        );
        out.extend(secrets_held_at(fold, src, dialect, value));
    }
    out
}

/// A password an operating-system command writes
/// ([`lexega_syntax::secrets::command_passwords`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPassword {
    /// What literals write of it, where they write any.
    pub(crate) value: Option<String>,
    /// Where the source writes that.
    pub(crate) literals: Vec<lexer::token::Span>,
    /// Each variable written in it whose text is not known.
    pub(crate) variables: Vec<lexer::token::Span>,
}

/// The passwords the operating-system commands of a script write.
#[derive(Debug, Clone, Default)]
pub struct CommandPasswords {
    /// Those of each argument run as one, by where it is written.
    of_arguments: std::collections::BTreeMap<(u32, u32), Vec<CommandPassword>>,
    /// Those of every value of the variables commands are built from.
    of_values: Vec<CommandPassword>,
}

impl CommandPasswords {
    /// Adds `password` to the argument at `argument`, once, or to the
    /// variables' values.
    pub(crate) fn push(&mut self, argument: Option<lexer::token::Span>, password: CommandPassword) {
        let Some(at) = argument else {
            self.of_values.push(password);
            return;
        };
        let found = self.of_arguments.entry((at.start, at.end)).or_default();
        if !found.contains(&password) {
            found.push(password);
        }
    }

    /// The passwords of the argument written at `at`.
    pub(crate) fn of_argument(&self, at: lexer::token::Span) -> &[CommandPassword] {
        self.of_arguments
            .get(&(at.start, at.end))
            .map_or(&[], Vec::as_slice)
    }

    fn all(&self) -> impl Iterator<Item = &CommandPassword> {
        self.of_arguments.values().flatten().chain(&self.of_values)
    }
}

/// Where a variable is written in a password of an operating-system command
/// the script runs ([`ScriptFold::command_passwords`]).
pub(crate) fn command_password_places(
    fold: &dyn ScriptFold,
) -> impl Iterator<Item = SecretPlace> + '_ {
    fold.command_passwords()
        .all()
        .flat_map(|password| &password.variables)
        .map(|at| SecretPlace {
            at: *at,
            naming: Naming::Secret,
        })
}

/// The literals the variable written at `place` of `src` holds there that
/// are secrets as the value of what the place names
/// ([`ScriptFold::literals_held_at`]).
pub(crate) fn secrets_held_at(
    fold: &dyn ScriptFold,
    src: &str,
    dialect: &dyn dialect::Dialect,
    place: SecretPlace,
) -> Vec<lexer::token::Span> {
    let mut held = fold.literals_held_at(src, dialect, place.at);
    held.retain(|literal| facts::secrets::holds_secret(place.naming, src, *literal));
    held
}

/// Where each value a statement of `script`, the parse of `src`, binds is
/// written, where the SQL text it runs takes a secret's value at the
/// placeholder it binds ([`DynamicBodies::run_binds`]).
pub(crate) fn bound_secret_values(
    script: &ast::AstScript,
    src: &str,
    runs: &DynamicBodies,
    fold: &dyn ScriptFold,
) -> Vec<SecretPlace> {
    let mut out = Vec::new();
    if runs.run_binds.is_empty() {
        return out;
    }
    for stmt in flat_stmts_for_rules(script) {
        let Some(text) =
            ir::dynamic_sql::sql_run(stmt, src, fold.synonyms()).and_then(|run| run.expr())
        else {
            continue;
        };
        let span = text.span();
        let Some(binds) = runs.run_binds.get(&(span.start, span.end)) else {
            continue;
        };
        // A statement the script prepares is bound by each execution of it.
        let bindings = if let ast::AstStmt::PgPrepare(_) = stmt {
            fold.executions_of(span)
        } else {
            vec![bound_values(stmt, src)]
        };
        for values in &bindings {
            out.extend(binds.iter().filter_map(|(bind, naming)| {
                bind.bound(values).map(|at| SecretPlace {
                    at,
                    naming: *naming,
                })
            }));
        }
    }
    out
}

/// The string literal of `literals`, the spans of a text's string literals,
/// an `UNLOAD` writes its query as, where
/// `stmt` is one whose query was read.
fn unload_query_literal(
    stmt: &ast::AstStmt,
    literals: &[lexer::token::Span],
) -> Option<lexer::token::Span> {
    let ast::AstStmt::Unload {
        query_span,
        source: Ok(ast::AstUnloadSource::Subquery(_)),
        ..
    } = stmt
    else {
        return None;
    };
    literals
        .iter()
        .find(|literal| query_span.start <= literal.start && literal.end <= query_span.end)
        .copied()
}

/// The secrets of the string literal at `literal` of `src`, read under
/// `dialect`, whose text is SQL statements ([`masked_in_literal`]), each
/// mapped back to `src`. `None` where the text does not decode or parse.
pub(crate) fn statements_literal_masked(
    literal: lexer::token::Span,
    src: &str,
    dialect: &dyn dialect::Dialect,
    withheld: &template::WithheldTexts,
) -> Option<Vec<lexer::token::Span>> {
    let (text, map) = src
        .get(literal.start as usize..literal.end as usize)
        .and_then(|raw| ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect))?;
    let script = parse_to_read(&text, dialect, &[]).ok()?;
    masked_in_literal(&script, &text, &map, literal, dialect, None, withheld).0
}

/// The secrets of `text`, the SQL text the literal at `literal` holds,
/// parsed to `script` and read under `dialect` ([`text_secrets`],
/// [`standalone_plan_secrets`]), with those of the SQL text it runs that
/// `runs` read, each value of `withheld` among it, each span mapped back
/// through `map` (an offset of `text` to one of the literal's); `None`
/// where a span does not map. With them, the placeholders `text` writes
/// where its statements take a secret's value.
pub fn masked_in_literal(
    script: &ast::AstScript,
    text: &str,
    map: &[u32],
    literal: lexer::token::Span,
    dialect: &dyn dialect::Dialect,
    runs: Option<&DynamicBodies>,
    withheld: &template::WithheldTexts,
) -> (Option<Vec<lexer::token::Span>>, Vec<(BindKey, Naming)>) {
    let text = script.text(text);
    let secrets = text_secrets(Some(script), text, dialect, runs, withheld);
    let found = standalone_plan_secrets(script, text, dialect);
    secrets.add(&found.secrets);
    let references: Vec<SecretPlace> = script
        .secret_places
        .iter()
        .copied()
        .chain(found.references)
        .collect();
    let binds = if references.is_empty() {
        Vec::new()
    } else {
        let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
        let mut binds: Vec<(BindKey, Naming)> = references
            .into_iter()
            .filter_map(|place| Some((BindKey::at(text, &tokens, place.at)?, place.naming)))
            .collect();
        binds.dedup();
        binds
    };
    let masked = secrets
        .masked_spans()
        .into_iter()
        .map(
            |span| match (map.get(span.start as usize), map.get(span.end as usize)) {
                (Some(start), Some(end)) => Some(lexer::token::Span {
                    start: literal.start + start,
                    end: literal.start + end,
                }),
                (Some(_), None) | (None, Some(_)) | (None, None) => None,
            },
        )
        .collect();
    (masked, binds)
}

/// The secrets of `sql`, parsed to `script` and read under `dialect`
/// (Snowflake where none is given), that its text gives evidence of, where
/// no statement's plan is read ([`text_secrets`]). `sql` is text as the
/// caller wrote it, which no render read from an environment.
pub(crate) fn parsed_secrets(
    script: &ast::AstScript,
    sql: &str,
    dialect: Option<&dyn dialect::Dialect>,
) -> std::rc::Rc<facts::secrets::Secrets> {
    let snowflake = dialect::snowflake();
    let dialect = dialect.unwrap_or_else(|| snowflake.as_ref());
    std::rc::Rc::new(text_secrets(
        Some(script),
        sql,
        dialect,
        None,
        &template::WithheldTexts::default(),
    ))
}

/// The secrets the plans of `script`'s statements find, `script` the parse
/// of SQL text `text` read under `dialect` on its own
/// ([`statement_secrets`]): each statement lowered with no relation an
/// earlier statement made, no name declared around it and no catalog,
/// under the dialect's own session.
pub fn standalone_plan_secrets(
    script: &ast::AstScript,
    text: &str,
    dialect: &dyn dialect::Dialect,
) -> facts::secrets::Found {
    let text = script.text(text);
    let functions =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    let session = ir::SessionContext::default();
    let around = ir::lower::AroundStatement::under(dialect.syntax_meaning());
    let names = facts::secrets::ColumnNames::default();
    let mut secrets = facts::secrets::Found::default();
    for stmt in flat_stmts_for_rules(script) {
        let Ok((plan, _, bindings, _, policy)) = ir::lower::lower_query_with_declared_names(
            stmt,
            text,
            ir::StrictMode::Permissive,
            functions,
            &session,
            None,
            None,
            around,
        ) else {
            continue;
        };
        let held = policy
            .as_ref()
            .map(|policy| policy.held_plans())
            .unwrap_or_default();
        let plans: Vec<&ir::RelPlan> = std::iter::once(&plan).chain(held).collect();
        let bodies = policy
            .as_ref()
            .map(|policy| policy.bodies())
            .unwrap_or_default();
        secrets.extend(statement_secrets(
            stmt,
            &plans,
            &bodies,
            &bindings,
            &session,
            around,
            facts::secrets::Reading {
                source: text,
                dialect,
                functions,
                names: &names,
                places: facts::secrets::Places {
                    relations: around.relations,
                    catalog: None,
                    session: &session,
                    stated: &session,
                    declared: &[],
                },
            },
        ));
    }
    secrets
}

/// The secrets of `stmt`, lowered to `plans` and the policy `bodies` with
/// `bindings`, and of the values it holds outside any query
/// ([`facts::secrets::plan_secrets`], [`facts::secrets::script_secrets`]).
pub(crate) fn statement_secrets(
    stmt: &ast::AstStmt,
    plans: &[&ir::RelPlan],
    bodies: &[&ir::ScalarExpr],
    bindings: &ir::column::BindingTable,
    session: &ir::SessionContext,
    around: ir::lower::AroundStatement<'_>,
    reading: facts::secrets::Reading<'_>,
) -> facts::secrets::Found {
    let mut found = facts::secrets::plan_secrets(plans, bodies, bindings, reading);
    found.extend(facts::secrets::script_secrets(
        stmt, session, around, reading,
    ));
    found
}
