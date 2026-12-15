// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Cross-dialect procedure / function parameter parser.
//!
//! Reads the tokens inside the parent statement's `params_span` and
//! produces a [`Vec<AstProcedureParam>`], so consumers can match
//! parameters positionally and by name at call sites. Comments are trivia
//! of the token stream, so one written before, between or after
//! parameters is no part of any.
//!
//! # Per-dialect grammar
//!
//! | Dialect      | Shape                                                          |
//! |--------------|----------------------------------------------------------------|
//! | T-SQL        | `@name TYPE [= default] [OUTPUT\|OUT\|READONLY]`                |
//! | PostgreSQL   | `[mode] [name] TYPE [DEFAULT expr]` or `name mode TYPE …`,      |
//! |              | mode `IN\|OUT\|INOUT\|VARIADIC`                                  |
//! | Snowflake    | `name [IN\|INPUT\|OUT\|OUTPUT] TYPE [DEFAULT expr]`              |
//! | MySQL        | `[IN\|OUT\|INOUT] name TYPE`                                    |
//! | BigQuery     | `[name] TYPE`                                                   |
//! | Databricks   | `name TYPE`                                                     |
//!
//! # Permissiveness
//!
//! Unknown / unparseable parameter shapes degrade to `mode = In` and
//! parsing continues, mirroring the principal-source classifier
//! pattern. Mode-keyword detection is the only text-→-typed step;
//! downstream consumers read [`ProcedureParamMode`] not the source.

use crate::ast::{AstProcedureParam, ProcedureParamMode};
use crate::dialect::ProcedureParamGrammar;
use crate::lexer::{Operator, Punctuation, Span, Token, TokenKind};

/// Dispatcher entry point.
///
/// `params_span` is the parent struct's `params_span` (covers the
/// outer parentheses inclusive) and `tokens` the tokens of `source`.
/// Per-grammar helpers below operate on the words of each parameter.
/// `grammar` is the dialect's declared parameter grammar shape
/// ([`crate::dialect::Dialect::procedure_param_grammar`]).
pub fn parse_procedure_params(
    params_span: Span,
    source: &str,
    tokens: &[Token],
    grammar: ProcedureParamGrammar,
    id_gen: &crate::ast::NodeIdGenerator,
) -> Vec<AstProcedureParam> {
    let sections = param_sections(tokens_within(tokens, params_span), source);
    let mut out = Vec::with_capacity(sections.len());
    for sec in sections {
        let param = match grammar {
            ProcedureParamGrammar::AtPrefixedTrailingMode => parse_tsql_param(&sec, source, id_gen),
            ProcedureParamGrammar::LeadingModeOptionalName => parse_pg_param(&sec, source, id_gen),
            ProcedureParamGrammar::LeadingModeRequiredName => {
                parse_mysql_param(&sec, source, id_gen)
            }
            ProcedureParamGrammar::OptionalNameThenType => parse_bq_param(&sec, source, id_gen),
            ProcedureParamGrammar::NameThenType => parse_snowflake_param(&sec, source, id_gen),
        };
        if let Some(p) = param {
            out.push(p);
        }
    }
    out
}

/// The argument list a statement that names a routine writes after its
/// name (`GRANT … ON FUNCTION`, `DROP`, `ALTER`), which tells overloads apart.
pub(crate) struct RoutineSignature {
    /// The index past its `)`.
    pub(crate) past: usize,
    /// Its `(`.
    pub(crate) lparen_span: Span,
    /// Its `)`.
    pub(crate) rparen_span: Span,
    /// Its span, parentheses included.
    pub(crate) span: Span,
    /// Its arguments. Every dialect that lists them writes `[mode] [name]
    /// type`, the shape of a PostgreSQL parameter; a list of types alone is
    /// that shape with neither. `Err` where an argument is not written so,
    /// its type read by the dialect's type grammar: the text inside the
    /// parentheses, unread.
    pub(crate) params: Result<Vec<AstProcedureParam>, crate::ast::UnreadText>,
}

impl crate::parser::core::Parser<'_> {
    /// The signature whose `(` is at `open`; nothing is consumed. `None`
    /// where no `(` is there, or its statement ends before a `)` closes it.
    pub(crate) fn routine_signature_at(&mut self, open: usize) -> Option<RoutineSignature> {
        let past = self.parens_end(open)?;
        let close = past - 1;
        let (lparen_span, rparen_span) = (self.tokens[open].span, self.tokens[close].span);
        let span = Span {
            start: lparen_span.start,
            end: rparen_span.end,
        };
        let params = match self.signature_arguments_read(open + 1, close) {
            true => Ok(parse_procedure_params(
                span,
                self.source,
                self.tokens,
                ProcedureParamGrammar::LeadingModeOptionalName,
                &self.id_gen,
            )),
            false => Err(crate::ast::UnreadText {
                span: Span {
                    start: self.tokens[open + 1].span.start,
                    end: self.tokens[close - 1].span.end,
                },
            }),
        };
        Some(RoutineSignature {
            past,
            lparen_span,
            rparen_span,
            span,
            params,
        })
    }

    /// Whether the tokens from `at` to the `)` at `close` are arguments
    /// `[mode] [name] type`, separated by commas, each type as the
    /// dialect's type grammar reads one ([`Self::data_type_end`]), or
    /// PostgreSQL's `column%TYPE`; none is a list of none. An aggregate's
    /// signature is `*`, or lists the arguments it orders by after `ORDER
    /// BY`, first or after its direct ones.
    fn signature_arguments_read(&mut self, mut at: usize, close: usize) -> bool {
        if at == close {
            return true;
        }
        let every_row = self
            .tokens
            .get(at)
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Star)));
        if every_row && at + 1 == close {
            return true;
        }
        let type_end = |p: &mut Self, k: usize| {
            p.data_type_end(k)
                .map(|end| p.words_end(end, &["%", "TYPE"]).unwrap_or(end))
                .filter(|&end| {
                    end == close || p.comma_at(end) || p.words_end(end, &["ORDER", "BY"]).is_some()
                })
        };
        let mut ordered = false;
        if let Some(k) = self.words_end(at, &["ORDER", "BY"]) {
            at = k;
            ordered = true;
        }
        loop {
            let after_mode = self.any_words_end(at, PG_MODES).filter(|&k| k < close);
            let mut end = None;
            for k in after_mode.into_iter().chain(std::iter::once(at)) {
                if let Some(typed) = type_end(self, k) {
                    end = Some(typed);
                    break;
                }
                let named = self
                    .tokens
                    .get(k)
                    .is_some_and(|name| self.can_be_identifier_token(name));
                if let Some(typed) = named.then(|| type_end(self, k + 1)).flatten() {
                    end = Some(typed);
                    break;
                }
                // `name mode type`, where no mode is written first.
                let moded = (named && after_mode.is_none())
                    .then(|| self.any_words_end(k + 1, PG_MODES))
                    .flatten()
                    .filter(|&m| m < close);
                if let Some(typed) = moded.and_then(|m| type_end(self, m)) {
                    end = Some(typed);
                    break;
                }
            }
            let Some(end) = end else {
                return false;
            };
            if end == close {
                return true;
            }
            if self.comma_at(end) {
                at = end + 1;
                continue;
            }
            match self.words_end(end, &["ORDER", "BY"]).filter(|_| !ordered) {
                Some(k) => {
                    at = k;
                    ordered = true;
                }
                None => return false,
            }
        }
    }

    /// The signature at the current token ([`Self::routine_signature_at`]),
    /// consumed; an error where none is written whole there.
    pub(crate) fn parse_routine_signature(
        &mut self,
    ) -> crate::error::ParseResult<RoutineSignature> {
        self.skip_trivia();
        let signature = self.routine_signature_at(self.idx).ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidStatement {
                    message: "Expected a routine's argument list in parentheses".to_string(),
                },
            )
        })?;
        self.idx = signature.past;
        Ok(signature)
    }

    /// The signature an `ALTER FUNCTION` or `ALTER PROCEDURE` writes after
    /// the routine's name, where a `(` is there, consumed
    /// ([`Self::parse_routine_signature`]); arguments that do not read are
    /// kept in `extras`, unread.
    pub(crate) fn parse_altered_routine_signature(
        &mut self,
        extras: &mut Vec<crate::ast::types::AstUnknownClause>,
    ) -> crate::error::ParseResult<(Option<Span>, Option<Vec<AstProcedureParam>>)> {
        let open = self
            .peek_non_trivia()
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        if !open {
            return Ok((None, None));
        }
        let signature = self.parse_routine_signature()?;
        let params = match signature.params {
            Ok(params) => Some(params),
            Err(text) => {
                extras.push(crate::ast::types::AstUnknownClause {
                    node_id: self.id_gen.next(),
                    introducer: None,
                    text,
                    kind: crate::ast::types::UnknownKind::Clause,
                });
                None
            }
        };
        Ok((Some(signature.span), params))
    }

    /// The parameters written at `params_span` ([`parse_procedure_params`]),
    /// each initializer read as the expression it is where it is one. The
    /// initializer of a parameter whose name says secret is a value given
    /// it ([`Self::record_written_literal`]).
    pub(crate) fn read_procedure_params(&mut self, params_span: Span) -> Vec<AstProcedureParam> {
        let mut params = parse_procedure_params(
            params_span,
            self.source,
            self.tokens,
            self.dialect.procedure_param_grammar(),
            &self.id_gen,
        );
        for param in &mut params {
            if let Some(span) = param.default_span {
                param.default_expr = self.expr_written_at(span).map(Box::new);
                if let (Some(name), Some(value)) = (param.name_span, param.default_expr.as_deref())
                {
                    self.record_written_literal(name, value);
                }
            }
        }
        params
    }
}

/// PostgreSQL's argument modes, the two-word `IN OUT` (gram.y's
/// `arg_class`: `IN_P OUT_P`, INOUT) before `IN`.
const PG_MODES: &[&[&str]] = &[&["IN", "OUT"], &["IN"], &["OUT"], &["INOUT"], &["VARIADIC"]];

/// One parameter declaration: its span, from its first token to its
/// last, and its words.
#[derive(Debug, Clone)]
struct ParamSection {
    span: Span,
    /// Each word's text and span. A word is a run of tokens written
    /// against each other, with whatever its parentheses or brackets
    /// enclose (`DECIMAL(10, 2)`); `=` and `:=` are words of their own.
    words: Vec<(String, Span)>,
}

/// The tokens that start inside `span`.
fn tokens_within(tokens: &[Token], span: Span) -> &[Token] {
    let from = tokens.partition_point(|t| t.span.start < span.start);
    let to = tokens.partition_point(|t| t.span.start < span.end);
    tokens.get(from..to).unwrap_or(&[])
}

/// Whether `token` opens a parenthesis or a bracket.
fn opens(token: &Token) -> bool {
    matches!(
        token.kind,
        TokenKind::Punctuation(Punctuation::LParen | Punctuation::LBracket)
    )
}

/// Whether `token` closes a parenthesis or a bracket.
fn closes(token: &Token) -> bool {
    matches!(
        token.kind,
        TokenKind::Punctuation(Punctuation::RParen | Punctuation::RBracket)
    )
}

/// The parameters of `list`, split at its top-level commas; the
/// parentheses that enclose the whole list are no part of any.
fn param_sections(list: &[Token], source: &str) -> Vec<ParamSection> {
    let list = enclosed(list).unwrap_or(list);
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, token) in list.iter().enumerate() {
        if opens(token) {
            depth += 1;
        } else if closes(token) {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && matches!(token.kind, TokenKind::Punctuation(Punctuation::Comma)) {
            out.extend(param_section(&list[start..i], source));
            start = i + 1;
        }
    }
    out.extend(param_section(&list[start..], source));
    out
}

/// The tokens between the parentheses of `list`, where its first token
/// opens the parenthesis its last token closes.
fn enclosed(list: &[Token]) -> Option<&[Token]> {
    let [first, inner @ .., last] = list else {
        return None;
    };
    let wraps = matches!(first.kind, TokenKind::Punctuation(Punctuation::LParen))
        && matches!(last.kind, TokenKind::Punctuation(Punctuation::RParen));
    if !wraps {
        return None;
    }
    // The first parenthesis closes before the last token where the nesting
    // inside falls below zero.
    let mut depth = 0usize;
    for token in inner {
        if opens(token) {
            depth += 1;
        } else if closes(token) {
            depth = depth.checked_sub(1)?;
        }
    }
    Some(inner)
}

/// The section the tokens of one parameter make; `None` for no tokens.
fn param_section(tokens: &[Token], source: &str) -> Option<ParamSection> {
    let (first, last) = (tokens.first()?, tokens.last()?);
    let mut spans: Vec<Span> = Vec::new();
    let mut depth = 0usize;
    let mut after_assignment = false;
    for token in tokens {
        let assignment = depth == 0
            && matches!(
                token.kind,
                TokenKind::Operator(Operator::Eq | Operator::ColonEq)
            );
        match spans.last_mut() {
            Some(word)
                if !assignment
                    && !after_assignment
                    && (depth > 0 || word.end == token.span.start) =>
            {
                word.end = token.span.end;
            }
            Some(_) | None => spans.push(token.span),
        }
        if opens(token) {
            depth += 1;
        } else if closes(token) {
            depth = depth.saturating_sub(1);
        }
        after_assignment = assignment;
    }
    let words = spans
        .into_iter()
        .filter_map(|span| {
            let text = source.get(span.start as usize..span.end as usize)?;
            Some((text.to_string(), span))
        })
        .collect();
    Some(ParamSection {
        span: Span {
            start: first.span.start,
            end: last.span.end,
        },
        words,
    })
}

/// Whether `lex` starts a parameter's initializer.
fn starts_initializer(lex: &str) -> bool {
    lex.eq_ignore_ascii_case("DEFAULT") || lex == "=" || lex == ":="
}

/// The words of `toks` before an initializer.
fn before_initializer(toks: &[(String, Span)]) -> &[(String, Span)] {
    let end = toks
        .iter()
        .position(|(lex, _)| starts_initializer(lex))
        .unwrap_or(toks.len());
    &toks[..end]
}

/// The span from the first of `words` to the last: a type of several
/// words whole.
fn words_span(words: &[(String, Span)]) -> Option<Span> {
    Some(Span {
        start: words.first()?.1.start,
        end: words.last()?.1.end,
    })
}

/// The text of a parameter's initializer, written after `DEFAULT`, `=` or
/// `:=` to the section's end, a trailing T-SQL mode (`OUTPUT`, `OUT`,
/// `READONLY`) left out.
fn default_span(toks: &[(String, Span)], sec: &ParamSection) -> Option<Span> {
    let at =
        toks.iter().skip(1).position(|(lex, _)| {
            lex.eq_ignore_ascii_case("DEFAULT") || lex == "=" || lex == ":="
        })? + 1;
    let first = toks.get(at + 1)?;
    let mut last = toks.len().checked_sub(1)?;
    while last > at + 1
        && ["OUTPUT", "OUT", "READONLY"]
            .iter()
            .any(|mode| toks[last].0.eq_ignore_ascii_case(mode))
    {
        last -= 1;
    }
    let end = if last + 1 == toks.len() {
        sec.span.end
    } else {
        toks.get(last)?.1.end
    };
    Some(Span {
        start: first.1.start,
        end,
    })
}

/// T-SQL: `@name TYPE [= default] [OUTPUT | OUT | READONLY]`
fn parse_tsql_param(
    sec: &ParamSection,
    _source: &str,
    id_gen: &crate::ast::NodeIdGenerator,
) -> Option<AstProcedureParam> {
    let toks = sec.words.as_slice();
    if toks.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    let name = if toks[idx].0.starts_with('@') {
        let n = toks[idx].clone();
        idx += 1;
        Some(n)
    } else {
        return None;
    };
    // `@parameter AS type`.
    if toks
        .get(idx)
        .is_some_and(|t| t.0.eq_ignore_ascii_case("AS"))
    {
        idx += 1;
    }
    let typ = toks.get(idx).cloned();
    if typ.is_some() {
        idx += 1;
    }
    // Optional default after `=`.
    let default_after_eq = toks.get(idx).map(|t| t.0.as_str() == "=").unwrap_or(false);
    let _ = default_after_eq;
    // Mode keyword: scan remaining tokens for OUTPUT / OUT.
    let mut mode = ProcedureParamMode::In;
    let mut mode_span = None;
    for (lex, span) in &toks[idx..] {
        let up = lex.to_ascii_uppercase();
        if up == "OUTPUT" || up == "OUT" {
            mode = ProcedureParamMode::Out;
            mode_span = Some(*span);
            break;
        }
    }
    Some(AstProcedureParam {
        node_id: id_gen.next(),
        span: sec.span,
        name_span: name.map(|n| n.1),
        type_span: typ.map(|t| t.1),
        mode,
        mode_span,
        default_expr: None,
        default_span: default_span(toks, sec),
    })
}

/// PostgreSQL: `[IN|OUT|INOUT|VARIADIC] [name] TYPE [DEFAULT expr]`
/// — param name optional (unnamed OUT permitted).
fn parse_pg_param(
    sec: &ParamSection,
    _source: &str,
    id_gen: &crate::ast::NodeIdGenerator,
) -> Option<AstProcedureParam> {
    let toks = sec.words.as_slice();
    if toks.is_empty() {
        return None;
    }
    let leading = pg_mode_words(toks);
    let idx = leading.map_or(0, |(_, words)| words);
    // After the mode keyword: either `name type` or `type` (unnamed OUT),
    // the type of as many words as are written before an initializer. A
    // first word that starts a type is the name only where a second does.
    let remaining = &toks[idx..];
    if remaining.is_empty() {
        return None;
    }
    let words = before_initializer(remaining);
    // `name mode type`: PostgreSQL 16 reads `(x OUT int)` as an OUT
    // parameter x; Redshift: "Name and mode are optional and their position
    // can be switched".
    let trailing = match leading {
        None => words
            .get(1..)
            .and_then(pg_mode_words)
            .filter(|(_, moded)| words.len() > 1 + moded),
        Some(_) => None,
    };
    let mode = leading
        .or(trailing)
        .map_or(ProcedureParamMode::In, |(mode, _)| mode);
    let mode_span = match (leading, trailing) {
        (Some((_, moded)), _) => words_span(&toks[..moded]),
        (None, Some((_, moded))) => words_span(&words[1..1 + moded]),
        (None, None) => None,
    };
    let (name_span, type_span) = match trailing {
        Some((_, moded)) => (Some(words[0].1), words_span(&words[1 + moded..])),
        None => {
            let named = words.len() >= 2
                && (!is_pg_builtin_type(&words[0].0) || is_pg_builtin_type(&words[1].0));
            match named {
                true => (Some(words[0].1), words_span(&words[1..])),
                false => (None, words_span(words)),
            }
        }
    };
    Some(AstProcedureParam {
        node_id: id_gen.next(),
        span: sec.span,
        name_span,
        type_span,
        mode,
        mode_span,
        default_expr: None,
        default_span: default_span(toks, sec),
    })
}

/// The mode `words` begin with, where they begin with one, and how many
/// words it is: PostgreSQL's `IN OUT` is INOUT, as PostgreSQL 16 reads
/// `(x IN OUT int)` and `(IN OUT x int)`.
fn pg_mode_words(words: &[(String, Span)]) -> Option<(ProcedureParamMode, usize)> {
    let first = pg_mode(&words.first()?.0)?;
    let then_out = words
        .get(1)
        .is_some_and(|(second, _)| second.eq_ignore_ascii_case("OUT"));
    match (first, then_out) {
        (ProcedureParamMode::In, true) => Some((ProcedureParamMode::InOut, 2)),
        (
            ProcedureParamMode::In
            | ProcedureParamMode::Out
            | ProcedureParamMode::InOut
            | ProcedureParamMode::Variadic,
            _,
        ) => Some((first, 1)),
    }
}

/// The mode the PostgreSQL word `lex` writes, where it writes one.
fn pg_mode(lex: &str) -> Option<ProcedureParamMode> {
    match lex.to_ascii_uppercase().as_str() {
        "IN" => Some(ProcedureParamMode::In),
        "OUT" => Some(ProcedureParamMode::Out),
        "INOUT" => Some(ProcedureParamMode::InOut),
        "VARIADIC" => Some(ProcedureParamMode::Variadic),
        _ => None,
    }
}

/// Whether `lex`, a length or array suffix left out, is a word a PostgreSQL
/// type starts with that a parameter is not named.
fn is_pg_builtin_type(lex: &str) -> bool {
    let word = lex.find(['(', '[']).map_or(lex, |at| &lex[..at]);
    let up = word.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "INTEGER"
            | "INT"
            | "INT4"
            | "BIGINT"
            | "INT8"
            | "SMALLINT"
            | "INT2"
            | "TEXT"
            | "VARCHAR"
            | "CHAR"
            | "CHARACTER"
            | "BIT"
            | "BOOLEAN"
            | "BOOL"
            | "REAL"
            | "DOUBLE"
            | "NUMERIC"
            | "DECIMAL"
            | "DATE"
            | "TIME"
            | "INTERVAL"
            | "TIMESTAMP"
            | "TIMESTAMPTZ"
            | "JSON"
            | "JSONB"
            | "UUID"
            | "BYTEA"
            | "SERIAL"
    )
}

/// Snowflake: `name [IN | INPUT | OUT | OUTPUT] TYPE [DEFAULT expr]`; "IN
/// and INPUT are synonymous".
fn parse_snowflake_param(
    sec: &ParamSection,
    _source: &str,
    id_gen: &crate::ast::NodeIdGenerator,
) -> Option<AstProcedureParam> {
    let toks = sec.words.as_slice();
    if toks.is_empty() {
        return None;
    }
    let name_span = Some(toks[0].1);
    let words = before_initializer(&toks[1..]);
    let mode = match words {
        [(word, _), _, ..] => match word.to_ascii_uppercase().as_str() {
            "IN" | "INPUT" => Some(ProcedureParamMode::In),
            "OUT" | "OUTPUT" => Some(ProcedureParamMode::Out),
            _ => None,
        },
        [] | [_] => None,
    };
    let type_span = words_span(&words[usize::from(mode.is_some())..]);
    let mode_span = mode.and(words.first()).map(|(_, span)| *span);
    Some(AstProcedureParam {
        node_id: id_gen.next(),
        span: sec.span,
        name_span,
        type_span,
        mode: mode.unwrap_or(ProcedureParamMode::In),
        mode_span,
        default_expr: None,
        default_span: default_span(toks, sec),
    })
}

/// MySQL: `[IN|OUT|INOUT] name TYPE`.
fn parse_mysql_param(
    sec: &ParamSection,
    _source: &str,
    id_gen: &crate::ast::NodeIdGenerator,
) -> Option<AstProcedureParam> {
    let toks = sec.words.as_slice();
    if toks.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    let mut mode = ProcedureParamMode::In;
    if let Some(first) = toks.get(idx) {
        match first.0.to_ascii_uppercase().as_str() {
            "IN" => {
                idx += 1;
            }
            "OUT" => {
                mode = ProcedureParamMode::Out;
                idx += 1;
            }
            "INOUT" => {
                mode = ProcedureParamMode::InOut;
                idx += 1;
            }
            _ => {}
        }
    }
    let remaining = &toks[idx..];
    if remaining.is_empty() {
        return None;
    }
    let mode_span = toks.get(..idx).and_then(words_span);
    Some(AstProcedureParam {
        node_id: id_gen.next(),
        span: sec.span,
        name_span: Some(remaining[0].1),
        type_span: remaining.get(1).map(|t| t.1),
        mode,
        mode_span,
        default_expr: None,
        default_span: default_span(toks, sec),
    })
}

/// BigQuery: `[IN|OUT|INOUT] [name] TYPE`, a mode written only before a
/// name.
fn parse_bq_param(
    sec: &ParamSection,
    _source: &str,
    id_gen: &crate::ast::NodeIdGenerator,
) -> Option<AstProcedureParam> {
    let toks = sec.words.as_slice();
    if toks.is_empty() {
        return None;
    }
    // `[IN | OUT | INOUT] name type`: neither word is reserved, so a
    // leading one is a mode only where a name and a type follow it. A
    // parameter named `out` of a type of several words (`STRUCT<a INT64>`,
    // `ANY TYPE`) has no name after it.
    let mode = match before_initializer(toks) {
        [(word, _), (name, _), (first, _), rest @ ..]
            if bq_plain_name(name)
                && first.starts_with(|c: char| c.is_ascii_alphabetic())
                && !bq_any_type(name, first, rest) =>
        {
            match word.to_ascii_uppercase().as_str() {
                "IN" => Some(ProcedureParamMode::In),
                "OUT" => Some(ProcedureParamMode::Out),
                "INOUT" => Some(ProcedureParamMode::InOut),
                _ => None,
            }
        }
        [] | [_] | [_, _] | [_, _, _, ..] => None,
    };
    let mode_span = mode.and(toks.first()).map(|(_, span)| *span);
    let toks = &toks[usize::from(mode.is_some())..];
    let (name_span, type_span) = if toks.len() >= 2 {
        (Some(toks[0].1), Some(toks[1].1))
    } else {
        (None, Some(toks[0].1))
    };
    Some(AstProcedureParam {
        node_id: id_gen.next(),
        span: sec.span,
        name_span,
        type_span,
        mode: mode.unwrap_or(ProcedureParamMode::In),
        mode_span,
        default_expr: None,
        default_span: default_span(toks, sec),
    })
}

/// Whether `word` is a BigQuery name written plain or quoted in backticks:
/// a parameter's name, not the start of a type.
fn bq_plain_name(word: &str) -> bool {
    let quoted = word.len() >= 2 && word.starts_with('`') && word.ends_with('`');
    let plain = word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    quoted || plain
}

/// Whether `name`, `first` and `rest` are the type `ANY TYPE` alone.
fn bq_any_type(name: &str, first: &str, rest: &[(String, Span)]) -> bool {
    rest.is_empty() && name.eq_ignore_ascii_case("ANY") && first.eq_ignore_ascii_case("TYPE")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idg() -> crate::ast::NodeIdGenerator {
        crate::ast::NodeIdGenerator::new()
    }

    fn lex(src: &str, dialect: &dyn crate::dialect::Dialect) -> Vec<Token> {
        crate::lexer::tokenize_with_dialect(src, dialect).tokens
    }

    #[test]
    fn empty_params_returns_empty() {
        let src = "()";
        let span = Span { start: 0, end: 2 };
        let v = parse_procedure_params(
            span,
            src,
            &lex(src, &crate::dialect::SnowflakeDialect),
            ProcedureParamGrammar::NameThenType,
            &idg(),
        );
        assert!(v.is_empty());
    }

    #[test]
    fn tsql_output_param_detected() {
        let src = "(@input NVARCHAR(100), @result INT OUTPUT)";
        let span = Span {
            start: 0,
            end: src.len() as u32,
        };
        let v = parse_procedure_params(
            span,
            src,
            &lex(src, &crate::dialect::MsSqlDialect),
            ProcedureParamGrammar::AtPrefixedTrailingMode,
            &idg(),
        );
        assert_eq!(v.len(), 2);
        assert!(matches!(v[0].mode, ProcedureParamMode::In));
        assert!(matches!(v[1].mode, ProcedureParamMode::Out));
    }

    #[test]
    fn pg_inout_param_detected() {
        let src = "(IN x INTEGER, INOUT y INTEGER, OUT z INTEGER)";
        let span = Span {
            start: 0,
            end: src.len() as u32,
        };
        let v = parse_procedure_params(
            span,
            src,
            &lex(src, &crate::dialect::PostgresDialect),
            ProcedureParamGrammar::LeadingModeOptionalName,
            &idg(),
        );
        assert_eq!(v.len(), 3);
        assert!(matches!(v[0].mode, ProcedureParamMode::In));
        assert!(matches!(v[1].mode, ProcedureParamMode::InOut));
        assert!(matches!(v[2].mode, ProcedureParamMode::Out));
    }

    #[test]
    fn snowflake_named_typed_params() {
        let src = "(input STRING, n NUMBER)";
        let span = Span {
            start: 0,
            end: src.len() as u32,
        };
        let v = parse_procedure_params(
            span,
            src,
            &lex(src, &crate::dialect::SnowflakeDialect),
            ProcedureParamGrammar::NameThenType,
            &idg(),
        );
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|p| matches!(p.mode, ProcedureParamMode::In)));
        assert!(v[0].name_span.is_some());
        assert!(v[0].type_span.is_some());
    }
}
