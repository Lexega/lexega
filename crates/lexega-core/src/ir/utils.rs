// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Small cross-cutting utilities used by IR construction and analysis.

use crate::lexer::Span;

/// The parts of a relation's name as written, `None` for an omitted part
/// (`db..name`): a quoted path is read as its parts where the dialect reads
/// it so (BigQuery's `` `p.d.t` `` is `` `p` ``, `` `d` ``, `` `t` ``). The
/// one place a relation's written parts are read; every relation built from
/// SQL text takes its parts from here.
pub(crate) fn relation_written_parts(written: Vec<Option<String>>) -> Vec<Option<String>> {
    let present: Vec<&str> = written.iter().flatten().map(String::as_str).collect();
    let pieces = crate::dialect::relation_written_parts(&present);
    if pieces.len() == present.len() {
        return written;
    }
    pieces.into_iter().map(Some).collect()
}

/// The span of each part of the dotted name `raw`, which starts at `start`
/// of the source: a dot inside quotes (`"…"`, `` `…` ``, `[…]`) separates
/// nothing. Each part is as written, untrimmed; an empty last part (a
/// trailing dot) is dropped. The one reading of where a dotted name splits.
pub fn dotted_name_segments(raw: &str, start: u32) -> Vec<Span> {
    let mut out = Vec::new();
    let mut from = 0usize;
    let mut close: Option<char> = None;
    let mut chars = raw.char_indices().peekable();
    let span = |from: usize, to: usize| Span {
        start: start + from as u32,
        end: start + to as u32,
    };
    while let Some((at, ch)) = chars.next() {
        match close {
            // `]]` inside brackets is a `]` of the name.
            Some(']') if ch == ']' && chars.peek().is_some_and(|&(_, next)| next == ']') => {
                chars.next();
            }
            Some(quote) if ch == quote => close = None,
            Some(_) => {}
            None => match ch {
                '"' | '`' => close = Some(ch),
                '[' => close = Some(']'),
                '.' => {
                    out.push(span(from, at));
                    from = at + 1;
                }
                _ => {}
            },
        }
    }
    if from < raw.len() {
        out.push(span(from, raw.len()));
    }
    out
}

/// Slice the source text covered by a span, or `None` if the span is out of range.
pub fn slice_span(source: &str, span: Span) -> Option<&str> {
    source.get(span.start as usize..span.end as usize)
}

/// The name the text `raw`, a name one or more of whose parts is
/// `IDENTIFIER(…)`, writes ([`text_name`]): each such part the text it
/// names, the others as written, joined by `.`. `None` for a name with no
/// such part, and for one a part of which the statement computes when it
/// runs.
#[doc(hidden)]
pub fn identifier_string_name(raw: &str) -> Option<String> {
    match text_name(raw) {
        TextName::Names(name) => Some(name),
        TextName::AtRunTime | TextName::NoCall => None,
    }
}

/// The name parts the name `name`, one or more of whose parts is
/// `IDENTIFIER(…)`, writes, each part's as [`written_part_texts`] gives
/// them; `None` where a part's text is not known at the statement being
/// lowered.
pub(crate) fn identifier_name_parts(
    source: &str,
    name: &crate::ast::AstIdentifierName,
) -> Option<Vec<String>> {
    Some(
        name.parts
            .iter()
            .map(|part| written_part_texts(source, part))
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect(),
    )
}

/// Whether the text `raw` is a name one or more of whose parts is
/// `IDENTIFIER(…)` ([`text_name`]).
pub(crate) fn written_with_identifier(raw: &str) -> bool {
    !matches!(text_name(raw), TextName::NoCall)
}

/// What the text of a name writes, read part by part.
enum TextName {
    /// No part is `IDENTIFIER(…)`.
    NoCall,
    /// The name its parts write: each `IDENTIFIER(…)` part the text it
    /// names ([`identifier_call`]), each other part as written.
    Names(String),
    /// A part `IDENTIFIER(…)` over an argument whose text is not known at
    /// the statement being lowered.
    AtRunTime,
}

/// [`TextName`] of the text `raw`, split into parts at each `.` outside
/// parentheses.
fn text_name(raw: &str) -> TextName {
    use crate::lexer::{Punctuation, TokenKind};
    let raw = raw.trim();
    if !raw.to_ascii_uppercase().contains("IDENTIFIER") {
        return TextName::NoCall;
    }
    let dialect = crate::ir::normalize::dialect_in_force();
    let lexed = crate::ir::normalize::tokenize_in_force(raw, dialect.as_ref());
    let mut parts: Vec<&str> = Vec::new();
    let mut depth = 0usize;
    let mut from: Option<usize> = None;
    let mut to = 0usize;
    for token in &lexed.tokens {
        match token.kind {
            TokenKind::Eof => break,
            TokenKind::Punctuation(Punctuation::Dot) if depth == 0 => {
                match from.take() {
                    Some(start) => parts.push(&raw[start..to]),
                    None => return TextName::NoCall,
                }
                continue;
            }
            TokenKind::Punctuation(Punctuation::LParen) => depth += 1,
            TokenKind::Punctuation(Punctuation::RParen) => depth = depth.saturating_sub(1),
            _ => {}
        }
        from.get_or_insert(token.span.start as usize);
        to = token.span.end as usize;
    }
    match from {
        Some(start) => parts.push(&raw[start..to]),
        None => return TextName::NoCall,
    }
    let mut called = false;
    let mut written = Vec::with_capacity(parts.len());
    for part in parts {
        match identifier_call(part) {
            IdentifierCall::Names(name) => {
                called = true;
                written.push(name);
            }
            IdentifierCall::AtRunTime => return TextName::AtRunTime,
            IdentifierCall::NotOne => written.push(part.to_string()),
        }
    }
    match called {
        true => TextName::Names(written.join(".")),
        false => TextName::NoCall,
    }
}

/// What the text `raw` is, read as `IDENTIFIER(…)`.
enum IdentifierCall {
    /// `IDENTIFIER(…)` over a string, or a variable whose text is known at
    /// the statement being lowered: the name that text writes.
    Names(String),
    /// `IDENTIFIER(…)` over any other argument: the name is computed when
    /// the statement runs.
    AtRunTime,
    /// Not `IDENTIFIER(…)`.
    NotOne,
}

/// [`IdentifierCall`] of the text `raw`.
fn identifier_call(raw: &str) -> IdentifierCall {
    use crate::lexer::{LiteralKind, Punctuation, TokenKind};
    const WORD: &str = "IDENTIFIER";
    let raw = raw.trim();
    if !raw
        .get(..WORD.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(WORD))
    {
        return IdentifierCall::NotOne;
    }
    let dialect = crate::ir::normalize::dialect_in_force();
    let lexed = crate::ir::normalize::tokenize_in_force(raw, dialect.as_ref());
    let [word, open, argument @ .., close, end] = lexed.tokens.as_slice() else {
        return IdentifierCall::NotOne;
    };
    let shaped = word.lexeme(raw).eq_ignore_ascii_case(WORD)
        && matches!(open.kind, TokenKind::Punctuation(Punctuation::LParen))
        && matches!(close.kind, TokenKind::Punctuation(Punctuation::RParen))
        && matches!(end.kind, TokenKind::Eof);
    if !shaped {
        return IdentifierCall::NotOne;
    }
    // The pieces of the argument's text, each a string literal, a session
    // variable `$v` where the dialect has them, a variable or marker `:v`,
    // a bare variable, or `?`: joined by `||`, or written side by side
    // where the dialect joins adjacent strings. A piece whose text is not
    // known, or any other token, leaves the name to the statement's run.
    let mut named = String::new();
    let mut rest = argument;
    let mut joined = true;
    loop {
        let piece = match rest {
            [] if !joined => break,
            [literal, tail @ ..]
                if matches!(literal.kind, TokenKind::Literal(LiteralKind::String)) =>
            {
                rest = tail;
                crate::ir::span_extract::string_literal_value(literal.lexeme(raw))
            }
            [colon, name, tail @ ..]
                if matches!(colon.kind, TokenKind::Punctuation(Punctuation::Colon))
                    && matches!(
                        name.kind,
                        TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                    ) =>
            {
                rest = tail;
                variable_text(false, name.lexeme(raw))
            }
            [variable, tail @ ..] if matches!(variable.kind, TokenKind::Identifier { .. }) => {
                rest = tail;
                let written = variable.lexeme(raw);
                match written
                    .strip_prefix('$')
                    .filter(|_| dialect.dollar_name_is_session_variable())
                {
                    Some(name) if !name.is_empty() && !name.starts_with('$') => {
                        variable_text(true, name)
                    }
                    Some(_) => None,
                    None => variable_text(false, written),
                }
            }
            [_, ..] | [] => return IdentifierCall::AtRunTime,
        };
        let Some(piece) = piece else {
            return IdentifierCall::AtRunTime;
        };
        named.push_str(&piece);
        joined = false;
        match rest {
            [] => break,
            [concat, tail @ ..] if concat.lexeme(raw) == "||" => {
                rest = tail;
                joined = true;
            }
            [_, ..] if dialect.adjacent_string_literals_join() => {}
            [_, ..] => return IdentifierCall::AtRunTime,
        }
    }
    IdentifierCall::Names(named)
}

/// The text the `IDENTIFIER(…)` argument `argument` writes: the string a
/// literal writes, or the text a variable (`$v`, `:v`) is known to hold at
/// the statement being lowered.
fn identifier_argument_text(source: &str, argument: &crate::ast::AstExpr) -> Option<String> {
    use crate::ast::{AstExpr, AstLiteral};
    use crate::ir::dynamic_sql::TextPiece;
    let argument = crate::ir::dynamic_sql::unparenthesized(argument);
    // Strings written side by side, which the dialect joins.
    if let AstExpr::Literal {
        literal: AstLiteral::Adjacent { parts },
        ..
    } = argument
    {
        return crate::ir::span_extract::joined_string_literal_value(parts, source);
    }
    // The text the argument's pieces build: its literals and the texts its
    // variables are known to hold, joined.
    let dialect = crate::ir::normalize::dialect_in_force();
    let mut text = String::new();
    for piece in crate::ir::dynamic_sql::text_pieces(argument, source, dialect.as_ref()) {
        let part = match piece {
            TextPiece::Literal(span) => {
                crate::ir::span_extract::string_literal_value(slice_span(source, span)?)?
            }
            TextPiece::Variable { name, session, .. } => {
                variable_text(session, slice_span(source, name)?)?
            }
            TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. }
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => return None,
        };
        text.push_str(&part);
    }
    Some(text)
}

/// Whether `name` is written `IDENTIFIER(…)` over an argument whose text is
/// not known at the statement being lowered ([`identifier_argument_text`],
/// [`identifier_call`]): the statement computes the name when it runs.
pub(crate) fn names_at_run_time(source: &str, name: &crate::ast::AstObjectRef) -> bool {
    if name.parts.is_some() {
        return false;
    }
    match name.identifier.as_deref() {
        Some(written) => written.parts.iter().any(|part| match part {
            crate::ast::AstWrittenPart::Identifier { .. } => {
                written_part_texts(source, part).is_none()
            }
            crate::ast::AstWrittenPart::Name(_) => false,
        }),
        // An `IDENTIFIER(…)` a reader of its own read whole.
        None => slice_span(source, name.span).is_some_and(written_at_run_time),
    }
}

/// The name parts the written part `part` gives: a word as written; for
/// `IDENTIFIER(…)`, those of the text its argument names
/// ([`identifier_argument_text`]), or, read without its argument, of the
/// text its own text names ([`identifier_string_name`]). `None` for an
/// omitted part, and where the text is not known.
fn written_part_texts(source: &str, part: &crate::ast::AstWrittenPart) -> Option<Vec<String>> {
    let text = match part {
        crate::ast::AstWrittenPart::Name(part) => {
            return slice_span(source, part.as_ref()?.span()).map(|word| vec![word.to_string()])
        }
        // Pieces written side by side (`'c.s.' :p`), which a reader of
        // expressions reads otherwise, are read from the call's text.
        crate::ast::AstWrittenPart::Identifier {
            argument: Some(argument),
            span,
        } => identifier_argument_text(source, argument)
            .or_else(|| identifier_string_name(slice_span(source, *span)?))?,
        crate::ast::AstWrittenPart::Identifier {
            span,
            argument: None,
        } => identifier_string_name(slice_span(source, *span)?)?,
    };
    let parts = crate::ir::lower::split_dotted_name(&text);
    (!parts.iter().any(String::is_empty)).then_some(parts)
}

/// Whether the text `raw` is a name a part of which is `IDENTIFIER(…)`
/// over an argument whose text is not known at the statement being lowered
/// ([`text_name`]): a name the statement computes when it runs.
pub(crate) fn written_at_run_time(raw: &str) -> bool {
    matches!(text_name(raw), TextName::AtRunTime)
}

/// The data source and the path of the files `raw` names, where it is the
/// dialect's ``source.`path` `` (Databricks ``delta.`s3://lake/t` ``,
/// `` `delta`.`s3://lake/t` ``): a word, quoted or not, then a quoted part
/// holding a `/` or a `:`. `None` for any other name.
pub(crate) fn file_path_table(raw: &str) -> Option<(String, String)> {
    use crate::lexer::{IdentifierKind, Punctuation, TokenKind};
    let raw = raw.trim();
    let dialect = crate::ir::normalize::dialect_in_force();
    let lexed = crate::ir::normalize::tokenize_in_force(raw, dialect.as_ref());
    let [format, dot, path, end] = lexed.tokens.as_slice() else {
        return None;
    };
    let shaped = matches!(dot.kind, TokenKind::Punctuation(Punctuation::Dot))
        && matches!(end.kind, TokenKind::Eof)
        && matches!(
            path.kind,
            TokenKind::Identifier {
                kind: IdentifierKind::Quoted,
                ..
            }
        )
        && matches!(
            format.kind,
            TokenKind::Identifier { .. } | TokenKind::Keyword(_)
        )
        && dialect.reads_files_at_data_source_paths();
    if !shaped {
        return None;
    }
    let format = crate::catalog::provider::strip_quoting(format.lexeme(raw)).0;
    let path = crate::catalog::provider::strip_quoting(path.lexeme(raw)).0;
    path.contains(['/', ':'])
        .then(|| (format.to_string(), path.to_string()))
}

/// The text the variable written `written` is known to hold at the
/// statement being lowered, `session` for `$v`.
fn variable_text(session: bool, written: &str) -> Option<String> {
    crate::ir::statement_values::value_in_force(
        session,
        &crate::ir::dynamic_sql::variable_key(written),
    )
}

/// The text of the one name `raw` writes before an argument list that ends
/// it (`s1."MyFn"` of `s1."MyFn"(INT)`, `IDENTIFIER('f')` of
/// `IDENTIFIER('f')(INT)`); `None` where `raw` is not one name followed by
/// one argument list.
pub(crate) fn name_before_argument_list(raw: &str) -> Option<&str> {
    use crate::lexer::{Punctuation, TokenKind};
    let dialect = crate::ir::normalize::dialect_in_force();
    let lexed = crate::ir::normalize::tokenize_in_force(raw, dialect.as_ref());
    let [written @ .., close, end] = lexed.tokens.as_slice() else {
        return None;
    };
    if !matches!(close.kind, TokenKind::Punctuation(Punctuation::RParen))
        || !matches!(end.kind, TokenKind::Eof)
    {
        return None;
    }
    // The `(` the last `)` closes, and no list of names before it.
    let mut depth = 1usize;
    let mut open = None;
    for (at, token) in written.iter().enumerate().rev() {
        match token.kind {
            TokenKind::Punctuation(Punctuation::RParen) => depth += 1,
            TokenKind::Punctuation(Punctuation::LParen) => {
                depth -= 1;
                if depth == 0 {
                    open = Some(at);
                    break;
                }
            }
            _ => {}
        }
    }
    let open = open.filter(|&at| at > 0)?;
    let mut depth = 0usize;
    for token in &written[..open] {
        match token.kind {
            TokenKind::Punctuation(Punctuation::LParen) => depth += 1,
            TokenKind::Punctuation(Punctuation::RParen) => depth = depth.checked_sub(1)?,
            TokenKind::Punctuation(Punctuation::Comma) if depth == 0 => return None,
            _ => {}
        }
    }
    raw.get(..written[open].span.start as usize)
        .map(str::trim_end)
}

/// The parts of the routine `name` names, as [`written_name_parts`] gives
/// them, or, for a name written with its argument list (`DROP FUNCTION
/// s1."MyFn"(INT)`), those of the name before the list. A name the
/// statement computes when it runs ([`names_at_run_time`]) is its text, as
/// written: the parentheses of `IDENTIFIER(…)` are no argument list.
pub(crate) fn routine_name_parts(
    source: &str,
    name: &crate::ast::AstObjectRef,
) -> Option<(Option<String>, Option<String>, String)> {
    if names_at_run_time(source, name) {
        return Some((
            None,
            None,
            slice_span(source, name.span)?.trim().to_string(),
        ));
    }
    written_name_parts(source, name)
        .or_else(|| text_name_parts(name_before_argument_list(slice_span(source, name.span)?)?))
}

/// The `[[db.]schema.]name` parts the text `written` spells, each as
/// written ([`relation_written_parts`]); `None` for none or more than three.
pub(crate) fn text_name_parts(written: &str) -> Option<(Option<String>, Option<String>, String)> {
    match crate::ir::lower_ddl::relation_parts_written(written).as_slice() {
        [Some(n)] => Some((None, None, n.clone())),
        [s, Some(n)] => Some((None, s.clone(), n.clone())),
        [d, s, Some(n)] => Some((d.clone(), s.clone(), n.clone())),
        _ => None,
    }
}

/// The `[[db.]schema.]name` parts `name` spells, each as written, a part
/// `IDENTIFIER(…)` giving those the text it names writes
/// ([`written_part_texts`]); `None` where the parser did not read it as
/// one to three parts (a list of names, an argument list, `IDENTIFIER(…)` of
/// any other argument, an omitted part).
pub(crate) fn written_name_parts(
    source: &str,
    name: &crate::ast::AstObjectRef,
) -> Option<(Option<String>, Option<String>, String)> {
    let written: Vec<String> = match name.parts.as_ref() {
        Some(parts) => parts
            .iter()
            .map(|part| slice_span(source, part.as_ref()?.span()).map(str::to_string))
            .collect::<Option<_>>()?,
        // Each `IDENTIFIER(…)` part gives the parts its text writes.
        None => match name.identifier.as_deref() {
            Some(written) => written
                .parts
                .iter()
                .map(|part| written_part_texts(source, part))
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect(),
            // An `IDENTIFIER('…')` a reader of its own read whole.
            None => {
                let value = identifier_string_name(slice_span(source, name.span)?)?;
                let parts = crate::ir::lower::split_dotted_name(&value);
                if parts.iter().any(String::is_empty) {
                    return None;
                }
                parts
            }
        },
    };
    let written: Vec<String> = relation_written_parts(written.into_iter().map(Some).collect())
        .into_iter()
        .flatten()
        .collect();
    match written.as_slice() {
        [n] => Some((None, None, (*n).to_string())),
        [s, n] => Some((None, Some((*s).to_string()), (*n).to_string())),
        [d, s, n] => Some((
            Some((*d).to_string()),
            Some((*s).to_string()),
            (*n).to_string(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod dotted_name_tests {
    use super::*;

    fn parts(raw: &str) -> Vec<&str> {
        dotted_name_segments(raw, 0)
            .into_iter()
            .map(|segment| slice_span(raw, segment).unwrap_or(""))
            .collect()
    }

    /// A dot inside any quoting splits nothing; `]]` stays inside brackets.
    #[test]
    fn a_dotted_name_splits_only_at_dots_outside_quotes() {
        assert_eq!(parts("db.sch.t"), ["db", "sch", "t"]);
        assert_eq!(parts(r#""a.b".t"#), [r#""a.b""#, "t"]);
        assert_eq!(parts("`a.b`.t"), ["`a.b`", "t"]);
        assert_eq!(parts("[a.b].t"), ["[a.b]", "t"]);
        assert_eq!(parts("[a]].b].t"), ["[a]].b]", "t"]);
        assert_eq!(parts("db..t"), ["db", "", "t"]);
        assert_eq!(parts("db."), ["db"]);
    }

    /// A relation's parts are read once: a BigQuery path is its parts, a
    /// quoted name holding dots elsewhere is one part, an omitted part
    /// stays omitted.
    #[test]
    fn a_relations_parts_follow_the_dialects_path_rule() {
        let written = |parts: &[Option<&str>]| -> Vec<Option<String>> {
            parts.iter().map(|part| part.map(str::to_string)).collect()
        };
        {
            let _bigquery = crate::ir::normalize::set_normalization_dialect("bigquery");
            assert_eq!(
                relation_written_parts(written(&[Some("`p.d.t`")])),
                written(&[Some("`p`"), Some("`d`"), Some("`t`")])
            );
        }
        let _snowflake = crate::ir::normalize::default_folding();
        assert_eq!(
            relation_written_parts(written(&[Some(r#""p.d.t""#)])),
            written(&[Some(r#""p.d.t""#)])
        );
        assert_eq!(
            relation_written_parts(written(&[Some("db"), None, Some("t")])),
            written(&[Some("db"), None, Some("t")])
        );
    }
}
