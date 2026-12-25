// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! SQL a string literal holds, read in place.
//!
//! A routine's body written as a string (`AS 'BEGIN … END'`) is read from
//! tokens placed over the literal. A token that holds a quote or a backslash
//! is written there escaped (`''it''''s''` for `'it''s'`). The parser's reader
//! is given the source as it reads ([`AsRead`]): each token written as it
//! reads, from where it starts, and spaces over the rest of what writes it.

use super::core::Parser;
use super::unload::tokens_at_source;
use crate::ast::{AsRead, AstScript, EscapedToken};
use crate::dialect::Dialect;
use crate::error::ParseResult;
use crate::lexer::{DecodedString, LiteralKind, Span, Token, TokenKind};

/// How deep string bodies in string bodies are read.
const DEPTH: usize = 4;

/// The bodies written as strings a parse met.
#[derive(Debug, Default)]
pub(crate) struct BodiesMet {
    /// Those its caller gave no text as it reads for: how many bodies written
    /// as strings hold each, the literal, and its text, as long as it.
    wanted: Vec<(usize, Span, String)>,
    /// The tokens written escaped of the others, each with how many bodies
    /// hold it beside its own.
    escaped: Vec<(usize, EscapedToken)>,
}

impl BodiesMet {
    pub(crate) fn append(&mut self, other: &mut Self) {
        self.wanted.append(&mut other.wanted);
        self.escaped.append(&mut other.escaped);
    }
}

/// The tokens of the SQL a string literal holds, and the text they are of.
pub(crate) struct Held<'a> {
    pub(crate) source: &'a str,
    /// A token no text holds as it reads is [`TokenKind::Unknown`].
    pub(crate) tokens: Vec<Token>,
    /// Those written escaped, in source order.
    escaped: Vec<EscapedToken>,
}

impl Held<'_> {
    /// Where the source writes each of `spans`, spans of the text as it reads.
    pub(crate) fn written(&self, spans: Vec<Span>) -> Vec<Span> {
        spans
            .into_iter()
            .map(|span| EscapedToken::written(&self.escaped, span))
            .collect()
    }

    /// `spans`, spans of the source, in the text as it reads.
    pub(crate) fn read(&self, spans: &[Span]) -> Vec<Span> {
        spans
            .iter()
            .map(|&span| EscapedToken::read(&self.escaped, span))
            .collect()
    }
}

/// The script `parse` reads from `source`, given the source as it reads for
/// the bodies of each depth; its spans are of the source as it reads
/// ([`AstScript::text`]). Which tokens a body holds escaped is seen as it is
/// read, so a script with one is read again with the text it needs.
pub(super) fn read_script(
    source: &str,
    parse: impl Fn(&[String]) -> ParseResult<(AstScript, BodiesMet)>,
) -> ParseResult<AstScript> {
    let mut readings: Vec<String> = Vec::new();
    loop {
        let (mut script, met) = parse(&readings)?;
        let first = met.wanted.iter().map(|(depth, ..)| *depth).min();
        let Some(depth) = first.filter(|depth| *depth < DEPTH) else {
            if let Some(text) = readings.pop() {
                let read = AsRead::new(text, met.escaped);
                for span in script
                    .redaction_spans
                    .iter_mut()
                    .chain(script.secret_places.iter_mut().map(|place| &mut place.at))
                {
                    *span = read.read(*span);
                }
                script.as_read = Some(read);
            }
            return Ok(script);
        };
        // What a body holds is read from its own text.
        let mut text = match readings.get(depth).or(readings.last()) {
            Some(read) => read.clone(),
            None => source.to_string(),
        };
        for (_, literal, body) in met.wanted.iter().filter(|(at, ..)| *at == depth) {
            text.replace_range(literal.start as usize..literal.end as usize, body);
        }
        readings.truncate(depth);
        readings.push(text);
    }
}

impl<'a> Parser<'a> {
    /// The tokens of the SQL the string literal at `literal` holds, whose
    /// value is `decoded`; `None` where they cannot be placed over it.
    pub(crate) fn held_in_string(
        &mut self,
        literal: Span,
        decoded: &DecodedString,
    ) -> Option<Held<'a>> {
        let (mut tokens, written) = tokens_at_source(self.source, literal, decoded, self.dialect)?;
        let (text, escaped) = respelled(
            self.source,
            literal,
            decoded,
            &tokens,
            &written,
            self.dialect,
        )?;
        let at = literal.start as usize..literal.end as usize;
        let source = self
            .readings
            .get(self.depth)
            .filter(|read| read.get(at).is_some_and(|held| held == text));
        if source.is_none() {
            self.bodies_met.wanted.push((self.depth, literal, text));
        }
        let mut held = Vec::new();
        for ((token, as_written), escaped) in tokens.iter_mut().zip(written).zip(escaped) {
            if as_written {
                continue;
            }
            match escaped.filter(|_| source.is_some()) {
                Some(escaped) => {
                    token.span = escaped.span();
                    self.bodies_met.escaped.push((self.depth, escaped.clone()));
                    held.push(escaped);
                }
                // A comment no text holds as it reads is still a comment.
                None if matches!(token.kind, TokenKind::LineComment | TokenKind::BlockComment) => {}
                None => token.kind = TokenKind::Unknown,
            }
        }
        Some(Held {
            source: source.map_or(self.source, |read| read),
            tokens,
            escaped: held,
        })
    }
}

/// A character a literal holds, and where the literal's source writes it.
type Character = (char, Span);

/// Whether an escape, or a doubled quote, writes the character.
fn is_escape((c, at): &Character) -> bool {
    (at.end - at.start) as usize != c.len_utf8()
}

/// The text of the literal at `literal` of `source`, whose value is `decoded`,
/// as it reads: each of `tokens`, placed over it, written as it reads, and
/// spaces for the rest, its delimiters too. With, for each token `written`
/// says is not in the source as it reads, where it then is; `None` for one
/// that has no such form.
fn respelled(
    source: &str,
    literal: Span,
    decoded: &DecodedString,
    tokens: &[Token],
    written: &[bool],
    dialect: &dyn Dialect,
) -> Option<(String, Vec<Option<EscapedToken>>)> {
    let mut text = source
        .get(literal.start as usize..literal.end as usize)?
        .to_string();
    // From `from` to `to` of the source, `with` and then spaces.
    let mut write = |from: u32, to: u32, with: &str| {
        let over = (from - literal.start) as usize..(to - literal.start) as usize;
        let Some(room) = over.len().checked_sub(with.len()) else {
            return false;
        };
        let spelled: String = with.chars().chain(std::iter::repeat_n(' ', room)).collect();
        text.replace_range(over, &spelled);
        true
    };
    let at = |offset: u32| literal.start + offset;
    write(literal.start, at(decoded.content.start), "");
    write(at(decoded.content.end), literal.end, "");
    let characters: Vec<Character> = decoded
        .value
        .chars()
        .zip(&decoded.sources)
        .map(|(c, from)| {
            let span = Span {
                start: at(from.start),
                end: at(from.end),
            };
            (c, span)
        })
        .collect();
    let mut placed = Vec::with_capacity(tokens.len());
    let mut next = 0;
    for (token, &as_written) in tokens.iter().zip(written) {
        // Space before it that an escape writes (`\n`) is space.
        while let Some(space) = characters
            .get(next)
            .filter(|(_, from)| from.end <= token.span.start)
        {
            if is_escape(space) {
                write(space.1.start, space.1.end, "");
            }
            next += 1;
        }
        let from = next;
        while characters
            .get(next)
            .is_some_and(|(_, from)| from.start < token.span.end)
        {
            next += 1;
        }
        let held = characters.get(from..next).unwrap_or_default();
        let (Some((_, first)), Some((_, last))) = (held.first(), held.last()) else {
            placed.push(None);
            continue;
        };
        // A comment ends with its line: where an escape writes the line's
        // end, no text holds the comment as it reads.
        let open_comment = matches!(token.kind, TokenKind::LineComment)
            && characters
                .get(next)
                .is_some_and(|ends| ends.0 == '\n' && is_escape(ends));
        if open_comment {
            write(first.start, last.end, "");
            placed.push(None);
        } else if as_written {
            write(first.start, token.span.start, "");
            write(token.span.end, last.end, "");
            placed.push(None);
        } else {
            placed.push(
                spelled(&token.kind, held, dialect).and_then(|(spelled, characters)| {
                    write(first.start, last.end, &spelled)
                        .then(|| EscapedToken::new(first.start, &spelled, characters))
                }),
            );
        }
    }
    for space in characters.iter().skip(next).filter(|c| is_escape(c)) {
        write(space.1.start, space.1.end, "");
    }
    Some((text, placed))
}

/// The token of kind `kind` whose characters are `held`, as SQL writes it, and
/// where each is in it, with where the source writes it. A line break an
/// escape writes stays an escape, so the text has the source's lines; `None`
/// where the token has no such form.
fn spelled(
    kind: &TokenKind,
    held: &[Character],
    dialect: &dyn Dialect,
) -> Option<(String, Vec<(u32, Span)>)> {
    let is_break = |c: &Character| c.0 == '\n' && is_escape(c);
    let breaks = held.iter().any(is_break);
    if breaks && matches!(kind, TokenKind::BlockComment) {
        return Some((String::new(), Vec::new()));
    }
    // Whether a break needs the literal to be one that reads a backslash.
    let prefix = match held.first().map(|(c, _)| *c) {
        Some(_) if !breaks => "",
        Some('\'' | 'e' | 'E') if !matches!(kind, TokenKind::Literal(LiteralKind::String)) => {
            return None
        }
        Some('\'') if !dialect.backslash_escapes_in_single_quoted_strings() => "E",
        Some('\'' | 'e' | 'E') => "",
        Some(_) | None => return None,
    };
    let mut spelled = prefix.to_string();
    let mut characters = Vec::with_capacity(held.len());
    for (at, character) in held.iter().enumerate() {
        let start = if at == 0 { 0 } else { spelled.len() };
        characters.push((u32::try_from(start).ok()?, character.1));
        match character.0 {
            '\n' if is_break(character) => spelled.push_str("\\n"),
            // The literal did not read its backslashes before.
            '\\' if !prefix.is_empty() => spelled.push_str("\\\\"),
            c => spelled.push(c),
        }
    }
    Some((spelled, characters))
}
