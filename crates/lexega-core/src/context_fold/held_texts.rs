// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The texts a script's variables hold, and the literals the script runs
//! through them.

use crate::context_fold::path_state::SPLICED_TEXT_CHOICES;
use crate::context_fold::text_flows::TextFlows;
use crate::context_fold::variables::{variable_key, FlowVariable, VariableNames, VariableScope};
use crate::dynamic_bodies::{DecodedLiterals, JoinedRun};
use crate::{dialect, ir, lexer, IdentKey};

/// The text `id` of `held` holds, its literals those of `sql`, read as a
/// variable's text spliced in place is ([`held_parts`]): `None` past those
/// bounds, at a break, and where a literal of it does not decode.
pub(super) fn held_string(
    held: &[HeldText],
    id: HeldId,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    decoded: &mut DecodedLiterals,
) -> Option<String> {
    let mut text = String::new();
    let mut run: Vec<ir::dynamic_sql::RunPart> = Vec::new();
    let mut end_run = |run: &mut Vec<ir::dynamic_sql::RunPart>, text: &mut String| {
        let joined = JoinedRun::of(sql, run, dialect, decoded);
        let read = joined.places.own.len() == run.len();
        text.push_str(&joined.text);
        run.clear();
        read
    };
    for part in held_written_parts(held, id)? {
        match part {
            WrittenPart::Run(part) => run.push(part),
            WrittenPart::Decoded(written) => {
                if !end_run(&mut run, &mut text) {
                    return None;
                }
                text.push_str(&written);
            }
        }
    }
    end_run(&mut run, &mut text).then_some(text)
}

/// The literals of `assigned` whose variable is one `executed` names in the
/// same scope, compared as normalized identifiers: as assigned where the
/// variable is executed whole, and as a run of its own where it is an
/// operand of the concatenation executed, a whole literal written quoted
/// where the operand writes its value as a quoted literal.
pub(super) fn executed_variable_literals(
    assigned: &[(
        VariableScope,
        lexer::token::Span,
        ir::dynamic_sql::ExecutedLiteral,
    )],
    executed: &[(VariableScope, ir::dynamic_sql::ExecutedVariable)],
    sql: &str,
) -> Vec<ir::dynamic_sql::ExecutedLiteral> {
    if assigned.is_empty() || executed.is_empty() {
        return Vec::new();
    }
    let name = |scope: &VariableScope, span: &lexer::token::Span| {
        variable_key(span, sql).map(|key| (*scope, key))
    };
    // Per variable: (executed whole, as an operand, as a quoted operand).
    let mut ways: std::collections::BTreeMap<FlowVariable, (bool, bool, bool)> =
        std::collections::BTreeMap::new();
    for (scope, variable) in executed {
        if let Some(key) = name(scope, &variable.name) {
            let way = ways.entry(key).or_default();
            if variable.whole {
                way.0 = true;
            } else if variable.quoted {
                way.2 = true;
            } else {
                way.1 = true;
            }
        }
    }
    let mut out = Vec::new();
    for (scope, variable, literal) in assigned {
        let Some(&(whole, operand, quoted_operand)) =
            name(scope, variable).and_then(|key| ways.get(&key))
        else {
            continue;
        };
        if whole {
            out.push(literal.clone());
        }
        for (quoted, written) in [(false, operand), (true, quoted_operand)] {
            if !written {
                continue;
            }
            out.push(match literal {
                ir::dynamic_sql::ExecutedLiteral::Whole(span) => {
                    ir::dynamic_sql::ExecutedLiteral::Run(vec![ir::dynamic_sql::RunPart {
                        literal: *span,
                        within: None,
                        quoted,
                    }])
                }
                ir::dynamic_sql::ExecutedLiteral::Run(parts) => {
                    ir::dynamic_sql::ExecutedLiteral::Run(parts.clone())
                }
            });
        }
    }
    out
}

/// The variables written as operands of a value assigned to a variable
/// `executed` names, or to one so found, at any depth: each operand as an
/// [`ir::dynamic_sql::ExecutedVariable`] of the concatenation executed, its
/// quoting kept (`q := format('… %L', p)` then `EXECUTE q`), in the scope
/// the statement assigning it gives the operand. Each variable's
/// assignments are read once; compared as normalized identifiers within a
/// scope.
pub(super) fn variables_written_into_executed(
    executed: &[(VariableScope, ir::dynamic_sql::ExecutedVariable)],
    events: &[(u32, VariableScope, TextEvent)],
    names: VariableNames<'_>,
) -> Vec<(VariableScope, ir::dynamic_sql::ExecutedVariable)> {
    use ir::dynamic_sql::ExecutedVariable;
    // Per variable assigned: the variable operands of its values.
    let mut operands: std::collections::BTreeMap<
        FlowVariable,
        Vec<(VariableScope, ExecutedVariable)>,
    > = std::collections::BTreeMap::new();
    for (_, scope, event) in events {
        let TextEvent::Assigned(text) = event else {
            continue;
        };
        let Some(target) = names.variable(*scope, &text.name, text.session) else {
            continue;
        };
        let written = operands.entry(target).or_default();
        written.extend(
            ir::dynamic_sql::executed_variables(&text.pieces)
                .into_iter()
                .map(|variable| names.executed(*scope, variable)),
        );
    }
    let mut out = Vec::new();
    // Each variable read, with whether its text is run whole: a variable a
    // run runs whole, or whose whole value one so run copies.
    let mut seen: std::collections::BTreeSet<(FlowVariable, bool)> =
        std::collections::BTreeSet::new();
    let mut pending: Vec<(FlowVariable, bool)> = executed
        .iter()
        .filter_map(|(scope, variable)| {
            Some((
                (*scope, variable_key(&variable.name, names.sql)?),
                variable.whole,
            ))
        })
        .collect();
    while let Some((variable, whole)) = pending.pop() {
        if !seen.insert((variable.clone(), whole)) {
            continue;
        }
        for &(scope, operand) in operands.get(&variable).into_iter().flatten() {
            let whole = whole && operand.whole;
            out.push((scope, ExecutedVariable { whole, ..operand }));
            pending.extend(variable_key(&operand.name, names.sql).map(|key| ((scope, key), whole)));
        }
    }
    out
}

/// A statement's text a script assigns to a variable or runs as SQL
/// ([`literals_run_through_variables`]).
pub(super) enum TextEvent {
    /// A variable is assigned a text.
    Assigned(ir::dynamic_sql::AssignedText),
    /// The text of these pieces is run as SQL.
    Executed(Vec<ir::dynamic_sql::TextPiece>),
}

/// What the statements of a script run through its variables
/// ([`literals_run_through_variables`]).
pub(crate) struct RunThroughVariables {
    /// The literals run as written through a variable run whole.
    pub(super) as_written: Vec<lexer::token::Span>,
    /// The runs of the texts statements run with a variable's literals
    /// spliced in ([`push_spliced_runs`]).
    pub(super) spliced: Vec<ir::dynamic_sql::ExecutedLiteral>,
}

/// The literals the statements of `events` run as written through a
/// variable run whole whose text, as of that statement, is one literal
/// written whole: held there, or through variables that each hold only
/// another's ([`held_literal`]); and the runs of every other text they
/// run, theirs or a variable's run whole (each text read once), with each
/// variable written in it whose text is literals spliced in at its place
/// ([`push_spliced_runs`]). Each variable's text is its
/// last assignment before the statement, a variable written in that value
/// spliced in by reference to its text then. Variables are compared as
/// normalized identifiers within their scope, in source order.
pub(super) fn literals_run_through_variables(
    mut events: Vec<(u32, VariableScope, TextEvent)>,
    names: VariableNames<'_>,
) -> RunThroughVariables {
    use ir::dynamic_sql::{RunPart, TextPiece};
    let mut out = RunThroughVariables {
        as_written: Vec::new(),
        spliced: Vec::new(),
    };
    events.sort_by_key(|(at, _, _)| *at);
    // Every text assigned, in the order written; each variable's text as of
    // the statement read last. A text holds only texts written before it.
    let mut held: Vec<HeldText> = Vec::new();
    let mut texts: std::collections::BTreeMap<FlowVariable, HeldId> =
        std::collections::BTreeMap::new();
    // Texts run whole whose runs were read, and the long literals spliced.
    let mut read: std::collections::BTreeSet<HeldId> = std::collections::BTreeSet::new();
    let mut long_spliced: std::collections::BTreeSet<(u32, u32)> =
        std::collections::BTreeSet::new();
    for (_, scope, event) in events {
        match event {
            TextEvent::Assigned(assigned) => {
                let Some(variable) = names.variable(scope, &assigned.name, assigned.session) else {
                    continue;
                };
                let latest = |variable: FlowVariable| texts.get(&variable).copied();
                let text = splice_variables(assigned.pieces, scope, latest, &held, names);
                texts.insert(variable, HeldId(held.len()));
                held.push(text);
            }
            TextEvent::Executed(pieces) => {
                let [TextPiece::Variable {
                    name,
                    quoting: ir::dynamic_sql::HoleQuoting::Raw,
                    session,
                    ..
                }] = pieces.as_slice()
                else {
                    let latest = |variable: FlowVariable| texts.get(&variable).copied();
                    let text = splice_variables(pieces, scope, latest, &held, names);
                    push_spliced_runs(&text.pieces, &held, &mut long_spliced, &mut out.spliced);
                    continue;
                };
                let Some(run_whole) = names
                    .variable(scope, name, *session)
                    .and_then(|variable| texts.get(&variable).copied())
                    .and_then(|id| held_text_followed(&held, id))
                else {
                    continue;
                };
                if let Some(RunPart { literal, .. }) = held_literal(&held, run_whole) {
                    out.as_written.push(literal);
                } else if read.insert(run_whole) {
                    if let Some(text) = held.get(run_whole.0) {
                        push_spliced_runs(&text.pieces, &held, &mut long_spliced, &mut out.spliced);
                    }
                }
            }
        }
    }
    out
}

/// A variable's literal at most this many bytes long, or text of several
/// pieces whose literals are, is spliced into every run that writes it
/// ([`push_spliced_runs`]); a longer literal into the first only, a longer
/// text into none, so the runs read stay linear in the source.
const SPLICED_LITERAL_BYTES: u32 = 1024;

/// Pieces a variable's text of several pieces spliced in place may hold at
/// most ([`held_parts`]), each text it holds counted.
const SPLICED_TEXT_PIECES: usize = 64;

/// The runs of `pieces` that hold a variable's literal spliced in at its
/// place ([`held_literal`], written quoted where the variable is), or the
/// literals of its text of several pieces ([`held_parts`]), each joining
/// them to the literals written beside them, so the string literals of the
/// text they make are read whole ([`JoinedRun`]). A literal
/// longer than [`SPLICED_LITERAL_BYTES`] already in `long_spliced` is a
/// break.
fn push_spliced_runs(
    pieces: &[HeldPiece],
    held: &[HeldText],
    long_spliced: &mut std::collections::BTreeSet<(u32, u32)>,
    out: &mut Vec<ir::dynamic_sql::ExecutedLiteral>,
) {
    use ir::dynamic_sql::{ExecutedLiteral, RunPart};
    let mut run: Vec<RunPart> = Vec::new();
    let mut spliced = false;
    let mut end_run = |run: &mut Vec<RunPart>, spliced: &mut bool| {
        if *spliced && run.len() > 1 {
            out.push(ExecutedLiteral::Run(std::mem::take(run)));
        }
        run.clear();
        *spliced = false;
    };
    for piece in pieces {
        match *piece {
            HeldPiece::Literal(part) => run.push(part),
            HeldPiece::Break | HeldPiece::Decoded(_) => end_run(&mut run, &mut spliced),
            HeldPiece::Held { id, quoted } => {
                let parts = match held_literal(held, id) {
                    Some(part) => (part.literal.end.saturating_sub(part.literal.start)
                        <= SPLICED_LITERAL_BYTES
                        || long_spliced.insert((part.literal.start, part.literal.end)))
                    .then(|| vec![RunPart { quoted, ..part }]),
                    None if !quoted => held_parts(held, id),
                    None => None,
                };
                match parts {
                    Some(parts) => {
                        run.extend(parts);
                        spliced = true;
                    }
                    None => end_run(&mut run, &mut spliced),
                }
            }
        }
    }
    end_run(&mut run, &mut spliced);
}

/// The literals the text `id` holds, in order, where each of its pieces is
/// a literal or a text that is so made, at any depth: at most
/// [`SPLICED_TEXT_PIECES`] pieces and [`SPLICED_LITERAL_BYTES`] bytes of
/// source; `None` past either bound or at a break.
fn held_parts(held: &[HeldText], id: HeldId) -> Option<Vec<ir::dynamic_sql::RunPart>> {
    held_written_parts(held, id)?
        .into_iter()
        .map(|part| match part {
            WrittenPart::Run(part) => Some(part),
            WrittenPart::Decoded(_) => None,
        })
        .collect()
}

/// [`held_parts`], with the text decoded from SQL text the script runs
/// kept in place, its bytes counted.
fn held_written_parts(held: &[HeldText], id: HeldId) -> Option<Vec<WrittenPart>> {
    let mut parts = Vec::new();
    let mut pieces = 0usize;
    let mut bytes = 0u32;
    let mut stack = vec![held.get(id.0)?.pieces.iter()];
    loop {
        let next = match stack.last_mut() {
            Some(top) => top.next(),
            None => return Some(parts),
        };
        let Some(piece) = next else {
            stack.pop();
            continue;
        };
        pieces += 1;
        if pieces > SPLICED_TEXT_PIECES {
            return None;
        }
        let (part, length) = match piece {
            HeldPiece::Literal(part) => {
                let source = part.within.unwrap_or(part.literal);
                (
                    WrittenPart::Run(*part),
                    source.end.saturating_sub(source.start),
                )
            }
            HeldPiece::Decoded(written) => (
                WrittenPart::Decoded(std::sync::Arc::clone(written)),
                u32::try_from(written.len()).unwrap_or(u32::MAX),
            ),
            HeldPiece::Break => return None,
            HeldPiece::Held { id, quoted: true } => {
                let part = ir::dynamic_sql::RunPart {
                    quoted: true,
                    ..held_literal(held, *id)?
                };
                let source = part.within.unwrap_or(part.literal);
                (
                    WrittenPart::Run(part),
                    source.end.saturating_sub(source.start),
                )
            }
            // A text holds only texts written before it.
            HeldPiece::Held { id, quoted: false } => {
                stack.push(held.get(id.0)?.pieces.iter());
                continue;
            }
        };
        bytes = bytes.saturating_add(length);
        if bytes > SPLICED_LITERAL_BYTES {
            return None;
        }
        parts.push(part);
    }
}

/// The pieces of the text `id` holds, the texts it holds by reference
/// spliced in: at most [`SPLICED_TEXT_PIECES`] of them, `None` past that.
pub(super) fn held_text_pieces(
    held: &[HeldText],
    id: HeldId,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    decoded: &mut DecodedLiterals,
) -> Option<Vec<ir::dynamic_sql::TextPiece>> {
    use ir::dynamic_sql::TextPiece;
    let mut out = Vec::new();
    let mut stack = vec![held.get(id.0)?.pieces.iter()];
    loop {
        let next = match stack.last_mut() {
            Some(top) => top.next(),
            None => return Some(out),
        };
        let Some(piece) = next else {
            stack.pop();
            continue;
        };
        if out.len() >= SPLICED_TEXT_PIECES {
            return None;
        }
        let part = match *piece {
            HeldPiece::Literal(part) => part,
            // Text with no place in the script is none a run reads here.
            HeldPiece::Break | HeldPiece::Decoded(_) => {
                out.push(TextPiece::Break);
                continue;
            }
            HeldPiece::Held { id, quoted: true } => match held_literal(held, id) {
                Some(part) => ir::dynamic_sql::RunPart {
                    quoted: true,
                    ..part
                },
                None => {
                    out.push(TextPiece::Break);
                    continue;
                }
            },
            // A text holds only texts written before it.
            HeldPiece::Held { id, quoted: false } => {
                stack.push(held.get(id.0)?.pieces.iter());
                continue;
            }
        };
        out.push(match (part.within, part.quoted) {
            (None, false) => TextPiece::Literal(part.literal),
            (None, true) => TextPiece::QuotedLiteral(part.literal),
            (Some(within), _) => {
                let joined = JoinedRun::of(sql, &[part], dialect, decoded);
                TextPiece::TemplateText {
                    literal: part.literal,
                    within,
                    text: (joined.places.own.len() == 1).then_some(joined.text),
                }
            }
        });
    }
}

/// A text of [`literals_run_through_variables`], by its place among the
/// texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct HeldId(pub(super) usize);

/// A variable's text, built of pieces ([`literals_run_through_variables`]).
pub(super) struct HeldText {
    pub(super) pieces: Vec<HeldPiece>,
}

/// A piece of a [`HeldText`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum HeldPiece {
    /// A literal operand's text.
    Literal(ir::dynamic_sql::RunPart),
    /// The text of a literal written in SQL text the script runs, not in
    /// the script: decoded, with no place in the script.
    Decoded(std::sync::Arc<str>),
    /// Text not known here: the pieces on its two sides do not join.
    Break,
    /// A variable's text, spliced in by reference; `quoted` where the
    /// variable is written as a quoted literal, its text then one literal
    /// written whole.
    Held { id: HeldId, quoted: bool },
}

/// A part of a text held ([`held_written_parts`]).
enum WrittenPart {
    Run(ir::dynamic_sql::RunPart),
    Decoded(std::sync::Arc<str>),
}

/// Texts that each hold only another's that [`held_text_followed`] follows
/// at most.
const HELD_LITERAL_LINKS: usize = 16;

/// `pieces`, written in `scope`, with each variable written in them spliced
/// in by reference to the text `texts` says it holds (of `held`), marked
/// quoted where it is written quoted. A variable with no text, or written
/// quoted where its text is not one literal written whole, is a break.
pub(super) fn splice_variables(
    pieces: Vec<ir::dynamic_sql::TextPiece>,
    scope: VariableScope,
    texts: impl Fn(FlowVariable) -> Option<HeldId>,
    held: &[HeldText],
    names: VariableNames<'_>,
) -> HeldText {
    use ir::dynamic_sql::TextPiece;
    let mut out = HeldText {
        pieces: Vec::with_capacity(pieces.len()),
    };
    for piece in ir::dynamic_sql::flattened(&pieces) {
        let (name, session, quoted) = match piece {
            TextPiece::Variable {
                name,
                quoting,
                session,
                ..
            } => (
                name,
                *session,
                *quoting == ir::dynamic_sql::HoleQuoting::LitQuoter,
            ),
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => {
                out.pieces.push(match ir::dynamic_sql::run_part(piece) {
                    Some(part) => HeldPiece::Literal(part),
                    None => HeldPiece::Break,
                });
                continue;
            }
        };
        let found = names
            .variable(scope, name, session)
            .and_then(&texts)
            .filter(|id| !quoted || held_literal(held, *id).is_some());
        out.pieces.push(match found {
            Some(id) => HeldPiece::Held { id, quoted },
            None => HeldPiece::Break,
        });
    }
    out
}

/// The literal the text `id` holds, where its text is one literal written
/// whole: held there, or through texts that each hold only another's
/// ([`held_text_followed`]).
fn held_literal(held: &[HeldText], id: HeldId) -> Option<ir::dynamic_sql::RunPart> {
    match held.get(held_text_followed(held, id)?.0)?.pieces.as_slice() {
        [HeldPiece::Literal(part)] if part.within.is_none() && !part.quoted => Some(*part),
        [..] => None,
    }
}

/// The text `id` holds, through texts that each hold only another's,
/// unquoted (at most [`HELD_LITERAL_LINKS`] of them).
fn held_text_followed(held: &[HeldText], mut id: HeldId) -> Option<HeldId> {
    for _ in 0..HELD_LITERAL_LINKS {
        match held.get(id.0)?.pieces.as_slice() {
            [HeldPiece::Held {
                id: inner,
                quoted: false,
            }] => id = *inner,
            [..] => return Some(id),
        }
    }
    None
}

/// The texts the local variables of a script are assigned, read once every
/// statement is: a variable whose every assignment is text known where it
/// is written holds one of those texts, or none yet ([`Self::texts`]).
pub(super) struct AssignedTexts<'e> {
    /// Each variable's assignments.
    by_variable: std::collections::BTreeMap<FlowVariable, Vec<&'e ir::dynamic_sql::AssignedText>>,
    names: VariableNames<'e>,
    flows: &'e TextFlows<'e>,
    /// SQL text a statement runs sets no variable of a routine or a block
    /// ([`dialect::DynamicSqlVariables`]): only the assignments read set
    /// one.
    text_sets_none: bool,
    /// Each variable's texts, once read from no other variable's.
    read: std::cell::RefCell<
        std::collections::BTreeMap<FlowVariable, Option<Vec<Vec<ir::dynamic_sql::TextPiece>>>>,
    >,
}

impl<'e> AssignedTexts<'e> {
    pub(super) fn of(
        events: &'e [(u32, VariableScope, TextEvent)],
        names: VariableNames<'e>,
        flows: &'e TextFlows<'e>,
        dialect: &dyn dialect::Dialect,
    ) -> Self {
        let mut by_variable: std::collections::BTreeMap<FlowVariable, Vec<_>> =
            std::collections::BTreeMap::new();
        for (_, scope, event) in events {
            match event {
                TextEvent::Assigned(text) => {
                    if let Some(variable) = names.variable(*scope, &text.name, text.session) {
                        by_variable.entry(variable).or_default().push(text);
                    }
                }
                TextEvent::Executed(_) => {}
            }
        }
        let text_sets_none = match dialect.script_flow().dynamic_sql_variables {
            dialect::DynamicSqlVariables::NoneOfTheScripts
            | dialect::DynamicSqlVariables::SessionOnly => true,
            dialect::DynamicSqlVariables::NotStated => false,
        };
        Self {
            by_variable,
            names,
            flows,
            text_sets_none,
            read: std::cell::RefCell::default(),
        }
    }

    /// The texts `variable` may hold where every value assigned to it is
    /// text known where it is written: a literal, literals joined with
    /// values written quoted, or another such variable's text, a variable
    /// written raw whose texts are not
    /// known standing where it is written. `None` where a value is not text
    /// written where it is assigned, and for a session variable, a
    /// parameter, a variable no statement assigns and one SQL text the
    /// script runs may set.
    pub(super) fn texts(
        &self,
        variable: &FlowVariable,
        seen: &mut Vec<FlowVariable>,
    ) -> Option<Vec<Vec<ir::dynamic_sql::TextPiece>>> {
        // A variable met again inside its own texts is on a cycle: it holds
        // no text known from wherever it is read, so each answer holds
        // wherever it is read.
        if let Some(read) = self.read.borrow().get(variable) {
            return read.clone();
        }
        let texts = self.texts_from(variable, seen);
        self.read
            .borrow_mut()
            .insert(variable.clone(), texts.clone());
        texts
    }

    /// The values assigned to `variable`, of any scope, that are a literal
    /// written whole.
    pub(super) fn literals(&self, variable: &FlowVariable) -> Vec<Vec<ir::dynamic_sql::TextPiece>> {
        self.by_variable
            .get(variable)
            .into_iter()
            .flatten()
            .filter(|text| whole_literal(&text.pieces).is_some())
            .map(|text| text.pieces.clone())
            .collect()
    }

    /// [`Self::texts`], read inside the texts of the variables `seen`.
    fn texts_from(
        &self,
        variable: &FlowVariable,
        seen: &mut Vec<FlowVariable>,
    ) -> Option<Vec<Vec<ir::dynamic_sql::TextPiece>>> {
        let (scope, _) = variable;
        if !self.text_sets_none
            || *scope == VariableScope::Session
            || self.flows.is_parameter(variable)
            || seen.contains(variable)
        {
            return None;
        }
        let assigned = self.by_variable.get(variable)?;
        seen.push(variable.clone());
        let mut out = Vec::new();
        for text in assigned {
            // A value read from a row, a routine or part of the variable,
            // and a bare name a `SELECT` may read from its row, are not
            // known.
            let selected_name = text.selected
                && text.pieces.iter().any(|piece| match piece {
                    ir::dynamic_sql::TextPiece::Variable { .. }
                    | ir::dynamic_sql::TextPiece::Value { .. } => true,
                    ir::dynamic_sql::TextPiece::Literal(_)
                    | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
                    | ir::dynamic_sql::TextPiece::TemplateText { .. }
                    | ir::dynamic_sql::TextPiece::Verbatim(_)
                    | ir::dynamic_sql::TextPiece::Rewritten { .. }
                    | ir::dynamic_sql::TextPiece::Choice { .. }
                    | ir::dynamic_sql::TextPiece::Break => false,
                });
            // A value built from the variable's own earlier value (`SET @s
            // += …`, `REPLACE(@s, …)`), at any depth, is no text known where
            // it is assigned: the assignments are read in no order.
            let own =
                ir::dynamic_sql::flattened(&text.pieces)
                    .into_iter()
                    .any(|piece| match piece {
                        ir::dynamic_sql::TextPiece::Variable { name, session, .. } => {
                            self.names.variable(*scope, name, *session).as_ref() == Some(variable)
                        }
                        ir::dynamic_sql::TextPiece::Literal(_)
                        | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
                        | ir::dynamic_sql::TextPiece::TemplateText { .. }
                        | ir::dynamic_sql::TextPiece::Verbatim(_)
                        | ir::dynamic_sql::TextPiece::Value { .. }
                        | ir::dynamic_sql::TextPiece::Rewritten { .. }
                        | ir::dynamic_sql::TextPiece::Choice { .. }
                        | ir::dynamic_sql::TextPiece::Break => false,
                    });
            if text.read.is_some() || selected_name || own {
                seen.pop();
                return None;
            }
            let Some(spliced) = self.spliced(&text.pieces, *scope, seen) else {
                seen.pop();
                return None;
            };
            out.extend(spliced);
        }
        seen.pop();
        out.iter()
            .all(|pieces| held_text_read(pieces))
            .then_some(out)
    }

    /// The texts `pieces`, written in `scope`, make with each variable
    /// written raw in them replaced by each text it may hold
    /// ([`Self::texts`]); a variable whose texts are not known, or that
    /// would make, with another's, more than [`SPLICED_TEXT_CHOICES`]
    /// texts, stands where it is written.
    /// `None` where one is a variable `seen`, met again inside its own
    /// texts: on a cycle, the text read holds none known.
    pub(super) fn spliced(
        &self,
        pieces: &[ir::dynamic_sql::TextPiece],
        scope: VariableScope,
        seen: &mut Vec<FlowVariable>,
    ) -> Option<Vec<Vec<ir::dynamic_sql::TextPiece>>> {
        let mut out: Vec<Vec<ir::dynamic_sql::TextPiece>> = vec![Vec::new()];
        for piece in pieces {
            let (name, session) = match piece {
                ir::dynamic_sql::TextPiece::Variable {
                    name,
                    quoting: ir::dynamic_sql::HoleQuoting::Raw,
                    session,
                    ..
                } => (name, *session),
                ir::dynamic_sql::TextPiece::Variable {
                    quoting:
                        ir::dynamic_sql::HoleQuoting::IdentQuoter
                        | ir::dynamic_sql::HoleQuoting::LitQuoter,
                    ..
                }
                | ir::dynamic_sql::TextPiece::Literal(_)
                | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
                | ir::dynamic_sql::TextPiece::TemplateText { .. }
                | ir::dynamic_sql::TextPiece::Verbatim(_)
                | ir::dynamic_sql::TextPiece::Value { .. }
                | ir::dynamic_sql::TextPiece::Rewritten { .. }
                | ir::dynamic_sql::TextPiece::Choice { .. }
                | ir::dynamic_sql::TextPiece::Break => {
                    for text in &mut out {
                        text.push(piece.clone());
                    }
                    continue;
                }
            };
            let variable = self.names.variable(scope, name, session);
            if variable
                .as_ref()
                .is_some_and(|variable| seen.contains(variable))
            {
                return None;
            }
            let held = variable
                .and_then(|variable| self.texts(&variable, seen))
                .filter(|held| {
                    out.len() == 1
                        || out
                            .len()
                            .checked_mul(held.len())
                            .is_some_and(|texts| texts <= SPLICED_TEXT_CHOICES)
                });
            let Some(held) = held else {
                for text in &mut out {
                    text.push(piece.clone());
                }
                continue;
            };
            out = out
                .iter()
                .flat_map(|before| {
                    held.iter().map(move |text| {
                        let mut joined = before.clone();
                        joined.extend(text.iter().cloned());
                        joined
                    })
                })
                .collect();
        }
        Some(out)
    }
}

/// Whether the text of `pieces`, held by a variable or run, is read with
/// what each variable written raw in it holds: one literal, read once, or
/// pieces a splice may hold ([`SPLICED_TEXT_PIECES`],
/// [`SPLICED_LITERAL_BYTES`]), read at each run, so the reading stays
/// linear in the source.
pub(super) fn held_text_read(pieces: &[ir::dynamic_sql::TextPiece]) -> bool {
    whole_literal(pieces).is_some()
        || (pieces.len() <= SPLICED_TEXT_PIECES && literal_bytes(pieces) <= SPLICED_LITERAL_BYTES)
}

/// The bytes of the literals `pieces` write.
fn literal_bytes(pieces: &[ir::dynamic_sql::TextPiece]) -> u32 {
    pieces
        .iter()
        .map(|piece| match piece {
            ir::dynamic_sql::TextPiece::Literal(span)
            | ir::dynamic_sql::TextPiece::QuotedLiteral(span) => {
                span.end.saturating_sub(span.start)
            }
            ir::dynamic_sql::TextPiece::TemplateText { .. }
            | ir::dynamic_sql::TextPiece::Verbatim(_)
            | ir::dynamic_sql::TextPiece::Variable { .. }
            | ir::dynamic_sql::TextPiece::Value { .. }
            | ir::dynamic_sql::TextPiece::Rewritten { .. }
            | ir::dynamic_sql::TextPiece::Choice { .. }
            | ir::dynamic_sql::TextPiece::Break => 0,
        })
        .sum()
}

/// Whether `pieces` write a variable raw, at any depth: a text whose value
/// is not known there.
pub(super) fn raw_variable_in(pieces: &[ir::dynamic_sql::TextPiece]) -> bool {
    ir::dynamic_sql::flattened(pieces)
        .into_iter()
        .any(|piece| match piece {
            ir::dynamic_sql::TextPiece::Variable { quoting, .. } => match quoting {
                ir::dynamic_sql::HoleQuoting::Raw => true,
                ir::dynamic_sql::HoleQuoting::IdentQuoter
                | ir::dynamic_sql::HoleQuoting::LitQuoter => false,
            },
            ir::dynamic_sql::TextPiece::Literal(_)
            | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
            | ir::dynamic_sql::TextPiece::TemplateText { .. }
            | ir::dynamic_sql::TextPiece::Verbatim(_)
            | ir::dynamic_sql::TextPiece::Value { .. }
            | ir::dynamic_sql::TextPiece::Rewritten { .. }
            | ir::dynamic_sql::TextPiece::Choice { .. }
            | ir::dynamic_sql::TextPiece::Break => false,
        })
}

/// The routines `texts`, the texts a value naming a routine may hold,
/// name, each once: one for each text that is a literal; whether a text
/// names none known (a value not known, which names no routine the run
/// knows).
pub(super) fn routine_names(
    texts: &[Vec<ir::dynamic_sql::TextPiece>],
    sql: &str,
) -> (Vec<Vec<IdentKey>>, bool) {
    let mut names: Vec<Vec<IdentKey>> = Vec::new();
    let mut unknown = false;
    for text in texts {
        let value = whole_literal(text)
            .and_then(|literal| ir::utils::slice_span(sql, literal))
            .and_then(ir::span_extract::string_literal_value);
        match value.map(|value| ir::lower::routine_name(&value)) {
            Some(name) if !names.contains(&name) => names.push(name),
            Some(_) => {}
            None => unknown = true,
        }
    }
    (names, unknown)
}

/// The literal `pieces` are, where they are one literal run whole.
pub(crate) fn whole_literal(pieces: &[ir::dynamic_sql::TextPiece]) -> Option<lexer::token::Span> {
    use ir::dynamic_sql::TextPiece;
    match pieces {
        [TextPiece::Literal(literal)] => Some(*literal),
        [TextPiece::QuotedLiteral(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Variable { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break]
        | []
        | [_, _, ..] => None,
    }
}
