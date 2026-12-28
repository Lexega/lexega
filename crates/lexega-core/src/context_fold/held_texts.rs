// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The texts a script's variables hold, and the literals the script runs
//! through them.

use crate::context_fold::text_flows::TextFlows;
use crate::context_fold::variables::{variable_key, FlowVariable, VariableNames, VariableScope};
use crate::context_fold::StatementOrder;
use crate::dynamic_bodies::{DecodedLiterals, JoinedRun};
use crate::ir::dynamic_sql::HoleQuoting;
use crate::secrets::{CommandPassword, CommandPasswords};
use crate::{dialect, ir, lexer, IdentKey};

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
        for (quoting, written) in [
            (HoleQuoting::Raw, operand),
            (HoleQuoting::LitQuoter, quoted_operand),
        ] {
            if !written {
                continue;
            }
            out.push(match literal {
                ir::dynamic_sql::ExecutedLiteral::Whole(span) => {
                    ir::dynamic_sql::ExecutedLiteral::Run(vec![ir::dynamic_sql::RunPart {
                        literal: *span,
                        within: None,
                        quoting,
                        marks: ir::dynamic_sql::QuoteMarks::BOTH,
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
    /// The text of these pieces, an argument of a call written at `argument`,
    /// is run as an operating-system command.
    Command {
        argument: lexer::token::Span,
        pieces: Vec<ir::dynamic_sql::TextPiece>,
    },
}

/// What the statements of a script run through its variables
/// ([`literals_run_through_variables`]).
pub(crate) struct RunThroughVariables {
    /// The literals run as written through a variable run whole.
    pub(super) as_written: Vec<lexer::token::Span>,
    /// The runs of the texts statements run with a variable's literals
    /// spliced in ([`push_spliced_runs`]).
    pub(super) spliced: Vec<ir::dynamic_sql::ExecutedLiteral>,
    /// The texts each operating-system command may be.
    pub(super) commands: Vec<CommandText>,
}

/// A text an argument run as an operating-system command may be.
pub(super) struct CommandText {
    /// Where the argument is written; `None` for a value of a variable so run
    /// that no command is known to run.
    pub(super) argument: Option<lexer::token::Span>,
    pub(super) parts: Vec<CommandPart>,
}

/// A part of a [`CommandText`].
pub(super) enum CommandPart {
    Written(ir::dynamic_sql::RunPart),
    /// A character written by its code (`CHAR(34)`).
    Character(char),
    /// Text not known here, and the variable that holds it, where one does.
    Unknown(Option<lexer::token::Span>),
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
    order: &StatementOrder<'_>,
) -> RunThroughVariables {
    use ir::dynamic_sql::{RunPart, TextPiece};
    let mut out = RunThroughVariables {
        as_written: Vec::new(),
        spliced: Vec::new(),
        commands: Vec::new(),
    };
    events.sort_by_key(|(at, _, _)| *at);
    let mut commands = events
        .iter()
        .any(|(_, _, event)| matches!(event, TextEvent::Command { .. }))
        .then(CommandReading::default);
    // Every text assigned, in the order written; each variable's text as of
    // the statement read last. A text holds only texts written before it.
    let mut held: Vec<HeldText> = Vec::new();
    let mut texts: std::collections::BTreeMap<FlowVariable, HeldId> =
        std::collections::BTreeMap::new();
    // Texts run whole whose runs were read, and the long literals spliced.
    let mut read: std::collections::BTreeSet<HeldId> = std::collections::BTreeSet::new();
    let mut long_spliced: std::collections::BTreeSet<(u32, u32)> =
        std::collections::BTreeSet::new();
    for (at, scope, event) in events {
        match event {
            TextEvent::Assigned(assigned) => {
                let Some(variable) = names.variable(scope, &assigned.name, assigned.session) else {
                    continue;
                };
                let latest = |variable: FlowVariable| texts.get(&variable).copied();
                let written = commands.is_some().then(|| assigned.pieces.clone());
                let text = splice_variables(assigned.pieces, scope, latest, &held, names);
                let id = HeldId(held.len());
                if let (Some(commands), Some(written)) = (&mut commands, written) {
                    commands.note(id, at, &text, &written);
                    commands.assigned(id, variable.clone());
                }
                texts.insert(variable, id);
                held.push(text);
            }
            TextEvent::Command { argument, pieces } => {
                let Some(commands) = &mut commands else {
                    continue;
                };
                let latest = |variable: FlowVariable| texts.get(&variable).copied();
                let text = splice_variables(pieces.clone(), scope, latest, &held, names);
                let id = HeldId(held.len());
                commands.note(id, at, &text, &pieces);
                commands.run.push((id, argument));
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
    if let Some(commands) = commands {
        out.commands = commands.texts(&held, order);
    }
    out
}

/// The passwords each of `commands`, of `sql` read under `dialect`, writes
/// ([`lexega_syntax::secrets::command_passwords`]).
pub(super) fn passwords_in_commands(
    commands: &[CommandText],
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> CommandPasswords {
    let mut decoded = DecodedLiterals::new();
    let mut out = CommandPasswords::default();
    for command in commands {
        let mut text = String::new();
        // Where each part's text ends in `text`, and what wrote it.
        let mut written: Vec<(usize, PartWritten)> = Vec::new();
        for part in &command.parts {
            let by = match part {
                CommandPart::Written(part) => {
                    let joined = JoinedRun::of(sql, &[*part], dialect, &mut decoded);
                    text.push_str(&joined.text);
                    PartWritten::Literal(joined.places)
                }
                CommandPart::Character(character) => {
                    text.push(*character);
                    PartWritten::Unknown(None)
                }
                CommandPart::Unknown(variable) => {
                    text.push(lexega_syntax::secrets::UNKNOWN_TEXT);
                    PartWritten::Unknown(*variable)
                }
            };
            written.push((text.len(), by));
        }
        for range in lexega_syntax::secrets::command_passwords(&text) {
            let mut literals = Vec::new();
            let mut variables = Vec::new();
            let mut start = 0;
            for (end, by) in &written {
                let (from, to) = (range.start.max(start), range.end.min(*end));
                if from < to {
                    match by {
                        PartWritten::Literal(places) => places.map_back(
                            lexer::token::Span {
                                start: (from - start) as u32,
                                end: (to - start) as u32,
                            },
                            &mut literals,
                        ),
                        PartWritten::Unknown(variable) => variables.extend(*variable),
                    }
                }
                start = *end;
            }
            // Marks alone around a value not known (`'-P "' + @pw + '"'`) are
            // none of the password.
            let known: String = text[range]
                .chars()
                .filter(|c| *c != lexega_syntax::secrets::UNKNOWN_TEXT)
                .collect();
            let value = known.contains(char::is_alphanumeric).then_some(known);
            let password = CommandPassword {
                literals: match value {
                    Some(_) => literals,
                    None => Vec::new(),
                },
                value,
                variables,
            };
            out.push(command.argument, password);
        }
    }
    out
}

/// What wrote a part of a command's text ([`passwords_in_commands`]).
enum PartWritten {
    Literal(ir::dynamic_sql::LiteralPlaces),
    /// Text not known, or a character no literal writes.
    Unknown(Option<lexer::token::Span>),
}

/// What reading the texts of a script's operating-system commands takes
/// beside the texts its variables hold ([`literals_run_through_variables`]).
#[derive(Default)]
struct CommandReading {
    /// Each piece of a text held that is a break there though what was
    /// written is a variable or a character, by the text and its place.
    lost: std::collections::BTreeMap<(HeldId, usize), ir::dynamic_sql::TextPiece>,
    /// The texts assigned to each variable, in the order written.
    of_variable: std::collections::BTreeMap<FlowVariable, Vec<HeldId>>,
    variable_of: std::collections::BTreeMap<HeldId, FlowVariable>,
    /// Where the statement that writes each text starts.
    written_at: std::collections::BTreeMap<HeldId, u32>,
    /// Each command's text, with where its argument is written.
    run: Vec<(HeldId, lexer::token::Span)>,
}

impl CommandReading {
    /// The texts one command is read as at most, and the pieces and the bytes
    /// of source each holds at most.
    const TEXTS: usize = SPLICED_TEXT_CHOICES;
    const PIECES: usize = 256;
    const BYTES: usize = 32 * 1024;

    /// Notes where `text`, held as `id`, is written, and what it does not keep
    /// of `written`, the pieces it was made of.
    fn note(
        &mut self,
        id: HeldId,
        at: u32,
        text: &HeldText,
        written: &[ir::dynamic_sql::TextPiece],
    ) {
        self.written_at.insert(id, at);
        for (place, (piece, written)) in text
            .pieces
            .iter()
            .zip(ir::dynamic_sql::flattened(written))
            .enumerate()
        {
            match piece {
                HeldPiece::Break => {
                    self.lost.insert((id, place), written.clone());
                }
                HeldPiece::Literal(_) | HeldPiece::Decoded(_) | HeldPiece::Held { .. } => {}
            }
        }
    }

    fn assigned(&mut self, id: HeldId, variable: FlowVariable) {
        self.of_variable
            .entry(variable.clone())
            .or_default()
            .push(id);
        self.variable_of.insert(id, variable);
    }

    /// The texts each command may be, and each value of a variable they are
    /// built from.
    fn texts(&self, held: &[HeldText], order: &StatementOrder<'_>) -> Vec<CommandText> {
        let mut out = Vec::new();
        let mut variables = std::collections::BTreeSet::new();
        for &(id, argument) in &self.run {
            let mut met = Vec::new();
            let mut texts = Vec::new();
            texts.extend(self.parts(held, id, None, &mut met));
            for &(last, within) in &met {
                variables.extend(self.variable_of.get(&last));
                for other in self.others(last, within, order) {
                    if texts.len() >= Self::TEXTS {
                        break;
                    }
                    texts.extend(self.parts(held, id, Some((last, other)), &mut Vec::new()));
                }
            }
            out.extend(texts.into_iter().map(|parts| CommandText {
                argument: Some(argument),
                parts,
            }));
        }
        let values = variables
            .into_iter()
            .filter_map(|variable| self.of_variable.get(variable))
            .flatten();
        for id in values {
            let parts = self.parts(held, *id, None, &mut Vec::new());
            out.extend(parts.map(|parts| CommandText {
                argument: None,
                parts,
            }));
        }
        out
    }

    /// The values other than `last`, its variable's last before the text
    /// `within` that writes it, that the variable may hold there: each
    /// assigned before, back to one that surely ran; and each assigned after
    /// it in a loop around it that does not give the variable another first.
    fn others(&self, last: HeldId, within: HeldId, order: &StatementOrder<'_>) -> Vec<HeldId> {
        let at = |id: HeldId| self.written_at.get(&id).copied();
        let values = self
            .variable_of
            .get(&last)
            .and_then(|variable| self.of_variable.get(variable));
        let (Some(read), Some(values)) = (at(within), values) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let place = values.partition_point(|value| *value <= last);
        // The one that surely gives the variable a value before it is read.
        let mut given = None;
        for &value in values[..place].iter().rev() {
            if value != last {
                out.push(value);
            }
            given = at(value).filter(|written| order.surely_ran(*written, read));
            if given.is_some() || out.len() >= Self::TEXTS {
                break;
            }
        }
        for &value in &values[place..] {
            let around = at(value).and_then(|written| order.loop_around(written, read));
            let (Some(around), true) = (around, out.len() < Self::TEXTS) else {
                break;
            };
            if value != within && !given.is_some_and(|given| order.is_in(given, around)) {
                out.push(value);
            }
        }
        out
    }

    /// The parts of the text `id`, each text held in it read in place, the
    /// first of `swapped` as the second; each text met, with the one that
    /// writes it. `None` past the bounds.
    fn parts(
        &self,
        held: &[HeldText],
        id: HeldId,
        swapped: Option<(HeldId, HeldId)>,
        met: &mut Vec<(HeldId, HeldId)>,
    ) -> Option<Vec<CommandPart>> {
        use ir::dynamic_sql::TextPiece;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut pieces = 0usize;
        let mut open = vec![(id, 0usize)];
        while let Some((id, place)) = open.pop() {
            let Some(piece) = held.get(id.0)?.pieces.get(place) else {
                continue;
            };
            open.push((id, place + 1));
            pieces += 1;
            if pieces > Self::PIECES || open.len() > Self::PIECES {
                return None;
            }
            let parts = match piece {
                HeldPiece::Literal(part) => vec![CommandPart::Written(*part)],
                HeldPiece::Held { id: inner, quoting } => {
                    met.push((*inner, id));
                    let read = match swapped {
                        Some((last, other)) if last == *inner => other,
                        Some(_) | None => *inner,
                    };
                    if quoting.copies_text() {
                        open.push((read, 0));
                        continue;
                    }
                    match quoted_parts(held, read, *quoting) {
                        Some(parts) => parts.into_iter().map(CommandPart::Written).collect(),
                        None => vec![CommandPart::Unknown(None)],
                    }
                }
                HeldPiece::Decoded(_) => vec![CommandPart::Unknown(None)],
                HeldPiece::Break => vec![match self.lost.get(&(id, place)) {
                    Some(TextPiece::Variable { at, .. }) => CommandPart::Unknown(Some(*at)),
                    Some(TextPiece::Character { character, .. }) => {
                        CommandPart::Character(*character)
                    }
                    Some(
                        TextPiece::Literal(_)
                        | TextPiece::QuotedLiteral(_)
                        | TextPiece::QuotedName(_)
                        | TextPiece::TemplateText { .. }
                        | TextPiece::Verbatim(_)
                        | TextPiece::Value { .. }
                        | TextPiece::Rewritten { .. }
                        | TextPiece::Choice { .. }
                        | TextPiece::Break,
                    )
                    | None => CommandPart::Unknown(None),
                }],
            };
            for part in &parts {
                bytes += match part {
                    CommandPart::Written(part) => {
                        let source = part.within.unwrap_or(part.literal);
                        source.end.saturating_sub(source.start) as usize
                    }
                    CommandPart::Character(_) | CommandPart::Unknown(_) => 0,
                };
            }
            if bytes > Self::BYTES {
                return None;
            }
            out.extend(parts);
        }
        Some(out)
    }
}

/// The most texts one SQL text spliced from two or more variables, each
/// holding several, is read as: a bound on the work, the product of their
/// counts. Past it, the text is computed and not known. So is a variable's
/// that may hold more texts of several pieces than this and than it is
/// assigned: each of a chain of values that writes the one before twice (a
/// `CASE` of it, and of it and more) has twice as many. The script's literals
/// bound the texts that are one written whole.
pub const SPLICED_TEXT_CHOICES: usize = 64;

/// A variable's literal at most this many bytes long, or text of several
/// pieces whose literals are, is spliced into every run that writes it
/// ([`push_spliced_runs`]); a longer literal into the first only, a longer
/// text into none, so the runs read stay linear in the source.
pub(super) const SPLICED_LITERAL_BYTES: u32 = 1024;

/// Pieces a variable's text of several pieces spliced in place may hold at
/// most ([`held_parts`]), each text it holds counted.
pub const SPLICED_TEXT_PIECES: usize = 64;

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
            HeldPiece::Held { id, quoting } => {
                let parts = match held_literal(held, id) {
                    Some(part) => (part.literal.end.saturating_sub(part.literal.start)
                        <= SPLICED_LITERAL_BYTES
                        || long_spliced.insert((part.literal.start, part.literal.end)))
                    .then(|| vec![RunPart { quoting, ..part }]),
                    None if quoting.copies_text() => held_parts(held, id),
                    None => quoted_parts(held, id, quoting),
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

/// [`held_parts`] of the text `id` written as `quoting`, which does not copy
/// it, writes it: each part so quoted, the first writing the mark before the
/// text and the last the one after it. `None` too where a part is written
/// quoted already.
pub fn quoted_parts(
    held: &[HeldText],
    id: HeldId,
    quoting: HoleQuoting,
) -> Option<Vec<ir::dynamic_sql::RunPart>> {
    let parts = held_parts(held, id)?;
    let last = parts.len().checked_sub(1)?;
    parts
        .into_iter()
        .enumerate()
        .map(|(at, part)| {
            let marks = ir::dynamic_sql::QuoteMarks {
                opens: at == 0,
                closes: at == last,
            };
            part.quoting
                .copies_text()
                .then_some(ir::dynamic_sql::RunPart {
                    quoting,
                    marks,
                    ..part
                })
        })
        .collect()
}

/// [`held_parts`], with the text decoded from SQL text the script runs
/// kept in place, its bytes counted.
pub fn held_written_parts(held: &[HeldText], id: HeldId) -> Option<Vec<WrittenPart>> {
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
        let written = match piece {
            HeldPiece::Literal(part) => vec![WrittenPart::Run(*part)],
            HeldPiece::Decoded(written) => {
                vec![WrittenPart::Decoded(std::sync::Arc::clone(written))]
            }
            HeldPiece::Break => return None,
            // A text holds only texts written before it.
            HeldPiece::Held { id, quoting } if quoting.copies_text() => {
                stack.push(held.get(id.0)?.pieces.iter());
                continue;
            }
            HeldPiece::Held { id, quoting } => quoted_parts(held, *id, *quoting)?
                .into_iter()
                .map(WrittenPart::Run)
                .collect(),
        };
        for part in written {
            bytes = bytes.saturating_add(match &part {
                WrittenPart::Run(part) => {
                    let source = part.within.unwrap_or(part.literal);
                    source.end.saturating_sub(source.start)
                }
                WrittenPart::Decoded(text) => u32::try_from(text.len()).unwrap_or(u32::MAX),
            });
            if bytes > SPLICED_LITERAL_BYTES {
                return None;
            }
            parts.push(part);
        }
    }
}

/// A text of [`literals_run_through_variables`], by its place among the
/// texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeldId(pub usize);

/// A variable's text, built of pieces ([`literals_run_through_variables`]).
pub struct HeldText {
    pub pieces: Vec<HeldPiece>,
}

/// A piece of a [`HeldText`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HeldPiece {
    /// A literal operand's text.
    Literal(ir::dynamic_sql::RunPart),
    /// The text of a literal written in SQL text the script runs, not in
    /// the script: decoded, with no place in the script.
    Decoded(std::sync::Arc<str>),
    /// Text not known here: the pieces on its two sides do not join.
    Break,
    /// A variable's text, spliced in by reference, written as `quoting` writes
    /// it: where that quotes it, its text is known whole ([`quoted_parts`]).
    Held { id: HeldId, quoting: HoleQuoting },
}

/// A part of a text held ([`held_written_parts`]).
pub enum WrittenPart {
    Run(ir::dynamic_sql::RunPart),
    Decoded(std::sync::Arc<str>),
}

/// Texts that each hold only another's that [`held_text_followed`] follows
/// at most.
const HELD_LITERAL_LINKS: usize = 16;

/// `pieces`, written in `scope`, with each variable written in them spliced
/// in by reference to the text `texts` says it holds (of `held`), marked
/// quoted where it is written quoted. A variable with no text, or written
/// quoted where its text is not known whole, is a break.
pub fn splice_variables(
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
        let (name, session, quoting) = match piece {
            TextPiece::Variable {
                name,
                quoting,
                session,
                ..
            } => (name, *session, *quoting),
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. }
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
            .filter(|id| quoting.copies_text() || quoted_parts(held, *id, quoting).is_some());
        out.pieces.push(match found {
            Some(id) => HeldPiece::Held { id, quoting },
            None => HeldPiece::Break,
        });
    }
    out
}

/// The literal the text `id` holds, where its text is one literal written
/// whole: held there, or through texts that each hold only another's
/// ([`held_text_followed`]).
pub fn held_literal(held: &[HeldText], id: HeldId) -> Option<ir::dynamic_sql::RunPart> {
    match held.get(held_text_followed(held, id)?.0)?.pieces.as_slice() {
        [HeldPiece::Literal(part)] if part.within.is_none() && part.quoting.copies_text() => {
            Some(*part)
        }
        [..] => None,
    }
}

/// The text `id` holds, through texts that each hold only another's,
/// unquoted (at most [`HELD_LITERAL_LINKS`] of them).
fn held_text_followed(held: &[HeldText], mut id: HeldId) -> Option<HeldId> {
    for _ in 0..HELD_LITERAL_LINKS {
        match held.get(id.0)?.pieces.as_slice() {
            [HeldPiece::Held { id: inner, quoting }] if quoting.copies_text() => id = *inner,
            [..] => return Some(id),
        }
    }
    None
}

/// The texts the local variables of a script are assigned, read once every
/// statement is: a variable whose every assignment is text known where it
/// is written holds one of those texts, or none yet ([`Self::texts`]).
pub struct AssignedTexts<'e> {
    /// Each variable's assignments.
    by_variable: std::collections::BTreeMap<FlowVariable, Vec<&'e ir::dynamic_sql::AssignedText>>,
    names: VariableNames<'e>,
    flows: &'e TextFlows<'e>,
    /// SQL text a statement runs sets no variable of a routine or a block
    /// ([`dialect::DynamicSqlVariables`]): only the assignments read set
    /// one.
    text_sets_none: bool,
    /// Each variable's texts, once read from no other variable's.
    read: std::cell::RefCell<std::collections::BTreeMap<FlowVariable, Option<HeldTexts>>>,
    /// The names those of each variable written as a quoted name write.
    read_names: std::cell::RefCell<std::collections::BTreeMap<FlowVariable, Option<HeldTexts>>>,
}

/// The texts a variable may hold ([`AssignedTexts::texts`]), shared by every
/// text written with it.
#[derive(Clone)]
pub(super) struct HeldTexts {
    pub(super) list: std::sync::Arc<[Vec<ir::dynamic_sql::TextPiece>]>,
    /// None of them writes a variable raw.
    known: bool,
}

impl HeldTexts {
    fn new(list: Vec<Vec<ir::dynamic_sql::TextPiece>>) -> Self {
        HeldTexts {
            known: !list.iter().any(|text| writes_variable_text(text)),
            list: list.into(),
        }
    }
}

/// The texts pieces make with the variables written in them read as each
/// text they may hold ([`AssignedTexts::spliced`]).
#[derive(Clone)]
pub(super) struct SplicedTexts(Vec<SplicedPiece>);

#[derive(Clone)]
enum SplicedPiece {
    Written(ir::dynamic_sql::TextPiece),
    /// Each text the variable written there may hold.
    Held(HeldTexts),
}

impl SplicedTexts {
    /// Whether none of the texts writes a variable raw.
    pub(super) fn known(&self) -> bool {
        self.0.iter().all(|piece| match piece {
            SplicedPiece::Written(piece) => !writes_variable_text(std::slice::from_ref(piece)),
            SplicedPiece::Held(held) => held.known,
        })
    }

    /// Each of the texts.
    pub(super) fn each(&self) -> Vec<Vec<ir::dynamic_sql::TextPiece>> {
        let mut out: Vec<Vec<ir::dynamic_sql::TextPiece>> = vec![Vec::new()];
        for piece in &self.0 {
            match piece {
                SplicedPiece::Written(piece) => {
                    for text in &mut out {
                        text.push(piece.clone());
                    }
                }
                SplicedPiece::Held(held) => {
                    out = out
                        .iter()
                        .flat_map(|before| {
                            held.list.iter().map(move |text| {
                                let mut joined = before.clone();
                                joined.extend(text.iter().cloned());
                                joined
                            })
                        })
                        .collect();
                }
            }
        }
        out
    }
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
                TextEvent::Executed(_) | TextEvent::Command { .. } => {}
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
            read_names: std::cell::RefCell::default(),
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
    ) -> Option<HeldTexts> {
        // A variable met again inside its own texts is on a cycle: it holds
        // no text known from wherever it is read, so each answer holds
        // wherever it is read.
        if let Some(read) = self.read.borrow().get(variable) {
            return read.clone();
        }
        let texts = self.texts_from(variable, seen).map(HeldTexts::new);
        self.read
            .borrow_mut()
            .insert(variable.clone(), texts.clone());
        texts
    }

    /// The names the texts of `variable` write ([`name_of`]); `None` where
    /// one of them writes none.
    fn names_held(
        &self,
        variable: &FlowVariable,
        seen: &mut Vec<FlowVariable>,
    ) -> Option<HeldTexts> {
        if let Some(read) = self.read_names.borrow().get(variable) {
            return read.clone();
        }
        let names = self.texts(variable, seen).and_then(|held| {
            let names: Option<Vec<_>> = held.list.iter().map(|text| name_of(text)).collect();
            names.map(HeldTexts::new)
        });
        self.read_names
            .borrow_mut()
            .insert(variable.clone(), names.clone());
        names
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
        let mut held = std::collections::HashSet::new();
        let mut built = 0usize;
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
                    | ir::dynamic_sql::TextPiece::QuotedName(_)
                    | ir::dynamic_sql::TextPiece::TemplateText { .. }
                    | ir::dynamic_sql::TextPiece::Verbatim(_)
                    | ir::dynamic_sql::TextPiece::Character { .. }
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
                        | ir::dynamic_sql::TextPiece::QuotedName(_)
                        | ir::dynamic_sql::TextPiece::TemplateText { .. }
                        | ir::dynamic_sql::TextPiece::Verbatim(_)
                        | ir::dynamic_sql::TextPiece::Character { .. }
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
            for pieces in spliced.each() {
                if !held.insert(pieces.clone()) {
                    continue;
                }
                built += usize::from(whole_literal(&pieces).is_none());
                out.push(pieces);
            }
            if built > SPLICED_TEXT_CHOICES.max(assigned.len()) {
                seen.pop();
                return None;
            }
        }
        seen.pop();
        out.iter()
            .all(|pieces| held_text_read(pieces))
            .then_some(out)
    }

    /// The texts `pieces`, written in `scope`, make with each variable
    /// written raw or as a quoted name in them replaced by each text it may
    /// hold ([`Self::texts`]); a variable whose texts are not known, or that
    /// would make, with another's, more than [`SPLICED_TEXT_CHOICES`]
    /// texts, stands where it is written.
    /// `None` where one is a variable `seen`, met again inside its own
    /// texts: on a cycle, the text read holds none known.
    pub(super) fn spliced(
        &self,
        pieces: &[ir::dynamic_sql::TextPiece],
        scope: VariableScope,
        seen: &mut Vec<FlowVariable>,
    ) -> Option<SplicedTexts> {
        let mut out: Vec<SplicedPiece> = Vec::new();
        // How many texts they make.
        let mut texts = 1usize;
        for piece in pieces {
            let (name, session, quoting) = match piece {
                ir::dynamic_sql::TextPiece::Variable {
                    name,
                    quoting: quoting @ (HoleQuoting::Raw | HoleQuoting::IdentQuoter),
                    session,
                    ..
                } => (name, *session, *quoting),
                ir::dynamic_sql::TextPiece::Variable {
                    quoting:
                        HoleQuoting::LitQuoter
                        | HoleQuoting::Number
                        | HoleQuoting::QuotesDoubled(_)
                        | HoleQuoting::OwnText,
                    ..
                }
                | ir::dynamic_sql::TextPiece::Literal(_)
                | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
                | ir::dynamic_sql::TextPiece::QuotedName(_)
                | ir::dynamic_sql::TextPiece::TemplateText { .. }
                | ir::dynamic_sql::TextPiece::Verbatim(_)
                | ir::dynamic_sql::TextPiece::Character { .. }
                | ir::dynamic_sql::TextPiece::Value { .. }
                | ir::dynamic_sql::TextPiece::Rewritten { .. }
                | ir::dynamic_sql::TextPiece::Choice { .. }
                | ir::dynamic_sql::TextPiece::Break => {
                    out.push(SplicedPiece::Written(piece.clone()));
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
                .and_then(|variable| match quoting {
                    HoleQuoting::Raw
                    | HoleQuoting::LitQuoter
                    | HoleQuoting::Number
                    | HoleQuoting::QuotesDoubled(_)
                    | HoleQuoting::OwnText => self.texts(&variable, seen),
                    HoleQuoting::IdentQuoter => self.names_held(&variable, seen),
                })
                .and_then(|held| {
                    let made = texts.checked_mul(held.list.len())?;
                    (texts == 1 || made <= SPLICED_TEXT_CHOICES).then_some((held, made))
                });
            out.push(match held {
                Some((held, made)) => {
                    texts = made;
                    SplicedPiece::Held(held)
                }
                None => SplicedPiece::Written(piece.clone()),
            });
        }
        Some(SplicedTexts(out))
    }
}

/// Whether the text of `pieces`, held by a variable or run, is read with
/// what each variable written raw in it holds: one literal, read once, or
/// pieces a splice may hold ([`SPLICED_TEXT_PIECES`],
/// [`SPLICED_LITERAL_BYTES`]), read at each run, so the reading stays
/// linear in the source.
pub fn held_text_read(pieces: &[ir::dynamic_sql::TextPiece]) -> bool {
    whole_literal(pieces).is_some()
        || (pieces.len() <= SPLICED_TEXT_PIECES && literal_bytes(pieces) <= SPLICED_LITERAL_BYTES)
}

/// The bytes of the literals `pieces` write.
fn literal_bytes(pieces: &[ir::dynamic_sql::TextPiece]) -> u32 {
    pieces
        .iter()
        .map(|piece| match piece {
            ir::dynamic_sql::TextPiece::Literal(span)
            | ir::dynamic_sql::TextPiece::QuotedLiteral(span)
            | ir::dynamic_sql::TextPiece::QuotedName(span) => span.end.saturating_sub(span.start),
            ir::dynamic_sql::TextPiece::TemplateText { .. }
            | ir::dynamic_sql::TextPiece::Verbatim(_)
            | ir::dynamic_sql::TextPiece::Character { .. }
            | ir::dynamic_sql::TextPiece::Variable { .. }
            | ir::dynamic_sql::TextPiece::Value { .. }
            | ir::dynamic_sql::TextPiece::Rewritten { .. }
            | ir::dynamic_sql::TextPiece::Choice { .. }
            | ir::dynamic_sql::TextPiece::Break => 0,
        })
        .sum()
}

/// Whether `pieces` write a variable's text, raw or as a quoted name, at any
/// depth: what the text they make names is not known without it. Written as a
/// quoted literal it is a value, whatever it holds.
pub fn writes_variable_text(pieces: &[ir::dynamic_sql::TextPiece]) -> bool {
    ir::dynamic_sql::flattened(pieces)
        .into_iter()
        .any(|piece| match piece {
            ir::dynamic_sql::TextPiece::Variable { quoting, .. } => match quoting {
                HoleQuoting::Raw | HoleQuoting::IdentQuoter => true,
                HoleQuoting::LitQuoter
                | HoleQuoting::Number
                | HoleQuoting::QuotesDoubled(_)
                | HoleQuoting::OwnText => false,
            },
            ir::dynamic_sql::TextPiece::Literal(_)
            | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
            | ir::dynamic_sql::TextPiece::QuotedName(_)
            | ir::dynamic_sql::TextPiece::TemplateText { .. }
            | ir::dynamic_sql::TextPiece::Verbatim(_)
            | ir::dynamic_sql::TextPiece::Character { .. }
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
pub fn routine_names(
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

/// The text `pieces` make written as a quoted name, where they are one literal
/// written whole.
fn name_of(pieces: &[ir::dynamic_sql::TextPiece]) -> Option<Vec<ir::dynamic_sql::TextPiece>> {
    whole_literal(pieces).map(|literal| vec![ir::dynamic_sql::TextPiece::QuotedName(literal)])
}

/// The literal `pieces` are, where they are one literal run whole.
pub fn whole_literal(pieces: &[ir::dynamic_sql::TextPiece]) -> Option<lexer::token::Span> {
    use ir::dynamic_sql::TextPiece;
    match pieces {
        [TextPiece::Literal(literal)] => Some(*literal),
        [TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Variable { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break]
        | []
        | [_, _, ..] => None,
    }
}
