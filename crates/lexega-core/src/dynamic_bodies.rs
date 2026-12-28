// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The SQL text a script runs as string literals, read by the script's fold:
//! decoded, lexed, parsed and budgeted ([`DynamicBodies`]), the texts a run
//! builds, and what a body's parse holds.

use crate::context_fold::held_texts::whole_literal;
use crate::context_fold::namespace::{namespace_set, NamespaceSet, Naming, StatementPlace};
use crate::context_fold::steps::{TextPlace, TextSteps};
use crate::context_fold::text_effects::{text_session_kept, TextCalls};
use crate::flatten::{flat_stmts_for_rules, flatten_stmts_for_rules};
use crate::pipeline::analyze_with_run_bodies;
use crate::routines::script_synonyms;
use crate::script_reader::{FoldReader, RunsFold};
use crate::secrets::{masked_in_literal, standalone_plan_secrets, text_secrets};
use crate::statement_coverage::{coverage_class, unparsed_spans, CoverageClass};
use crate::statement_runs::{is_routine_body, statements_run_in_place};
use crate::{analyzer, ast, dialect, facts, ir, lexer, parser, template, IdentKey};

/// What one routine body, or the script's top-level statements, may spend
/// reading the SQL text its statements run, the text that text runs in turn
/// included ([`BudgetScope`]): bodies parsed, their decoded bytes, and
/// statements reporting the findings of a body they run. A file of many
/// routines reads each as a file of that routine alone. The depth bound
/// caps nesting but not total work: a body fanning out to K bodies, each
/// fanning out to K more, would read K^N bodies; the body and byte counts
/// bound that fan-out independent of depth, each body inside SQL text the
/// script runs charged once, when it is parsed or, a text the script
/// builds, when it is analysed. A literal the script writes is read once,
/// and is not charged. Far above any legitimate script.
#[derive(Debug, Clone, Copy)]
struct BodyBudget {
    bodies: u32,
    bytes: u64,
    sinks: u32,
}

/// Whose [`BodyBudget`] a statement's SQL text spends: the script's
/// top-level statements', or the body of the routine of the script, by its
/// place among the routines, that holds the statement innermost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum BudgetScope {
    #[default]
    Script,
    Routine(usize),
}

impl BodyBudget {
    /// Levels of dynamic SQL inside dynamic SQL parsed.
    const MAX_DEPTH: usize = 3;

    /// Charge one body of `text`'s length: `false` past the budget, where
    /// nothing is charged.
    fn charge(&mut self, text: &str) -> bool {
        let bytes = text.len() as u64;
        if self.bodies == 0 || self.bytes < bytes {
            return false;
        }
        self.bodies -= 1;
        self.bytes -= bytes;
        true
    }

    /// Charge one statement reporting the findings of a body it runs:
    /// `false` past the budget.
    fn charge_sink(&mut self) -> bool {
        if self.sinks == 0 {
            return false;
        }
        self.sinks -= 1;
        true
    }

    const FULL: BodyBudget = BodyBudget {
        bodies: 256,
        bytes: 2_000_000,
        sinks: 256,
    };
}

/// What a reading of the SQL text a script runs keeps beyond what each text
/// does to the session ([`DynamicBodies`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct Keep {
    /// The secrets and binds of each text, which every report masks.
    pub masking: bool,
    /// The parse of each literal read, for the relation reading to decide
    /// what the text writes where a statement runs it, until that reading
    /// drops it.
    pub held: bool,
    /// Each literal read that holds a statement, with its fold and the
    /// text it runs in turn, for its analysis
    /// ([`DynamicBodies::analyze_literal`]).
    pub analysis: bool,
}

/// Whether a reading keeps the statements of SQL text built of pieces, as
/// the text's own fold reads them ([`DynamicBodies::text_steps`]): kept for
/// the text a statement of the script runs, which a reading along its paths
/// reads, or a call binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltSteps {
    Kept,
    NotKept,
}

impl Keep {
    /// Whether anything beyond what each text does to the session is kept.
    fn beyond_namespace(self) -> bool {
        self.masking || self.held || self.analysis
    }
}

/// The SQL text a script runs as string literals, read by the script's fold
/// statement by statement, each literal once where it is first run, its
/// text parsed once for everything the reading takes of it: what it does to
/// the session, its comments, its statements that do not parse, the secret
/// values written in it and, as the reading keeps them (`Keep`), its
/// parse, for the relation reading to decide what it writes where it runs,
/// and its text for its analysis, which parses it again
/// ([`Self::analyze_literal`]). The literals the text of each runs in turn
/// are read by the text's own fold, to three levels, and every level spends
/// one budget: a text past it, or past the depth, is not parsed. The texts
/// the script and that SQL build are parsed through it too, each parse
/// shared by the readers that hold it ([`Self::built`]).
pub struct DynamicBodies {
    /// Levels of dynamic SQL this reading is inside of.
    pub depth: usize,
    /// What every level of the run shares.
    pub run: std::rc::Rc<RunReading>,
    /// What the reading keeps beyond what each text does to the session.
    pub keep: Keep,
    pub(crate) unparsed: Vec<lexer::token::Span>,
    /// Each literal the script runs a run of which was read, by its span:
    /// the parts of it a report masks where it quotes the literal's SQL
    /// text, as that text's own statements are quoted.
    run_texts: std::collections::BTreeMap<(u32, u32), Vec<lexer::token::Span>>,
    /// The comments the lexer reads in the SQL text each literal the script
    /// runs makes (its own decoded, or that of a run of literal operands
    /// joined), mapped back onto the source.
    pub(crate) comment_spans: Vec<lexer::token::Span>,
    /// Each literal the script runs whole whose text was parsed, by its
    /// span, where the reading keeps its parse or its text.
    pub read: std::collections::BTreeMap<(u32, u32), RunBody>,
    /// The names the text of each literal a statement of the script runs
    /// whole gives, the texts it runs in turn included, as decided where a
    /// relation reading met a statement running it, by the literal's span.
    pub run_names:
        std::cell::RefCell<std::collections::BTreeMap<(u32, u32), facts::secrets::ColumnNames>>,
    /// The synonyms in force over the text this reading reads: those in
    /// force where a statement one level out runs it, then the text's own,
    /// which its fold, or the reading that makes it with no fold, adds.
    pub(crate) synonyms: ir::dynamic_sql::ScriptSynonyms,
    /// Where the text this reading reads stands in for a value that may be
    /// any text, which the script that builds it writes there when it runs,
    /// with how many strings one inside the other its quotes are doubled for
    /// ([`ir::dynamic_sql::HoleQuoting::QuotesDoubled`]). In order, none
    /// overlapping another.
    any_text: Vec<(lexer::token::Span, u8)>,
    /// Each literal the script runs whole, by its span, with the
    /// placeholders its text writes where a statement of it takes a
    /// secret's value, and how what takes it is named: the value bound there
    /// is a secret.
    pub(crate) run_binds:
        std::collections::BTreeMap<(u32, u32), Vec<(BindKey, lexega_syntax::secrets::Naming)>>,
    /// Each literal the script runs whole that was met, by its span, with
    /// whether its text was read for analysis: each is read once.
    met: std::collections::BTreeMap<(u32, u32), Result<(), BodyNotRead>>,
    /// What the text of each literal met does to the session, by its span.
    literal_effects: std::collections::BTreeMap<(u32, u32), NamespaceSet>,
    /// What the text of each literal met and parsed may call,
    /// by its span.
    literal_calls: std::collections::BTreeMap<(u32, u32), TextCalls>,
    /// What the text each statement met runs does to the session, by the
    /// statement's span.
    effects: std::collections::BTreeMap<(u32, u32), NamespaceSet>,
    /// What the text each statement met runs, read, may call,
    /// by the statement's span.
    calls: std::collections::BTreeMap<(u32, u32), TextCalls>,
    /// The statements of the text of each literal met and parsed, where the
    /// walk of the script's paths reads them ([`reads_text_statements`]),
    /// by its span.
    literal_walks:
        std::collections::BTreeMap<(u32, u32), std::sync::Arc<crate::statement_runs::OwnBody>>,
    /// What each SQL text built from pieces that a statement runs does
    /// ([`Self::text_effect`]), by the statement's start, the text and the
    /// spans of its values not known; `None` where it is not read. Each is
    /// parsed and read once, whatever pieces write it.
    text_reads: std::collections::BTreeMap<TextKey, Option<TextRead>>,
    /// The texts each statement met runs, each one the statement may run,
    /// with its statements where a reading along the script's paths reads them
    /// ([`reads_text_statements`]): none for a text not read, or whose
    /// statements that reading does not read.
    walks: std::collections::BTreeMap<
        (u32, u32),
        Vec<Option<std::sync::Arc<crate::statement_runs::OwnBody>>>,
    >,
    /// The statements of each text built of pieces whose walk the reading
    /// keeps them for ([`BuiltSteps::Kept`]), as the text's fold reads them.
    built_steps: Vec<TextSteps>,
    /// Each literal of a run of literal operands, decoded once.
    decoded: DecodedLiterals,
}

/// A placeholder of SQL text a statement runs, as the statement binds a
/// value to it: the `n`th `?` (from 0), `$n` or `:n` (from 1), or a name
/// (`@p`, `:p`), its sigil left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindKey {
    Position(usize),
    Number(usize),
    Name(IdentKey),
}

impl BindKey {
    /// The placeholder written at `at` of `text`, whose tokens are
    /// `tokens`; `None` where none is written there.
    pub(crate) fn at(text: &str, tokens: &[lexer::Token], at: lexer::token::Span) -> Option<Self> {
        let written = text.get(at.start as usize..at.end as usize)?;
        if written == "?" {
            let before = tokens
                .iter()
                .take_while(|token| token.span.start < at.start)
                .filter(|token| {
                    matches!(token.kind, lexer::TokenKind::Placeholder)
                        && text.get(token.span.start as usize..token.span.end as usize) == Some("?")
                })
                .count();
            return Some(Self::Position(before));
        }
        let rest = written
            .strip_prefix('$')
            .or_else(|| written.strip_prefix(':'))
            .or_else(|| written.strip_prefix('@'))?;
        match rest.parse::<usize>() {
            Ok(number) => Some(Self::Number(number)),
            Err(_) if !rest.is_empty() => Some(Self::Name(IdentKey::new_as(
                rest,
                crate::dialect::NameKind::Column,
            ))),
            Err(_) => None,
        }
    }

    /// Where the value of `values`, the values a statement binds in order
    /// with the name each is bound under, bound to this placeholder is
    /// written.
    pub(crate) fn bound(
        &self,
        values: &[(Option<IdentKey>, lexer::token::Span)],
    ) -> Option<lexer::token::Span> {
        self.value_in(values).copied()
    }

    /// The one of `values`, those a statement binds in order with the name
    /// each is bound under, bound to this placeholder.
    pub fn value_in<'v, V>(&self, values: &'v [(Option<IdentKey>, V)]) -> Option<&'v V> {
        match self {
            Self::Position(at) => values.get(*at),
            Self::Number(number) => number.checked_sub(1).and_then(|at| values.get(at)),
            Self::Name(name) => values
                .iter()
                .find(|(bound, _)| bound.as_ref() == Some(name)),
        }
        .map(|(_, value)| value)
    }
}

/// The placeholders of the SQL text `text` written in `within`, each by the
/// key its statements read it under among the text's variables
/// ([`ir::variable::marker_key`], [`ir::dynamic_sql::variable_key`]).
pub fn placeholders_in(
    text: &str,
    within: lexer::token::Span,
    dialect: &dyn dialect::Dialect,
) -> Vec<(IdentKey, BindKey)> {
    let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
    let mut found = Vec::new();
    let mut unnamed = 0;
    for (at, token) in tokens.iter().enumerate() {
        let whole = is_at_variable(token)
            || matches!(
                token.kind,
                lexer::TokenKind::Placeholder
                    | lexer::TokenKind::Literal(lexer::LiteralKind::Parameter)
            );
        // `:p` and `:1`, the name or number written against the colon.
        let after_colon = matches!(
            token.kind,
            lexer::TokenKind::Punctuation(lexer::Punctuation::Colon)
        )
        .then(|| tokens.get(at + 1))
        .flatten()
        .filter(|next| next.span.start == token.span.end);
        let end = match (whole, after_colon) {
            (true, _) => token.span.end,
            (false, Some(next)) => next.span.end,
            (false, None) => continue,
        };
        let written = lexer::token::Span {
            start: token.span.start,
            end,
        };
        if written.start < within.start || within.end < written.end {
            continue;
        }
        let Some(name) = text.get(written.start as usize..written.end as usize) else {
            continue;
        };
        let bind = if name == "?" {
            unnamed += 1;
            Some(BindKey::Position(unnamed - 1))
        } else {
            BindKey::at(text, &tokens, written)
        };
        let key = ir::variable::marker_key(name, written.start)
            .unwrap_or_else(|| ir::dynamic_sql::variable_key(name));
        found.extend(bind.map(|bind| (key, bind)));
    }
    found
}

/// The parameters the list `list` of `sp_executesql` declares (`N'@a int, @b
/// nvarchar(50) OUTPUT'`), in order, each by its name without its sigil.
fn listed_parameters(list: &str) -> Vec<IdentKey> {
    let tokens =
        crate::ir::normalize::tokenize_in_force(list, &*crate::ir::normalize::dialect_in_force())
            .tokens;
    // A type or a default holds no `@name`: each one written is a parameter.
    tokens
        .iter()
        .filter(|token| is_at_variable(token))
        .filter_map(|token| list.get(token.span.start as usize..token.span.end as usize))
        .map(placeholder_name)
        .collect()
}

/// Whether `token` is a name written `@name`.
fn is_at_variable(token: &lexer::Token) -> bool {
    matches!(
        token.kind,
        lexer::TokenKind::Identifier {
            kind: lexer::token::IdentifierKind::AtVariable,
            ..
        }
    )
}

/// The name of the placeholder or parameter written `written`, its sigil
/// left out.
fn placeholder_name(written: &str) -> IdentKey {
    IdentKey::new_as(
        written.trim_start_matches(['@', ':']),
        crate::dialect::NameKind::Column,
    )
}

/// The values `stmt`, a statement of `src` that runs SQL text or a
/// statement the script prepares, binds to the text's placeholders, in
/// order, each where it is written with the name it is bound under
/// ([`bound_arguments`]).
pub fn bound_values(stmt: &ast::AstStmt, src: &str) -> Vec<(Option<IdentKey>, lexer::token::Span)> {
    bound_arguments(stmt, src)
        .into_iter()
        .map(|(name, value)| (name, value.span()))
        .collect()
}

/// The expressions `stmt`, a statement of `src` that runs SQL text or a
/// statement the script prepares, binds to the text's placeholders, in
/// order, each with the name it is bound under: `EXECUTE … USING`'s, the
/// arguments `sp_executesql` passes after its parameter list, by name or in
/// the list's order, the values after the text of T-SQL's dynamic `EXEC (…)`,
/// and those an `EXECUTE` of a prepared statement passes.
pub fn bound_arguments<'a>(
    stmt: &'a ast::AstStmt,
    src: &str,
) -> Vec<(Option<IdentKey>, &'a ast::AstExpr)> {
    let name = |span: lexer::token::Span| {
        src.get(span.start as usize..span.end as usize)
            .map(placeholder_name)
    };
    use ast::AstRun;
    match stmt.run() {
        Some(AstRun::Text(run)) => run
            .using
            .iter()
            .map(|arg| {
                (
                    arg.alias.as_ref().and_then(|alias| name(alias.ident.span)),
                    &arg.expr,
                )
            })
            .collect(),
        Some(AstRun::Exec(exec)) => {
            let args = exec.args.as_deref().unwrap_or_default();
            match exec.called_name_span() {
                Some(_) => {
                    let listed = args
                        .get(1)
                        .and_then(|list| {
                            let span = list.value.span();
                            src.get(span.start as usize..span.end as usize)
                        })
                        .and_then(ir::span_extract::string_literal_value)
                        .map(|list| listed_parameters(&list))
                        .unwrap_or_default();
                    args.iter()
                        .skip(2)
                        .enumerate()
                        .filter_map(|(at, arg)| {
                            let bound = match &arg.name {
                                Some(bound) => name(bound.span),
                                None => listed.get(at).cloned(),
                            };
                            Some((Some(bound?), &arg.value))
                        })
                        .collect()
                }
                None => args.iter().skip(1).map(|arg| (None, &arg.value)).collect(),
            }
        }
        // Text not read binds no value it reads.
        Some(AstRun::Prepared(execute)) => execute
            .args
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|arg| (None, arg))
            .collect(),
        // A call's arguments are its routine's parameters'; the others bind none.
        Some(AstRun::Call(_) | AstRun::Prepare(_) | AstRun::QueryRows(_) | AstRun::File(_))
        | None => Vec::new(),
    }
}

/// The text of a string literal a script runs, decoded once, with what the
/// reading took of its parse, and the parse itself while the reading holds
/// it: its analysis parses the text again.
pub struct RunBody {
    pub text: String,
    /// The offset in the literal of each byte of `text`, and of its end.
    map: Vec<u32>,
    fold: Box<dyn RunsFold>,
    /// The literals the text runs in turn.
    pub bodies: DynamicBodies,
    /// The text's parse, until the relation reading drops it: its spans are
    /// of the text as it reads ([`ast::AstScript::text`]).
    pub parse: Option<ast::AstScript>,
    /// Whether the text holds a statement that parses, cut from the rest
    /// where the literal cuts it ([`holds_a_statement`]): only such a text
    /// is analysed.
    pub analysable: bool,
}

/// What every level of one run's reading shares: the dialect it reads as,
/// its budget, the texts it builds, parsed, and the texts every report of
/// the run withholds.
pub struct RunReading {
    pub dialect: dialect::DialectRef,
    /// What each routine body, and the script's top-level statements, have
    /// left to spend.
    budgets: std::cell::RefCell<std::collections::BTreeMap<BudgetScope, BodyBudget>>,
    /// Whose budget the statement read now spends.
    scope: std::cell::Cell<BudgetScope>,
    built: BuiltTexts,
    /// The bytes read of [`JUDGED_BYTES`].
    judged: std::cell::Cell<usize>,
    withheld: template::WithheldTexts,
    /// How the fold of each text the run reads is read.
    pub(crate) reader: &'static dyn FoldReader,
    /// What an analysis keeps for the run ([`DynamicBodies::kept`]).
    kept: std::cell::OnceCell<Box<dyn std::any::Any>>,
}

impl RunReading {
    /// `charge` applied to the budget of the statement read now.
    fn spend(&self, charge: impl FnOnce(&mut BodyBudget) -> bool) -> bool {
        let mut budgets = self.budgets.borrow_mut();
        charge(budgets.entry(self.scope.get()).or_insert(BodyBudget::FULL))
    }

    /// What the statement read now has left to spend.
    #[cfg(test)]
    fn left(&self) -> BodyBudget {
        self.budgets
            .borrow()
            .get(&self.scope.get())
            .copied()
            .unwrap_or(BodyBudget::FULL)
    }
}

/// What SQL text a statement runs, read, does to the session, what it may
/// call, and its statements where a reading along the script's paths reads them
/// ([`DynamicBodies::text_effect`]).
type TextRead = (
    NamespaceSet,
    TextCalls,
    Option<std::sync::Arc<crate::statement_runs::OwnBody>>,
);

/// A statement's start, the SQL text it runs, and the spans of the text's
/// values not known.
type TextKey = (u32, String, Vec<(u32, u32)>);

/// The analysis of the text a literal runs, the text, the offset in the
/// literal of each of its bytes and of its end, and the span in the text of
/// each secret the analysis found ([`DynamicBodies::analyze_literal`]).
pub type LiteralAnalysis<'a> = (
    analyzer::AnalysisReport,
    &'a str,
    &'a [u32],
    Vec<lexer::token::Span>,
);

/// A text the script or the SQL it runs builds, parsed
/// ([`DynamicBodies::built`]).
pub struct BuiltText {
    text: String,
    /// Where it holds a value the run does not know, each a hole marker.
    unknown: Vec<lexer::token::Span>,
    /// Its parse; `None` where it does not parse.
    script: Option<ast::AstScript>,
}

impl BuiltText {
    /// The statement the text parses to, where it is exactly one statement
    /// and that statement parses.
    pub fn single_statement(&self) -> Option<&ast::AstStmt> {
        match self.script.as_ref()?.stmts.as_slice() {
            [stmt] if !stmt.is_unread() => Some(stmt),
            [..] => None,
        }
    }

    /// The statements the text parses to, where it holds at least one and
    /// each parses.
    pub fn statements(&self) -> Option<&[ast::AstStmt]> {
        let stmts = self.script.as_ref()?.stmts.as_slice();
        (!stmts.is_empty() && !stmts.iter().any(ast::AstStmt::is_unread)).then_some(stmts)
    }
}

/// Bytes of built text one run holds. Past it a text is not read: a reader
/// of it learns nothing of its statements.
const BUILT_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Bytes of the texts the texts a run runs may be, one read for each branch
/// and choice that writes it, that are read to tell whether a value can
/// leave its place in one. Past it none is told to hold.
const JUDGED_BYTES: usize = 256 * 1024 * 1024;

/// The texts one run builds, found by a hash of the text four bits a
/// level, each with the parse its readers hold. Insert-only.
#[derive(Default)]
struct BuiltTexts {
    root: BuiltSlots,
    /// Bytes of text held, of [`BUILT_TEXT_BYTES`].
    held: std::cell::Cell<usize>,
}

#[derive(Default)]
struct BuiltSlots([std::cell::OnceCell<Box<BuiltNode>>; 16]);

struct BuiltNode {
    text: String,
    /// What of the text is known only when the script runs.
    unknown: Vec<lexer::token::Span>,
    /// The text's parse, while a reader holds it.
    parse: std::cell::RefCell<std::rc::Weak<BuiltText>>,
    /// The texts whose hash this node's path also leads to.
    below: BuiltSlots,
}

impl BuiltTexts {
    /// The parse of `text` around `unknown`: the one a reader holds, else
    /// made by `parse`; `None` where they are met first past
    /// [`BUILT_TEXT_BYTES`].
    fn get_or_parse(
        &self,
        text: &str,
        unknown: &[lexer::token::Span],
        parse: &dyn Fn(&str) -> Option<ast::AstScript>,
    ) -> Option<std::rc::Rc<BuiltText>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut hasher);
        let mut hash = hasher.finish();
        let mut slots = &self.root;
        loop {
            let slot = &slots.0[(hash & 0xF) as usize];
            let node = match slot.get() {
                Some(node) => node,
                None => {
                    let held = self.held.get() + text.len();
                    if held > BUILT_TEXT_BYTES {
                        return None;
                    }
                    self.held.set(held);
                    slot.get_or_init(|| {
                        Box::new(BuiltNode {
                            text: text.to_string(),
                            unknown: unknown.to_vec(),
                            parse: std::cell::RefCell::default(),
                            below: BuiltSlots::default(),
                        })
                    })
                }
            };
            if node.text == text && node.unknown == unknown {
                if let Some(held) = node.parse.borrow().upgrade() {
                    return Some(held);
                }
                let built = std::rc::Rc::new(BuiltText {
                    text: text.to_string(),
                    unknown: unknown.to_vec(),
                    script: parse(text),
                });
                *node.parse.borrow_mut() = std::rc::Rc::downgrade(&built);
                return Some(built);
            }
            slots = &node.below;
            hash >>= 4;
        }
    }
}

impl DynamicBodies {
    /// A reading of no SQL text yet, under `dialect`, with the whole
    /// budget, keeping `keep`, each report of what it reads withholding
    /// `withheld`: the script's fold reads its text, and `reader` reads the
    /// fold of each text it runs.
    pub fn reading(
        dialect: &dialect::DialectRef,
        withheld: &template::WithheldTexts,
        keep: Keep,
        reader: &'static dyn FoldReader,
    ) -> Self {
        let run = std::rc::Rc::new(RunReading {
            dialect: dialect.clone(),
            budgets: std::cell::RefCell::default(),
            scope: std::cell::Cell::new(BudgetScope::Script),
            built: BuiltTexts::default(),
            judged: std::cell::Cell::new(0),
            withheld: withheld.clone(),
            reader,
            kept: std::cell::OnceCell::new(),
        });
        Self::at(0, run, keep)
    }

    /// A reading of no SQL text, under `dialect`: what it lends is the parse
    /// of each text built ([`Self::built`]), for an analysis of text no
    /// script runs (a routine another script of a run defines), each report
    /// of it withholding `withheld`.
    pub fn lending(
        dialect: &dialect::DialectRef,
        withheld: &template::WithheldTexts,
        reader: &'static dyn FoldReader,
    ) -> Self {
        Self::reading(dialect, withheld, Keep::default(), reader)
    }

    /// Whether this reading is of SQL text a script runs, not of a script.
    pub(crate) fn reads_text(&self) -> bool {
        self.depth > 0
    }

    /// The reading of SQL text one level inside the text this reading is of.
    fn child(&self) -> Self {
        Self::at(self.depth + 1, self.run.clone(), self.keep)
    }

    pub fn at(depth: usize, run: std::rc::Rc<RunReading>, keep: Keep) -> Self {
        Self {
            depth,
            run,
            keep,
            unparsed: Vec::new(),
            run_texts: std::collections::BTreeMap::new(),
            comment_spans: Vec::new(),
            read: std::collections::BTreeMap::new(),
            run_names: std::cell::RefCell::default(),
            run_binds: std::collections::BTreeMap::new(),
            synonyms: ir::dynamic_sql::ScriptSynonyms::default(),
            any_text: Vec::new(),
            met: std::collections::BTreeMap::new(),
            literal_effects: std::collections::BTreeMap::new(),
            literal_calls: std::collections::BTreeMap::new(),
            effects: std::collections::BTreeMap::new(),
            calls: std::collections::BTreeMap::new(),
            literal_walks: std::collections::BTreeMap::new(),
            text_reads: std::collections::BTreeMap::new(),
            walks: std::collections::BTreeMap::new(),
            built_steps: Vec::new(),
            decoded: DecodedLiterals::new(),
        }
    }

    /// What an analysis keeps for as long as the run lasts, empty until it
    /// first asks; `None` where the run keeps a value of another type.
    pub fn kept<T: Default + 'static>(&self) -> Option<&T> {
        self.run
            .kept
            .get_or_init(|| Box::new(T::default()))
            .downcast_ref()
    }

    /// Whether the run may read `bytes` more of the texts a text it runs may
    /// be, spending them: `false` past `JUDGED_BYTES`.
    pub fn may_judge(&self, bytes: usize) -> bool {
        let spent = self.run.judged.get().saturating_add(bytes);
        if spent > JUDGED_BYTES {
            return false;
        }
        self.run.judged.set(spent);
        true
    }

    /// This reading, of a text that holds at each of `any_text` a value that may
    /// be any text ([`Self::any_text`]).
    pub(crate) fn around(mut self, any_text: &[(lexer::token::Span, u8)]) -> Self {
        let mut values = any_text.to_vec();
        values.sort_by_key(|(span, _)| (span.start, span.end));
        for (span, strings) in values {
            match self.any_text.last_mut() {
                Some((last, held)) if span.start < last.end => {
                    last.end = last.end.max(span.end);
                    *held = strings.min(*held);
                }
                Some(_) | None => self.any_text.push((span, strings)),
            }
        }
        self
    }

    /// The values that may be any text in what is written at `at` of the text
    /// this reading reads, each with how many strings its quotes are doubled
    /// for.
    pub fn any_text_in(&self, at: lexer::token::Span) -> &[(lexer::token::Span, u8)] {
        let first = self
            .any_text
            .partition_point(|(value, _)| value.end <= at.start);
        let past = self
            .any_text
            .partition_point(|(value, _)| value.start < at.end);
        self.any_text.get(first..past).unwrap_or_default()
    }

    /// [`Self::any_text_in`] the literal at `literal`, as its text, whose bytes
    /// `map` places in it, holds them: written in one string less.
    fn any_text_of(
        &self,
        literal: lexer::token::Span,
        map: &[u32],
    ) -> Vec<(lexer::token::Span, u8)> {
        let place = |at: u32| {
            let within = at.saturating_sub(literal.start);
            u32::try_from(map.partition_point(|&byte| byte < within)).unwrap_or(u32::MAX)
        };
        self.any_text_in(literal)
            .iter()
            .map(|(value, strings)| {
                let span = lexer::token::Span {
                    start: place(value.start),
                    end: place(value.end),
                };
                (span, strings.saturating_sub(1))
            })
            .collect()
    }

    /// The synonyms in force over the text this reading reads, the text's
    /// own included once its fold has read it.
    pub fn synonyms(&self) -> &ir::dynamic_sql::ScriptSynonyms {
        &self.synonyms
    }

    /// Each literal the script runs a run of which was read, with the parts
    /// of it a report masks where it quotes the literal's SQL text.
    pub(crate) fn run_texts(
        &self,
    ) -> impl Iterator<Item = (lexer::token::Span, &[lexer::token::Span])> {
        self.run_texts.iter().map(|((start, end), masked)| {
            (
                lexer::token::Span {
                    start: *start,
                    end: *end,
                },
                masked.as_slice(),
            )
        })
    }

    /// Notes what a report masks of the literal at `literal` where one run
    /// of it, read, is quoted: what every run read finds is masked.
    fn note_run_text(&mut self, literal: lexer::token::Span, masked: Vec<lexer::token::Span>) {
        self.run_texts
            .entry((literal.start, literal.end))
            .or_default()
            .extend(masked);
    }

    /// `text`, a value written into SQL text the script runs, as a report
    /// quotes it: as written, each value the run withholds that it uses as
    /// a value masked (`text_secrets`).
    pub fn quoted_operand(&self, text: &str) -> String {
        text_secrets(
            None,
            text,
            self.run.dialect.as_ref(),
            None,
            &self.run.withheld,
        )
        .quote_fixed(text)
    }

    /// The render of `text`, SQL text this reading reads, for its analysis:
    /// as written, withholding what the run withholds.
    fn body_render(&self, text: String) -> template::RenderArtifacts {
        template::RenderArtifacts {
            withheld: self.run.withheld.clone(),
            ..template::RenderArtifacts::raw(text)
        }
    }

    /// Read the SQL text the statement at `statement`, of `src`, runs as
    /// `pieces`: each literal of it not yet read, as written, and what the
    /// text does to the session, once per statement; what of that lasts
    /// past the statement is the dialect's ([`NamespaceSet::lasting`]).
    /// What the text may call is noted where it is read
    /// ([`Self::text_calls`]). A value whose text is not known stands where
    /// it is written; text that is not read changes nothing. A text built of
    /// pieces keeps its statements as `steps` says.
    pub(crate) fn read_statement(
        &mut self,
        statement: lexer::token::Span,
        pieces: &[ir::dynamic_sql::TextPiece],
        src: &str,
        steps: BuiltSteps,
    ) -> NamespaceSet {
        let key = (statement.start, statement.end);
        if let Some(effect) = self.effects.get(&key) {
            return effect.clone();
        }
        let (effect, calls, walks) = self.read_pieces(statement.start, pieces, src, steps);
        if let Some(calls) = calls {
            self.calls.insert(key, calls);
        }
        self.effects.insert(key, effect.clone());
        self.walks.insert(key, walks);
        effect
    }

    /// Read the SQL text the statement at `statement`, of `src`, runs where
    /// the variables written raw in it hold texts known where they are
    /// assigned, a value not known standing where it is written: one of
    /// `texts`, or, where `none_yet`, none where a variable holds no text
    /// yet. What the text
    /// does to the session is what each of them does alike
    /// ([`NamespaceSet::either`]); what it may call, what any of them read
    /// may ([`Self::text_calls`]). Read again in place of the reading of
    /// the variable written raw ([`Self::read_statement`]).
    pub(crate) fn read_statement_texts(
        &mut self,
        statement: lexer::token::Span,
        texts: &[Vec<ir::dynamic_sql::TextPiece>],
        none_yet: bool,
        src: &str,
        steps: BuiltSteps,
    ) -> NamespaceSet {
        // Where `none_yet`, a variable that may hold no text yet runs none.
        let mut effects = match none_yet {
            true => vec![NamespaceSet::default()],
            false => Vec::new(),
        };
        let mut calls: Option<TextCalls> = None;
        let mut walks = match none_yet {
            true => vec![None],
            false => Vec::new(),
        };
        for pieces in texts {
            let (effect, read, walked) = self.read_pieces(statement.start, pieces, src, steps);
            effects.push(effect);
            walks.extend(walked);
            if let Some(read) = read {
                calls.get_or_insert_with(TextCalls::default).add(&read);
            }
        }
        let effect = NamespaceSet::either(effects);
        let key = (statement.start, statement.end);
        match calls {
            Some(calls) => self.calls.insert(key, calls),
            None => self.calls.remove(&key),
        };
        self.effects.insert(key, effect.clone());
        self.walks.insert(key, walks);
        effect
    }

    /// What the SQL text of `pieces`, run by a statement at `at` of `src`,
    /// does to the session and may call ([`Self::read_statement`]), each
    /// literal of it not yet read read as written. A value that is one of
    /// several texts written alone is each of them, read alike
    /// ([`NamespaceSet::either`]). Calls `None` where no text was read.
    fn read_pieces(
        &mut self,
        at: u32,
        pieces: &[ir::dynamic_sql::TextPiece],
        src: &str,
        steps: BuiltSteps,
    ) -> (
        NamespaceSet,
        Option<TextCalls>,
        Vec<Option<std::sync::Arc<crate::statement_runs::OwnBody>>>,
    ) {
        let alternatives = ir::dynamic_sql::alternatives(pieces);
        if let [one] = alternatives.as_slice() {
            let (effect, calls, walk) = self.read_text(at, one, src, steps);
            return (effect, calls, vec![walk]);
        }
        let mut effects = Vec::new();
        let mut calls: Option<TextCalls> = None;
        let mut walks = Vec::new();
        for pieces in alternatives {
            let (effect, read, walk) = self.read_text(at, pieces, src, steps);
            effects.push(effect);
            walks.push(walk);
            if let Some(read) = read {
                calls.get_or_insert_with(TextCalls::default).add(&read);
            }
        }
        (NamespaceSet::either(effects), calls, walks)
    }

    /// [`Self::read_pieces`] of one text: a literal written whole read as
    /// it is, else the text with each value not known standing where it is
    /// written ([`Self::text_effect`]), with the statements of it a reading
    /// along the script's paths reads. Text not read changes nothing.
    fn read_text(
        &mut self,
        at: u32,
        pieces: &[ir::dynamic_sql::TextPiece],
        src: &str,
        steps: BuiltSteps,
    ) -> (
        NamespaceSet,
        Option<TextCalls>,
        Option<std::sync::Arc<crate::statement_runs::OwnBody>>,
    ) {
        let mut own = None;
        for executed in ir::dynamic_sql::executed_literals(pieces) {
            own = self.read_literal(&executed, src, true);
        }
        match whole_literal(pieces) {
            Some(literal) => {
                let key = (literal.start, literal.end);
                (
                    own.unwrap_or_default(),
                    self.literal_calls.get(&key).cloned(),
                    self.literal_walks.get(&key).cloned(),
                )
            }
            None => match self.text_effect(pieces, src, at, steps) {
                Some((effect, calls, walk)) => (effect, Some(calls), walk),
                None => (NamespaceSet::default(), None, None),
            },
        }
    }

    /// The statements of each literal whose statements a reading along the paths reads, as
    /// the literal's fold reads them, then those of each text built of
    /// pieces this reading keeps them for ([`BuiltSteps::Kept`]); then those
    /// of the SQL text each of them runs in turn, which a reading along the paths reads where
    /// that text runs.
    pub fn text_steps(&self) -> Vec<TextSteps> {
        let nested = self
            .literal_walks
            .keys()
            .filter_map(|literal| self.read.get(literal))
            .flat_map(|read| read.fold.prepass().text_steps.iter().cloned());
        self.literal_walks
            .iter()
            .filter_map(|(literal, body)| {
                let read = self.read.get(literal)?;
                Some(TextSteps {
                    body: std::sync::Arc::clone(body),
                    place: TextPlace::Literal(*literal),
                    steps: std::sync::Arc::clone(&read.fold.prepass().steps),
                    keys: std::sync::Arc::clone(&read.fold.prepass().static_keys),
                    declared: std::sync::Arc::clone(&read.fold.prepass().declared),
                    holes: std::sync::Arc::from(Vec::new()),
                })
            })
            .chain(self.built_steps.iter().cloned())
            .chain(nested)
            .collect()
    }

    /// The texts the statement at `statement` runs, as this reading read
    /// them ([`Self::walks`]).
    pub(crate) fn walks_of(
        &self,
        statement: lexer::token::Span,
    ) -> Vec<Option<std::sync::Arc<crate::statement_runs::OwnBody>>> {
        self.walks
            .get(&(statement.start, statement.end))
            .cloned()
            .unwrap_or_default()
    }

    /// What the SQL text the statement at `statement` runs, read
    /// ([`Self::read_statement`]), may call; `None` where it
    /// was not read.
    pub(crate) fn text_calls(&self, statement: lexer::token::Span) -> Option<&TextCalls> {
        self.calls.get(&(statement.start, statement.end))
    }

    /// What each SQL text this reading read may call, define and put in
    /// force: each literal's and each statement's.
    fn texts_read(&self) -> impl Iterator<Item = &TextCalls> {
        self.literal_calls.values().chain(self.calls.values())
    }

    /// Read `executed`, a literal of `src` a script runs, or a run of
    /// literal operands, once: run as written where `as_written`. For a
    /// literal run whole, what its text does to the session, kept with the
    /// literal for every later reading of it.
    pub(crate) fn read_literal(
        &mut self,
        executed: &ir::dynamic_sql::ExecutedLiteral,
        src: &str,
        as_written: bool,
    ) -> Option<NamespaceSet> {
        let dialect = self.run.dialect.clone();
        let dialect = dialect.as_ref();
        let literal = match executed {
            ir::dynamic_sql::ExecutedLiteral::Whole(literal) => *literal,
            // Pieces of a statement, cut anywhere: their text joined, read
            // for its comments and its secrets. Literals the script writes
            // are read once and not charged; inside SQL text it runs, they
            // are charged to the budget.
            ir::dynamic_sql::ExecutedLiteral::Run(parts) => {
                let joined = JoinedRun::of(src, parts, dialect, &mut self.decoded);
                self.comment_spans.extend(joined.comment_spans(dialect));
                // Quoted literals alone are values written into text the run
                // does not hold: no statement is there to read.
                let read = self.keep.masking
                    && self.depth < BodyBudget::MAX_DEPTH
                    && parts.iter().any(|part| !part.quoting.writes_a_literal())
                    && !joined.text.trim().is_empty()
                    && (self.depth == 0 || self.charge(&joined.text));
                if let Some(first) = parts.first().filter(|_| read) {
                    let masked = joined.secrets(dialect, &self.run.withheld);
                    self.note_run_text(first.literal, masked);
                }
                return None;
            }
        };
        let key = (literal.start, literal.end);
        if self.met.contains_key(&key) {
            return self.literal_effects.get(&key).cloned();
        }
        let (effect, read) = self.read_whole(literal, src, as_written);
        self.met.insert(key, read);
        if let Some(effect) = &effect {
            self.literal_effects.insert(key, effect.clone());
        }
        effect
    }

    /// Read the literal at `literal` of `src`, run whole (as written where
    /// `as_written`): its text parsed once for everything the reading takes
    /// of it. What its text does to the session: nothing for blank text and
    /// for text that is not read; and whether
    /// the text was kept for analysis, or why not. What text read may call
    /// is noted for the literal ([`Self::text_calls`]); text not read calls
    /// nothing.
    fn read_whole(
        &mut self,
        literal: lexer::token::Span,
        src: &str,
        as_written: bool,
    ) -> (Option<NamespaceSet>, Result<(), BodyNotRead>) {
        let dialect = self.run.dialect.clone();
        let dialect = dialect.as_ref();
        let unread = || Some(NamespaceSet::default());
        let Some((text, map)) = src
            .get(literal.start as usize..literal.end as usize)
            .and_then(|raw| ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect))
        else {
            return (unread(), Err(BodyNotRead::NotDecoded));
        };
        if text.trim().is_empty() {
            self.literal_calls
                .insert((literal.start, literal.end), TextCalls::default());
            return (Some(NamespaceSet::default()), Err(BodyNotRead::NoStatement));
        }
        let outer = |span: lexer::token::Span| match (
            map.get(span.start as usize),
            map.get(span.end as usize),
        ) {
            (Some(start), Some(end)) => Some(lexer::token::Span {
                start: literal.start + start,
                end: literal.start + end,
            }),
            (Some(_), None) | (None, Some(_)) | (None, None) => None,
        };
        // The text is lexed once for everything the reading takes of it.
        let tokens = lex_body(&text, dialect);
        self.comment_spans
            .extend(lexer::comment_spans(&tokens).into_iter().filter_map(outer));
        let (script, tokens) = match self.parse(&text, tokens, dialect) {
            BodyParse::Parsed(script, tokens) => (script, tokens),
            BodyParse::Failed => {
                // Only text run as written is a statement sequence; a
                // literal a variable is built from is a piece of one.
                if as_written {
                    self.unparsed.push(literal);
                }
                return (unread(), Err(BodyNotRead::NotParsed { listed: as_written }));
            }
            BodyParse::NotRead(why) => return (unread(), Err(why)),
        };
        // The spans of the parse are of the text as it reads.
        let read_text = script.text(&text);
        let outer = |span: lexer::token::Span| match &script.as_read {
            Some(read) => outer(read.written(span)),
            None => outer(span),
        };
        let analysable = holds_a_statement(&script, &tokens);
        // Text with no statement is data; one whose statements do not parse
        // cut from the rest is listed where its own are.
        let read = match (analysable, script.stmts.is_empty()) {
            (true, false) => Ok(()),
            (true, true) | (false, true) => Err(BodyNotRead::NoStatement),
            (false, false) => Err(BodyNotRead::NotParsed { listed: as_written }),
        };
        drop(tokens);
        // The literals the text runs in turn: read by the text's own fold
        // where more than what it does to the session is kept, or where the
        // text defines a routine, else only for that.
        // The synonyms in force where the statement running it stands.
        let any_text = self.any_text_of(literal, &map);
        let any_text: Vec<_> = any_text
            .into_iter()
            .flat_map(|(span, strings)| {
                let read = script.read_spans(&[span]).into_owned();
                read.into_iter().map(move |span| (span, strings))
            })
            .collect();
        let mut child = self.child().around(&any_text);
        child.synonyms = self.synonyms.in_force_at(literal.start);
        let (fold, mut bodies) = if self.keep.beyond_namespace() || defines_routines(&script) {
            let (fold, bodies) = self.run.reader.text_fold(&script, read_text, child);
            (Some(fold), bodies)
        } else {
            // With no fold, the text's own synonyms are added here.
            child.synonyms = child
                .synonyms
                .and(script_synonyms(&script.stmts, read_text));
            (None, child)
        };
        let effect = bodies.namespace_effect(&script, read_text, &[]);
        // Text none of whose statements is read calls nothing.
        let holds_read = holds_read_statement(&script);
        if holds_read {
            let mut calls = TextCalls::of(
                &script,
                read_text,
                &[],
                bodies.synonyms(),
                dialect,
                fold.as_deref().map(|fold| fold.prepass()),
            );
            for nested in bodies.texts_read() {
                calls.add(nested);
            }
            self.literal_calls
                .insert((literal.start, literal.end), calls);
        }
        // Its statements, each read by a reading along the script's paths, run
        // where a statement runs the literal: their calls, the writes that
        // run triggers, what they set.
        if read.is_ok() && holds_read {
            self.literal_walks.insert(
                (literal.start, literal.end),
                std::sync::Arc::new(crate::statement_runs::OwnBody {
                    script: script.clone(),
                    text: read_text.to_string(),
                }),
            );
        }
        let effect = Some(effect);
        if self.keep.masking {
            // The secrets of the text and of the SQL text it runs, each
            // mapped back; the literal's whole content where one does not
            // map.
            let (masked, binds) = masked_in_literal(
                &script,
                &text,
                &map,
                literal,
                dialect,
                Some(&bodies),
                &self.run.withheld,
            );
            let masked = masked.unwrap_or_else(|| {
                vec![lexega_syntax::secrets::string_literal_content(
                    literal, src, dialect,
                )]
            });
            self.note_run_text(literal, masked);
            if !binds.is_empty() {
                self.run_binds.insert((literal.start, literal.end), binds);
            }
        }
        self.comment_spans
            .extend(bodies.comment_spans.iter().copied().filter_map(outer));
        let own_unparsed = if as_written {
            flat_stmts_for_rules(&script)
                .into_iter()
                .flat_map(unparsed_spans)
                .collect()
        } else {
            Vec::new()
        };
        self.unparsed.extend(
            own_unparsed
                .into_iter()
                .chain(bodies.unparsed.iter().copied())
                .map(|span| outer(span).unwrap_or(literal)),
        );
        let kept = self.keep.held || (self.keep.analysis && analysable);
        // A text this reading keeps no parse of for analysis is not met by
        // an analysis of it.
        let read = match (read, self.keep.analysis) {
            (Ok(()), false) => Err(BodyNotRead::NotMet),
            (read, true) | (read @ Err(_), false) => read,
        };
        if let Some(fold) = fold.filter(|_| kept) {
            self.read.insert(
                (literal.start, literal.end),
                RunBody {
                    text,
                    map,
                    fold,
                    bodies,
                    parse: self.keep.held.then_some(script),
                    analysable,
                },
            );
        }
        (effect, read)
    }

    /// What the SQL text `pieces`, of `src`, write does to the session, and
    /// what it may call: the text read with each value whose
    /// text is not known standing where it is written ([`run_text`]),
    /// parsed once. `None` where it is not read: no piece of it is known, a
    /// literal does not decode, past the depth or the budget (text inside
    /// text a statement runs is charged), or where no statement of it
    /// parses.
    fn text_effect(
        &mut self,
        pieces: &[ir::dynamic_sql::TextPiece],
        src: &str,
        at: u32,
        steps: BuiltSteps,
    ) -> Option<TextRead> {
        let dialect = self.run.dialect.clone();
        let (text, unknown) = run_text(pieces, src, dialect.as_ref())?;
        // A text no piece of which is known holds no statement to read.
        let unknown_bytes: usize = unknown
            .iter()
            .map(|span| span.end.saturating_sub(span.start) as usize)
            .sum();
        if unknown_bytes == text.len() {
            return None;
        }
        let key = (
            at,
            text,
            unknown.iter().map(|span| (span.start, span.end)).collect(),
        );
        if let Some(read) = self.text_reads.get(&key) {
            return read.clone();
        }
        let read = self.read_built_text(&key.1, &unknown, at, steps);
        self.text_reads.insert(key, read.clone());
        read
    }

    /// [`Self::text_effect`] of `text`, each of `unknown` a value not known
    /// standing where it is written, run by a statement at `at`: its parse
    /// the run's ([`Self::built_around`]), its statements kept as `steps`
    /// says. It is charged once, as it is read once.
    fn read_built_text(
        &mut self,
        text: &str,
        unknown: &[lexer::token::Span],
        at: u32,
        steps: BuiltSteps,
    ) -> Option<TextRead> {
        let dialect = self.run.dialect.clone();
        let dialect = dialect.as_ref();
        if self.depth >= BodyBudget::MAX_DEPTH || (self.depth > 0 && !self.charge(text)) {
            return None;
        }
        let built = self.built_around(text, unknown).ok()?;
        let script = match std::rc::Rc::try_unwrap(built) {
            Ok(built) => built.script,
            Err(shared) => shared.script.clone(),
        }
        .filter(|script| script.stmts.is_empty() || holds_read_statement(script))?;
        let written = text.to_string();
        let text = script.text(text).to_string();
        let unknown = script.read_spans(unknown);
        let unknown = unknown.as_ref();
        let mut inner = Self::at(self.depth + 1, self.run.clone(), Keep::default());
        // The synonyms in force where the statement running it, at `at`,
        // stands, then the text's own.
        inner.synonyms = self.synonyms.in_force_at(at);
        let folded = match steps {
            BuiltSteps::Kept => !script.stmts.is_empty(),
            BuiltSteps::NotKept => defines_routines(&script),
        };
        let fold = match folded {
            true => {
                let (fold, read) = self.run.reader.text_fold(&script, &text, inner);
                inner = read;
                Some(fold)
            }
            false => {
                inner.synonyms = inner.synonyms.and(script_synonyms(&script.stmts, &text));
                None
            }
        };
        let effect = inner.namespace_effect(&script, &text, unknown);
        let mut calls = TextCalls::of(
            &script,
            &text,
            unknown,
            &inner.synonyms,
            dialect,
            fold.as_deref().map(|fold| fold.prepass()),
        );
        for nested in inner.texts_read() {
            calls.add(nested);
        }
        // Its statements, each read by a reading along the script's paths.
        let walk = holds_read_statement(&script).then(|| {
            std::sync::Arc::new(crate::statement_runs::OwnBody {
                script,
                text: text.clone(),
            })
        });
        let kept = match steps {
            BuiltSteps::Kept => walk.as_ref().zip(fold.as_ref()),
            BuiltSteps::NotKept => None,
        };
        if let Some((body, fold)) = kept {
            // Each statement naming through a value not known names it so.
            let mut own = fold.prepass().steps.as_ref().clone();
            for (&(start, end), &at) in &fold.prepass().statement_at {
                if let Some(step) = own.get_mut(at) {
                    step.named = Naming::of(unknown, lexer::token::Span { start, end });
                    let calls = std::mem::take(&mut step.routine_calls);
                    step.routine_calls = calls
                        .into_iter()
                        .map(|call| call.in_text(unknown))
                        .collect();
                }
            }
            self.built_steps.push(TextSteps {
                body: std::sync::Arc::clone(body),
                place: TextPlace::Built { at, text: written },
                steps: std::sync::Arc::new(own),
                keys: std::sync::Arc::clone(&fold.prepass().static_keys),
                declared: std::sync::Arc::clone(&fold.prepass().declared),
                holes: std::sync::Arc::from(unknown),
            });
        }
        Some((effect, calls, walk))
    }

    /// What `script`, the parse of `text`, a text the reading one level out
    /// reads, does to the session: what each of its statements that
    /// changes it sets, in order, as [`namespace_set`] reads it, a
    /// statement that runs text taking what this reading reads that text to
    /// do ([`Self::read_statement`]). A part a statement names through
    /// `unknown`, text the run does not know, is not known; a statement of
    /// the text that is not read changes nothing.
    fn namespace_effect(
        &mut self,
        script: &ast::AstScript,
        text: &str,
        unknown: &[lexer::token::Span],
    ) -> NamespaceSet {
        let dialect = self.run.dialect.clone();
        let dialect = dialect.as_ref();
        let synonyms = self.synonyms.clone();
        let mut statements = Vec::new();
        for stmt in &script.stmts {
            statements_run_in_place(stmt, &mut statements);
        }
        let mut out = NamespaceSet::default();
        for stmt in statements {
            let set = namespace_set(stmt, text, dialect, StatementPlace::Text);
            let set = match set.is_empty() {
                true => match ir::dynamic_sql::sql_run(stmt, text, &synonyms) {
                    // What of it lasts past the statement, as at the top.
                    Some(
                        run @ ir::dynamic_sql::SqlRun {
                            source: ir::dynamic_sql::RunSource::Text(_),
                            ..
                        },
                    ) => self
                        .read_statement(
                            stmt.span(),
                            &ir::dynamic_sql::executed_pieces(stmt, text, &synonyms, dialect),
                            text,
                            BuiltSteps::NotKept,
                        )
                        .lasting(text_session_kept(dialect.script_flow().run_session, &run)),
                    // A staged file's statements are not read here.
                    Some(ir::dynamic_sql::SqlRun {
                        source: ir::dynamic_sql::RunSource::StagedFile,
                        ..
                    })
                    | None => continue,
                },
                false => set,
            };
            // A part named through text the run does not know is not known;
            // a `USE` of a value the text reads is not read here.
            let set = match (Naming::of(unknown, stmt.span()), set.pending.is_some()) {
                (Naming::ThroughUnknown, _) | (Naming::Known, true) => set.named_unknown(),
                (Naming::Known, false) => set,
            };
            out.follow(set);
        }
        out
    }

    /// `text`, one level deeper than this reading, parsed under `dialect`
    /// from `tokens`, the tokens it lexes to; not read where it is blank or
    /// past the depth. Text inside SQL text the script runs is charged to
    /// the budget, and not read past it; a literal the script writes is
    /// read once, in time linear in the script, and is not charged.
    fn parse(
        &self,
        text: &str,
        tokens: Vec<lexer::Token>,
        dialect: &dyn dialect::Dialect,
    ) -> BodyParse {
        if self.depth >= BodyBudget::MAX_DEPTH {
            return BodyParse::NotRead(BodyNotRead::PastDepth);
        }
        if text.trim().is_empty() {
            return BodyParse::NotRead(BodyNotRead::NoStatement);
        }
        if self.depth > 0 && !self.charge(text) {
            return BodyParse::NotRead(BodyNotRead::PastBudget);
        }
        match parse_body(text, &tokens, dialect, &[]) {
            Some(script) => BodyParse::Parsed(script, tokens),
            None => BodyParse::Failed,
        }
    }

    /// Charge one body of `text`'s length to the budget: `false` past it,
    /// where nothing is charged.
    fn charge(&self, text: &str) -> bool {
        self.run.spend(|budget| budget.charge(text))
    }

    /// The parse of SQL text `text` the script or the SQL it runs builds,
    /// read as this run reads: lent to every reader, at any level, while one
    /// holds it, and freed when none does. It is not charged to the budget,
    /// and a level past the depth reads it too. Not read where `text` is
    /// blank, or met first once the run holds `BUILT_TEXT_BYTES` of built
    /// text.
    pub fn built(&self, text: &str) -> Result<std::rc::Rc<BuiltText>, BodyNotRead> {
        self.built_around(text, &[])
    }

    /// [`Self::built`] of `text`, where each of `unknown` stands for what is
    /// written there when the script runs
    /// ([`parser::try_parse_script_with_unknown_text`]).
    pub fn built_around(
        &self,
        text: &str,
        unknown: &[lexer::token::Span],
    ) -> Result<std::rc::Rc<BuiltText>, BodyNotRead> {
        if text.trim().is_empty() {
            return Err(BodyNotRead::NoStatement);
        }
        let dialect = self.run.dialect.as_ref();
        self.run
            .built
            .get_or_parse(text, unknown, &|text| {
                let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
                parser::try_parse_script_with_unknown_text(text, &tokens, dialect, unknown).ok()
            })
            .ok_or(BodyNotRead::PastBudget)
    }

    /// The analysis by `reasoning`, under `config`, of the text the string
    /// literal at `literal` runs, its text parsed again as the reading parsed
    /// it, the SQL text it runs in turn read with it; with the text, the
    /// offset in the literal of each of its bytes and of its end, and the
    /// span in the text of each secret the analysis found; its calls answer
    /// as `caller` says where it says.
    /// Not read where the reading did not read the text for analysis (as it
    /// says), or the analysis failed. `beside` is what the script holds where
    /// it runs the text.
    pub fn analyze_literal(
        &self,
        literal: lexer::token::Span,
        caller: Option<crate::script_reader::ReadingState>,
        reasoning: &dyn facts::reasoning::Reasoning,
        config: &analyzer::AnalysisConfig,
        mut beside: crate::run_bodies::Beside<'_>,
    ) -> Result<LiteralAnalysis<'_>, BodyNotRead> {
        let key = (literal.start, literal.end);
        self.met
            .get(&key)
            .copied()
            .unwrap_or(Err(BodyNotRead::NotMet))?;
        let body = self
            .read
            .get(&key)
            .filter(|body| body.analysable)
            .ok_or(BodyNotRead::NotMet)?;
        let dialect = self.run.dialect.as_ref();
        let tokens = crate::ir::normalize::tokenize_in_force(&body.text, dialect).tokens;
        let script =
            parse_body(&body.text, &tokens, dialect, &[]).ok_or(BodyNotRead::AnalysisFailed)?;
        drop(tokens);
        // Its calls answer as the paths of the script running it find them.
        let called;
        let fold: &dyn RunsFold = match caller.is_some() || !beside.within.is_empty() {
            true => {
                called = body
                    .fold
                    .under_caller(caller, std::mem::take(&mut beside.within));
                called.as_ref()
            }
            false => body.fold.as_ref(),
        };
        let report = analyze_with_run_bodies(
            &self.body_render(body.text.clone()),
            &script,
            Some((fold, &body.bodies)),
            config,
            beside.catalog,
            None,
            None,
            beside.models,
            beside.left.as_mut(),
            reasoning,
            false,
            None,
        )
        .map_err(|_| BodyNotRead::AnalysisFailed)?;
        Ok((
            report.0,
            body.text.as_str(),
            body.map.as_slice(),
            report.2.masked_runs,
        ))
    }

    /// The analysis by `reasoning`, under `config`, of the SQL text
    /// `built` the script builds and runs ([`Self::built`]), one level
    /// deeper than the text this reading is of: charged to the budget, and
    /// analysed where every statement of it parses, the SQL text it runs in
    /// turn read with it; with the span in `built`'s text of each secret the
    /// analysis found. Not read past the depth or the budget, where it holds
    /// no statement, where a statement does not parse, or where the analysis
    /// failed. `any_text` is where a value of it may be any text, with how many
    /// strings its quotes are doubled for, `beside`
    /// what the script holds where it runs the text.
    pub fn analyze_built(
        &self,
        built: &BuiltText,
        any_text: &[(lexer::token::Span, u8)],
        reasoning: &dyn facts::reasoning::Reasoning,
        config: &analyzer::AnalysisConfig,
        mut beside: crate::run_bodies::Beside<'_>,
    ) -> Result<(analyzer::AnalysisReport, Vec<lexer::token::Span>), BodyNotRead> {
        if self.depth >= BodyBudget::MAX_DEPTH {
            return Err(BodyNotRead::PastDepth);
        }
        if !self.charge(&built.text) {
            return Err(BodyNotRead::PastBudget);
        }
        let script = built
            .script
            .as_ref()
            .ok_or(BodyNotRead::NotParsed { listed: false })?;
        if script.stmts.is_empty() {
            return Err(BodyNotRead::NoStatement);
        }
        if script.stmts.iter().any(ast::AstStmt::is_unread) {
            return Err(BodyNotRead::NotParsed { listed: false });
        }
        let text = built.text.as_str();
        // No relation reading decides what the text it runs writes: no
        // parse of it is held.
        let reading = Self::at(
            self.depth + 1,
            self.run.clone(),
            Keep {
                held: false,
                ..self.keep
            },
        )
        .around(any_text);
        let (fold, bodies) = self
            .run
            .reader
            .text_fold(script, script.text(text), reading);
        let fold = match beside.within.is_empty() {
            true => fold,
            false => fold.under_caller(None, std::mem::take(&mut beside.within)),
        };
        // A value the run does not know stands where its marker is: no
        // literal is read there.
        let render = template::RenderArtifacts {
            placeholder_spans: built.unknown.clone(),
            ..self.body_render(text.to_string())
        };
        analyze_with_run_bodies(
            &render,
            script,
            Some((fold.as_ref(), &bodies)),
            config,
            beside.catalog,
            None,
            None,
            beside.models,
            beside.left.as_mut(),
            reasoning,
            false,
            None,
        )
        .map(|(report, _, quoted)| (report, quoted.masked_runs))
        .map_err(|_| BodyNotRead::AnalysisFailed)
    }

    /// Charge one statement reporting the findings of a body it runs:
    /// `false` past the budget, where its body's findings are not secrets.
    pub fn charge_sink(&self) -> bool {
        self.run.spend(BodyBudget::charge_sink)
    }

    /// Spend, from here on, the budget of the routine body of `fold`'s
    /// script that holds the statement at `statement` innermost, or the
    /// script's top-level statements' (`BudgetScope`). The text a script
    /// runs spends the budget of the statement of the script that runs it:
    /// a reading of that text leaves the scope as it is.
    pub(crate) fn spend_for(&self, fold: &dyn RunsFold, statement: lexer::token::Span) {
        self.spend_as(fold.prepass().budget_scope(statement));
    }

    /// Spend, from here on, the budget of `scope`, where this reading is of
    /// the script.
    pub(crate) fn spend_as(&self, scope: BudgetScope) {
        if self.depth == 0 {
            self.run.scope.set(scope);
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// How many texts of string literals a script runs this thread has
    /// parsed.
    static BODY_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many texts of string literals a script runs this thread has parsed.
#[cfg(test)]
fn body_parses() -> usize {
    BODY_PARSES.with(std::cell::Cell::get)
}

#[cfg(test)]
std::thread_local! {
    /// How many texts of string literals a script runs this thread has
    /// lexed for the run's reading of them.
    static BODY_LEXINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many texts of string literals a script runs this thread has lexed
/// for the run's reading of them.
#[cfg(test)]
fn body_lexings() -> usize {
    BODY_LEXINGS.with(std::cell::Cell::get)
}

/// The tokens `dialect`'s lexer reads the text of a string literal a script
/// runs as, for the run's reading of it.
pub fn lex_body(text: &str, dialect: &dyn dialect::Dialect) -> Vec<lexer::Token> {
    #[cfg(test)]
    BODY_LEXINGS.with(|lexings| lexings.set(lexings.get() + 1));
    crate::ir::normalize::tokenize_in_force(text, dialect).tokens
}

/// SQL text a script runs, parsed under `dialect` from `tokens`, the tokens
/// it lexes to, each of `unknown` standing for text the run does not know;
/// `None` where it does not parse. Every parse of such text is this one.
pub fn parse_body(
    text: &str,
    tokens: &[lexer::Token],
    dialect: &dyn dialect::Dialect,
    unknown: &[lexer::token::Span],
) -> Option<ast::AstScript> {
    #[cfg(test)]
    BODY_PARSES.with(|parses| parses.set(parses.get() + 1));
    parser::try_parse_script_with_unknown_text(text, tokens, dialect, unknown).ok()
}

/// What `DynamicBodies::parse` made of a text.
/// Why SQL text a statement runs was not read for analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyNotRead {
    /// It does not parse; `listed` where the reading lists it among the
    /// statements not parsed (text run as written).
    NotParsed { listed: bool },
    /// It holds no statement: blank, or a parse with none.
    NoStatement,
    /// The run's budget for SQL text it runs is spent.
    PastBudget,
    /// It runs inside SQL text at the deepest level read.
    PastDepth,
    /// A literal whose content does not decode.
    NotDecoded,
    /// A literal the reading never read for analysis.
    NotMet,
    /// It parsed, and its analysis failed.
    AnalysisFailed,
}

enum BodyParse {
    /// Not parsed: blank, or past the depth or the budget.
    NotRead(BodyNotRead),
    /// It does not parse.
    Failed,
    /// Its parse, with the tokens it was read from.
    Parsed(ast::AstScript, Vec<lexer::Token>),
}

/// Whether the routine `stmt` defines runs what is not established: its
/// body is in a language the dialect does not read as SQL, no statement of
/// it was read, it holds text in no statement, or one of its statements, at
/// any depth, does not parse.
pub fn definition_unread(stmt: &ast::AstStmt) -> bool {
    let another_language = stmt.routine().is_some_and(|routine| routine.is_foreign());
    if another_language || !stmt.unread().is_empty() {
        return true;
    }
    let mut read = false;
    for body in stmt.bodies() {
        for inner in body.stmts {
            read = true;
            let mut held = Vec::new();
            flatten_stmts_for_rules(inner, &mut held);
            if held
                .iter()
                .any(|held| coverage_class(held) == CoverageClass::Skipped)
            {
                return true;
            }
        }
    }
    !read
}

/// Whether `script`, the parse of SQL text a script runs, holds a statement
/// the parser read ([`coverage_class`]), at any depth: a block's own
/// statements are read where the block is (Snowflake `BEGIN … END`). Text
/// of none changes nothing and calls nothing.
fn holds_read_statement(script: &ast::AstScript) -> bool {
    flat_stmts_for_rules(script)
        .into_iter()
        .any(|stmt| match coverage_class(stmt) {
            CoverageClass::Analyzed | CoverageClass::Partial => true,
            CoverageClass::Skipped | CoverageClass::Jinja | CoverageClass::Excluded => false,
        })
}

/// Whether `stmt` creates a routine a fold reads ([`TextFlows::created`]):
/// a procedure's or a function's definition, or a statement holding a
/// routine's body.
pub(crate) fn creates_routine(stmt: &ast::AstStmt) -> bool {
    ir::dynamic_sql::created_routine(stmt).is_some()
        || stmt.bodies().iter().any(|body| is_routine_body(body.role))
}

/// Whether a statement of `script`, at any depth, creates a routine
/// ([`creates_routine`]).
fn defines_routines(script: &ast::AstScript) -> bool {
    flat_stmts_for_rules(script)
        .into_iter()
        .any(creates_routine)
}

/// Whether the text a string literal runs, parsed to `script` from
/// `tokens`, holds a statement that parses, cut from the rest where the
/// literal cuts it. The literal is SQL the script runs, read statement by
/// statement as a script is. A statement that parses straight after one
/// that does not, with no `;` before it, is the parser's recovery, not the
/// literal's: such a text is a fragment (`col1, col2, drop table x`) or data
/// (a file path `C:\…\drop table.sql`), and holds none.
fn holds_a_statement(script: &ast::AstScript, tokens: &[lexer::Token]) -> bool {
    // The tokens are in source order: those ending by `start` lead the list.
    let cut_before = |start: u32| {
        tokens[..tokens.partition_point(|t| t.span.end <= start)]
            .iter()
            .rev()
            .filter(|t| {
                !matches!(
                    t.kind,
                    lexer::TokenKind::LineComment
                        | lexer::TokenKind::BlockComment
                        | lexer::TokenKind::Eof
                )
            })
            .map(|t| {
                matches!(
                    t.kind,
                    lexer::TokenKind::Punctuation(lexer::Punctuation::Semi)
                )
            })
            .next()
            .unwrap_or(true)
    };
    let mut parsed = false;
    let mut after_unparsed = false;
    for stmt in &script.stmts {
        if stmt.is_unread() {
            after_unparsed = true;
            continue;
        }
        if after_unparsed && !cut_before(stmt.span().start) {
            return false;
        }
        after_unparsed = false;
        parsed = true;
    }
    parsed
}
/// Each string literal decoded, with the source offset of each decoded
/// byte, by its span; `None` for one that does not decode.
pub type DecodedLiterals = std::collections::BTreeMap<(u32, u32), Option<(String, Vec<u32>)>>;

/// The SQL text a run of literal operands makes ([`ir::dynamic_sql::RunPart`]):
/// the text of each part, decoded (once per literal, in a
/// [`DecodedLiterals`]), joined in order.
pub struct JoinedRun {
    pub text: String,
    /// Each part's text, placed in `text` as one of its own; none for one
    /// the marks around it change.
    pub places: ir::dynamic_sql::LiteralPlaces,
    /// Whether the text of every part is in `text`: each literal decodes.
    pub read_whole: bool,
}

impl JoinedRun {
    /// The text `parts`, of `src` read under `dialect`, join into.
    pub fn of(
        src: &str,
        parts: &[ir::dynamic_sql::RunPart],
        dialect: &dyn dialect::Dialect,
        decoded_literals: &mut DecodedLiterals,
    ) -> Self {
        use ir::dynamic_sql::{HoleQuoting, QuoteMarks};
        let mut read_whole = true;
        let mut text = String::new();
        let mut places = ir::dynamic_sql::LiteralPlaces::default();
        let folding = dialect::NormalizationConfig::from_dialect(dialect.name());
        for part in parts {
            let literal = part.literal;
            let Some(raw) = src.get(literal.start as usize..literal.end as usize) else {
                read_whole = false;
                continue;
            };
            let quoting = part.quoting;
            let whole = part.within.is_none() && part.marks == QuoteMarks::BOTH;
            if whole && quoting.writes_a_literal() {
                // The literal as written, quotes and all.
                places.own.push(ir::dynamic_sql::LiteralPlace {
                    at: text.len(),
                    sources: (literal.start..=literal.end).collect(),
                });
                text.push_str(raw);
                continue;
            }
            let Some((decoded, map)) = decoded_literals
                .entry((literal.start, literal.end))
                .or_insert_with(|| {
                    ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect)
                })
                .as_ref()
            else {
                read_whole = false;
                continue;
            };
            let (from, to) = match part.within {
                None => (0, decoded.len()),
                Some(within) => ir::dynamic_sql::decoded_range(decoded, map, literal.start, within),
            };
            // The marks around the text, and the text where one in it is
            // written otherwise: then it is no text of the literal's.
            let value = decoded.get(from..to).unwrap_or_default();
            let (open, changed, close) = match quoting {
                HoleQuoting::Raw | HoleQuoting::Number | HoleQuoting::OwnText => (None, None, None),
                HoleQuoting::IdentQuoter => {
                    let (open, close) = folding.identifier_marks();
                    let doubled = value.contains(close).then(|| {
                        let twice = String::from_iter([close, close]);
                        value.replace(close, &twice)
                    });
                    (Some(open), doubled, Some(close))
                }
                HoleQuoting::LitQuoter => {
                    let escapes = dialect.backslash_escapes_in_single_quoted_strings();
                    let marked = value.contains('\'') || (escapes && value.contains('\\'));
                    let doubled = marked.then(|| {
                        let value = value.replace('\'', "''");
                        match escapes {
                            true => value.replace('\\', "\\\\"),
                            false => value,
                        }
                    });
                    (Some('\''), doubled, Some('\''))
                }
                HoleQuoting::QuotesDoubled(times) => {
                    let marks = "'".repeat(1 << u32::from(times).min(4));
                    let doubled = value.contains('\'').then(|| value.replace('\'', &marks));
                    (None, doubled, None)
                }
            };
            text.extend(open.filter(|_| part.marks.opens));
            match changed {
                Some(changed) => text.push_str(&changed),
                None => places.push_literal(&mut text, literal, decoded, map, from..to),
            }
            text.extend(close.filter(|_| part.marks.closes));
        }
        Self {
            text,
            places,
            read_whole,
        }
    }

    /// The comments the lexer reads in the text ([`lexer::comment_spans`]),
    /// mapped back.
    fn comment_spans(&self, dialect: &dyn dialect::Dialect) -> Vec<lexer::token::Span> {
        let tokens = crate::ir::normalize::tokenize_in_force(&self.text, dialect).tokens;
        let mut out = Vec::new();
        for span in lexer::comment_spans(&tokens) {
            self.places.map_back(span, &mut out);
        }
        out
    }

    /// The secrets of the text where it parses as SQL statements
    /// ([`text_secrets`], [`standalone_plan_secrets`]), each value of
    /// `withheld` among it, mapped back.
    fn secrets(
        &self,
        dialect: &dyn dialect::Dialect,
        withheld: &template::WithheldTexts,
    ) -> Vec<lexer::token::Span> {
        let tokens = crate::ir::normalize::tokenize_in_force(&self.text, dialect).tokens;
        let Some(script) = parse_body(&self.text, &tokens, dialect, &[]) else {
            return Vec::new();
        };
        let secrets = text_secrets(Some(&script), &self.text, dialect, None, withheld);
        secrets.add(&standalone_plan_secrets(&script, &self.text, dialect).secrets);
        let mut out = Vec::new();
        for span in secrets.masked_spans() {
            self.places.map_back(span, &mut out);
        }
        out
    }
}

/// The SQL text `pieces`, of `sql`, write, for reading what it does: each
/// literal's text, and a hole marker for each value whose text is not known
/// ([`ir::dynamic_sql::hole_marker`]), with the span of each marker; `None`
/// where a literal does not decode.
pub fn run_text(
    pieces: &[ir::dynamic_sql::TextPiece],
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<(String, Vec<lexer::token::Span>)> {
    use ir::dynamic_sql::TextPiece;
    let mut text = String::new();
    let mut unknown = Vec::new();
    for piece in pieces {
        let written = match piece {
            TextPiece::Literal(literal) => Some(
                ir::span_extract::decode_string_literal_text_with_map_in(
                    ir::utils::slice_span(sql, *literal)?,
                    dialect,
                )?
                .0,
            ),
            TextPiece::QuotedLiteral(at) | TextPiece::Verbatim(at) => {
                Some(ir::utils::slice_span(sql, *at)?.to_string())
            }
            TextPiece::QuotedName(at) => Some(ir::dynamic_sql::quoted_name(*at, sql, dialect)?),
            TextPiece::TemplateText { text, .. } => text.clone(),
            TextPiece::Character { character, .. } => Some(character.to_string()),
            TextPiece::Variable { .. }
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => None,
        };
        match written {
            Some(written) => text.push_str(&written),
            None => {
                let marker = ir::dynamic_sql::hole_marker(unknown.len());
                let start = text.len() as u32;
                text.push_str(&marker);
                unknown.push(lexer::token::Span {
                    start,
                    end: text.len() as u32,
                });
            }
        }
    }
    Some((text, unknown))
}

#[cfg(test)]
mod built_text_tests {
    use super::*;
    use crate::context_fold::straight_line::StraightLineReader;

    /// A reading of a script that runs nothing, as T-SQL.
    fn reading() -> DynamicBodies {
        DynamicBodies::reading(
            &dialect::mssql(),
            &template::WithheldTexts::default(),
            Keep {
                masking: true,
                held: false,
                analysis: true,
            },
            &StraightLineReader,
        )
    }

    fn text(k: usize) -> String {
        format!("DELETE FROM dbo.t{k} WHERE id = __lxg_hole_0__")
    }

    #[test]
    fn each_built_text_is_parsed_once_at_every_level() {
        let top = reading();
        let nested = DynamicBodies::at(2, top.run.clone(), top.keep);
        let first = top.built(&text(1)).expect("parsed");
        assert!(
            first.single_statement().is_some(),
            "a DELETE is one statement"
        );
        // A held parse is lent to every reader, at any level of the run.
        for reader in [&top, &nested] {
            let again = reader.built(&text(1)).expect("parsed");
            assert!(
                std::rc::Rc::ptr_eq(&first, &again),
                "the text is parsed once"
            );
        }
        let other = nested.built(&text(2)).expect("parsed");
        assert!(!std::rc::Rc::ptr_eq(&first, &other));
        assert_eq!(
            top.built("  ").err(),
            Some(BodyNotRead::NoStatement),
            "blank text is not read"
        );
        let failed = top.built("FROB THE __lxg_hole_0__").expect("read");
        assert!(
            failed.single_statement().is_none(),
            "text that does not parse"
        );
    }

    #[test]
    fn a_built_texts_parse_lives_while_a_reader_holds_it() {
        let run = reading();
        let held = run.built(&text(1)).expect("parsed");
        let again = run.built(&text(1)).expect("parsed");
        assert!(std::rc::Rc::ptr_eq(&held, &again), "a held parse is lent");
        let parse = std::rc::Rc::downgrade(&held);
        drop((held, again));
        assert!(parse.upgrade().is_none(), "no reader holds it: it is freed");
        let read_again = run.built(&text(1)).expect("parsed");
        assert!(read_again.single_statement().is_some());
        assert_eq!(
            run.run.built.held.get(),
            text(1).len(),
            "the text is held once"
        );
    }

    #[test]
    fn the_built_texts_held_grow_with_the_distinct_texts() {
        let held = |n: usize| {
            let run = reading();
            for _ in 0..3 {
                for k in 0..n {
                    run.built(&text(k)).expect("parsed");
                }
            }
            run.run.built.held.get()
        };
        let bytes = |n: usize| (0..n).map(|k| text(k).len()).sum::<usize>();
        for n in [25, 100, 400] {
            assert_eq!(
                held(n),
                bytes(n),
                "{n} texts asked three times are held once"
            );
        }
    }

    #[test]
    fn analysing_a_built_text_is_charged_and_refused_past_the_depth() {
        // The reading folds names as the run's dialect does, under the
        // scope the analysis that reads the built text opens.
        let _scope = ir::set_normalization_dialect(dialect::mssql().name());
        let top = reading();
        let config = analyzer::AnalysisConfig {
            dialect: Some(dialect::mssql()),
            ..Default::default()
        };
        let built = top.built("DELETE FROM dbo.t").expect("parsed");
        let before = top.run.left().bodies;
        assert!(top
            .analyze_built(
                &built,
                &[],
                &facts::reasoning::RecognitionOnly,
                &config,
                Default::default(),
            )
            .is_ok());
        assert_eq!(top.run.left().bodies, before - 1, "one body charged");
        let deepest = DynamicBodies::at(BodyBudget::MAX_DEPTH, top.run.clone(), top.keep);
        let deep = deepest
            .built("DELETE FROM dbo.u")
            .expect("parsed past the depth");
        assert!(deep.single_statement().is_some());
        assert_eq!(
            deepest
                .analyze_built(
                    &deep,
                    &[],
                    &facts::reasoning::RecognitionOnly,
                    &config,
                    Default::default(),
                )
                .err(),
            Some(BodyNotRead::PastDepth)
        );
        assert_eq!(
            top.run.left().bodies,
            before - 1,
            "nothing charged past the depth"
        );
    }
}

#[cfg(test)]
mod run_body_tests {
    use super::*;
    use crate::context_fold::read::read_prepass;
    use crate::context_fold::straight_line::StraightLineReader;
    use crate::context_fold::touches::NothingCarried;

    /// The reading of the Snowflake script `src`, kept for analysis.
    fn reading_of(src: &str) -> DynamicBodies {
        let dialect = dialect::snowflake();
        let _scope = ir::set_normalization_dialect(dialect.name());
        let tokens = lexer::tokenize_with_dialect(src, dialect.as_ref()).tokens;
        let script = parser::try_parse_script_with_dialect(src, &tokens, dialect.as_ref())
            .expect("the script parses");
        read_prepass(
            &script,
            src,
            &facts::reasoning::RecognitionOnly,
            DynamicBodies::reading(
                &dialect,
                &template::WithheldTexts::default(),
                Keep {
                    masking: true,
                    held: false,
                    analysis: true,
                },
                &StraightLineReader,
            ),
            &NothingCarried,
            crate::context_fold::settle::TextsOf::Assignments,
        )
        .reading
    }

    #[test]
    fn a_literal_run_is_parsed_at_the_reading_and_again_at_its_analysis() {
        let src = "EXECUTE IMMEDIATE 'DELETE FROM t1';\nEXECUTE IMMEDIATE 'DELETE FROM t2';\n";
        let before = body_parses();
        let bodies = reading_of(src);
        assert_eq!(
            body_parses() - before,
            2,
            "each literal parsed as it is read"
        );
        let config = analyzer::AnalysisConfig {
            dialect: Some(dialect::snowflake()),
            ..Default::default()
        };
        let literals: Vec<(u32, u32)> = bodies.read.keys().copied().collect();
        let texts: Vec<String> = literals
            .into_iter()
            .map(|(start, end)| {
                let (_, text, _, _) = bodies
                    .analyze_literal(
                        lexer::token::Span { start, end },
                        None,
                        &facts::reasoning::RecognitionOnly,
                        &config,
                        Default::default(),
                    )
                    .expect("analysed");
                text.to_string()
            })
            .collect();
        assert_eq!(texts, ["DELETE FROM t1", "DELETE FROM t2"]);
        assert_eq!(
            body_parses() - before,
            4,
            "no parse is held from the reading to the analysis"
        );
    }

    #[test]
    fn the_reading_lexes_each_literal_run_once() {
        let lexed = |n: usize| {
            let src: String = (0..n)
                .map(|k| format!("EXECUTE IMMEDIATE 'DELETE FROM t{k} WHERE id = 1';\n"))
                .collect();
            let before = body_lexings();
            let bodies = reading_of(&src);
            assert_eq!(bodies.read.len(), n, "every literal is read");
            body_lexings() - before
        };
        assert_eq!([lexed(4), lexed(16)], [4, 16]);
    }
}
