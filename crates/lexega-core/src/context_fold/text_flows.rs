// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! How text flows into the SQL text a script runs: the routines it creates,
//! its calls and the arguments they bind, and each run of SQL text
//! ([`ScriptRun`]).

use crate::context_fold::text_effects::{may_run_sql_text, names_builtin_function};
use crate::context_fold::variables::{variable_key, FlowVariable, VariableNames, VariableScope};
use crate::dynamic_bodies::{creates_routine, definition_unread};
pub(crate) use crate::ir::dynamic_sql::{called_by_value, CalledByValue};
use crate::routines::{bound_argument, routine_name, ParameterPlace};
use crate::{analyzer, ast, dialect, facts, ir, lexer, run_bodies, IdentKey};
use lexega_syntax::secrets::{Naming, SecretPlace};

/// The text of a call's argument a routine runs ([`TextFlows::arguments_run`]):
/// where the call's statement starts, the scope of its variables, the
/// pieces of the text run.
pub(super) type ArgumentText = (u32, VariableScope, Vec<ir::dynamic_sql::TextPiece>);

/// A call's argument run as an operating-system command: where the call's
/// statement starts, the scope of its variables, where the argument is
/// written, and the pieces of its text.
pub(super) struct CommandArgument {
    pub(super) at: u32,
    pub(super) scope: VariableScope,
    pub(super) argument: lexer::token::Span,
    pub(super) pieces: Vec<ir::dynamic_sql::TextPiece>,
}

/// The ways a text is written into the SQL text a statement runs: as that
/// whole text, as an operand of the concatenation that builds it, and as a
/// quoted literal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RunWays {
    whole: bool,
    operand: bool,
    quoted: bool,
    /// It names the routine a statement runs (`EXEC @proc`).
    target: bool,
    /// As the whole text of an operating-system command (`EXEC xp_cmdshell
    /// @command`); written into one, it is an operand.
    command: bool,
}

impl RunWays {
    /// How the text `variable` holds is run where it is written so.
    fn of(variable: &ir::dynamic_sql::ExecutedVariable) -> Self {
        Self {
            whole: variable.whole,
            operand: !variable.whole && !variable.quoted,
            quoted: !variable.whole && variable.quoted,
            target: false,
            command: false,
        }
    }

    fn is_empty(self) -> bool {
        !(self.whole || self.operand || self.quoted || self.target || self.command)
    }

    fn union(self, other: Self) -> Self {
        Self {
            whole: self.whole || other.whole,
            operand: self.operand || other.operand,
            quoted: self.quoted || other.quoted,
            target: self.target || other.target,
            command: self.command || other.command,
        }
    }

    /// These ways with a whole run read as an operand's: the text is
    /// masked where it is written, and is not read as the statements run,
    /// nor names the routine one runs.
    fn written_into(self) -> Self {
        Self {
            whole: false,
            operand: self.operand || self.whole,
            quoted: self.quoted,
            target: false,
            command: false,
        }
    }

    /// How the text of `variable`, written in a value run these ways, is
    /// run: as the value is, where it is the whole value; else as
    /// [`Self::of`] says.
    fn carried_to(self, variable: &ir::dynamic_sql::ExecutedVariable) -> Self {
        match (self.is_empty(), variable.whole) {
            (true, _) => Self::default(),
            (false, true) => self,
            (false, false) => Self::of(variable),
        }
    }
}

/// A routine the script creates ([`TextFlows`]): its name's parts, each
/// parameter's key (`None` for one with no name) and mode in order, and the
/// span of the statement creating it, which its body's statements fall in.
/// A trigger, an event, a task or a `DO` block is a routine no call names:
/// no name and no parameters.
pub(crate) struct CreatedRoutine {
    name: Vec<IdentKey>,
    params: Vec<(Option<IdentKey>, ast::ProcedureParamMode)>,
    pub(super) span: lexer::token::Span,
    /// Whether its body was not read: none was, or a statement of it does
    /// not parse. What it runs of an argument is not established.
    unread: bool,
}

impl CreatedRoutine {
    /// Whether a parameter of it is named `key`.
    fn names(&self, key: &IdentKey) -> bool {
        self.params
            .iter()
            .any(|(param, _)| param.as_ref() == Some(key))
    }
}

/// Where the calls of a script bind arguments to routine parameters
/// ([`TextFlows::arguments_run`]).
#[derive(Debug, Clone, Default)]
pub struct BoundArguments {
    /// Each argument bound to each parameter of a routine the script
    /// defines.
    pub(super) parameters: std::collections::BTreeMap<FlowVariable, Vec<lexer::token::Span>>,
    /// Each argument bound to a parameter of a routine another script
    /// defines that takes a secret: its name says so, or the routine writes
    /// it where a secret's value goes ([`facts::reasoning::ParameterRun::secret`]).
    pub(super) secret_elsewhere: Vec<SecretPlace>,
}

/// A call of a named routine ([`TextFlows`]): whether it is a statement
/// (`EXEC p`, `CALL p`) rather than a function call, where its statement
/// starts, the scope of its variables, the name called, and each argument
/// in order, with the key of the parameter it is written to by name.
pub(crate) struct ScriptCall<'a> {
    pub(super) statement: bool,
    /// Whether a `FROM` reads the call as a table.
    pub(super) table: bool,
    /// The statement that makes the call.
    owner: lexer::token::Span,
    at: u32,
    scope: VariableScope,
    /// The routine's name, each part: the one a synonym in force at the
    /// statement stands for, else as written.
    pub(super) name: Vec<IdentKey>,
    /// Where the name is written.
    pub(super) name_span: lexer::token::Span,
    /// The call's span ([`ir::dynamic_sql::RoutineCall::span`]).
    pub(super) span: lexer::token::Span,
    /// How many times it runs in one run of the statement.
    pub(super) runs: crate::statement_runs::SiteRuns,
    pub(super) arguments: Vec<(Option<IdentKey>, Option<&'a ast::AstExpr>)>,
    /// The value of each argument that is one string literal, in order.
    texts: Vec<Option<String>>,
}

impl ScriptCall<'_> {
    /// The places of the arguments the call may bind to the parameter at
    /// `position` of `parameters` ([`bound_argument`]).
    fn bound_arguments(&self, parameters: &[ParameterPlace<'_>], position: usize) -> Vec<usize> {
        let names: Vec<Option<&IdentKey>> = self
            .arguments
            .iter()
            .map(|(name, _)| name.as_ref())
            .collect();
        bound_argument(parameters, position, &names).candidates(&names)
    }

    /// The parameters of `routine`, as this call binds arguments to them in
    /// `dialect`.
    fn places<'r>(
        &self,
        routine: &'r CreatedRoutine,
        dialect: &dyn dialect::Dialect,
    ) -> Vec<ParameterPlace<'r>> {
        routine
            .params
            .iter()
            .map(|(name, mode)| ParameterPlace {
                name: name.as_ref(),
                place: dialect.parameter_binding(*mode).place(self.statement),
            })
            .collect()
    }
}

/// What a script's fold reads of the routines a script creates
/// and calls: which variable's text each variable's value writes, which
/// variables the statements that run SQL text run, and each call. A call
/// writes each argument to the parameter it is bound to, by name or by
/// position, as an assignment does; a routine runs a parameter where its
/// text reaches the text a statement of its body runs.
#[derive(Default)]
pub struct TextFlows<'a> {
    pub(super) routines: Vec<CreatedRoutine>,
    /// The routines by the last part of their name.
    pub(super) named: std::collections::BTreeMap<IdentKey, Vec<usize>>,
    /// Each variable a statement runs, with how and where the statement
    /// starts.
    runs: Vec<(FlowVariable, RunWays, u32)>,
    /// Where the first statement assigning each variable starts.
    first_assigned: std::collections::BTreeMap<FlowVariable, u32>,
    /// For each variable assigned, the variables written in its values,
    /// each with where the statement assigning it starts.
    written: std::collections::BTreeMap<
        FlowVariable,
        Vec<(FlowVariable, ir::dynamic_sql::ExecutedVariable, u32)>,
    >,
    pub(super) calls: Vec<ScriptCall<'a>>,
    /// The nodes of the calls read.
    calls_read: std::collections::BTreeSet<ast::NodeId>,
    /// What each assignment of each variable gives it, in source order.
    shapes: std::collections::BTreeMap<FlowVariable, Vec<AssignedShape>>,
}

/// What a statement assigns a variable, as where the text a statement runs
/// comes from reads it ([`TextFlows::body_text`]).
#[derive(Debug, Clone)]
enum AssignedShape {
    /// The whole value of another name: a variable's, or, given by a
    /// `SELECT` (`selected`) and assigned by no statement, a column of the
    /// row the query returns.
    Copy { from: FlowVariable, selected: bool },
    /// The text of the string literal at the span.
    Literal(lexer::token::Span),
    /// A row a query returns ([`ir::dynamic_sql::ValueRead::Data`]).
    Data,
    /// A value whose text is not known that no query gives: a function's
    /// or a routine's result, part of the variable.
    Value,
    /// Text built from pieces, or one of several.
    Built,
}

/// A run of SQL text a statement of the script makes, as the fold reads
/// it.
#[derive(Debug, Clone)]
pub struct ScriptRun {
    /// The statement that makes it.
    pub owner: lexer::token::Span,
    /// Its text, or why no reading reads it.
    pub text: ScriptRunText,
}

/// The text of a [`ScriptRun`].
#[derive(Debug, Clone)]
pub enum ScriptRunText {
    /// Text written as pieces.
    Written(WrittenRun),
    /// Text no reading reads: a staged file, the rows of a query, an
    /// argument not read as one expression, or text one of several
    /// routines a call's name may mean runs.
    NotRead(analyzer::RunUnread),
    /// A routine a value names, which the statement runs.
    Target(TargetRun),
}

/// What names the routine a [`ScriptRun`] runs.
#[derive(Debug, Clone)]
pub enum TargetRun {
    /// A variable's value (`EXEC @proc`): where that value comes from.
    Variable(Option<BodyText>),
    /// `IDENTIFIER(…)` written as the routine's name, at `name`, read under
    /// the values in force at the statement.
    Identifier { name: lexer::token::Span },
}

/// Text a [`ScriptRun`] writes as pieces.
#[derive(Debug, Clone)]
pub struct WrittenRun {
    pub(crate) pieces: Vec<ir::dynamic_sql::TextPiece>,
    /// What runs it.
    pub(crate) origin: run_bodies::RunOrigin,
    /// Where its text comes from, where it is one variable run whole.
    pub(crate) body_text: Option<BodyText>,
    /// The literal that variable holds, where its one assignment gives it
    /// one.
    pub(crate) single_literal: Option<lexer::token::Span>,
    /// Whether a call the variable is passed to may give its text back.
    pub(crate) given_back: bool,
}

/// A run as the fold's walk meets it, before the flows say where any
/// variable's text comes from.
pub(super) enum PendingRun {
    /// Its text, what runs it and the variable it is, run whole.
    Written(
        Vec<ir::dynamic_sql::TextPiece>,
        run_bodies::RunOrigin,
        Option<FlowVariable>,
    ),
    /// A routine the value of this variable names.
    VariableTarget(Option<FlowVariable>),
    /// A routine `IDENTIFIER(…)` at this span names.
    IdentifierTarget(lexer::token::Span),
    /// Why no reading reads it.
    NotRead(analyzer::RunUnread),
}

/// The variable whose whole text the name `name`, written as one
/// `IDENTIFIER(…)`, in a statement of `sql` whose variables live in
/// `scope`, writes: its argument, as the parser read it, where that is one
/// variable written alone.
pub(super) fn identifier_variable(
    names: VariableNames<'_>,
    scope: VariableScope,
    name: &ast::AstIdentifierName,
    sql: &str,
) -> Option<FlowVariable> {
    let [ast::AstWrittenPart::Identifier {
        argument: Some(argument),
        ..
    }] = name.parts.as_slice()
    else {
        return None;
    };
    let (variable, session) = ir::dynamic_sql::written_variable(argument, sql)?;
    names.variable(scope, &variable, session)
}

/// The variable `pieces` are, run whole, in a statement whose variables
/// live in `scope`.
pub(super) fn run_whole_variable(
    names: VariableNames<'_>,
    scope: VariableScope,
    pieces: &[ir::dynamic_sql::TextPiece],
) -> Option<FlowVariable> {
    let (name, session) = ir::dynamic_sql::whole_variable(pieces)?;
    names.variable(scope, &name, session)
}

/// Where the text a statement runs, held by a variable, comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyText {
    /// Every value that reaches it is one parameter's.
    Parameter,
    /// A row a query returns reaches it.
    FromData,
    /// Only values whose text is not known reach it, none from a query.
    ValueOnly,
    /// Text the script writes, or holds, reaches it.
    Held,
}

impl<'a> TextFlows<'a> {
    /// The scope of the variables of a statement that starts at `at` in
    /// the batch that starts at `batch`, the statements before it read: the routine whose body holds
    /// it, else the batch. `open` holds the routines whose bodies may hold
    /// it, innermost last, and loses those that end before `at`.
    pub(super) fn scope_at(&self, open: &mut Vec<usize>, at: u32, batch: u32) -> VariableScope {
        while open
            .last()
            .and_then(|&id| self.routines.get(id))
            .is_some_and(|routine| routine.span.end <= at)
        {
            open.pop();
        }
        match open.last().and_then(|&id| self.routines.get(id)) {
            Some(routine) => VariableScope::Routine(routine.span.start),
            None => VariableScope::Batch(batch),
        }
    }

    /// The routine whose variables live in `scope`, by its place; `None` for
    /// a scope that is no routine's own.
    fn routine_of(&self, scope: VariableScope) -> Option<usize> {
        match scope {
            VariableScope::Routine(start) => self
                .routines
                .iter()
                .position(|routine| routine.span.start == start),
            VariableScope::Session | VariableScope::Batch(_) | VariableScope::Block(_) => None,
        }
    }

    /// A statement in `scope` that starts at `at` assigns `text` to its
    /// variable.
    pub(super) fn assigned(
        &mut self,
        names: VariableNames<'_>,
        scope: VariableScope,
        text: &ir::dynamic_sql::AssignedText,
        at: u32,
    ) {
        let Some(target) = names.variable(scope, &text.name, text.session) else {
            return;
        };
        self.first_assigned.entry(target.clone()).or_insert(at);
        let shape = match (text.read, text.pieces.as_slice()) {
            (Some(ir::dynamic_sql::ValueRead::Data), _) => AssignedShape::Data,
            (
                Some(
                    ir::dynamic_sql::ValueRead::Routine { .. }
                    | ir::dynamic_sql::ValueRead::Element
                    | ir::dynamic_sql::ValueRead::Status,
                ),
                _,
            ) => AssignedShape::Value,
            (None, [piece]) => match piece {
                ir::dynamic_sql::TextPiece::Variable {
                    name,
                    quoting: ir::dynamic_sql::HoleQuoting::Raw,
                    session,
                    ..
                } => match names.variable(scope, name, *session) {
                    Some(from) => AssignedShape::Copy {
                        from,
                        selected: text.selected,
                    },
                    None => AssignedShape::Value,
                },
                ir::dynamic_sql::TextPiece::Literal(literal) => AssignedShape::Literal(*literal),
                ir::dynamic_sql::TextPiece::Value { .. } => AssignedShape::Value,
                ir::dynamic_sql::TextPiece::Variable { .. }
                | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
                | ir::dynamic_sql::TextPiece::QuotedName(_)
                | ir::dynamic_sql::TextPiece::TemplateText { .. }
                | ir::dynamic_sql::TextPiece::Verbatim(_)
                | ir::dynamic_sql::TextPiece::Character { .. }
                | ir::dynamic_sql::TextPiece::Rewritten { .. }
                | ir::dynamic_sql::TextPiece::Choice { .. }
                | ir::dynamic_sql::TextPiece::Break => AssignedShape::Built,
            },
            (None, []) => AssignedShape::Value,
            (None, [_, _, ..]) => AssignedShape::Built,
        };
        self.shapes.entry(target.clone()).or_default().push(shape);
        let written: Vec<_> = ir::dynamic_sql::executed_variables(&text.pieces)
            .into_iter()
            .filter_map(|variable| {
                Some((
                    names.variable(scope, &variable.name, variable.session)?,
                    variable,
                    at,
                ))
            })
            .collect();
        if !written.is_empty() {
            self.written.entry(target).or_default().extend(written);
        }
    }

    /// A statement in `scope` that starts at `at` runs the text of `pieces`.
    pub(super) fn executed(
        &mut self,
        names: VariableNames<'_>,
        scope: VariableScope,
        pieces: &[ir::dynamic_sql::TextPiece],
        at: u32,
    ) {
        for variable in ir::dynamic_sql::executed_variables(pieces) {
            if let Some(key) = names.variable(scope, &variable.name, variable.session) {
                self.runs.push((key, RunWays::of(&variable), at));
            }
        }
    }

    /// The statement at `at` runs the routine `variable`'s value names.
    pub(super) fn target(&mut self, variable: FlowVariable, at: u32) {
        let way = RunWays {
            target: true,
            ..RunWays::default()
        };
        self.runs.push((variable, way, at));
    }

    /// Where the text `variable` holds comes from, every assignment of it
    /// and of each variable it copies read, wherever it stands: one
    /// parameter's value, a row a query returns, values whose text is not
    /// known, or text the script holds. A parameter never assigned holds the
    /// caller's value; a variable neither assigned nor a parameter holds
    /// text not established here.
    pub(super) fn body_text(&self, variable: &FlowVariable) -> BodyText {
        let mut seen: std::collections::BTreeSet<FlowVariable> = std::collections::BTreeSet::new();
        // Each name to read, with whether a `SELECT` gave its value.
        let mut pending = vec![(variable.clone(), false)];
        let mut parameters: std::collections::BTreeSet<FlowVariable> =
            std::collections::BTreeSet::new();
        let (mut data, mut value, mut held) = (false, false, false);
        while let Some((at, selected)) = pending.pop() {
            if !seen.insert(at.clone()) {
                continue;
            }
            let shapes = self.shapes.get(&at).map(Vec::as_slice).unwrap_or_default();
            if shapes.is_empty() {
                match (self.is_parameter(&at), selected) {
                    (true, _) => {
                        parameters.insert(at);
                    }
                    // A name a `SELECT` reads that no statement assigns is a
                    // column of its row.
                    (false, true) => data = true,
                    (false, false) => held = true,
                }
                continue;
            }
            for shape in shapes {
                match shape {
                    AssignedShape::Copy { from, selected } => {
                        pending.push((from.clone(), *selected))
                    }
                    AssignedShape::Data => data = true,
                    AssignedShape::Value => value = true,
                    AssignedShape::Literal(_) | AssignedShape::Built => held = true,
                }
            }
        }
        match (data, held, value, parameters.len()) {
            (true, _, _, _) => BodyText::FromData,
            (false, false, false, 1) => BodyText::Parameter,
            (false, false, true, 0) => BodyText::ValueOnly,
            (false, true, _, _) | (false, false, false, _) | (false, false, true, _) => {
                BodyText::Held
            }
        }
    }

    /// The literal `variable`'s one assignment gives it, where it has one
    /// assignment, of a literal.
    fn single_literal(&self, variable: &FlowVariable) -> Option<lexer::token::Span> {
        match self.shapes.get(variable).map(Vec::as_slice) {
            Some([AssignedShape::Literal(literal)]) => Some(*literal),
            Some(_) | None => None,
        }
    }

    /// `pieces`, run as `origin` says, as a [`WrittenRun`]: where the text of
    /// `variable`, the variable they are run whole, comes from, the literal
    /// its one assignment gives it, and whether `given_back` says a call may
    /// give it back.
    pub(super) fn written_run(
        &self,
        pieces: Vec<ir::dynamic_sql::TextPiece>,
        origin: run_bodies::RunOrigin,
        variable: Option<FlowVariable>,
        given_back: impl Fn(&FlowVariable) -> bool,
    ) -> WrittenRun {
        WrittenRun {
            pieces,
            origin,
            body_text: variable.as_ref().map(|variable| self.body_text(variable)),
            single_literal: variable
                .as_ref()
                .and_then(|variable| self.single_literal(variable)),
            given_back: variable.as_ref().is_some_and(given_back),
        }
    }

    /// Whether `variable` is a parameter of the routine whose variable it is.
    pub(super) fn is_parameter(&self, variable: &FlowVariable) -> bool {
        let (scope, key) = variable;
        self.routine_of(*scope)
            .and_then(|id| self.routines.get(id))
            .is_some_and(|routine| routine.names(key))
    }

    /// Whether `variable` is a parameter of the routine whose body runs it
    /// at `at`, assigned in that body before: the text run is then what the
    /// assignment wrote, not the call's.
    fn parameter_assigned_before(&self, variable: &FlowVariable, at: u32) -> bool {
        let (scope, key) = variable;
        let Some(id) = self.routine_of(*scope) else {
            return false;
        };
        self.routines
            .get(id)
            .is_some_and(|routine| routine.names(key))
            && self
                .first_assigned
                .get(variable)
                .is_some_and(|&assigned| assigned < at)
    }

    /// The calls of a named routine `stmt`, at `at` in `scope`, makes.
    pub(super) fn called(
        &mut self,
        stmt: &'a ast::AstStmt,
        at: u32,
        scope: VariableScope,
        sql: &str,
        synonyms: &ir::dynamic_sql::ScriptSynonyms,
        dialect: &dyn dialect::Dialect,
    ) {
        for call in ir::dynamic_sql::routine_calls(stmt, sql, synonyms, dialect) {
            // A query an assignment holds is read again as a statement of
            // its own; each call is read once.
            if !self.calls_read.insert(call.node) {
                continue;
            }
            let written = routine_name(call.name, sql);
            if written.is_empty() {
                continue;
            }
            // A synonym in force where the statement runs names the routine
            // it stands for.
            let name = synonyms
                .resolve(&written, at)
                .map_or(written, |synonym| synonym.target.clone());
            let arguments: Vec<(Option<IdentKey>, Option<&ast::AstExpr>)> = call
                .arguments
                .into_iter()
                .map(|(name, value)| (name.and_then(|name| variable_key(&name, sql)), value))
                .collect();
            let texts = arguments
                .iter()
                .map(|(_, value)| {
                    let span = (*value)?.span();
                    let text = sql.get(span.start as usize..span.end as usize)?;
                    crate::ir::span_extract::string_literal_value(text)
                })
                .collect();
            self.calls.push(ScriptCall {
                statement: call.node == stmt.node_id(),
                table: call.table,
                owner: stmt.span(),
                at,
                scope,
                name,
                name_span: call.name,
                span: call.span,
                runs: call.runs,
                arguments,
                texts,
            });
        }
    }

    /// The routine `stmt` creates, by its place among the routines: a
    /// procedure or a function, or a statement holding a routine's body.
    pub(super) fn created(&mut self, stmt: &ast::AstStmt, sql: &str) -> Option<usize> {
        let (name, params) = match ir::dynamic_sql::created_routine_parts(stmt) {
            Some(created) => (
                routine_name(created.name, sql),
                created
                    .params
                    .iter()
                    .map(|param| {
                        (
                            param.name_span.and_then(|span| variable_key(&span, sql)),
                            param.mode,
                        )
                    })
                    .collect(),
            ),
            None if creates_routine(stmt) => (Vec::new(), Vec::new()),
            None => return None,
        };
        let id = self.routines.len();
        if let Some(last) = name.last() {
            self.named.entry(last.clone()).or_default().push(id);
        }
        self.routines.push(CreatedRoutine {
            name,
            params,
            span: stmt.span(),
            unread: definition_unread(stmt),
        });
        Some(id)
    }

    /// The text of each call's argument that the routine called runs, as
    /// (where the call's statement starts, the scope of its variables, the
    /// pieces of the text run): the
    /// argument whole where the routine runs its parameter as the whole
    /// text, and each of its literals as written, quotes and all, where the
    /// routine writes it into the text run. A routine runs a parameter
    /// whose text reaches a variable a statement of its body runs, through
    /// the values of its variables and through the arguments of the calls
    /// its body makes, at any depth. A routine another script of the run
    /// defines, as `elsewhere` tells each of its definitions, runs an
    /// argument as that definition says; a call statement into a routine
    /// the run holds no definition of has every argument read as written
    /// into the text run. Each variable's ways grow at most three times,
    /// and each argument's text is read once. With them, the text of each
    /// argument one of several routines a name binds to may run whole, the
    /// text of each argument a routine of the dialect runs as SQL, by the
    /// statement that calls it, and where each call binds its arguments
    /// ([`ArgumentsRun`]).
    pub(super) fn arguments_run(
        self,
        uses: ArgumentUses,
        names: VariableNames<'_>,
        dialect: &dyn dialect::Dialect,
        given_back: &dyn Fn(&FlowVariable) -> bool,
    ) -> ArgumentsRun {
        let ArgumentUses {
            bound_to,
            bound,
            ambiguous,
            by_path,
            outside,
            system_runs,
            parameters: parameter_arguments,
            mut texts,
            ways,
            run_here: _,
        } = uses;
        if bound.is_empty() && outside.is_empty() {
            return ArgumentsRun {
                bound: parameter_arguments,
                ..ArgumentsRun::default()
            };
        }
        let mut text_of = |(c, a): (usize, usize)| {
            self.calls
                .get(c)
                .map(|call| texts.of(call, (c, a), names, dialect))
                .unwrap_or_default()
        };
        // Each argument run, with every way a routine called runs it.
        // The arguments a routine the script does not define runs.
        let run_outside: std::collections::BTreeSet<(usize, usize)> =
            outside.keys().copied().collect();
        let mut run: std::collections::BTreeMap<(usize, usize), RunWays> = outside;
        // The same by each routine of the script that runs it.
        let mut run_by: std::collections::BTreeMap<
            (usize, usize),
            std::collections::BTreeMap<usize, RunWays>,
        > = std::collections::BTreeMap::new();
        for (param, arguments) in &bound {
            let how = ways.get(param).copied().unwrap_or_default();
            if how.is_empty() {
                continue;
            }
            let routine = self.routine_of(param.0);
            for &argument in arguments {
                let now = run.entry(argument).or_default();
                *now = now.union(how);
                if let Some(routine) = routine {
                    let now = run_by
                        .entry(argument)
                        .or_default()
                        .entry(routine)
                        .or_default();
                    *now = now.union(how);
                }
            }
        }
        // The text of an argument a routine runs, as a run of the call.
        let argument_run = |call: &ScriptCall<'_>,
                            text: Vec<ir::dynamic_sql::TextPiece>,
                            origin| {
            let variable = run_whole_variable(names, call.scope, &text);
            ScriptRun {
                owner: call.owner,
                text: ScriptRunText::Written(self.written_run(text, origin, variable, given_back)),
            }
        };
        let mut routine_runs: Vec<ScriptRun> = system_runs
            .iter()
            .filter_map(|&(c, a)| {
                let call = self.calls.get(c)?;
                Some(argument_run(
                    call,
                    text_of((c, a)),
                    run_bodies::RunOrigin::SystemRoutine,
                ))
            })
            .collect();
        let mut out = Vec::new();
        let mut may_run = Vec::new();
        let mut commands = Vec::new();
        let mut bound_runs: Vec<BoundRun> = Vec::new();
        for ((c, a), how) in run {
            let Some(call) = self.calls.get(c) else {
                continue;
            };
            let (at, scope) = (call.at, call.scope);
            let text = text_of((c, a));
            if how.command {
                let argument = call.arguments.get(a).and_then(|(_, value)| *value);
                commands.extend(argument.map(|argument| CommandArgument {
                    at,
                    scope,
                    argument: argument.span(),
                    pieces: text.clone(),
                }));
            }
            let bound_here = bound_to.get(&c).cloned().unwrap_or_default();
            let path_decides = by_path.contains(&c) && !run_outside.contains(&(c, a));
            // A run only the script's routines make is one where a path to
            // the call finds one of them in force.
            let mut routine_runs = RunsOf {
                routines: match run_outside.contains(&(c, a)) {
                    true => None,
                    false => Some(bound_here.clone()),
                },
                plain: &mut routine_runs,
                bound: &mut bound_runs,
            };
            // A routine called names the routine it runs by the argument:
            // a routine named by text is not followed.
            if how.target {
                routine_runs.push(ScriptRun {
                    owner: call.owner,
                    text: ScriptRunText::NotRead(analyzer::RunUnread::TargetNotKnown),
                });
            }
            match path_decides {
                // Each of the script's routines its name binds to that runs
                // the argument whole runs it where a path to the call finds
                // that one in force and no other.
                true => {
                    for (&routine, ways) in run_by.get(&(c, a)).into_iter().flatten() {
                        if ways.whole {
                            routine_runs.bound.push(BoundRun {
                                run: argument_run(
                                    call,
                                    text.clone(),
                                    run_bodies::RunOrigin::BoundArgument,
                                ),
                                routines: vec![routine],
                                among: Some(bound_here.clone()),
                            });
                        }
                    }
                }
                // The one routine the call names runs the argument whole.
                false => {
                    if how.whole && !ambiguous.contains(&c) && !system_runs.contains(&(c, a)) {
                        routine_runs.push(argument_run(
                            call,
                            text.clone(),
                            run_bodies::RunOrigin::BoundArgument,
                        ));
                        // Another file's routine runs it where the paths do
                        // not walk: what the text does there is not read.
                        if run_outside.contains(&(c, a)) {
                            routine_runs.push(ScriptRun {
                                owner: call.owner,
                                text: ScriptRunText::NotRead(analyzer::RunUnread::RoutineElsewhere),
                            });
                        }
                    }
                }
            }
            // A routine of several a name binds to that runs the argument
            // whole may run it: its text is read for what it masks alone,
            // and, where no path decides which runs, the call's run is not
            // read.
            let how = if ambiguous.contains(&c) {
                if how.whole {
                    may_run.push((at, scope, text.clone()));
                    match path_decides {
                        true => {}
                        false => routine_runs.push(ScriptRun {
                            owner: call.owner,
                            text: ScriptRunText::NotRead(analyzer::RunUnread::RoutineNotKnown),
                        }),
                    }
                }
                how.written_into()
            } else {
                how
            };
            out.extend(
                argument_run_texts(text, how)
                    .into_iter()
                    .map(|pieces| (at, scope, pieces)),
            );
        }
        ArgumentsRun {
            run: out,
            may_run,
            commands,
            command_parameters: ways
                .into_iter()
                .filter(|(variable, how)| how.command && self.is_parameter(variable))
                .map(|(variable, _)| variable)
                .collect(),
            routine_runs,
            bound_runs,
            bound: parameter_arguments,
        }
    }

    /// What binds to and runs each argument of the script's calls, and how
    /// the text of each variable is run, for [`Self::arguments_run`].
    pub(super) fn argument_uses(
        &self,
        names: VariableNames<'_>,
        dialect: &dyn dialect::Dialect,
        elsewhere: &dyn facts::reasoning::Reasoning,
    ) -> ArgumentUses {
        // Each argument bound to a parameter that takes a secret of a
        // routine another script defines.
        let mut secret_elsewhere: Vec<SecretPlace> = Vec::new();
        // Each argument a parameter is bound to, as (call, argument).
        // The script's routines each call binds to, by their places.
        let mut bound_to: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        let mut bound: std::collections::BTreeMap<FlowVariable, Vec<(usize, usize)>> =
            std::collections::BTreeMap::new();
        // The calls a name binds to more than one routine of (a bare name
        // over routines of several schemas, a routine several scripts
        // define): their arguments are masked as the routines run them, and
        // none is read as the statements run.
        let mut ambiguous: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        // Those whose name binds only to routines of the script, several of
        // them: which runs is the paths'.
        let mut by_path: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        // How each argument is run by a routine the script does not define.
        let mut outside: std::collections::BTreeMap<(usize, usize), RunWays> =
            std::collections::BTreeMap::new();
        // The arguments a routine of the dialect runs as SQL.
        let mut system_runs: std::collections::BTreeSet<(usize, usize)> =
            std::collections::BTreeSet::new();
        // The dialect's functions, read once the first call needs them.
        for (c, call) in self.calls.iter().enumerate() {
            let Some(last) = call.name.last() else {
                continue;
            };
            let mut routines_bound = 0usize;
            for &id in self.named.get(last).into_iter().flatten() {
                let Some(routine) = self.routines.get(id) else {
                    continue;
                };
                if !ir::lower::routine_names_agree(&routine.name, &call.name) {
                    continue;
                }
                routines_bound += 1;
                bound_to.entry(c).or_default().push(id);
                // A routine whose body was not read may run any argument.
                if routine.unread {
                    for argument in 0..call.arguments.len() {
                        outside.entry((c, argument)).or_default().operand = true;
                    }
                }
                let places = call.places(routine, dialect);
                for (position, (param, _)) in routine.params.iter().enumerate() {
                    let Some(param) = param else {
                        continue;
                    };
                    for argument in call.bound_arguments(&places, position) {
                        bound
                            .entry((VariableScope::Routine(routine.span.start), param.clone()))
                            .or_default()
                            .push((c, argument));
                    }
                }
            }
            let definitions = elsewhere.routines_elsewhere(&call.name);
            routines_bound += definitions.len();
            if definitions.iter().any(|definition| definition.unread) {
                for argument in 0..call.arguments.len() {
                    outside.entry((c, argument)).or_default().operand = true;
                }
            }
            for definition in &definitions {
                // A definition another script holds gives its parameters in
                // the order declared, each with how its mode takes a place.
                let places: Vec<ParameterPlace<'_>> = definition
                    .parameters
                    .iter()
                    .map(|param| ParameterPlace {
                        name: param.name.as_ref(),
                        place: param.binding.place(call.statement),
                    })
                    .collect();
                for (position, param) in definition.parameters.iter().enumerate() {
                    let naming = param
                        .name
                        .as_ref()
                        .map_or(Naming::Plain, |name| Naming::of(name.as_str()))
                        .max(param.secret);
                    if naming != Naming::Plain {
                        let values = call
                            .bound_arguments(&places, position)
                            .into_iter()
                            .filter_map(|argument| call.arguments.get(argument))
                            .filter_map(|(_, value)| *value);
                        secret_elsewhere.extend(values.map(|value| SecretPlace {
                            at: value.span(),
                            naming,
                        }));
                    }
                    let (whole, operand) = match param.run {
                        Some(facts::reasoning::ArgumentRun::Whole) => (true, false),
                        Some(facts::reasoning::ArgumentRun::WrittenInto) => (false, true),
                        None => (false, false),
                    };
                    let how = RunWays {
                        whole,
                        operand,
                        command: param.command,
                        ..RunWays::default()
                    };
                    if how.is_empty() {
                        continue;
                    }
                    for argument in call.bound_arguments(&places, position) {
                        let now = outside.entry((c, argument)).or_default();
                        *now = now.union(how);
                    }
                }
            }
            // A routine the dialect defines does with each argument what it
            // states, an argument it runs as SQL text read as text the call
            // runs. What cannot be established is withheld: a routine the
            // run holds no definition of may run any argument it is called
            // with, and a function too where a function a user defines can
            // run SQL text and the dialect defines none of its name.
            if routines_bound == 0 {
                let uses = match system_routine_uses(call, dialect) {
                    Some(uses) => uses,
                    None if call.statement
                        || (may_run_sql_text(dialect, call.table)
                            && !names_builtin_function(&call.name, dialect)) =>
                    {
                        vec![(None, None); call.arguments.len()]
                    }
                    None => Vec::new(),
                };
                for (argument, (reads, masked)) in uses.into_iter().enumerate() {
                    let how = match (reads, masked) {
                        (
                            Some(
                                dialect::ArgumentUse::Value
                                | dialect::ArgumentUse::Server
                                | dialect::ArgumentUse::Name
                                | dialect::ArgumentUse::Flag
                                | dialect::ArgumentUse::WritesIntoSql
                                | dialect::ArgumentUse::ConnectionString,
                            ),
                            _,
                        ) => continue,
                        (
                            Some(
                                dialect::ArgumentUse::RunsSql
                                | dialect::ArgumentUse::RunsSqlRemotely
                                | dialect::ArgumentUse::RunsSqlInJob
                                | dialect::ArgumentUse::RunsSqlInOwnSession,
                            ),
                            _,
                        ) => {
                            system_runs.insert((c, argument));
                            RunWays {
                                whole: true,
                                ..RunWays::default()
                            }
                        }
                        // The forms the call fits read the argument apart,
                        // as a name, an option, a connection or SQL text it
                        // runs: masked as the SQL text, which masks the most
                        // of those, and not read as statements.
                        (
                            None,
                            Some(
                                dialect::ArgumentUse::RunsSql
                                | dialect::ArgumentUse::RunsSqlRemotely
                                | dialect::ArgumentUse::RunsSqlInJob
                                | dialect::ArgumentUse::RunsSqlInOwnSession,
                            ),
                        ) => RunWays {
                            whole: true,
                            ..RunWays::default()
                        },
                        (None, Some(dialect::ArgumentUse::ConnectionString)) => continue,
                        (Some(dialect::ArgumentUse::Command), _)
                        | (None, Some(dialect::ArgumentUse::Command)) => RunWays {
                            operand: true,
                            command: true,
                            ..RunWays::default()
                        },
                        (Some(dialect::ArgumentUse::Credential), _)
                        | (
                            None,
                            Some(
                                dialect::ArgumentUse::Value
                                | dialect::ArgumentUse::Server
                                | dialect::ArgumentUse::Name
                                | dialect::ArgumentUse::Flag
                                | dialect::ArgumentUse::WritesIntoSql
                                | dialect::ArgumentUse::Credential,
                            )
                            | None,
                        ) => RunWays {
                            operand: true,
                            ..RunWays::default()
                        },
                    };
                    let now = outside.entry((c, argument)).or_default();
                    *now = now.union(how);
                }
            }
            if routines_bound > 1 {
                ambiguous.insert(c);
            }
            if definitions.is_empty() && bound_to.get(&c).is_some_and(|ids| ids.len() > 1) {
                by_path.insert(c);
            }
        }
        // Where each argument bound to each parameter is written.
        let parameters = bound
            .iter()
            .map(|(param, arguments)| {
                let spans = arguments
                    .iter()
                    .filter_map(|&(c, a)| {
                        self.calls
                            .get(c)
                            .and_then(|call| call.arguments.get(a))
                            .and_then(|(_, value)| *value)
                            .map(|value| value.span())
                    })
                    .collect();
                (param.clone(), spans)
            })
            .collect();
        let parameter_arguments = BoundArguments {
            parameters,
            secret_elsewhere,
        };
        let mut texts = ArgumentTexts::default();
        // No call binds a parameter, and none runs an argument.
        if bound.is_empty() && outside.is_empty() {
            return ArgumentUses {
                parameters: parameter_arguments,
                ..ArgumentUses::default()
            };
        }
        let mut text_of = |(c, a): (usize, usize)| {
            let call = self.calls.get(c)?;
            Some((call.scope, texts.of(call, (c, a), names, dialect)))
        };
        let runs = || {
            self.runs.iter().map(|(variable, how, at)| {
                let how = match self.parameter_assigned_before(variable, *at) {
                    true => how.written_into(),
                    false => *how,
                };
                (variable.clone(), how)
            })
        };
        // The variables an argument run outside the script writes, each run
        // as the argument is.
        let mut written_outside = |of: &dyn Fn(&(usize, usize)) -> bool| {
            let mut out: Vec<(FlowVariable, RunWays)> = Vec::new();
            for (argument, how) in outside.iter().filter(|(argument, _)| of(argument)) {
                let Some((scope, text)) = text_of(*argument) else {
                    continue;
                };
                for written in ir::dynamic_sql::executed_variables(&text) {
                    let variable = names.variable(scope, &written.name, written.session);
                    out.extend(variable.map(|variable| (variable, how.carried_to(&written))));
                }
            }
            out
        };
        let (withheld, by_dialect) = (
            written_outside(&|_| true),
            written_outside(&|argument| system_runs.contains(argument)),
        );
        let ways = self.grown_ways(runs().chain(withheld), &bound, names, &mut text_of);
        let run_here = self.grown_ways(runs().chain(by_dialect), &bound, names, &mut text_of);
        ArgumentUses {
            bound_to,
            bound,
            ambiguous,
            by_path,
            outside,
            system_runs,
            parameters: parameter_arguments,
            texts,
            ways,
            run_here: run_here.into_keys().collect(),
        }
    }

    /// How each variable's text is run, grown from `seeds`, those of the
    /// statements that run text, until nothing grows: through the values of
    /// the variables, and through the arguments `bound` to the parameters,
    /// each with its scope and text as `text_of` gives them.
    fn grown_ways(
        &self,
        seeds: impl Iterator<Item = (FlowVariable, RunWays)>,
        bound: &std::collections::BTreeMap<FlowVariable, Vec<(usize, usize)>>,
        names: VariableNames<'_>,
        text_of: &mut dyn FnMut(
            (usize, usize),
        )
            -> Option<(VariableScope, Vec<ir::dynamic_sql::TextPiece>)>,
    ) -> std::collections::BTreeMap<FlowVariable, RunWays> {
        let mut ways: std::collections::BTreeMap<FlowVariable, RunWays> =
            std::collections::BTreeMap::new();
        let mut pending: Vec<FlowVariable> = Vec::new();
        let reach = |ways: &mut std::collections::BTreeMap<FlowVariable, RunWays>,
                     pending: &mut Vec<FlowVariable>,
                     variable: FlowVariable,
                     how: RunWays| {
            let now = ways.entry(variable.clone()).or_default();
            let grown = now.union(how);
            if grown != *now {
                *now = grown;
                pending.push(variable);
            }
        };
        for (variable, how) in seeds {
            reach(&mut ways, &mut pending, variable, how);
        }
        while let Some(variable) = pending.pop() {
            let how = ways.get(&variable).copied().unwrap_or_default();
            for (written, as_written, at) in self.written.get(&variable).into_iter().flatten() {
                // A parameter assigned before its text is written into
                // another variable's gives it what the assignment wrote.
                let carried = how.carried_to(as_written);
                let carried = if self.parameter_assigned_before(written, *at) {
                    carried.written_into()
                } else {
                    carried
                };
                reach(&mut ways, &mut pending, written.clone(), carried);
            }
            for &argument in bound.get(&variable).into_iter().flatten() {
                let Some((scope, text)) = text_of(argument) else {
                    continue;
                };
                for written in ir::dynamic_sql::executed_variables(&text) {
                    if let Some(variable) = names.variable(scope, &written.name, written.session) {
                        reach(&mut ways, &mut pending, variable, how.carried_to(&written));
                    }
                }
            }
        }
        ways
    }
}

/// Where [`TextFlows::arguments_run`] puts the runs of one argument:
/// among the runs, or, where only the script's `routines` run it, among
/// those a path to the call must find one of them in force for.
struct RunsOf<'r> {
    routines: Option<Vec<usize>>,
    plain: &'r mut Vec<ScriptRun>,
    bound: &'r mut Vec<BoundRun>,
}

impl RunsOf<'_> {
    fn push(&mut self, run: ScriptRun) {
        match &self.routines {
            Some(routines) => self.bound.push(BoundRun {
                run,
                routines: routines.clone(),
                among: None,
            }),
            None => self.plain.push(run),
        }
    }
}

/// A run of an argument only the script's routines run, by their places
/// ([`ArgumentsRun::bound_runs`]).
#[derive(Debug, Clone)]
pub struct BoundRun {
    pub run: ScriptRun,
    pub routines: Vec<usize>,
    /// Where it is the run of one of several routines the call's name binds
    /// to, those: read where a path to the call finds no other of them in
    /// force, else not read, the routine not known.
    pub among: Option<Vec<usize>>,
}

/// The pieces of the text of each argument asked for, by its call and its
/// place in it, each read once.
#[derive(Default)]
struct ArgumentTexts(std::collections::BTreeMap<(usize, usize), Vec<ir::dynamic_sql::TextPiece>>);

impl ArgumentTexts {
    /// The text of the argument `at` places, one of `call`'s; empty where it
    /// is not an expression.
    fn of(
        &mut self,
        call: &ScriptCall<'_>,
        at: (usize, usize),
        names: VariableNames<'_>,
        dialect: &dyn dialect::Dialect,
    ) -> Vec<ir::dynamic_sql::TextPiece> {
        self.0
            .entry(at)
            .or_insert_with(|| {
                call.arguments
                    .get(at.1)
                    .and_then(|(_, value)| *value)
                    .map(|value| ir::dynamic_sql::text_pieces(value, names.sql, dialect))
                    .unwrap_or_default()
            })
            .clone()
    }
}

/// What [`TextFlows::argument_uses`] reads of a script's calls, each argument
/// by its call and its place in it.
#[derive(Default)]
pub(super) struct ArgumentUses {
    /// The script's routines each call binds to, by their places.
    bound_to: std::collections::BTreeMap<usize, Vec<usize>>,
    /// Each argument each parameter is bound to.
    bound: std::collections::BTreeMap<FlowVariable, Vec<(usize, usize)>>,
    /// The calls a name binds to more than one routine of.
    ambiguous: std::collections::BTreeSet<usize>,
    /// Those whose name binds only to routines of the script.
    by_path: std::collections::BTreeSet<usize>,
    /// How each argument is run by a routine the script does not define.
    outside: std::collections::BTreeMap<(usize, usize), RunWays>,
    /// The arguments a routine of the dialect runs as SQL.
    system_runs: std::collections::BTreeSet<(usize, usize)>,
    /// Where the calls bind arguments to parameters.
    parameters: BoundArguments,
    texts: ArgumentTexts,
    /// How each variable's text is run, or withheld as text that may be.
    ways: std::collections::BTreeMap<FlowVariable, RunWays>,
    /// The variables whose text a statement of the script runs, whole or
    /// written into the text it runs, or names the routine it runs by;
    /// through the values of other variables and the parameters they are
    /// passed to.
    pub(super) run_here: std::collections::BTreeSet<FlowVariable>,
}

/// What [`TextFlows::arguments_run`] reads of a script's calls.
#[derive(Default)]
pub(super) struct ArgumentsRun {
    /// The text of each argument a routine called runs.
    pub(super) run: Vec<ArgumentText>,
    /// The text of each argument one of the routines a name binds to runs
    /// whole, where another may not: what it masks is read, never the
    /// statements it runs.
    pub(super) may_run: Vec<ArgumentText>,
    /// Each argument run as an operating-system command.
    pub(super) commands: Vec<CommandArgument>,
    /// The parameters run, whole, as operating-system commands.
    pub(super) command_parameters: Vec<FlowVariable>,
    /// Each argument a routine runs as SQL, as a run of its call; a call
    /// one of several routines may answer is not read.
    pub(super) routine_runs: Vec<ScriptRun>,
    /// Each argument only routines the script defines run, as a run of its
    /// call: read where a path to the call finds one of them in force.
    pub(super) bound_runs: Vec<BoundRun>,
    /// Where the calls bind arguments to parameters.
    pub(super) bound: BoundArguments,
}

/// What a routine of the dialect does with an argument, and what a report
/// masks of it where the forms a call fits read it apart
/// ([`system_routine_uses`]).
type ArgumentReading = (Option<dialect::ArgumentUse>, Option<dialect::ArgumentUse>);

/// What the routine of `dialect`'s own that `call` names does with each of
/// its arguments ([`dialect::Dialect::system_routine`]), each with what a
/// report masks of it where the forms the call fits read it apart
/// ([`dialect::SystemRoutine::masking_uses`]); `None` where the call names
/// none.
fn system_routine_uses(
    call: &ScriptCall<'_>,
    dialect: &dyn dialect::Dialect,
) -> Option<Vec<ArgumentReading>> {
    let parts: Vec<&str> = call.name.iter().map(IdentKey::as_str).collect();
    let routine = dialect.system_routine(&parts)?;
    let written: Vec<dialect::WrittenArgument<'_>> = call
        .arguments
        .iter()
        .zip(&call.texts)
        .map(|((name, value), text)| dialect::WrittenArgument {
            name: name.as_ref().map(IdentKey::as_str),
            value: value.map_or(dialect::WrittenValue::Other, dialect::WrittenValue::of),
            text: text.as_deref(),
        })
        .collect();
    Some(
        routine
            .argument_uses(&written)
            .into_iter()
            .zip(routine.masking_uses(&written))
            .collect(),
    )
}

/// The texts a routine run `how` runs of an argument whose text is `text`:
/// the text written in as one string where the routine writes it into the
/// text it runs, what is around it being the routine's and not the call's,
/// and the text whole where it runs it whole.
fn argument_run_texts(
    text: Vec<ir::dynamic_sql::TextPiece>,
    how: RunWays,
) -> Vec<Vec<ir::dynamic_sql::TextPiece>> {
    use ir::dynamic_sql::TextPiece;
    let mut out = Vec::new();
    if text.is_empty() {
        return out;
    }
    if how.operand || how.quoted {
        out.push(
            std::iter::once(TextPiece::Break)
                .chain(text.iter().map(written_quoted))
                .chain(std::iter::once(TextPiece::Break))
                .collect(),
        );
    }
    if how.whole {
        out.push(text);
    }
    out
}

/// `piece` written as a quoted literal: a literal's text with its quotes,
/// a variable's value quoted as a literal.
fn written_quoted(piece: &ir::dynamic_sql::TextPiece) -> ir::dynamic_sql::TextPiece {
    use ir::dynamic_sql::{HoleQuoting, TextPiece};
    match piece {
        TextPiece::Literal(literal) => TextPiece::QuotedLiteral(*literal),
        TextPiece::Variable {
            name,
            at,
            quoting: HoleQuoting::Raw,
            session,
            cut,
            narrowed,
        } => TextPiece::Variable {
            name: *name,
            at: *at,
            quoting: HoleQuoting::LitQuoter,
            session: *session,
            cut: *cut,
            narrowed: *narrowed,
        },
        TextPiece::Choice { at, choices } => TextPiece::Choice {
            at: *at,
            choices: choices
                .iter()
                .map(|choice| choice.iter().map(written_quoted).collect())
                .collect(),
        },
        TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Variable { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Break => piece.clone(),
    }
}
