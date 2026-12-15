// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What each statement does as a step of the script's paths, and the steps
//! resolved once every routine of the script is known.

use crate::context_fold::bodies::{
    BodyChange, BodyChangeKind, BodyChangeRead, BodyKind, BodyRuns, BodyStatement, Unkeyed,
};
use crate::context_fold::in_force::{RoutineChange, RoutinePlace};
use crate::context_fold::keys::{PrincipalId, StaticKeys, VarId};
use crate::context_fold::namespace::{NamespaceSet, RoutineNamespace};
use crate::context_fold::objects::{NetworkRuleEvent, PropertyChange, PropertyChangeKind};
use crate::context_fold::text_effects::{RunnableCall, TextBody, TextRoutineName};
use crate::context_fold::touches::{CarriedIn, Leaves, PlaceLayout, RoutineTouches, ScriptTouches};
use crate::context_fold::variables::{FlowVariable, VariableScope};
use crate::routines::{bound_argument, BoundArgument, ParameterPlace};
use crate::{dialect, driver, facts, ir, lexer, IdentKey};

/// The statements of SQL text a statement runs, as the text's own fold
/// reads them, where the walk of the script's paths reads them where the
/// text runs ([`ContextDomain::text_statement`]).
#[derive(Debug, Clone)]
pub(crate) struct TextSteps {
    pub(crate) body: std::sync::Arc<driver::OwnBody>,
    pub(crate) place: TextPlace,
    /// What each of its statements does, by its step in the text's fold.
    pub(crate) steps: std::sync::Arc<Vec<StatementStep>>,
    /// The keys of the text's fold.
    pub(crate) keys: std::sync::Arc<StaticKeys>,
    /// Where it holds a value the run does not know.
    pub(crate) holes: std::sync::Arc<[lexer::token::Span]>,
}

/// What SQL text with [`TextSteps`] is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TextPlace {
    /// A string literal run whole, by its span.
    Literal((u32, u32)),
    /// Text built of pieces, run by the statement starting at `at`: its
    /// text, a hole marker standing for each value the run does not know.
    Built { at: u32, text: String },
}

/// What a statement runs that the walk opens no context for.
#[derive(Debug, Clone)]
pub(super) enum CallReach {
    /// The routines its calls run ([`StatementStep::routine_calls`]): of
    /// the script, those in force where a path runs it; of SQL text it runs,
    /// those of their names.
    Routines,
    /// Those of its own calls; SQL text it runs, read, calls a name a
    /// routine of the run answers ([`TextCalls::called`]): the walk of the
    /// text resolves each of those calls where it reads it.
    Text,
}

/// A variable a statement assigns ([`StatementStep::assigned`]).
#[derive(Debug, Clone)]
pub(super) struct StepAssignment {
    pub(super) variable: VarId,
    /// The pieces of the text it writes; none for a value that is one of
    /// several texts.
    pub(super) pieces: Option<Vec<ir::dynamic_sql::TextPiece>>,
    /// How many times the statement assigns it.
    pub(super) rows: ir::dynamic_sql::SelectedRows,
    /// The SQL text the statement runs assigns it, not the statement.
    pub(super) by_text: bool,
    /// Its place among the arguments of the statement's own call (`CALL`,
    /// `EXEC`), where it is one: the routine run may give it back.
    pub(super) argument: Option<usize>,
    /// The statement marks it written by the routine it runs (T-SQL
    /// `OUTPUT`): written, to a value not known, wherever the run does not
    /// read that routine. An argument not marked is written only by a
    /// routine read whose parameter gives it back.
    pub(super) marked: bool,
}

/// What one statement, by its place in the flatten order, does to the
/// state its paths carry ([`ContextDomain`]).
#[derive(Debug, Clone)]
pub(crate) struct StatementStep {
    /// Where the variables it assigns live.
    pub(super) scope: VariableScope,
    /// What it sets the session's role and namespace to, the SQL text it
    /// runs read; `None` for nothing.
    pub(super) namespace: Option<Box<NamespaceSet>>,
    /// Each variable it assigns.
    pub(super) assigned: Vec<StepAssignment>,
    /// What it runs with no context opened for it.
    pub(super) calls: CallReach,
    /// It runs only code the run does not read (a routine nothing the run
    /// reads defines, SQL text not read): the walk opens a context of this
    /// kind with no body at it, which changes nothing.
    pub(super) unread_run: Option<driver::ContextKind>,
    /// What of the changes to the session that SQL text it runs, and the
    /// routines that text runs, make lasts past it; all where it runs none.
    pub(super) text_keeps: dialect::SessionChangesKept,
    /// The SQL text it runs may not run: it calls by value a routine that
    /// runs it, and the value may name another.
    pub(super) text_may_not_run: bool,
    /// The `SET search_path` clause of the routine it creates.
    pub(super) path_clause: Option<PathClause>,
    /// The routine it creates runs as another user, until it returns.
    pub(super) runs_as_other: bool,
    /// The routine it creates runs no body where an argument is NULL.
    pub(super) null_skips: bool,
    /// What it does to objects; `None` for nothing.
    pub(super) objects: Option<Box<StepObjects>>,
    /// The routine it creates, by its place among the routines.
    pub(super) routine: Option<usize>,
    /// The scheduled body it runs now (`EXECUTE TASK`), by its kind and its
    /// own name: in SQL text, one of the script's.
    pub(super) runs_now: Option<(BodyKind, IdentKey)>,
    /// The context its routine body opens: its definition, or a `DO`
    /// block's run where it is written.
    pub(super) opens: Option<driver::ContextKind>,
    /// Each text the SQL text it runs may be, with its statements where the
    /// walk reads them: none for a text not read, or whose statements the
    /// walk does not read.
    pub(super) walks: Vec<Option<std::sync::Arc<driver::OwnBody>>>,
    /// Each routine it calls ([`facts::ScriptContext::routine_calls`]),
    /// resolved where a path runs it ([`ContextDomain::resolve_call`]).
    pub(super) routine_calls: Vec<StepCall>,
    /// What it does to the routines in force; `None` for nothing.
    pub(super) routine_change: Option<Box<RoutineChange>>,
    /// The routines the SQL text it runs calls by name, reads as a table or
    /// runs now, with what of their changes to the session lasts past the
    /// text (`None`: objects alone).
    pub(super) text_runs: Vec<(RoutinePlace, Option<dialect::SessionChangesKept>)>,
    /// The routines SQL text it runs defines, by their places among the
    /// text's ([`RoutinePlace::Text`]).
    pub(super) text_routines: std::ops::Range<usize>,
    /// Whose child job runs it, where it runs as one.
    pub(super) job: Option<JobOf>,
    /// What it waits for, where it is an `AWAIT`.
    pub(super) awaits: Option<Awaited>,
    /// The variable whose whole text the SQL text it runs is.
    pub(super) runs_whole: Option<Box<WholeRun>>,
    /// The parameters of the routine it creates, in order.
    pub(super) parameters: Vec<StepParameter>,
    /// The namespace the name of the routine it creates writes.
    pub(super) written_namespace: Option<Box<RoutineNamespace>>,
    /// How it names what it changes, as a statement of SQL text.
    pub(crate) named: crate::context_fold::namespace::Naming,
    /// The function a trigger it creates runs, by its name as written.
    pub(super) bound_function: Option<Box<BoundFunction>>,
    /// The writes it makes into tables, each as written: where a trigger
    /// or a rule on one runs ([`crate::relations::writes::statement_writes`]).
    pub(crate) writes: Vec<crate::relations::writes::TableWrite>,
    /// It creates a routine whose body the run does not read: one in a
    /// language Lexega does not read, which changes nothing it reads.
    pub(super) body_unread: bool,
}

/// The function a trigger a statement creates runs
/// ([`StatementStep::bound_function`]).
#[derive(Debug, Clone)]
pub(super) struct BoundFunction {
    pub(super) name: facts::reasoning::TableIdentity,
    /// Its own name as written ([`facts::RoutineCallFacts::name`]).
    pub(super) written: facts::IdentName,
}

/// A statement that runs the whole text of a variable
/// ([`StatementStep::runs_whole`]).
#[derive(Debug, Clone)]
pub(super) struct WholeRun {
    pub(super) variable: VarId,
    /// What the statement sets of the session apart from the text it runs;
    /// `None` for nothing.
    pub(super) apart: Option<Box<NamespaceSet>>,
}

/// A parameter of the routine a statement creates
/// ([`StatementStep::parameters`]).
#[derive(Debug, Clone)]
pub(super) struct StepParameter {
    /// Its key; `None` for one with no name.
    pub(super) name: Option<IdentKey>,
    /// It holds the value of the call's argument where the body begins
    /// ([`dialect::EntryValue::Argument`]).
    pub(super) takes_argument: bool,
    /// How its mode takes a call's argument, in the dialect.
    pub(super) binding: dialect::ParameterBinding,
    /// The pieces of the text of its `DEFAULT`, which a call that passes no
    /// argument to it binds.
    pub(super) default: Option<Vec<ir::dynamic_sql::TextPiece>>,
    /// Its type, as a signature reads it; `None` where none is written.
    pub(super) type_key: Option<crate::routines::ParamType>,
    /// Whether the value a call that passes no argument to it binds is
    /// NULL: its `DEFAULT`'s.
    pub(super) default_null: ArgumentNull,
    /// It gives the caller's argument the value it holds where the routine
    /// returns (`OUT`, `INOUT`, `OUTPUT`).
    pub(super) passes_back: bool,
}

/// An argument a call passes ([`StepCall::arguments`]).
#[derive(Debug, Clone)]
pub(super) struct StepArgument {
    /// The parameter it is written to by name, where it is.
    pub(super) name: Option<IdentKey>,
    /// The pieces of its text; `None` where it is not an expression.
    pub(super) pieces: Option<Vec<ir::dynamic_sql::TextPiece>>,
    /// Whether its value is NULL.
    pub(super) null: ArgumentNull,
}

/// Whether a call's argument may hold, after the call, what the routine
/// left its parameter ([`StepCall::passes_back`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PassedBack {
    /// The parameter at this place takes it and gives it back.
    From(usize),
    /// No parameter gives it back.
    No,
    /// Not known.
    NotKnown,
}

/// Whether a value a call passes is NULL ([`StepArgument::null`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ArgumentNull {
    /// A literal other than `NULL`.
    IsNot,
    /// Any other value, or none written: it may be NULL.
    May,
    /// The literal `NULL`.
    Is,
}

impl ArgumentNull {
    /// Whether `value`, in parentheses or not, is NULL; `None` for a value
    /// that is not an expression.
    pub(super) fn of(value: Option<&crate::ast::AstExpr>) -> Self {
        use crate::context_fold::namespace::{config_part, ConfigPart};
        match value.map(|value| config_part(ir::dynamic_sql::unparenthesized(value))) {
            Some(ConfigPart::Literal(literal)) => match literal {
                crate::ast::AstLiteral::Null { .. } => ArgumentNull::Is,
                crate::ast::AstLiteral::Number { .. }
                | crate::ast::AstLiteral::Money { .. }
                | crate::ast::AstLiteral::String { .. }
                | crate::ast::AstLiteral::Adjacent { .. }
                | crate::ast::AstLiteral::StringWithJinja { .. }
                | crate::ast::AstLiteral::Boolean { .. }
                | crate::ast::AstLiteral::Interval { .. } => ArgumentNull::IsNot,
            },
            Some(ConfigPart::Call { .. } | ConfigPart::Other) | None => ArgumentNull::May,
        }
    }
}

impl StepParameter {
    /// The parameters of the routine `stmt`, of `sql`, creates.
    pub(super) fn of(
        stmt: &crate::ast::AstStmt,
        sql: &str,
        dialect: &dyn dialect::Dialect,
    ) -> Vec<Self> {
        let Some(created) = ir::dynamic_sql::created_routine_parts(stmt) else {
            return Vec::new();
        };
        created
            .params
            .iter()
            .map(|param| {
                let binding = dialect.parameter_binding(param.mode);
                StepParameter {
                    passes_back: crate::routines::passes_back(param.mode),
                    name: param
                        .name_span
                        .and_then(|span| crate::context_fold::variables::variable_key(&span, sql)),
                    takes_argument: match binding.entry {
                        dialect::EntryValue::Argument => true,
                        dialect::EntryValue::Other | dialect::EntryValue::NotStated => false,
                    },
                    binding,
                    default: param
                        .default_expr
                        .as_deref()
                        .map(|value| ir::dynamic_sql::text_pieces(value, sql, dialect)),
                    default_null: ArgumentNull::of(param.default_expr.as_deref()),
                    type_key: crate::routines::every_param_type(
                        std::slice::from_ref(param),
                        sql,
                        dialect,
                    )
                    .and_then(|mut types| types.pop()),
                }
            })
            .collect()
    }
}

impl StepCall {
    /// Whether the argument at `argument` holds, after a run of the routine
    /// whose parameters are `parameters`, what it left the parameter the
    /// argument binds.
    pub(super) fn passes_back(&self, parameters: &[StepParameter], argument: usize) -> PassedBack {
        let mut known = true;
        for (position, parameter) in parameters.iter().enumerate() {
            match self.bound_at(parameters, position) {
                BoundArgument::At(at) if at == argument => {
                    return match parameter.passes_back {
                        true => PassedBack::From(position),
                        false => PassedBack::No,
                    };
                }
                BoundArgument::At(_) | BoundArgument::Unbound => {}
                BoundArgument::NotKnown => known = false,
            }
        }
        match known {
            true => PassedBack::No,
            false => PassedBack::NotKnown,
        }
    }

    /// The place among the call's arguments of the one bound to the
    /// parameter at `position` of `parameters` ([`bound_argument`]).
    fn bound_at(&self, parameters: &[StepParameter], position: usize) -> BoundArgument<usize> {
        let places: Vec<ParameterPlace<'_>> = parameters
            .iter()
            .map(|parameter| ParameterPlace {
                name: parameter.name.as_ref(),
                place: parameter.binding.place(self.statement),
            })
            .collect();
        let names: Vec<Option<&IdentKey>> = self
            .arguments
            .iter()
            .map(|argument| argument.name.as_ref())
            .collect();
        bound_argument(&places, position, &names)
    }

    /// The argument bound to the parameter at `position` of `parameters`
    /// ([`bound_argument`]).
    pub(super) fn argument_for(
        &self,
        parameters: &[StepParameter],
        position: usize,
    ) -> BoundArgument<&StepArgument> {
        match self.bound_at(parameters, position) {
            BoundArgument::At(at) => match self.arguments.get(at) {
                Some(argument) => BoundArgument::At(argument),
                None => BoundArgument::Unbound,
            },
            BoundArgument::Unbound => BoundArgument::Unbound,
            BoundArgument::NotKnown => BoundArgument::NotKnown,
        }
    }
}

/// A routine's `SET search_path` clause ([`StatementStep::path_clause`]):
/// the path its body runs under, the caller's given back at its return.
#[derive(Debug, Clone)]
pub(super) enum PathClause {
    /// The path it lists.
    Listed(Box<NamespaceSet>),
    /// `FROM CURRENT`: the path where the routine is created.
    FromCurrent,
}

/// What an `AWAIT` waits for ([`StatementStep::awaits`]).
#[derive(Debug, Clone)]
pub(super) enum Awaited {
    /// Every child job running.
    All,
    /// The child job of this `RESULTSET`.
    Job(FlowVariable),
    /// A job the walk does not know.
    NotKnown,
}

/// Whose a child job that may be running is ([`PathContext::jobs`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum JobOf {
    /// The job a `RESULTSET` holds: the one its last `ASYNC` assignment
    /// started.
    Held(FlowVariable),
    /// Jobs started for a `RESULTSET` an `ASYNC` assignment since gave
    /// another: only `AWAIT ALL` or the end of the statement holding them
    /// waits for them.
    Unheld,
}

/// A call a statement makes of a routine ([`StatementStep::routine_calls`]).
#[derive(Debug, Clone)]
pub(super) struct StepCall {
    /// The name it calls, each part normalized: the routine a synonym in
    /// force at the statement stands for, else as written.
    pub(super) name: facts::reasoning::TableIdentity,
    /// Its own name as written ([`facts::RoutineCallFacts::name`]).
    pub(super) written: facts::IdentName,
    /// The routines of its name the script defines, wherever, and those
    /// carried. One SQL text the script runs defines is in force from the
    /// statement of the text defining it, on the paths through it: the walk
    /// resolves a call of it there ([`ContextDomain::resolve_call`]).
    pub(super) named: Vec<RoutinePlace>,
    /// What of their changes reach past it.
    pub(super) leaves: Leaves,
    /// How many times it runs in one run of the statement.
    pub(super) runs: driver::SiteRuns,
    /// The call, among the statement's, whose argument holds it; it runs
    /// before that call.
    pub(super) within: Option<usize>,
    /// Each argument it passes, in order.
    pub(super) arguments: Vec<StepArgument>,
    /// It is a statement (`CALL`, `EXEC`), not a function call.
    pub(super) statement: bool,
    /// Its span ([`ir::dynamic_sql::RoutineCall::span`]).
    pub(super) span: lexer::token::Span,
    /// The value naming the routine it calls, where a value does: read where
    /// a path runs it ([`ContextDomain::resolve_call`]).
    pub(super) by_value: Option<CalledValue>,
    /// A function's call of a name the dialect builds in, in SQL text whose
    /// own fold no routine answers it in: the routine of its name in force
    /// where the text runs, else the dialect's own function, which runs no
    /// statement and is no routine call.
    pub(super) builtin: bool,
}

/// The value naming the routine a call runs (`CALL IDENTIFIER($p)()`,
/// T-SQL `EXEC @p`; [`StepCall::by_value`]).
#[derive(Debug, Clone)]
pub(super) struct CalledValue {
    /// The name as written.
    pub(super) written: String,
    /// The variable whose whole text is the name, where it is one's.
    pub(super) variable: Option<VarId>,
}

/// What a statement does to objects ([`StatementStep`]).
#[derive(Debug, Clone, Default)]
pub(super) struct StepObjects {
    pub(super) network: Option<NetworkRuleEvent>,
    /// Each with where its name is written.
    pub(super) principals: Vec<(
        PrincipalId,
        Option<ir::privilege_plan::CreatedPrincipal>,
        lexer::token::Span,
    )>,
    pub(super) properties: Vec<PropertyChange>,
    /// What it does to the tables whose rows are rows of another.
    pub(super) links: Vec<crate::relations::triggers::LinkRead>,
    /// What it does to the tables a schema or a database holds, each part
    /// its names omit not filled ([`crate::relations::namespace_change`]).
    pub(super) namespaces: Vec<crate::catalog::NamespaceChange>,
    /// Every trigger of a table, as written, of the session's database or
    /// of the server, enabled or disabled (`ALTER TABLE … ENABLE | DISABLE
    /// TRIGGER ALL | USER`, T-SQL `ENABLE | DISABLE TRIGGER ALL ON`).
    pub(super) trigger_states: Vec<(crate::context_fold::bodies::TriggerScope, bool)>,
    /// What it does to the bodies that run with no call.
    pub(super) bodies: Vec<BodyChange>,
    /// The routines of the scheduled bodies it runs now (`EXECUTE TASK`).
    pub(super) executes: Vec<RoutinePlace>,
}

impl StepObjects {
    /// Whether it moves, ends, links, enables or disables the triggers and
    /// rules of tables: a table renamed or dropped, a schema or database
    /// changed, tables linked, a table's triggers enabled or disabled.
    pub(super) fn moves_hooks(&self) -> bool {
        !self.namespaces.is_empty()
            || !self.links.is_empty()
            || !self.trigger_states.is_empty()
            || self.properties.iter().any(|change| match change.change {
                PropertyChangeKind::Rename { .. } | PropertyChangeKind::Clear => true,
                PropertyChangeKind::Replace(_) | PropertyChangeKind::Update(_) => false,
            })
    }

    /// What of it moves, ends, links, enables or disables the triggers and
    /// rules of tables ([`Self::moves_hooks`]), all named as written.
    pub(super) fn hooks_part(&self) -> Self {
        Self {
            properties: self.properties.clone(),
            links: self.links.clone(),
            namespaces: self.namespaces.clone(),
            trigger_states: self.trigger_states.clone(),
            ..Self::default()
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.network.is_none()
            && self.principals.is_empty()
            && self.properties.is_empty()
            && self.links.is_empty()
            && self.namespaces.is_empty()
            && self.trigger_states.is_empty()
            && self.bodies.is_empty()
            && self.executes.is_empty()
    }
}

impl StatementStep {
    /// What it sets the session's role and namespace to.
    pub(super) fn namespace(&self) -> Option<&NamespaceSet> {
        self.namespace.as_deref()
    }

    /// What it does to objects.
    pub(super) fn objects(&self) -> Option<&StepObjects> {
        self.objects.as_deref()
    }

    /// What it does to the bodies that run with no call.
    pub(super) fn bodies(&self) -> &[BodyChange] {
        self.objects()
            .map_or(&[], |objects| objects.bodies.as_slice())
    }

    /// `change` made to a body that runs with no call.
    fn push_body(&mut self, change: BodyChange) {
        self.objects
            .get_or_insert_with(Box::default)
            .bodies
            .push(change);
    }
}

/// What a statement leaves to read once every routine of the script is
/// known ([`resolve_steps`]): the calls it makes where the call may run
/// statements, the body it runs where no context opens (`runs`: SQL text, or a
/// routine it calls), the statement running SQL text (`text_run`) and
/// whether that text was read, what it does to the bodies that run with no
/// call, what SQL text it runs, read, calls and puts in force, and the
/// routine whose body holds it.
#[derive(Clone)]
pub(super) struct PendingStep {
    pub(super) calls: Vec<PendingCall>,
    pub(super) runs: Option<driver::ContextKind>,
    pub(super) text_run: Option<lexer::token::Span>,
    pub(super) text_read: bool,
    /// The calls the text read makes reading a procedure as a table
    /// ([`TextCalls::table_called`]).
    pub(super) text_table_called: Vec<RunnableCall>,
    pub(super) bodies: BodyStatement,
    pub(super) in_text: Vec<TextBody>,
    pub(super) text_called: Vec<RunnableCall>,
    /// The scheduled bodies the text read runs now ([`TextCalls::executes`]).
    pub(super) text_executes: Vec<(BodyKind, IdentKey)>,
    /// The routines the text read gives rights ([`TextCalls::rights`]).
    pub(super) text_rights: Vec<IdentKey>,
    pub(super) holder: Option<usize>,
    /// Where the statement starts.
    pub(super) start: u32,
}

/// A call a statement makes that may run statements by its form
/// ([`PendingStep`]).
#[derive(Clone)]
pub(super) struct PendingCall {
    pub(super) runnable: RunnableCall,
    /// What of its routine's changes reach past it.
    pub(super) leaves: Leaves,
    /// The name it calls, a synonym in force followed ([`ScriptCall::name`]).
    pub(super) name: facts::reasoning::TableIdentity,
    /// Its own name as written.
    pub(super) written: facts::IdentName,
    /// Its span ([`ir::dynamic_sql::RoutineCall::span`]).
    pub(super) span: lexer::token::Span,
    /// How many times it runs in one run of the statement.
    pub(super) runs: driver::SiteRuns,
    /// Each argument it passes, in order.
    pub(super) arguments: Vec<StepArgument>,
    /// It is a statement (`CALL`, `EXEC`), not a function call.
    pub(super) statement: bool,
    /// The value naming its routine, where a value does.
    pub(super) by_value: Option<CalledValue>,
    /// Of such a call, the routines the literals assigned to the value
    /// name: those a run of the routine holding it may run.
    pub(super) value_names: Vec<RunnableCall>,
}

/// A routine SQL text the script runs defines, read into the script's keys
/// ([`TextRoutine`]).
pub(super) struct DefinedInText {
    pub(super) name: TextRoutineName,
    pub(super) touches: RoutineTouches,
    /// What its run leaves its caller.
    pub(super) leaves: Leaves,
    pub(super) origin: TextOrigin,
}

/// Where a routine SQL text defines is defined: the keys of the text's own
/// fold, and its place among that fold's routines.
#[derive(Debug, Clone)]
pub(super) struct TextOrigin {
    pub(super) keys: std::sync::Arc<StaticKeys>,
    pub(super) place: usize,
}

/// `steps` with what each runs and does to the bodies that run with no
/// call, `pending` read against the routines the script creates, `named`
/// by the last part of their names, those SQL text the script runs
/// defines, `text`, which follow them, and those `carried` from the scripts
/// run before, which follow those; `holders` the routine whose body
/// holds each, `leaves` what a run of each leaves its caller, `scheduled`
/// where the dialect's scheduled bodies run,
/// `body` what a routine's body keeps of its changes to the session where
/// it returns; and what each routine, the script's and then the text's,
/// may change where it runs. A call reaches the routines its name names; a
/// name nothing defines names none.
#[allow(clippy::too_many_arguments)] // each input is a distinct part of the fold
pub(super) fn resolve_steps(
    steps: &mut [StatementStep],
    pending: Vec<PendingStep>,
    named: &std::collections::BTreeMap<IdentKey, Vec<usize>>,
    text: &[DefinedInText],
    carried: &[CarriedIn],
    holders: &[Option<usize>],
    leaves: &[Leaves],
    routines: usize,
    keys: &StaticKeys,
    in_text: bool,
    scheduled: dialect::ScheduledBodies,
    body: dialect::SessionChangesKept,
) -> ScriptTouches {
    let layout = PlaceLayout {
        script: routines,
        text: text.len(),
        carried: carried.len(),
    };
    let mut named: std::collections::BTreeMap<IdentKey, Vec<RoutinePlace>> = named
        .iter()
        .map(|(name, places)| {
            let places = places.iter().copied().map(RoutinePlace::Script).collect();
            (name.clone(), places)
        })
        .collect();
    for (at, routine) in text.iter().enumerate() {
        match &routine.name {
            TextRoutineName::Named(name) => named
                .entry(name.clone())
                .or_default()
                .push(RoutinePlace::Text(at)),
            // Defined under a name not known, it answers no name the run
            // knows.
            TextRoutineName::Computed | TextRoutineName::Action => {}
        }
    }
    for (at, routine) in carried.iter().enumerate() {
        for name in &routine.names {
            named
                .entry(name.clone())
                .or_default()
                .push(RoutinePlace::Carried(at));
        }
    }
    let all = layout.len();
    let dense = |place: RoutinePlace| layout.index(place);
    let by_name =
        |name: &IdentKey| -> Vec<RoutinePlace> { named.get(name).cloned().unwrap_or_default() };
    // A routine the script, or SQL text it runs, defines answers the name:
    // a call of it is of that routine, whatever the dialect builds in.
    let answered = |name: &IdentKey| named.contains_key(name);
    // The routines calls of `names` may run.
    let reached = |names: &[&IdentKey]| -> Vec<RoutinePlace> {
        names.iter().flat_map(|name| by_name(name)).collect()
    };
    // The routines the bodies of each kind run, by name, for a statement
    // that runs one now.
    let mut bodies_named: std::collections::BTreeMap<(BodyKind, IdentKey), Vec<RoutinePlace>> =
        std::collections::BTreeMap::new();
    // A body run in a session of its own reaches its runner with its
    // objects alone.
    let reach_of = |kind: BodyKind| match kind.runs_apart(scheduled) {
        true => Leaves::Objects,
        false => Leaves::All,
    };
    // What of each routine's changes reach the body holding it: of the
    // action of a body that runs with no call, what that body's run leaves.
    let mut held_reach = vec![Leaves::All; all];
    for (step, pending) in steps.iter_mut().zip(&pending) {
        for (written, read) in &pending.bodies.changes {
            let held: Vec<RoutinePlace> =
                step.routine.map(RoutinePlace::Script).into_iter().collect();
            match read {
                BodyChangeRead::Define(BodyRuns::Held, ..) | BodyChangeRead::Rebody => {
                    for routine in &held {
                        if let Some(reach) = dense(*routine).and_then(|at| held_reach.get_mut(at)) {
                            *reach = reach_of(written.kind);
                        }
                    }
                }
                BodyChangeRead::Define(BodyRuns::Named(..), ..)
                | BodyChangeRead::Drop
                | BodyChangeRead::Stop
                | BodyChangeRead::Start
                | BodyChangeRead::Rename(_) => {}
            }
            let kind = match read {
                BodyChangeRead::Define(runs, starts, replaces) => BodyChangeKind::Define {
                    runs: match runs {
                        BodyRuns::Held => held,
                        BodyRuns::Named(name, _) => reached(&[name]),
                    },
                    starts: *starts,
                    replaces: *replaces,
                },
                BodyChangeRead::Rebody => BodyChangeKind::Rebody { runs: held },
                BodyChangeRead::Drop => BodyChangeKind::Drop,
                BodyChangeRead::Stop => BodyChangeKind::Stop,
                BodyChangeRead::Start => BodyChangeKind::Start,
                BodyChangeRead::Rename(to) => BodyChangeKind::Rename { to: to.clone() },
            };
            match &kind {
                BodyChangeKind::Define { runs, .. } | BodyChangeKind::Rebody { runs } => {
                    bodies_named
                        .entry((written.kind, written.name.name.clone()))
                        .or_default()
                        .extend(runs.iter().copied());
                }
                BodyChangeKind::Drop
                | BodyChangeKind::Stop
                | BodyChangeKind::Start
                | BodyChangeKind::Rename { .. } => {}
            }
            step.push_body(BodyChange::Named(written.clone(), kind));
        }
        if let Some(kind) = pending.bodies.start_all {
            step.push_body(BodyChange::StartAll(kind));
        }
        // A body SQL text puts in force is one the paths cannot hold apart:
        // one whose action the text holds runs it; one running a function
        // the text names, the routines of that name; one enabled, or
        // running a function whose name the text does not know, none the
        // run knows.
        for body in &pending.in_text {
            let change = match body {
                TextBody::Held(kind, at, on, runs_at) => BodyChange::InText {
                    routines: vec![RoutinePlace::Text(*at)],
                    apart: kind.runs_apart(scheduled),
                    kind: *kind,
                    on: on.clone(),
                    runs_at: runs_at.clone(),
                },
                TextBody::Named(kind, function, on, runs_at) => BodyChange::InText {
                    routines: reached(&[function]),
                    apart: kind.runs_apart(scheduled),
                    kind: *kind,
                    on: on.clone(),
                    runs_at: runs_at.clone(),
                },
                TextBody::Computed(kind) | TextBody::Started(kind) => {
                    BodyChange::Unkeyed(match kind.runs_apart(scheduled) {
                        true => Unkeyed::Objects,
                        false => Unkeyed::Routines,
                    })
                }
            };
            step.push_body(change);
        }
    }
    let mut own: Vec<RoutineTouches> = vec![RoutineTouches::default(); routines];
    own.extend(text.iter().map(|routine| routine.touches.clone()));
    own.extend(carried.iter().map(|routine| routine.touches.clone()));
    let mut edges: Vec<Vec<(usize, Leaves)>> = vec![Vec::new(); all];
    // The routines SQL text a routine's body runs calls by name, with what
    // of their changes to the session lasts past the text.
    let mut text_edges: Vec<Vec<(usize, Option<dialect::SessionChangesKept>)>> =
        vec![Vec::new(); all];
    // A routine's body holds the routines it defines: what they may change
    // is the body's too.
    for (child, holder) in holders.iter().enumerate() {
        if let Some(out) = holder.and_then(|holder| edges.get_mut(holder)) {
            out.push((child, held_reach.get(child).copied().unwrap_or(Leaves::All)));
        }
    }
    // A routine SQL text defines calls, out of the text, the routines the
    // script answers its calls with.
    for (at, routine) in text.iter().enumerate() {
        let names: Vec<&IdentKey> = routine
            .touches
            .calls_out
            .iter()
            .filter_map(|call| call.routine(answered))
            .collect();
        let place = dense(RoutinePlace::Text(at));
        if let Some(out) = place.and_then(|place| edges.get_mut(place)) {
            out.extend(
                reached(&names)
                    .into_iter()
                    .filter_map(|callee| Some((dense(callee)?, Leaves::All))),
            );
        }
    }
    // A routine carried calls, out of its script, the routines this one
    // answers its calls with; what its own script answered is in its
    // touches.
    for (at, routine) in carried.iter().enumerate() {
        let names: Vec<&IdentKey> = routine
            .touches
            .calls_out
            .iter()
            .filter_map(|call| call.routine(answered))
            .collect();
        let place = dense(RoutinePlace::Carried(at));
        if let Some(out) = place.and_then(|place| edges.get_mut(place)) {
            out.extend(
                reached(&names)
                    .into_iter()
                    .filter_map(|callee| Some((dense(callee)?, Leaves::All))),
            );
        }
    }
    // The routines the script's SQL text gives rights.
    let text_altered: Vec<IdentKey> = pending
        .iter()
        .flat_map(|pending| pending.text_rights.iter().cloned())
        .collect();
    for (index, (step, pending)) in steps.iter_mut().zip(pending).enumerate() {
        // Each call of a routine, with the routines of its name: the
        // script's, which a path resolves against those in force there, and
        // those SQL text the script runs defines.
        // In SQL text, a call of a name the dialect builds in is resolved
        // where the text runs, among the routines in force there.
        let in_text_builtin = |call: &PendingCall| match &call.runnable {
            RunnableCall::BuiltinName(name) => in_text && !answered(name),
            RunnableCall::Routine(_) => false,
        };
        let routine_calls: Vec<&PendingCall> = pending
            .calls
            .iter()
            .filter(|call| call.runnable.routine(answered).is_some() || in_text_builtin(call))
            .collect();
        step.routine_calls = routine_calls
            .iter()
            .enumerate()
            .filter_map(|(at, call)| {
                let builtin = in_text_builtin(call);
                let routine = match &call.runnable {
                    RunnableCall::BuiltinName(name) if builtin => name,
                    RunnableCall::Routine(_) | RunnableCall::BuiltinName(_) => {
                        call.runnable.routine(answered)?
                    }
                };
                let named: Vec<RoutinePlace> = reached(&[routine])
                    .into_iter()
                    .filter(|place| match place {
                        RoutinePlace::Script(_) | RoutinePlace::Carried(_) => true,
                        RoutinePlace::Text(_) => false,
                    })
                    .collect();
                // The nearest call before it whose span holds its own.
                let within = routine_calls[..at].iter().rposition(|outer| {
                    outer.span.start <= call.span.start && call.span.end <= outer.span.end
                });
                Some(StepCall {
                    name: call.name.clone(),
                    written: call.written.clone(),
                    named,
                    leaves: call.leaves,
                    runs: call.runs,
                    within,
                    arguments: call.arguments.clone(),
                    statement: call.statement,
                    span: call.span,
                    by_value: call.by_value.clone(),
                    builtin,
                })
            })
            .collect();
        // The routines its calls may run, with what of their changes reach
        // past each call.
        // A call by value may run each routine the value's literals name.
        let called: Vec<(RoutinePlace, Leaves)> = pending
            .calls
            .iter()
            .flat_map(|call| {
                std::iter::once(&call.runnable)
                    .chain(&call.value_names)
                    .filter_map(|runnable| Some((runnable.routine(answered)?, call.leaves)))
            })
            .flat_map(|(name, leaves)| {
                reached(&[name])
                    .into_iter()
                    .map(move |callee| (callee, leaves))
            })
            .collect();
        // The routines of the names SQL text it runs, read, calls, and the
        // scheduled bodies it runs now, by name: of their changes to the
        // session, what lasts past the text; a procedure the text reads as a
        // table, or a body run in a session of its own, changes objects
        // alone. A name nothing defines runs none.
        let kept = step.text_keeps.min(body);
        let mut text_places: Vec<(RoutinePlace, Option<dialect::SessionChangesKept>)> = Vec::new();
        for (calls, lasts) in [
            (&pending.text_called, Some(kept)),
            (&pending.text_table_called, None),
        ] {
            for name in calls.iter().filter_map(|call| call.routine(answered)) {
                text_places.extend(by_name(name).into_iter().map(|place| (place, lasts)));
            }
        }
        for (kind, name) in &pending.text_executes {
            let lasts = match kind.runs_apart(scheduled) {
                true => None,
                false => Some(kept),
            };
            text_places.extend(
                bodies_named
                    .get(&(*kind, name.clone()))
                    .into_iter()
                    .flatten()
                    .map(|place| (*place, lasts)),
            );
        }
        text_places.sort();
        text_places.dedup();
        step.text_runs = text_places.clone();
        let mut executes: Vec<RoutinePlace> = Vec::new();
        if let Some((kind, name)) = &pending.bodies.executes {
            executes.extend(
                bodies_named
                    .get(&(*kind, name.clone()))
                    .into_iter()
                    .flatten()
                    .copied(),
            );
        }
        // The routines the bodies it defines run, with what of their changes
        // reach a routine holding it.
        let defined: Vec<(RoutinePlace, Leaves)> = step
            .bodies()
            .iter()
            .flat_map(|change| match change {
                BodyChange::Named(written, BodyChangeKind::Define { runs, .. })
                | BodyChange::Named(written, BodyChangeKind::Rebody { runs }) => runs
                    .iter()
                    .map(|routine| (*routine, reach_of(written.kind)))
                    .collect(),
                BodyChange::Named(
                    _,
                    BodyChangeKind::Drop
                    | BodyChangeKind::Stop
                    | BodyChangeKind::Start
                    | BodyChangeKind::Rename { .. },
                )
                | BodyChange::StartAll(_)
                | BodyChange::Unkeyed(_)
                | BodyChange::InText { .. } => Vec::new(),
            })
            .collect();
        if let Some(holder) = pending.holder {
            if let Some(touches) = own.get_mut(holder) {
                touches.read(step, (index, pending.start), keys, scheduled);
                // The calls of names nothing here defines, its own and those
                // of SQL text it runs, which a script running this one's
                // text, or run after it, may answer.
                touches.calls_out.extend(
                    pending
                        .calls
                        .iter()
                        .map(|call| &call.runnable)
                        .chain(pending.text_called.iter())
                        .filter(|call| {
                            call.routine(answered)
                                .is_some_and(|name| !named.contains_key(name))
                        })
                        .cloned(),
                );
            }
            if let Some(out) = edges.get_mut(holder) {
                let mut callees: Vec<(RoutinePlace, Leaves)> = called.clone();
                if let Some((kind, _)) = &pending.bodies.executes {
                    callees.extend(executes.iter().map(|routine| (*routine, reach_of(*kind))));
                }
                callees.extend(defined);
                out.extend(
                    callees
                        .into_iter()
                        .filter_map(|(callee, reach)| Some((dense(callee)?, reach))),
                );
            }
            if let Some(out) = text_edges.get_mut(holder) {
                out.extend(
                    text_places
                        .iter()
                        .filter_map(|(callee, lasts)| Some((dense(*callee)?, *lasts))),
                );
            }
        }
        // A body it runs where nothing it runs was read: a routine no
        // script or read text defines, SQL text not read.
        let runs_read = !text_places.is_empty()
            || !called.is_empty()
            || !executes.is_empty()
            || pending.text_read;
        step.unread_run = pending.runs.filter(|_| !runs_read);
        step.calls = match text_places.is_empty() {
            true => CallReach::Routines,
            false => CallReach::Text,
        };
        if !executes.is_empty() {
            step.objects.get_or_insert_with(Box::default).executes = executes;
        }
    }
    let mut leaves = leaves.to_vec();
    leaves.resize(routines, Leaves::All);
    leaves.extend(text.iter().map(|routine| routine.leaves));
    leaves.extend(carried.iter().map(|routine| routine.leaves));
    // A routine whose rights a statement, SQL text or a routine SQL text
    // defines may change leaves anything to what calls or holds it.
    let mut altered: Vec<&IdentKey> = text
        .iter()
        .flat_map(|routine| routine.touches.rights_changed.iter())
        .chain(text_altered.iter())
        .collect();
    for step in steps.iter() {
        match step.routine_change.as_deref() {
            Some(RoutineChange::Rights { from, .. }) => altered.push(&from.name),
            Some(
                RoutineChange::Define { .. }
                | RoutineChange::Drop(_)
                | RoutineChange::Rename { .. }
                | RoutineChange::MoveAny,
            )
            | None => {}
        }
    }
    let mut weakest = leaves.clone();
    for place in altered.into_iter().flat_map(by_name) {
        if let Some(leaves) = dense(place).and_then(|at| weakest.get_mut(at)) {
            *leaves = Leaves::All;
        }
    }
    let closed = ScriptTouches::closed(layout, own, &edges, &text_edges, &weakest, leaves);
    closed
        .with_origins(text.iter().map(|routine| routine.origin.clone()).collect())
        .with_bodies_named(bodies_named)
}
