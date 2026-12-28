// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! AST-based SQL extraction from Python source files.
//!
//! Uses ruff_python_parser (the Ruff Python parser) to parse Python source
//! into a full AST, then walks the tree to find SQL execution calls like
//! `spark.sql("...")`, `cursor.execute("...")`, etc.
//!
//! A call's SQL is a string written in the file: a literal or f-string
//! argument, or a name bound to one. A name is read as Python scopes it, and
//! each string assignment that may reach the call is SQL the call may run.
//! A call whose SQL may be any other value is listed unread.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::Path;

use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{
    self as ast, Expr, ExprContext, FStringPart, InterpolatedStringElement, Stmt,
};
use ruff_python_parser::{parse_module, ParseError};
use ruff_text_size::Ranged;

#[cfg(test)]
use super::SqlEmbedding;
use super::{ExtractedSql, Extraction, OffsetMap, SqlCallPattern, UnreadCause, UnreadSql};
use crate::analyzer::LineIndex;

/// Extract the SQL of a Python source file.
///
/// Walks the Python AST for method calls matching the given patterns
/// (e.g., `spark.sql("...")`, `cursor.execute("...")`), and extracts the SQL
/// each runs. A file that does not parse is listed unread.
#[must_use]
pub fn extract_sql(source: &str, file_path: &Path, patterns: &[SqlCallPattern]) -> Extraction {
    let lines = LineIndex::new(source);
    let placed = OffsetMap::starting_at(0);
    match extract_placed(source, &placed, (source, &lines), file_path, patterns) {
        Ok(found) => found,
        Err(error) => Extraction {
            fragments: Vec::new(),
            unread: vec![unparsed(&error, &placed, (source, &lines), file_path)],
        },
    }
}

/// The SQL of the Python `module`, whose bytes `placed` takes to bytes of
/// the file `host` (its text and line index), in file order; the parser's
/// error where the module does not parse.
pub(crate) fn extract_placed(
    module: &str,
    placed: &OffsetMap,
    host: (&str, &LineIndex),
    file_path: &Path,
    patterns: &[SqlCallPattern],
) -> Result<Extraction, ParseError> {
    let parsed = parse_module(module)?.into_syntax();
    let mut walker = Walker::new(module, patterns, &parsed.body);
    walker.module(&parsed.body);
    let Found { fragments, unread } = walker.found;
    let place = |at: u32| host.1.position(host.0, placed.map(at as usize));
    Ok(Extraction {
        fragments: fragments
            .into_values()
            .map(|sql| {
                let map = OffsetMap::starting_at(sql.at as usize).then(placed, sql.text.len());
                let (text, holes) = match sql.formatted {
                    true => spark_format_fields(&sql.text, &sql.holes),
                    false => (sql.text, sql.holes),
                };
                let (text, mut stand_ins) = match sql.parameterized {
                    true => driver_markers_read(&text),
                    false => (text, Vec::new()),
                };
                // Each placeholder is a value the analysis does not know,
                // quoted as the module writes it
                stand_ins.extend(holes.iter().cloned());
                stand_ins.sort_by_key(|(span, _)| span.start);
                ExtractedSql {
                    stand_ins,
                    placeholders: holes.iter().map(|(span, _)| *span).collect(),
                    ..ExtractedSql::placed_in(
                        text,
                        file_path,
                        host,
                        &map,
                        sql.embedding,
                        !holes.is_empty(),
                    )
                }
            })
            .collect(),
        unread: unread
            .into_iter()
            .map(|(at, cause)| UnreadSql {
                origin_file: file_path.to_path_buf(),
                at: place(at),
                cause,
            })
            .collect(),
    }
    .in_file_order())
}

/// The unread place a module that does not parse is: where the parser
/// stopped, placed in the file as [`extract_placed`] places it.
pub(crate) fn unparsed(
    error: &ParseError,
    placed: &OffsetMap,
    host: (&str, &LineIndex),
    file_path: &Path,
) -> UnreadSql {
    let at = placed.map(error.location.start().to_usize());
    UnreadSql {
        origin_file: file_path.to_path_buf(),
        at: host.1.position(host.0, at),
        cause: UnreadCause::PythonSyntax(error.error.to_string()),
    }
}

/// A string assignment: the string's text (an f-string's with each
/// interpolation a placeholder), where that text begins in the module, and
/// each placeholder's span in the text with what the module writes there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StringValue {
    text: String,
    at: u32,
    holes: Vec<(crate::lexer::token::Span, String)>,
}

/// The values that may be bound to a name at a point: each string
/// assignment that may reach it, by where its text begins, and whether any
/// other value may.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Reaching {
    strings: BTreeMap<u32, StringValue>,
    other: bool,
}

impl Reaching {
    fn other() -> Self {
        Self {
            strings: BTreeMap::new(),
            other: true,
        }
    }

    fn string(value: StringValue) -> Self {
        Self {
            strings: BTreeMap::from([(value.at, value)]),
            other: false,
        }
    }

    fn merge(&mut self, more: &Reaching) {
        for (at, value) in &more.strings {
            self.strings.entry(*at).or_insert_with(|| value.clone());
        }
        self.other |= more.other;
    }
}

/// The names bound on some path to a point, and what each may hold. A name
/// absent is bound on no path.
type State = BTreeMap<String, Reaching>;

/// `into` with what `more` binds added.
fn merge_into(into: &mut State, more: &State) {
    for (name, reaching) in more {
        into.entry(name.clone()).or_default().merge(reaching);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Module,
    Function,
    Class,
    Comprehension,
}

impl ScopeKind {
    /// Whether a function defined in it sees its names.
    fn seen_from_functions(self) -> bool {
        match self {
            ScopeKind::Module | ScopeKind::Function | ScopeKind::Comprehension => true,
            ScopeKind::Class => false,
        }
    }

    /// Whether an assignment in it binds its name there: a comprehension
    /// binds its own targets alone, and `:=` the scope's around it.
    fn holds_assignments(self) -> bool {
        match self {
            ScopeKind::Module | ScopeKind::Function | ScopeKind::Class => true,
            ScopeKind::Comprehension => false,
        }
    }
}

/// A scope: its kind, the names local to it (a function's), and every value
/// bound to each name anywhere in it.
struct Scope {
    kind: ScopeKind,
    locals: HashSet<String>,
    pool: State,
}

/// A scope being read: where its code is walked in order, the state at the
/// point reached; a scope enclosing a function read later, its pool alone.
struct Frame {
    scope: usize,
    state: State,
    in_order: bool,
}

/// A function or lambda body, read once the scopes around it are read
/// whole: its body, its parameters, and the scopes it sees.
enum Deferred<'a> {
    Function(&'a ast::StmtFunctionDef, Vec<usize>),
    Lambda(&'a ast::ExprLambda, Vec<usize>),
}

/// Where a loop is left by `break`, and returned to by `continue`.
#[derive(Default)]
struct LoopExits {
    breaks: State,
    continues: State,
}

/// A SQL string a call runs.
struct FoundSql {
    text: String,
    at: u32,
    embedding: super::SqlEmbedding,
    /// Each placeholder of an f-string's interpolation: its span in `text`
    /// and what the module writes there.
    holes: Vec<(crate::lexer::token::Span, String)>,
    /// A DB-API `execute` call runs it with parameters, so the driver
    /// fills its `%s` and `%(name)s` markers.
    parameterized: bool,
    /// A `spark.sql` call formats it with keyword arguments, filling each
    /// `{…}` field.
    formatted: bool,
}

/// What the walk found: the SQL by where its text begins, and the calls
/// whose SQL is not written, by where the argument begins, with the call
/// as written.
#[derive(Default)]
struct Found {
    fragments: BTreeMap<u32, FoundSql>,
    unread: BTreeMap<u32, UnreadCause>,
}

/// Walks a module's code in the order it runs, keeping what each name may
/// hold, and finds the SQL calls in it.
struct Walker<'a> {
    module: &'a str,
    patterns: &'a [SqlCallPattern],
    /// Names a `global` or `nonlocal` statement names: a function may bind
    /// them whenever it runs.
    rebound: HashSet<String>,
    scopes: Vec<Scope>,
    frames: Vec<Frame>,
    loops: Vec<LoopExits>,
    /// For each `try` being read, the frame it is in and every state its
    /// body reached: what a handler may start from.
    tries: Vec<(usize, State)>,
    deferred: VecDeque<Deferred<'a>>,
    /// Whether calls found are recorded: false while a loop is read to its
    /// fixed point.
    recording: bool,
    found: Found,
}

impl<'a> Walker<'a> {
    fn new(module: &'a str, patterns: &'a [SqlCallPattern], body: &'a [Stmt]) -> Self {
        let mut declared = Bindings::default();
        declared.find_declared(body);
        Self {
            module,
            patterns,
            rebound: declared.declared,
            scopes: Vec::new(),
            frames: Vec::new(),
            loops: Vec::new(),
            tries: Vec::new(),
            deferred: VecDeque::new(),
            recording: true,
            found: Found::default(),
        }
    }

    /// Read the module, then each function and lambda body in it.
    fn module(&mut self, body: &'a [Stmt]) {
        let scope = self.new_scope(ScopeKind::Module, HashSet::new());
        self.frames.push(Frame {
            scope,
            state: State::new(),
            in_order: true,
        });
        self.block(body);
        self.frames.clear();
        while let Some(deferred) = self.deferred.pop_front() {
            self.deferred_body(deferred);
        }
    }

    fn new_scope(&mut self, kind: ScopeKind, locals: HashSet<String>) -> usize {
        self.scopes.push(Scope {
            kind,
            locals,
            pool: State::new(),
        });
        self.scopes.len() - 1
    }

    /// A function or lambda body: its parameters hold any value, the names
    /// it binds are its own, and a name it does not bind is read from the
    /// scopes around it, whole.
    fn deferred_body(&mut self, deferred: Deferred<'a>) {
        let (parameters, chain) = match &deferred {
            Deferred::Function(function, chain) => (Some(&*function.parameters), chain.clone()),
            Deferred::Lambda(lambda, chain) => (lambda.parameters.as_deref(), chain.clone()),
        };
        let mut bindings = Bindings::default();
        match &deferred {
            Deferred::Function(function, _) => bindings.find_in(&function.body),
            Deferred::Lambda(lambda, _) => bindings.visit_expr(&lambda.body),
        }
        let mut state = State::new();
        for parameter in parameters.into_iter().flat_map(|p| p.iter()) {
            let name = parameter.name().to_string();
            bindings.bound.insert(name.clone());
            state.insert(name, Reaching::other());
        }
        let locals: HashSet<String> = bindings
            .bound
            .difference(&bindings.declared)
            .cloned()
            .collect();
        let scope = self.new_scope(ScopeKind::Function, locals);
        self.scopes[scope].pool = state.clone();
        self.frames = chain
            .iter()
            .map(|&scope| Frame {
                scope,
                state: State::new(),
                in_order: false,
            })
            .collect();
        self.frames.push(Frame {
            scope,
            state,
            in_order: true,
        });
        match deferred {
            Deferred::Function(function, _) => self.block(&function.body),
            Deferred::Lambda(lambda, _) => self.visit_expr(&lambda.body),
        }
        self.frames.clear();
    }

    /// The scopes a function defined here sees: every one around it but a
    /// class body.
    fn chain(&self) -> Vec<usize> {
        self.frames
            .iter()
            .map(|frame| frame.scope)
            .filter(|&scope| self.scopes[scope].kind.seen_from_functions())
            .collect()
    }

    fn state(&self) -> State {
        self.frames
            .last()
            .map(|frame| frame.state.clone())
            .unwrap_or_default()
    }

    fn set_state(&mut self, state: State) {
        if let Some(frame) = self.frames.last_mut() {
            frame.state = state;
        }
    }

    /// What `name` may hold where it is read.
    fn resolve(&self, name: &str) -> Reaching {
        let mut found = self.lookup(name);
        if self.rebound.contains(name) {
            found.other = true;
        }
        found
    }

    fn lookup(&self, name: &str) -> Reaching {
        let innermost = self.frames.len().saturating_sub(1);
        for (depth, frame) in self.frames.iter().enumerate().rev() {
            let scope = &self.scopes[frame.scope];
            let held = if frame.in_order {
                &frame.state
            } else {
                &scope.pool
            };
            match scope.kind {
                ScopeKind::Comprehension => {
                    if let Some(reaching) = held.get(name) {
                        return reaching.clone();
                    }
                }
                // A class body's names are seen by its own code alone.
                ScopeKind::Class => {
                    if depth == innermost {
                        if let Some(reaching) = held.get(name) {
                            return reaching.clone();
                        }
                    }
                }
                ScopeKind::Function => {
                    if scope.locals.contains(name) {
                        return held.get(name).cloned().unwrap_or_default();
                    }
                }
                // A name the module never binds is a built-in, or comes from
                // code Lexega does not read.
                ScopeKind::Module => {
                    return match held.get(name) {
                        Some(reaching) => reaching.clone(),
                        None if frame.in_order => Reaching::default(),
                        None => Reaching::other(),
                    };
                }
            }
        }
        Reaching::other()
    }

    /// Bind `name` in the innermost scope that is not a comprehension's.
    fn bind(&mut self, name: &str, value: Reaching) {
        let Some(index) = self
            .frames
            .iter()
            .rposition(|frame| self.scopes[frame.scope].kind.holds_assignments())
        else {
            return;
        };
        let scope = self.frames[index].scope;
        self.scopes[scope]
            .pool
            .entry(name.to_string())
            .or_default()
            .merge(&value);
        self.frames[index].state.insert(name.to_string(), value);
    }

    /// Bind each name `target` binds to `value`: a name alone holds it,
    /// each name a tuple, list or starred target unpacks holds any value.
    fn assign(&mut self, target: &'a Expr, value: &Reaching) {
        match target {
            Expr::Name(name) => self.bind(name.id.as_str(), value.clone()),
            Expr::Tuple(tuple) => {
                for element in &tuple.elts {
                    self.assign(element, &Reaching::other());
                }
            }
            Expr::List(list) => {
                for element in &list.elts {
                    self.assign(element, &Reaching::other());
                }
            }
            Expr::Starred(starred) => self.assign(&starred.value, &Reaching::other()),
            // An attribute or subscript binds no name; what it evaluates may
            // call.
            other => self.visit_expr(other),
        }
    }

    /// What an element of `iter`, the iterable a `for` loop reads, may be:
    /// each item of a list, tuple or set written there, else any value.
    fn element_of(&self, iter: &Expr) -> Reaching {
        let items = match iter {
            Expr::List(list) => &list.elts,
            Expr::Tuple(tuple) => &tuple.elts,
            Expr::Set(set) => &set.elts,
            _ => return Reaching::other(),
        };
        let mut element = Reaching {
            strings: BTreeMap::new(),
            other: false,
        };
        for item in items {
            element.merge(&self.value_of(item));
        }
        element
    }

    /// What an assigned value may be: a string, a name's values, or any.
    fn value_of(&self, expr: &Expr) -> Reaching {
        if let Some(value) = string_value(expr, self.module) {
            return Reaching::string(value);
        }
        if let Expr::Name(name) = expr {
            return self.resolve(name.id.as_str());
        }
        Reaching::other()
    }

    fn block(&mut self, body: &'a [Stmt]) {
        for stmt in body {
            self.stmt(stmt);
            if self.tries.is_empty() {
                continue;
            }
            let frame = self.frames.len().saturating_sub(1);
            let state = self.state();
            for (in_frame, reached) in &mut self.tries {
                if *in_frame == frame {
                    merge_into(reached, &state);
                }
            }
        }
    }

    fn stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(function) => {
                for decorator in &function.decorator_list {
                    self.visit_expr(&decorator.expression);
                }
                for parameter in function.parameters.iter_non_variadic_params() {
                    if let Some(default) = &parameter.default {
                        self.visit_expr(default);
                    }
                }
                if self.recording {
                    let chain = self.chain();
                    self.deferred.push_back(Deferred::Function(function, chain));
                }
                self.bind(function.name.as_str(), Reaching::other());
            }
            Stmt::ClassDef(class) => {
                for decorator in &class.decorator_list {
                    self.visit_expr(&decorator.expression);
                }
                if let Some(arguments) = &class.arguments {
                    self.visit_arguments(arguments);
                }
                let scope = self.new_scope(ScopeKind::Class, HashSet::new());
                self.frames.push(Frame {
                    scope,
                    state: State::new(),
                    in_order: true,
                });
                self.block(&class.body);
                self.frames.pop();
                self.bind(class.name.as_str(), Reaching::other());
            }
            Stmt::Return(ret) => {
                if let Some(value) = &ret.value {
                    self.visit_expr(value);
                }
            }
            Stmt::Delete(delete) => {
                for target in &delete.targets {
                    match target {
                        Expr::Name(name) => self.bind(name.id.as_str(), Reaching::default()),
                        other => self.visit_expr(other),
                    }
                }
            }
            Stmt::TypeAlias(alias) => {
                if let Expr::Name(name) = alias.name.as_ref() {
                    self.bind(name.id.as_str(), Reaching::other());
                }
            }
            Stmt::Assign(assign) => {
                self.visit_expr(&assign.value);
                let value = self.value_of(&assign.value);
                for target in &assign.targets {
                    self.assign(target, &value);
                }
            }
            Stmt::AugAssign(aug) => {
                self.visit_expr(&aug.value);
                self.assign(&aug.target, &Reaching::other());
            }
            Stmt::AnnAssign(ann) => {
                if let Some(value) = &ann.value {
                    self.visit_expr(value);
                    let value = self.value_of(value);
                    self.assign(&ann.target, &value);
                }
            }
            Stmt::For(for_stmt) => {
                self.visit_expr(&for_stmt.iter);
                let element = self.element_of(&for_stmt.iter);
                self.looping(
                    None,
                    Some((&for_stmt.target, element)),
                    &for_stmt.body,
                    &for_stmt.orelse,
                );
            }
            Stmt::While(while_stmt) => {
                self.looping(
                    Some(&while_stmt.test),
                    None,
                    &while_stmt.body,
                    &while_stmt.orelse,
                );
            }
            Stmt::If(if_stmt) => {
                self.visit_expr(&if_stmt.test);
                let before = self.state();
                self.block(&if_stmt.body);
                let mut after = self.state();
                let mut exhaustive = false;
                for clause in &if_stmt.elif_else_clauses {
                    self.set_state(before.clone());
                    match &clause.test {
                        Some(test) => self.visit_expr(test),
                        None => exhaustive = true,
                    }
                    self.block(&clause.body);
                    merge_into(&mut after, &self.state());
                }
                if !exhaustive {
                    merge_into(&mut after, &before);
                }
                self.set_state(after);
            }
            Stmt::With(with) => {
                for item in &with.items {
                    self.visit_expr(&item.context_expr);
                    if let Some(vars) = &item.optional_vars {
                        self.assign(vars, &Reaching::other());
                    }
                }
                self.block(&with.body);
            }
            Stmt::Match(match_stmt) => {
                self.visit_expr(&match_stmt.subject);
                let before = self.state();
                let mut after = before.clone();
                for case in &match_stmt.cases {
                    self.set_state(before.clone());
                    let mut captures = Bindings::default();
                    captures.visit_pattern(&case.pattern);
                    for name in captures.bound {
                        self.bind(&name, Reaching::other());
                    }
                    if let Some(guard) = &case.guard {
                        self.visit_expr(guard);
                    }
                    self.block(&case.body);
                    merge_into(&mut after, &self.state());
                }
                self.set_state(after);
            }
            Stmt::Raise(raise) => {
                if let Some(exc) = &raise.exc {
                    self.visit_expr(exc);
                }
                if let Some(cause) = &raise.cause {
                    self.visit_expr(cause);
                }
            }
            Stmt::Try(try_stmt) => self.try_stmt(try_stmt),
            Stmt::Assert(assert) => {
                self.visit_expr(&assert.test);
                if let Some(msg) = &assert.msg {
                    self.visit_expr(msg);
                }
            }
            Stmt::Import(import) => {
                for alias in &import.names {
                    self.import(alias);
                }
            }
            Stmt::ImportFrom(import) => {
                for alias in &import.names {
                    self.import(alias);
                }
            }
            Stmt::Expr(expr) => self.visit_expr(&expr.value),
            Stmt::Break(_) => {
                let state = self.state();
                if let Some(exits) = self.loops.last_mut() {
                    merge_into(&mut exits.breaks, &state);
                }
            }
            Stmt::Continue(_) => {
                let state = self.state();
                if let Some(exits) = self.loops.last_mut() {
                    merge_into(&mut exits.continues, &state);
                }
            }
            Stmt::Global(_) | Stmt::Nonlocal(_) | Stmt::Pass(_) | Stmt::IpyEscapeCommand(_) => {}
        }
    }

    /// `import a.b` binds `a`; `import a as b` and `from m import a as b`
    /// bind `b`; `from m import *` may rebind any name.
    fn import(&mut self, alias: &'a ast::Alias) {
        let name = alias.name.as_str();
        if name == "*" {
            if let Some(frame) = self.frames.last_mut() {
                for reaching in frame.state.values_mut() {
                    reaching.other = true;
                }
            }
            return;
        }
        let bound = match &alias.asname {
            Some(asname) => asname.as_str(),
            None => name.split('.').next().unwrap_or(name),
        };
        self.bind(bound, Reaching::other());
    }

    /// A `for` (with its `target`) or `while` (with its `test`) loop: the
    /// body read from every state it may start from, until those settle,
    /// then once more recording what it finds; the `else` from where the
    /// loop ends, and after the loop, every state it may leave from.
    fn looping(
        &mut self,
        test: Option<&'a Expr>,
        target: Option<(&'a Expr, Reaching)>,
        body: &'a [Stmt],
        orelse: &'a [Stmt],
    ) {
        let entry = self.state();
        let recording = self.recording;
        self.recording = false;
        let mut head = entry.clone();
        loop {
            let (end, exits) = self.loop_pass(&head, test, target.as_ref(), body);
            let mut next = entry.clone();
            merge_into(&mut next, &end);
            merge_into(&mut next, &exits.continues);
            if next == head {
                break;
            }
            head = next;
        }
        self.recording = recording;
        let (_, exits) = self.loop_pass(&head, test, target.as_ref(), body);
        self.set_state(head);
        if let Some(test) = test {
            self.visit_expr(test);
        }
        self.block(orelse);
        let mut after = self.state();
        merge_into(&mut after, &exits.breaks);
        self.set_state(after);
    }

    /// One read of a loop's body from `head`: the state it ends in, and
    /// where it is left and returned to.
    fn loop_pass(
        &mut self,
        head: &State,
        test: Option<&'a Expr>,
        target: Option<&(&'a Expr, Reaching)>,
        body: &'a [Stmt],
    ) -> (State, LoopExits) {
        self.set_state(head.clone());
        if let Some(test) = test {
            self.visit_expr(test);
        }
        if let Some((target, element)) = target {
            self.assign(target, element);
        }
        self.loops.push(LoopExits::default());
        self.block(body);
        let exits = self.loops.pop().unwrap_or_default();
        (self.state(), exits)
    }

    /// A handler starts from any state the body reached; `finally` from any
    /// state the statement may end or be left in.
    fn try_stmt(&mut self, try_stmt: &'a ast::StmtTry) {
        let entry = self.state();
        let frame = self.frames.len().saturating_sub(1);
        self.tries.push((frame, entry));
        self.block(&try_stmt.body);
        let raised = self
            .tries
            .pop()
            .map(|(_, reached)| reached)
            .unwrap_or_default();
        let body_end = self.state();
        let mut handler_ends = Vec::new();
        for handler in &try_stmt.handlers {
            let ast::ExceptHandler::ExceptHandler(handler) = handler;
            self.set_state(raised.clone());
            if let Some(kind) = &handler.type_ {
                self.visit_expr(kind);
            }
            if let Some(name) = &handler.name {
                self.bind(name.as_str(), Reaching::other());
            }
            self.block(&handler.body);
            handler_ends.push(self.state());
        }
        self.set_state(body_end);
        self.block(&try_stmt.orelse);
        let mut after = self.state();
        for end in &handler_ends {
            merge_into(&mut after, end);
        }
        if !try_stmt.finalbody.is_empty() {
            merge_into(&mut after, &raised);
            self.set_state(after);
            self.block(&try_stmt.finalbody);
        } else {
            self.set_state(after);
        }
    }

    /// The pattern `call` matches, and the callee as written.
    fn sql_call(&self, call: &ast::ExprCall) -> Option<&'a SqlCallPattern> {
        // `obj.method(…)` by its method's name; a call written bare by its
        // name where it is the notebook's own `sql(…)`.
        let (method_name, bare) = match call.func.as_ref() {
            Expr::Attribute(attr) => (attr.attr.as_str(), false),
            Expr::Name(name) => (name.id.as_str(), true),
            _ => return None,
        };
        self.patterns.iter().find(|p| {
            p.method_name == method_name
                && (!bare || matches!(p.embedding, super::SqlEmbedding::SparkSqlCall))
        })
    }

    /// Record what the SQL call `call`, matching `pattern`, runs.
    fn sql_call_found(&mut self, call: &'a ast::ExprCall, pattern: &SqlCallPattern) {
        let callee = || {
            let range = call.func.range();
            self.module
                .get(range.start().to_usize()..range.end().to_usize())
                .unwrap_or_default()
                .to_string()
        };
        let argument = match sql_argument(call, pattern) {
            SqlArgument::Absent => return,
            SqlArgument::Hidden(at) => {
                let call = callee();
                self.found
                    .unread
                    .entry(at)
                    .or_insert(UnreadCause::SqlUnpacked { call });
                return;
            }
            SqlArgument::KeywordNotKnown(at) => {
                let call = callee();
                self.found
                    .unread
                    .entry(at)
                    .or_insert(UnreadCause::SqlKeywordNotKnown { call });
                return;
            }
            SqlArgument::Written(argument) => argument,
        };
        let reaching = match argument {
            Expr::Name(name) => self.resolve(name.id.as_str()),
            other => match string_value(other, self.module) {
                Some(value) => Reaching::string(value),
                None => Reaching::other(),
            },
        };
        let parameterized = match pattern.embedding {
            super::SqlEmbedding::ExecuteCall => passes_parameters(call, pattern),
            super::SqlEmbedding::StandaloneFile
            | super::SqlEmbedding::SparkSqlCall
            | super::SqlEmbedding::NotebookMagicSql
            | super::SqlEmbedding::DatabricksMagicSql => false,
        };
        // `spark.sql(text, args=…, **kwargs)`: `args` binds markers; any
        // other keyword argument is formatted into the text's `{…}` fields
        let formatted = match pattern.embedding {
            super::SqlEmbedding::SparkSqlCall => call.arguments.keywords.iter().any(|kw| {
                kw.arg.as_ref().is_none_or(|arg| {
                    arg.as_str() != "args"
                        && !pattern
                            .sql_kwarg_names
                            .iter()
                            .any(|name| name == arg.as_str())
                })
            }),
            super::SqlEmbedding::StandaloneFile
            | super::SqlEmbedding::ExecuteCall
            | super::SqlEmbedding::NotebookMagicSql
            | super::SqlEmbedding::DatabricksMagicSql => false,
        };
        for value in reaching.strings.values() {
            if value.text.trim().is_empty() {
                continue;
            }
            self.found
                .fragments
                .entry(value.at)
                .and_modify(|found| {
                    found.parameterized |= parameterized;
                    found.formatted |= formatted;
                })
                .or_insert(FoundSql {
                    text: value.text.clone(),
                    at: value.at,
                    embedding: pattern.embedding,
                    holes: value.holes.clone(),
                    parameterized,
                    formatted,
                });
        }
        if reaching.other || reaching.strings.is_empty() {
            let call = callee();
            self.found
                .unread
                .entry(argument.range().start().to_u32())
                .or_insert(UnreadCause::SqlNotWritten { call });
        }
    }

    /// A comprehension's code, each generator's target its own and holding
    /// any value; a name bound by `:=` in it is the enclosing scope's.
    fn comprehension(&mut self, generators: &'a [ast::Comprehension], elements: &[&'a Expr]) {
        if let Some(first) = generators.first() {
            self.visit_expr(&first.iter);
        }
        let scope = self.new_scope(ScopeKind::Comprehension, HashSet::new());
        self.frames.push(Frame {
            scope,
            state: State::new(),
            in_order: true,
        });
        for (index, generator) in generators.iter().enumerate() {
            if index > 0 {
                self.visit_expr(&generator.iter);
            }
            let mut targets = Bindings::default();
            targets.visit_expr(&generator.target);
            for name in targets.bound {
                self.scopes[scope]
                    .pool
                    .insert(name.clone(), Reaching::other());
                if let Some(frame) = self.frames.last_mut() {
                    frame.state.insert(name, Reaching::other());
                }
            }
            for condition in &generator.ifs {
                self.visit_expr(condition);
            }
        }
        for element in elements {
            self.visit_expr(element);
        }
        self.frames.pop();
    }
}

impl<'a> Visitor<'a> for Walker<'a> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Call(call) => {
                if let Some(pattern) = self.sql_call(call) {
                    if self.recording {
                        self.sql_call_found(call, pattern);
                    }
                }
                visitor::walk_expr(self, expr);
            }
            Expr::Named(named) => {
                self.visit_expr(&named.value);
                if let Expr::Name(name) = named.target.as_ref() {
                    let value = self.value_of(&named.value);
                    self.bind(name.id.as_str(), value);
                }
            }
            Expr::Lambda(lambda) => {
                if let Some(parameters) = &lambda.parameters {
                    for parameter in parameters.iter_non_variadic_params() {
                        if let Some(default) = &parameter.default {
                            self.visit_expr(default);
                        }
                    }
                }
                if self.recording {
                    let chain = self.chain();
                    self.deferred.push_back(Deferred::Lambda(lambda, chain));
                }
            }
            Expr::ListComp(comp) => self.comprehension(&comp.generators, &[&comp.elt]),
            Expr::SetComp(comp) => self.comprehension(&comp.generators, &[&comp.elt]),
            Expr::Generator(comp) => self.comprehension(&comp.generators, &[&comp.elt]),
            Expr::DictComp(comp) => {
                self.comprehension(&comp.generators, &[&comp.key, &comp.value]);
            }
            _ => visitor::walk_expr(self, expr),
        }
    }
}

/// Where a call's SQL argument is.
enum SqlArgument<'e> {
    /// The call passes none.
    Absent,
    /// It may be in a `*args` or `**kwargs` argument beginning here.
    Hidden(u32),
    /// It passes keyword arguments, from here, none the pattern reads the
    /// SQL from.
    KeywordNotKnown(u32),
    Written(&'e Expr),
}

/// Whether `call` passes the SQL it runs parameters: an argument after the
/// SQL's, or a keyword argument other than the SQL's.
fn passes_parameters(call: &ast::ExprCall, pattern: &SqlCallPattern) -> bool {
    call.arguments.args.len() > pattern.sql_arg_position + 1
        || call.arguments.keywords.iter().any(|kw| {
            kw.arg.as_ref().is_none_or(|arg| {
                !pattern
                    .sql_kwarg_names
                    .iter()
                    .any(|name| name == arg.as_str())
            })
        })
}

/// `text`, run by a DB-API driver with parameters, with each of the
/// driver's markers outside a quoted string or a comment written as one
/// the SQL reader reads, at the same length: `%s` as ` ?`, `%(name)s` as
/// `:name` and three spaces, and `%%`, a literal `%`, as `% `; with each
/// marker so written and its text as the host wrote it.
fn driver_markers_read(text: &str) -> (String, Vec<(crate::lexer::token::Span, String)>) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut stand_ins = Vec::new();
    // The marker written from `from` to `to`, read as the text from `from`
    // to `read_to`
    let mut written = |from: usize, to: usize, read_to: usize| {
        stand_ins.push((
            crate::lexer::token::Span {
                start: from as u32,
                end: read_to as u32,
            },
            text[from..to].to_string(),
        ));
    };
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"') => {
                // A quoted string or name, a doubled quote kept inside it.
                let mut end = i + 1;
                while end < bytes.len() {
                    if bytes[end] == quote {
                        if bytes.get(end + 1) == Some(&quote) {
                            end += 2;
                            continue;
                        }
                        end += 1;
                        break;
                    }
                    end += 1;
                }
                out.push_str(&text[i..end.min(bytes.len())]);
                i = end.min(bytes.len());
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                let end = text[i..].find('\n').map_or(bytes.len(), |at| i + at);
                out.push_str(&text[i..end]);
                i = end;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let end = text[i + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |at| i + 2 + at + 2);
                out.push_str(&text[i..end]);
                i = end;
            }
            b'%' => match bytes.get(i + 1) {
                Some(b's') => {
                    out.push_str(" ?");
                    written(i, i + 2, i + 2);
                    i += 2;
                }
                Some(b'%') => {
                    out.push_str("% ");
                    written(i, i + 2, i + 1);
                    i += 2;
                }
                Some(b'(') => {
                    let name_end = text[i + 2..].find(')').map(|at| i + 2 + at).filter(|&end| {
                        end > i + 2
                            && bytes.get(end + 1) == Some(&b's')
                            && text[i + 2..end]
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    });
                    match name_end {
                        Some(end) => {
                            out.push(':');
                            out.push_str(&text[i + 2..end]);
                            out.push_str("   ");
                            // `:name` stands for the marker; the spaces after
                            // it keep the text's length
                            written(i, end + 2, end - 1);
                            i = end + 2;
                        }
                        None => {
                            out.push('%');
                            i += 1;
                        }
                    }
                }
                Some(_) | None => {
                    out.push('%');
                    i += 1;
                }
            },
            _ => {
                let len = text[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&text[i..i + len]);
                i += len;
            }
        }
    }
    (out, stand_ins)
}

/// The argument of `call` that holds its SQL, as `pattern` places it.
fn sql_argument<'e>(call: &'e ast::ExprCall, pattern: &SqlCallPattern) -> SqlArgument<'e> {
    let args = &call.arguments.args;
    let starred = args
        .iter()
        .take(pattern.sql_arg_position + 1)
        .find(|arg| matches!(arg, Expr::Starred(_)));
    if let Some(arg) = starred {
        return SqlArgument::Hidden(arg.range().start().to_u32());
    }
    if let Some(arg) = args.get(pattern.sql_arg_position) {
        return SqlArgument::Written(arg);
    }
    let keywords = &call.arguments.keywords;
    let named = keywords.iter().find(|kw| {
        kw.arg.as_ref().is_some_and(|arg| {
            pattern
                .sql_kwarg_names
                .iter()
                .any(|name| name == arg.as_str())
        })
    });
    if let Some(kw) = named {
        return SqlArgument::Written(&kw.value);
    }
    if let Some(kw) = keywords.iter().find(|kw| kw.arg.is_none()) {
        return SqlArgument::Hidden(kw.range().start().to_u32());
    }
    // A call that passes arguments, none of them where its SQL goes, passes
    // the SQL by a keyword not read.
    match keywords.first() {
        Some(kw) => SqlArgument::KeywordNotKnown(kw.range().start().to_u32()),
        None => SqlArgument::Absent,
    }
}

/// The string a string literal or f-string `expr` is, and where its text
/// begins: after the prefix and opening quotes of its first part. An
/// f-string's interpolations are placeholders.
fn string_value(expr: &Expr, module: &str) -> Option<StringValue> {
    let (text, holes) = match expr {
        Expr::StringLiteral(s) => (s.value.to_str().to_string(), Vec::new()),
        Expr::FString(f) => fstring_skeleton(f, module),
        _ => return None,
    };
    let at = ast::StringLike::try_from(expr)
        .ok()?
        .parts()
        .next()?
        .content_range()
        .start()
        .to_u32();
    Some(StringValue { text, at, holes })
}

/// An f-string's text, each interpolated part a placeholder, with each
/// placeholder's span in the text and what `module` writes there (`{a}`).
fn fstring_skeleton(
    fstring: &ast::ExprFString,
    module: &str,
) -> (String, Vec<(crate::lexer::token::Span, String)>) {
    let mut sql = String::new();
    let mut holes = Vec::new();
    let mut placeholder_count = 0u32;
    for part in fstring.value.as_slice() {
        match part {
            FStringPart::Literal(lit) => sql.push_str(&lit.value),
            FStringPart::FString(f) => {
                for element in f.elements.iter() {
                    match element {
                        InterpolatedStringElement::Literal(lit) => sql.push_str(&lit.value),
                        InterpolatedStringElement::Interpolation(interpolation) => {
                            placeholder_count += 1;
                            let start = sql.len();
                            sql.push_str(&format!("__INTERP_{}__", placeholder_count));
                            let range = interpolation.range();
                            let written = module
                                .get(range.start().to_usize()..range.end().to_usize())
                                .unwrap_or_default();
                            holes.push((
                                crate::lexer::token::Span {
                                    start: start as u32,
                                    end: sql.len() as u32,
                                },
                                written.to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    (sql, holes)
}

/// `text`, which `spark.sql` formats with keyword arguments as Python's
/// `str.format` does: each `{…}` field a placeholder, `{{` and `}}` a
/// brace; with each placeholder's span in the new text and the field as
/// written, and `holes`, spans of `text`, moved to where they stand in the
/// new text. Placeholders are numbered after `holes`.
fn spark_format_fields(
    text: &str,
    holes: &[(crate::lexer::token::Span, String)],
) -> (String, Vec<(crate::lexer::token::Span, String)>) {
    let mut out = String::with_capacity(text.len());
    // Where each byte of `text` begins in `out`, and where `text` ends
    let mut moved = Vec::with_capacity(text.len() + 1);
    let mut fields = Vec::new();
    let mut count = holes.len();
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        if rest.starts_with("{{") || rest.starts_with("}}") {
            moved.extend([out.len(), out.len()]);
            out.push_str(&rest[..1]);
            i += 2;
        } else if let Some(close) = rest.strip_prefix('{').and_then(|after| after.find('}')) {
            let end = i + 1 + close + 1;
            count += 1;
            let start = out.len();
            moved.extend(std::iter::repeat_n(start, end - i));
            out.push_str(&format!("__INTERP_{count}__"));
            fields.push((
                crate::lexer::token::Span {
                    start: start as u32,
                    end: out.len() as u32,
                },
                text[i..end].to_string(),
            ));
            i = end;
        } else {
            let len = rest.chars().next().map_or(1, char::len_utf8);
            moved.extend(std::iter::repeat_n(out.len(), len));
            out.push_str(&rest[..len]);
            for at in 1..len {
                moved[i + at] = out.len() - len + at;
            }
            i += len;
        }
    }
    moved.push(out.len());
    let at = |offset: u32| moved.get(offset as usize).copied().unwrap_or(out.len()) as u32;
    let mut all: Vec<(crate::lexer::token::Span, String)> = holes
        .iter()
        .map(|(span, written)| {
            (
                crate::lexer::token::Span {
                    start: at(span.start),
                    end: at(span.end),
                },
                written.clone(),
            )
        })
        .collect();
    all.extend(fields);
    all.sort_by_key(|(span, _)| span.start);
    (out, all)
}

/// The names a block binds as its own, and the names it declares `global`
/// or `nonlocal`, not looking into the functions, lambdas and classes it
/// defines.
#[derive(Default)]
struct Bindings {
    bound: HashSet<String>,
    declared: HashSet<String>,
}

impl Bindings {
    fn find_in(&mut self, body: &[Stmt]) {
        for stmt in body {
            self.visit_stmt(stmt);
        }
    }

    /// Every name a `global` or `nonlocal` statement anywhere in `body`
    /// names, functions included.
    fn find_declared(&mut self, body: &[Stmt]) {
        let mut all = Declarations::default();
        for stmt in body {
            all.visit_stmt(stmt);
        }
        self.declared = all.declared;
    }
}

impl<'a> Visitor<'a> for Bindings {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(function) => {
                self.bound.insert(function.name.to_string());
            }
            Stmt::ClassDef(class) => {
                self.bound.insert(class.name.to_string());
            }
            Stmt::Global(global) => {
                self.declared
                    .extend(global.names.iter().map(ToString::to_string));
            }
            Stmt::Nonlocal(nonlocal) => {
                self.declared
                    .extend(nonlocal.names.iter().map(ToString::to_string));
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(name) => {
                if matches!(name.ctx, ExprContext::Store | ExprContext::Del) {
                    self.bound.insert(name.id.to_string());
                }
            }
            Expr::Lambda(_) => {}
            _ => visitor::walk_expr(self, expr),
        }
    }

    // A comprehension's targets are its own; a `:=` in it binds here.
    fn visit_comprehension(&mut self, comprehension: &'a ast::Comprehension) {
        self.visit_expr(&comprehension.iter);
        for condition in &comprehension.ifs {
            self.visit_expr(condition);
        }
    }

    fn visit_alias(&mut self, alias: &'a ast::Alias) {
        let name = alias.name.as_str();
        if name == "*" {
            return;
        }
        let bound = match &alias.asname {
            Some(asname) => asname.as_str(),
            None => name.split('.').next().unwrap_or(name),
        };
        self.bound.insert(bound.to_string());
    }

    fn visit_except_handler(&mut self, handler: &'a ast::ExceptHandler) {
        let ast::ExceptHandler::ExceptHandler(inner) = handler;
        if let Some(name) = &inner.name {
            self.bound.insert(name.to_string());
        }
        visitor::walk_except_handler(self, handler);
    }

    fn visit_pattern(&mut self, pattern: &'a ast::Pattern) {
        let captured = match pattern {
            ast::Pattern::MatchAs(p) => p.name.as_ref(),
            ast::Pattern::MatchStar(p) => p.name.as_ref(),
            ast::Pattern::MatchMapping(p) => p.rest.as_ref(),
            ast::Pattern::MatchValue(_)
            | ast::Pattern::MatchSingleton(_)
            | ast::Pattern::MatchSequence(_)
            | ast::Pattern::MatchClass(_)
            | ast::Pattern::MatchOr(_) => None,
        };
        if let Some(name) = captured {
            self.bound.insert(name.to_string());
        }
        visitor::walk_pattern(self, pattern);
    }
}

/// Every `global` and `nonlocal` name in a module, at any depth.
#[derive(Default)]
struct Declarations {
    declared: HashSet<String>,
}

impl<'a> Visitor<'a> for Declarations {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Global(global) => {
                self.declared
                    .extend(global.names.iter().map(ToString::to_string));
            }
            Stmt::Nonlocal(nonlocal) => {
                self.declared
                    .extend(nonlocal.names.iter().map(ToString::to_string));
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn default_patterns() -> Vec<SqlCallPattern> {
        SqlCallPattern::spark_defaults()
    }

    #[test]
    fn test_spark_sql_simple() {
        let source = r#"
spark.sql("SELECT * FROM events")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "SELECT * FROM events");
        assert!(!results[0].has_interpolation);
        assert_eq!(results[0].embedding, SqlEmbedding::SparkSqlCall);
    }

    #[test]
    fn test_spark_sql_triple_quoted() {
        let source = r#"
spark.sql("""
    CREATE TABLE gold.dim_customer
    AS SELECT * FROM silver.customers
""")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert!(results[0].sql.contains("CREATE TABLE gold.dim_customer"));
        assert!(results[0].sql.contains("SELECT * FROM silver.customers"));
    }

    #[test]
    fn test_spark_sql_fstring() {
        let source = r#"
schema = "gold"
spark.sql(f"SELECT * FROM {schema}.events WHERE id = {event_id}")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert!(results[0].has_interpolation);
        assert!(results[0].sql.contains("__INTERP_1__"));
        assert!(results[0].sql.contains("__INTERP_2__"));
        assert!(results[0].sql.contains("SELECT * FROM"));
    }

    #[test]
    fn test_spark_sql_variable() {
        let source = r#"
query = "DROP TABLE users"
spark.sql(query)
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "DROP TABLE users");
    }

    #[test]
    fn a_reassigned_variable_runs_the_value_written_before_each_call() {
        let source = r#"
q = "DROP TABLE a.first"
spark.sql(q)
q = "DROP TABLE b.second"
spark.sql(q)

def later():
    spark.sql(tail)

tail = "DROP TABLE c.third"
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        let sql: Vec<&str> = results.iter().map(|r| r.sql.as_str()).collect();
        assert_eq!(
            sql,
            [
                "DROP TABLE a.first",
                "DROP TABLE b.second",
                "DROP TABLE c.third"
            ]
        );
        assert_eq!(results[0].origin.line, 2);
        assert_eq!(results[1].origin.line, 4);
    }

    #[test]
    fn spark_sql_by_its_keyword_argument() {
        let source = r#"
spark.sql(sqlQuery="SELECT * FROM events")
spark.sql(args={"x": 1}, sqlQuery=f"SELECT * FROM {schema}.events")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].sql, "SELECT * FROM events");
        assert_eq!(results[0].embedding, SqlEmbedding::SparkSqlCall);
        assert!(results[1].has_interpolation);
        assert!(results[1].sql.contains(".events"));
    }

    #[test]
    fn test_cursor_execute() {
        let source = r#"
cursor.execute("GRANT SELECT ON TABLE events TO analysts")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "GRANT SELECT ON TABLE events TO analysts");
        assert_eq!(results[0].embedding, SqlEmbedding::ExecuteCall);
    }

    #[test]
    fn test_multiple_calls() {
        let source = r#"
spark.sql("DROP TABLE IF EXISTS staging.raw_events")
spark.sql("CREATE TABLE staging.raw_events AS SELECT * FROM source")
result = spark.sql("SELECT count(*) FROM staging.raw_events")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn test_nested_in_function() {
        let source = r#"
def run_etl():
    spark.sql("DROP TABLE IF EXISTS tmp")
    spark.sql("CREATE TABLE tmp AS SELECT 1")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_no_sql_calls() {
        let source = r#"
x = 1 + 2
print("hello world")
spark.read.table("events")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn test_empty_string_ignored() {
        let source = r#"
spark.sql("")
spark.sql("   ")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn test_line_numbers() {
        let source = "line1\nline2\nspark.sql(\"SELECT 1\")\nline4\n";
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].origin.line, 3);
    }

    // The column where a string's SQL begins counts the characters before
    // it on its line, and its UTF-16 units, not their bytes.
    #[test]
    fn the_column_where_the_sql_begins_counts_characters() {
        let source = "ñame = 1; spark.sql(\"DELETE FROM main.sales.b\")\nñ = 1; spark.sql(f\"DELETE FROM main.sales.{t}\")\nx = '😀'; spark.sql(\"DELETE FROM main.sales.c\")\n";
        let found: Vec<(usize, usize, usize)> =
            extract_sql(source, &PathBuf::from("test.py"), &default_patterns())
                .fragments
                .iter()
                .map(|fragment| {
                    (
                        fragment.origin.line,
                        fragment.origin.column,
                        fragment.origin.utf16_column,
                    )
                })
                .collect();
        assert_eq!(found, [(1, 22, 22), (2, 20, 20), (3, 21, 22)]);
    }

    #[test]
    fn test_implicit_string_concat() {
        let source = r#"
spark.sql(
    "SELECT * FROM events "
    "WHERE date > '2024-01-01' "
    "ORDER BY event_time"
)
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 1);
        assert!(results[0].sql.contains("SELECT * FROM events"));
        assert!(results[0].sql.contains("WHERE date"));
        assert!(results[0].sql.contains("ORDER BY"));
    }

    #[test]
    fn test_sql_in_try_except() {
        let source = r#"
try:
    spark.sql("DROP TABLE sensitive_data")
except Exception as e:
    spark.sql("SELECT 1")
"#;
        let results = extract_sql(source, &PathBuf::from("test.py"), &default_patterns()).fragments;
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn a_call_is_found_wherever_it_is_written() {
        let source = r#"
display(spark.sql("DROP TABLE a"))
spark.sql("DROP TABLE b").show()
rows = spark.sql("DROP TABLE c").collect()
df = spark.sql("DROP TABLE d").toPandas()

def load():
    return spark.sql("DROP TABLE e")

if spark.sql("DROP TABLE f").count() > 0:
    names = [spark.sql("DROP TABLE g") for _ in range(1)]

sql("DROP TABLE h")
"#;
        let results = extract_sql(source, &PathBuf::from("nb.py"), &default_patterns()).fragments;
        let found: Vec<&str> = results.iter().map(|r| r.sql.as_str()).collect();
        assert_eq!(
            found,
            [
                "DROP TABLE a",
                "DROP TABLE b",
                "DROP TABLE c",
                "DROP TABLE d",
                "DROP TABLE e",
                "DROP TABLE f",
                "DROP TABLE g",
                "DROP TABLE h",
            ]
        );
        // A function of another library named like a pattern's method is
        // not the notebook's `sql`.
        let other = extract_sql(
            "execute(\"DROP TABLE z\")\n",
            &PathBuf::from("nb.py"),
            &default_patterns(),
        );
        assert!(other.is_empty());
    }

    /// The SQL each call found runs, and the line and cause of each place
    /// whose SQL was not read.
    fn read(source: &str) -> (Vec<String>, Vec<(usize, String)>) {
        let found = extract_sql(source, &PathBuf::from("test.py"), &default_patterns());
        (
            found.fragments.into_iter().map(|f| f.sql).collect(),
            found
                .unread
                .into_iter()
                .map(|u| (u.at.line, u.cause.to_string()))
                .collect(),
        )
    }

    fn lines(unread: &[(usize, String)]) -> Vec<usize> {
        unread.iter().map(|(line, _)| *line).collect()
    }

    // A call whose SQL is built while the program runs is listed unread,
    // where its argument is.
    #[test]
    fn a_call_whose_sql_is_built_at_run_time_is_unread() {
        let (sql, unread) = read(
            r#"
table = "events"
spark.sql("SELECT * FROM " + table)
cursor.execute(build_query())
spark.sql(*args)
"#,
        );
        assert!(sql.is_empty(), "{sql:?}");
        assert_eq!(lines(&unread), [3, 4, 5]);
        assert!(unread[1].1.contains("`cursor.execute(…)`"), "{unread:?}");
    }

    // A name reassigned to a value that is no string holds that value: the
    // string assigned before it is no longer what the call runs.
    #[test]
    fn a_name_reassigned_to_another_value_is_unread() {
        let (sql, unread) = read(
            r#"
q = "DROP TABLE a"
q = q.replace("a", target)
spark.sql(q)
"#,
        );
        assert!(sql.is_empty(), "{sql:?}");
        assert_eq!(lines(&unread), [4]);
    }

    // A name is read as Python scopes it: a function's own names are its
    // own, and a name it does not bind is the module's, whatever the
    // module binds it to anywhere.
    #[test]
    fn a_name_is_read_in_its_scope() {
        let (sql, unread) = read(
            r#"
def first():
    q = "DROP TABLE a"
    spark.sql(q)

def second():
    spark.sql(q)

def third(q):
    spark.sql(q)

q = "DROP TABLE b"
"#,
        );
        assert_eq!(sql, ["DROP TABLE a", "DROP TABLE b"]);
        // `third`'s `q` is its parameter.
        assert_eq!(lines(&unread), [10]);
    }

    // Each string that may reach a call is SQL it may run: either branch of
    // an `if`, a string assigned before a `break`, one a handler may start
    // from, and one copied through another name.
    #[test]
    fn every_string_that_may_reach_a_call_is_read() {
        let (sql, unread) = read(
            r#"
if prod:
    q = "DROP TABLE a"
else:
    q = "DROP TABLE b"
spark.sql(q)

for t in tables:
    r = "DROP TABLE c"
    if done:
        break
    r = make(t)
spark.sql(r)

try:
    s = "DROP TABLE d"
    risky()
    s = "DROP TABLE e"
except Exception:
    spark.sql(s)

u = "DROP TABLE f"
v = u
spark.sql(v)
"#,
        );
        assert_eq!(
            sql,
            [
                "DROP TABLE a",
                "DROP TABLE b",
                "DROP TABLE c",
                "DROP TABLE d",
                "DROP TABLE e",
                "DROP TABLE f"
            ]
        );
        // `r` may also be what `make` returns.
        assert_eq!(lines(&unread), [13]);
    }

    // A name a function may rebind with `global`, and a comprehension's
    // target, may hold any value.
    #[test]
    fn a_name_a_function_may_rebind_is_unread() {
        let (sql, unread) = read(
            r#"
q = "DROP TABLE a"
def reset():
    global q
    q = other()
spark.sql(q)
[spark.sql(x) for x in queries]
"#,
        );
        assert_eq!(sql, ["DROP TABLE a"]);
        assert_eq!(lines(&unread), [6, 7]);
    }

    // Python that does not parse is unread where the parser stopped.
    #[test]
    fn python_that_does_not_parse_is_unread() {
        let (sql, unread) = read("spark.sql(\"DROP TABLE a\")\ndef broken(:\n");
        assert!(sql.is_empty());
        assert_eq!(lines(&unread), [2]);
        assert!(
            unread[0].1.starts_with("Python that does not parse"),
            "{unread:?}"
        );
    }
}
