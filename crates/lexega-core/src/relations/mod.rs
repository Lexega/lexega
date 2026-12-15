// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The relations a script's statements create, rename, alter and drop
//! ([`script_relations`]), read with the SQL text the script and the session
//! run.

pub(crate) mod columns;
pub(crate) mod effects;
pub(crate) mod triggers;
pub(crate) mod writes;

use crate::context_fold::read::script_context_fold_reading;
use crate::context_fold::{CallPlaces, ScriptContextFold};
use crate::dynamic_bodies::{lex_body, parse_body, DynamicBodies};
use crate::flatten::{flat_stmts_for_rules, flatten_stmts_for_rules};
use crate::relations::columns::{
    added_keys, clone_source, cloned_table, ddl_target_table, declared_columns, declared_keys,
    made_value, query_output_columns, streamed_table, written_table_name, DeclaredColumns,
    LikeColumns, LoweredBody, QueryColumns,
};
use crate::relations::effects::{
    change_beside_plan, plan_writes, statement_effect, ChangeBesidePlan, Held, Made, PlanWrite,
    ProcedureRename, StatementEffect,
};
use crate::relations::triggers::{statement_assigns, Assigns, HookRun, Triggering};
use crate::relations::writes::{ddl_written_tables, merge_written, StatementWrite};
use crate::routines::routine_params;
use crate::statement_runs::{is_routine_body, walk_statement_runs, Reached, StatementRun};
use crate::{ast, catalog, dialect, facts, ir, lexer, template, IdentKey};

/// The path the files of the relation a statement makes or moves are at:
/// the last location of `locations`, a plan's, the statement writes, its
/// string read from `sql`.
fn written_location(
    locations: &[(lexer::token::Span, facts::LocationAccess)],
    sql: &str,
) -> Option<catalog::TableLocation> {
    let at = locations
        .iter()
        .rev()
        .find_map(|&(span, access)| match access {
            facts::LocationAccess::Written => Some(span),
            facts::LocationAccess::Read => None,
        })?;
    let text =
        ir::span_extract::decode_string_literal_text(sql.get(at.start as usize..at.end as usize)?)?;
    Some(catalog::TableLocation { text, at: Some(at) })
}

/// A statement as the query evaluator lowers it.
pub(crate) type LoweredQuery = (
    ir::RelPlan,
    ir::IndexedCatalogContext,
    ir::BindingTable,
    ir::statement_facts::StatementFacts,
    Option<ir::policy_facts::PolicyStatementFacts>,
);

/// A script's relations as [`script_relations`] reads them, and the
/// statements it lowered to read them, each lowered as the query evaluator
/// lowers it, which the evaluator takes in place of lowering it again.
#[derive(Default)]
pub(crate) struct ReadRelations {
    pub(crate) relations: catalog::ScriptRelations,
    /// By the statement's span.
    lowered: std::cell::RefCell<std::collections::BTreeMap<(u32, u32), LoweredQuery>>,
    /// The statements, by span, that run SQL text, or call a routine (a
    /// trigger's run among them), whose read statements change a relation
    /// in a way this reading does not follow, each with the cause disclosed
    /// ([`crate::analyzer::RunUnread::RelationsNotFollowed`] for the text,
    /// [`crate::analyzer::RunUnread::RoutineRelationsNotFollowed`] for a
    /// routine).
    pub(crate) not_followed: std::collections::BTreeSet<((u32, u32), crate::analyzer::RunUnread)>,
}

impl ReadRelations {
    /// The statement at `span` as reading the relations lowered it, once.
    pub(crate) fn take_lowered(&self, span: lexer::token::Span) -> Option<LoweredQuery> {
        self.lowered.borrow_mut().remove(&(span.start, span.end))
    }
}

/// The relations `script`'s statements create, rename, alter and drop
/// ([`catalog::ScriptRelations`]), each from the end of its statement; one
/// in a routine's body to the end of the routine only. Without a catalog
/// what is known of a relation's columns is what its statements say, and
/// a lowering asks only which names the script's statements change
/// ([`catalog::RelationsAt::names`]). `placeholders` are the placeholder
/// spans `sql`, written in `dialect`, was parsed with. The relations the
/// scripts run before left, taken from `carried`, hold from the start; a
/// statement is lowered over `models` as the analysis lowers it. What the
/// SQL text a statement runs whole writes is read as `runs` says; with the
/// reading of the script's run texts where that is made here.
#[allow(clippy::too_many_arguments)] // the script as read, and what it is read against
pub(crate) fn script_relations(
    script: &ast::AstScript,
    sql: &str,
    placeholders: &[lexer::token::Span],
    holes: template::TemplateHoles<'_>,
    fold: &ScriptContextFold,
    functions: &ir::ScriptFunctions,
    dialect: &dyn dialect::Dialect,
    catalog: Option<&catalog::CatalogIndex>,
    reasoning: &dyn facts::reasoning::Reasoning,
    models: Option<&ir::model_catalog::ModelCatalog>,
    carried: Option<&mut catalog::ScriptRelations>,
    session: &[SessionReading<'_>],
    runs: RunTexts<'_>,
) -> ReadRelations {
    let mut read = ReadRelations::default();
    if let Some(carried) = carried {
        read.relations = std::mem::take(carried);
    }
    let meaning = dialect.syntax_meaning();
    read.relations =
        std::mem::take(&mut read.relations).placing_temporary_tables(meaning.temporary_tables);
    let mut reading = RelationReading {
        sql,
        placeholders,
        holes,
        fold,
        functions,
        dialect,
        meaning,
        catalog,
        models,
        reasoning,
        relations: &mut read.relations,
        lowered: &read.lowered,
        shared_sql: std::cell::OnceCell::new(),
        firing: Vec::new(),
        hooks: None,
        runs,
        not_followed: std::collections::BTreeSet::new(),
        body_temporaries: std::collections::BTreeMap::new(),
    };
    reading.define_routines(&script.stmts);
    reading.note_session_sql(session);
    walk_statement_runs(
        &script.stmts,
        sql,
        &mut |stmt, run, reached| match reached {
            Reached::Statement => {
                reading.record(stmt, run);
                if let Some(insert) = run.inserted_by {
                    reading.record_insert_exec(insert, stmt, run);
                }
            }
            // What a statement holding bodies evaluates itself (a condition)
            // runs where it is written.
            Reached::Holder => reading.record_holder(stmt, run),
        },
    );
    let not_followed = std::mem::take(&mut reading.not_followed);
    read.not_followed = not_followed;
    read
}

/// What [`script_relations`] reads the statements with.
struct RelationReading<'a> {
    sql: &'a str,
    placeholders: &'a [lexer::token::Span],
    /// Those of `placeholders` that are the stand-in of a macro call the
    /// render could not resolve.
    holes: template::TemplateHoles<'a>,
    fold: &'a ScriptContextFold,
    functions: &'a ir::ScriptFunctions,
    dialect: &'a dyn dialect::Dialect,
    meaning: dialect::SyntaxMeaning,
    catalog: Option<&'a catalog::CatalogIndex>,
    models: Option<&'a ir::model_catalog::ModelCatalog>,
    reasoning: &'a dyn facts::reasoning::Reasoning,
    relations: &'a mut catalog::ScriptRelations,
    /// The statements lowered to read them ([`ReadRelations`]).
    lowered: &'a std::cell::RefCell<std::collections::BTreeMap<(u32, u32), LoweredQuery>>,
    /// `sql`, shared by the queries of the relations its statements make.
    shared_sql: std::cell::OnceCell<std::sync::Arc<str>>,
    /// The triggers running, outermost first, each with what set it
    /// running ([`Self::fire_triggers`]).
    firing: Vec<(usize, catalog::Hook)>,
    /// The hooks in force at the statement read last, by its span
    /// ([`Self::hooks_at`]).
    hooks: Option<((u32, u32), std::sync::Arc<catalog::HookViews>)>,
    /// Where what the SQL text a statement runs whole writes is taken from.
    runs: RunTexts<'a>,
    /// The statements, by span, that run SQL text, or call a routine, whose
    /// read statements change a relation in a way this reading does not
    /// follow ([`ReadRelations::not_followed`]).
    not_followed: std::collections::BTreeSet<((u32, u32), crate::analyzer::RunUnread)>,
    /// By the end of the routine whose body makes them, the local temporary
    /// tables (T-SQL `#t`) its statements read so far make: each is dropped
    /// where the routine ends, so a change of it is none its caller sees.
    body_temporaries: std::collections::BTreeMap<u32, std::collections::BTreeSet<IdentKey>>,
}

/// The SQL text a script runs, as its analysis reads it.
pub(crate) enum ScriptRunsRead<'r> {
    /// Read with the text that runs the script, which decided what each
    /// run of it writes ([`RunTexts::Recorded`]).
    Recorded(&'r DynamicBodies),
    /// Read by the script's own fold: the relation reading decides what
    /// each run writes ([`RunTexts::Read`]).
    Own(DynamicBodies),
}

impl ScriptRunsRead<'_> {
    pub(crate) fn bodies(&self) -> &DynamicBodies {
        match self {
            Self::Recorded(bodies) => bodies,
            Self::Own(bodies) => bodies,
        }
    }

    pub(crate) fn runs(&self) -> RunTexts<'_> {
        match self {
            Self::Recorded(bodies) => RunTexts::Recorded(bodies),
            Self::Own(bodies) => RunTexts::Read(bodies),
        }
    }

    /// The relation reading has met every run: the parses held for it go.
    pub(crate) fn walked(&mut self) {
        match self {
            Self::Recorded(_) => {}
            Self::Own(bodies) => bodies.drop_held(),
        }
    }
}

/// SQL text the session runs beside the script (a dbt hook's, the
/// session's), as a relation reading reads it: its parse, and the reading
/// of the SQL text it runs in turn ([`read_session_sql`]).
pub(crate) struct SessionReading<'t> {
    text: &'t str,
    script: ast::AstScript,
    bodies: DynamicBodies,
}

/// Each text of `session_sql` the run reads, parsed, and the SQL text it
/// runs read beside `script_reading`, the script's reading.
pub(crate) fn read_session_sql<'t>(
    session_sql: &'t [template::artifacts::SessionSql],
    script_reading: &DynamicBodies,
) -> Vec<SessionReading<'t>> {
    let dialect = script_reading.run.dialect.clone();
    session_sql
        .iter()
        .filter_map(|text| {
            let text = match text {
                template::artifacts::SessionSql::Read(text)
                | template::artifacts::SessionSql::Hook { sql: text, .. } => text,
                template::artifacts::SessionSql::Unread
                | template::artifacts::SessionSql::UnreadHook { .. }
                | template::artifacts::SessionSql::Seed(_) => return None,
            };
            let tokens = lex_body(text, dialect.as_ref());
            let script = parse_body(text, &tokens, dialect.as_ref(), &[])?;
            drop(tokens);
            let (_, bodies) = script_context_fold_reading(
                &script,
                text,
                &facts::reasoning::RecognitionOnly,
                script_reading.holding_beside(),
                None,
            );
            Some(SessionReading {
                text,
                script,
                bodies,
            })
        })
        .collect()
}

/// How [`script_relations`] reads the names the SQL text a statement runs
/// whole gives.
#[derive(Clone, Copy)]
pub(crate) enum RunTexts<'r> {
    /// Decided where each run is met, from the parse the script's fold
    /// read the text to and holds ([`RelationReading::decide_run`]).
    Read(&'r DynamicBodies),
    /// Read with the text that runs this script, which recorded the names
    /// each gives ([`DynamicBodies::run_names`]).
    Recorded(&'r DynamicBodies),
}

impl<'a> RelationReading<'a> {
    /// Record each routine `stmts`, and the bodies they hold at every
    /// depth, define: its name, and whether its body was read.
    fn define_routines(&mut self, stmts: &[ast::AstStmt]) {
        for stmt in stmts {
            let bodies = stmt.bodies();
            let runs_where_written = matches!(stmt, ast::AstStmt::DoBlock(_));
            let routine: Vec<&ast::StatementBody<'_>> = bodies
                .iter()
                .filter(|body| is_routine_body(body.role))
                .collect();
            // The routine is the one the script's paths hold for the
            // statement, which they say each call runs.
            let place = self.fold.routine_defined_by(stmt.span());
            if let Some(place) = place.filter(|_| !routine.is_empty() && !runs_where_written) {
                let read = routine.iter().any(|body| !body.stmts.is_empty());
                self.relations.define_routine(
                    place,
                    routine_params(stmt, self.sql),
                    stmt.span().end,
                    read,
                );
            }
            for body in &bodies {
                self.define_routines(body.stmts);
            }
        }
    }

    /// What the DDL lowering of a statement starting at `at` reads, under
    /// `session`.
    fn ddl_inputs<'i>(&'i self, at: u32, session: &'i ir::SessionContext) -> ir::IrLowerInputs<'i> {
        self.ddl_inputs_in(self.sql, self.placeholders, at, session)
    }

    /// Where the render wrote text the run cannot see in `sql`: the
    /// script's where `sql` is the script's text, none in any other.
    fn holes_in(&self, sql: &str) -> template::TemplateHoles<'a> {
        if sql == self.sql {
            self.holes
        } else {
            template::TemplateHoles::default()
        }
    }

    /// [`Self::ddl_inputs`] for a statement of the text `sql`, whose
    /// placeholders are at `placeholders`.
    fn ddl_inputs_in<'i>(
        &'i self,
        sql: &'i str,
        placeholders: &'i [lexer::token::Span],
        at: u32,
        session: &'i ir::SessionContext,
    ) -> ir::IrLowerInputs<'i> {
        ir::IrLowerInputs {
            source: sql,
            placeholder_spans: placeholders,
            holes: self.holes_in(sql),
            strict: ir::StrictMode::Permissive,
            func_catalog: self.functions.at(at),
            session,
            meaning: self.meaning,
            catalog: None,
            model_catalog: None,
            reasoning: self.reasoning,
            flatten_body_into: None,
        }
    }

    /// Record `edit` of the relation `target` names by the statement at
    /// `site`; one in a routine's body is a change a call of the routine
    /// makes. A relation that runs its query over a relation changed is
    /// read again.
    fn edit(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        edit: catalog::RelationEdit<'_>,
        site: catalog::RelationSite<'_>,
    ) {
        if self.changes_for_caller(target, site) {
            self.relations.routine_changes(
                site.until,
                target,
                site.session,
                catalog::RoutineChangeKind::Relation,
                &catalog::UpdatedColumns::NONE,
            );
        }
        let changed = self.relations.record(target, edit, site, self.catalog);
        self.read_again(changed, site);
    }

    /// Whether a change of `target` at `site` is one a call of the routine
    /// whose body holds the statement makes: not outside a body, nor of a
    /// local temporary table the body made, which goes with the routine's
    /// end.
    fn changes_for_caller(
        &self,
        target: &crate::context::node_metadata::TableRef,
        site: catalog::RelationSite<'_>,
    ) -> bool {
        site.until != u32::MAX
            && self.body_temporaries.get(&site.until).is_none_or(|made| {
                !made.contains(&IdentKey::new_as(
                    &target.name,
                    crate::dialect::NameKind::Relation,
                ))
            })
    }

    /// Record that the statement at `site` writes rows into `target` as
    /// `rows` says, by a write that raises `events`, its update assigning
    /// `updated`, into the table alone where `only`; one in a routine's
    /// body is a change a call of the routine makes. A relation that runs
    /// its query over a relation written is read again, and each trigger
    /// on a relation written runs.
    fn write(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        rows: &catalog::WrittenRows,
        events: catalog::WriteEvents,
        updated: &catalog::UpdatedColumns,
        only: bool,
        site: catalog::RelationSite<'_>,
    ) {
        if self.changes_for_caller(target, site) {
            self.relations.routine_changes(
                site.until,
                target,
                site.session,
                catalog::RoutineChangeKind::Rows(events),
                updated,
            );
        }
        let written = self
            .relations
            .write(target, rows, self.reasoning, site, self.catalog);
        self.read_again(written.clone(), site);
        let triggering = Triggering {
            events,
            rows: Some(rows),
            only,
            updated,
            returns: false,
        };
        self.fire_triggers(Some(target), &written, triggering, site);
    }

    /// Record that the statement at `site` removes rows from `target`, by
    /// a write that raises `events`, from the table alone where `only`,
    /// writing none: what held of every row holds, and each trigger on it
    /// runs. One in a routine's body is a change a call of the routine
    /// makes.
    fn remove_rows(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        events: catalog::WriteEvents,
        only: bool,
        site: catalog::RelationSite<'_>,
    ) {
        if self.changes_for_caller(target, site) {
            self.relations.routine_changes(
                site.until,
                target,
                site.session,
                catalog::RoutineChangeKind::Removes(events),
                &catalog::UpdatedColumns::NONE,
            );
        }
        let triggering = Triggering {
            events,
            rows: None,
            only,
            updated: &catalog::UpdatedColumns::NONE,
            returns: false,
        };
        self.fire_triggers(Some(target), &[], triggering, site);
    }

    /// The triggers, rules and table hooks in force at the statement at
    /// `site`, as the script's paths hold them there
    /// ([`ScriptContextFold::hooks_at`]): read once for each statement.
    fn hooks_at(&mut self, site: catalog::RelationSite<'_>) -> std::sync::Arc<catalog::HookViews> {
        let span = (site.statement.start, site.statement.end);
        if let Some((at, views)) = &self.hooks {
            if *at == span {
                return std::sync::Arc::clone(views);
            }
        }
        let views = self.fold.hooks_at(site.statement);
        self.hooks = Some((span, std::sync::Arc::clone(&views)));
        views
    }

    /// Run, at the statement at `site`, each hook in force on the table
    /// `target` names, or on one of `written`, that the write `triggering`
    /// runs there ([`catalog::triggers_at`], gated by [`HookRun`]): of a
    /// trigger or a rule, what the routines it runs change, read as a call,
    /// and, of one run before each row, the columns of the row it is given
    /// that it assigns, written in place into the table it is on; of a
    /// table's hook, the rows it takes into the table it links
    /// ([`Self::link_rows`]). A hook's writes assign the columns the write's
    /// update assigns. In a routine's body nothing runs: the hooks in force
    /// where the routine is called run there. A hook already running is not
    /// run again. Rows a parent's hook writes into a child do not come back,
    /// but what the child's triggers assign of them does: it is written
    /// into each parent, running none of the parent's own hooks but the one
    /// carrying it on up.
    fn fire_triggers(
        &mut self,
        target: Option<&crate::context::node_metadata::TableRef>,
        written: &[catalog::RelationKey],
        triggering: Triggering<'_>,
        site: catalog::RelationSite<'_>,
    ) {
        if !self.reasoning.provides_analysis() || site.until != u32::MAX {
            return;
        }
        let views = self.hooks_at(site);
        if views.is_empty() {
            return;
        }
        let at = site.statement.start;
        let updated = triggering.updated;
        // The hook whose write this is, where one is.
        let by = self.firing.last().map(|(_, hook)| *hook);
        // The hooks the write may run, each found by the table it is on.
        let hooks: Vec<catalog::Hook> = catalog::Hook::ALL
            .into_iter()
            .filter(|hook| {
                match HookRun::of(triggering.returns, by, *hook, true, triggering.events) {
                    HookRun::Now | HookRun::Returns => true,
                    HookRun::Skipped => false,
                }
            })
            .collect();
        let write = catalog::HookedWrite {
            events: triggering.events,
            updated,
            only: triggering.only,
            hooks: &hooks,
        };
        // Each hook run, by its place among `views`, with the relation it
        // is on: `None` for `target`.
        let mut triggers: Vec<(usize, Option<&catalog::RelationKey>)> = Vec::new();
        if let Some(target) = target {
            let table = self
                .relations
                .written_identity(target, site.session, self.catalog, at);
            triggers.extend(
                catalog::triggers_at(&views, &table, write)
                    .into_iter()
                    .map(|index| (index, None)),
            );
        }
        for key in written {
            triggers.extend(
                catalog::triggers_at(&views, &key.identity(), write)
                    .into_iter()
                    .map(|index| (index, Some(key))),
            );
        }
        triggers.sort_by_key(|(index, _)| *index);
        triggers.dedup_by_key(|(index, _)| *index);
        // What the triggers run before each row assign of it, by the
        // relation they are on, and the child hooks that carry it back.
        let mut assigned: Vec<(Option<&catalog::RelationKey>, catalog::RowAssigned)> = Vec::new();
        let mut returning: Vec<(usize, Option<&catalog::RelationKey>)> = Vec::new();
        for (index, on) in triggers {
            let Some(view) = views.get(index) else {
                continue;
            };
            if self.firing.iter().any(|(running, _)| *running == index) {
                continue;
            }
            match HookRun::of(
                triggering.returns,
                by,
                view.hook,
                view.per_row,
                triggering.events,
            ) {
                HookRun::Now => {}
                HookRun::Returns => {
                    returning.push((index, on));
                    continue;
                }
                HookRun::Skipped => continue,
            }
            // Rows returning to a parent go on up through its own child
            // hook.
            if triggering.returns {
                if let Some(rows) = triggering.rows {
                    self.firing.push((index, view.hook));
                    self.return_through(view, rows, updated, site);
                    self.firing.pop();
                }
                continue;
            }
            let routines = match &view.runs {
                catalog::HookRuns::Rows(other) => {
                    self.firing.push((index, view.hook));
                    self.link_rows(view, other, triggering, site);
                    self.firing.pop();
                    continue;
                }
                catalog::HookRuns::Body { routines, .. } => routines,
            };
            // What the routines whose bodies are read change; a routine no
            // file defines, or one whose body is not read, runs nothing the
            // run reads.
            let changes = self.relations.called(&routines.iter().copied().collect());
            if view.sets_row && !changes.row.is_empty() {
                let row = changes.row.written();
                let changed = match (on, target) {
                    (Some(key), _) => self.relations.write_key(key, &row, self.reasoning, site),
                    (None, Some(target)) => {
                        self.relations
                            .write(target, &row, self.reasoning, site, self.catalog)
                    }
                    (None, None) => Vec::new(),
                };
                self.read_again(changed, site);
                match assigned.iter_mut().find(|(held, _)| *held == on) {
                    Some((_, held)) => held.join(&changes.row),
                    None => assigned.push((on, changes.row.clone())),
                }
            }
            self.firing.push((index, view.hook));
            self.run_changes(changes, site, None, None);
            self.firing.pop();
        }
        for (index, on) in returning {
            let Some(view) = views.get(index) else {
                continue;
            };
            let Some((_, row)) = assigned.iter().find(|(held, _)| *held == on) else {
                continue;
            };
            let rows = row.written();
            self.firing.push((index, view.hook));
            self.return_through(view, &rows, updated, site);
            self.firing.pop();
        }
    }

    /// Record that the statement at `site` takes the write `triggering`
    /// through the table hook `view` into `other`, the table it links: of a
    /// parent's hook, the rows it writes, or removes, at the events the
    /// write raises that reach the child (an insert into a partitioned
    /// table, an update, a delete, a truncate); of a child's, rows not
    /// known into its parent. Each hook the write into `other` runs runs.
    fn link_rows(
        &mut self,
        view: &catalog::HookView,
        other: &crate::facts::reasoning::TableIdentity,
        triggering: Triggering<'_>,
        site: catalog::RelationSite<'_>,
    ) {
        let key = self.relations.key_named(other, site, self.catalog);
        let reached = view.events.intersection(triggering.events);
        let (rows, removes) = match view.hook {
            catalog::Hook::Parent => (
                reached
                    .intersection(catalog::WriteEvents::INSERT.union(catalog::WriteEvents::UPDATE)),
                reached.intersection(
                    catalog::WriteEvents::DELETE.union(catalog::WriteEvents::TRUNCATE),
                ),
            ),
            catalog::Hook::Child | catalog::Hook::Partition => {
                (triggering.events, catalog::WriteEvents::NONE)
            }
            catalog::Hook::Trigger | catalog::Hook::Rule => return,
        };
        if rows != catalog::WriteEvents::NONE {
            let into = match view.hook {
                catalog::Hook::Parent => triggering.rows.unwrap_or(&catalog::WrittenRows::Unknown),
                catalog::Hook::Child
                | catalog::Hook::Partition
                | catalog::Hook::Trigger
                | catalog::Hook::Rule => &catalog::WrittenRows::Unknown,
            };
            let mut written = self.relations.write_key(&key, into, self.reasoning, site);
            self.read_again(written.clone(), site);
            // The hooks on the table run whether or not a relation of it is
            // known here.
            if !written.contains(&key) {
                written.push(key.clone());
            }
            let reaching = Triggering {
                events: rows,
                rows: Some(into),
                only: false,
                updated: triggering.updated,
                returns: false,
            };
            self.fire_triggers(None, &written, reaching, site);
        }
        if removes != catalog::WriteEvents::NONE {
            let reaching = Triggering {
                events: removes,
                rows: None,
                only: false,
                updated: triggering.updated,
                returns: false,
            };
            self.fire_triggers(None, std::slice::from_ref(&key), reaching, site);
        }
    }

    /// Record that the statement at `site` writes `rows`, what a child's
    /// triggers assigned of its rows, into the parent the child's hook
    /// `view` links it to; the parent runs only its own child hook
    /// ([`Triggering::returns`]), the write's update assigning `updated`.
    fn return_through(
        &mut self,
        view: &catalog::HookView,
        rows: &catalog::WrittenRows,
        updated: &catalog::UpdatedColumns,
        site: catalog::RelationSite<'_>,
    ) {
        let parent = match &view.runs {
            catalog::HookRuns::Rows(parent) => parent,
            // A trigger's run carries no rows back.
            catalog::HookRuns::Body { .. } => return,
        };
        let key = self.relations.key_named(parent, site, self.catalog);
        let mut written = self.relations.write_key(&key, rows, self.reasoning, site);
        self.read_again(written.clone(), site);
        if !written.contains(&key) {
            written.push(key);
        }
        let triggering = Triggering {
            events: catalog::WriteEvents::ANY,
            rows: Some(rows),
            only: false,
            updated,
            returns: true,
        };
        self.fire_triggers(None, &written, triggering, site);
    }

    /// Record that the statement at `site` runs what changes `changes`, a
    /// routine's: each relation it writes, rows written into it as `rows`
    /// says (rows not known where `None`), and each it removes rows from;
    /// each hook on a relation it writes or removes rows from runs. What it
    /// makes, alters, renames or drops is not followed here: it changes no
    /// relation, and the statement at `site` is disclosed
    /// ([`Self::not_followed`]). Each write's update assigns what `updated`
    /// says, else what the change says. In a routine's body, it is what a
    /// call of that routine runs.
    fn run_changes(
        &mut self,
        changes: catalog::BodyChanges,
        site: catalog::RelationSite<'_>,
        rows: Option<&catalog::WrittenRows>,
        updated: Option<&catalog::UpdatedColumns>,
    ) {
        // What it does to relations that is not followed: in a routine's
        // body, the routine's; else the statement's, disclosed.
        let unfollowed = changes.not_followed
            || changes.changes.iter().any(|change| match change.change {
                catalog::RoutineChangeKind::Relation => true,
                catalog::RoutineChangeKind::Rows(_) | catalog::RoutineChangeKind::Removes(_) => {
                    false
                }
            });
        if unfollowed {
            self.not_followed_at(
                site,
                crate::analyzer::RunUnread::RoutineRelationsNotFollowed,
            );
        }
        if site.until != u32::MAX {
            for change in &changes.changes {
                self.relations.routine_changes(
                    site.until,
                    &change.target,
                    &change.session,
                    change.change,
                    updated.unwrap_or(&change.updated),
                );
            }
        }
        let rows = rows.unwrap_or(&catalog::WrittenRows::Unknown);
        let mut changed = Vec::new();
        let mut fired = Vec::new();
        for change in &changes.changes {
            let site = catalog::RelationSite {
                session: &change.session,
                ..site
            };
            match change.change {
                catalog::RoutineChangeKind::Rows(events) => {
                    let written = self.relations.write(
                        &change.target,
                        rows,
                        self.reasoning,
                        site,
                        self.catalog,
                    );
                    changed.extend(written.iter().cloned());
                    fired.push((change, written, Some(rows), events));
                }
                catalog::RoutineChangeKind::Removes(events) => {
                    fired.push((change, Vec::new(), None, events))
                }
                catalog::RoutineChangeKind::Relation => {}
            }
        }
        self.read_again(changed, site);
        for (change, written, rows, events) in fired {
            let site = catalog::RelationSite {
                session: &change.session,
                ..site
            };
            let triggering = Triggering {
                events,
                rows,
                only: false,
                updated: updated.unwrap_or(&change.updated),
                returns: false,
            };
            self.fire_triggers(Some(&change.target), &written, triggering, site);
        }
    }

    /// Note that the statement at `site` runs what changes a relation in a
    /// way this reading does not follow: in a routine's body, a call of the
    /// routine does; else the statement is disclosed with `cause`.
    fn not_followed_at(
        &mut self,
        site: catalog::RelationSite<'_>,
        cause: crate::analyzer::RunUnread,
    ) {
        match site.until {
            u32::MAX => {
                self.not_followed
                    .insert(((site.statement.start, site.statement.end), cause));
            }
            routine => self.relations.routine_not_followed(routine),
        }
    }

    /// Note `stmt`, a statement of the script at `run` that runs SQL text,
    /// where a statement a text the walk read for it runs changes a
    /// relation: what the text does to relations is not followed here
    /// ([`Self::not_followed_at`]). Text the run does not read, text that
    /// runs elsewhere (another server, a job's step), and a routine's body
    /// a text defines change nothing here and are not noted.
    fn note_text_runs(&mut self, stmt: &ast::AstStmt, run: StatementRun<'_>) {
        let span = stmt.span();
        if self.fold.text_session_at(span).is_none() {
            return;
        }
        let session = self.fold.session_context_at(span.start);
        let mut changes = false;
        let mut routine_changes = false;
        for text in self.fold.texts_read(span, self.sql) {
            // A routine its statements call, as the walk resolved each call
            // where it read the text, whose body changes a relation.
            let called = self
                .relations
                .called(&self.fold.text_call_places(span, text));
            routine_changes |= called.not_followed
                || called.changes.iter().any(|change| match change.change {
                    catalog::RoutineChangeKind::Relation => true,
                    catalog::RoutineChangeKind::Rows(_)
                    | catalog::RoutineChangeKind::Removes(_) => false,
                });
            let sql = text.body.text.as_str();
            walk_statement_runs(
                &text.body.script.stmts,
                sql,
                &mut |inner, inner_run, reached| match reached {
                    Reached::Statement if inner_run.until == u32::MAX => {
                        changes |= self.changes_a_relation(inner, sql, span.start, &session);
                    }
                    Reached::Statement | Reached::Holder => {}
                },
            );
        }
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        if changes {
            self.not_followed_at(site, crate::analyzer::RunUnread::RelationsNotFollowed);
        }
        if routine_changes {
            self.not_followed_at(
                site,
                crate::analyzer::RunUnread::RoutineRelationsNotFollowed,
            );
        }
    }

    /// Whether `stmt`, a statement of `sql` run at `at` under `session`,
    /// changes a relation as this reading reads it: it writes rows, makes,
    /// alters, renames or drops one, or drops, replaces, renames or swaps a
    /// schema or a database.
    fn changes_a_relation(
        &self,
        stmt: &ast::AstStmt,
        sql: &str,
        at: u32,
        session: &ir::SessionContext,
    ) -> bool {
        match statement_effect(stmt, sql, self.fold.synonyms()) {
            StatementEffect::Writes | StatementEffect::Defines(_) | StatementEffect::Alters => {
                return true
            }
            StatementEffect::Nothing
            | StatementEffect::RunsText
            | StatementEffect::Calls
            | StatementEffect::Runs(_)
            | StatementEffect::Holds(_) => {}
        }
        if change_beside_plan(stmt, sql).is_some() {
            return true;
        }
        let Some(plan) = ir::lower_ddl_stmt(stmt, &self.ddl_inputs_in(sql, &[], at, session))
        else {
            return false;
        };
        if ir::lower_ddl::changes_a_namespace(&plan) {
            return true;
        }
        let edits = match plan.action {
            ir::ddl_plan::DdlAction::Create
            | ir::ddl_plan::DdlAction::Drop
            | ir::ddl_plan::DdlAction::Alter
            | ir::ddl_plan::DdlAction::Rename
            | ir::ddl_plan::DdlAction::BulkLoad
            | ir::ddl_plan::DdlAction::Truncate => true,
            ir::ddl_plan::DdlAction::Comment
            | ir::ddl_plan::DdlAction::Refresh
            | ir::ddl_plan::DdlAction::Grant
            | ir::ddl_plan::DdlAction::Revoke
            | ir::ddl_plan::DdlAction::Execute
            | ir::ddl_plan::DdlAction::Configure
            | ir::ddl_plan::DdlAction::Inspect
            | ir::ddl_plan::DdlAction::Maintenance
            | ir::ddl_plan::DdlAction::Lock
            | ir::ddl_plan::DdlAction::ControlFlow
            | ir::ddl_plan::DdlAction::Transaction
            | ir::ddl_plan::DdlAction::Backup
            | ir::ddl_plan::DdlAction::Restore
            | ir::ddl_plan::DdlAction::Export => false,
        };
        edits && ir::lower_ddl::target_names_a_relation(stmt, &plan)
    }

    /// Read again, after the statement at `site`, the query of each
    /// relation that runs it over one of `written`, at any depth; one
    /// whose query is not kept takes rows not known.
    fn read_again(&mut self, written: Vec<catalog::RelationKey>, site: catalog::RelationSite<'_>) {
        if written.is_empty() {
            return;
        }
        let at = site.statement.end;
        for (key, query) in self.relations.reruns_over(&written, at) {
            match query {
                Some(query) => {
                    let declared = self.query_relation_columns(&query, at);
                    let every = declared.as_ref().is_none_or(|declared| declared.every);
                    let in_order = declared.as_ref().is_none_or(|declared| declared.in_order);
                    self.relations.requery(
                        &key,
                        declared.map(|declared| declared.columns),
                        every,
                        in_order,
                        site,
                    );
                }
                None => self.relations.write_unknown(&key, self.reasoning, site),
            }
        }
    }

    /// The columns the relation `query` makes gives from its query read at
    /// `at`, over the relations as they stand there.
    fn query_relation_columns(
        &self,
        query: &catalog::RelationQuery,
        at: u32,
    ) -> Option<DeclaredColumns> {
        let stmt = &query.stmt;
        let sql: &str = &query.sql;
        let session = &query.session;
        let query_columns =
            |body: &ast::AstStmt| self.query_columns(stmt, body, sql, session, at, None).0;
        let like_columns = |source: &ast::AstObjectRef| self.like_columns(source, sql, session, at);
        declared_columns(
            stmt,
            sql,
            self.meaning,
            session,
            &query_columns,
            &like_columns,
        )
    }

    /// Record what `stmt`, a statement holding no body, does to the
    /// relation it names.
    fn record(&mut self, stmt: &ast::AstStmt, run: StatementRun<'_>) {
        use catalog::RelationEdit;
        let span = stmt.span();
        let session = self.fold.session_context_at(span.start);
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        let route = ir::lower_dispatch::route(stmt);
        let beside = change_beside_plan(stmt, self.sql);
        // A trigger or rule SQL text put in force, which the walk ran here,
        // whose body changes a relation: not followed here, disclosed.
        let text_fired = self.fold.text_fired_at(span);
        if !text_fired.is_empty() {
            let called = self.relations.called(&text_fired);
            let changes = called.not_followed
                || called.changes.iter().any(|change| match change.change {
                    catalog::RoutineChangeKind::Relation => true,
                    catalog::RoutineChangeKind::Rows(_)
                    | catalog::RoutineChangeKind::Removes(_) => false,
                });
            if changes {
                self.not_followed_at(
                    site,
                    crate::analyzer::RunUnread::RoutineRelationsNotFollowed,
                );
            }
        }
        // The names it gives a table or a column.
        self.note_effect(stmt, self.sql, self.placeholders, span.start, &session);
        match beside {
            Some(ChangeBesidePlan::Makes { target, temporary }) => {
                let edit = RelationEdit::Create {
                    columns: None,
                    every_column: true,
                    in_order: true,
                    temporary,
                    session_temporary: false,
                    if_not_exists: false,
                    clone_of: None,
                    location: None,
                    fails_where_it_exists: false,
                    reruns: &[],
                    query: None,
                    keys: Vec::new(),
                };
                let made = ddl_target_table(&target);
                self.edit(&made, edit, site);
                return;
            }
            Some(ChangeBesidePlan::Renames(rename)) => {
                self.record_procedure_rename(rename, site);
                return;
            }
            None => {}
        }
        // An assignment to a column of the row a trigger is given, in a
        // routine's body, writes it where a write runs the trigger. One
        // that assigns variables alone changes no relation.
        // A routine a `CALL` runs, by the parameters the scripts declare.
        let passes_back = |position: usize, named: Option<lexer::token::Span>| {
            let places = match self.fold.call_places(span, None) {
                CallPlaces::Places(places) => places,
                CallPlaces::NoRoutine | CallPlaces::NotRead => return true,
            };
            let named = named
                .and_then(|span| ir::utils::slice_span(self.sql, span))
                .map(|name| IdentKey::new_as(name, ir::normalize::NameKind::Column));
            self.relations
                .call_assigns(&places, position, named.as_ref())
        };
        let (row, only) = match statement_assigns(stmt, self.sql, &passes_back) {
            Assigns::Only(row) => (row, true),
            Assigns::Beside(row) => (row, false),
        };
        if site.until != u32::MAX && !row.is_empty() {
            self.relations.routine_assigns_row(site.until, &row);
        }
        if only {
            if self.reasoning.provides_analysis() {
                self.read_calls(stmt, site);
            }
            return;
        }
        let _values = self.fold.enter_statement(span.start);
        // What the evaluator takes in place of lowering the statement again.
        let kept = self.lowered;
        let keep = |lowered: Option<LoweredQuery>| {
            if let Some(lowered) = lowered {
                kept.borrow_mut().insert((span.start, span.end), lowered);
            }
        };
        // A statement the relational lowering reads, lowered once: as
        // reading the relations needs it, and for the evaluator.
        let lowered = match route {
            ir::lower_dispatch::StatementRoute::Relational
                if self.reasoning.provides_analysis() =>
            {
                let lowered = self.lower_relational(stmt, &session, span.start);
                // What it calls is read; a part of it the run does not read,
                // or a statement not lowered, changes nothing.
                self.read_calls(stmt, site);
                lowered
            }
            ir::lower_dispatch::StatementRoute::Relational => None,
            ir::lower_dispatch::StatementRoute::Ddl => {
                if self.reasoning.provides_analysis() {
                    self.read_calls(stmt, site);
                }
                None
            }
            // A setting changes no relation; what its value calls is read.
            ir::lower_dispatch::StatementRoute::Session => {
                if self.reasoning.provides_analysis() {
                    self.read_calls(stmt, site);
                }
                return;
            }
            // Text not parsed as a statement changes nothing the run reads:
            // coverage lists it, and `--strict` fails on it.
            ir::lower_dispatch::StatementRoute::Opaque => return,
            ir::lower_dispatch::StatementRoute::Separator => return,
        };
        let writes = lowered
            .as_ref()
            .map(|lowered| self.written_rows(lowered, span, &session))
            .unwrap_or_default();
        // A query in a routine's body that returns rows gives them to the
        // routine's caller.
        if let (Some(lowered), ast::AstStmt::Select(_)) = (&lowered, stmt) {
            if run.until != u32::MAX && writes.is_empty() && !assigns_variables(&lowered.0) {
                let values = self.result_values(lowered, span.start);
                self.relations.routine_result(run.until, values);
            }
        }
        if !writes.is_empty() {
            keep(lowered);
            for write in &writes {
                match &write.rows {
                    Some(rows) => self.write(
                        &write.target,
                        rows,
                        write.events,
                        &write.updated,
                        write.only,
                        site,
                    ),
                    None => self.remove_rows(&write.target, write.events, write.only, site),
                }
            }
            return;
        }
        // SQL text it runs changes no relation here: where a statement of
        // the text read changes one, that is disclosed.
        if ir::dynamic_sql::sql_run(stmt, self.sql, self.fold.synonyms()).is_some() {
            self.note_text_runs(stmt, run);
        }
        // Lowered as the DDL rules lower it.
        let inputs = self.ddl_inputs(span.start, &session);
        let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) else {
            // A query that writes nothing is lowered again by the evaluator
            // at its turn: kept until then, each would hold memory for the
            // rest of the script.
            drop(lowered);
            // A statement the DDL lowering does not read changes nothing.
            return;
        };
        // A schema or database dropped where the drop takes what it holds,
        // or replaced, takes the relations in it; renamed or swapped, moves
        // them. It changes no relation outside it, and one named through a
        // value not known is none the run knows.
        if ir::lower_ddl::changes_a_namespace(&plan) {
            keep(lowered);
            let at = site.statement.start;
            let referenced =
                |namespace: &catalog::NamespaceName| self.relations.referenced_in(namespace, at);
            if let Some(change) = namespace_change(&plan, &session, self.dialect, &referenced) {
                let changed = self.relations.namespace_changed(site, &change);
                self.read_again(changed, site);
            }
            return;
        }
        let names_a_relation = ir::lower_ddl::target_names_a_relation(stmt, &plan);
        let target = plan.target.as_ref().map(ddl_target_table);
        // A change of a relation whose name is not read changes no relation
        // the run knows by name.
        if target.is_none() && names_a_relation && plan.truncated.is_empty() {
            match plan.action {
                ir::ddl_plan::DdlAction::Create
                | ir::ddl_plan::DdlAction::Drop
                | ir::ddl_plan::DdlAction::Alter
                | ir::ddl_plan::DdlAction::Rename
                | ir::ddl_plan::DdlAction::BulkLoad
                | ir::ddl_plan::DdlAction::Truncate => {
                    keep(lowered);
                    return;
                }
                ir::ddl_plan::DdlAction::Comment
                | ir::ddl_plan::DdlAction::Refresh
                | ir::ddl_plan::DdlAction::Grant
                | ir::ddl_plan::DdlAction::Revoke
                | ir::ddl_plan::DdlAction::Execute
                | ir::ddl_plan::DdlAction::Configure
                | ir::ddl_plan::DdlAction::Inspect
                | ir::ddl_plan::DdlAction::Maintenance
                | ir::ddl_plan::DdlAction::Lock
                | ir::ddl_plan::DdlAction::ControlFlow
                | ir::ddl_plan::DdlAction::Transaction
                | ir::ddl_plan::DdlAction::Backup
                | ir::ddl_plan::DdlAction::Restore
                | ir::ddl_plan::DdlAction::Export => {}
            }
        }
        match plan.action {
            ir::ddl_plan::DdlAction::Create => {
                let Some(target) = target.filter(|_| names_a_relation) else {
                    keep(lowered);
                    return;
                };
                let lowered = std::cell::Cell::new(lowered);
                let sql = self.sql;
                let shared = self.shared_sql();
                let clone_of = cloned_table(stmt, sql);
                // The tables the query reads, for a relation that runs it on
                // each read.
                let read = std::cell::RefCell::new(Vec::new());
                let from_query = std::cell::Cell::new(false);
                let query_columns = |query: &ast::AstStmt| {
                    from_query.set(true);
                    let (columns, tables, kept) =
                        self.query_columns(stmt, query, sql, &session, span.start, lowered.take());
                    read.borrow_mut().extend(tables);
                    keep(kept);
                    columns
                };
                let like_columns = |source: &ast::AstObjectRef| {
                    self.like_columns(source, sql, &session, span.start)
                };
                let declared = declared_columns(
                    stmt,
                    sql,
                    self.meaning,
                    &session,
                    &query_columns,
                    &like_columns,
                );
                keep(lowered.take());
                let reruns_query = matches!(
                    plan.object_kind,
                    facts::identity::ObjectKind::View
                        | facts::identity::ObjectKind::MaterializedView
                );
                let reruns = if reruns_query {
                    read.into_inner()
                } else {
                    Vec::new()
                };
                // The query a view runs on each read, read again at a
                // write into a relation it reads.
                let query = (reruns_query && !reruns.is_empty()).then(|| {
                    std::sync::Arc::new(catalog::RelationQuery {
                        stmt: stmt.clone(),
                        sql: shared,
                        session: session.clone(),
                    })
                });
                let mut keys = if let ast::AstStmt::CreateTable(table) = stmt {
                    declared_keys(table, sql)
                } else {
                    Vec::new()
                };
                if self.dialect.unnamed_index_takes_column_name() {
                    catalog::name_unnamed_keys(&mut keys, &[]);
                }
                let every_column = declared.as_ref().is_none_or(|declared| declared.every);
                let in_order = declared.as_ref().is_none_or(|declared| declared.in_order);
                let temporary = plan.options.temporary
                    || matches!(stmt, ast::AstStmt::CreateTable(table) if ir::table_plan::names_a_temporary_table(&table.name));
                let names_its_columns = matches!(
                    stmt,
                    ast::AstStmt::CreateTable(table)
                        if table.ctas_query.is_none() && table.columns_span.is_some()
                );
                let fails_where_it_exists = names_its_columns
                    && clone_of.is_none()
                    && !plan.options.disposition.or_replace()
                    && !plan.options.disposition.if_not_exists();
                let edit = RelationEdit::Create {
                    columns: declared.map(|declared| declared.columns),
                    every_column,
                    in_order,
                    temporary,
                    session_temporary: plan.options.temporary
                        && matches!(
                            self.meaning.temporary_tables,
                            dialect::TemporaryTables::SessionSchema { .. }
                        ),
                    if_not_exists: plan.options.disposition.if_not_exists(),
                    clone_of: clone_of.as_ref(),
                    location: written_location(&plan.locations, sql),
                    fails_where_it_exists,
                    reruns: &reruns,
                    query,
                    keys,
                };
                // "A local temporary table created in a stored procedure is
                // dropped automatically when the stored procedure is
                // finished" (SQL Server `CREATE TABLE`).
                if let (true, ast::AstStmt::CreateTable(table)) = (site.until != u32::MAX, stmt) {
                    match table.name.name_kind {
                        ast::AstTableNameKind::LocalTemp => {
                            self.body_temporaries.entry(site.until).or_default().insert(
                                IdentKey::new_as(&target.name, crate::dialect::NameKind::Relation),
                            );
                        }
                        ast::AstTableNameKind::Catalog
                        | ast::AstTableNameKind::GlobalTemp
                        | ast::AstTableNameKind::TableVariable
                        | ast::AstTableNameKind::Stage
                        | ast::AstTableNameKind::TableStage
                        | ast::AstTableNameKind::UserStage
                        | ast::AstTableNameKind::Rowset
                        | ast::AstTableNameKind::Templated
                        | ast::AstTableNameKind::Location
                        | ast::AstTableNameKind::StatementResult => {}
                    }
                }
                self.edit(&target, edit, site);
            }
            ir::ddl_plan::DdlAction::Drop => {
                keep(lowered);
                let Some(target) = target else {
                    return;
                };
                if names_a_relation {
                    let kind = if matches!(
                        plan.object_kind,
                        facts::identity::ObjectKind::View
                            | facts::identity::ObjectKind::MaterializedView
                    ) {
                        facts::query::DroppedObjectKind::View
                    } else {
                        facts::query::DroppedObjectKind::Table
                    };
                    let temporary = matches!(
                        stmt,
                        ast::AstStmt::Drop(drop)
                            if drop.target_name.as_ref().is_some_and(ir::table_plan::names_a_temporary_table)
                    );
                    let edit = RelationEdit::Drop { kind, temporary };
                    self.edit(&target, edit, site);
                }
            }
            ir::ddl_plan::DdlAction::Alter | ir::ddl_plan::DdlAction::Rename => {
                keep(lowered);
                let Some(target) = target else {
                    return;
                };
                if !matches!(plan.object_kind, facts::identity::ObjectKind::Table) {
                    // Another relation altered is changed in a way not read.
                    if names_a_relation && self.reasoning.provides_analysis() {
                        let changed = self.relations.unread_relation(
                            &target,
                            self.reasoning,
                            site,
                            self.catalog,
                        );
                        self.read_again(changed.into_iter().collect(), site);
                    }
                    return;
                }
                let mutations = plan.schema_mutations.as_slice();
                let mut renamed = false;
                for mutation in mutations {
                    if let ir::ddl_plan::DdlSchemaMutation::RenameTo { new_target, source } =
                        mutation
                    {
                        let from = source
                            .as_ref()
                            .map_or_else(|| target.clone(), ddl_target_table);
                        let to = ddl_target_table(new_target);
                        let edit = RelationEdit::RenameTo { to: &to, mutations };
                        self.edit(&from, edit, site);
                        renamed = true;
                    }
                }
                // A swap exchanges the two tables; the target's other
                // changes come first.
                let (swaps, changes): (Vec<_>, Vec<_>) =
                    mutations.iter().cloned().partition(|mutation| {
                        matches!(mutation, ir::ddl_plan::DdlSchemaMutation::SwapWith { .. })
                    });
                if !renamed {
                    let (dropped, added) = if let ast::AstStmt::AlterTable(alter) = stmt {
                        (
                            ir::lower_ddl::dropped_declarations(alter, self.sql),
                            added_keys(alter, self.sql),
                        )
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    let edit = RelationEdit::Alter {
                        mutations: &changes,
                        dropped: &dropped,
                        added: &added,
                        column_names: self.dialect.unnamed_index_takes_column_name(),
                        location: written_location(&plan.locations, self.sql),
                    };
                    self.edit(&target, edit, site);
                }
                for mutation in &swaps {
                    if let ir::ddl_plan::DdlSchemaMutation::SwapWith { other } = mutation {
                        let other = ddl_target_table(other);
                        let edit = RelationEdit::SwapWith { other: &other };
                        self.edit(&target, edit, site);
                    }
                }
            }
            // A load adds rows whose values are not known.
            ir::ddl_plan::DdlAction::BulkLoad => {
                keep(lowered);
                if self.reasoning.provides_analysis() {
                    for ((table, _), seen) in ddl_written_tables(&plan)
                        .into_iter()
                        .zip(self.fold.writes_at(span))
                    {
                        self.write(
                            &ddl_target_table(table),
                            &catalog::WrittenRows::Unknown,
                            seen.events,
                            &seen.updated,
                            seen.only,
                            site,
                        );
                    }
                }
            }
            // A routine, prepared statement, task or SQL text run.
            ir::ddl_plan::DdlAction::Execute => {
                keep(lowered);
                self.record_run(&plan, site);
            }
            ir::ddl_plan::DdlAction::Truncate => {
                keep(lowered);
                for ((table, _), seen) in ddl_written_tables(&plan)
                    .into_iter()
                    .zip(self.fold.writes_at(span))
                {
                    self.remove_rows(&ddl_target_table(table), seen.events, seen.only, site);
                }
            }
            ir::ddl_plan::DdlAction::Comment
            | ir::ddl_plan::DdlAction::Refresh
            | ir::ddl_plan::DdlAction::Grant
            | ir::ddl_plan::DdlAction::Revoke
            | ir::ddl_plan::DdlAction::Configure
            | ir::ddl_plan::DdlAction::Inspect
            | ir::ddl_plan::DdlAction::Maintenance
            | ir::ddl_plan::DdlAction::Lock
            | ir::ddl_plan::DdlAction::ControlFlow
            | ir::ddl_plan::DdlAction::Transaction
            | ir::ddl_plan::DdlAction::Backup
            | ir::ddl_plan::DdlAction::Restore => keep(lowered),
            // An export writes files from what it reads: no relation.
            ir::ddl_plan::DdlAction::Export => keep(lowered),
        }
    }

    /// What reasoning finds of each column, by position, of the rows the
    /// query `lowered`, the statement starting at `at`, returns; nothing
    /// with recognition alone.
    fn result_values(&self, lowered: &LoweredQuery, at: u32) -> Vec<catalog::MadeValue> {
        let (plan, known, bindings, ..) = lowered;
        if matches!(plan, ir::RelPlan::CreateAsQuery { .. }) {
            return Vec::new();
        }
        let reasoning = self.reasoning.for_query(facts::reasoning::QueryInputs {
            plan,
            bindings,
            catalog: Some(known),
            function_catalog: self.functions.at(at),
            source: self.sql,
        });
        plan.positional_columns()
            .known
            .iter()
            .map(|output| made_value(&*reasoning, plan, *output))
            .collect()
    }

    /// Record the rows the statement `exec`, at `run`, gives the `INSERT`
    /// `insert` holding it (T-SQL `INSERT … EXEC`): written into its target,
    /// by column what the routine called returns where its body is read,
    /// else rows not known.
    fn record_insert_exec(
        &mut self,
        insert: &ast::AstStmt,
        exec: &ast::AstStmt,
        run: StatementRun<'_>,
    ) {
        if !self.reasoning.provides_analysis() {
            return;
        }
        let span = insert.span();
        let session = self.fold.session_context_at(span.start);
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        let _values = self.fold.enter_statement(span.start);
        // Not lowered, it changes nothing.
        let Some(lowered) = self.lower_relational(insert, &session, span.start) else {
            return;
        };
        let mut writes = Vec::new();
        plan_writes(&lowered.0, &mut writes);
        let results = match self.fold.call_places(exec.span(), None) {
            CallPlaces::Places(places) => self.relations.results_of_called(&places),
            CallPlaces::NoRoutine | CallPlaces::NotRead => None,
        };
        let bindings = &lowered.2;
        for (write, seen) in writes.into_iter().zip(self.fold.writes_at(span)) {
            let PlanWrite::Insert {
                target,
                target_columns,
                ..
            } = write
            else {
                continue;
            };
            // The columns written, as the list names them; without a list,
            // the target's, by position, where its columns are known.
            let named: Option<Vec<IdentKey>> = if target_columns.is_empty() {
                self.relations
                    .at(span.start)
                    .catalogued_table(self.catalog, target, &session)
                    .filter(|table| !table.columns.is_empty())
                    .map(|table| {
                        table
                            .columns
                            .iter()
                            .map(|column| {
                                IdentKey::new_as(&column.name.name, ir::normalize::NameKind::Column)
                            })
                            .collect()
                    })
            } else {
                target_columns
                    .iter()
                    .map(|column| {
                        let binding = bindings.get(*column)?;
                        Some(IdentKey::new_as(
                            &binding.display_name,
                            ir::normalize::NameKind::Column,
                        ))
                    })
                    .collect()
            };
            let rows = match (&results, named) {
                (Some(results), Some(named)) => catalog::WrittenRows::Known {
                    columns: named.into_iter().zip(results.iter().cloned()).collect(),
                    replaces: false,
                },
                (Some(_), None) | (None, _) => catalog::WrittenRows::Unknown,
            };
            self.write(target, &rows, seen.events, &seen.updated, seen.only, site);
        }
    }

    /// The script's text, shared by the queries of the relations its
    /// statements make.
    fn shared_sql(&self) -> std::sync::Arc<str> {
        self.shared_sql
            .get_or_init(|| std::sync::Arc::from(self.sql))
            .clone()
    }

    /// Record what the statement at `site`, which `plan` runs a routine,
    /// prepared statement, task or SQL text by, changes: a call of a
    /// routine the scripts define changes what its body's read statements
    /// change, each relation written with rows not known; any other run
    /// (SQL text, a routine no file defines or carries, a body not read)
    /// changes nothing here. In a routine's body, it is what a call of that
    /// routine runs.
    ///
    /// A call that may reach no routine on some path joins what its
    /// routines change with nothing having run: each change a call makes
    /// here forgets what a relation held or adds what it may hold, so
    /// applying it is that join.
    fn record_run(&mut self, plan: &ir::ddl_plan::DdlPlan, site: catalog::RelationSite<'_>) {
        if !self.reasoning.provides_analysis() {
            return;
        }
        // SQL text, and a run the paths do not resolve, change nothing here.
        let places = match (&plan.target, plan.options.dynamic_sql) {
            (Some(_), false) => match self.fold.call_places(site.statement, None) {
                CallPlaces::Places(places) => places,
                CallPlaces::NoRoutine | CallPlaces::NotRead => return,
            },
            (Some(_), true) | (None, _) => return,
        };
        // No routine the scripts define or carry is in force on any path:
        // it runs none the run reads, which changes nothing; the call says
        // its definition was not found. A body the run does not read
        // changes nothing either.
        if places.is_empty() {
            return;
        }
        let changes = self.relations.called(&places);
        self.run_changes(changes, site, None, None);
    }

    /// Record what the statement `stmt`, at `site`, runs by the functions
    /// it calls in the expressions it evaluates: a function a user may
    /// define that may write is a call of it, read through what the
    /// routines the script's paths resolve it to change; one the paths read
    /// as no routine's (a built-in no routine answers), or one no routine
    /// the scripts define or carry answers on any path, or whose body is
    /// not read, writes nothing. A routine the statement itself runs
    /// (`CALL`, `EXEC`) is read as the run it is.
    fn read_calls(&mut self, stmt: &ast::AstStmt, site: catalog::RelationSite<'_>) {
        let functions_write = self.dialect.user_functions_write();
        let tables_run = self.dialect.table_calls_may_run_procedures();
        if !functions_write && !tables_run {
            return;
        }
        for call in
            ir::dynamic_sql::routine_calls(stmt, self.sql, self.fold.synonyms(), self.dialect)
        {
            if call.node == stmt.node_id() || !(functions_write || (call.table && tables_run)) {
                continue;
            }
            let places = match self.fold.call_places(stmt.span(), Some(call.span)) {
                CallPlaces::NoRoutine => continue,
                CallPlaces::Places(places) => match places.is_empty() {
                    // None the scripts define or carry is in force on any
                    // path: it changes nothing.
                    true => continue,
                    false => places,
                },
                // A call the paths do not resolve changes nothing.
                CallPlaces::NotRead => continue,
            };
            // A body the run does not read changes nothing.
            let changes = self.relations.called(&places);
            self.run_changes(changes, site, None, None);
        }
    }

    /// Record what `stmt`, a statement holding bodies, at `run`, writes
    /// itself (an `INSERT … EXEC`'s rows) as its effect states, and runs by
    /// the functions it calls in what it evaluates itself (a condition, an
    /// operand), before its bodies ([`Self::read_calls`]).
    fn record_holder(&mut self, stmt: &ast::AstStmt, run: StatementRun<'_>) {
        let _values = self.fold.enter_statement(stmt.span().start);
        {
            let session = self.fold.session_context_at(stmt.span().start);
            self.note_effect(
                stmt,
                self.sql,
                self.placeholders,
                stmt.span().start,
                &session,
            );
        }
        if !self.reasoning.provides_analysis() {
            return;
        }
        // It runs before its bodies: up to the first statement they hold.
        let whole = stmt.span();
        let end = stmt
            .bodies()
            .iter()
            .filter_map(|body| body.stmts.first())
            .map(|first| first.span().start)
            .min()
            .unwrap_or(whole.end);
        let span = lexer::token::Span {
            start: whole.start,
            end: end.max(whole.start),
        };
        let session = self.fold.session_context_at(span.start);
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        self.read_calls(stmt, site);
    }

    /// The tables `table` may name at `at` under the session the run
    /// states ([`ScriptContextFold::stated_session_at`]).
    fn stated_place(
        &self,
        table: &crate::context::node_metadata::TableRef,
        at: u32,
    ) -> catalog::Resolution {
        // A synonym in force there stands for the table it names.
        let written: Vec<&str> = [&table.server, &table.db, &table.schema]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .chain([table.name.as_str()])
            .collect();
        let name: Vec<IdentKey> = lexega_syntax::dialect::normalize_routine_name(&written)
            .into_iter()
            .map(IdentKey::from_normalized)
            .collect();
        let target = self
            .fold
            .synonyms()
            .resolve(&name, at)
            .and_then(|synonym| written_table_name(&synonym.target_written));
        self.relations.at(at).resolution(
            self.catalog,
            target.as_ref().unwrap_or(table),
            &self.fold.stated_session_at(at),
        )
    }

    /// Record the names `stmt`, a statement of `sql` (whose placeholders are
    /// at `placeholders`) starting at `at` under `session`, gives a table or
    /// a column, as its effect states ([`statement_effect`]).
    fn note_effect(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) {
        match statement_effect(stmt, sql, self.fold.synonyms()) {
            StatementEffect::Nothing | StatementEffect::Writes => {}
            StatementEffect::Defines(made) => {
                self.note_made(stmt, made, sql, placeholders, at, session)
            }
            StatementEffect::Alters => self.note_changed(stmt, sql, placeholders, at, session),
            StatementEffect::RunsText => self.note_run_names(stmt, sql, session, at),
            StatementEffect::Calls => self.note_rename_calls(stmt, sql, at),
            // A statement it holds, each statement of its bodies included.
            StatementEffect::Runs(held) => {
                let mut inner = Vec::new();
                flatten_stmts_for_rules(held, &mut inner);
                for inner in inner {
                    self.note_effect(inner, sql, placeholders, at, session);
                }
            }
            // Each statement a value holds: `(EXECUTE IMMEDIATE …)`, a
            // subquery, a call.
            StatementEffect::Holds(held) => {
                let values: Vec<&ast::AstExpr> = match held {
                    Held::Value(value) => value.into_iter().collect(),
                    Held::Declared(variables) => variables
                        .iter()
                        .filter_map(|variable| variable.default_expr.as_deref())
                        .collect(),
                    Held::Values(values) => values.iter().collect(),
                };
                for value in values {
                    for inner in ir::dynamic_sql::collect_inner_stmts_from_expr(value) {
                        self.note_effect(inner, sql, placeholders, at, session);
                    }
                }
            }
        }
    }

    /// Record the names the run gives in the session beside the script:
    /// each statement of a text read, through its own effect
    /// ([`Self::note_effect`]).
    fn note_session_sql(&mut self, texts: &'a [SessionReading<'_>]) {
        let session = self.fold.session_context_at(0);
        for text in texts {
            let outer = std::mem::replace(&mut self.runs, RunTexts::Read(&text.bodies));
            self.note_text_names(&text.script, text.text, 0, &session);
            self.runs = outer;
        }
    }

    /// `stmt`, a statement of `sql` starting at `at`, lowered as the query
    /// evaluator lowers it, under `session`.
    fn lower_in(
        &self,
        stmt: &ast::AstStmt,
        sql: &str,
        at: u32,
        session: &ir::SessionContext,
    ) -> Option<LoweredQuery> {
        let relations = self.relations.at(at);
        let declared = self.fold.declared_at(at);
        let around = ir::lower::AroundStatement {
            declared: &declared,
            meaning: self.meaning,
            relations,
            holes: self.holes_in(sql),
        };
        ir::lower::lower_query_with_declared_names(
            stmt,
            sql,
            ir::StrictMode::Permissive,
            self.functions.at(at),
            session,
            self.catalog,
            self.models,
            around,
        )
        .ok()
    }

    /// The DDL plan of `stmt`, a statement of `sql` starting at `at`.
    fn ddl_plan_in(
        &self,
        stmt: &ast::AstStmt,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) -> Option<ir::ddl_plan::DdlPlan> {
        let _values = self.fold.enter_statement(at);
        ir::lower_ddl_stmt(stmt, &self.ddl_inputs_in(sql, placeholders, at, session))
    }

    /// Record the names the relation `stmt` makes ([`Made`]) gives: a table
    /// the names of the table it clones; a view each column's names for the
    /// table columns its query shows; a synonym or a stream the names of the
    /// relation it stands for.
    fn note_made(
        &mut self,
        stmt: &ast::AstStmt,
        made: Made<'_>,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) {
        let target = self
            .ddl_plan_in(stmt, sql, placeholders, at, session)
            .and_then(|plan| plan.target.as_ref().map(ddl_target_table));
        let Some(target) = target else {
            return;
        };
        let place = self.stated_place(&target, at);
        match made {
            Made::Table(made) => {
                if let Some(source) = clone_source(made, sql) {
                    let source = self.stated_place(&source, at);
                    self.relations
                        .column_names_mut()
                        .same_table(&place, &source);
                }
            }
            Made::View => self.note_view(stmt, sql, &target, at, session),
            Made::Stream(stream) => self.same_as(&place, streamed_table(stream, sql), at),
        }
    }

    /// Record that `place` and the relation `referent` names are one
    /// table.
    fn same_as(
        &mut self,
        place: &catalog::Resolution,
        referent: Option<crate::context::node_metadata::TableRef>,
        at: u32,
    ) {
        if let Some(referent) = referent {
            let referent = self.stated_place(&referent, at);
            self.relations
                .column_names_mut()
                .same_table(place, &referent);
        }
    }

    /// Record the names `stmt`, a change of a relation's schema, gives: the
    /// renames and swaps it makes.
    fn note_changed(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) {
        let Some(plan) = self.ddl_plan_in(stmt, sql, placeholders, at, session) else {
            return;
        };
        // A schema or a database renamed or swapped gives no table a name.
        if ir::lower_ddl::changes_a_namespace(&plan) {
            return;
        }
        let Some(target) = plan.target.as_ref().map(ddl_target_table) else {
            return;
        };
        let place = self.stated_place(&target, at);
        for mutation in &plan.schema_mutations {
            match mutation {
                ir::ddl_plan::DdlSchemaMutation::RenameColumn { from, to } => self
                    .relations
                    .column_names_mut()
                    .same_column(&place, from, &place, to),
                ir::ddl_plan::DdlSchemaMutation::RenameTo { new_target, source } => {
                    let from = match source {
                        Some(source) => self.stated_place(&ddl_target_table(source), at),
                        None => place.clone(),
                    };
                    let to = self.stated_place(&ddl_target_table(new_target), at);
                    self.relations.column_names_mut().same_table(&from, &to);
                }
                ir::ddl_plan::DdlSchemaMutation::SwapWith { other } => {
                    let other = self.stated_place(&ddl_target_table(other), at);
                    self.relations.column_names_mut().same_table(&place, &other);
                }
                ir::ddl_plan::DdlSchemaMutation::NamesUnread
                | ir::ddl_plan::DdlSchemaMutation::AddColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::DropColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::PlaceColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::UnsetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnType { .. }
                | ir::ddl_plan::DdlSchemaMutation::ColumnsUnread => {}
            }
        }
    }

    /// Record the rename each call `stmt`, a statement of `sql` starting at
    /// `at`, makes of the dialect's rename routine
    /// ([`dialect::Dialect::rename_routine`]): a column's, where the kind
    /// it gives is a column's, else a table's, its new name in the same
    /// schema.
    fn note_rename_calls(&mut self, stmt: &ast::AstStmt, sql: &str, at: u32) {
        let Some(rename) = self.dialect.rename_routine() else {
            return;
        };
        for call in ir::dynamic_sql::routine_calls(stmt, sql, self.fold.synonyms(), self.dialect) {
            let Some(name) = ir::utils::slice_span(sql, call.name) else {
                continue;
            };
            let parts = ir::lower::routine_name(name);
            let parts: Vec<&str> = parts.iter().map(IdentKey::as_str).collect();
            let renames = self
                .dialect
                .system_routine(&parts)
                .is_some_and(|routine| routine.name == rename.name);
            if !renames {
                continue;
            }
            // Each argument by the parameter it is written to: by name,
            // else by its place.
            let parameters = [rename.object, rename.new_name, rename.kind];
            let mut given: [Option<String>; 3] = [None, None, None];
            for (place, (named, value)) in call.arguments.iter().enumerate() {
                let parameter = match named {
                    Some(named) => ir::utils::slice_span(sql, *named).and_then(|named| {
                        let named = named.trim_start_matches('@');
                        parameters
                            .iter()
                            .position(|parameter| parameter.eq_ignore_ascii_case(named))
                    }),
                    None => (place < parameters.len()).then_some(place),
                };
                let text = value
                    .and_then(|value| ir::utils::slice_span(sql, value.span()))
                    .and_then(|raw| {
                        ir::span_extract::decode_string_literal_text_with_map_in(raw, self.dialect)
                    })
                    .map(|(text, _)| text);
                if let (Some(parameter), Some(text)) = (parameter, text) {
                    given[parameter] = Some(text);
                }
            }
            let [Some(object), Some(new_name), kind] = given else {
                continue;
            };
            let column = kind
                .as_deref()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(rename.column_kind));
            if column {
                let mut parts = ir::lower_ddl::split_qualified(object.trim());
                let Some(column_name) = parts.pop() else {
                    continue;
                };
                let Some(table) = written_table_name(&parts.join(".")) else {
                    continue;
                };
                let table = self.stated_place(&table, at);
                self.relations.column_names_mut().same_column(
                    &table,
                    &column_name,
                    &table,
                    new_name.trim(),
                );
            } else {
                let Some(table) = written_table_name(&object) else {
                    continue;
                };
                let renamed = crate::context::node_metadata::TableRef {
                    name: new_name.trim().to_string(),
                    ..table.clone()
                };
                let (table, renamed) = (
                    self.stated_place(&table, at),
                    self.stated_place(&renamed, at),
                );
                self.relations
                    .column_names_mut()
                    .same_table(&table, &renamed);
            }
        }
    }

    /// Record the names the columns of `view`, a view, a materialized view
    /// or a dynamic table `stmt` makes, a statement of `sql` starting at
    /// `at` under `session`, are for the table columns its query shows
    /// ([`Self::note_view_names`]).
    fn note_view(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        view: &crate::context::node_metadata::TableRef,
        at: u32,
        session: &ir::SessionContext,
    ) {
        let sources = std::cell::RefCell::new(None);
        let scanned = std::cell::RefCell::new((Vec::new(), false));
        let declared = {
            let query_columns = |query: &ast::AstStmt| {
                let (columns, _, kept) = self.query_columns(stmt, query, sql, session, at, None);
                if let Some((
                    ir::RelPlan::CreateAsQuery {
                        body: Some(body), ..
                    },
                    _,
                    bindings,
                    ..,
                )) = &kept
                {
                    *sources.borrow_mut() = facts::secrets::column_sources(body, bindings);
                    *scanned.borrow_mut() = facts::secrets::tables_scanned(body);
                }
                columns
            };
            let like_columns =
                |source: &ast::AstObjectRef| self.like_columns(source, sql, session, at);
            declared_columns(
                stmt,
                sql,
                self.meaning,
                session,
                &query_columns,
                &like_columns,
            )
        };
        let (mut sources, (mut scanned, mut renames)) =
            (sources.into_inner(), scanned.into_inner());
        // A query the statement's columns are not read from is lowered
        // with the statement.
        if scanned.is_empty() {
            if let Some((
                ir::RelPlan::CreateAsQuery {
                    body: Some(body), ..
                },
                _,
                bindings,
                ..,
            )) = self.lower_in(stmt, sql, at, session)
            {
                sources = facts::secrets::column_sources(&body, &bindings);
                (scanned, renames) = facts::secrets::tables_scanned(&body);
            }
        }
        if scanned.is_empty() && sources.is_none() {
            return;
        }
        self.note_view_names(view, declared.as_ref(), sources, (&scanned, renames), at);
    }

    /// Record that each column of the view `view`, which the statement
    /// starting at `at` makes, is a name for the table columns its query
    /// shows (`sources`, by position, of the columns `declared` names),
    /// where its columns and their sources are known; else that it names
    /// each table its query reads (`read`), whose columns it shows under
    /// their names, where the query gives no value a name of its own (an
    /// `UNPIVOT`'s value columns).
    fn note_view_names(
        &mut self,
        view: &crate::context::node_metadata::TableRef,
        declared: Option<&DeclaredColumns>,
        sources: Option<Vec<Vec<(crate::context::node_metadata::TableRef, String)>>>,
        (read, renames): (&[crate::context::node_metadata::TableRef], bool),
        at: u32,
    ) {
        let place = self.stated_place(view, at);
        let named = declared
            .zip(sources)
            .filter(|(declared, sources)| declared.columns.len() == sources.len());
        match named {
            Some((declared, sources)) => {
                for (column, sources) in declared.columns.iter().zip(sources) {
                    for (table, name) in sources {
                        let table = self.stated_place(&table, at);
                        self.relations.column_names_mut().same_column(
                            &place,
                            &column.column.name.name,
                            &table,
                            &name,
                        );
                    }
                }
            }
            // A query that gives a value a name of its own (an `UNPIVOT`'s
            // value columns) names no table's columns under theirs.
            None if renames => {}
            None => {
                for table in read {
                    let table = self.stated_place(table, at);
                    self.relations.column_names_mut().same_table(&place, &table);
                }
            }
        }
    }

    /// Record the names the SQL text `stmt`, a statement of `sql` starting
    /// at `at` under `session`, runs gives: the statement a PostgreSQL
    /// `PREPARE … AS` prepares, through its own effect
    /// ([`Self::note_effect`]); a text written whole as one literal as
    /// [`Self::runs`] says it is read.
    fn note_run_names(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        session: &ir::SessionContext,
        at: u32,
    ) {
        if let ast::AstStmt::PgPrepare(prepare) = stmt {
            if prepare.from_expr.is_none() {
                self.note_effect(&prepare.body, sql, &[], at, session);
                return;
            }
        }
        let synonyms = self.fold.synonyms();
        if ir::dynamic_sql::sql_run(stmt, sql, synonyms)
            .and_then(|run| run.expr())
            .is_none()
        {
            return;
        }
        let pieces = ir::dynamic_sql::executed_pieces(stmt, sql, synonyms, self.dialect);
        let [ir::dynamic_sql::TextPiece::Literal(literal)] = pieces.as_slice() else {
            return;
        };
        let literal = *literal;
        match self.runs {
            RunTexts::Read(bodies) => self.decide_run(bodies, literal, at, session),
            RunTexts::Recorded(bodies) => {
                if let Some(names) = bodies.run_names(literal) {
                    self.relations.column_names_mut().merge(&names);
                }
            }
        }
    }

    /// Decide the names the text of the literal at `literal` gives, run by
    /// a statement starting at `at` under `session`, from the parse
    /// `bodies`, the reading it was met in, holds: what the text names
    /// itself, and, the reading of the text it runs in turn standing for
    /// `bodies` meanwhile, what that text names where the text runs it.
    /// Recorded beside the names before, and in `bodies` for the analysis of
    /// the text ([`RunTexts::Recorded`]). Text the reading did not parse
    /// (past the depth or the budget) gives none.
    fn decide_run(
        &mut self,
        bodies: &'a DynamicBodies,
        literal: lexer::token::Span,
        at: u32,
        session: &ir::SessionContext,
    ) {
        let Some((body, script)) = bodies.held(literal) else {
            return;
        };
        let outer = std::mem::replace(&mut self.runs, RunTexts::Read(&body.bodies));
        let names = self.recording(|reading| {
            reading.note_text_names(script, &body.text, at, session);
        });
        self.runs = outer;
        bodies.note_run_names(literal, &names);
    }

    /// Record the names `script`, the parse of SQL text `text` a statement
    /// starting at `at` under `session` runs, gives: each of its statements
    /// through its own effect ([`Self::note_effect`]). The one place a run
    /// text's names are decided, from whichever parse of it is made first.
    fn note_text_names(
        &mut self,
        script: &ast::AstScript,
        text: &str,
        at: u32,
        session: &ir::SessionContext,
    ) {
        for inner in flat_stmts_for_rules(script) {
            self.note_effect(inner, text, &[], at, session);
        }
    }

    /// What `note` records as named, recorded beside what was before.
    fn recording(&mut self, note: impl FnOnce(&mut Self)) -> facts::secrets::ColumnNames {
        let before = std::mem::take(self.relations.column_names_mut());
        note(self);
        let noted = std::mem::replace(self.relations.column_names_mut(), before);
        self.relations.column_names_mut().merge(&noted);
        noted
    }

    /// `stmt`, the statement starting at `at`, lowered as the query
    /// evaluator lowers it, under `session`, over the relations the
    /// statements before it made.
    fn lower_relational(
        &self,
        stmt: &ast::AstStmt,
        session: &ir::SessionContext,
        at: u32,
    ) -> Option<LoweredQuery> {
        let relations = self.relations.at(at);
        let declared = self.fold.declared_at(at);
        let around = ir::lower::AroundStatement {
            declared: &declared,
            meaning: self.meaning,
            relations,
            holes: self.holes,
        };
        ir::lower::lower_query_with_declared_names(
            stmt,
            self.sql,
            ir::StrictMode::Permissive,
            self.functions.at(at),
            session,
            self.catalog,
            self.models,
            around,
        )
        .ok()
    }

    /// The columns `query` gives the relation `stmt`, the statement
    /// starting at `at` of the script `sql`, makes from it
    /// ([`query_output_columns`]), with `stmt` lowered as the query
    /// evaluator lowers it, under `session`, over the relations as they
    /// stand at `at`, where `lowered` does not already hold it; and the
    /// tables its query reads, and the statement as lowered. With
    /// reasoning, each column carries the tags its value carries; with
    /// recognition alone, the tags of the column it copies.
    #[allow(clippy::type_complexity)] // the columns, the tables read, and the lowering kept
    fn query_columns(
        &self,
        stmt: &ast::AstStmt,
        query: &ast::AstStmt,
        sql: &str,
        session: &ir::SessionContext,
        at: u32,
        lowered: Option<LoweredQuery>,
    ) -> (
        Option<QueryColumns>,
        Vec<crate::context::node_metadata::TableRef>,
        Option<LoweredQuery>,
    ) {
        let relations = self.relations.at(at);
        let functions = self.functions.at(at);
        let lowered = lowered.or_else(|| {
            let declared = self.fold.declared_at(at);
            let around = ir::lower::AroundStatement {
                declared: &declared,
                meaning: self.meaning,
                relations,
                holes: self.holes_in(sql),
            };
            ir::lower::lower_query_with_declared_names(
                stmt,
                sql,
                ir::StrictMode::Permissive,
                functions,
                session,
                self.catalog,
                self.models,
                around,
            )
            .ok()
        });
        let source = |table: &crate::context::node_metadata::TableRef| {
            relations.catalogued_table(self.catalog, table, session)
        };
        let columns = match &lowered {
            Some((plan, known, bindings, ..)) => {
                let body = if let ir::RelPlan::CreateAsQuery {
                    body: Some(body), ..
                } = plan
                {
                    Some(body.as_ref())
                } else {
                    None
                };
                let reasoned = self.reasoning.provides_analysis().then(|| {
                    self.reasoning.for_query(facts::reasoning::QueryInputs {
                        plan,
                        bindings,
                        catalog: Some(known),
                        function_catalog: functions,
                        source: sql,
                    })
                });
                let lowered = body.map(|body| LoweredBody {
                    body,
                    known,
                    bindings,
                    reasoning: reasoned.as_deref(),
                });
                query_output_columns(query, sql, lowered, &source)
            }
            None => query_output_columns(query, sql, None, &source),
        };
        let read = lowered
            .as_ref()
            .map(|lowered| lowered.1.tables_read().cloned().collect())
            .unwrap_or_default();
        (columns, read, lowered)
    }

    /// The columns of the table `source` names, which the relation the
    /// statement starting at `at` of the script `sql` makes `LIKE` it
    /// copies: names, types, NULL-ability and tags, nothing of any value;
    /// and whether they are every column it has.
    fn like_columns(
        &self,
        source: &ast::AstObjectRef,
        sql: &str,
        session: &ir::SessionContext,
        at: u32,
    ) -> Option<LikeColumns> {
        let source = ddl_target_table(&ir::lower_ddl::target_from_name(source, sql)?);
        let relations = self.relations.at(at);
        let table = relations.catalogued_table(self.catalog, &source, session)?;
        let every = relations.lists_every_column(table)
            && self
                .catalog
                .is_none_or(|catalog| catalog.listed_columns(table).is_some());
        (!table.columns.is_empty()).then(|| LikeColumns {
            columns: table.columns.clone(),
            every,
            in_order: table.columns_in_order,
        })
    }

    /// What the statement `lowered` holds, the statement at `span`, writes
    /// into each relation it writes rows into, the relation named as
    /// written: rows an `INSERT` adds, or puts in place of every row where it
    /// overwrites, by column where reasoning knows their values and the
    /// relation is one the script holds; the columns an `UPDATE` or a
    /// `MERGE` changes, a `MERGE` that inserts adding rows not known; rows
    /// not known a multi-table `INSERT` adds to each of its targets; `None`
    /// for a relation it only removes rows from. The events each write
    /// raises, the columns its update assigns and whether it writes the
    /// table alone are the statement's writes as the fold read them
    /// ([`ScriptContextFold::writes_at`]), in the order its plan makes them.
    fn written_rows(
        &self,
        lowered: &LoweredQuery,
        span: lexer::token::Span,
        session: &ir::SessionContext,
    ) -> Vec<StatementWrite> {
        let (plan, known, bindings, ..) = lowered;
        let mut writes = Vec::new();
        plan_writes(plan, &mut writes);
        if writes.is_empty() {
            return Vec::new();
        }
        let at = span.start;
        let relations = self.relations.at(at);
        let functions = self.functions.at(at);
        // A column a write names is named as written.
        let name = |column: &ir::ColumnId| {
            bindings.get(*column).map(|binding| {
                IdentKey::new_as(&binding.display_name, ir::normalize::NameKind::Column)
            })
        };
        // Reasoning reads the rows only once, for a relation the script holds.
        let reasoning = std::cell::OnceCell::new();
        writes
            .into_iter()
            .zip(self.fold.writes_at(span))
            .map(|(write, seen)| {
                let target = write.target().clone();
                let rows = match write {
                    PlanWrite::Insert {
                        target,
                        target_columns,
                        source,
                        overwrite,
                        on_conflict,
                        kind: _,
                    } => {
                        let held = relations.holds(self.catalog, target, session);
                        Some(match source {
                            ir::InsertSource::Query(body) | ir::InsertSource::Values(body)
                                if held && !target_columns.is_empty() && on_conflict.is_none() =>
                            {
                                let reasoning: &dyn facts::reasoning::QueryReasoning = &**reasoning
                                    .get_or_init(|| {
                                        self.reasoning.for_query(facts::reasoning::QueryInputs {
                                            plan,
                                            bindings,
                                            catalog: Some(known),
                                            function_catalog: functions,
                                            source: self.sql,
                                        })
                                    });
                                let outputs = body.positional_columns();
                                let columns = target_columns
                                    .iter()
                                    .zip(&outputs.known)
                                    .filter_map(|(column, output)| {
                                        Some((name(column)?, made_value(reasoning, body, *output)))
                                    })
                                    .collect();
                                catalog::WrittenRows::Known {
                                    columns,
                                    replaces: overwrite,
                                }
                            }
                            ir::InsertSource::Query(_)
                            | ir::InsertSource::Values(_)
                            | ir::InsertSource::DefaultValues
                            | ir::InsertSource::FromClient => catalog::WrittenRows::Unknown,
                        })
                    }
                    PlanWrite::Update { assignments, .. } => {
                        let columns = assignments
                            .iter()
                            .flat_map(|assignment| &assignment.columns)
                            .filter_map(name)
                            .collect();
                        Some(catalog::WrittenRows::Assigned(columns))
                    }
                    PlanWrite::Merge { branches, .. } => Some(merge_written(branches, &name)),
                    PlanWrite::Rows { .. } => Some(catalog::WrittenRows::Unknown),
                    PlanWrite::Removes { .. } => None,
                };
                StatementWrite {
                    target,
                    rows,
                    events: seen.events,
                    updated: seen.updated.clone(),
                    only: seen.only,
                }
            })
            .collect()
    }

    /// Record what an `EXEC sp_rename` renames ([`ProcedureRename`]); a
    /// table it may rename in a way not read has columns not read.
    fn record_procedure_rename(
        &mut self,
        rename: ProcedureRename,
        site: catalog::RelationSite<'_>,
    ) {
        use catalog::RelationEdit;
        use ir::ddl_plan::DdlSchemaMutation;
        let unread = [DdlSchemaMutation::ColumnsUnread];
        match rename {
            ProcedureRename::Table { from, to } => {
                let to = ddl_target_table(&to);
                let edit = RelationEdit::RenameTo {
                    to: &to,
                    mutations: &[],
                };
                self.edit(&ddl_target_table(&from), edit, site);
            }
            ProcedureRename::Column { table, from, to } => {
                let renamed = [DdlSchemaMutation::RenameColumn { from, to }];
                let edit = RelationEdit::Alter {
                    mutations: &renamed,
                    dropped: &[],
                    added: &[],
                    column_names: false,
                    location: None,
                };
                self.edit(&ddl_target_table(&table), edit, site);
            }
            ProcedureRename::Unread { tables, .. } => {
                for table in tables {
                    let edit = RelationEdit::Alter {
                        mutations: &unread,
                        dropped: &[],
                        added: &[],
                        column_names: false,
                        location: None,
                    };
                    self.edit(&ddl_target_table(&table), edit, site);
                }
            }
        }
    }
}

/// What `plan`, a statement that drops, replaces, renames or swaps a
/// schema or database ([`ir::lower_ddl::changes_a_namespace`]), does
/// to the relations it holds, each part it omits as `session` fills
/// it: `None` where its name is not read, or the drop is refused
/// (neither keyword where the dialect refuses: `Dialect::
/// drop_schema_drops_contents`; `RESTRICT` as `Dialect::drop_restricts`
/// says, `referenced` telling whether a foreign key the run holds
/// references a table in the namespace).
pub(crate) fn namespace_change(
    plan: &ir::ddl_plan::DdlPlan,
    session: &ir::SessionContext,
    dialect: &dyn dialect::Dialect,
    referenced: &dyn Fn(&catalog::NamespaceName) -> bool,
) -> Option<catalog::NamespaceChange> {
    // A database's or a catalog's name is its own; a schema's, and a
    // database's where the dialect's database is the schema (MySQL,
    // Databricks), is in the database its name or the session gives.
    let schema_level = match dialect.syntax_meaning().database_level {
        dialect::DatabaseLevel::Schema => plan.object_kind == facts::identity::ObjectKind::Database,
        dialect::DatabaseLevel::AboveSchema | dialect::DatabaseLevel::NotStated => false,
    };
    let database = plan.object_kind != facts::identity::ObjectKind::Schema && !schema_level;
    let name = |target: &ir::ddl_plan::DdlTarget| match database {
        true => catalog::NamespaceName {
            database: Some(IdentKey::new_as(
                &target.name,
                crate::dialect::NameKind::Relation,
            )),
            schema: None,
        },
        false => catalog::NamespaceName {
            database: target
                .schema
                .as_deref()
                .or(session.db.as_deref())
                .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            schema: Some(IdentKey::new_as(
                &target.name,
                crate::dialect::NameKind::Relation,
            )),
        },
    };
    let target = name(plan.target.as_ref()?);
    match plan.action {
        // Written with neither `CASCADE` nor `RESTRICT`, as the dialect
        // drops a schema's, or a database's, contents.
        ir::ddl_plan::DdlAction::Drop => {
            let by_default = match database {
                true => dialect.drop_database_drops_contents(),
                false => dialect.drop_schema_drops_contents(),
            };
            let takes = match (plan.options.cascade, plan.options.restrict) {
                (true, true | false) => true,
                (false, false) => by_default,
                // A non-empty namespace is refused; an empty one holds
                // nothing to take.
                (false, true) => match dialect.drop_restricts() {
                    dialect::DropRestricts::NonEmpty => false,
                    dialect::DropRestricts::Referenced => !referenced(&target),
                },
            };
            takes.then_some(catalog::NamespaceChange::Dropped(target))
        }
        ir::ddl_plan::DdlAction::Create => Some(catalog::NamespaceChange::Dropped(target)),
        ir::ddl_plan::DdlAction::Alter | ir::ddl_plan::DdlAction::Rename => plan
            .schema_mutations
            .iter()
            .find_map(|mutation| match mutation {
                ir::ddl_plan::DdlSchemaMutation::RenameTo { new_target, .. } => {
                    Some(catalog::NamespaceChange::Moved {
                        from: target.clone(),
                        to: name(new_target),
                    })
                }
                ir::ddl_plan::DdlSchemaMutation::SwapWith { other } => Some(
                    catalog::NamespaceChange::Swapped(target.clone(), name(other)),
                ),
                ir::ddl_plan::DdlSchemaMutation::AddColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::DropColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::RenameColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::PlaceColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::UnsetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnType { .. }
                | ir::ddl_plan::DdlSchemaMutation::ColumnsUnread
                | ir::ddl_plan::DdlSchemaMutation::NamesUnread => None,
            }),
        ir::ddl_plan::DdlAction::BulkLoad
        | ir::ddl_plan::DdlAction::Export
        | ir::ddl_plan::DdlAction::Truncate
        | ir::ddl_plan::DdlAction::Comment
        | ir::ddl_plan::DdlAction::Refresh
        | ir::ddl_plan::DdlAction::Grant
        | ir::ddl_plan::DdlAction::Revoke
        | ir::ddl_plan::DdlAction::Execute
        | ir::ddl_plan::DdlAction::Configure
        | ir::ddl_plan::DdlAction::Inspect
        | ir::ddl_plan::DdlAction::Maintenance
        | ir::ddl_plan::DdlAction::Lock
        | ir::ddl_plan::DdlAction::ControlFlow
        | ir::ddl_plan::DdlAction::Transaction
        | ir::ddl_plan::DdlAction::Backup
        | ir::ddl_plan::DdlAction::Restore => None,
    }
}

/// Whether the query `plan` assigns its row to variables (`SELECT … INTO
/// @v`) instead of returning it.
fn assigns_variables(plan: &ir::RelPlan) -> bool {
    use ir::visitor::{walk_rel_plan, RelPlanVisitor};
    struct Assigning(bool);
    impl<'p> RelPlanVisitor<'p> for Assigning {
        fn visit_rel_plan(&mut self, plan: &'p ir::RelPlan) {
            if let ir::RelPlan::Project {
                tail: Some(tail), ..
            } = plan
            {
                self.0 |= !tail.into_variables.is_empty();
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut assigning = Assigning(false);
    assigning.visit_rel_plan(plan);
    assigning.0
}
