// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The facts of every statement of a script, read by every family
//! ([`evaluate_script_families`]), and the objects and relations those facts
//! name, placed and located.

mod calls;
pub(crate) mod ddl_facts;
#[doc(hidden)]
pub mod ddl_family;
pub(crate) mod evaluate;
#[doc(hidden)]
pub mod query;

use crate::facts::reasoning::ScriptFold;
use crate::families::ddl_facts::{ddl_statement_facts, DdlReading};
use crate::families::evaluate::{evaluate_raised, StatementFactsSink};
use crate::families::query::{query_facts, QueryReading, ReadsLastStatement};
use crate::flatten::{ctes_around, flatten_statement_tree, with_ctes_around};
use crate::relations::ReadRelations;
use crate::secrets::{secrets_held_at, statements_literal_masked};
use crate::{analyzer, ast, catalog, dialect, facts, ir, lexer, rules, template};

/// A script as analysis has read it before its statements' facts are
/// derived.
pub(crate) struct ScriptRead<'a> {
    pub(crate) script: &'a ast::AstScript,
    pub(crate) render: &'a template::RenderArtifacts,
    /// Its fold, under the session the run starts in.
    pub(crate) fold: &'a dyn ScriptFold,
    /// The dialect it was parsed in.
    pub(crate) dialect: &'a dyn dialect::Dialect,
    pub(crate) functions: &'a ir::ScriptFunctions,
    /// The relations its statements make.
    pub(crate) relations: &'a ReadRelations,
    pub(crate) catalog: Option<&'a crate::catalog::CatalogIndex>,
    pub(crate) model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
    /// Its last statement and what reads it as the query evaluator lowers
    /// it.
    pub(crate) last: Option<&'a dyn ReadsLastStatement>,
}

/// Derive the facts of every statement of `read.script` with every family,
/// hand each statement's record to `sink` and evaluate `corpus` on it: the
/// findings, each with the statement it was raised on
/// ([`evaluate_statements`]). `trace` collects the rule
/// explanations; `secrets` takes each secret a statement's walk finds, and
/// `references` each variable it finds written where a secret's value goes.
#[allow(clippy::too_many_arguments)] // the reading, and what it hands each statement's walk
pub(crate) fn evaluate_script_families(
    read: ScriptRead<'_>,
    corpus: &[rules::Rule],
    reasoning: &dyn facts::reasoning::Reasoning,
    script_reasoning: &mut dyn facts::reasoning::ScriptReasoning,
    sink: &mut StatementFactsSink<'_>,
    trace: Option<&mut evaluate::RuleTrace>,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    references: &mut Vec<lexega_syntax::secrets::SecretPlace>,
) -> Vec<(lexer::token::Span, rules::Finding)> {
    let ScriptRead {
        script,
        render,
        fold,
        dialect,
        functions,
        relations,
        catalog,
        model_catalog,
        last,
    } = read;
    let src = render.sql.as_str();
    let query = QueryReading {
        sql: src,
        placeholders: &render.placeholder_spans,
        holes: render.holes(),
        fold,
        functions,
        meaning: dialect.syntax_meaning(),
        catalog,
        relations,
        model_catalog,
        reasoning,
        output_columns: sink.compares(),
        last,
    };
    let ddl = DdlReading::new(
        script,
        src,
        &render.placeholder_spans,
        fold,
        functions,
        reasoning,
        &query,
        script_reasoning,
    );
    let mut tree = Vec::new();
    for stmt in &script.stmts {
        flatten_statement_tree(stmt, None, &mut tree);
    }
    let around = ctes_around(&tree);
    let flat: Vec<&ast::AstStmt> = tree.iter().map(|&(stmt, _)| stmt).collect();
    evaluate_raised(
        &flat,
        fold,
        secrets,
        corpus,
        Some(sink),
        trace,
        |position, stmt, mut sink, readings| {
            ddl_statement_facts(
                stmt,
                &ddl,
                &*script_reasoning,
                sink.as_deref_mut(),
                &mut readings.families,
                None,
            );
            let inside = script_reasoning.runs_in_another_language(stmt);
            readings.inside.extend(inside.iter().map(|call| {
                facts::extract::derive_facts_dynamic_sql_stmt(
                    facts::StatementKind::ExecuteImmediate,
                    call.source_span,
                    facts::extract::project_dynamic_sql_call(call),
                )
            }));
            name_listed_objects(stmt, src, &mut readings.families);
            let relations = query.relations.at(stmt.span().start, fold.reading());
            place_ddl_targets(
                src,
                fold,
                stmt.span().start,
                relations,
                dialect.syntax_meaning(),
                &mut readings.families,
            );
            locate_relations(fold, stmt.span().start, relations, &mut readings.families);
            // A write a CTE holds reads the CTEs around it.
            let in_scope = around
                .get(position)
                .and_then(Option::as_ref)
                .and_then(|around| with_ctes_around(stmt, around));
            if in_scope.is_some() {
                // What reading the relations lowered is the write alone.
                drop(query.relations.take_lowered(stmt.span()));
            }
            let mut found = facts::secrets::Found::default();
            readings.query = query_facts(
                position,
                in_scope.as_ref().unwrap_or(stmt),
                &query,
                &mut *script_reasoning,
                sink,
                Some((dialect, &mut found)),
                nested_in(&readings.families),
            );
            locate_relations(
                fold,
                stmt.span().start,
                relations,
                readings.query.as_mut_slice(),
            );
            // A variable written where a secret's value goes holds it.
            readings.secrets = found.secrets;
            for reference in found.references {
                readings
                    .secrets
                    .extend(secrets_held_at(fold, src, dialect, reference));
                references.push(reference);
            }
            // A string stored where the run runs it is SQL text: its
            // statements' secrets.
            for stored in found.run_texts {
                readings.secrets.extend(
                    statements_literal_masked(stored, src, dialect, &render.withheld)
                        .unwrap_or_default(),
                );
            }
        },
    )
}

/// How many nested queries `found`, readings of one statement, hold.
fn nested_in(found: &[facts::StatementFacts]) -> usize {
    found.iter().map(|facts| facts.nested_queries.len()).sum()
}

/// Each object `stmt` names in a list (`DROP TABLE a, b`, `DROP TRIGGER a, b`, `TRUNCATE a, b`,
/// `LOCK TABLE a, b`, `DROP PUBLICATION a, b`, MySQL `OPTIMIZE TABLE a, b`, the tables a MySQL
/// `RENAME TABLE a TO x, b TO y` renames), as its facts name an object;
/// empty where it names one or none.
fn listed_objects(stmt: &ast::AstStmt, sql: &str) -> Vec<facts::TableRef> {
    let names =
        |names: &mut dyn Iterator<Item = &ast::AstObjectRef>| -> Vec<ir::ddl_plan::DdlTarget> {
            names
                .filter_map(|name| ir::lower_ddl::target_from_name(name, sql))
                .collect()
        };
    let targets: Vec<ir::ddl_plan::DdlTarget> = if let ast::AstStmt::Drop(s) = stmt {
        names(&mut s.targets.iter().map(|target| &target.name))
    } else if let ast::AstStmt::DropTrigger(s) = stmt {
        s.trigger_names
            .iter()
            .filter_map(|name| ir::lower_ddl::target_from(*name, sql))
            .collect()
    } else if let ast::AstStmt::Truncate(s) = stmt {
        names(&mut s.tables.iter().map(|table| &table.name))
    } else if let ast::AstStmt::PgLockTable(s) = stmt {
        names(&mut s.tables.iter())
    } else if let ast::AstStmt::PgPublication(s) | ast::AstStmt::PgSubscription(s) = stmt {
        names(&mut s.names.iter())
    } else if let ast::AstStmt::MysqlRenameTable(s) = stmt {
        s.pairs
            .iter()
            .filter_map(|pair| ir::lower_ddl::target_from(pair.from_name_span, sql))
            .collect()
    } else if let ast::AstStmt::MysqlAdmin(admin) = stmt {
        match &admin.kind {
            ast::AstMysqlAdminKind::TableMaintenance { tables, .. } => tables
                .iter()
                .filter_map(|table| ir::lower_ddl::target_from(*table, sql))
                .collect(),
            ast::AstMysqlAdminKind::Flush { .. }
            | ast::AstMysqlAdminKind::Kill { .. }
            | ast::AstMysqlAdminKind::AlterInstance
            | ast::AstMysqlAdminKind::Xa
            | ast::AstMysqlAdminKind::RenameUser { .. } => Vec::new(),
        }
    } else {
        Vec::new()
    };
    if targets.len() < 2 {
        return Vec::new();
    }
    targets
        .iter()
        .map(facts::extract::ddl_target_name)
        .collect()
}

/// Name each object `stmt` names in a list in the DDL facts of `records`:
/// `target` the first, `targets` every one, each of the kind the record
/// gives its target.
fn name_listed_objects(stmt: &ast::AstStmt, sql: &str, records: &mut [facts::StatementFacts]) {
    let objects = listed_objects(stmt, sql);
    if objects.is_empty() {
        return;
    }
    for ddl in records.iter_mut().filter_map(|record| record.ddl.as_mut()) {
        let kind = ddl
            .target
            .as_ref()
            .map_or(ddl.object_kind, |target| target.kind);
        ddl.targets = objects
            .iter()
            .map(|name| facts::ObjectRef::new(kind, name.clone()))
            .collect();
        ddl.target = ddl.targets.first().cloned();
    }
}

/// Record in `records`, the facts of the statement at `position`, which
/// `relations` are in force at, the path of each table it writes, changes or
/// reads whose files an earlier statement put at one
/// ([`catalog::RelationsAt::location`]), under the session `fold` gives
/// there: written where the statement writes or changes the table, read
/// where it reads it.
fn locate_relations(
    fold: &dyn ScriptFold,
    position: u32,
    relations: catalog::RelationsAt<'_>,
    records: &mut [facts::StatementFacts],
) {
    use facts::LocationAccess;
    let session = fold.session_context_at(position);
    let _values = fold.enter_statement(position);
    let session = &session;
    for record in records.iter_mut() {
        let changed = record
            .ddl
            .iter()
            .filter(|ddl| ddl.action.changes_its_target())
            .flat_map(|ddl| {
                ddl.target
                    .iter()
                    .chain(&ddl.targets)
                    .chain(&ddl.also_changes)
            })
            .filter(|object| ir::lower_dispatch::names_a_relation(object.kind))
            .map(|object| (&object.name, LocationAccess::Written));
        let written = record
            .query
            .iter()
            .flat_map(|query| &query.writes_table)
            .map(|write| (&write.table, LocationAccess::Written));
        let read = record
            .query
            .iter()
            .flat_map(|query| &query.reads_table)
            .map(|read| (&read.table, LocationAccess::Read));
        let found: Vec<facts::NamedLocation> = changed
            .chain(written)
            .chain(read)
            .filter_map(|(table, access)| {
                let location =
                    relations.location(&analyzer::facts_tableref_to_metadata(table), session)?;
                // One a text run before left is written in no span of this
                // one, its secrets masked already.
                let text = match location.at {
                    Some(at) => facts::identity::WrittenText::at(location.text.clone(), at),
                    None => facts::identity::WrittenText::plain(location.text.clone()),
                };
                Some(facts::NamedLocation { text, access })
            })
            .collect();
        for location in found {
            if !record.locations.contains(&location) {
                record.locations.push(location);
            }
        }
    }
}

/// The table the trigger a statement makes, changes or drops is on, where
/// the statement names it.
fn trigger_table(ddl: &mut facts::DdlFacts) -> Option<&mut facts::TableRef> {
    use facts::ddl::TriggerOnFacts;
    if let Some(create) = ddl.create_trigger.as_mut() {
        return create.table.as_mut();
    }
    if let Some(alter) = ddl.trigger.as_mut() {
        return alter.table.as_mut();
    }
    match &mut ddl.drop_trigger.as_mut()?.on {
        TriggerOnFacts::Table { table } => Some(table),
        TriggerOnFacts::Database | TriggerOnFacts::Server => None,
    }
}

/// Whether the trigger a statement names is the database's or the server's: it
/// is in no schema.
fn trigger_of_no_table(ddl: &facts::DdlFacts) -> bool {
    use facts::ddl::TriggerOnFacts;
    let made = ddl.create_trigger.as_ref();
    let altered = ddl.trigger.as_ref();
    let state = ddl.trigger_state.as_ref();
    let dropped = ddl.drop_trigger.as_ref();
    made.is_some_and(|create| create.scope.is_some())
        || altered.is_some_and(|alter| alter.table.is_none())
        || state.is_some_and(|state| state.scope.is_some())
        || dropped.is_some_and(|drop| match drop.on {
            TriggerOnFacts::Table { .. } => false,
            TriggerOnFacts::Database | TriggerOnFacts::Server => true,
        })
}

/// Name each relation, function and procedure the DDL facts of `records`,
/// those of the statement starting at `position`, act on (`target`,
/// `targets`, `also_changes`; [`ir::lower_dispatch::placed_in_session`]) as the relational
/// lowering names the relations a statement reads and writes
/// ([`facts::TableRef::placed_in`]): in the namespace `fold` has in force
/// there, or as computed when it runs where the values known there name
/// nothing. Objects of other kinds keep the name as written. A flow's
/// target and source, and the relations a table statement copies
/// (`LIKE`, `CLONE`), appends from, renames or keeps history in, are named so, and
/// the table a trigger is on; the trigger is in that table's schema. A
/// temporary relation the statement makes, or one `relations` hold that a
/// name alone names, is in the session's own schema of them, where `meaning`
/// has one.
fn place_ddl_targets(
    sql: &str,
    fold: &dyn ScriptFold,
    position: u32,
    relations: catalog::RelationsAt<'_>,
    meaning: dialect::SyntaxMeaning,
    records: &mut [facts::StatementFacts],
) {
    let session = fold.session_context_at(position);
    let _values = fold.enter_statement(position);
    let temporary_schema = meaning.temporary_tables.session_schema();
    let in_schema_of_temporaries = |table: &facts::TableRef, made: bool| {
        let schema = temporary_schema?;
        let names_one = || {
            table.schema.is_none()
                && relations.temporary(&analyzer::facts_tableref_to_metadata(table), &session)
        };
        (made || names_one()).then(|| table.placed_in_schema(schema).with_written_in(sql))
    };
    for ddl in records.iter_mut().filter_map(|record| record.ddl.as_mut()) {
        let of_no_table = trigger_of_no_table(ddl);
        let makes_temporary = ddl.action == facts::ddl::DdlAction::Create
            && (ddl.options.temporary || ddl.table.as_ref().is_some_and(|table| table.temporary));
        let on = trigger_table(ddl).map(|table| {
            *table = in_schema_of_temporaries(table, false)
                .unwrap_or_else(|| table.placed_in(sql, &session).with_written_in(sql));
            table.clone()
        });
        // What a statement turns triggers on or off for is a table or a view.
        let holds_triggers = ddl.trigger_state.is_some();
        for object in ddl.target.iter_mut().chain(ddl.targets.iter_mut()) {
            if object.kind == facts::ObjectKind::Trigger {
                if of_no_table {
                    continue;
                }
                let named = match &on {
                    Some(table) => object.name.placed_beside(table),
                    None => object.name.clone(),
                };
                object.name = named.placed_in(sql, &session).with_written_in(sql);
            } else if let Some(name) = (holds_triggers
                || ir::lower_dispatch::names_a_relation(object.kind))
            .then_some(&object.name)
            .and_then(|name| in_schema_of_temporaries(name, makes_temporary))
            {
                object.name = name;
            } else if holds_triggers || ir::lower_dispatch::placed_in_session(object.kind) {
                object.name = object
                    .name
                    .placed_in(sql, session.making())
                    .with_written_in(sql);
            }
        }
        // The triggers turned on or off are in the schema of their table.
        if let Some(state) = ddl.trigger_state.as_mut().filter(|_| !of_no_table) {
            for trigger in &mut state.triggers {
                let named = match &ddl.target {
                    Some(table) => trigger.placed_beside(&table.name),
                    None => trigger.clone(),
                };
                *trigger = named.placed_in(sql, &session).with_written_in(sql);
            }
        }
        // Where the dialect keeps a renamed object in its schema, the only
        // other object its statements change is the name `RENAME TO` gives.
        let owner = ddl.target.as_ref().map(|target| target.name.clone());
        for object in ddl.also_changes.iter_mut() {
            let beside = match meaning.renamed_object_schema {
                dialect::RenamedObjectSchema::OwnSchema => true,
                dialect::RenamedObjectSchema::CurrentExceptVolumes => {
                    object.kind == facts::ObjectKind::Volume
                }
                dialect::RenamedObjectSchema::NotStated => false,
            };
            match &owner {
                Some(owner) if beside => object.name = object.name.placed_beside(owner),
                Some(_) | None => {
                    if ir::lower_dispatch::placed_in_session(object.kind) {
                        object.name = object.name.placed_in(sql, &session);
                    }
                }
            }
        }
        if let Some(flow) = ddl.flow.as_mut() {
            for table in flow.target.iter_mut().chain(flow.source.iter_mut()) {
                *table = table.placed_in(sql, &session);
            }
        }
        // What a stream follows, and what a synonym stands for.
        let followed = ddl
            .stream
            .iter_mut()
            .filter_map(|stream| stream.source.as_mut())
            .map(|source| &mut source.name);
        let stood_for = ddl
            .synonym
            .iter_mut()
            .filter_map(|synonym| synonym.stands_for.as_mut());
        for named in followed.chain(stood_for) {
            *named = named.placed_in(sql, &session).with_written_in(sql);
        }
        // The relations a statement copies, appends from or keeps history in.
        for object in ddl
            .options
            .like_source
            .iter_mut()
            .chain(ddl.options.clone_source.iter_mut())
        {
            if ir::lower_dispatch::placed_in_session(object.kind) {
                object.name = object.name.placed_in(sql, &session);
            }
        }
        if let Some(table) = ddl.table.as_mut() {
            let renamed = table
                .renames
                .iter_mut()
                .flat_map(|pair| [&mut pair.from, &mut pair.to]);
            let of_renamed = table
                .renamed_columns
                .iter_mut()
                .filter_map(|column| column.table.as_mut());
            for named in table
                .appended_from
                .iter_mut()
                .chain(renamed)
                .chain(of_renamed)
            {
                *named = named.placed_in(sql, &session);
            }
            for trigger in table
                .trigger_states
                .iter_mut()
                .flat_map(|state| state.triggers.iter_mut())
            {
                let beside = match owner.as_ref() {
                    Some(owner) => trigger.placed_beside(owner),
                    None => trigger.clone(),
                };
                *trigger = beside.placed_in(sql, &session).with_written_in(sql);
            }
            // A history table is in its table's database.
            if let (Some(history), Some(owner)) = (table.history_table.as_mut(), owner.as_ref()) {
                *history = history.placed_in_database_of(owner);
            }
        }
    }
}
