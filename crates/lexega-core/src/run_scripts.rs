// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the scripts of one run share: the routines each defines and calls,
//! the columns whose values a script runs as SQL text, a script's defining
//! reading, the principals the run creates and the relations earlier scripts
//! leave.

use crate::context_fold::objects::PrincipalEvent;
use crate::context_fold::read::script_context_fold;
use crate::context_fold::text_effects::{may_run_sql_text, names_builtin_function};
use crate::context_fold::ScriptContextFold;
use crate::flatten::flat_stmts_for_rules;
use crate::relations::columns::written_table_name;
use crate::routines::{routine_name, script_synonyms};
use crate::{ast, catalog, dialect, facts, ir, lexer, parse_sql_with_dialect, IdentKey};

/// The routines a script defines and the routines it calls whose
/// definition decides what is run of their arguments, each by its name's
/// parts ([`script_routine_names`]).
#[derive(Debug, Clone, Default)]
pub struct ScriptRoutineNames {
    pub defined: Vec<Vec<IdentKey>>,
    /// Each a call statement into a routine that is no routine the dialect
    /// defines ([`dialect::Dialect::system_routine`]), or, where a function
    /// a user defines can run SQL text, a call of a function the dialect
    /// does not define.
    pub called: Vec<Vec<IdentKey>>,
}

/// The routines `sql`, read in `dialect`, defines and calls
/// ([`ScriptRoutineNames`]); `None` where it does not parse, so it may call
/// any.
pub fn script_routine_names(
    sql: &str,
    dialect: &dialect::DialectRef,
) -> Option<ScriptRoutineNames> {
    let _scope = ir::set_normalization_dialect(dialect.name());
    let dialect = dialect.as_ref();
    let script = parse_sql_with_dialect(sql, dialect).ok()?;
    let synonyms = script_synonyms(&script.stmts, sql);
    let mut names = ScriptRoutineNames::default();
    for stmt in flat_stmts_for_rules(&script) {
        if let Some((name, _)) = ir::dynamic_sql::created_routine(stmt) {
            names.defined.push(routine_name(name, sql));
        }
        for call in ir::dynamic_sql::routine_calls(stmt, sql, &synonyms, dialect) {
            let statement = call.node == stmt.node_id();
            let name = routine_name(call.name, sql);
            let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
            let decided = dialect.system_routine(&parts).is_some()
                || (!statement
                    && (!may_run_sql_text(dialect, call.table)
                        || names_builtin_function(&name, dialect)));
            if !name.is_empty() && !decided {
                names.called.push(name);
            }
        }
    }
    Some(names)
}

/// Whether a script of `scripts`, each SQL text read in `dialect`, calls a
/// routine none of them defines whose definition decides what is run of
/// its arguments ([`ScriptRoutineNames::called`]). A script that does not
/// parse may call one.
pub fn calls_routine_defined_elsewhere(scripts: &[&str], dialect: &dialect::DialectRef) -> bool {
    let mut named: Vec<ScriptRoutineNames> = Vec::with_capacity(scripts.len());
    for sql in scripts {
        match script_routine_names(sql, dialect) {
            Some(names) => named.push(names),
            None => return true,
        }
    }
    named.iter().flat_map(|names| &names.called).any(|name| {
        !named
            .iter()
            .flat_map(|names| &names.defined)
            .any(|routine| ir::lower::routine_names_agree(routine, name))
    })
}

/// Each column whose values `script`, the parse of `sql` read under
/// `dialect`, reads back and runs as SQL text: each table column made of a
/// value a `SELECT` reads into a variable whose text a statement runs
/// ([`ScriptContextFold::run_reads`]), of the one value a query a statement
/// runs selects (`EXECUTE IMMEDIATE (SELECT q FROM jobs)`), of the field a
/// statement runs of the row a `FOR` loop over a query reads, and the
/// column a trigger's function runs of the row it fires on (`NEW.q`).
/// Each query is lowered on its own ([`facts::secrets::column_sources`]).
pub(crate) fn run_columns(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    fold: &ScriptContextFold,
) -> Vec<facts::reasoning::RunColumn> {
    let mut out: Vec<facts::reasoning::RunColumn> = Vec::new();
    let functions =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    let session = ir::SessionContext::default();
    let around = ir::lower::AroundStatement::under(dialect.syntax_meaning());
    let sources = |query: &ast::AstStmt| {
        let (plan, _, bindings, _, _) = ir::lower::lower_query_with_declared_names(
            query,
            sql,
            ir::StrictMode::Permissive,
            functions,
            &session,
            None,
            None,
            around,
        )
        .ok()?;
        facts::secrets::column_sources(&plan, &bindings)
    };
    let mut add = |found: &[(crate::context::node_metadata::TableRef, String)]| {
        for (table, column) in found {
            let run = facts::reasoning::RunColumn {
                table: table.clone(),
                column: column.clone(),
            };
            if !out.contains(&run) {
                out.push(run);
            }
        }
    };
    let stmts = flat_stmts_for_rules(script);
    // The table each trigger of the script fires on, by the function it
    // runs.
    let triggers: Vec<(Vec<IdentKey>, crate::context::node_metadata::TableRef)> = stmts
        .iter()
        .filter_map(|stmt| {
            let ast::AstStmt::CreatePgTrigger(trigger) = stmt else {
                return None;
            };
            Some((
                routine_name(trigger.function_name, sql),
                ir::utils::slice_span(sql, trigger.table_name).and_then(written_table_name)?,
            ))
        })
        .collect();
    let key_at = |span: lexer::token::Span| {
        ir::utils::slice_span(sql, span).map(ir::dynamic_sql::variable_key)
    };
    for stmt in &stmts {
        let span = stmt.span();
        let places: Vec<usize> = fold
            .run_reads
            .iter()
            .filter(|(select, _)| *select == span)
            .map(|(_, place)| *place)
            .collect();
        if !places.is_empty() {
            if let Some(found) = sources(stmt) {
                for place in places {
                    add(found.get(place).map_or(&[], Vec::as_slice));
                }
            }
        }
        let Some(run) =
            ir::dynamic_sql::sql_run(stmt, sql, fold.synonyms()).and_then(|run| run.expr())
        else {
            continue;
        };
        let run = ir::dynamic_sql::unparenthesized(run);
        if let ast::AstExpr::ScalarSubquery { subquery, .. } = run {
            if let Some(found) = sources(subquery) {
                add(found.first().map_or(&[], Vec::as_slice));
            }
        } else if let ast::AstExpr::Ident { column_ref, .. } = run {
            let (Some(row), Some(field)) = (
                column_ref
                    .qualifier
                    .as_ref()
                    .and_then(|row| key_at(row.span)),
                key_at(column_ref.name.span),
            ) else {
                continue;
            };
            // The innermost `FOR` loop over a query holding the
            // statement whose variable is the row.
            let looped = stmts.iter().rev().find_map(|holder| {
                let ast::AstStmt::For(looped) = holder else {
                    return None;
                };
                (looped.span.start <= span.start
                    && span.end <= looped.span.end
                    && looped.loop_var_span.and_then(key_at).as_ref() == Some(&row))
                .then_some(looped)
            });
            if let Some(looped) = looped {
                if let ast::AstForIterable::Query(query) = &looped.iterates {
                    let at = selected_place(query, sql, &field);
                    if let Some((at, found)) = at.zip(sources(query)) {
                        add(found.get(at).map_or(&[], Vec::as_slice));
                    }
                }
                continue;
            }
            // The row a trigger fires on, in the function it runs.
            if !["new", "old"]
                .iter()
                .any(|name| row.as_str().eq_ignore_ascii_case(name))
            {
                continue;
            }
            let function = stmts.iter().rev().find_map(|holder| {
                let (name, _) = ir::dynamic_sql::created_routine(holder)?;
                let held = holder.span();
                (held.start <= span.start && span.end <= held.end).then(|| routine_name(name, sql))
            });
            let Some(function) = function else {
                continue;
            };
            let field = ir::utils::slice_span(sql, column_ref.name.span).unwrap_or_default();
            for (_, table) in triggers
                .iter()
                .filter(|(runs, _)| ir::lower::routine_names_agree(runs, &function))
            {
                add(&[(table.clone(), field.to_string())]);
            }
        }
    }
    out
}

/// The place in `query`'s select list of the value it names `name`: by
/// its alias, else as the column it reads.
fn selected_place(query: &ast::AstStmt, sql: &str, name: &IdentKey) -> Option<usize> {
    let ast::AstStmt::Select(select) = query else {
        return None;
    };
    let ast::AstProjectionKind::Columns(items) = &select.projection.kind else {
        return None;
    };
    items.iter().position(|item| match &item.kind {
        ast::ProjectionItemKind::SelectItem(selected) => {
            let named = match (&selected.alias, &selected.expr) {
                (Some(alias), _) => Some(alias.span()),
                (None, ast::AstExpr::Ident { column_ref, .. }) => Some(column_ref.name.span),
                (None, _) => None,
            };
            named
                .and_then(|span| ir::utils::slice_span(sql, span))
                .map(ir::dynamic_sql::variable_key)
                .as_ref()
                == Some(name)
        }
        ast::ProjectionItemKind::JinjaBlock(_) => false,
    })
}

/// Each column whose values `script`, the parse of `sql` read under
/// `dialect`, reads back and runs as SQL text, for the other scripts of a
/// run: a string one of them stores there is SQL text the run runs.
pub fn columns_run(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dialect::DialectRef,
) -> Vec<facts::reasoning::RunColumn> {
    defining_reading(script, sql, dialect).run_columns
}

/// What a script gives the other scripts of its run, read by its own
/// context: the columns whose values it reads back and runs as SQL text
/// ([`columns_run`]), and the session variables each routine it creates may
/// set ([`ScriptContextFold::routine_session_writes`]).
pub struct DefiningReading {
    pub run_columns: Vec<facts::reasoning::RunColumn>,
    pub session_writes: Vec<(lexer::token::Span, Vec<IdentKey>)>,
}

/// [`DefiningReading`] of `script`, parsed from `sql` under `dialect`.
pub fn defining_reading(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dialect::DialectRef,
) -> DefiningReading {
    let _scope = ir::set_normalization_dialect(dialect.name());
    let fold = script_context_fold(script, sql, dialect);
    DefiningReading {
        run_columns: run_columns(script, sql, dialect.as_ref(), &fold),
        session_writes: fold.routine_session_writes(),
    }
}

/// The principals the scripts of a run create, each known to every script
/// of it whatever their order: by namespace and name, the principal each
/// top-level `CREATE` of a script that creates it in any case makes, `None`
/// where the scripts make principals of the name of more than one kind.
#[derive(Debug, Clone, Default)]
pub struct RunPrincipals {
    known: std::sync::Arc<
        std::collections::BTreeMap<
            (ir::privilege_plan::PrincipalNamespace, IdentKey),
            Option<ir::privilege_plan::CreatedPrincipal>,
        >,
    >,
}

impl RunPrincipals {
    /// Adds the principals `script`, parsed from `sql`, creates at its top
    /// level, its names compared as the dialect in force compares a
    /// principal's.
    pub fn add_script(&mut self, script: &ast::AstScript, sql: &str) {
        let known = std::sync::Arc::make_mut(&mut self.known);
        for stmt in &script.stmts {
            for event in PrincipalEvent::of(stmt, sql) {
                let Some(made) = event.left else {
                    continue;
                };
                known
                    .entry((event.namespace, event.name))
                    .and_modify(|held| {
                        if *held != Some(made) {
                            *held = None;
                        }
                    })
                    .or_insert(Some(made));
            }
        }
    }

    /// The principal the run's scripts make of `name` in `namespace`.
    pub(crate) fn principal(
        &self,
        namespace: ir::privilege_plan::PrincipalNamespace,
        name: &IdentKey,
    ) -> Option<ir::privilege_plan::CreatedPrincipal> {
        *self.known.get(&(namespace, name.clone()))?
    }
}

/// What the scripts run so far leave for the script run next
/// ([`Engine::analyze_script_carrying`](crate::Engine::analyze_script_carrying)): each table their statements
/// outside a routine's body create, rename, alter or drop, as the catalog
/// they were analysed with is read beside them, none a temporary table, a
/// session's own, holds; and the tables and columns they left removed
/// ([`facts::reasoning::EarlierRemovals`]). Beside them, the principals
/// every script of the run creates, whatever their order
/// ([`RunPrincipals`]).
#[derive(Debug, Clone, Default)]
pub struct CarriedRelations {
    pub(crate) relations: catalog::ScriptRelations,
    pub(crate) principals: RunPrincipals,
    /// The routines in force where the last script ended.
    pub(crate) routines: crate::context_fold::CarriedRoutines,
}

impl CarriedRelations {
    /// What a run whose scripts create `principals` carries before its
    /// first script.
    pub fn knowing(principals: RunPrincipals) -> Self {
        Self {
            relations: catalog::ScriptRelations::default(),
            principals,
            routines: crate::context_fold::CarriedRoutines::default(),
        }
    }

    /// Whether no script run so far left a relation it changed.
    pub fn is_empty(&self) -> bool {
        self.relations.is_empty()
    }
}
