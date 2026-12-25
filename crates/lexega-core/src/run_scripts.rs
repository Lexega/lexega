// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the scripts of one run share: the routines each defines and calls,
//! the columns whose values a script runs as SQL text, a script's defining
//! reading, the principals the run creates and the relations earlier scripts
//! leave.

use crate::context_fold::objects::PrincipalEvent;
use crate::context_fold::text_effects::{may_run_sql_text, names_builtin_function};
use crate::flatten::flat_stmts_for_rules;
use crate::routines::{routine_name, script_synonyms};
use crate::{ast, catalog, dialect, ir, parse_to_read, IdentKey};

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
    let script = parse_to_read(sql, dialect, &[]).ok()?;
    let sql = script.text(sql);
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

/// The principals the scripts of a run create, each known to every script
/// of it whatever their order: by namespace and name, the principal each
/// top-level `CREATE` of a script that creates it in any case makes, `None`
/// where the scripts make principals of the name of more than one kind.
#[derive(Debug, Clone, Default)]
pub struct RunPrincipals {
    pub known: std::sync::Arc<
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
}

/// What the scripts run so far leave for the script run next
/// ([`Engine::analyze_script_carrying`](crate::Engine::analyze_script_carrying)): each table their statements
/// outside a routine's body create, rename, alter or drop, as the catalog
/// they were analysed with is read beside them, none a temporary table, a
/// session's own, holds; and the tables and columns they left removed
/// ([`EarlierRemovals`](crate::facts::reasoning::EarlierRemovals)). Beside them, the principals
/// every script of the run creates, whatever their order
/// ([`RunPrincipals`]).
#[derive(Debug, Clone, Default)]
pub struct CarriedRelations {
    pub relations: catalog::ScriptRelations,
    pub(crate) principals: RunPrincipals,
    /// What the reading of the last script left the next (the routines in
    /// force where it ended); none before the first.
    pub routines: crate::script_reader::ReadingState,
}

impl CarriedRelations {
    /// What a run whose scripts create `principals` carries before its
    /// first script.
    pub fn knowing(principals: RunPrincipals) -> Self {
        Self {
            relations: catalog::ScriptRelations::default(),
            principals,
            routines: crate::script_reader::ReadingState::default(),
        }
    }

    /// Whether no script run so far left a relation it changed.
    pub fn is_empty(&self) -> bool {
        self.relations.is_empty()
    }
}
