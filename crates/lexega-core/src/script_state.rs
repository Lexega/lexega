// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A script's state, assembled in the order analysis builds it: how the SQL
//! text it runs is read and where its fold starts, its function catalogs, its
//! relations, and what the reasoning seam is given.

use crate::dynamic_bodies::DynamicBodies;
use crate::relations::ReadRelations;
use crate::run_scripts::RunPrincipals;
use crate::{analyzer, catalog, dialect, facts, ir, lexer, template};

/// The session a script's fold starts in.
pub enum FoldStart<'c> {
    /// As the script writes it: no session given, no marker bound, no
    /// principal known before it.
    AsWritten,
    /// Under `session`, no marker bound, no principal known before it.
    Session(&'c ir::SessionContext),
    /// Under `session`, `parameters` bound to the text's markers (`:name`)
    /// and, where given, the principals the scripts run before it leave
    /// known and the routines they leave in force. A fold already read
    /// keeps the routines it was read with.
    Under {
        session: &'c ir::SessionContext,
        parameters: &'c [analyzer::BoundParameter],
        principals: Option<&'c RunPrincipals>,
        routines: Option<&'c crate::script_reader::ReadingState>,
    },
}

impl<'c> FoldStart<'c> {}

/// Where a script's function catalogs come from.
pub enum FunctionCatalogs<'c> {
    /// The dialect's catalog, built for this script.
    Built(ir::CatalogDialect),
    /// The dialect's catalog `catalogs` holds, built once and shared by
    /// every script read with them.
    Shared(&'c ir::DialectCatalogs, ir::CatalogDialect),
}

impl FunctionCatalogs<'_> {
    /// The function catalog in force at each statement of the script
    /// `fold` was read over.
    pub fn over(self, fold: &dyn facts::reasoning::ScriptFold) -> ir::ScriptFunctions {
        match self {
            FunctionCatalogs::Built(dialect) => ir::ScriptFunctions::new(dialect, fold),
            FunctionCatalogs::Shared(catalogs, dialect) => {
                ir::ScriptFunctions::from_catalogs(catalogs, dialect, fold)
            }
        }
    }
}

/// What a script's relations, those its statements create, alter and
/// drop, are read with.
pub struct RelationInputs<'r> {
    /// The placeholder spans the text was parsed with.
    pub placeholders: &'r [lexer::token::Span],
    /// Where a render wrote text the run cannot see.
    pub holes: template::TemplateHoles<'r>,
    /// The dialect the script was parsed in.
    pub dialect: &'r dyn dialect::Dialect,
    /// The catalog asked about relations the script does not make.
    pub catalog: Option<&'r catalog::CatalogIndex>,
    /// The model catalog a statement is lowered over.
    pub models: Option<&'r ir::model_catalog::ModelCatalog>,
    /// What is found of the values a statement makes a relation with; the
    /// state holds it for every later stage.
    pub reasoning: &'r dyn facts::reasoning::Reasoning,
    /// SQL text the session runs beside the script.
    pub session_sql: &'r [template::artifacts::SessionSql],
    /// Whether run columns are written into the relations.
    pub run_columns: RunColumns,
}

/// Whether the columns whose values a run reads back and runs as SQL text
/// are written into a script's relations.
pub enum RunColumns {
    /// Those the script reads back, and those another script of the run
    /// does ([`facts::reasoning::Reasoning::columns_run_elsewhere`]).
    Written,
    /// None: a string stored in a column is not read as SQL text.
    NotWritten,
}

/// What the reasoning seam is given of a script beside its state.
pub struct ScriptReasoningInputs<'a> {
    pub dialect_name: &'a str,
    pub catalog: Option<&'a catalog::CatalogIndex>,
    pub model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
}

/// A script read with what its statements carry from one to the next: its
/// fold, its function catalogs, its relations and the SQL text it runs, as
/// the analysis reads it, and what it leaves the scripts run after it.
pub trait ScriptWalk {
    /// What each statement is read with from the statements around it.
    fn fold(&self) -> &dyn facts::reasoning::ScriptFold;
    /// The function catalog in force at each statement.
    fn functions(&self) -> &ir::ScriptFunctions;
    /// The relations the script's statements make.
    fn relations(&self) -> &ReadRelations;
    /// The reading of the SQL text the script runs.
    fn bodies(&self) -> &DynamicBodies;
    /// The secrets the text, read under `dialect`, gives evidence of, and
    /// those the variables written where a secret's value goes hold.
    fn secrets(
        &self,
        dialect: &dyn dialect::Dialect,
        withheld: &template::WithheldTexts,
    ) -> std::rc::Rc<facts::secrets::Secrets>;
    /// The script-wide reasoning state the provider reads from it.
    fn reasoning<'a>(
        &'a self,
        inputs: ScriptReasoningInputs<'a>,
    ) -> Box<dyn facts::reasoning::ScriptReasoning + 'a>;
    /// The SQL text the script runs, analysed under `config` with
    /// `script_reasoning`, beside `catalog`, `models` and the relations the
    /// script holds where it runs each.
    fn run_bodies(
        &self,
        config: &analyzer::AnalysisConfig,
        script_reasoning: &dyn facts::reasoning::ScriptReasoning,
        catalog: Option<&crate::catalog::CatalogIndex>,
        models: Option<&crate::ir::model_catalog::ModelCatalog>,
    ) -> facts::reasoning::DynamicBodyOutcome;
    /// Leave in `carried` what the script leaves the scripts run after it:
    /// the routines in force where it ends, and the relations it leaves.
    fn leave_for_next(&self, carried: &mut crate::run_scripts::CarriedRelations);
}
