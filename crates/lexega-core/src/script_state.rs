// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A script's state, assembled in the order analysis builds it: how the SQL
//! text it runs is read and where its fold starts, its function catalogs, its
//! relations, and what the reasoning seam is given.

use crate::context_fold::read::script_context_fold_reading;
use crate::context_fold::{CallDepth, CarriedRoutines, ScriptContextFold};
use crate::dynamic_bodies::{DynamicBodies, Keep};
use crate::families::query::ScriptReading;
use crate::relations::{read_session_sql, script_relations, ReadRelations, ScriptRunsRead};
use crate::run_scripts::{run_columns, RunPrincipals};
use crate::secrets::{reference_secrets, text_secrets};
use crate::{analyzer, ast, catalog, dialect, facts, ir, lexer, run_bodies, template};

/// How the SQL text a script runs (its dynamic SQL) is read while the
/// script's state is assembled ([`ScriptState::read`]).
pub enum RunsReading<'r> {
    /// Read here, by the script's fold, through `reading`; `elsewhere`
    /// tells the routines another script of the run defines.
    Here {
        elsewhere: &'r dyn facts::reasoning::Reasoning,
        reading: DynamicBodies,
    },
    /// Already read, with the text that runs the script: its fold, which
    /// is copied, and its reading; the fold walks its calls as `elsewhere`,
    /// the run's reasoning, reads them (`CallDepth::of`).
    Recorded {
        fold: &'r ScriptContextFold,
        bodies: &'r DynamicBodies,
        elsewhere: &'r dyn facts::reasoning::Reasoning,
    },
}

impl RunsReading<'static> {
    /// Read here for what the text does to the session alone, under the
    /// dialect in force on this thread.
    pub fn session_effects() -> Self {
        Self::here(&ir::normalize::dialect_in_force(), Keep::default())
    }

    /// Read here under the dialect in force on this thread, each literal's
    /// parse held until the script's relations are read, so that reading
    /// decides what the text writes.
    pub fn holding_parses() -> Self {
        Self::here(
            &ir::normalize::dialect_in_force(),
            Keep {
                held: true,
                ..Keep::default()
            },
        )
    }

    /// Read here under `dialect`, keeping `keep`, the routines another
    /// script defines not told.
    pub(crate) fn here(dialect: &dialect::DialectRef, keep: Keep) -> Self {
        Self::Here {
            elsewhere: &facts::reasoning::RecognitionOnly,
            reading: DynamicBodies::reading(dialect, &template::WithheldTexts::default(), keep),
        }
    }
}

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
        routines: Option<&'c CarriedRoutines>,
    },
}

impl<'c> FoldStart<'c> {
    /// The routines the scripts run before leave in force, where the fold
    /// carries routines from one script to the next.
    pub(crate) fn carried(&self) -> Option<&'c CarriedRoutines> {
        match self {
            Self::AsWritten | Self::Session(_) => None,
            Self::Under { routines, .. } => *routines,
        }
    }

    /// `fold` starting as this says; its paths are read after.
    pub(crate) fn apply(self, mut fold: ScriptContextFold) -> ScriptContextFold {
        match self {
            Self::AsWritten => fold,
            Self::Session(session) => {
                fold.start = session.clone();
                fold
            }
            Self::Under {
                session,
                parameters,
                principals,
                routines: _,
            } => {
                fold.start = session.clone();
                fold.bind(parameters);
                match principals {
                    Some(principals) => fold.knowing_principals(principals),
                    None => fold,
                }
            }
        }
    }
}

/// Where a script's function catalogs come from
/// ([`ScriptState::with_functions`]).
pub enum FunctionCatalogs<'c> {
    /// The dialect's catalog, built for this script.
    Built(ir::CatalogDialect),
    /// The dialect's catalog `catalogs` holds, built once and shared by
    /// every script read with them.
    Shared(&'c ir::DialectCatalogs, ir::CatalogDialect),
}

/// What a script's relations, those its statements create, alter and
/// drop, are read with ([`ScriptWithFunctions::reading`]).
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

/// A script's state, assembled in the order the analysis builds it, each
/// stage holding what the next reads: its context
/// ([`ScriptState::read`]), its function catalogs
/// ([`ScriptState::with_functions`]), then its relations and a reading
/// that lowers its statements ([`ScriptWithFunctions::reading`]).
///
/// This stage holds the script's fold: the session, names and values in
/// force at each statement.
pub struct ScriptState<'r> {
    script: &'r ast::AstScript,
    src: &'r str,
    pub(crate) fold: ScriptContextFold,
    runs: ScriptRunsRead<'r>,
}

impl<'r> ScriptState<'r> {
    /// `script`, parsed from `src`, folded with the SQL text it runs read
    /// as `runs` says, the fold starting as `start` says.
    pub fn read(
        script: &'r ast::AstScript,
        src: &'r str,
        runs: RunsReading<'r>,
        start: FoldStart<'_>,
    ) -> Self {
        // The fold read here walks its paths as it settles the texts read
        // along them; one recorded, already settled, walks them under
        // `start`.
        let (fold, runs) = match runs {
            RunsReading::Here { elsewhere, reading } => {
                let (fold, bodies) =
                    script_context_fold_reading(script, src, elsewhere, reading, Some(start));
                (fold, ScriptRunsRead::Own(bodies))
            }
            RunsReading::Recorded {
                fold,
                bodies,
                elsewhere,
            } => {
                let mut fold = start.apply(fold.clone());
                fold.calls = CallDepth::of(elsewhere);
                fold.walk_paths(script, src);
                (fold, ScriptRunsRead::Recorded(bodies))
            }
        };
        Self {
            script,
            src,
            fold,
            runs,
        }
    }

    /// The script's fold.
    pub fn fold(&self) -> &ScriptContextFold {
        &self.fold
    }

    /// The state with the script's function catalogs, as `functions` says.
    pub fn with_functions(self, functions: FunctionCatalogs<'_>) -> ScriptWithFunctions<'r> {
        let Self {
            script,
            src,
            fold,
            runs,
        } = self;
        let functions = match functions {
            FunctionCatalogs::Built(dialect) => ir::ScriptFunctions::new(dialect, &fold),
            FunctionCatalogs::Shared(catalogs, dialect) => {
                ir::ScriptFunctions::from_catalogs(catalogs, dialect, &fold)
            }
        };
        ScriptWithFunctions {
            script,
            src,
            fold,
            runs,
            functions,
        }
    }
}

/// A script's state through its function catalogs, no relation read
/// ([`ScriptState::with_functions`]).
pub struct ScriptWithFunctions<'r> {
    script: &'r ast::AstScript,
    src: &'r str,
    fold: ScriptContextFold,
    runs: ScriptRunsRead<'r>,
    functions: ir::ScriptFunctions,
}

impl<'r> ScriptWithFunctions<'r> {
    /// The script's fold.
    pub fn fold(&self) -> &ScriptContextFold {
        &self.fold
    }

    /// The function catalog in force at each statement.
    pub fn functions(&self) -> &ir::ScriptFunctions {
        &self.functions
    }

    /// The state with the relations the script's statements make, read
    /// with `inputs`.
    pub(crate) fn related(self, inputs: RelationInputs<'r>) -> RelatedScript<'r> {
        self.related_carrying(inputs, None)
    }

    /// [`Self::related`], the relations the scripts run before left taken
    /// from `carried`.
    pub(crate) fn related_carrying(
        self,
        inputs: RelationInputs<'r>,
        carried: Option<&mut catalog::ScriptRelations>,
    ) -> RelatedScript<'r> {
        let Self {
            script,
            src,
            fold,
            mut runs,
            functions,
        } = self;
        let session = read_session_sql(inputs.session_sql, runs.bodies());
        let mut relations = script_relations(
            script,
            src,
            inputs.placeholders,
            inputs.holes,
            &fold,
            &functions,
            inputs.dialect,
            inputs.catalog,
            inputs.reasoning,
            inputs.models,
            carried,
            &session,
            runs.runs(),
        );
        drop(session);
        runs.walked();
        match inputs.run_columns {
            RunColumns::NotWritten => {}
            // A string stored in such a column is SQL text the run runs,
            // whatever statement stores it.
            RunColumns::Written => {
                for run in run_columns(script, src, inputs.dialect, &fold)
                    .into_iter()
                    .chain(inputs.reasoning.columns_run_elsewhere())
                {
                    relations
                        .relations
                        .column_names_mut()
                        .run_column(&catalog::Resolution::One(run.table), &run.column);
                }
            }
        }
        RelatedScript {
            script,
            src,
            fold,
            runs,
            functions,
            relations,
            reasoning: inputs.reasoning,
        }
    }

    /// The state with no relation read, `reasoning` held for the later
    /// stages: every lookup of a relation the script makes finds none.
    #[cfg(test)]
    pub(crate) fn without_relations(
        self,
        reasoning: &'r dyn facts::reasoning::Reasoning,
    ) -> RelatedScript<'r> {
        let Self {
            script,
            src,
            fold,
            runs,
            functions,
        } = self;
        RelatedScript {
            script,
            src,
            fold,
            runs,
            functions,
            relations: ReadRelations::default(),
            reasoning,
        }
    }

    /// The relations the script's statements make, read with `inputs`, and
    /// a reading that lowers each statement where it starts with them, as
    /// the analysis lowers it ([`ScriptReading::lower`]).
    pub fn reading(self, inputs: RelationInputs<'r>) -> ScriptReading<'r> {
        let placeholders = inputs.placeholders;
        let holes = inputs.holes;
        let meaning = inputs.dialect.syntax_meaning();
        let catalog = inputs.catalog;
        let model_catalog = inputs.models;
        ScriptReading {
            state: self.related(inputs),
            placeholders,
            holes,
            meaning,
            catalog,
            model_catalog,
        }
    }
}

/// What the reasoning seam is given of a script beside its state
/// ([`RelatedScript::reasoning`]).
pub(crate) struct ScriptReasoningInputs<'a> {
    pub(crate) dialect_name: &'a str,
    pub(crate) catalog: Option<&'a catalog::CatalogIndex>,
    pub(crate) model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
}

/// A script's state through its relations
/// ([`ScriptWithFunctions::related`]).
pub(crate) struct RelatedScript<'r> {
    script: &'r ast::AstScript,
    pub(crate) src: &'r str,
    fold: ScriptContextFold,
    runs: ScriptRunsRead<'r>,
    functions: ir::ScriptFunctions,
    relations: ReadRelations,
    reasoning: &'r dyn facts::reasoning::Reasoning,
}

impl<'r> RelatedScript<'r> {
    /// The script's fold.
    pub(crate) fn fold(&self) -> &ScriptContextFold {
        &self.fold
    }

    /// The function catalog in force at each statement.
    pub(crate) fn functions(&self) -> &ir::ScriptFunctions {
        &self.functions
    }

    /// The relations the script's statements make.
    pub(crate) fn relations(&self) -> &ReadRelations {
        &self.relations
    }

    /// The reading of the SQL text the script runs.
    pub(crate) fn bodies(&self) -> &DynamicBodies {
        self.runs.bodies()
    }

    /// The secrets the text, read under `dialect`, gives evidence of
    /// ([`text_secrets`]), and those the variables written where a secret's
    /// value goes hold ([`reference_secrets`]).
    pub(crate) fn secrets(
        &self,
        dialect: &dyn dialect::Dialect,
        withheld: &template::WithheldTexts,
    ) -> std::rc::Rc<facts::secrets::Secrets> {
        let bodies = self.runs.bodies();
        let secrets = std::rc::Rc::new(text_secrets(
            Some(self.script),
            self.src,
            dialect,
            Some(bodies),
            withheld,
        ));
        secrets.add(&reference_secrets(
            self.script,
            self.src,
            dialect,
            bodies,
            &self.fold,
        ));
        secrets
    }

    /// The script-wide reasoning state the state's reasoning reads from
    /// it: one reading of the script, shared by every rule family and by
    /// the analysis of the SQL text it runs.
    pub(crate) fn reasoning<'a>(
        &'a self,
        inputs: ScriptReasoningInputs<'a>,
    ) -> Box<dyn facts::reasoning::ScriptReasoning + 'a> {
        self.reasoning.for_script(facts::reasoning::ScriptInputs {
            script: self.script,
            source: self.src,
            dialect_name: inputs.dialect_name,
            fold: &self.fold,
            catalog: inputs.catalog,
            model_catalog: inputs.model_catalog,
            bodies: self.runs.bodies(),
            functions: &self.functions,
            earlier: self.relations.relations.earlier(),
            temporary_drops: self.relations.relations.temporary_drops(),
        })
    }

    /// The SQL text the script runs, analysed under `config` with
    /// `script_reasoning`, the state's reasoning
    /// ([`run_bodies::analyze_run_bodies`]).
    pub(crate) fn run_bodies(
        &self,
        config: &analyzer::AnalysisConfig,
        script_reasoning: &dyn facts::reasoning::ScriptReasoning,
    ) -> facts::reasoning::DynamicBodyOutcome {
        let mut outcome = run_bodies::analyze_run_bodies(
            self.src,
            &self.fold,
            self.runs.bodies(),
            config,
            self.reasoning,
            script_reasoning,
        );
        // What SQL text, or a routine a statement runs, does to relations
        // that the relation reading does not follow.
        for &((start, end), cause) in &self.relations.not_followed {
            run_bodies::not_read_at(
                crate::lexer::token::Span { start, end },
                cause,
                &mut outcome,
            );
        }
        outcome
    }
}
