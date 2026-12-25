// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What reading the SQL text a script runs asks of the fold the script is
//! read with, and what a script is read with.

use crate::context_fold::text_flows::ScriptRun;
use crate::context_fold::ScriptPrepass;
use crate::dynamic_bodies::DynamicBodies;
use crate::lexer::token::Span;
use crate::script_state::{FoldStart, FunctionCatalogs, RelationInputs, ScriptWalk};
use crate::{ast, catalog, facts};

/// State a reading of a script keeps for itself, which the rest of the
/// engine carries without looking into: how it read a text a statement runs
/// ([`RunsFold::text_calls_at`]), and what it leaves the scripts read after
/// ([`crate::CarriedRelations`]). Only a reading of the same kind reads it
/// back.
#[derive(Clone)]
pub struct ReadingState(std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl Default for ReadingState {
    /// No state: what a run carries before its first script is read.
    fn default() -> Self {
        Self(std::sync::Arc::new(()))
    }
}

impl std::fmt::Debug for ReadingState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReadingState")
    }
}

impl ReadingState {
    pub fn of<T: std::any::Any + Send + Sync>(reading: std::sync::Arc<T>) -> Self {
        Self(reading)
    }

    /// The reading's own, where it is a `T`.
    pub fn reading<T: std::any::Any + Send + Sync>(&self) -> Option<std::sync::Arc<T>> {
        std::sync::Arc::clone(&self.0).downcast::<T>().ok()
    }
}

/// What a script is read with: its text, the provider that tells the
/// routines another script of the run defines (`elsewhere`), the session
/// its fold starts in, its function catalogs, what its relations are read
/// with and the relations the scripts run before leave, taken from
/// `carried`.
pub struct ScriptRequest<'r, 'c> {
    pub script: &'r ast::AstScript,
    pub src: &'r str,
    pub elsewhere: &'r dyn facts::reasoning::Reasoning,
    pub start: FoldStart<'c>,
    pub functions: FunctionCatalogs<'c>,
    pub relations: RelationInputs<'r>,
    pub carried: Option<&'c mut catalog::ScriptRelations>,
}

/// One run of SQL text: the statement whose session the text starts in, and
/// the context that runs it, `None` where the statement is written. The
/// statement is the one that writes the text, or, for text bound to a
/// parameter a routine runs, the routine's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextRun {
    pub runner: Span,
    pub reading: Option<facts::reasoning::Reading>,
}

/// A script's fold as the reading of the SQL text the script runs asks
/// it: the runs its statements make, how it read each, and the fold a
/// text is analysed with.
pub trait RunsFold: facts::reasoning::ScriptFold {
    /// What the script's statements say each on its own.
    fn prepass(&self) -> &ScriptPrepass;

    /// Each run of SQL text the script's statements make, in statement
    /// order.
    fn runs(&self) -> &[ScriptRun];

    /// Each call of a routine the script creates: the span of the
    /// statement making the call, and of the statement creating the
    /// routine.
    fn routine_calls(&self) -> &[(Span, Span)];

    /// Where the text `pieces`, of `sql`, that the statement at `owner` runs
    /// as `origin` says, runs in the reading open now: once for each context
    /// that runs it there.
    fn text_runs(
        &self,
        owner: Span,
        origin: crate::run_bodies::RunOrigin,
        pieces: &[crate::ir::dynamic_sql::TextPiece],
        sql: &str,
    ) -> Vec<TextRun>;

    /// How the fold read the literal at `literal`, run by the statement at
    /// `runner` in the reading open now; `None` where it read none of the
    /// literal's statements there.
    fn text_calls_at(&self, runner: Span, literal: Span) -> Option<ReadingState>;

    /// The literals the statement at `runner` runs as the fold reaches it in
    /// the reading open now, each written whole; `None` where it does not know
    /// them so.
    fn walked_literals(&self, runner: Span) -> Option<Vec<Span>>;

    /// The texts the statement at `runner` runs as the fold reaches it in the
    /// reading open now, each variable written raw in it filled with each text
    /// it holds on a path there; `None` where a path holds a text not known,
    /// or the fold did not read its text along the paths.
    fn filled_texts(&self, runner: Span) -> Option<&[crate::run_bodies::FilledText]>;

    /// The fold, its text read as `calls`, the reading of the script that
    /// runs it, read it where it did, and run by a statement the bodies
    /// `within` hold, outermost first.
    fn under_caller(
        &self,
        calls: Option<ReadingState>,
        within: Vec<facts::EnclosingKind>,
    ) -> Box<dyn RunsFold>;

    /// The state of the fold's text, read again as a script under
    /// `request`, the SQL text it runs read as `bodies` read it.
    fn script_state<'r>(
        &'r self,
        bodies: &'r DynamicBodies,
        request: ScriptRequest<'r, '_>,
    ) -> Box<dyn ScriptWalk + 'r>;
}

/// How a script's fold is read, and the state of a script read with it:
/// one reader reads a run's script and every text it runs.
pub trait FoldReader {
    /// The fold of `script`, SQL text a script runs parsed from `text`,
    /// read as written, and `reading` after it read the text the script
    /// runs in turn.
    fn text_fold(
        &self,
        script: &ast::AstScript,
        text: &str,
        reading: DynamicBodies,
    ) -> (Box<dyn RunsFold>, DynamicBodies);

    /// The state of `request`'s script, the SQL text it runs read by
    /// `reading`.
    fn script_state<'r>(
        &self,
        reading: DynamicBodies,
        request: ScriptRequest<'r, '_>,
    ) -> Box<dyn ScriptWalk + 'r>;
}

/// The reader a script, and the SQL text it runs, is read with under
/// `reasoning`: along its paths where the provider's build reads them so,
/// else in plain order.
pub(crate) fn reader_for(reasoning: &dyn facts::reasoning::Reasoning) -> &'static dyn FoldReader {
    reasoning
        .fold_reader()
        .unwrap_or(&crate::context_fold::straight_line::StraightLineReader)
}
