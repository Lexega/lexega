// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A script's relations as a reading of its statements leaves them, and the
//! statements that reading lowered, which the query evaluator takes in place
//! of lowering them again.

use crate::{catalog, ir, lexer};

/// A statement as the query evaluator lowers it.
pub type LoweredQuery = (
    ir::RelPlan,
    ir::IndexedCatalogContext,
    ir::BindingTable,
    ir::statement_facts::StatementFacts,
    Option<ir::policy_facts::PolicyStatementFacts>,
);

/// How many statements' lowerings a reading of a script's relations keeps
/// for the evaluator, which lowers the others again: every one is kept from
/// when the relations are read to when its own statement is evaluated.
pub const KEPT_LOWERINGS: usize = 1_000;

/// The relations each statement of a script finds, as a reading of the
/// script's statements read them.
pub trait RelationsRead {
    /// The relations the statement starting at `at` finds in `reading`, a
    /// context that runs it, else where it is written.
    fn state_at(
        &self,
        at: u32,
        reading: Option<crate::facts::reasoning::Reading>,
    ) -> &dyn catalog::RelationState;

    /// The relations a text the statement starting at `at` runs in `reading`
    /// starts with, `kept` what the reading keeps whatever the path; `None`
    /// where none is changed there and no value is held, nor (`changed`)
    /// anything else the text starts with is.
    fn handed_to_text(
        &self,
        at: u32,
        reading: Option<crate::facts::reasoning::Reading>,
        kept: &catalog::ScriptRelations,
        changed: bool,
    ) -> Option<catalog::ScriptRelations>;
}

/// The relations of a script whose statements are not read for them: the
/// names its triggers' bodies read rows by.
impl RelationsRead for catalog::RowNames {
    fn state_at(
        &self,
        _at: u32,
        _reading: Option<crate::facts::reasoning::Reading>,
    ) -> &dyn catalog::RelationState {
        self
    }

    fn handed_to_text(
        &self,
        _at: u32,
        _reading: Option<crate::facts::reasoning::Reading>,
        _kept: &catalog::ScriptRelations,
        _changed: bool,
    ) -> Option<catalog::ScriptRelations> {
        None
    }
}

/// A script's relations, and the statements read to read them, each lowered
/// as the query evaluator lowers it, by the statement's span. With no reading
/// of the statements around each, it holds none.
#[derive(Default)]
pub struct ReadRelations {
    pub relations: catalog::ScriptRelations,
    /// The relations each statement finds, as the reading read them along
    /// the script's paths; `None` where it read none.
    pub state: Option<Box<dyn RelationsRead>>,
    /// A statement of the script changed a relation.
    pub changed_here: bool,
    /// By the statement's span; of a script of more statements than
    /// [`KEPT_LOWERINGS`], the first of them.
    pub lowered: std::cell::RefCell<std::collections::BTreeMap<(u32, u32), LoweredQuery>>,
    /// The statements, by span, that run SQL text, or call a routine (a
    /// trigger's run among them), whose read statements change a relation
    /// in a way the reading does not follow, each with the cause disclosed
    /// ([`crate::analyzer::RunUnread::RelationsNotFollowed`] for the text,
    /// [`crate::analyzer::RunUnread::RoutineRelationsNotFollowed`] for a
    /// routine); and those at which the reading reached its limit on loops
    /// and calls ([`crate::analyzer::RunUnread::LoopsAndCallsInPart`]).
    pub not_followed: std::collections::BTreeSet<((u32, u32), crate::analyzer::RunUnread)>,
}

impl ReadRelations {
    /// The relations as the statement starting at `at` finds them in
    /// `reading`, a context that runs it, else where it is written; the
    /// catalog alone where the relations were not read.
    pub fn at(
        &self,
        at: u32,
        reading: Option<crate::facts::reasoning::Reading>,
    ) -> catalog::RelationsAt<'_> {
        match &self.state {
            Some(state) => catalog::RelationsAt::of(state.state_at(at, reading), at),
            None => catalog::RelationsAt::none(),
        }
    }

    /// The statement at `span` as the reading lowered it, once.
    pub(crate) fn take_lowered(&self, span: lexer::token::Span) -> Option<LoweredQuery> {
        self.lowered.borrow_mut().remove(&(span.start, span.end))
    }
}
