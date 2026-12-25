// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for the MySQL `CREATE TRIGGER` statement (inline-body
//! trigger).
//!
//! A typed projection of [`crate::ast::types::AstCreateMysqlTrigger`] that
//! `derive_facts_from_trigger_create_plan` folds into the public
//! `StatementFacts.ddl.create_trigger` carrier. Carries what the trigger is on
//! and runs at, as every dialect's trigger does ([`IrTriggerDefinition`]), and
//! the definer (the account the body runs as). The body
//! is analyzed independently via the rule-engine flatten, not through this plan.

use crate::ast::types::AstCreateMysqlTrigger;
use crate::ast::NodeId;
use crate::ir::ddl_plan::{IrTriggerDefinition, IrTriggerOn};
use crate::ir::event_plan::{lower_definer, span_text, DefinerLowered};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct TriggerCreatePlan {
    /// Trigger name (verbatim source text), if recognized.
    pub name: Option<String>,
    pub name_span: Span,
    /// What it is on and runs at; `None` where its table's name is not read.
    pub definition: Option<IrTriggerDefinition>,
    /// The `DEFINER =` security context, when present.
    pub definer: Option<DefinerLowered>,
    /// An inline body is present.
    pub body_present: bool,
    pub node_id: NodeId,
    pub span: Span,
}

pub fn lower_create_mysql_trigger_to_plan(
    s: &AstCreateMysqlTrigger,
    source: &str,
) -> TriggerCreatePlan {
    TriggerCreatePlan {
        name: span_text(source, s.name_span),
        name_span: s.name_span,
        definition: crate::ir::lower_ddl::target_from(s.target_table_span, source).map(|table| {
            let (per_row, _) = crate::relations::triggers::mysql_trigger_rows(s);
            IrTriggerDefinition {
                on: IrTriggerOn::Table(table),
                timing: Some(crate::relations::triggers::mysql_trigger_timing(s)),
                events: crate::relations::triggers::mysql_trigger_events(s),
                named_events: Vec::new(),
                update_columns: Vec::new(),
                per_row: Some(per_row),
            }
        }),
        definer: s.definer.as_ref().map(|d| lower_definer(d, source)),
        body_present: s.body_stmt.is_some(),
        node_id: s.node_id,
        span: s.span,
    }
}
