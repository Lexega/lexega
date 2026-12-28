// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for the MySQL `LOAD DATA … INFILE` statement (bulk file
//! ingestion).
//!
//! A typed projection of [`crate::ast::types::AstMysqlLoadData`] that
//! `derive_facts_from_mysql_load_data_plan` folds into the public
//! `StatementFacts.ddl.mysql_load_data` carrier. Carries the `LOCAL` modifier
//! (client-side vs server-side read — the security-relevant axis), the file
//! path, and the target table.

use crate::ast::types::AstMysqlLoadData;
use crate::ast::NodeId;
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct MysqlLoadDataPlan {
    /// `LOCAL` modifier present — read from the client host (not the server).
    pub local: bool,
    /// The `INFILE` path literal's value.
    pub infile_path: Option<(String, Span)>,
    /// Target table name (verbatim source text), if recognized.
    pub target_table: Option<String>,
    pub target_table_span: Option<Span>,
    /// What becomes of a row that duplicates a unique key.
    pub duplicates: Option<crate::ast::AstDuplicateRows>,
    pub node_id: NodeId,
    pub span: Span,
}

fn span_text(source: &str, span: Span) -> Option<String> {
    source
        .get(span.start as usize..span.end as usize)
        .map(|s| s.trim().to_string())
}

pub fn lower_mysql_load_data_to_plan(s: &AstMysqlLoadData, source: &str) -> MysqlLoadDataPlan {
    MysqlLoadDataPlan {
        local: s.local,
        infile_path: span_text(source, s.infile_path_span).map(|p| {
            (
                super::span_extract::literal_value_or_name(&p),
                s.infile_path_span,
            )
        }),
        target_table: s.target_table_span.and_then(|sp| span_text(source, sp)),
        target_table_span: s.target_table_span,
        duplicates: s.duplicates,
        node_id: s.node_id,
        span: s.span,
    }
}
