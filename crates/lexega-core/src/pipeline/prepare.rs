// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Text made ready for risk analysis: deployment variables substituted, a
//! template rendered with Jinja, its placeholders folded, and the result
//! parsed ([`PreparedScript`]).

use crate::{analyzer, ast, dialect, facts, parse_with_optional_dialect, template};

/// Render `src` when it is a template; plain SQL passes through
/// untouched. Unrendered, `{{ ref('customers') }}` is literal text and
/// macros like `{{ config(...) }}` are invisible to analysis.
///
/// If `file_path` is provided, the template's project is discovered from
/// that file's directory; otherwise from the current directory.
pub(crate) fn prepare_sql_for_analysis_with_context(
    src: &str,
    file_path: Option<&std::path::Path>,
    dialect: Option<&dialect::DialectRef>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<template::RenderArtifacts, analyzer::RiskError> {
    // Fast string heuristic before provisioning — plain SQL must not pay
    // for project discovery or macro loading.
    if !template::has_jinja_syntax(src) {
        return Ok(template::RenderArtifacts::raw(src.to_string()));
    }
    Ok(reasoning.render_template(src, file_path, dialect))
}

/// Fold one substitution stage's unresolved-variable placeholders (deployment
/// `${VAR}` or SnowSQL `&var`) into render artifacts so unresolved variables
/// lower analysis confidence — the same treatment the Jinja renderer gives an
/// unresolved ref. `sql` is that stage's own output text (the text the record
/// offsets index). No-op when there are no placeholders.
fn fold_substitution_placeholders(
    artifacts: &mut template::RenderArtifacts,
    sql: &str,
    placeholders: &[template::records::PlaceholderRecord],
) {
    if placeholders.is_empty() {
        return;
    }
    let stats = analyzer::compute_placeholder_stats(sql, placeholders);
    artifacts.placeholders.absorb(&stats);
    // Span attachment is gated on the substituted text being the analyzed
    // text — a later Jinja rewrite shifts offsets, so then only the counts
    // (confidence) carry over.
    artifacts.extend_placeholder_spans_if_current(sql, placeholders);
}

/// Everything `analyze_risk_core` needs, prepared identically at every
/// raw-source entry point. `script` is parsed from `artifacts.sql` — the
/// text/provenance pairing the core requires, by construction.
pub struct PreparedScript {
    pub artifacts: template::RenderArtifacts,
    pub script: ast::AstScript,
}

/// Shared pre-analysis seam: deployment-variable substitution, SnowSQL `&var`
/// substitution, Jinja render, unresolved-variable confidence folding and
/// dialect-aware parse — in that order, the same at every entry point.
pub(crate) fn prepare_and_parse_for_analysis(
    src: &str,
    dialect: &Option<dialect::DialectRef>,
    file_path: Option<&std::path::Path>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<PreparedScript, analyzer::RiskError> {
    // Line-preserving substitution pre-passes: deployment-pipeline variables
    // first (the deployment tool runs before the client tool), then SnowSQL
    // `&var`. Each is a no-op without its markers.
    let deploy = template::deployvars::preprocess(
        src,
        dialect,
        &template::SubstitutionConfig::default(),
        None,
    );
    let prepared = template::snowsql::preprocess(&deploy.sql, dialect, None);
    let src: &str = &prepared.sql;
    let mut artifacts =
        prepare_sql_for_analysis_with_context(src, file_path, dialect.as_ref(), reasoning)?;
    fold_substitution_placeholders(&mut artifacts, src, &prepared.placeholders);
    fold_substitution_placeholders(&mut artifacts, &deploy.sql, &deploy.placeholders);

    let script =
        parse_with_optional_dialect(&artifacts.sql, dialect, &artifacts.placeholder_spans)?;
    Ok(PreparedScript { artifacts, script })
}

#[cfg(test)]
mod scan_index_tests {
    use super::*;
    use crate::families::query::LastStatement;
    use crate::{ir, Engine};

    // A query's facts are derived from one scan index of its plan.
    #[test]
    fn a_querys_facts_read_one_scan_index_of_its_plan() {
        let before = ir::expression_fact::scan_indexes_built();
        Engine::recognition()
            .analyze_risk("SELECT a, b FROM t WHERE a > 1")
            .expect("the script is analysed");
        assert_eq!(ir::expression_fact::scan_indexes_built() - before, 1);
    }

    // The reader of a script's last statement is handed that statement as
    // the analysis lowered it, once, the statements before it and those its
    // bodies hold never; the analysis builds no scan index more for it.
    #[test]
    fn the_last_statement_is_handed_over_as_the_analysis_lowered_it() {
        let sql = "SELECT a FROM t1; BEGIN SELECT c FROM t3; END; SELECT b FROM t2 WHERE b > 1";
        let analyse = |read_last: Option<&mut dyn FnMut(LastStatement<'_>)>| {
            let PreparedScript { artifacts, script } = prepare_and_parse_for_analysis(
                sql,
                &None,
                None,
                &facts::reasoning::RecognitionOnly,
            )
            .expect("the script parses");
            let engine = Engine::recognition();
            let config = analyzer::AnalysisConfig::default();
            let before = ir::expression_fact::scan_indexes_built();
            let report = match read_last {
                Some(read) => engine.analyze_script_reading_last(
                    &artifacts, &script, &config, None, None, None, None, read,
                ),
                None => engine.analyze_script(&artifacts, &script, &config, None, None, None, None),
            }
            .expect("the script is analysed");
            let mut report = serde_json::to_value(report).expect("a report serializes");
            report["timestamp"] = serde_json::Value::Null;
            (report, ir::expression_fact::scan_indexes_built() - before)
        };
        let mut read: Vec<(Vec<String>, bool)> = Vec::new();
        let mut reader = |last: LastStatement<'_>| {
            read.push((
                last.derived
                    .tables_read
                    .iter()
                    .map(|table| table.name.clone())
                    .collect(),
                last.plan.some_branch_has_where(),
            ));
        };
        let reading = analyse(Some(&mut reader));
        assert_eq!(read, vec![(vec!["t2".to_string()], true)]);
        assert_eq!(reading, analyse(None));
    }
}
