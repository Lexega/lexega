// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A model's hooks and Jinja-commented statements, each analysed as a script
//! of its own, and their findings placed in the model's report.

use crate::pipeline::analyze_with_run_bodies;
use crate::pipeline::report::{unparsed_construct, QuotedSource};
use crate::secrets::text_secrets;
use crate::statement_coverage::{coverage_class, CoverageClass};
use crate::{analyzer, dialect, facts, ir, lexer, parse_with_optional_dialect, template};
use std::borrow::Cow;

/// What the analysis of a hook of a model gives the model's report, each
/// placed at the `config(` call that gives the hook: its findings,
/// occurrence by occurrence, and its statements not read whole.
pub(super) struct HookAnalysis {
    /// Each evidence names its statement by its place in `subjects`.
    pub(super) findings: Vec<analyzer::RuleMatch>,
    /// What its statements act on, in order.
    pub(super) subjects: Vec<analyzer::StatementSubject>,
    /// Its statements that did not parse.
    pub(super) skipped: Vec<analyzer::SkippedStatement>,
    /// Its statements that parsed and were read in part or not analyzed.
    pub(super) incomplete: Vec<analyzer::IncompleteStatement>,
    /// Its statements read with a limitation of the analysis.
    pub(super) limited: Vec<analyzer::AnalysisLimitation>,
    /// Its statements not read whole, and each holding one
    /// ([`analyzer::AnalysisReport::unread_statements`]).
    pub(super) unread: Vec<analyzer::UnreadStatement>,
}

/// Each statement the Jinja comments `render` keeps hold, read in `dialect`:
/// the template line it starts on and its first word, in line order. Such a
/// statement is one a client that reads the template as SQL, `{#` and `#}`
/// as text, runs from inside a comment: it starts inside one, where a
/// client starts a statement, at the text's start or after a `;`.
pub(super) fn commented_statements(
    render: &template::RenderArtifacts,
    dialect: &Option<dialect::DialectRef>,
) -> Vec<(usize, String)> {
    let reading = dialect.clone().unwrap_or_else(dialect::snowflake);
    let Some(kept) = unread_jinja_comments(render, reading.as_ref()) else {
        return Vec::new();
    };
    let template = kept.template.as_str();
    let _jinja = crate::ir::normalize::read_jinja_as(lexer::JinjaDelimiters::Text);
    let Ok(script) = parse_with_optional_dialect(template, dialect, &[]) else {
        return Vec::new();
    };
    let template = script.text(template);
    let tokens = crate::ir::normalize::tokenize_in_force(template, reading.as_ref()).tokens;
    let semicolon = lexer::TokenKind::Punctuation(lexer::Punctuation::Semi);
    let mut out = Vec::new();
    for stmt in &script.stmts {
        let statement = match coverage_class(stmt) {
            CoverageClass::Analyzed | CoverageClass::Partial => true,
            CoverageClass::Skipped | CoverageClass::Jinja | CoverageClass::Excluded => false,
        };
        let at = stmt.span().start;
        let inside = kept
            .comments
            .iter()
            .any(|span| span.start < at && at < span.end);
        if !statement || !inside {
            continue;
        }
        let starts_one = tokens
            .iter()
            .take_while(|token| token.span.end <= at)
            .last()
            .is_none_or(|before| before.kind == semicolon);
        if !starts_one {
            continue;
        }
        let at = at as usize;
        let line = template.get(..at).unwrap_or_default().matches('\n').count() + 1;
        let word = template
            .get(at..)
            .and_then(|text| text.split_whitespace().next())
            .unwrap_or_default()
            .to_uppercase();
        out.push((line, word));
    }
    out
}

/// The Jinja comments whose statements the analysis does not read: those
/// the render removed from a template outside a dbt project, or, where the
/// analysis reads a template as written, each `{# … #}` the lexer reads in
/// its text.
fn unread_jinja_comments<'r>(
    render: &'r template::RenderArtifacts,
    reading: &dyn dialect::Dialect,
) -> Option<Cow<'r, template::JinjaComments>> {
    if let Some(kept) = &render.jinja_comments {
        return Some(Cow::Borrowed(kept));
    }
    let as_written = match render.jinja_delimiters {
        lexer::JinjaDelimiters::Blocks => render.render_failed(),
        lexer::JinjaDelimiters::Text => false,
    };
    if !as_written {
        return None;
    }
    let comments = lexer::tokenize_with_jinja(&render.sql, reading, lexer::JinjaDelimiters::Blocks)
        .jinja_comments;
    (!comments.is_empty()).then(|| {
        Cow::Owned(template::JinjaComments {
            template: render.sql.clone(),
            comments,
        })
    })
}

/// `hook`, of the model `render` renders, analysed as a script of its own,
/// with the values the run withholds ([`HookAnalysis`]). A hook that does
/// not parse is one statement skipped.
#[allow(clippy::too_many_arguments)] // the model's analysis inputs, passed on
pub(super) fn hook_analysis(
    hook: template::artifacts::ConfigHook<'_>,
    render: &template::RenderArtifacts,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<HookAnalysis, analyzer::RiskError> {
    let at = hook.at;
    let text = render.hook_text(&hook);
    let _jinja = crate::ir::normalize::read_jinja_as(text.jinja_delimiters);
    let Ok(script) = parse_with_optional_dialect(&text.sql, &policy_config.dialect, &[]) else {
        let dialect = policy_config
            .dialect
            .clone()
            .unwrap_or_else(dialect::snowflake);
        return Ok(HookAnalysis::unparsed(&text, at, dialect.as_ref()));
    };
    let (report, kept, _) = analyze_with_run_bodies(
        &text,
        &script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        true,
        None,
    )?;
    let findings = kept
        .map(|(_, kept)| {
            kept.occurrences
                .into_iter()
                .map(|(_, finding)| placed_at_hook(finding, at, source_file))
                .collect()
        })
        .unwrap_or_default();
    Ok(HookAnalysis {
        findings,
        subjects: report.subjects,
        unread: report.unread_statements,
        skipped: report
            .skipped_details
            .into_iter()
            .map(|skipped| analyzer::SkippedStatement {
                line_number: at.line,
                ..skipped
            })
            .collect(),
        incomplete: report
            .incomplete
            .into_iter()
            .map(|incomplete| analyzer::IncompleteStatement {
                line_number: at.line,
                ..incomplete
            })
            .collect(),
        limited: report
            .analysis_limitations
            .into_iter()
            .map(|limited| analyzer::AnalysisLimitation {
                line_number: at.line,
                ..limited
            })
            .collect(),
    })
}

impl HookAnalysis {
    /// A hook whose text, `text`'s, does not parse in `dialect`: one
    /// statement skipped at `at`, quoted as a report quotes the text.
    fn unparsed(
        text: &template::RenderArtifacts,
        at: analyzer::TextPosition,
        dialect: &dyn dialect::Dialect,
    ) -> Self {
        let secrets = text_secrets(None, &text.sql, dialect, None, &text.withheld);
        let quoted = secrets.quote(&text.sql);
        let masked = secrets.masked_runs();
        let comments = lexer::comment_spans(
            &crate::ir::normalize::tokenize_in_force(&text.sql, dialect).tokens,
        );
        let statement_prefix = QuotedSource {
            text: &quoted,
            comments: &comments,
            masked: &masked,
            stand_ins: &text.stand_ins,
            as_read: None,
        }
        .prefix(
            lexer::token::Span {
                start: 0,
                end: text.sql.len() as u32,
            },
            60,
        );
        let (skipped, limitation) = unparsed_construct(at.line, statement_prefix.clone());
        HookAnalysis {
            findings: Vec::new(),
            subjects: Vec::new(),
            unread: vec![analyzer::UnreadStatement {
                at: analyzer::StatementAt::new(
                    std::sync::Arc::from(text.sql.as_str()),
                    0,
                    text.sql.len() as u32,
                ),
                extent: analyzer::UnreadExtent::OwnText,
            }],
            skipped: vec![skipped],
            incomplete: Vec::new(),
            limited: vec![analyzer::AnalysisLimitation {
                line_number: at.line,
                statement_preview: statement_prefix,
                limitations: vec![limitation],
            }],
        }
    }
}

/// `finding`, of a hook's statement, placed at `at`, where the hook is
/// placed in the file `source_file`: no line of the rendered text holds
/// it. Its evidence still names its statement among the hook's.
pub fn placed_at_hook(
    mut finding: analyzer::RuleMatch,
    at: analyzer::TextPosition,
    source_file: Option<&str>,
) -> analyzer::RuleMatch {
    let analyzer::RuleMatch::Analysis(analysis) = &mut finding;
    analysis.statement_line_number = Some(at.line);
    for evidence in &mut analysis.evidence {
        match evidence {
            analyzer::RiskEvidence::RuleMatch {
                line_number,
                column_number,
                rendered_line_number,
                rendered_column_number,
                template_line_number,
                is_generated,
                macro_name,
                location,
                position,
                ..
            } => {
                *line_number = Some(at.line);
                *column_number = Some(at.column);
                *rendered_line_number = None;
                *rendered_column_number = None;
                *template_line_number = Some(at.line);
                *is_generated = Some(false);
                *macro_name = None;
                *location = Some(format!(
                    "{}:{}:{}",
                    source_file.unwrap_or_default(),
                    at.line,
                    at.column
                ));
                *position = Some(at);
            }
            analyzer::RiskEvidence::TableReference { .. }
            | analyzer::RiskEvidence::PredicateInfo { .. } => {}
        }
    }
    finding
}
