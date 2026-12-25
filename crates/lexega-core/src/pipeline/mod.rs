// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The risk analysis APIs: one script analysed from its parse to its report
//! ([`analyze_risk_core`] and its variants), and the built-in rule corpus's
//! load failures as analysis errors.

pub(crate) mod comparison;
pub(crate) mod hooks;
pub(crate) mod prepare;
pub(crate) mod report;

use crate::dynamic_bodies::{DynamicBodies, Keep};
use crate::families::evaluate::{SinkTotals, StatementFactsSink};
use crate::families::query::{ReadLast, ReadsLast, ReadsLastStatement};
use crate::families::{evaluate_script_families, ScriptRead};
use crate::flatten::flat_stmts_for_rules;
use crate::pipeline::comparison::{KeptAnalysis, KeptFindings, RaisedOn, ScriptAnalysis};
use crate::pipeline::hooks::{commented_statements, hook_analysis, HookAnalysis};
use crate::pipeline::report::{
    build_catalog_info, fold_findings, innermost_holding, quoted_comments, reported_position,
    rule_finding_to_report_finding, unparsed_construct, AnalyzedText, Placing, QuotedSource,
    QuotedText,
};
use crate::run_scripts::CarriedRelations;
use crate::script_reader::{reader_for, RunsFold, ScriptRequest};
use crate::script_state::{
    FoldStart, FunctionCatalogs, RelationInputs, RunColumns, ScriptReasoningInputs, ScriptWalk,
};
use crate::secrets::{bound_secret_values, command_password_places, secrets_held_at};
use crate::statement_coverage::{
    coverage_class, unparsed_spans, unread_sqlcmd_lines, CoverageClass,
};
use crate::statement_runs::is_routine_body;
use crate::{
    adopt_dialect, analyzer, ast, dialect, error, facts, ir, lexer, rules, template, IdentKey,
};

/// Internal core risk analysis - single implementation used by all public APIs.
/// This prevents duplication and ensures consistent behavior.
///
/// `render.sql` must be the exact text `script` was parsed from: the script's
/// spans index it as it reads ([`ast::AstScript::text`]).
pub(crate) fn analyze_risk_core(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<analyzer::AnalysisReport, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        false,
        None,
    )
    .map(|(report, ..)| report)
}

/// A parameter of a routine a script creates that the routine writes, or
/// passes, where a secret's value goes: an argument bound to it is a
/// secret; or that it runs as an operating-system command, whose text may
/// write one ([`Engine::secret_parameters`](crate::Engine::secret_parameters)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretParameter {
    /// The span of the statement creating the routine.
    pub routine: lexer::token::Span,
    /// The parameter's key ([`ir::dynamic_sql::variable_key`]).
    pub name: IdentKey,
    /// How what takes the secret names one; `Plain` where nothing does.
    pub naming: lexega_syntax::secrets::Naming,
    /// Whether it is run, whole, as an operating-system command.
    pub command: bool,
}

/// [`analyze_risk_core`]'s reading of `script`, giving the parameters of
/// the routines it creates that take a secret, by the evidence that
/// analysis finds ([`SecretParameter`]).
pub(crate) fn secret_parameters_of(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<Vec<SecretParameter>, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    let (_, _, quoted) = analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        None,
        None,
        None,
        None,
        None,
        reasoning,
        false,
        None,
    )?;
    Ok(quoted.secret_parameters)
}

/// [`analyze_risk_core`], `read_last` reading the script's last statement
/// as the analysis lowers it ([`LastStatement`]).
#[allow(clippy::too_many_arguments)] // mirrors `analyze_risk_core`
pub(crate) fn analyze_reading_last(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
    read_last: &mut ReadsLast<'_>,
) -> Result<analyzer::AnalysisReport, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        false,
        Some(read_last),
    )
    .map(|(report, ..)| report)
}

/// [`analyze_risk_core`], `carried` the relations the scripts run before
/// it leave, which then holds those this script leaves for the script run
/// after it ([`CarriedRelations`]); unchanged where the analysis fails.
#[allow(clippy::too_many_arguments)] // mirrors `analyze_risk_core`
pub(crate) fn analyze_carrying(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    carried: &mut CarriedRelations,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<analyzer::AnalysisReport, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        Some(carried),
        reasoning,
        false,
        None,
    )
    .map(|(report, ..)| report)
}

/// [`analyze_risk_core`], keeping what comparing the script with another
/// reads: each statement's facts and the report's findings occurrence by
/// occurrence.
#[allow(clippy::too_many_arguments)] // mirrors `analyze_risk_core`
pub(crate) fn analyze_for_comparison(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<ScriptAnalysis, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    let (report, kept, quoted) = analyze_with_run_bodies(
        render,
        script,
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
    let (statement_facts, kept) = kept.unwrap_or_default();
    Ok(ScriptAnalysis {
        report,
        render: render.clone(),
        as_read: script.as_read.clone(),
        statement_facts,
        masked_sql: facts::secrets::masked_fixed(
            &render.sql,
            0,
            render.sql.len(),
            &quoted.masked_runs,
        )
        .into_owned(),
        masked_runs: quoted.masked_runs,
        comment_spans: quoted.comments,
        kept,
    })
}

/// [`analyze_risk_core`], `read` the script's fold and the SQL text it runs
/// where they were read with the text that runs the script (a body of
/// dynamic SQL); `None` reads them here. `carried`, where given, is the
/// relations the scripts run before leave, and then those this script
/// leaves ([`analyze_carrying`]). With `keep`, also each statement's facts
/// and the findings before they are folded into the report. Last, the text
/// analysed as the report quotes it ([`QuotedText`]).
#[allow(clippy::too_many_arguments)] // the analysis inputs, and what was read with the script
pub fn analyze_with_run_bodies(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    read: Option<(&dyn RunsFold, &DynamicBodies)>,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    carried: Option<&mut CarriedRelations>,
    reasoning: &dyn facts::reasoning::Reasoning,
    keep: bool,
    read_last: Option<&mut ReadsLast<'_>>,
) -> Result<(analyzer::AnalysisReport, Option<KeptAnalysis>, QuotedText), analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    // Everything below folds names as the script's dialect does.
    let _dialect = adopt_dialect(policy_config.dialect.as_deref(), reasoning);
    // The text as the analysis reads it, and what a report quotes of it.
    let read_render = render.read_as(script);
    let src = read_render.sql.as_str();
    let written = render.sql.as_str();
    // The relations the texts run before leave, where the config gives
    // them and the caller carries none: carried as a caller's are, and
    // what this text leaves goes on the report.
    let mut given = match carried {
        Some(_) => None,
        None => policy_config.relations_before.clone(),
    };
    let mut carried = carried.or(given.as_mut());

    let parse_dialect = policy_config
        .dialect
        .clone()
        .unwrap_or_else(dialect::snowflake);
    // Fold USE ROLE transitions into the script-level session context,
    // overlaid onto each statement's facts before rule evaluation. The
    // session starts in the database and schema the run is given.
    let session_start = ir::SessionContext {
        db: policy_config.session_db.clone(),
        schema: policy_config.session_schema.clone(),
        search_path: Vec::new(),
        unknown: policy_config.session_unknown.clone(),
        making: None,
    };
    // What the scripts run before leave: the principals and routines the
    // fold starts knowing, and the relations read beside the catalog.
    let (principals, routines, carried_relations) = match carried.as_deref_mut() {
        Some(CarriedRelations {
            relations,
            principals,
            routines,
        }) => (Some(&*principals), Some(&*routines), Some(relations)),
        None => (None, None, None),
    };
    // The relations the script's statements make, which the catalog is
    // asked beside, and the SQL text it runs, read with them where it was
    // not read with the text that runs the script; the columns whose values
    // the script, or another script of the run, reads back and runs as SQL
    // text written in.
    let request = ScriptRequest {
        script,
        src,
        elsewhere: reasoning,
        start: FoldStart::Under {
            session: &session_start,
            parameters: &policy_config.parameters,
            principals,
            routines,
        },
        functions: FunctionCatalogs::Shared(
            &policy_config.function_catalogs,
            ir::CatalogDialect::from_dialect_name(parse_dialect.name()),
        ),
        relations: RelationInputs {
            placeholders: &read_render.placeholder_spans,
            holes: read_render.holes(),
            dialect: parse_dialect.as_ref(),
            catalog: catalog_index,
            models: model_catalog,
            reasoning,
            session_sql: &render.session_sql,
            run_columns: RunColumns::Written,
        },
        carried: carried_relations,
    };
    // The SQL text the script runs is read by the script's fold, statement
    // by statement, unless the text that runs the script read it.
    let reader = reader_for(reasoning);
    let of_run_text = read.is_some();
    let state: Box<dyn ScriptWalk + '_> = match read {
        Some((fold, bodies)) => fold.script_state(bodies, request),
        None => reader.script_state(
            DynamicBodies::reading(
                &parse_dialect,
                &render.withheld,
                Keep {
                    masking: true,
                    held: true,
                    analysis: true,
                },
                reader,
            ),
            request,
        ),
    };
    let (script_fold, functions, relations) = (state.fold(), state.functions(), state.relations());
    // The secrets a report masks: the credential values the script and the
    // SQL text it runs write.
    let dynamic_bodies = state.bodies();
    let body_flat = flat_stmts_for_rules(script);
    let unread: Vec<lexer::token::Span> = body_flat
        .iter()
        .flat_map(|stmt| unparsed_spans(stmt))
        .collect();
    // The secrets every report surface masks: those the text gives
    // evidence of, and those each statement's walk finds as the statement
    // is read.
    let secrets = state.secrets(parse_dialect.as_ref(), &render.withheld);

    // Build line index ONCE for O(log n) lookups (replaces thousands of O(n) scans)
    let line_index = analyzer::LineIndex::new(written);
    let read_index = script
        .as_read
        .as_ref()
        .map(|read| analyzer::LineIndex::new(read.text()));
    let read_lines = read_index.as_ref().unwrap_or(&line_index);

    let mut report = analyzer::AnalysisReport::new();
    report.assumed_role = script_fold.last_role().map(|r| r.raw.clone());
    report.namespace_left = script_fold.namespace_left();
    report.dialect = Some(parse_dialect.name().to_string());

    // SourceMap available for template line mapping in custom-rules evaluator

    // `rules::evaluate_rules` is the authoritative rule-evaluation
    // seam. Resolve the corpus once: caller-supplied custom rules take
    // precedence (the CLI loader pre-merges them with built-ins per
    // `--no-builtin` and override-by-id semantics); otherwise fall
    // back to the unmodified built-in corpus.
    //
    // Every family's facts projection rides the same parse, and each
    // statement's are one record ([`evaluate_statements`]).
    let corpus: &[rules::Rule] = match policy_config.custom_rules.as_deref() {
        Some(custom) => custom,
        None => rules::all_builtin_rules().map_err(builtin_load_failure_to_risk_error)?,
    };
    // The DDL/query evaluators flatten procedure/function bodies into
    // the fact stream so inner statements are rule-evaluated. Collect
    // each body region up front so the ledger fold can suppress the
    // body's Opaque control-flow scaffolding (counted via
    // `statements_in_bodies`) rather than miscounting it as
    // unrecognized top-level SQL.
    // A routine's, trigger's, event's, task's or DO block's body.
    let body_regions: Vec<lexer::token::Span> = body_flat
        .iter()
        .flat_map(|s| s.bodies())
        .filter(|body| is_routine_body(body.role))
        .flat_map(|body| body.stmts.iter().map(ast::AstStmt::span))
        .collect();
    // The routine bodies the script defines and does not run: every one
    // but a `DO` block's, which runs where it stands.
    let defined_regions: Vec<lexer::token::Span> = body_flat
        .iter()
        .filter(|s| !matches!(s, ast::AstStmt::DoBlock(_)))
        .flat_map(|s| s.bodies())
        .filter(|body| is_routine_body(body.role))
        .flat_map(|body| body.stmts.iter().map(ast::AstStmt::span))
        .collect();

    // IR-native ledger, folded one statement at a time from the same
    // fact stream the rule evaluators read (via `evaluate_facts_into`'s
    // sink slot). No whole-script `Vec<StatementFacts>` accumulator is
    // kept — its retention would dominate peak memory on
    // statement-heavy scripts.
    let mut metrics = analyzer::MetricsCollector::new();
    let mut facts_sink = StatementFactsSink::new(
        &mut metrics,
        &body_regions,
        &defined_regions,
        policy_config.traces_facts(),
    );
    if keep {
        facts_sink = facts_sink.keeping_facts();
    }
    let mut rule_trace =
        policy_config
            .traces_rules()
            .map(|rejected| crate::families::evaluate::RuleTrace {
                explanations: Vec::new(),
                rejected,
            });

    let read_last = read_last
        .zip(script.stmts.last())
        .map(|(read, stmt)| ReadLast {
            stmt,
            read: std::cell::Cell::new(Some(read)),
        });
    // Script-wide reasoning state: one reading of the script, shared by
    // every rule family and by the analysis of the SQL text it runs.
    let mut script_reasoning = state.reasoning(ScriptReasoningInputs {
        dialect_name: parse_dialect.name(),
        catalog: catalog_index,
        model_catalog,
    });
    // The SQL the script runs, analysed before any statement is read: the
    // secrets a body holds join the text's before any quote is made, a
    // statement's facts included. Its findings are placed below.
    let mut body_outcome = state.run_bodies(
        policy_config,
        script_reasoning.as_ref(),
        catalog_index,
        model_catalog,
    );
    secrets.add(&body_outcome.secrets);
    for reference in &body_outcome.secret_references {
        secrets.add(&secrets_held_at(
            script_fold,
            src,
            parse_dialect.as_ref(),
            *reference,
        ));
    }
    // Each place a variable is written where a secret's value goes: the
    // parser's, the SQL text the script runs, a value bound to it, and each
    // statement's walk.
    let mut secret_places: Vec<lexega_syntax::secrets::SecretPlace> = script
        .secret_places
        .iter()
        .chain(&body_outcome.secret_references)
        .copied()
        .chain(command_password_places(script_fold))
        .chain(bound_secret_values(
            script,
            src,
            dynamic_bodies,
            script_fold,
        ))
        .collect();
    let rule_findings = evaluate_script_families(
        ScriptRead {
            script,
            render: &read_render,
            fold: script_fold,
            dialect: parse_dialect.as_ref(),
            functions,
            relations,
            catalog: catalog_index,
            model_catalog,
            last: read_last
                .as_ref()
                .map(|read| read as &dyn ReadsLastStatement),
        },
        corpus,
        reasoning,
        script_reasoning.as_mut(),
        &mut facts_sink,
        rule_trace.as_mut(),
        &secrets,
        &mut secret_places,
    );
    if let Some(trace) = rule_trace {
        report.statement_explanations.extend(trace.explanations);
    }
    let secret_parameters = script_fold.secret_parameters(src, &secret_places);
    let changed_here = relations.changed_here;
    // The routines in force where the script ends, one list both the next
    // script's paths and its relations read. What SQL text leaves, the
    // reading of the script that runs it says.
    if let Some(carried) = carried.filter(|_| !of_run_text) {
        state.leave_for_next(carried);
        // What it leaves removed, as the paths to its end left it.
        if let Some(removed) = script_reasoning.removals_left(source_file) {
            carried.relations.earlier = removed;
        }
    }
    // Redacted view of the source for OUTPUT surfaces only (finding previews /
    // evidence / SARIF). Analysis runs on the unmasked `src` so value-pattern
    // detectors (e.g. hardcoded-AWS-key rules) still see the real credential;
    // only the quoted-back preview is masked. Offset-preserving, so the finding
    // source spans index it identically.
    let redacted_src = secrets.quote(written);
    let masked_runs = secrets.masked_runs();
    // The comments a preview leaves out: the script's, and those of the SQL
    // text it runs.
    let mut comments = quoted_comments(&script.comment_spans, &dynamic_bodies.comment_spans);
    if let Some(read) = &script.as_read {
        for comment in &mut comments {
            *comment = read.written(*comment);
        }
    }
    let quoted = QuotedSource {
        text: &redacted_src,
        comments: &comments,
        masked: &masked_runs,
        stand_ins: &render.stand_ins,
        as_read: script.as_read.as_ref(),
    };
    let placing = Placing {
        text: written,
        lines: &line_index,
        source_map: render.source_map.as_ref(),
        source_file,
        as_read: script.as_read.as_ref(),
    };
    // With `keep`, each statement's facts, and each rule finding raised on
    // its statement.
    let (statement_facts, raised) = facts_sink.take_kept().unzip();
    // End the sink's `&mut` ledger borrow. `retained_facts` is
    // `Some(_)` only in trace mode; the hot path retains nothing. The
    // trace's facts copies and rule explanations were masked as each
    // statement was read.
    let SinkTotals {
        procedure_bodies_analyzed,
        retained: retained_facts,
        lost_analysis,
        read_in_part,
    } = facts_sink.finish();

    // The statements the report's `subjects` list, in that order: a finding
    // names its statement by its place in them.
    let subject_spans: Vec<lexer::token::Span> =
        metrics.entries.values().map(|entry| entry.span).collect();
    let analyzed_text = AnalyzedText::new(src);
    let to_report = |statement, finding| {
        rule_finding_to_report_finding(
            statement,
            &analyzed_text,
            finding,
            placing,
            script_fold,
            quoted,
            &subject_spans,
        )
    };
    let mut kept = raised.map(|raised| KeptFindings {
        occurrences: raised
            .into_iter()
            .map(|(statement, finding)| {
                (
                    vec![RaisedOn::Statement(statement)],
                    to_report(statement, finding),
                )
            })
            .collect(),
        per_statement_rules: std::collections::HashSet::new(),
    });
    for (statement, finding) in rule_findings {
        report.add_finding(to_report(statement, finding));
    }
    // A model's hooks and grants run beside it: each one's statements are
    // analysed as statements of their own, placed where it is placed.
    let hooks: Vec<HookAnalysis> = render
        .config_hooks()
        .map(|hook| {
            hook_analysis(
                hook,
                render,
                policy_config,
                catalog_index,
                catalog_path,
                source_file,
                model_catalog,
                reasoning,
            )
        })
        .collect::<Result<_, _>>()?;

    // Coverage tally — the single source of truth for the statement-count
    // summary fields. Counts every statement node at every depth (top-level
    // plus all proc/func/block/control-flow bodies) from the same flatten
    // already built above for `body_regions`, so it is consistent across
    // layouts (a DML buried in IF/WHILE counts the same as a top-level one).
    //
    // Bucketing is by AST shape, mode-independent:
    //   - `OpaqueContent` / `Error` (genuine parse coverage loss) -> skipped
    //   - a compound statement's header that did not parse -> one more skipped
    //   - `Jinja*` placeholder statements                          -> jinja
    //   - `Block` (BEGIN/END grouping) is structural punctuation, not a
    //     statement -> not counted (its inner statements already are)
    //   - everything else (DML/DDL/security/control-flow)          -> analyzed
    //
    // Genuine opacity therefore surfaces in `statements_skipped` and degrades
    // confidence regardless of strict mode; control-flow scaffolding counts as
    // an analyzed statement rather than being silently dropped.
    let mut cov_analyzed = 0usize;
    let mut cov_partial = 0usize;
    let mut cov_skipped = 0usize;
    let mut cov_jinja = 0usize;
    let mut cov_in_bodies = 0usize;
    let in_body = |sp: lexer::token::Span| {
        body_regions
            .iter()
            .any(|r| sp.start >= r.start && sp.end <= r.end)
    };
    // The innermost statement holding the stand-in of a macro call the
    // render could not resolve, by where it starts: SQL text the run cannot
    // see stands in it.
    let holding_unresolved_macro: std::collections::BTreeSet<u32> = {
        let statements: Vec<lexer::token::Span> = body_flat.iter().map(|s| s.span()).collect();
        render
            .unresolved_macro_spans
            .iter()
            .filter_map(|stand_in| innermost_holding(&statements, stand_in.start as usize))
            .map(|statement| statement.start)
            .collect()
    };
    // Each choice of the template that rests on a value the run does not
    // know and may write text: by the innermost statement holding it
    // strictly inside (one at a statement's start is the template's, not
    // the statement's), else the template's own.
    let (held_choices, loose_choices) = {
        let statements: Vec<lexer::token::Span> = body_flat.iter().map(|s| s.span()).collect();
        let mut held: std::collections::BTreeMap<u32, Vec<String>> =
            std::collections::BTreeMap::new();
        let mut loose: Vec<&template::UnknownChoice> = Vec::new();
        for choice in render
            .unknown_choices
            .iter()
            .filter(|choice| choice.holds_text)
        {
            let holder = choice.output_at.and_then(|at| {
                let around: Vec<lexer::token::Span> = statements
                    .iter()
                    .filter(|span| span.start as usize != at)
                    .copied()
                    .collect();
                innermost_holding(&around, at)
            });
            match holder {
                Some(statement) => held
                    .entry(statement.start)
                    .or_default()
                    .push(choice.condition.clone()),
                None => loose.push(choice),
            }
        }
        (held, loose)
    };
    // What the analysis did not read whole: statements, headers that did not
    // parse, and statements of a string the script runs that did not parse.
    let mut unread_spans: Vec<lexer::token::Span> = dynamic_bodies.unparsed.clone();
    // The statements read whole but for SQL they run that another reading
    // of the text may read.
    let mut run_only_spans: Vec<lexer::token::Span> = Vec::new();
    for s in &body_flat {
        // Single source of truth: the exhaustive `coverage_class` classifier.
        // `Excluded` nodes (BEGIN/END grouping, GO separators) are structural
        // and not counted; their inner statements are counted on their own.
        // A statement read only up to a token the parser does not bind is
        // partial; its unread tail is the skipped node after it.
        let class = coverage_class(s);
        // A block header that did not parse is counted as skipped below.
        let headers = unparsed_spans(s);
        // Why each expression of the statement the analysis did not read
        // was not: the parser could not read it, or it names an object
        // with a value not known there.
        let unread_expressions: Vec<analyzer::IncompleteCause> =
            match class == CoverageClass::Analyzed {
                true => {
                    let mut spans = Vec::new();
                    // A name written with `IDENTIFIER(…)` is read under the
                    // values in force at the statement.
                    let values = || script_fold.enter_statement(s.span().start);
                    ir::dynamic_sql::statement_unread_expressions(s, src, &values, &mut spans);
                    spans
                        .into_iter()
                        .filter(|(span, _)| !headers.contains(span))
                        .map(|(_, cause)| cause)
                        .collect()
                }
                false => Vec::new(),
            };
        let unread_expression = !unread_expressions.is_empty();
        // Why it was not read whole: the SQL it runs, then its own text.
        let runs = body_outcome
            .runs_not_read
            .get(&(s.span().start, s.span().end));
        let mut causes: Vec<analyzer::IncompleteCause> = runs
            .into_iter()
            .flatten()
            .map(|&run| analyzer::IncompleteCause::RunNotRead { run })
            .collect();
        // An `EXEC (…)` whose argument was not read is that run: one text,
        // one cause.
        let argument_run =
            runs.is_some_and(|runs| runs.contains(&analyzer::RunUnread::ArgumentNotRead));
        if class == CoverageClass::Partial && !argument_run {
            causes.push(analyzer::IncompleteCause::OwnTextKept);
        }
        // An analyzed statement whose plan did not read text it was given,
        // that holds text the render could not produce, or an expression
        // the parser could not read.
        if class == CoverageClass::Analyzed {
            if read_in_part.contains(&s.span().start) {
                causes.push(analyzer::IncompleteCause::OwnTextKept);
            }
            if holding_unresolved_macro.contains(&s.span().start) {
                causes.push(analyzer::IncompleteCause::UnresolvedMacro);
            }
            causes.extend(unread_expressions);
            // A template choice in it rests on a value the run does not know.
            causes.extend(held_choices.get(&s.span().start).into_iter().flatten().map(
                |condition| analyzer::IncompleteCause::TemplateChoice {
                    condition: condition.clone(),
                },
            ));
        }
        causes.sort();
        causes.dedup();
        // Its own text read in part: what a comparison with another
        // reading of the statement cannot compare.
        let own_class = match class == CoverageClass::Analyzed
            && (read_in_part.contains(&s.span().start)
                || holding_unresolved_macro.contains(&s.span().start)
                || held_choices.contains_key(&s.span().start)
                || unread_expression)
        {
            true => CoverageClass::Partial,
            false => class,
        };
        let class = match own_class == CoverageClass::Analyzed && !causes.is_empty() {
            true => CoverageClass::Partial,
            false => own_class,
        };
        // Read whole but for SQL it runs, not read for a reason another
        // reading of the text may not share.
        if own_class == CoverageClass::Analyzed
            && causes.iter().any(|cause| match cause {
                analyzer::IncompleteCause::RunNotRead { run } => run.depends_on_context(),
                analyzer::IncompleteCause::TemplateChoice { .. }
                | analyzer::IncompleteCause::UnresolvedMacro
                | analyzer::IncompleteCause::NameNotKnown
                | analyzer::IncompleteCause::OwnTextKept => false,
            })
        {
            run_only_spans.push(s.span());
        }
        // A statement cut short has its unread tail reported as skipped;
        // one not read whole is reported here.
        if class == CoverageClass::Partial {
            report.incomplete.push(analyzer::IncompleteStatement {
                line_number: placing.written(s.span().start as usize).1.line,
                statement_prefix: quoted.prefix(s.span(), 60),
                extent: analyzer::IncompleteExtent::ReadInPart,
                causes,
            });
        }
        let cut = class == CoverageClass::Analyzed && script_fold.is_cut(s.span());
        let class = match cut {
            true => CoverageClass::Partial,
            false => class,
        };
        let own_class = match cut {
            true => CoverageClass::Partial,
            false => own_class,
        };
        match own_class {
            CoverageClass::Skipped | CoverageClass::Partial => unread_spans.push(s.span()),
            CoverageClass::Analyzed | CoverageClass::Jinja | CoverageClass::Excluded => {}
        }
        unread_spans.extend(headers);
        if lost_analysis.contains(&s.span().start) {
            unread_spans.push(s.span());
        }
        if class == CoverageClass::Excluded {
            continue;
        }
        if in_body(s.span()) {
            cov_in_bodies += 1;
        }
        // A header of the statement that did not parse is a piece skipped.
        if class != CoverageClass::Skipped {
            for header in unparsed_spans(s) {
                cov_skipped += 1;
                if in_body(header) {
                    cov_in_bodies += 1;
                }
            }
        }
        match class {
            CoverageClass::Skipped => cov_skipped += 1,
            CoverageClass::Jinja => cov_jinja += 1,
            CoverageClass::Analyzed => cov_analyzed += 1,
            // Partial is a recognized statement (verb + target known), so it
            // still counts toward analyzed — the dropped payload is surfaced
            // via the separate `cov_partial` tally and a confidence downgrade.
            CoverageClass::Partial => {
                cov_analyzed += 1;
                cov_partial += 1;
            }
            // Already `continue`d above; no-op keeps the match exhaustive
            // without a panic.
            CoverageClass::Excluded => {}
        }
    }
    // A statement of a string the script runs as SQL that does not parse,
    // and one of a hook.
    cov_skipped += dynamic_bodies.unparsed.len();
    cov_skipped += hooks.iter().map(|hook| hook.skipped.len()).sum::<usize>();
    // Each statement holding one of them, itself among them: a finding of
    // another analysis raised on one is not compared with this report's.
    // A statement holds one that starts and ends inside it.
    let holders = |spans: &mut Vec<lexer::token::Span>| -> std::collections::BTreeSet<(u32, u32)> {
        spans.sort_by_key(|span| (span.start, span.end));
        spans.dedup();
        body_flat
            .iter()
            .map(|s| s.span())
            .filter(|span| {
                let from = spans.partition_point(|unread| unread.start < span.start);
                spans
                    .get(from..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|unread| unread.start < span.end)
                    .any(|unread| unread.end <= span.end)
            })
            .map(|span| (span.start, span.end))
            .collect()
    };
    let holding = holders(&mut unread_spans);
    // A statement holding one whose own text was not read is that; one
    // holding only statements whose runs alone were not read is those.
    let holding_runs: Vec<lexer::token::Span> = holders(&mut run_only_spans)
        .difference(&holding)
        .map(|&(start, end)| lexer::token::Span { start, end })
        .collect();
    let holding: Vec<lexer::token::Span> = holding
        .into_iter()
        .map(|(start, end)| lexer::token::Span { start, end })
        .collect();
    for (spans, extent) in [
        (&holding, analyzer::UnreadExtent::OwnText),
        (&holding_runs, analyzer::UnreadExtent::RunOnly),
    ] {
        if !spans.is_empty() {
            report.unread_statements.extend(
                analyzed_text
                    .statements(spans)
                    .into_iter()
                    .map(|at| analyzer::UnreadStatement { at, extent }),
            );
        }
    }
    for hook in &hooks {
        report.unread_statements.extend(hook.unread.iter().cloned());
    }

    // In trace mode, populate `report.statement_traces` with the
    // per-statement fact carriers so an explain-facts surface can
    // render them. Plan types are intentionally not exposed — the
    // public schema is facts-only.
    if policy_config.traces_facts() {
        for fact in retained_facts.unwrap_or_default() {
            let span = fact
                .source_span
                .unwrap_or(lexer::token::Span { start: 0, end: 0 });
            let line_number = read_lines.get_line_number(span);
            let statement_preview = quoted.prefix(span, 80);
            let text = policy_config
                .traces_text()
                .then(|| quoted.text(span.start as usize, span.end as usize))
                .flatten()
                .map(std::borrow::Cow::into_owned);
            report.statement_traces.push(analyzer::StatementTrace {
                line_number,
                statement_preview,
                matched_rules: Vec::new(),
                evaluation_summary: None,
                evaluated_but_not_matched: Vec::new(),
                almost_matched: Vec::new(),
                rejected_summary: None,
                resolution_warnings: Vec::new(),
                facts: Some(fact),
                in_sql_text: false,
                text,
            });
        }
        report
            .statement_traces
            .append(&mut std::mem::take(&mut body_outcome.traces));
        // The statements of a text follow the statement that runs it.
        report
            .statement_traces
            .sort_by_key(|trace| (trace.line_number, trace.in_sql_text));
    }

    // PROCEDURE/FUNCTION BODY ANALYSIS: per-(procedure|function) body
    // counts folded by the sink from `ddl.procedure.body` /
    // `ddl.function.body` presence — one per `Some(body)`. CREATE
    // without parseable body and ALTER/DROP statements without bodies
    // contribute zero — they surface as `body: None` on the carrier.
    report.summary.procedure_bodies_analyzed = procedure_bodies_analyzed;
    // Body-nested statement count from the coverage tally — every node whose
    // span falls within a proc/func/DO body region (consistent with the
    // top-level partition below; both come from the same flatten).
    report.summary.statements_in_bodies = cov_in_bodies;

    // INVARIANT CHECK: Verify ledger consistency before deriving counts
    if let Err(msg) = metrics.verify_invariant() {
        eprintln!("WARNING: {}", msg);
        #[cfg(debug_assertions)]
        panic!("{}", msg);
    }

    // Statement counts from the coverage tally (single source of truth) — a
    // count of every statement node at every depth, not just top-level. The
    // ledger still drives the data-operation metrics below (tables read/
    // written, DDL/security operation counts), but the statement-coverage
    // partition is the AST tally so it stays consistent regardless of how
    // facts deduplicate or which inner statements lower to a typed plan.
    //
    // `jinja_blocks` folds the renderer's standalone-Jinja count (blocks that
    // rendered to nothing, never reaching the AST) with any residual Jinja
    // statement nodes from a partial render.
    // INVARIANT: statements_analyzed + statements_skipped + jinja_blocks == statements_parsed
    report.summary.jinja_blocks = render.jinja_blocks + cov_jinja;
    report.summary.statements_analyzed = cov_analyzed;
    report.summary.statements_partial = cov_partial;
    report.summary.statements_skipped = cov_skipped;
    report.summary.statements_parsed = cov_analyzed + cov_skipped + report.summary.jinja_blocks;
    // A template choice resting on a value the run does not know, where it
    // may write text, leaves SQL out: the render is partial. One no rendered
    // statement holds counts as one statement skipped; one a statement
    // holds reads that statement in part.
    let undecided = render
        .unknown_choices
        .iter()
        .filter(|choice| choice.holds_text)
        .count();
    report.summary.statements_skipped += loose_choices.len();
    report.summary.statements_parsed += loose_choices.len();
    // So may a hook or grant whose text the render does not know.
    let unread_hooks = render.unread_hooks().count();
    report.summary.statements_skipped += unread_hooks;
    report.summary.statements_parsed += unread_hooks;
    // And a statement a Jinja comment holds outside a dbt project.
    let commented = commented_statements(render, &policy_config.dialect);
    report.summary.statements_skipped += commented.len();
    report.summary.statements_parsed += commented.len();

    // Placeholder/taint tracking - set render completeness and baseline confidence
    let mut analysis_confidence = analyzer::ConfidenceLevel::High;
    if render.render_failed() {
        // Template present but not rendered: analysis ran on the template
        // text, so the rendered shape — and every zone classification — is
        // unknown. Never report this as a full, confident render.
        report.summary.render_completeness = analyzer::RenderCompleteness::NotRendered;
        analysis_confidence = analyzer::ConfidenceLevel::Low;
    } else if render.placeholders.total > 0 || undecided > 0 {
        // Use high_impact to determine render completeness level; a branch
        // not taken on an unknown choice leaves SQL out
        if render.placeholders.high_impact == 0 && undecided == 0 {
            report.summary.render_completeness = analyzer::RenderCompleteness::PartialLowImpactOnly;
        } else {
            report.summary.render_completeness = analyzer::RenderCompleteness::Partial;
        }
        report.summary.placeholders = Some(analyzer::PlaceholderSummary {
            total: render.placeholders.total,
            statements_impacted: 0, // Not tracked at this level yet
            high_impact: render.placeholders.high_impact,
            low_impact: render.placeholders.low_impact,
            top_sources: render.placeholders.top_sources(),
            top_kinds: render.placeholders.top_kinds(),
        });
        // Degraded confidence when high-impact placeholders present
        analysis_confidence = if render.placeholders.high_impact > 0 {
            analyzer::ConfidenceLevel::Medium
        } else {
            analyzer::ConfidenceLevel::High // Low-impact only = still high confidence
        };
    } else {
        report.summary.render_completeness = analyzer::RenderCompleteness::Full;
    }

    // Degrade confidence when SQL statements were skipped/unrecognized.
    // This captures parser/analyzer coverage loss even when rendering was complete.
    let sql_total = report.summary.statements_analyzed + report.summary.statements_skipped;
    if report.summary.statements_skipped > 0 && sql_total > 0 {
        let skipped = report.summary.statements_skipped;
        analysis_confidence = if skipped >= sql_total {
            analyzer::ConfidenceLevel::Low
        } else {
            match analysis_confidence {
                analyzer::ConfidenceLevel::High => analyzer::ConfidenceLevel::Medium,
                analyzer::ConfidenceLevel::Medium => analyzer::ConfidenceLevel::Low,
                analyzer::ConfidenceLevel::Low => analyzer::ConfidenceLevel::Low,
            }
        };
    }

    // Degrade confidence when a recognized statement's payload was only
    // partially parsed (an Unknown action / Unparsed grant shape): the verb is
    // known but some of its meaning was dropped, so we cannot claim a full
    // reading. Never escalates below the skipped-based level above.
    if report.summary.statements_partial > 0 {
        analysis_confidence = match analysis_confidence {
            analyzer::ConfidenceLevel::High => analyzer::ConfidenceLevel::Medium,
            other => other,
        };
    }

    // Degrade confidence when a statement parsed cleanly but its
    // analysis was lost afterwards, so findings it would have produced
    // were not. The coverage counts cannot express this — they are
    // defined by what the parser achieved, and the parser succeeded —
    // but confidence exists precisely to say how far the report can be
    // trusted, and a report that read nothing from a statement must not
    // claim a full reading of it.
    if !lost_analysis.is_empty() {
        let sql_total = report.summary.statements_analyzed + report.summary.statements_skipped;
        analysis_confidence = if sql_total > 0 && lost_analysis.len() >= sql_total {
            analyzer::ConfidenceLevel::Low
        } else {
            match analysis_confidence {
                analyzer::ConfidenceLevel::High => analyzer::ConfidenceLevel::Medium,
                other => other,
            }
        };
    }

    report.summary.analysis_confidence = analysis_confidence;

    // A rule reads less than it would at full depth where it reads a fact
    // analysis gives, or, in a build that reads no script along its paths,
    // a fact such a build gives.
    if !reasoning.provides_analysis() {
        let rules_limited = corpus
            .iter()
            .filter(|rule| match reasoning.fold_reader().is_some() {
                true => rule.triggers.reads_analysis(),
                false => rule.triggers.reads_reasoning(),
            })
            .count();
        if rules_limited > 0 {
            report.summary.analysis_depth = Some(analyzer::AnalysisDepth {
                rules_total: corpus.len(),
                rules_limited,
            });
        }
    }

    // Populate skipped_details for transparency.
    // Also surface skipped statements as explicit analysis limitations, so users can see
    // the full set of statements we could not analyze (not only inner-construct limitations).
    {
        // Helper: accumulate limitations per statement (merge if same line+preview).
        let mut push_analysis_limitation =
            |line_number: usize, statement_preview: String, limitation: String| {
                if let Some(existing) = report.analysis_limitations.iter_mut().find(|x| {
                    x.line_number == line_number && x.statement_preview == statement_preview
                }) {
                    existing.limitations.push(limitation);
                    existing.limitations.sort();
                    existing.limitations.dedup();
                } else {
                    report
                        .analysis_limitations
                        .push(analyzer::AnalysisLimitation {
                            line_number,
                            statement_preview,
                            limitations: vec![limitation],
                        });
                }
            };

        // Statements that parsed but whose analysis was lost afterwards.
        // These are deliberately absent from `skipped_details` and from
        // `statements_skipped`: both are parse-defined, and these parsed.
        // They surface here — the channel for "what we could not fully
        // analyze" — so the confidence drop above is explainable.
        for stmt in &body_flat {
            let stmt_span = stmt.span();
            if !lost_analysis.contains(&stmt_span.start) {
                continue;
            }
            if stmt_span.start as usize >= src.len() {
                continue;
            }
            let line_number = placing.written(stmt_span.start as usize).1.line;
            let statement_prefix = quoted.prefix(stmt_span, 60);
            report.incomplete.push(analyzer::IncompleteStatement {
                line_number,
                statement_prefix: statement_prefix.clone(),
                extent: analyzer::IncompleteExtent::NotAnalyzed,
                causes: Vec::new(),
            });
            push_analysis_limitation(
                line_number,
                statement_prefix,
                "analysis_gave_up:statement:parsed:reason=not_analyzable".to_string(),
            );
        }

        // Skipped-statement detection derives from the same `unparsed_spans`
        // that produces the summary's `statements_skipped`, over the
        // same flattened statement set (`body_flat`) — so `skipped_details` and
        // `summary.statements_skipped` agree by construction. A piece is
        // "skipped" only when it is genuine parse-coverage loss
        // (`CoverageClass::Skipped` = OpaqueContent / Error / ClauseFragment,
        // or a compound statement's header that did not parse).
        // Recognized statements with no applicable rule (transaction control,
        // DESCRIBE, SET, …) lower to a real plan and are analyzed-with-zero-
        // findings, not skipped — they must not surface here or trip strict mode.
        {
            // With the statements that do not parse of the strings the
            // script runs as SQL, each at its place in the string.
            let skipped_spans = unread
                .iter()
                .copied()
                .chain(dynamic_bodies.unparsed.iter().copied());
            let sqlcmd_lines = unread_sqlcmd_lines(&body_flat);
            for stmt_span in skipped_spans {
                // Defensive: skip statements with invalid spans
                if stmt_span.start as usize >= src.len() {
                    continue;
                }

                // O(log n) line lookup via the index built once at function entry
                // (line 698), instead of an O(offset) newline scan per skipped
                // statement — keeps the skip path linear in statement count.
                let line_number = placing.written(stmt_span.start as usize).1.line;

                // A sqlcmd command parsed: what it runs is what was not read.
                if let Some(runs) = sqlcmd_lines.get(&stmt_span.start) {
                    let statement_prefix = quoted.prefix(stmt_span, 60);
                    push_analysis_limitation(
                        line_number,
                        statement_prefix.clone(),
                        format!(
                            "analysis_gave_up:statement:skipped:reason=sqlcmd_command:runs={}:findings_extracted=false",
                            runs.as_snake_case()
                        ),
                    );
                    report.skipped_details.push(analyzer::SkippedStatement {
                        reason: analyzer::SkipReason::SqlcmdCommand(*runs),
                        statement_prefix,
                        line_number,
                        impact_category: None,
                    });
                    continue;
                }

                // `CoverageClass::Skipped` is exactly the unparsed-construct
                // bucket (OpaqueContent / Error / ClauseFragment).
                let statement_prefix = quoted.prefix(stmt_span, 60);
                let (skipped, limitation) =
                    unparsed_construct(line_number, statement_prefix.clone());
                push_analysis_limitation(line_number, statement_prefix, limitation);
                report.skipped_details.push(skipped);
            }
        }
        // Each template choice resting on a value the run does not know,
        // holding text, that no rendered statement holds, at its line.
        for branch in &loose_choices {
            let statement_prefix = match branch.kind {
                template::ChoiceKind::If => format!("{{% if {} %}}", branch.condition),
                template::ChoiceKind::Loop => format!("{{% for … in {} %}}", branch.condition),
            };
            push_analysis_limitation(
                branch.template_line,
                statement_prefix.clone(),
                "analysis_gave_up:statement:skipped:reason=template_branch:findings_extracted=false"
                    .to_string(),
            );
            report.skipped_details.push(analyzer::SkippedStatement {
                reason: analyzer::SkipReason::TemplateBranch {
                    condition: branch.condition.clone(),
                },
                statement_prefix,
                line_number: branch.template_line,
                impact_category: None,
            });
        }
        // Each statement a Jinja comment holds outside a dbt project, at its
        // line, by its first word.
        for (line, word) in commented_statements(render, &policy_config.dialect) {
            let statement_prefix = format!("{word} … in a Jinja comment");
            push_analysis_limitation(
                line,
                statement_prefix.clone(),
                "analysis_gave_up:statement:skipped:reason=jinja_comment:findings_extracted=false"
                    .to_string(),
            );
            report.skipped_details.push(analyzer::SkippedStatement {
                reason: analyzer::SkipReason::JinjaComment,
                statement_prefix,
                line_number: line,
                impact_category: None,
            });
        }
        // Each hook or grant whose text the render does not know, where it
        // is placed.
        for at in render.unread_hooks() {
            let statement_prefix = "dbt hook or grant".to_string();
            push_analysis_limitation(
                at.line,
                statement_prefix.clone(),
                "analysis_gave_up:statement:skipped:reason=hook_not_read:findings_extracted=false"
                    .to_string(),
            );
            report.skipped_details.push(analyzer::SkippedStatement {
                reason: analyzer::SkipReason::HookNotRead,
                statement_prefix,
                line_number: at.line,
                impact_category: None,
            });
        }
        // A hook's statements not read whole, at its `config(` call.
        for hook in &hooks {
            report.skipped_details.extend(hook.skipped.iter().cloned());
            report.incomplete.extend(hook.incomplete.iter().cloned());
            for limited in &hook.limited {
                for limitation in &limited.limitations {
                    push_analysis_limitation(
                        limited.line_number,
                        limited.statement_preview.clone(),
                        limitation.clone(),
                    );
                }
            }
        }
    }

    // The v1 fact-based engine exposes its explanation surface via
    // `Finding.explanation` (populated by `evaluate_rules` when
    // explain-mode is on).
    let trace_mode = policy_config.trace_mode;

    // Set trace_mode flag
    report.trace_mode = Some(trace_mode);

    // Derive all metrics from ledger (never stored, always computed).
    let derived = metrics.derive_metrics();

    // Apply derived metrics to summary. Keep the name SETS (not just the
    // counts) so the dynamic-SQL literal-body pass can union the tables read /
    // written inside executed literal bodies, then recompute the counts.
    report.subjects = derived.subjects;
    // A storage path is a value: each secret it holds is masked as the
    // report masks the text that writes it.
    facts::secrets::printing(&secrets, || {
        for object in report
            .subjects
            .iter_mut()
            .flat_map(|subject| subject.objects.iter_mut().chain(subject.reads.iter_mut()))
        {
            if let Some(printed) = facts::secrets::printed_text(object.value_at, &object.name) {
                object.name = printed;
            }
        }
    });
    // Each place's identity: the routine whose body holds its statement and
    // the statement's whole text as the report quotes it.
    report.identify_places(|span| {
        quoted
            .text(span.start as usize, span.end as usize)
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
    });
    report.summary.tables_read_names = derived.tables_read;
    report.summary.tables_read = report.summary.tables_read_names.len();
    report.summary.tables_written_names = derived.tables_written;
    report.summary.tables_written = report.summary.tables_written_names.len();
    report.summary.cross_schema = derived.cross_schema;
    report.summary.cross_database = derived.cross_database;
    report.summary.databases_accessed = derived.databases_accessed.into_iter().collect();

    report.summary.ddl_operations = derived.ddl_operations;
    report.summary.security_operations = derived.security_operations;
    report.summary.control_operations = derived.control_operations;

    // Set role context in summary
    report.summary.assumed_role = report.assumed_role.clone();

    // Recurse into static dynamic-SQL literal bodies: parse each and run the
    // full rule corpus on the inner statements, mapping findings back to the
    // literal's position in source. Appended before dedup/sort so inner
    // findings are ordered and de-duplicated alongside the rest.
    // A body's previews are quoted from the body's analysis.
    // What a statement runs goes under it, once whatever contexts run it.
    for (runner, ran) in std::mem::take(&mut body_outcome.subjects) {
        if let Some(subject) = report.subjects.iter_mut().find(|s| s.span == runner) {
            if !subject.runs.contains(&ran) {
                subject.runs.push(ran);
            }
        }
    }
    // A body's finding comes with its rendered line and column, and its
    // statement's line, in the analyzed text; it is placed in the file the
    // user wrote as any other is. With no file it names no location.
    for (runner, finding) in &mut body_outcome.findings {
        let analyzer::RuleMatch::Analysis(finding) = finding;
        finding.origin = analyzer::FindingOrigin::Body;
        if let Some(line) = finding.statement_line_number {
            finding.statement_line_number = read_lines
                .offset_at(src, line, 1)
                .map(|offset| placing.written(offset).1.line);
        }
        // The body's own statements are no subjects of this report: its
        // finding is on the statement that runs it.
        let runs_at = report.subjects.iter().position(|s| s.span == *runner);
        for evidence in &mut finding.evidence {
            evidence.set_subject(runs_at);
            let analyzer::RiskEvidence::RuleMatch {
                rendered_line_number: Some(line),
                rendered_column_number: Some(column),
                ..
            } = evidence
            else {
                continue;
            };
            let Some(offset) = read_lines.offset_at(src, *line, *column) else {
                continue;
            };
            placing.place(evidence, offset);
            if let analyzer::RiskEvidence::RuleMatch { location, .. } = evidence {
                if source_file.is_none() {
                    *location = None;
                }
            }
        }
    }
    // A body's finding is raised on the statement that runs the body and on
    // the innermost statement holding the position it is reported at (the
    // string's, where a statement before assigns it). Merged by the body's
    // own analysis, it is one place of this report.
    let statements: Vec<lexer::token::Span> = body_flat.iter().map(|s| s.span()).collect();
    for (runs, finding) in &mut body_outcome.findings {
        let mut raised_on = vec![*runs];
        raised_on.extend(
            reported_position(finding)
                .and_then(|(line, column)| read_lines.offset_at(src, line, column))
                .and_then(|offset| innermost_holding(&statements, offset))
                .filter(|holding| holding != runs),
        );
        let analyzer::RuleMatch::Analysis(found) = finding;
        found.statements = Some(analyzed_text.statements(&raised_on));
        found.merged.clear();
        if let Some(kept) = kept.as_mut() {
            kept.occurrences.push((
                raised_on.into_iter().map(RaisedOn::Statement).collect(),
                finding.clone(),
            ));
        }
    }
    report.findings.extend(
        body_outcome
            .findings
            .into_iter()
            .map(|(_, finding)| finding),
    );
    // Merge the tables read/written inside executed literal bodies into the
    // summary (set semantics dedupe against the top-level reads), then
    // recompute the counts — so `Tables Read` reflects SQL run via dynamic SQL.
    if !body_outcome.tables_read.is_empty() || !body_outcome.tables_written.is_empty() {
        report
            .summary
            .tables_read_names
            .extend(body_outcome.tables_read);
        report
            .summary
            .tables_written_names
            .extend(body_outcome.tables_written);
        report.summary.tables_read = report.summary.tables_read_names.len();
        report.summary.tables_written = report.summary.tables_written_names.len();
    }
    // A hook's finding is raised on the hook, which no statement of the
    // model's text is. The hook's statements are the report's too, after
    // the model's: each finding names the one it is on, which a policy's
    // exception scoped to objects reads.
    for (index, mut hook) in hooks.into_iter().enumerate() {
        let first = report.subjects.len();
        for finding in &mut hook.findings {
            let analyzer::RuleMatch::Analysis(finding) = finding;
            for evidence in &mut finding.evidence {
                let at = evidence.subject_index().map(|at| first + at);
                evidence.set_subject(at);
            }
        }
        report.subjects.append(&mut hook.subjects);
        if let Some(kept) = kept.as_mut() {
            kept.occurrences.extend(
                hook.findings
                    .iter()
                    .map(|finding| (vec![RaisedOn::Hook(index)], finding.clone())),
            );
        }
        report.findings.extend(hook.findings);
    }

    let per_statement_rules: std::collections::HashSet<String> = corpus
        .iter()
        .filter(|r| r.per_statement)
        .map(|r| r.id.clone())
        .collect();
    fold_findings(&mut report, &per_statement_rules);
    if let Some(kept) = kept.as_mut() {
        kept.per_statement_rules = per_statement_rules;
    }

    // Context-level entries are listed apart from findings; recount.
    report.separate_context();

    // Populate catalog_info for trust assessment: the tables each statement
    // reads, writes or targets by DDL, in the order the script names them;
    // a table a statement creates comes after what that statement names.
    let mut catalog_subjects: Vec<&analyzer::CatalogSubject> = metrics
        .entries
        .values()
        .flat_map(|e| e.catalog_subjects.iter())
        .collect();
    catalog_subjects.sort_by_key(|subject| subject.script_order());
    report.catalog_info = build_catalog_info(
        catalog_index,
        catalog_path,
        &catalog_subjects,
        script_fold,
        relations,
    );

    // Validate invariants in debug builds
    #[cfg(debug_assertions)]
    {
        if let Err(errors) = report.validate() {
            eprintln!("⚠️  Risk report validation failed:");
            for error in &errors {
                eprintln!("  - {}", error);
            }
            eprintln!("⚠️  Report may be incorrect - please file a bug report");
        }
    }

    // Each trace explanation's preview, quoted as every preview is.
    for explanation in &mut report.statement_explanations {
        if let Some(sp) = explanation.source_span {
            explanation.statement_preview = quoted.statement_preview(sp);
        }
    }
    // What it leaves for the text after, where one of its statements
    // changed a relation; the relations it found stand otherwise.
    report.relations_left = given.filter(|_| changed_here);

    Ok((
        report,
        kept.map(|kept| (statement_facts.unwrap_or_default(), kept)),
        QuotedText {
            masked_runs,
            comments,
            secret_parameters,
        },
    ))
}

/// Map a built-in rule corpus load failure to the `RiskError` surface
/// used by every public `analyze_risk*` entry point. Strictly an
/// invariant-violation arm — the YAML is `include_str!`d at compile
/// time, so this path only fires on a malformed build artifact —
/// surfaced as a typed error rather than a panic so customers / IDEs
/// see a structured diagnostic instead of a stack trace.
fn builtin_load_failure_to_risk_error(err: rules::LoadError) -> analyzer::RiskError {
    analyzer::RiskError::AnalysisError(format!(
        "built-in rule corpus failed to load (build artifact bug): {}",
        err
    ))
}

/// Like [`builtin_load_failure_to_risk_error`] but for the
/// `analyze_*_facts` entry points which return `error::ParseError`
/// rather than `RiskError`. Uses [`error::ParseErrorKind::Internal`]
/// — semantically "internal parser error" but the slot fits the
/// invariant-violation contract (build-time programming error).
#[doc(hidden)]
pub fn builtin_load_failure_to_parse_error(err: rules::LoadError) -> error::ParseError {
    error::ParseError::new(
        lexer::Span::default(),
        error::ParseErrorKind::Internal {
            message: format!(
                "built-in rule corpus failed to load (build artifact bug): {}",
                err
            ),
        },
    )
}
