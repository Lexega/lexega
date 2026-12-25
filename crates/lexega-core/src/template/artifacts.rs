// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The product of preparing one source for analysis: the text to analyze
//! plus everything the report needs to describe how faithfully that text
//! was produced.

use crate::analyzer::PlaceholderStats;
use crate::template::records::{DependencyRecord, PlaceholderRecord};
use crate::template::source_map::SourceMap;

/// The product of rendering one source for analysis: the text to analyze
/// plus everything the report needs to describe how faithfully that text
/// was produced. Analysis entry points consume this whole — the text and
/// its provenance can never be paired wrong.
#[derive(Debug, Clone, Default)]
pub struct RenderArtifacts {
    /// The SQL to analyze — rendered output, or the original text when no
    /// template was present (or rendering failed).
    pub sql: String,
    /// How the analysis reads `{{`, `{%` and `{#` in `sql`: as Jinja blocks,
    /// but in a text that is not Jinja ([`Self::not_jinja`]).
    pub jinja_delimiters: crate::lexer::JinjaDelimiters,
    /// Rendered-line → template-line provenance; `None` when no render
    /// happened (an empty map and `None` resolve identically).
    pub source_map: Option<SourceMap>,
    /// Standalone Jinja blocks that rendered to nothing.
    pub jinja_blocks: usize,
    /// Placeholder confidence counts (unresolved refs / vars / macros).
    pub placeholders: PlaceholderStats,
    /// Byte-spans of unresolved-placeholder text in `sql`. Only spans whose
    /// coordinates are valid in `sql` are ever attached (a later rewrite
    /// invalidates earlier offsets — see
    /// [`Self::extend_placeholder_spans_if_current`]). The parser consumes
    /// these so a credential value that is a rendered placeholder is not
    /// reported as a hardcoded literal.
    pub placeholder_spans: Vec<crate::lexer::token::Span>,
    /// Each run of `sql` that stands in for template text, with that text as
    /// written (`ref('orders')`), in order: a report quotes the template's
    /// text in its place.
    pub stand_ins: Vec<(crate::lexer::token::Span, String)>,
    /// Those of `placeholder_spans` that are the stand-in of a macro call
    /// the render could not resolve (`PlaceholderKind::UnresolvedMacro`),
    /// in order: SQL text the run cannot see stands at each. Analysis reads
    /// a name there as an unknown value, and the statement holding one as
    /// read in part.
    pub unresolved_macro_spans: Vec<crate::lexer::token::Span>,
    /// Those of `placeholder_spans` that a variable the run has no value
    /// for writes in the SQL text: a substitution marker written as its
    /// name (`${region}`, `&region`), an `env_var()` or `var()` it cannot
    /// give, an undefined template variable. Analysis reads a name there
    /// as a variable whose value it does not know, never as a column.
    pub unresolved_variable_spans: Vec<crate::lexer::token::Span>,
    /// Dependencies captured during rendering (refs, sources).
    pub dependencies: Vec<DependencyRecord>,
    /// A template was present but was not rendered: `sql` is the template
    /// text, the report must say NotRendered, and the message says why.
    pub render_error: Option<String>,
    /// What the run does in the session beside `sql`: a hook's SQL, a
    /// query the template runs while it renders, a seed it loads. Read for
    /// what it writes.
    pub session_sql: Vec<SessionSql>,
    /// The values the render read from the run's environment: analysis
    /// reads `sql` as written, and every report of it masks each where
    /// `sql` uses it as a value, inside a string or as a number.
    pub withheld: WithheldTexts,
    /// The files of the macros the render called, at any depth, each once,
    /// as the loader of their macros named them; none for a macro whose
    /// loader named no file.
    pub macro_files: Vec<String>,
    /// Each choice of the template (an `if`, a loop over a sequence) that
    /// rests on a value the run does not know, once per place in the
    /// template.
    pub unknown_choices: Vec<UnknownChoice>,
    /// The Jinja comments of a template outside a dbt project: text the
    /// render removes, which a client that does not read Jinja runs. Its
    /// statements are SQL that may run, which the analysis does not see.
    pub jinja_comments: Option<JinjaComments>,
}

/// The Jinja comments of a template outside a dbt project: the template's
/// text, and the span of each whole `{# … #}` in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JinjaComments {
    pub template: String,
    pub comments: Vec<crate::lexer::token::Span>,
}

/// A choice of a template that rests on a value the run does not know
/// ([`RenderArtifacts::unknown_choices`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownChoice {
    /// Where in the rendered SQL the text the choice may write would
    /// stand; inside a macro, where the outermost call's text is written.
    /// `None` inside a `{% set %}` block, whose text is written wherever
    /// the value is.
    pub output_at: Option<usize>,
    /// The template line (1-based) of the text it may write.
    pub template_line: usize,
    /// The condition, or the sequence, as written.
    pub condition: String,
    pub kind: ChoiceKind,
    /// Whether a branch it did not take, or the loop's body, holds text:
    /// SQL that may run, which the analysis does not see.
    pub holds_text: bool,
}

/// What a template's choice is ([`UnknownChoice`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceKind {
    /// An `if` / `elif` chain.
    If,
    /// A loop over a sequence.
    Loop,
}

/// Where a render's SQL text holds text the run cannot see, by what wrote
/// it ([`RenderArtifacts::holes`]); none for text no render wrote.
#[derive(Debug, Clone, Copy, Default)]
pub struct TemplateHoles<'a> {
    /// The stand-ins of macro calls the render could not resolve, in
    /// order ([`RenderArtifacts::unresolved_macro_spans`]).
    pub macros: &'a [crate::lexer::token::Span],
    /// The names written for variables the run has no value for, in order
    /// ([`RenderArtifacts::unresolved_variable_spans`]).
    pub variables: &'a [crate::lexer::token::Span],
}

/// The values a run read from its environment. A report masks each where
/// the SQL text uses it as a value, and in a message that quotes the text
/// a template renders ([`Self::mask`]). A text is found ASCII case aside; a
/// text of one or two characters only where it stands as a word of its
/// own, not inside a longer run of letters, digits and `_`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WithheldTexts {
    /// Each non-empty, none twice, in order.
    texts: std::sync::Arc<[String]>,
}

/// Texts this long or shorter are masked only as words of their own.
const SHORT_WITHHELD: usize = 2;

impl WithheldTexts {
    /// `texts`; the empty text, which holds nothing, left out.
    pub fn new(texts: impl IntoIterator<Item = String>) -> Self {
        let texts: std::collections::BTreeSet<String> =
            texts.into_iter().filter(|text| !text.is_empty()).collect();
        Self {
            texts: texts.into_iter().collect(),
        }
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.texts.is_empty()
    }

    /// These texts and `other`'s.
    pub fn union(&self, other: &Self) -> Self {
        if other.is_empty() || self == other {
            return self.clone();
        }
        Self::new(self.texts.iter().chain(other.texts.iter()).cloned())
    }

    /// The span of each occurrence of one of the texts in `text`, in
    /// source order; two may overlap.
    pub(crate) fn spans_in(&self, text: &str) -> Vec<crate::lexer::token::Span> {
        let haystack = text.as_bytes();
        let mut spans = Vec::new();
        for withheld in self.texts.iter() {
            let needle = withheld.as_bytes();
            let short = withheld.chars().count() <= SHORT_WITHHELD;
            let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
            let mut from = 0;
            while from + needle.len() <= haystack.len() {
                let end = from + needle.len();
                let found = haystack[from..end].eq_ignore_ascii_case(needle)
                    && (!short
                        || ((from == 0 || !word(haystack[from - 1]) || !word(needle[0]))
                            && (end == haystack.len()
                                || !word(haystack[end])
                                || !word(needle[needle.len() - 1]))));
                if found {
                    spans.push(crate::lexer::token::Span {
                        start: from as u32,
                        end: end as u32,
                    });
                }
                from += 1;
            }
        }
        spans.sort_by_key(|span| (span.start, span.end));
        spans
    }

    /// `text`, a message that quotes the text a template renders, with
    /// each run of occurrences of the texts printed as one mask, `****`,
    /// whatever its length; borrowed where none occurs.
    pub fn mask<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        if self.is_empty() {
            return std::borrow::Cow::Borrowed(text);
        }
        let mut runs: Vec<crate::lexer::token::Span> = Vec::new();
        for span in self.spans_in(text) {
            match runs.last_mut() {
                Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
                Some(_) | None => runs.push(span),
            }
        }
        crate::facts::secrets::masked_fixed(text, 0, text.len(), &runs)
    }
}

/// What a run does in the session beside the text a template renders
/// ([`RenderArtifacts::session_sql`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSql {
    /// SQL, by its text.
    Read(String),
    /// A pre-hook or post-hook a model is given, a grant its `grants`
    /// config runs after it is built, or a query a macro runs while the
    /// model or one of its hooks renders, by its text, the values in that text
    /// the render does not know (`placeholders`, placed in `sql`), where in
    /// the model's template it is placed (the `config(` call that gives it,
    /// or the model's first line), and when it runs. Its statements are
    /// analysed as statements of their own, their findings placed there.
    Hook {
        sql: String,
        placeholders: Vec<crate::template::records::PlaceholderRecord>,
        at: crate::analyzer::TextPosition,
        timing: HookTiming,
    },
    /// SQL whose text the render does not know.
    Unread,
    /// A hook or grant the model is given whose text the render does not
    /// know, where in the model's template it is placed: SQL that runs
    /// beside the model, not read.
    UnreadHook { at: crate::analyzer::TextPosition },
    /// A seed loaded into the table of this name, in whatever schema:
    /// every column of it.
    Seed(String),
}

/// When a model's hook runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookTiming {
    /// Before the model is built: a `pre_hook`.
    Pre,
    /// After the model is built: a `post_hook`.
    Post,
}

/// A hook or grant a model is given ([`SessionSql::Hook`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigHook<'a> {
    pub sql: &'a str,
    /// The values in `sql` the render does not know, placed in it.
    pub placeholders: &'a [crate::template::records::PlaceholderRecord],
    pub at: crate::analyzer::TextPosition,
    pub timing: HookTiming,
}

impl ConfigHook<'_> {
    /// Whether `other`, a hook of the model on either side of a change, is
    /// this hook: it runs the same SQL at the same time, wherever the call
    /// that gives it is.
    pub fn is(&self, other: &ConfigHook<'_>) -> bool {
        (self.timing, self.sql) == (other.timing, other.sql)
    }
}

/// Map render placeholder records to lexer spans — byte offsets in the
/// producing stage's output text.
pub fn record_spans(records: &[PlaceholderRecord]) -> Vec<crate::lexer::token::Span> {
    records
        .iter()
        .flat_map(|record| record.emissions.iter().copied())
        .collect()
}

impl RenderArtifacts {
    /// Source with no template involved: analyzed as-is, full confidence.
    pub fn raw(sql: String) -> Self {
        Self {
            sql,
            ..Self::default()
        }
    }

    /// Attach placeholder spans from `records` when `produced_sql` — the
    /// text those record offsets index — is byte-identical to the text
    /// analysis will parse (`self.sql`). A later stage's rewrite makes
    /// earlier offsets stale, so spans attach only from the stage whose
    /// output IS the analyzed text; on mismatch the spans are dropped and
    /// the placeholders count only toward confidence.
    pub fn extend_placeholder_spans_if_current(
        &mut self,
        produced_sql: &str,
        records: &[PlaceholderRecord],
    ) {
        if self.sql == produced_sql {
            self.attach_placeholder_spans(records);
        }
    }

    /// Unconditional variant of
    /// [`Self::extend_placeholder_spans_if_current`]: the caller asserts
    /// `records` index `self.sql` (e.g. it just assigned `sql` from the
    /// producing stage's output).
    pub fn attach_placeholder_spans(&mut self, records: &[PlaceholderRecord]) {
        self.placeholder_spans.extend(record_spans(records));
        // A stand-in rendered into text the output does not hold is not
        // placed, and stands nowhere.
        self.unresolved_macro_spans.extend(
            records
                .iter()
                .filter(|record| {
                    record.kind == crate::template::records::PlaceholderKind::UnresolvedMacro
                })
                .flat_map(PlaceholderRecord::written_spans),
        );
        self.unresolved_macro_spans
            .sort_by_key(|span| (span.start, span.end));
        self.unresolved_variable_spans.extend(
            records
                .iter()
                .filter(|record| {
                    use crate::template::records::PlaceholderKind as K;
                    match record.kind {
                        K::EnvVar | K::Var | K::UndefinedVar => true,
                        K::Relation
                        | K::Column
                        | K::Schema
                        | K::QueryResult
                        | K::AdapterCall
                        | K::InvocationContext
                        | K::UnknownConstruct
                        | K::UnresolvedMacro => false,
                    }
                })
                .flat_map(PlaceholderRecord::written_spans),
        );
        self.unresolved_variable_spans
            .sort_by_key(|span| (span.start, span.end));
        self.stand_ins.extend(records.iter().flat_map(|record| {
            record.written.iter().flat_map(move |written| {
                record
                    .written_spans()
                    .map(move |span| (span, written.clone()))
            })
        }));
        self.stand_ins
            .sort_by_key(|(span, _)| (span.start, span.end));
    }

    /// Drop every placeholder span: a rewrite of `sql` left them stale.
    pub fn clear_placeholder_spans(&mut self) {
        self.placeholder_spans.clear();
        self.stand_ins.clear();
        self.unresolved_macro_spans.clear();
        self.unresolved_variable_spans.clear();
    }

    /// These artifacts as the analysis of `script`, the parse of `sql`, reads
    /// them: the text and the places in it that the script's spans are of
    /// ([`crate::ast::AstScript::text`]). A report quotes and places `sql`.
    pub fn read_as(&self, script: &crate::ast::AstScript) -> std::borrow::Cow<'_, Self> {
        let Some(read) = &script.as_read else {
            return std::borrow::Cow::Borrowed(self);
        };
        let spans = |spans: &[crate::lexer::token::Span]| script.read_spans(spans).into_owned();
        std::borrow::Cow::Owned(Self {
            sql: read.text().to_string(),
            placeholder_spans: spans(&self.placeholder_spans),
            unresolved_macro_spans: spans(&self.unresolved_macro_spans),
            unresolved_variable_spans: spans(&self.unresolved_variable_spans),
            ..self.clone()
        })
    }

    /// Where the render wrote text the run cannot see, as analysis reads it.
    pub fn holes(&self) -> TemplateHoles<'_> {
        TemplateHoles {
            macros: &self.unresolved_macro_spans,
            variables: &self.unresolved_variable_spans,
        }
    }

    /// Template present but not rendered — analysis proceeds on the
    /// template text and the report says NotRendered.
    pub fn not_rendered(template_text: String, why: String) -> Self {
        Self {
            sql: template_text,
            render_error: Some(why),
            ..Self::default()
        }
    }

    /// A text that holds `{{`, `{%` or `{#` but is not Jinja (a tag or
    /// expression that does not parse, a block not closed), read as SQL in
    /// `dialect`, those as text. Where each of them is inside a SQL string
    /// or comment, the text is no template, read as any SQL is; where one
    /// stands in the SQL itself, it is a template that does not render
    /// ([`Self::template_not_jinja`]), with `why`.
    pub fn not_jinja(text: String, why: String, dialect: &dyn crate::dialect::Dialect) -> Self {
        let tokens =
            crate::lexer::tokenize_with_jinja(&text, dialect, crate::lexer::JinjaDelimiters::Text)
                .tokens;
        let strings = super::spans::string_spans(&tokens);
        let comments = super::spans::comment_spans(&tokens);
        let in_sql = ["{{", "{%", "{#"]
            .into_iter()
            .flat_map(|mark| text.match_indices(mark).map(|(at, _)| at))
            .any(|at| {
                !super::spans::in_spans(at, &strings) && !super::spans::in_spans(at, &comments)
            });
        match in_sql {
            true => Self::template_not_jinja(text, why),
            false => Self {
                sql: text,
                jinja_delimiters: crate::lexer::JinjaDelimiters::Text,
                ..Self::default()
            },
        }
    }

    /// A template whose text is not Jinja, not rendered: analysis reads the
    /// text as SQL, `{{`, `{%` and `{#` as text, and the report says
    /// NotRendered, with `why`.
    pub fn template_not_jinja(text: String, why: String) -> Self {
        Self {
            sql: text,
            render_error: Some(why),
            jinja_delimiters: crate::lexer::JinjaDelimiters::Text,
            ..Self::default()
        }
    }

    /// True when a template was present but analysis fell back to the
    /// template text.
    pub fn render_failed(&self) -> bool {
        self.render_error.is_some()
    }

    /// The text `hook`, one of [`Self::config_hooks`], runs, analysed as a
    /// script of its own: its values the render does not know placed in it,
    /// and what this render withholds withheld.
    pub fn hook_text(&self, hook: &ConfigHook<'_>) -> RenderArtifacts {
        let mut text = RenderArtifacts {
            sql: hook.sql.to_string(),
            withheld: self.withheld.clone(),
            ..RenderArtifacts::default()
        };
        text.attach_placeholder_spans(hook.placeholders);
        text
    }

    /// The hooks and grants the model is given, in the order of
    /// [`Self::session_sql`].
    pub fn config_hooks(&self) -> impl Iterator<Item = ConfigHook<'_>> {
        self.session_sql.iter().filter_map(|run| match run {
            SessionSql::Hook {
                sql,
                placeholders,
                at,
                timing,
            } => Some(ConfigHook {
                sql,
                placeholders,
                at: *at,
                timing: *timing,
            }),
            SessionSql::Read(_)
            | SessionSql::Unread
            | SessionSql::UnreadHook { .. }
            | SessionSql::Seed(_) => None,
        })
    }

    /// Where the hooks and grants the model is given whose text the render
    /// does not know are placed, in the order of [`Self::session_sql`].
    pub fn unread_hooks(&self) -> impl Iterator<Item = crate::analyzer::TextPosition> + '_ {
        self.session_sql.iter().filter_map(|run| match run {
            SessionSql::UnreadHook { at } => Some(*at),
            SessionSql::Read(_)
            | SessionSql::Hook { .. }
            | SessionSql::Unread
            | SessionSql::Seed(_) => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::WithheldTexts;

    // A text is masked wherever it occurs, ASCII case aside; one of one or
    // two characters only where it stands as a word of its own; the empty
    // text never.
    #[test]
    fn withheld_texts_are_masked_wherever_they_occur() {
        let withheld =
            WithheldTexts::new(["s3cr3tValue", "Y", "", "-1"].into_iter().map(String::from));
        assert_eq!(
            withheld.mask("WHERE a = 's3cr3tValue' OR b = S3CR3TVALUE || 'xs3cr3tvaluex'"),
            "WHERE a = '****' OR b = **** || 'x****x'"
        );
        assert_eq!(
            withheld.mask("SELECT YEAR(d), y, 'Y' FROM t_y WHERE n = -1 OR m = x-1"),
            "SELECT YEAR(d), ****, '****' FROM t_y WHERE n = **** OR m = x****"
        );
        assert_eq!(withheld.mask("no occurrence"), "no occurrence");
        assert!(WithheldTexts::new([String::new()]).is_empty());
    }

    // Occurrences that overlap print as one mask; line breaks are kept.
    #[test]
    fn overlapping_occurrences_print_as_one_mask() {
        let withheld = WithheldTexts::new(["abab".to_string()]);
        assert_eq!(withheld.mask("xababab\ny"), "x****\ny");
        assert_eq!(
            withheld.spans_in("ababab").len(),
            2,
            "both occurrences are found"
        );
    }
}
