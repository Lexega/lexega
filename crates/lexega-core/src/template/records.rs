// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Records a substitution or render pass leaves behind: the placeholders
//! it inserted for values it could not resolve, and the dependencies it
//! discovered.

/// Kind of placeholder inserted during rendering
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceholderKind {
    /// Table/view reference that couldn't be resolved
    Relation,
    /// Column name(s) from introspection
    Column,
    /// Schema name
    Schema,
    /// Result of run_query or similar
    QueryResult,
    /// Adapter method call (e.g., adapter.get_columns_in_relation)
    AdapterCall,
    /// Environment variable
    EnvVar,
    /// dbt var() reference
    Var,
    /// Invocation context (run_started_at, etc.)
    InvocationContext,
    /// Unrecognized filter or test, or a function dbt defines that the
    /// renderer does not compute, that rendered with a lenient fallback
    /// value instead of failing
    UnknownConstruct,
    /// A call of a macro that neither the project, its packages, dbt nor
    /// Jinja defines, which dbt refuses to compile. Its stand-in is SQL
    /// text the run cannot see: an expression read as an unknown value,
    /// text where a statement starts read as a statement not parsed.
    UnresolvedMacro,
    /// Undefined Jinja variable interpolation (`{{ user_input }}`) — a template
    /// hole where a value splices in at run time. Rendered as a placeholder
    /// sentinel rather than an empty string so downstream analysis sees the
    /// injected value, not a benign blank.
    UndefinedVar,
}

impl PlaceholderKind {
    /// Whether a placeholder of this kind stands for SQL text the run cannot
    /// see, not for a value or a name in the SQL around it.
    pub fn stands_for_sql_text(&self) -> bool {
        match self {
            // What a macro nothing defines writes may be any SQL
            Self::UnresolvedMacro => true,
            // A relation, a column or a schema: a name in the SQL
            Self::Relation | Self::Column | Self::Schema => false,
            // What a query, an adapter's method, the environment, a variable
            // or the invocation gives: a value
            Self::QueryResult
            | Self::AdapterCall
            | Self::EnvVar
            | Self::Var
            | Self::InvocationContext => false,
            // A value an expression gives
            Self::UnknownConstruct | Self::UndefinedVar => false,
        }
    }
}

/// Record of a placeholder inserted during rendering
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderRecord {
    /// Unique ID for this placeholder (used in sentinel token)
    pub placeholder_id: u32,
    /// Kind of placeholder
    pub kind: PlaceholderKind,
    /// Macro/function that required the placeholder
    pub origin: String,
    /// Position in source template
    pub source_position: usize,
    /// Each place the producing stage wrote it, as byte spans of its
    /// output, in order: none where it was not written (a value a choice
    /// rests on, or one in a branch not rendered), zero-width where an
    /// expression rendered nothing for it.
    pub emissions: Vec<crate::lexer::token::Span>,
    /// The text written for it; `None` for one never written as text.
    pub stand_in: Option<String>,
    /// The template text it stands in for, as written (the call
    /// `ref('orders')`): a report quotes it in place of the stand-in.
    /// `None` where the output holds the template's own text, or the text
    /// it stands for is not written in the template.
    pub written: Option<String>,
}

impl PlaceholderRecord {
    /// The spans it was written as that hold text.
    pub fn written_spans(&self) -> impl Iterator<Item = crate::lexer::token::Span> + '_ {
        self.emissions
            .iter()
            .copied()
            .filter(|span| span.end > span.start)
    }
}

/// Kind of dbt dependency discovered during rendering
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyKind {
    /// ref('model') - model-to-model reference
    Ref {
        model_name: String,
        /// Package name for cross-project refs: ref('package', 'model')
        package: Option<String>,
    },
    /// source('source_name', 'table_name') - source table reference
    Source {
        source_name: String,
        table_name: String,
    },
    /// var('name') - variable reference
    Var {
        name: String,
        default_value: Option<String>,
    },
    /// A `ref(...)` or `source(...)` whose name the run does not know: an
    /// argument holds a value it does not know.
    NotNamed { function: NamingFunction },
}

/// The function a relation's name is given to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamingFunction {
    Ref,
    Source,
}

/// Record of a dbt dependency discovered during rendering
///
/// Unlike AST-based extraction, this captures the *actual evaluated* values
/// at render time, including dynamic refs like `{{ ref(model_var) }}`.
#[derive(Debug, Clone)]
pub struct DependencyRecord {
    /// Kind and details of the dependency
    pub kind: DependencyKind,
    /// The resolved table/value name (what was emitted to SQL)
    pub resolved_name: String,
    /// Source position where this was found in the template
    pub source_position: usize,
    /// Rendered position where this was emitted in output
    pub rendered_position: usize,
}
