// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for `CREATE / ALTER FUNCTION`.
//!
//! Sibling-tier fact analogous to [`super::ProcedurePlan`]: typed
//! projection of the AST that downstream `derive_facts_from_function_plan`
//! folds into a public `StatementFacts.ddl.function` carrier.
//!
//! The carrier is intentionally **structural**, not verdict-shaped:
//!
//! - `create_body.statement_kinds` — a closed enum of nested SQL
//!   statement forms reached by the body (recursive). Names what the
//!   SQL says, never the rule's interpretation.
//! - `alter_actions` — typed Vec of [`AstAlterFunctionActionKind`]
//!   discriminators. `SetProperties` carries the property-key set;
//!   other variants carry no kind-specific sub-facts today (room to
//!   grow additively).
//!
//! UDF-* rules predicate against the structural carrier; no fact field
//! is a renamed rule verdict.

use super::ddl_plan::CreateDisposition;
use crate::ast::{
    AstAlterFunction, AstAlterFunctionActionKind, AstAlteredRoutine, AstCreateFunctionStmt,
    AstCreateTableFunctionStmt, AstDefinitionVerb, AstDrop, AstFunctionDefinition, AstStmt, NodeId,
};
use crate::context::node_metadata::IdentKey;
use crate::ir::dynamic_sql::{
    collect_inner_stmts_from_expr, parameter_keys, push_sql_run, push_sql_runs_held_in_values,
    DynamicSqlCallIr,
};
use crate::lexer::token::Span;

#[derive(Debug, Clone)]
pub struct FunctionPlan {
    pub action: FunctionAction,
    pub target: Option<FunctionTarget>,
    pub options: FunctionOptions,
    /// Some only for a statement that defines the body (`CREATE`, or a
    /// T-SQL `ALTER` restating it) and only when the body was parseable.
    pub create_body: Option<FunctionBodyShape>,
    /// Non-empty only for an `ALTER` of a function's properties.
    pub alter_actions: Vec<FunctionAlterActionShape>,
    /// MySQL `DEFINER =` security context, when present on a CREATE.
    /// The body runs under this account's privileges.
    pub definer: Option<crate::ir::DefinerLowered>,
    /// The rights the function's body runs with, as a statement that
    /// defines it or an `ALTER` that sets them writes them; `None` where it
    /// writes none.
    pub runs_as: Option<crate::ast::ExecuteAsMode>,
    /// The shared library a function's native code is read from, the
    /// string's value: MySQL `SONAME 'lib'`, or the object file a
    /// PostgreSQL `LANGUAGE C` function names (`AS 'obj_file'`).
    pub loadable_library: Option<(String, Span)>,
    /// The symbol a `LANGUAGE C` function runs in `loadable_library`, the
    /// string's value (`AS 'obj_file', 'link_symbol'`); `None` where none is
    /// written.
    pub link_symbol: Option<(String, Span)>,
    /// The language a `CREATE FUNCTION` names, in lower case (`python`,
    /// `javascript`), or `sql` where it names none; `None` for ALTER, DROP
    /// and a loadable function.
    pub language: Option<String>,
    /// The files a Hive-style function's `USING { JAR | FILE | ARCHIVE }`
    /// names, each with its URI's span.
    pub resources: Vec<(crate::ast::AstResourceKind, Span)>,
    /// The code a stage holds that a Snowflake function runs.
    pub staged: StagedCode,
    /// The principal `ALTER FUNCTION … [SET] OWNER TO <principal>` makes the
    /// function's owner; `None` for any other statement.
    pub(crate) new_owner: Option<super::privilege_plan::PrivilegeGrantee>,
    /// The name `ALTER FUNCTION … RENAME TO` gives the function.
    pub renamed_to: Option<FunctionTarget>,
    pub node_id: NodeId,
    pub span: Span,
}

/// The code a stage holds that a Snowflake routine runs: each file its
/// `IMPORTS` names, its `HANDLER` and each of its `PACKAGES`, each string's
/// value with where it is written.
#[derive(Debug, Clone, Default)]
pub struct StagedCode {
    pub imports: Vec<(String, Span)>,
    pub handler: Option<(String, Span)>,
    pub packages: Vec<(String, Span)>,
}

impl StagedCode {
    /// The code `handler` and `libraries`, a routine's strings as written
    /// in `source`, name.
    pub(crate) fn lower(
        handler: Option<Span>,
        libraries: &crate::ast::AstRoutineLibraries,
        source: &str,
    ) -> Self {
        let value = |span: Span| {
            (
                crate::ir::span_extract::literal_value_or_text(
                    source
                        .get(span.start as usize..span.end as usize)
                        .unwrap_or(""),
                ),
                span,
            )
        };
        Self {
            imports: libraries.imports.iter().map(|&span| value(span)).collect(),
            handler: handler.map(value),
            packages: libraries.packages.iter().map(|&span| value(span)).collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunctionAction {
    Create,
    Alter,
    /// PostgreSQL's `ALTER ROUTINE`: of a function, a procedure or an
    /// aggregate.
    AlterRoutine,
    Drop,
    /// PostgreSQL's `DROP ROUTINE`: of a function, a procedure or an
    /// aggregate.
    DropRoutine,
}

#[derive(Debug, Clone)]
pub struct FunctionTarget {
    pub name: String,
    pub schema: Option<String>,
    pub db: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionOptions {
    /// What the statement does where the object exists.
    pub disposition: CreateDisposition,
    pub if_exists: bool,
    /// `TEMP` / `TEMPORARY`.
    pub temporary: bool,
    /// Snowflake `SECURE`.
    pub secure: bool,
    /// A drop's `CASCADE`.
    pub cascade: bool,
    /// A drop's `RESTRICT`.
    pub restrict: bool,
}

/// Structural projection of a CREATE FUNCTION body.
#[derive(Debug, Clone, Default)]
pub struct FunctionBodyShape {
    pub statement_kinds: Vec<FunctionBodyStatementKindIr>,
    /// Total count of leaf statements reached in the function body,
    /// recursive across `BEGIN`/`IF`/`WHILE`/`FOR`/`LOOP`/`REPEAT`/
    /// `CASE`/`TRY-CATCH`. Sibling to
    /// [`super::procedure_plan::ProcedureBodyShape::statements_count`].
    pub statements_count: usize,
    /// Typed dynamic-SQL call sites reached anywhere in the function
    /// body. Mirror of
    /// [`super::procedure_plan::ProcedureBodyShape::dynamic_sql_calls`].
    pub dynamic_sql_calls: Vec<DynamicSqlCallIr>,
    /// The named, typed parameters, as written.
    pub arguments: Vec<super::policy_plan::MaskingArgumentIr>,
    /// The expression a body of one `RETURN <expr>` returns (a Databricks
    /// SQL function).
    pub returns: Option<Box<crate::ast::AstExpr>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunctionBodyStatementKindIr {
    /// `EXECUTE IMMEDIATE <expr>` — the SQL surface for dynamic SQL.
    ExecuteImmediate,
}

/// Typed projection of a single `ALTER FUNCTION … <action>`.
#[derive(Debug, Clone)]
pub struct FunctionAlterActionShape {
    pub kind: FunctionAlterActionKindIr,
    /// Some iff `kind == SetProperties`.
    pub properties: Option<FunctionPropertiesShape>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunctionAlterActionKindIr {
    Rename,
    SetSecure,
    UnsetSecure,
    SetProperties,
    UnsetProperties,
    SetTag,
    UnsetTag,
    SetApiIntegration,
    SetHeaders,
    SetContextHeaders,
    SetMaxBatchRows,
    SetCompression,
    SetRequestTranslator,
    SetResponseTranslator,
    OwnerTo,
    SetCharacteristics,
    SetSchema,
    DependsOnExtension,
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionPropertiesShape {
    pub keys: Vec<FunctionPropertyKeyIr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunctionPropertyKeyIr {
    ExternalAccessIntegrations,
    Secrets,
    LogLevel,
    TraceLevel,
    Comment,
    Other,
}

/// Lower a typed [`AstCreateFunctionStmt`] into a [`FunctionPlan`].
pub fn lower_create_function_to_function_plan(
    s: &AstCreateFunctionStmt,
    source: &str,
    synonyms: &crate::ir::dynamic_sql::ScriptSynonyms,
    reasoning: &dyn crate::facts::reasoning::ScriptReasoning,
) -> FunctionPlan {
    let parameters = parameter_keys(s.params().iter().map(|p| p.name_span), source);
    let routine = s.routine();
    let routine_stmt;
    let body =
        match super::procedure_plan::parsed_body(s.body().and_then(|body| body.stmt.as_deref())) {
            Some(b) => Some((b, std::slice::from_ref(b))),
            None if s.statements().is_empty() => None,
            None => {
                // The body's classifier is seeded with the routine itself,
                // whose body is the statement list.
                routine_stmt = AstStmt::CreateFunction(Box::new(s.clone()));
                Some((&routine_stmt, s.statements()))
            }
        };
    let create_body = body
        .map(|(seed, stmts)| {
            project_create_body(
                seed,
                stmts,
                source,
                synonyms,
                reasoning,
                &parameters,
                s.params(),
            )
        })
        .map(|mut body| {
            // A body in another language returns no SQL expression.
            if routine.is_some_and(|r| r.language != crate::ast::AstRoutineLanguage::Sql) {
                body.returns = None;
            }
            body
        });

    FunctionPlan {
        renamed_to: None,
        action: match s.verb {
            AstDefinitionVerb::Create | AstDefinitionVerb::CreateOrAlter => FunctionAction::Create,
            AstDefinitionVerb::Alter => FunctionAction::Alter,
        },
        target: Some(target_from_span(source, s.name_span)),
        options: FunctionOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
            if_exists: false,
            temporary: s.temp_keyword_span.is_some(),
            secure: s.secure_keyword_span.is_some(),
            cascade: false,
            restrict: false,
        },
        create_body,
        alter_actions: Vec::new(),
        definer: s
            .definer
            .as_ref()
            .map(|d| crate::ir::lower_definer(d, source)),
        runs_as: routine.and_then(|r| r.execute_as_mode),
        loadable_library: routine.and_then(|r| c_object_file(r, source)),
        link_symbol: routine.and_then(|r| c_link_symbol(r, source)),
        language: Some(match &s.definition {
            AstFunctionDefinition::Routine(routine) => match &routine.language {
                crate::ast::AstRoutineLanguage::Sql => "sql".to_string(),
                crate::ast::AstRoutineLanguage::Other(name) => name.to_ascii_lowercase(),
            },
            // A class function's code is a JVM class.
            AstFunctionDefinition::Class(_) => "java".to_string(),
        }),
        resources: match &s.definition {
            AstFunctionDefinition::Routine(_) => Vec::new(),
            AstFunctionDefinition::Class(class) => {
                class.resources.iter().map(|r| (r.kind, r.uri)).collect()
            }
        },
        staged: routine.map_or_else(StagedCode::default, |routine| {
            StagedCode::lower(routine.code.handler(), routine.code.libraries(), source)
        }),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Whether `routine` is written `LANGUAGE C`: its string body names the
/// object file its code is loaded from.
fn is_c_routine(routine: &crate::ast::AstFunctionRoutine) -> bool {
    match &routine.language {
        crate::ast::AstRoutineLanguage::Other(name) => name.eq_ignore_ascii_case("c"),
        crate::ast::AstRoutineLanguage::Sql => false,
    }
}

/// The object file a `LANGUAGE C` function's body names (`AS 'obj_file'`,
/// or `AS $$obj_file$$`), the string's value and where it is written.
fn c_object_file(routine: &crate::ast::AstFunctionRoutine, source: &str) -> Option<(String, Span)> {
    if !is_c_routine(routine) {
        return None;
    }
    let body = routine.code.body()?;
    match body.literal {
        Some(literal) => crate::ir::span_extract::extract_string_literal_value(literal, source)
            .map(|file| (file, literal)),
        None => body.span.and_then(|text| {
            Some((
                source
                    .get(text.start as usize..text.end as usize)?
                    .to_string(),
                text,
            ))
        }),
    }
}

/// The link symbol a `LANGUAGE C` function names after its object file
/// (`AS 'obj_file', 'link_symbol'`), the string's value and where it is
/// written.
fn c_link_symbol(routine: &crate::ast::AstFunctionRoutine, source: &str) -> Option<(String, Span)> {
    if !is_c_routine(routine) {
        return None;
    }
    let symbol = routine.code.body()?.link_symbol?;
    crate::ir::span_extract::extract_string_literal_value(symbol, source)
        .map(|value| (value, symbol))
}

/// Lower a typed [`AstCreateTableFunctionStmt`] (BigQuery TVF) into a
/// [`FunctionPlan`]. Table functions are projected onto the same
/// substrate as scalar UDFs: governance semantics (creation event,
/// body statement-kind projection for dynamic-SQL detection) are
/// identical, so UDF-NEW / UDF-DYNSQL fire uniformly across both
/// shapes. The TVF carries no `or_alter` / `if_exists` (creation-only),
/// so those slots stay default.
/// MySQL `CREATE [AGGREGATE] FUNCTION name RETURNS type SONAME 'lib'`: a
/// CREATE of a function with no body, read from the library.
pub(crate) fn lower_loadable_function_to_function_plan(
    s: &crate::ast::AstMysqlCreateLoadableFunction,
    source: &str,
) -> FunctionPlan {
    FunctionPlan {
        renamed_to: None,
        action: FunctionAction::Create,
        target: Some(target_from_span(source, s.name)),
        options: FunctionOptions {
            disposition: CreateDisposition::of(None, s.if_not_exists_span.is_some()),
            if_exists: false,
            temporary: false,
            secure: false,
            cascade: false,
            restrict: false,
        },
        create_body: None,
        alter_actions: Vec::new(),
        definer: None,
        runs_as: None,
        loadable_library: crate::ir::span_extract::extract_string_literal_value(s.library, source)
            .map(|library| (library, s.library)),
        link_symbol: None,
        language: None,
        resources: Vec::new(),
        staged: StagedCode::default(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

pub fn lower_create_table_function_to_function_plan(
    s: &AstCreateTableFunctionStmt,
    _source: &str,
    synonyms: &crate::ir::dynamic_sql::ScriptSynonyms,
    reasoning: &dyn crate::facts::reasoning::ScriptReasoning,
) -> FunctionPlan {
    let parameters = parameter_keys(s.params.iter().map(|p| p.name_span), _source);
    let create_body = s.body_stmt.as_deref().map(|b| {
        project_create_body(
            b,
            std::slice::from_ref(b),
            _source,
            synonyms,
            reasoning,
            &parameters,
            &s.params,
        )
    });

    FunctionPlan {
        renamed_to: None,
        action: FunctionAction::Create,
        target: Some(target_from_span(_source, s.name_span)),
        options: FunctionOptions {
            disposition: CreateDisposition::of(s.or_clause, s.if_not_exists_span.is_some()),
            if_exists: false,
            temporary: s.temp_keyword_span.is_some(),
            secure: false,
            cascade: false,
            restrict: false,
        },
        create_body,
        alter_actions: Vec::new(),
        definer: None,
        runs_as: None,
        loadable_library: None,
        link_symbol: None,
        language: None,
        resources: Vec::new(),
        staged: StagedCode::default(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a typed [`AstAlterFunction`] into a [`FunctionPlan`].
///
/// Single `action.kind` per statement; closed-enum exhaustive match
/// with no `_ =>` arm — every [`AstAlterFunctionActionKind`] variant is
/// enumerated explicitly so adding a new one forces a deliberate
/// projection decision.
pub fn lower_alter_function_to_function_plan(s: &AstAlterFunction, source: &str) -> FunctionPlan {
    let action_shape = project_alter_action(&s.action.kind, source);
    let renamed_to = match &s.action.kind {
        AstAlterFunctionActionKind::RenameTo { new_name_span, .. } => {
            Some(target_from_span(source, *new_name_span))
        }
        AstAlterFunctionActionKind::SetSecure { .. }
        | AstAlterFunctionActionKind::UnsetSecure { .. }
        | AstAlterFunctionActionKind::SetProperties { .. }
        | AstAlterFunctionActionKind::UnsetProperties { .. }
        | AstAlterFunctionActionKind::SetTag { .. }
        | AstAlterFunctionActionKind::UnsetTag { .. }
        | AstAlterFunctionActionKind::SetApiIntegration { .. }
        | AstAlterFunctionActionKind::SetHeaders { .. }
        | AstAlterFunctionActionKind::SetContextHeaders { .. }
        | AstAlterFunctionActionKind::SetMaxBatchRows { .. }
        | AstAlterFunctionActionKind::SetCompression { .. }
        | AstAlterFunctionActionKind::SetRequestTranslator { .. }
        | AstAlterFunctionActionKind::SetResponseTranslator { .. }
        | AstAlterFunctionActionKind::OwnerTo { .. }
        | AstAlterFunctionActionKind::Characteristics(_)
        | AstAlterFunctionActionKind::SetSchema { .. }
        | AstAlterFunctionActionKind::DependsOnExtension { .. }
        | AstAlterFunctionActionKind::Unknown { .. } => None,
    };
    let runs_as = match &s.action.kind {
        AstAlterFunctionActionKind::Characteristics(alteration) => alteration.security(),
        AstAlterFunctionActionKind::RenameTo { .. }
        | AstAlterFunctionActionKind::SetSecure { .. }
        | AstAlterFunctionActionKind::UnsetSecure { .. }
        | AstAlterFunctionActionKind::SetProperties { .. }
        | AstAlterFunctionActionKind::UnsetProperties { .. }
        | AstAlterFunctionActionKind::SetTag { .. }
        | AstAlterFunctionActionKind::UnsetTag { .. }
        | AstAlterFunctionActionKind::SetApiIntegration { .. }
        | AstAlterFunctionActionKind::SetHeaders { .. }
        | AstAlterFunctionActionKind::SetContextHeaders { .. }
        | AstAlterFunctionActionKind::SetMaxBatchRows { .. }
        | AstAlterFunctionActionKind::SetCompression { .. }
        | AstAlterFunctionActionKind::SetRequestTranslator { .. }
        | AstAlterFunctionActionKind::SetResponseTranslator { .. }
        | AstAlterFunctionActionKind::OwnerTo { .. }
        | AstAlterFunctionActionKind::SetSchema { .. }
        | AstAlterFunctionActionKind::DependsOnExtension { .. }
        | AstAlterFunctionActionKind::Unknown { .. } => None,
    };

    FunctionPlan {
        renamed_to,
        action: match s.object {
            AstAlteredRoutine::Function => FunctionAction::Alter,
            AstAlteredRoutine::Routine => FunctionAction::AlterRoutine,
        },
        target: Some(target_from_span(source, s.name_span)),
        options: FunctionOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
            temporary: false,
            secure: false,
            cascade: false,
            restrict: false,
        },
        create_body: None,
        alter_actions: vec![action_shape],
        definer: None,
        runs_as,
        loadable_library: None,
        link_symbol: None,
        language: None,
        resources: Vec::new(),
        staged: StagedCode::default(),
        new_owner: match &s.action.kind {
            AstAlterFunctionActionKind::OwnerTo { principal } => {
                Some(super::privilege_plan::unqualified_grantee(*principal))
            }
            AstAlterFunctionActionKind::RenameTo { .. }
            | AstAlterFunctionActionKind::SetSecure { .. }
            | AstAlterFunctionActionKind::UnsetSecure { .. }
            | AstAlterFunctionActionKind::SetProperties { .. }
            | AstAlterFunctionActionKind::UnsetProperties { .. }
            | AstAlterFunctionActionKind::SetTag { .. }
            | AstAlterFunctionActionKind::UnsetTag { .. }
            | AstAlterFunctionActionKind::SetApiIntegration { .. }
            | AstAlterFunctionActionKind::SetHeaders { .. }
            | AstAlterFunctionActionKind::SetContextHeaders { .. }
            | AstAlterFunctionActionKind::SetMaxBatchRows { .. }
            | AstAlterFunctionActionKind::SetCompression { .. }
            | AstAlterFunctionActionKind::SetRequestTranslator { .. }
            | AstAlterFunctionActionKind::SetResponseTranslator { .. }
            | AstAlterFunctionActionKind::Characteristics(_)
            | AstAlterFunctionActionKind::SetSchema { .. }
            | AstAlterFunctionActionKind::DependsOnExtension { .. }
            | AstAlterFunctionActionKind::Unknown { .. } => None,
        },
        node_id: s.node_id,
        span: s.span,
    }
}

/// Lower a generic [`AstDrop`] of a `FUNCTION`, BigQuery's `TABLE
/// FUNCTION` (`action` [`FunctionAction::Drop`]) or PostgreSQL's `ROUTINE`
/// ([`FunctionAction::DropRoutine`]) into a [`FunctionPlan`].
pub fn lower_drop_function_to_function_plan(
    s: &AstDrop,
    action: FunctionAction,
    source: &str,
) -> FunctionPlan {
    let target = s
        .targets
        .first()
        .map(|target| &target.name)
        .or(s.target_name.as_ref())
        .map(|name| target_from_name(source, name));
    FunctionPlan {
        renamed_to: None,
        action,
        target,
        options: FunctionOptions {
            disposition: CreateDisposition::Create,
            if_exists: s.if_exists_span.is_some(),
            temporary: false,
            secure: false,
            cascade: matches!(s.cascade_restrict_span, Some(span)
                if super::table_plan::matches_keyword(source, span, "CASCADE")),
            restrict: matches!(s.cascade_restrict_span, Some(span)
                if super::table_plan::matches_keyword(source, span, "RESTRICT")),
        },
        create_body: None,
        alter_actions: Vec::new(),
        definer: None,
        runs_as: None,
        loadable_library: None,
        link_symbol: None,
        language: None,
        resources: Vec::new(),
        staged: StagedCode::default(),
        new_owner: None,
        node_id: s.node_id,
        span: s.span,
    }
}

fn project_alter_action(
    kind: &AstAlterFunctionActionKind,
    source: &str,
) -> FunctionAlterActionShape {
    use AstAlterFunctionActionKind as K;
    match kind {
        K::RenameTo { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::Rename,
            properties: None,
        },
        K::SetSecure { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetSecure,
            properties: None,
        },
        K::UnsetSecure { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::UnsetSecure,
            properties: None,
        },
        K::SetProperties {
            properties_span, ..
        } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetProperties,
            properties: Some(project_properties_clause(source, *properties_span)),
        },
        K::UnsetProperties { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::UnsetProperties,
            properties: None,
        },
        K::SetTag { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetTag,
            properties: None,
        },
        K::UnsetTag { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::UnsetTag,
            properties: None,
        },
        K::SetApiIntegration { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetApiIntegration,
            properties: None,
        },
        K::SetHeaders { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetHeaders,
            properties: None,
        },
        K::SetContextHeaders { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetContextHeaders,
            properties: None,
        },
        K::SetMaxBatchRows { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetMaxBatchRows,
            properties: None,
        },
        K::SetCompression { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetCompression,
            properties: None,
        },
        K::SetRequestTranslator { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetRequestTranslator,
            properties: None,
        },
        K::SetResponseTranslator { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetResponseTranslator,
            properties: None,
        },
        K::OwnerTo { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::OwnerTo,
            properties: None,
        },
        K::Characteristics(_) => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetCharacteristics,
            properties: None,
        },
        K::SetSchema { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::SetSchema,
            properties: None,
        },
        K::DependsOnExtension { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::DependsOnExtension,
            properties: None,
        },
        K::Unknown { .. } => FunctionAlterActionShape {
            kind: FunctionAlterActionKindIr::Unknown,
            properties: None,
        },
    }
}

/// Decode `SET <properties…>` clause text into the typed key-presence
/// set, case-insensitively matching the keyword tokens.
fn project_properties_clause(source: &str, span: Span) -> FunctionPropertiesShape {
    let Some(text) = source.get(span.start as usize..span.end as usize) else {
        return FunctionPropertiesShape::default();
    };
    let upper = text.to_ascii_uppercase();
    let mut keys: Vec<FunctionPropertyKeyIr> = Vec::new();

    let try_push = |keys: &mut Vec<FunctionPropertyKeyIr>, k: FunctionPropertyKeyIr| {
        if !keys.contains(&k) {
            keys.push(k);
        }
    };

    if upper.contains("EXTERNAL_ACCESS_INTEGRATIONS") {
        try_push(&mut keys, FunctionPropertyKeyIr::ExternalAccessIntegrations);
    }
    if upper.contains("SECRETS") {
        try_push(&mut keys, FunctionPropertyKeyIr::Secrets);
    }
    if upper.contains("LOG_LEVEL") {
        try_push(&mut keys, FunctionPropertyKeyIr::LogLevel);
    }
    if upper.contains("TRACE_LEVEL") {
        try_push(&mut keys, FunctionPropertyKeyIr::TraceLevel);
    }
    if upper.contains("COMMENT") {
        try_push(&mut keys, FunctionPropertyKeyIr::Comment);
    }
    if keys.is_empty() {
        try_push(&mut keys, FunctionPropertyKeyIr::Other);
    }
    FunctionPropertiesShape { keys }
}

/// The shape of a body that is the statements `stmts`, whose classifier is
/// seeded with `seed`: the one statement, or the routine itself.
fn project_create_body(
    seed: &AstStmt,
    stmts: &[AstStmt],
    source: &str,
    synonyms: &crate::ir::dynamic_sql::ScriptSynonyms,
    reasoning: &dyn crate::facts::reasoning::ScriptReasoning,
    parameters: &[IdentKey],
    params: &[crate::ast::AstProcedureParam],
) -> FunctionBodyShape {
    let mut kinds: Vec<FunctionBodyStatementKindIr> = Vec::new();
    let mut calls: Vec<DynamicSqlCallIr> = Vec::new();
    let mut count: usize = 0;
    let classifier = reasoning.dynamic_sql_for_body(seed);
    for stmt in stmts {
        collect_body_statement_kinds(
            stmt,
            &mut kinds,
            &mut count,
            &mut calls,
            classifier.as_ref(),
            source,
            synonyms,
            parameters,
        );
    }
    let arguments = params
        .iter()
        .filter_map(|param| {
            Some(super::policy_plan::MaskingArgumentIr {
                name_span: param.name_span?,
                type_span: param.type_span?,
            })
        })
        .collect();
    // A body of several statements returns what its last does, no
    // expression of its own.
    let returns = if let [AstStmt::Return { expr, .. }] = stmts {
        expr.clone()
    } else {
        None
    };
    FunctionBodyShape {
        statement_kinds: kinds,
        statements_count: count,
        dynamic_sql_calls: calls,
        arguments,
        returns,
    }
}

fn push_kind(kinds: &mut Vec<FunctionBodyStatementKindIr>, k: FunctionBodyStatementKindIr) {
    if !kinds.contains(&k) {
        kinds.push(k);
    }
}

/// Recursive walk over the parsed body collecting the public set of
/// [`FunctionBodyStatementKindIr`] forms reached AND typed
/// [`DynamicSqlCallIr`] call sites for every dynamic-SQL surface
/// encountered. Mirror of
/// [`super::procedure_plan::collect_body_statement_kinds`].
///
/// Closed-enum exhaustive over [`AstStmt`] (no `_ =>` arm). Adding a
/// new [`AstStmt`] variant breaks this build and forces a deliberate
/// decision on what it counts; the bodies it holds are
/// [`AstStmt::bodies`]'s.
fn collect_body_statement_kinds(
    stmt: &AstStmt,
    kinds: &mut Vec<FunctionBodyStatementKindIr>,
    count: &mut usize,
    dynamic_sql_calls: &mut Vec<DynamicSqlCallIr>,
    taint: &dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &str,
    synonyms: &crate::ir::dynamic_sql::ScriptSynonyms,
    parameters: &[IdentKey],
) {
    // A body nested deeper than the stack lets the analyzer walk is not read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match stmt {
        // ───────── Trigger leaves ─────────
        AstStmt::ExecuteImmediate { .. } => {
            push_kind(kinds, FunctionBodyStatementKindIr::ExecuteImmediate);
            *count += 1;
            push_sql_run(stmt, dynamic_sql_calls, taint, source, synonyms, parameters);
        }
        // MySQL's `PREPARE … FROM <expr>`, T-SQL's `EXEC (…)` and `EXEC
        // sp_executesql …` run SQL text; PostgreSQL's `PREPARE … AS` and an
        // `EXEC` of another procedure do not.
        AstStmt::PgPrepare(_) | AstStmt::MssqlExec(_) => {
            *count += 1;
            push_sql_run(stmt, dynamic_sql_calls, taint, source, synonyms, parameters);
        }
        // ───────── Body-bearing scripting variants ─────────
        // Their bodies are read below; the statement itself does not count.
        AstStmt::Block(_)
        | AstStmt::If(_)
        | AstStmt::CaseStmt(_)
        | AstStmt::While(_)
        | AstStmt::For(_)
        | AstStmt::ForEach(_)
        | AstStmt::Loop(_)
        | AstStmt::Repeat(_)
        | AstStmt::DeclareHandler(_)
        | AstStmt::MssqlTryCatch(_)
        | AstStmt::MssqlIf(_)
        | AstStmt::MssqlWhile(_) => {}

        // RESULTSET / assignment forms can wrap a statement-form EXECUTE
        // IMMEDIATE in expression position (Snowflake scripting
        // `rs := (EXECUTE IMMEDIATE :stmt USING (a, b));`). Use the
        // shared expression descent in `dynamic_sql.rs` to collect any
        // inner statements, then recurse on each.
        AstStmt::Assign { expr, .. }
        | AstStmt::Let { expr, .. }
        | AstStmt::Async { job: expr, .. } => {
            for inner in collect_inner_stmts_from_expr(expr) {
                collect_body_statement_kinds(
                    inner,
                    kinds,
                    count,
                    dynamic_sql_calls,
                    taint,
                    source,
                    synonyms,
                    parameters,
                );
            }
        }

        // RETURN is itself a body statement (counts) and can wrap a
        // statement-form EXECUTE IMMEDIATE in expression position
        // (Snowflake table-returning bodies: `RETURN TABLE(EXECUTE
        // IMMEDIATE :q);`) — recurse so the inner dynamic SQL surfaces.
        AstStmt::Return { expr, .. } => {
            *count += 1;
            if let Some(expr) = expr {
                for inner in collect_inner_stmts_from_expr(expr) {
                    collect_body_statement_kinds(
                        inner,
                        kinds,
                        count,
                        dynamic_sql_calls,
                        taint,
                        source,
                        synonyms,
                        parameters,
                    );
                }
            }
        }

        // A T-SQL `INSERT … EXEC` counts, and so does its EXEC (read below).
        AstStmt::Insert(_) => {
            *count += 1;
        }

        // A value a `DECLARE` or `SET` assigns can run SQL text (Snowflake
        // `DECLARE res RESULTSET DEFAULT (EXECUTE IMMEDIATE :q)`).
        AstStmt::Declare { .. } | AstStmt::SetVariable { .. } | AstStmt::MysqlSet(_) => {
            *count += 1;
            push_sql_runs_held_in_values(
                stmt,
                dynamic_sql_calls,
                taint,
                source,
                synonyms,
                parameters,
            );
        }

        // ───────── Non-body-bearing leaves ─────────
        // Listed exhaustively so the closed-enum contract remains
        // compiler-enforced.
        AstStmt::Select(_)
        | AstStmt::Perform(_)
        | AstStmt::SetSelect(_)
        | AstStmt::ValuesQuery(_)
        | AstStmt::PipeQuery(_)
        | AstStmt::ReplaceInto(_)
        | AstStmt::MultiInsert(_)
        | AstStmt::Update(_)
        | AstStmt::Delete(_)
        | AstStmt::Merge(_)
        | AstStmt::Explain(_)
        | AstStmt::PsqlGexec(_)
        // `EXECUTE IMMEDIATE FROM <stage_file>` loads SQL from an external
        // file; no in-body statement to recurse into. Top-level recognition
        // is handled at the statement dispatch.
        | AstStmt::ExecuteImmediateFrom(_)
        | AstStmt::OpaqueContent { .. }
        | AstStmt::ClauseFragment { .. }
        | AstStmt::JinjaPlaceholder { .. }
        | AstStmt::JinjaConditionalStmt(_)
        | AstStmt::Error { .. }
        | AstStmt::GoBatchSeparator { .. }
        | AstStmt::SqlcmdCommand { .. }
        | AstStmt::Reconfigure { .. }
        | AstStmt::MssqlServerCommand { .. }
        | AstStmt::AlterAccount(_)
        | AstStmt::AlterAggregationPolicy(_)
        | AstStmt::AlterApiIntegration(_)
        | AstStmt::AlterNotificationIntegration(_)
        | AstStmt::CreateShare(_)
        | AstStmt::AlterShare(_)
        | AstStmt::CreateDatashare(_)
        | AstStmt::AlterDatashare(_)
        | AstStmt::CreateSecurityIntegration(_)
        | AstStmt::AlterSecurityIntegration(_)
        | AstStmt::CreateCatalogIntegration(_)
        | AstStmt::AlterCatalogIntegration(_)
        | AstStmt::CreateMcpServer(_)
        | AstStmt::CreateExternalMcpServer(_)
        | AstStmt::AlterReplicationGroup(_)
        | AstStmt::AlterFailoverGroup(_)
        | AstStmt::AlterAuthenticationPolicy(_)
        | AstStmt::AlterCatalog(_)
        | AstStmt::AlterConnection(_)
        | AstStmt::AlterDatabase(_)
        | AstStmt::AlterDomain(_)
        | AstStmt::AlterDynamicTable(_)
        | AstStmt::AlterExternalAccessIntegration(_)
        | AstStmt::AlterExternalLocation(_)
        | AstStmt::AlterFunction(_)
        | AstStmt::AlterIndex(_)
        | AstStmt::AlterMaterializedView(_)
        | AstStmt::AlterMaskingPolicy(_)
        | AstStmt::AlterNetworkPolicy(_)
        | AstStmt::AlterPasswordPolicy(_)
        | AstStmt::AlterPgPolicy(_)
        | AstStmt::AlterPgTrigger(_)
        | AstStmt::AlterPipe(_)
        | AstStmt::AlterProcedure(_)
        | AstStmt::AlterProjectionPolicy(_)
        | AstStmt::AlterJoinPolicy(_)
        | AstStmt::AlterRowAccessPolicy(_)
        | AstStmt::AlterSchema(_)
        | AstStmt::AlterSequence(_)
        | AstStmt::AlterSessionPolicy(_)
        | AstStmt::AlterSession(_)
        | AstStmt::AlterStage(_)
        | AstStmt::AlterStorageCredential(_)
        | AstStmt::AlterStorageIntegration(_)
        | AstStmt::AlterStream(_)
        | AstStmt::AlterTable(_)
        | AstStmt::AlterTask(_)
        | AstStmt::AlterType(_)
        | AstStmt::AlterUser(_)
        | AstStmt::AlterView(_)
        | AstStmt::AlterVolume(_)
        | AstStmt::AlterWarehouse(_)
        | AstStmt::AnalyzeStmt(_)
        | AstStmt::UpdateStatistics(_)
        | AstStmt::CreateStatistics(_)
        | AstStmt::DropStatistics(_)
        | AstStmt::AlterStatistics(_)
        | AstStmt::Await { .. }
        | AstStmt::BeginTransaction { .. }
        | AstStmt::BqAlterModel(_)
        | AstStmt::BqAlterVectorIndex(_)
        | AstStmt::BqAssert(_)
        | AstStmt::BqCreateModel(_)
        | AstStmt::BqCreateSearchIndex(_)
        | AstStmt::BqCreateSnapshotTable(_)
        | AstStmt::BqCreateVectorIndex(_)
        | AstStmt::BqDropModel(_)
        | AstStmt::BqDropSearchIndex(_)
        | AstStmt::BqDropSnapshotTable(_)
        | AstStmt::BqDropVectorIndex(_)
        | AstStmt::DbxCommand(_)
        | AstStmt::BqExportData(_)
        | AstStmt::BqExportModel(_)
        | AstStmt::BqLoadData(_)
        | AstStmt::MysqlLoadData(_)
        | AstStmt::MysqlRenameTable(_)
        | AstStmt::CreateEvent(_)
        | AstStmt::AlterEvent(_)
        | AstStmt::CreateMysqlTrigger(_)
        | AstStmt::Break { .. }
        | AstStmt::CacheTable(_)
        | AstStmt::Call { .. }
        | AstStmt::Cancel { .. }
        | AstStmt::CloseCursor { .. }
        | AstStmt::CommentOn(_)
        | AstStmt::Commit { .. }
        | AstStmt::Continue { .. }
        | AstStmt::CopyIntoLocation { .. }
        | AstStmt::Unload { .. }
        | AstStmt::RedshiftCopy { .. }
        | AstStmt::CopyIntoTable { .. }
        | AstStmt::CreateAggregationPolicy(_)
        | AstStmt::CreateApiIntegration(_)
        | AstStmt::CreateNotificationIntegration(_)
        | AstStmt::CreateAuthenticationPolicy(_)
        | AstStmt::CreateCatalog(_)
        | AstStmt::AlterUserMapping(_)
        | AstStmt::DropUserMapping(_)
        | AstStmt::CreateUserMapping(_)
        | AstStmt::CreateForeignTable(_)
        | AstStmt::ImportForeignSchema(_)
        | AstStmt::CreateForeignServer(_)
        | AstStmt::AlterForeignServer(_)
        | AstStmt::MssqlAlterServerConfiguration(_)
        | AstStmt::MssqlCreateExternalDataSource(_)
        | AstStmt::MssqlAlterExternalDataSource(_)
        | AstStmt::CreateConnection(_)
        | AstStmt::CreateDatabase(_)
        | AstStmt::CreateDomain(_)
        | AstStmt::CreateDynamicTable(_)
        | AstStmt::CreateExtension(_)
        | AstStmt::CreateExternalAccessIntegration(_)
        | AstStmt::CreateExternalLocation(_)
        | AstStmt::CreateExternalTable(_)
        | AstStmt::CreateExternalSchema(_)
        | AstStmt::CreateFlow(_)
        | AstStmt::CreateFunction(_)
        | AstStmt::CreateIndex(_)
        | AstStmt::CreateSynonym(_)
        | AstStmt::CreateMaskingPolicy(_)
        | AstStmt::CreateMssqlTrigger(_)
        | AstStmt::CreateNetworkPolicy(_)
        | AstStmt::CreatePasswordPolicy(_)
        | AstStmt::CreatePgPolicy(_)
        | AstStmt::CreatePgTrigger(_)
        | AstStmt::PgCreateEventTrigger(_)
        | AstStmt::PgAlterEventTrigger(_)
        | AstStmt::CreatePipe(_)
        | AstStmt::CreateProcedure(_)
        | AstStmt::CreateProjectionPolicy(_)
        | AstStmt::CreateJoinPolicy(_)
        | AstStmt::CreateRowAccessPolicy(_)
        | AstStmt::CreateSchema(_)
        | AstStmt::CreateSequence(_)
        | AstStmt::CreateSessionPolicy(_)
        | AstStmt::CreateStage(_)
        | AstStmt::CreateStorageCredential(_)
        | AstStmt::CreateStorageIntegration(_)
        | AstStmt::CreateStream(_)
        | AstStmt::CreateTable(_)
        | AstStmt::CreateTableFunction(_)
        | AstStmt::CreateTask(_)
        | AstStmt::CreateType(_)
        | AstStmt::CreateView(_)
        | AstStmt::CreateVolume(_)
        | AstStmt::CreateWarehouse(_)
        | AstStmt::DeclareCondition { .. }
        | AstStmt::DeclareCursor { .. }
        | AstStmt::DeclareTable { .. }
        | AstStmt::Deny(_)
        | AstStmt::AlterAuthorization(_)
        | AstStmt::MssqlExecuteAs(_)
        | AstStmt::MssqlRevert { .. }
        | AstStmt::MssqlAuditDdl(_)
        | AstStmt::MssqlEventDdl(_)
        | AstStmt::MssqlSecurityObjectDdl(_)
        | AstStmt::Describe(_)
        | AstStmt::DescribeHistory(_)
        | AstStmt::DoBlock(_)
        | AstStmt::Drop(_)
        | AstStmt::DropAggregationPolicy(_)
        | AstStmt::DropAllRowAccessPolicies(_)
        | AstStmt::DropApiIntegration(_)
        | AstStmt::DropNotificationIntegration(_)
        | AstStmt::DropAuthenticationPolicy(_)
        | AstStmt::DropCatalog(_)
        | AstStmt::DropConnection(_)
        | AstStmt::DropDatabase(_)
        | AstStmt::DropDomain(_)
        | AstStmt::DropExternalAccessIntegration(_)
        | AstStmt::DropExternalLocation(_)
        | AstStmt::DropMaskingPolicy(_)
        | AstStmt::DropTrigger(_)
        | AstStmt::MssqlTriggerState(_)
        | AstStmt::DropNetworkPolicy(_)
        | AstStmt::DropPasswordPolicy(_)
        | AstStmt::DropPgPolicy(_)
        | AstStmt::DropPipe(_)
        | AstStmt::DropProjectionPolicy(_)
        | AstStmt::DropJoinPolicy(_)
        | AstStmt::DropRowAccessPolicy(_)
        | AstStmt::DropSchema(_)
        | AstStmt::DropSessionPolicy(_)
        | AstStmt::DropStorageCredential(_)
        | AstStmt::DropStorageIntegration(_)
        | AstStmt::DropStream(_)
        | AstStmt::DropTask(_)
        | AstStmt::DropVolume(_)
        | AstStmt::DropWarehouse(_)
        | AstStmt::FetchCursor { .. }
        | AstStmt::GetDiagnostics { .. }
        | AstStmt::Grant(_)
        | AstStmt::LetCursor { .. }
        | AstStmt::MssqlAlterExternalModel(_)
        | AstStmt::MssqlBulkInsert(_)
        | AstStmt::MssqlCreateExternalModel(_)
        | AstStmt::MssqlCreateVectorIndex(_)
        | AstStmt::MssqlDropExternalModel(_)
        | AstStmt::MssqlGoto(_)
        | AstStmt::MssqlLabel(_)
        | AstStmt::MssqlPrint(_)
        | AstStmt::MssqlRaiserror(_)
        | AstStmt::MssqlSetOption(_)
        | AstStmt::MysqlUnlockTables(_)
        | AstStmt::MssqlThrow(_)
        | AstStmt::MssqlWaitfor(_)
        | AstStmt::MssqlReceive(_)
        | AstStmt::Null { .. }
        | AstStmt::OpenCursor { .. }
        | AstStmt::Optimize(_)
        | AstStmt::AlterPrincipal(_)
        | AstStmt::PgAlterRule(_)
        | AstStmt::PgAlterSystem(_)
        | AstStmt::PgAlterTableTriggerState(_)
        | AstStmt::PgAlterTablespace(_)
        | AstStmt::PgCluster(_)
        | AstStmt::PgCopy(_)
        | AstStmt::PgCreateAggregate(_)
        | AstStmt::PgCreateOperator(_)
        | AstStmt::CreatePrincipal(_)
        | AstStmt::PgCreateRule(_)
        | AstStmt::MssqlCreateRule(_)
        | AstStmt::MysqlDo(_)
        | AstStmt::ExecuteTask(_)
        | AstStmt::MysqlCreateLoadableFunction(_)
        | AstStmt::MysqlAdmin(_)
        | AstStmt::PgCreateTablespace(_)
        | AstStmt::PgDeallocate(_)
        | AstStmt::PgDiscard(_)
        | AstStmt::PgDropExtension(_)
        | AstStmt::PgAlterExtension(_)
        | AstStmt::PgDropIndex(_)
        | AstStmt::PgDropOwned(_)
        | AstStmt::DropPrincipal(_)
        | AstStmt::PgDropRule(_)
        | AstStmt::PgDropSequence(_)
        | AstStmt::PgDropTablespace(_)
        | AstStmt::PgDropType(_)
        | AstStmt::PgExecute(_)
        | AstStmt::PgListen(_)
        | AstStmt::PgLockTable(_)
        | AstStmt::PgNotify(_)
        | AstStmt::PgPublication(_)
        | AstStmt::PgReassignOwned(_)
        | AstStmt::Refresh(_)
        | AstStmt::PgSet(_)
        | AstStmt::PgSubscription(_)
        | AstStmt::PgUnlisten(_)
        | AstStmt::PipeChain { .. }
        | AstStmt::Raise { .. }
        | AstStmt::Reindex(_)
        | AstStmt::RepairTable(_)
        | AstStmt::Resignal { .. }
        | AstStmt::Restore(_)
        | AstStmt::MssqlBackup(_)
        | AstStmt::MssqlRestore(_)
        | AstStmt::MssqlDbcc(_)
        | AstStmt::MssqlKeyManagement(_)
        | AstStmt::MssqlSecurityPolicy(_)
        | AstStmt::MssqlKeyBackup(_)
        | AstStmt::MssqlAssembly(_)
        | AstStmt::MssqlAddSignature(_)
        | AstStmt::MssqlSetuser(_)
        | AstStmt::MssqlAlterServiceMasterKey(_)
        | AstStmt::PgAlterDefaultPrivileges(_)
        | AstStmt::Revoke(_)
        | AstStmt::Rollback { .. }
        | AstStmt::Savepoint(_)
        | AstStmt::Show(_)
        | AstStmt::Signal { .. }
        | AstStmt::Truncate(_)
        | AstStmt::UncacheTable(_)
        | AstStmt::UndropDatabase(_)
        | AstStmt::UndropSchema(_)
        | AstStmt::UndropTable(_)
        | AstStmt::UndropType(_)
        | AstStmt::CreateTag(_)
        | AstStmt::AlterTag(_)
        | AstStmt::CreateFileFormat(_)
        | AstStmt::AlterFileFormat(_)
        | AstStmt::UndropTag(_)
        | AstStmt::CreateSecret(_)
        | AstStmt::AlterSecret(_)
        | AstStmt::CreateNetworkRule(_)
        | AstStmt::AlterNetworkRule(_)
        | AstStmt::CreateResourceMonitor(_)
        | AstStmt::AlterResourceMonitor(_)
        | AstStmt::CreateComputePool(_)
        | AstStmt::AlterComputePool(_)
        | AstStmt::CreateGitRepository(_)
        | AstStmt::CreateExternalFunction(_)
        | AstStmt::AlterGitRepository(_)
        | AstStmt::CreateImageRepository(_)
        | AstStmt::AlterImageRepository(_)
        | AstStmt::CreateStreamlit(_)
        | AstStmt::AlterStreamlit(_)
        | AstStmt::CreateService(_)
        | AstStmt::AlterService(_)
        | AstStmt::CreateNotebook(_)
        | AstStmt::CreateSnapshot(_) | AstStmt::CreateClassInstance(_)
        | AstStmt::AlterSnapshot(_)
        | AstStmt::CreateContact(_)
        | AstStmt::AlterContact(_)
        | AstStmt::AlterNotebook(_)
        | AstStmt::CreateSemanticView(_)
        | AstStmt::AlterSemanticView(_)
        | AstStmt::CreateCortexSearchService(_)
        | AstStmt::AlterCortexSearchService(_)
        | AstStmt::CreateApplication(_)
        | AstStmt::AlterApplication(_)
        | AstStmt::CreateApplicationPackage(_)
        | AstStmt::AlterApplicationPackage(_)
        | AstStmt::CreateListing(_)
        | AstStmt::AlterListing(_)
        | AstStmt::CreateManagedAccount(_)
        | AstStmt::CreateAccount(_)
        | AstStmt::StageFileCommand(_)
        | AstStmt::CreateAlert(_)
        | AstStmt::CreateDataMetricFunction(_)
        | AstStmt::CreateReplicationFailoverGroup(_)
        | AstStmt::AlterAlert(_)
        | AstStmt::Use(_)
        | AstStmt::Vacuum(_) => {
            *count += 1;
        }
    }
    // Every body it holds but that of a procedure, function or trigger
    // defined in this one.
    for body in stmt.bodies() {
        match body.role {
            crate::ast::BodyRole::Routine
                if super::procedure_plan::defines_reported_routine(stmt) =>
            {
                continue
            }
            crate::ast::BodyRole::Routine
            | crate::ast::BodyRole::ExceptionHandler
            | crate::ast::BodyRole::Declarations
            | crate::ast::BodyRole::Block
            | crate::ast::BodyRole::Pipe
            | crate::ast::BodyRole::Branch
            | crate::ast::BodyRole::Else
            | crate::ast::BodyRole::Loop
            | crate::ast::BodyRole::LoopQuery
            | crate::ast::BodyRole::Catch
            | crate::ast::BodyRole::HandlerAction
            | crate::ast::BodyRole::Query
            | crate::ast::BodyRole::InsertExec => {}
        }
        for s in body.stmts {
            collect_body_statement_kinds(
                s,
                kinds,
                count,
                dynamic_sql_calls,
                taint,
                source,
                synonyms,
                parameters,
            );
        }
    }
}

/// The target `name` names, each part as written; a name the parser did
/// not read as `[[db.]schema.]name` is read from its text.
fn target_from_name(source: &str, name: &crate::ast::AstObjectRef) -> FunctionTarget {
    let Some((db, schema, name_text)) = crate::ir::utils::routine_name_parts(source, name) else {
        return target_from_span(source, name.span);
    };
    FunctionTarget {
        name: name_text,
        schema,
        db,
        span: name.span,
    }
}

fn target_from_span(source: &str, span: Span) -> FunctionTarget {
    let raw = source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
        .trim();
    let (db, schema, name) =
        crate::ir::utils::text_name_parts(raw).unwrap_or_else(|| (None, None, raw.to_string()));
    FunctionTarget {
        name,
        schema,
        db,
        span,
    }
}
