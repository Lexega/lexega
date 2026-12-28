// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Procedures and functions: parameters, characteristics, bodies, and the
//! procedural statements inside them (savepoints, cursors, handlers, labels).

use super::*;
use crate::lexer::Span;

/// Mode of a procedure / function parameter, typed uniformly across
/// dialects. Mode-keyword recognition is
/// the only text-→-typed step in the parameter substrate — every
/// downstream consumer reads this enum rather than re-tokenizing.
///
/// Unknown / unparseable modifiers degrade to [`ProcedureParamMode::In`]
/// (permissive parser default), the over-approximating direction: a value
/// passed to an `In`-mode param still flows into the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcedureParamMode {
    /// Default in every supported dialect. T-SQL no keyword;
    /// PG `IN`; MySQL `IN`.
    In,
    /// T-SQL `OUTPUT` / `OUT`; PG `OUT` (function- and procedure-
    /// level). Callee → caller direction.
    Out,
    /// PG / MySQL `INOUT`. Bi-directional. T-SQL collapses INOUT
    /// into [`ProcedureParamMode::Out`] (T-SQL `OUTPUT` allows both
    /// directions, no separate INOUT keyword).
    InOut,
    /// PG `VARIADIC` parameter (variable-arity tail). Flows like
    /// [`ProcedureParamMode::In`]; the variadic flag is preserved for
    /// diagnostic output.
    Variadic,
}

/// One typed parameter in a `CREATE PROCEDURE` / `CREATE FUNCTION`
/// signature. Populated by the dialect-specific parameter parsers
/// in [`crate::parser::procedure_params`]; preserves enough span
/// information for the formatter to round-trip alongside the
/// retained `params_span` on the parent struct.
///
/// **Invariant**: when the parser populates the parent struct's
/// `params` vector, every element's `span` must lie within the
/// parent struct's `params_span`, so consumers can attribute
/// per-parameter findings back to the original source.
#[derive(Debug, Clone)]
pub struct AstProcedureParam {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire parameter (mode keyword through
    /// default expression, inclusive).
    pub span: Span,
    /// Span of the parameter name. `None` for PG unnamed OUT
    /// parameters (`CREATE FUNCTION f(OUT integer) ...` is legal
    /// in PG with no name). The summary builder skips unnamed
    /// params for inflow attribution and falls back to positional
    /// matching at call sites.
    pub name_span: Option<Span>,
    /// Span of the parameter type. `None` when the dialect grammar
    /// allows omitting the type (e.g., BigQuery procedure-only
    /// nameless typed params with type-inference scenarios).
    pub type_span: Option<Span>,
    pub mode: ProcedureParamMode,
    /// Span of the mode's word or words, where one is written.
    pub mode_span: Option<Span>,
    /// `DEFAULT <expr>` / `= <expr>` initializer. None when no
    /// default is provided, or where its text is not one expression.
    pub default_expr: Option<Box<AstExpr>>,
    /// The text of the initializer after `DEFAULT` / `=`, where one is
    /// written.
    pub default_span: Option<Span>,
}

/// A savepoint statement ([`AstStmt::Savepoint`]).
#[derive(Debug, Clone)]
pub struct AstSavepoint {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: AstSavepointAction,
    /// The keywords before the name: `SAVEPOINT`, `SAVE TRAN`, `SAVE
    /// TRANSACTION`, `RELEASE` or `RELEASE SAVEPOINT`.
    pub keyword_span: Span,
    /// The savepoint's name (T-SQL: a name or an `@variable` holding it).
    pub name: AstIdentifier,
}

/// What a savepoint statement does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSavepointAction {
    /// `SAVEPOINT name`, T-SQL `SAVE TRAN name`: marks a point to roll back to.
    Set,
    /// `RELEASE [SAVEPOINT] name`: forgets it.
    Release,
}

/// The row a cursor `FETCH` reads ([`AstStmt::FetchCursor`]).
#[derive(Debug, Clone)]
pub enum AstFetchOrientation {
    Next,
    Prior,
    First,
    Last,
    /// `ABSOLUTE n`: the n-th row, counted from the end where n is negative.
    Absolute(Box<AstExpr>),
    /// `RELATIVE n`: n rows on from the current row.
    Relative(Box<AstExpr>),
    /// `ALL`: every row on from the current row.
    All,
    /// `FORWARD [n | ALL]`, and a count written alone: the next n rows (one
    /// where no count is written).
    Forward(Option<AstFetchCount>),
    /// `BACKWARD [n | ALL]`: the n rows before the current row.
    Backward(Option<AstFetchCount>),
}

/// How many rows a `FETCH FORWARD` / `BACKWARD` reads
/// ([`AstFetchOrientation`]).
#[derive(Debug, Clone)]
pub enum AstFetchCount {
    Count(Box<AstExpr>),
    All,
}

/// What a Snowflake `AWAIT` waits for ([`AstStmt::Await`]): `AWAIT ALL`, or
/// `AWAIT` of one `RESULTSET`'s child job.
#[derive(Debug, Clone)]
pub enum AstAwaitTarget {
    /// Every child job running.
    All,
    /// The child job of the `RESULTSET` named.
    Job(AstIdentifier),
    /// Text read as neither.
    Unread,
}

/// One variable of a `DECLARE` ([`AstStmt::Declare`]): its name, its type
/// and its initialiser.
#[derive(Debug, Clone)]
pub struct AstDeclaredVariable {
    pub name: AstIdentifier,
    /// Span covering the declared type (T-SQL's `AS` with it), if present.
    pub type_span: Option<Span>,
    /// Span covering the DEFAULT keyword or the `:=` / `=` operator, if present
    pub default_op_span: Option<Span>,
    /// TokenId for the DEFAULT keyword or the `:=` / `=` operator
    pub default_op_token: Option<crate::cst::TokenId>,
    /// Snowflake's `ASYNC` before a `RESULTSET`'s default (`r RESULTSET
    /// DEFAULT ASYNC (…)`): the query runs as a child job, which `AWAIT`
    /// waits for.
    pub async_span: Option<Span>,
    /// Parsed default expression, if present. Names declared together
    /// (`a, b INT DEFAULT 0`) share one: the first name holds it, every
    /// name has its spans.
    pub default_expr: Option<Box<AstExpr>>,
    /// Span covering the DEFAULT keyword or operator and the expression, if present.
    pub default_expr_span: Option<Span>,
    /// The variable's definition, from its name to its type or initialiser.
    pub span: Span,
}

/// The statement that defines a procedure, function or T-SQL trigger
/// with its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstDefinitionVerb {
    /// `CREATE`, also `CREATE OR REPLACE`.
    Create,
    /// T-SQL `ALTER`, restating the definition of a module that exists.
    Alter,
    /// T-SQL `CREATE OR ALTER`.
    CreateOrAlter,
}

/// The language a routine body is written in, from its `LANGUAGE` clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstRoutineLanguage {
    /// SQL and its procedural forms: `LANGUAGE SQL` (Snowflake Scripting,
    /// PostgreSQL's `sql`, BigQuery, Databricks, MySQL) and, in PostgreSQL
    /// and Redshift, `LANGUAGE PLPGSQL`. Also a routine with no `LANGUAGE`
    /// clause: every dialect's default language is SQL (T-SQL has no
    /// clause; Redshift and PostgreSQL require one unless the body is SQL).
    Sql,
    /// Any other language, named as written: `JAVASCRIPT`, `PYTHON`, `JAVA`,
    /// `SCALA`, `plv8`, `plpython3u`, …
    Other(String),
}

impl AstRoutineLanguage {
    /// The language a `LANGUAGE` clause names in `dialect`: `value` is the
    /// name without its quotes (`'plpgsql'` and `"plpgsql"` name PL/pgSQL),
    /// `written` the name as written. PL/pgSQL is SQL where the dialect's
    /// procedural SQL is it.
    pub(crate) fn from_name(
        value: &str,
        written: &str,
        dialect: &dyn crate::dialect::Dialect,
    ) -> Self {
        if dialect.routine_language_is_sql(value) {
            Self::Sql
        } else {
            Self::Other(written.to_string())
        }
    }
}

/// An option a procedure's or function's header writes between its
/// parameters and its body, or after a dollar-quoted body.
#[derive(Debug, Clone)]
pub struct AstRoutineCharacteristic {
    pub span: Span,
    pub kind: AstRoutineCharacteristicKind,
}

/// The options an `ALTER FUNCTION`, `PROCEDURE` or `ROUTINE` sets:
/// PostgreSQL's `STABLE SECURITY DEFINER SET search_path = public RESTRICT`,
/// MySQL's `SQL SECURITY DEFINER COMMENT 'x'`.
#[derive(Debug, Clone)]
pub struct AstRoutineAlteration {
    pub span: Span,
    /// Every option but a `search_path` of schemas, in written order.
    pub options: Vec<AstRoutineCharacteristic>,
    /// The schemas a `SET search_path { TO | = } a [, …]` names.
    pub search_path: Option<Vec<Span>>,
    /// PostgreSQL's `RESTRICT` after the options.
    pub restrict_span: Option<Span>,
    /// Text after the options that is no option.
    pub unread: Option<UnreadText>,
}

impl AstRoutineAlteration {
    /// The rights the first `SECURITY` or `SQL SECURITY` option gives.
    pub fn security(&self) -> Option<ExecuteAsMode> {
        self.options.iter().find_map(|option| match option.kind {
            AstRoutineCharacteristicKind::Security { mode, .. } => Some(mode),
            AstRoutineCharacteristicKind::Comment { .. }
            | AstRoutineCharacteristicKind::Language(_)
            | AstRoutineCharacteristicKind::Deterministic
            | AstRoutineCharacteristicKind::NotDeterministic
            | AstRoutineCharacteristicKind::ContainsSql
            | AstRoutineCharacteristicKind::NoSql
            | AstRoutineCharacteristicKind::ReadsSqlData
            | AstRoutineCharacteristicKind::ModifiesSqlData
            | AstRoutineCharacteristicKind::Volatility(_)
            | AstRoutineCharacteristicKind::Leakproof
            | AstRoutineCharacteristicKind::NotLeakproof
            | AstRoutineCharacteristicKind::NullInput(_)
            | AstRoutineCharacteristicKind::Parallel(_)
            | AstRoutineCharacteristicKind::Cost { .. }
            | AstRoutineCharacteristicKind::Rows { .. }
            | AstRoutineCharacteristicKind::Support { .. }
            | AstRoutineCharacteristicKind::Window
            | AstRoutineCharacteristicKind::Transform { .. }
            | AstRoutineCharacteristicKind::Setting { .. }
            | AstRoutineCharacteristicKind::Reset { .. }
            | AstRoutineCharacteristicKind::Nonatomic
            | AstRoutineCharacteristicKind::DefaultCollation { .. }
            | AstRoutineCharacteristicKind::CopyGrants
            | AstRoutineCharacteristicKind::Memoizable
            | AstRoutineCharacteristicKind::Property { .. }
            | AstRoutineCharacteristicKind::Secrets { .. }
            | AstRoutineCharacteristicKind::Credentials { .. }
            | AstRoutineCharacteristicKind::Environment { .. }
            | AstRoutineCharacteristicKind::ParameterStylePandas
            | AstRoutineCharacteristicKind::Options { .. }
            | AstRoutineCharacteristicKind::WithConnection { .. }
            | AstRoutineCharacteristicKind::Order { .. }
            | AstRoutineCharacteristicKind::Encryption
            | AstRoutineCharacteristicKind::Recompile
            | AstRoutineCharacteristicKind::SchemaBinding
            | AstRoutineCharacteristicKind::NativeCompilation
            | AstRoutineCharacteristicKind::Inline { .. }
            | AstRoutineCharacteristicKind::ForReplication => None,
        })
    }
}

/// What an [`AstRoutineCharacteristic`] states.
#[derive(Debug, Clone)]
pub enum AstRoutineCharacteristicKind {
    /// `COMMENT [=] '<string>'`.
    Comment {
        /// The string, its quotes included.
        value_span: Span,
    },
    /// `LANGUAGE <name>`.
    Language(AstRoutineLanguage),
    /// `DETERMINISTIC`.
    Deterministic,
    /// `NOT DETERMINISTIC`.
    NotDeterministic,
    /// `CONTAINS SQL`.
    ContainsSql,
    /// `NO SQL`.
    NoSql,
    /// `READS SQL DATA`.
    ReadsSqlData,
    /// `MODIFIES SQL DATA`.
    ModifiesSqlData,
    /// `[EXTERNAL] SECURITY { DEFINER | INVOKER }` and `SQL SECURITY {
    /// DEFINER | INVOKER }`: `Owner` for `DEFINER`, `Caller` for `INVOKER`.
    Security {
        spelling: AstSecuritySpelling,
        mode: ExecuteAsMode,
    },
    /// `IMMUTABLE`, `STABLE` or `VOLATILE`.
    Volatility(AstVolatility),
    /// `LEAKPROOF`.
    Leakproof,
    /// `NOT LEAKPROOF`.
    NotLeakproof,
    /// `CALLED ON NULL INPUT`, `RETURNS NULL ON NULL INPUT` or `STRICT`.
    NullInput(AstNullInput),
    /// `PARALLEL { UNSAFE | RESTRICTED | SAFE }`.
    Parallel(AstParallelSafety),
    /// `COST <number>`.
    Cost {
        /// The number as written.
        value_span: Span,
    },
    /// `ROWS <number>`.
    Rows {
        /// The number as written.
        value_span: Span,
    },
    /// `SUPPORT <function>`.
    Support {
        /// The function's name as written.
        function_span: Span,
    },
    /// `WINDOW`.
    Window,
    /// `TRANSFORM FOR TYPE <type> [, FOR TYPE <type> …]`.
    Transform {
        /// Each type as written.
        type_spans: Vec<Span>,
    },
    /// `SET <setting> { TO | = } <value> [, …]` or `SET <setting> FROM
    /// CURRENT`, for every setting but a `search_path` of schemas, which
    /// the routine's `search_path` keeps.
    Setting {
        name_span: Span,
        value: AstRoutineSettingValue,
    },
    /// PostgreSQL's `RESET <setting>`, or `RESET ALL` (`None`), in an
    /// `ALTER`.
    Reset { setting_span: Option<Span> },
    /// `NONATOMIC`.
    Nonatomic,
    /// `DEFAULT COLLATION <name>`.
    DefaultCollation { name_span: Span },
    /// `COPY GRANTS` or `COPY = ( GRANTS )`.
    CopyGrants,
    /// `MEMOIZABLE`.
    Memoizable,
    /// `<property> = <value>`.
    Property {
        name: AstRoutineProperty,
        /// The value as written: a string, a name or a parenthesized list.
        value_span: Span,
    },
    /// `SECRETS [=] ( … )`.
    Secrets {
        /// The list, its parentheses included.
        list_span: Span,
    },
    /// `CREDENTIALS ( … )`.
    Credentials {
        /// The list, its parentheses included.
        list_span: Span,
    },
    /// `ENVIRONMENT ( … )`.
    Environment {
        /// The list, its parentheses included.
        list_span: Span,
    },
    /// `PARAMETER STYLE PANDAS`.
    ParameterStylePandas,
    /// `OPTIONS ( … )`.
    Options {
        /// The list, its parentheses included.
        list_span: Span,
    },
    /// `[REMOTE] WITH CONNECTION <connection>`.
    WithConnection {
        name_span: Span,
        /// `REMOTE` is written.
        remote: bool,
    },
    /// `ORDER ( <column> [ASC | DESC] [, …] )`, a CLR table function's.
    Order {
        /// The list, its parentheses included.
        list_span: Span,
    },
    /// `ENCRYPTION`.
    Encryption,
    /// `RECOMPILE`.
    Recompile,
    /// `SCHEMABINDING`.
    SchemaBinding,
    /// `NATIVE_COMPILATION`.
    NativeCompilation,
    /// `INLINE = { ON | OFF }`.
    Inline {
        /// `ON` is written.
        on: bool,
    },
    /// `FOR REPLICATION`.
    ForReplication,
}

/// How an [`AstRoutineCharacteristicKind::Security`] option is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSecuritySpelling {
    /// `SECURITY …`.
    Plain,
    /// `EXTERNAL SECURITY …`.
    External,
    /// `SQL SECURITY …`.
    Sql,
}

/// A routine's volatility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstVolatility {
    Immutable,
    Stable,
    Volatile,
}

/// What a routine does when an argument is NULL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNullInput {
    /// `CALLED ON NULL INPUT`.
    Called,
    /// `RETURNS NULL ON NULL INPUT`.
    ReturnsNull,
    /// `STRICT`.
    Strict,
}

/// A routine's `PARALLEL` safety.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstParallelSafety {
    Unsafe,
    Restricted,
    Safe,
}

/// The value an [`AstRoutineCharacteristicKind::Setting`] gives.
#[derive(Debug, Clone)]
pub enum AstRoutineSettingValue {
    /// `{ TO | = } <value> [, …]`: each value as written.
    Values(Vec<Span>),
    /// `FROM CURRENT`.
    FromCurrent,
}

/// A routine property written `<NAME> = <value>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRoutineProperty {
    /// `RUNTIME_VERSION`.
    RuntimeVersion,
    /// `TARGET_PATH`.
    TargetPath,
    /// `ARTIFACT_REPOSITORY`.
    ArtifactRepository,
    /// `EXTERNAL_ACCESS_INTEGRATIONS`.
    ExternalAccessIntegrations,
}

/// A library a MySQL JavaScript routine's `USING ( … )` names:
/// `[schema.]name [[AS] alias]`.
#[derive(Debug, Clone)]
pub struct AstUsedLibrary {
    pub name_span: Span,
    pub alias_span: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstCreateProcedureStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `CREATE` keyword, or the `ALTER` of a T-SQL `ALTER PROC[EDURE]`.
    pub create_span: Span,
    /// Which statement defines the procedure.
    pub verb: AstDefinitionVerb,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Snowflake `TEMP` / `TEMPORARY`: the procedure lasts for the session.
    pub temp_keyword_span: Option<Span>,
    /// Snowflake `SECURE`: the definition is shown only to the owner.
    pub secure_keyword_span: Option<Span>,
    pub procedure_keyword_span: Span,
    /// `IF NOT EXISTS`, where written.
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The number of T-SQL's `; <number>` after the name: which procedure of
    /// the group sharing the name it is.
    pub number_span: Option<Span>,
    /// The parameter list: its parentheses, or T-SQL's parameters written
    /// without them, from the first parameter to the last, after the
    /// `; <number>` where one is written; `None` where neither is.
    pub params_span: Option<Span>,
    /// Whether `params_span` is the list's parentheses: false for T-SQL's
    /// parameters written without them, and where no parameter is written.
    pub params_parenthesized: bool,
    /// Typed parameter list. Populated by the dialect-specific
    /// procedure-param parsers; empty when the parser fell through
    /// (unparseable signature). When non-empty, every element's
    /// `span` lies within `params_span` (formatter byte-exactness
    /// invariant).
    pub params: Vec<AstProcedureParam>,
    /// From `RETURNS` to the end of the return type; `None` where no
    /// `RETURNS` is written.
    pub returns_span: Option<Span>,
    /// The language of the body: what its `LANGUAGE` clause names, before
    /// or after the body, or `Sql` where none is written.
    pub language: AstRoutineLanguage,
    /// Where the procedure's code is.
    pub code: AstProcedureCode,
    /// `WITH EXECUTE AS { OWNER | CALLER | SELF | 'user_name' }` clause
    /// (T-SQL) or `EXECUTE AS { OWNER | CALLER }` (Snowflake scripting).
    /// `None` when absent.
    pub execute_as_mode: Option<ExecuteAsMode>,
    /// MySQL `DEFINER = { user | CURRENT_USER }` security-context clause.
    /// The body runs under this account's privileges regardless of the
    /// invoker — the routine's privilege-delegation primitive. `None`
    /// when absent.
    pub definer: Option<AstDefiner>,
    /// The entries of a PostgreSQL `SET search_path { TO | = } a, b`
    /// option, before or after the body: the path the body runs under.
    pub search_path: Option<Vec<Span>>,
    /// The header's options, in written order. In MySQL, its
    /// characteristics up to the first header text that is none; MySQL
    /// applies the last of each: `language` is the last `LANGUAGE` among
    /// them and `execute_as_mode` the last `SQL SECURITY`, unless a clause
    /// past such text gives it. The mode is `None` where text before the
    /// body that is read as no clause writes `SECURITY`. Elsewhere, every
    /// option before the body and after a dollar-quoted one but `LANGUAGE`,
    /// `EXECUTE AS`, `SET search_path` and the handler's clauses, which
    /// have fields of their own; a `SECURITY` option also sets
    /// `execute_as_mode`.
    pub characteristics: Vec<AstRoutineCharacteristic>,
    /// Header text read as no option, before the body or after a
    /// dollar-quoted one: the procedure is read in part. Not used where the
    /// body follows MySQL's characteristics, whose other text is the body's.
    pub header_unread: Vec<UnreadText>,
    /// The libraries MySQL's `USING ( … )`, written anywhere among the
    /// characteristics, names.
    pub used_libraries: Vec<AstUsedLibrary>,
}

/// Where a procedure's code is.
#[derive(Debug, Clone)]
pub enum AstProcedureCode {
    /// Written in the statement: after `AS`, or a statement the clauses
    /// lead to directly.
    Inline {
        body: AstRoutineBody,
        /// The statements of a body written without `BEGIN … END`: where
        /// statement terminators are optional (T-SQL), every statement up
        /// to the batch separator or the end of input; in MySQL, the one
        /// statement, if one is read, after an `OpaqueContent` for each text
        /// before it that is not, in source order. A block after such text
        /// is that statement. In a dollar-quoted SQL body that is no block
        /// (PostgreSQL's `LANGUAGE sql`, PL/pgSQL), every statement up to
        /// the closing delimiter. Empty for any other body. Where it holds
        /// any, `body.stmt` is `None` and `body.span` covers them.
        statements: Vec<AstStmt>,
        /// Snowflake `HANDLER = '<handler>'`: the function, or the class and
        /// method, of the body that runs.
        handler: Option<Span>,
        libraries: AstRoutineLibraries,
    },
    /// A stage holds the code (Snowflake): no body is written.
    Staged(AstStagedCode),
}

/// Where a function's code is.
#[derive(Debug, Clone)]
pub enum AstFunctionCode {
    /// Written in the statement: after `AS` or `RETURN`, or a block the
    /// clauses lead to directly.
    Inline {
        body: AstRoutineBody,
        /// The statements of a dollar-quoted SQL body that is no block and
        /// holds more than one (PostgreSQL's `LANGUAGE sql`), up to the
        /// closing delimiter. Empty for any other body. Where it holds any,
        /// `body.stmt` is `None`.
        statements: Vec<AstStmt>,
        /// Snowflake `HANDLER = '<handler>'`: the function, or the class and
        /// method, of the body that runs.
        handler: Option<Span>,
        libraries: AstRoutineLibraries,
    },
    /// A stage holds the code (Snowflake): no body is written.
    Staged(AstStagedCode),
}

/// A routine body written in the statement: its text and what the parser
/// read of it.
#[derive(Debug, Clone, Default)]
pub struct AstRoutineBody {
    /// The body's text, a dollar-quoted body's delimiters excluded; `None`
    /// where it has none: nothing follows `AS`, or only whitespace and
    /// comments lie between the delimiters.
    pub span: Option<Span>,
    /// The body read as one statement: a block, or the statement a
    /// dollar-quoted or `RETURN` body holds. `None` where it is not read
    /// as one.
    pub stmt: Option<Box<AstStmt>>,
    /// The body's text that is in no statement: a T-SQL inline function's
    /// from its `RETURN` on, where no query follows; in a dollar-quoted
    /// SQL body read as statements, the text from a dollar delimiter that
    /// ends them to the closing one.
    pub unread: Option<UnreadText>,
    /// The `$$` / `$tag$` that opens a dollar-quoted body.
    pub opening_delimiter_token: Option<crate::cst::TokenId>,
    /// The `$$` / `$tag$` that closes it.
    pub closing_delimiter_token: Option<crate::cst::TokenId>,
    /// The string literal a quoted body is written as, its quotes included.
    /// A SQL body's statements are read in place: each token where the
    /// source writes it, one level of quotes in. `None` for any other body.
    pub literal: Option<Span>,
    /// The link symbol a C routine names after its object file (`AS
    /// 'obj_file', 'link_symbol'`), its quotes or dollar-quote delimiters
    /// included. `None` where none is written.
    pub link_symbol: Option<Span>,
}

/// The files and packages a Snowflake routine's code loads, each string as
/// written.
#[derive(Debug, Clone, Default)]
pub struct AstRoutineLibraries {
    /// Each file `IMPORTS = ( … )` names: a JAR, a Python module, an
    /// archive.
    pub imports: Vec<Span>,
    /// Each package `PACKAGES = ( … )` names.
    pub packages: Vec<Span>,
}

/// The code of a Snowflake routine that writes no body: a file its
/// `IMPORTS` names holds it.
#[derive(Debug, Clone)]
pub struct AstStagedCode {
    /// `HANDLER = '<handler>'`: the function, or the class and method,
    /// that runs.
    pub handler: Span,
    pub libraries: AstRoutineLibraries,
}

impl AstProcedureCode {
    /// The body written in the statement; `None` for staged code.
    pub fn body(&self) -> Option<&AstRoutineBody> {
        match self {
            Self::Inline { body, .. } => Some(body),
            Self::Staged(_) => None,
        }
    }

    /// The statements of a T-SQL or MySQL body written without `BEGIN … END`.
    pub fn statements(&self) -> &[AstStmt] {
        match self {
            Self::Inline { statements, .. } => statements,
            Self::Staged(_) => &[],
        }
    }

    /// `HANDLER = '<handler>'`, where written.
    pub fn handler(&self) -> Option<Span> {
        match self {
            Self::Inline { handler, .. } => *handler,
            Self::Staged(staged) => Some(staged.handler),
        }
    }

    pub fn libraries(&self) -> &AstRoutineLibraries {
        match self {
            Self::Inline { libraries, .. } => libraries,
            Self::Staged(staged) => &staged.libraries,
        }
    }
}

impl AstFunctionCode {
    /// The body written in the statement; `None` for staged code.
    pub fn body(&self) -> Option<&AstRoutineBody> {
        match self {
            Self::Inline { body, .. } => Some(body),
            Self::Staged(_) => None,
        }
    }

    /// The statements of a SQL body read as more than one.
    pub fn statements(&self) -> &[AstStmt] {
        match self {
            Self::Inline { statements, .. } => statements,
            Self::Staged(_) => &[],
        }
    }

    /// `HANDLER = '<handler>'`, where written.
    pub fn handler(&self) -> Option<Span> {
        match self {
            Self::Inline { handler, .. } => *handler,
            Self::Staged(staged) => Some(staged.handler),
        }
    }

    pub fn libraries(&self) -> &AstRoutineLibraries {
        match self {
            Self::Inline { libraries, .. } => libraries,
            Self::Staged(staged) => &staged.libraries,
        }
    }
}

/// What a function's `RETURNS` clause says one call returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstFunctionReturns {
    /// One value: `RETURNS INT`.
    Scalar,
    /// A set of values of one type: `RETURNS SETOF INT`.
    Set,
    /// Rows of named columns: `RETURNS TABLE (n INT)`, `RETURNS TABLE<n INT64>`,
    /// T-SQL's `RETURNS TABLE` and `RETURNS @t TABLE (n INT)`.
    Table,
}

#[derive(Debug, Clone)]
pub struct AstCreateFunctionStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `CREATE` keyword, or the `ALTER` of a T-SQL `ALTER FUNCTION`.
    pub create_span: Span,
    /// Which statement defines the function.
    pub verb: AstDefinitionVerb,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub temp_keyword_span: Option<Span>,
    /// Snowflake `SECURE`: the definition is shown only to the owner.
    pub secure_keyword_span: Option<Span>,
    pub aggregate_keyword_span: Option<Span>,
    pub function_keyword_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// MySQL `DEFINER = { user | CURRENT_USER }` security-context clause.
    /// See [`AstCreateProcedureStmt::definer`]. `None` when absent.
    pub definer: Option<AstDefiner>,
    /// What defines the function: a signature and code, or a class.
    pub definition: AstFunctionDefinition,
}

/// What defines a function.
#[derive(Debug, Clone)]
pub enum AstFunctionDefinition {
    /// A parameter list, the options and the code.
    Routine(Box<AstFunctionRoutine>),
    /// Hive-style `AS '<class>' [USING { JAR | FILE | ARCHIVE } '<uri>' [,
    /// …]]`: a function a JVM class implements. It writes no parameter
    /// list, return type or language.
    Class(AstFunctionClass),
}

/// A function written with a parameter list.
#[derive(Debug, Clone)]
pub struct AstFunctionRoutine {
    pub params_span: Span,
    /// Typed parameter list. See [`AstCreateProcedureStmt::params`]
    /// for the same invariants.
    pub params: Vec<AstProcedureParam>,
    /// The `RETURNS` clause; `None` when none is written (a BigQuery or
    /// Databricks function whose type follows from its body, a PostgreSQL
    /// function with `OUT` parameters).
    pub returns: Option<AstReturnsClause>,
    /// The table variable that clause declares.
    pub returned_table: Option<AstReturnedTable>,
    /// The body's language: SQL (the default), or the one a `LANGUAGE`
    /// clause names. A body in another language is not SQL, whatever the
    /// parser made of its text.
    pub language: AstRoutineLanguage,
    /// The entries of a PostgreSQL `SET search_path { TO | = } a, b`
    /// clause, the path the function's body runs under, each a name or a
    /// string; `None` where no such clause is written.
    pub search_path: Option<Vec<Span>>,
    /// The rights the body runs with, from the first `EXECUTE AS`,
    /// `[EXTERNAL] SECURITY` or `SQL SECURITY` written; `None` where none is.
    pub execute_as_mode: Option<ExecuteAsMode>,
    /// The header's options in written order, as
    /// [`AstCreateProcedureStmt::characteristics`] keeps them outside MySQL.
    pub characteristics: Vec<AstRoutineCharacteristic>,
    /// Header text read as no option: the function is read in part.
    pub header_unread: Vec<UnreadText>,
    /// Where the function's code is.
    pub code: AstFunctionCode,
}

/// A Hive-style function's class and the files it loads.
#[derive(Debug, Clone)]
pub struct AstFunctionClass {
    /// The class, a string.
    pub class: Span,
    /// The files of its `USING { JAR | FILE | ARCHIVE } '<uri>' [, …]`.
    pub resources: Vec<AstFunctionResource>,
    /// The words of `USING` the parser read no file from (`USING JAR`
    /// with no URI).
    pub unread: Option<UnreadText>,
}

/// A routine a statement defines, as its header says it
/// ([`AstStmt::routine`]).
#[derive(Debug, Clone, Copy)]
pub struct AstRoutineStatement<'a> {
    pub form: AstRoutineForm<'a>,
    /// Its name.
    pub name: Span,
    /// Its parameters, in order; none where the statement writes none, or
    /// where the parser keeps their list as text.
    pub params: &'a [AstProcedureParam],
    pub verb: AstDefinitionVerb,
    /// Its `OR <word>` clause.
    pub or_clause: Option<&'a AstOrClause>,
    /// Its header's options, in the order written.
    pub characteristics: &'a [AstRoutineCharacteristic],
    /// The rights its body runs with, where the header says.
    pub execute_as: Option<&'a ExecuteAsMode>,
    /// The schemas its own `SET search_path` lists.
    pub search_path: Option<&'a [Span]>,
    /// Its body's text, where the statement holds it as one.
    pub body: Option<&'a AstRoutineBody>,
    /// Its body's statements, where they are read as more than one.
    pub statements: &'a [AstStmt],
}

impl<'a> AstRoutineStatement<'a> {
    /// The statements of its SQL body: its block, or each of them.
    pub fn body_statements(self) -> impl Iterator<Item = &'a AstStmt> {
        let block = self.body.and_then(|body| body.stmt.as_deref());
        block.into_iter().chain(self.statements)
    }
}

/// The statement that defines a routine ([`AstRoutineStatement::form`]).
#[derive(Debug, Clone, Copy)]
pub enum AstRoutineForm<'a> {
    Procedure(&'a AstCreateProcedureStmt),
    Function(&'a AstCreateFunctionStmt),
    /// BigQuery `CREATE TABLE FUNCTION`.
    TableFunction(&'a AstCreateTableFunctionStmt),
    /// Snowflake `CREATE DATA METRIC FUNCTION`.
    MetricFunction(&'a AstCreateDataMetricFunction),
    /// `CREATE EXTERNAL FUNCTION`: another service holds its code.
    ExternalFunction(&'a AstCreateExternalFunction),
    /// MySQL `CREATE FUNCTION … SONAME`: a library holds its code.
    LoadableFunction(&'a AstMysqlCreateLoadableFunction),
    MssqlTrigger(&'a AstCreateMssqlTrigger),
    MysqlTrigger(&'a AstCreateMysqlTrigger),
}

impl<'a> AstRoutineStatement<'a> {
    /// Whether its code is not SQL: written in another language, or kept by a
    /// class, a library or a service.
    pub fn is_foreign(self) -> bool {
        let foreign = |language: &AstRoutineLanguage| match language {
            AstRoutineLanguage::Sql => false,
            AstRoutineLanguage::Other(_) => true,
        };
        match self.form {
            AstRoutineForm::Procedure(create) => foreign(&create.language),
            AstRoutineForm::Function(create) => match &create.definition {
                AstFunctionDefinition::Routine(routine) => foreign(&routine.language),
                AstFunctionDefinition::Class(_) => true,
            },
            AstRoutineForm::ExternalFunction(_) | AstRoutineForm::LoadableFunction(_) => true,
            AstRoutineForm::TableFunction(_)
            | AstRoutineForm::MetricFunction(_)
            | AstRoutineForm::MssqlTrigger(_)
            | AstRoutineForm::MysqlTrigger(_) => false,
        }
    }

    /// `form`, named `name`, with a header that says nothing more.
    fn named(form: AstRoutineForm<'a>, name: Span) -> Self {
        AstRoutineStatement {
            form,
            name,
            params: &[],
            verb: AstDefinitionVerb::Create,
            or_clause: None,
            characteristics: &[],
            execute_as: None,
            search_path: None,
            body: None,
            statements: &[],
        }
    }

    pub(super) fn procedure(create: &'a AstCreateProcedureStmt) -> Self {
        AstRoutineStatement {
            params: &create.params,
            verb: create.verb,
            or_clause: create.or_clause.as_ref(),
            characteristics: &create.characteristics,
            execute_as: create.execute_as_mode.as_ref(),
            search_path: create.search_path.as_deref(),
            body: create.code.body(),
            statements: create.code.statements(),
            ..Self::named(AstRoutineForm::Procedure(create), create.name_span)
        }
    }

    pub(super) fn function(create: &'a AstCreateFunctionStmt) -> Self {
        let named = AstRoutineStatement {
            verb: create.verb,
            or_clause: create.or_clause.as_ref(),
            ..Self::named(AstRoutineForm::Function(create), create.name_span)
        };
        match &create.definition {
            AstFunctionDefinition::Routine(routine) => AstRoutineStatement {
                params: &routine.params,
                characteristics: &routine.characteristics,
                execute_as: routine.execute_as_mode.as_ref(),
                search_path: routine.search_path.as_deref(),
                body: routine.code.body(),
                statements: routine.code.statements(),
                ..named
            },
            AstFunctionDefinition::Class(_) => named,
        }
    }

    pub(super) fn table_function(create: &'a AstCreateTableFunctionStmt) -> Self {
        AstRoutineStatement {
            params: &create.params,
            or_clause: create.or_clause.as_ref(),
            ..Self::named(AstRoutineForm::TableFunction(create), create.name_span)
        }
    }

    pub(super) fn metric_function(create: &'a AstCreateDataMetricFunction) -> Self {
        AstRoutineStatement {
            params: &create.params,
            or_clause: create.or_clause.as_ref(),
            body: create.body.as_ref(),
            ..Self::named(AstRoutineForm::MetricFunction(create), create.name_span)
        }
    }

    pub(super) fn external_function(create: &'a AstCreateExternalFunction) -> Self {
        AstRoutineStatement {
            or_clause: create.or_clause.as_ref(),
            ..Self::named(AstRoutineForm::ExternalFunction(create), create.name_span)
        }
    }

    pub(super) fn loadable_function(create: &'a AstMysqlCreateLoadableFunction) -> Self {
        Self::named(AstRoutineForm::LoadableFunction(create), create.name)
    }

    pub(super) fn mssql_trigger(create: &'a AstCreateMssqlTrigger) -> Self {
        AstRoutineStatement {
            verb: create.verb,
            or_clause: create.or_clause.as_ref(),
            execute_as: create.execute_as_mode.as_ref(),
            ..Self::named(AstRoutineForm::MssqlTrigger(create), create.name_span)
        }
    }

    pub(super) fn mysql_trigger(create: &'a AstCreateMysqlTrigger) -> Self {
        Self::named(AstRoutineForm::MysqlTrigger(create), create.name_span)
    }
}

impl AstCreateFunctionStmt {
    /// The parameter list, the options and the code; `None` for a class.
    pub fn routine(&self) -> Option<&AstFunctionRoutine> {
        match &self.definition {
            AstFunctionDefinition::Routine(routine) => Some(routine),
            AstFunctionDefinition::Class(_) => None,
        }
    }

    /// The typed parameters; none for a class.
    pub fn params(&self) -> &[AstProcedureParam] {
        self.routine().map_or(&[], |routine| &routine.params)
    }

    /// The body written in the statement; `None` for staged code and a
    /// class.
    pub fn body(&self) -> Option<&AstRoutineBody> {
        self.routine().and_then(|routine| routine.code.body())
    }

    /// The statements of a SQL body read as more than one; none for staged
    /// code and a class.
    pub fn statements(&self) -> &[AstStmt] {
        self.routine()
            .map_or(&[], |routine| routine.code.statements())
    }
}

/// A file a Hive-style function or Databricks' `ADD` loads.
#[derive(Debug, Clone, Copy)]
pub struct AstFunctionResource {
    pub kind: AstResourceKind,
    /// The file's URI or path, as written.
    pub uri: Span,
}

/// What kind of file is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstResourceKind {
    /// A JAR, whose code the session can run.
    Jar,
    File,
    Archive,
}

/// A function's `RETURNS` clause as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstReturnsClause {
    /// From `RETURNS` to the end of the return type.
    pub span: Span,
    /// The return type, with what is written before it in the clause (`SETOF`).
    pub type_span: Span,
    /// What the clause says one call returns.
    pub kind: AstFunctionReturns,
}

/// The table variable a T-SQL function fills and returns: `RETURNS @t TABLE
/// (…)`.
#[derive(Debug, Clone)]
pub struct AstReturnedTable {
    pub name: Span,
    pub elements: AstTableElements,
}

#[derive(Debug, Clone)]
pub struct AstCreateTableFunctionStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub temp_keyword_span: Option<Span>,
    pub table_keyword_span: Span,
    pub function_keyword_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    pub params_span: Span,
    /// Typed parameter list. See [`AstCreateProcedureStmt::params`]
    /// for the same invariants.
    pub params: Vec<AstProcedureParam>,
    /// From `RETURNS` to the end of the return type; `None` where no
    /// `RETURNS` is written.
    pub returns_span: Option<Span>,
    /// The query after `AS`; `None` where nothing follows it.
    pub body_span: Option<Span>,
    pub body_stmt: Option<Box<AstStmt>>,
}

/// What a `RETURN` does ([`AstStmt::Return`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstReturnKind {
    /// It returns from its routine, block or batch.
    Return,
    /// PL/pgSQL `RETURN NEXT`: adds a row to a set-returning function's
    /// result, and execution goes on.
    Next { keyword_span: Span },
    /// PL/pgSQL `RETURN QUERY`: adds the rows of a query to a set-returning
    /// function's result, and execution goes on. The query is the statement
    /// after it.
    Query { keyword_span: Span },
}

/// A PL/pgSQL `RAISE` level ([`AstStmt::Raise`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRaiseLevel {
    Debug,
    Log,
    Info,
    Notice,
    Warning,
    /// The one level that raises an error.
    Exception,
}

/// The class of a SQLSTATE: its first two characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstConditionClass {
    /// `'01'`: a warning.
    Warning,
    /// `'02'`: no data.
    NotFound,
    /// Any other class: an exception.
    Exception,
}

/// A label of a loop or a block, or the target of a `LEAVE`, `BREAK`,
/// `ITERATE` or `CONTINUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstLabel {
    /// The name, without the `:` after it, the `<<` `>>` around it, or the
    /// `IDENTIFIER('…')` and quotes around it.
    pub name: Span,
}

/// What a `ROLLBACK` rolls back to ([`AstStmt::Rollback`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRollbackTarget {
    /// The transaction's start.
    Start,
    /// `ROLLBACK TO [SAVEPOINT] name`: the savepoint of that name.
    Savepoint { name: Span },
    /// T-SQL `ROLLBACK TRAN name`: the savepoint of that name where one is
    /// set, else the outermost transaction's name, its start; a name of
    /// neither fails.
    Named { name: Span },
    /// T-SQL `ROLLBACK TRAN @name`: a variable holding a name, as `Named`.
    Variable { name: Span },
}

/// What a transaction's end writes of starting another ([`AstStmt::Commit`],
/// [`AstStmt::Rollback`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstChain {
    /// `AND CHAIN`: a new transaction starts as this one ends.
    Chain,
    /// `AND NO CHAIN`: none starts.
    NoChain,
    /// Neither: the session's default decides (MySQL's `completion_type`).
    Unstated,
}

#[derive(Debug, Clone)]
pub enum ExceptionHandlerType {
    Simple, // No EXIT/CONTINUE keyword
    Exit,
    Continue,
}

#[derive(Debug, Clone)]
pub struct AstExceptionHandler {
    pub node_id: crate::ast::NodeId,
    /// Span covering the WHEN keyword.
    pub when_span: Span,
    /// TokenId for the WHEN keyword
    pub when_token: Option<crate::cst::TokenId>,
    /// Exception name spans (identifiers or OTHER keyword), can be multiple with OR.
    pub exception_name_spans: Vec<Span>,
    /// TokenIds for exception names (same length as exception_name_spans)
    pub exception_name_tokens: Vec<Option<crate::cst::TokenId>>,
    /// Whether this handler is EXIT or CONTINUE type.
    pub handler_type: ExceptionHandlerType,
    /// Span covering the THEN keyword (optional, may not be present).
    pub then_span: Option<Span>,
    /// TokenId for the THEN keyword
    pub then_token: Option<crate::cst::TokenId>,
    /// Statements in the handler body.
    pub body: Vec<AstStmt>,
    /// Span covering the entire WHEN clause.
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstExceptionSection {
    pub node_id: crate::ast::NodeId,
    /// Span covering the EXCEPTION keyword.
    pub keyword_span: Span,
    /// TokenId for the EXCEPTION keyword
    pub keyword_token: Option<crate::cst::TokenId>,
    /// Exception handlers (WHEN clauses).
    pub handlers: Vec<AstExceptionHandler>,
    /// Span covering the entire EXCEPTION ... handler list up to
    /// (but not including) the final END keyword of the block.
    pub span: Span,
}

/// Databricks DECLARE handler statement:
/// DECLARE EXIT/CONTINUE HANDLER FOR condition_value [, ...] statement
#[derive(Debug, Clone)]
pub struct AstDeclareHandlerStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional DECLARE keyword span
    pub declare_span: Option<Span>,
    /// Handler type: EXIT or CONTINUE
    pub handler_type: ExceptionHandlerType,
    /// Span covering the handler type keyword (EXIT or CONTINUE)
    pub handler_type_span: Span,
    /// Span covering the HANDLER FOR keywords
    pub handler_for_span: Span,
    /// Typed condition list (SQLSTATE 'value', SQLEXCEPTION, NOT FOUND,
    /// condition_name). The parser is the only legitimate site that
    /// classifies the lexeme; downstream code reads
    /// [`AstHandlerConditionKind`] variants directly rather than
    /// re-doing the text match.
    pub conditions: Vec<AstHandlerCondition>,
    /// The handler action (a single statement, often BEGIN...END)
    pub handler_action: Box<AstStmt>,
    /// TokenId for the terminating semicolon (if present)
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// One typed condition value in a `DECLARE HANDLER FOR …` list.
#[derive(Debug, Clone)]
pub struct AstHandlerCondition {
    /// Span covering the entire condition (e.g. "SQLSTATE VALUE '23000'"
    /// or "NOT FOUND" or the user-defined condition name).
    pub span: Span,
    pub kind: AstHandlerConditionKind,
}

/// Closed-enum tag for the condition kind a handler subscribes to.
/// Lifted from the parser's keyword/lexeme dispatch so downstream
/// consumers never re-do text matching against the source span.
#[derive(Debug, Clone)]
pub enum AstHandlerConditionKind {
    /// `SQLEXCEPTION` — broad catch-all for any SQLSTATE class != '00','01','02'.
    SqlException,
    /// `SQLWARNING` — SQLSTATE class '01'.
    SqlWarning,
    /// `NOT FOUND` — SQLSTATE class '02'.
    NotFound,
    /// `SQLSTATE [VALUE] '<code>'` — explicit SQLSTATE code.
    SqlState {
        /// Span over the optional `VALUE` keyword.
        value_keyword_span: Option<Span>,
        /// Span over the SQLSTATE literal value.
        value_literal_span: Option<Span>,
    },
    /// User-defined condition name (from `DECLARE … CONDITION …`).
    NamedCondition {
        /// Span over the condition identifier.
        name_span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct IfBranch {
    pub node_id: crate::ast::NodeId,
    pub if_span: Span,
    /// TokenId for the IF or ELSEIF keyword
    pub if_token: Option<crate::cst::TokenId>,
    /// TokenId for opening parenthesis (if present - optional for BigQuery)
    pub lparen_token: Option<crate::cst::TokenId>,
    /// Parsed condition expression
    pub condition: Box<AstExpr>,
    pub condition_span: Span,
    /// TokenId for closing parenthesis (if present - optional for BigQuery)
    pub rparen_token: Option<crate::cst::TokenId>,
    pub then_span: Span,
    /// TokenId for the THEN keyword
    pub then_token: Option<crate::cst::TokenId>,
    pub body: Vec<AstStmt>,
}

#[derive(Debug, Clone)]
pub struct CaseBranch {
    pub node_id: crate::ast::NodeId,
    pub when_span: Span,
    /// TokenId for the WHEN keyword
    pub when_token: Option<crate::cst::TokenId>,
    /// Parsed WHEN condition expression for this branch.
    pub condition: Box<AstExpr>,
    /// The values after the first in a simple CASE's WHEN list; empty for
    /// one value and for a searched CASE.
    pub more_values: Vec<AstExpr>,
    /// Span covering the original WHEN condition expression (the whole list
    /// of a simple CASE's WHEN) for formatting and diagnostics.
    pub condition_span: Span,
    pub then_span: Span,
    /// TokenId for the THEN keyword
    pub then_token: Option<crate::cst::TokenId>,
    pub body: Vec<AstStmt>,
}
