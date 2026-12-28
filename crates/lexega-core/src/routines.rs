// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A routine's name, identity and signature as written, the routines a
//! dialect documents, and the synonyms a script creates.

use crate::flatten::flatten_stmts_for_rules;
use crate::statement_runs::{holding_body, runs_as_routine};
use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// The routine the dialect documents that the name written at `name` of
/// `sql` calls ([`dialect::Dialect::system_routine`]), where it is one.
pub fn documented_routine(
    sql: &str,
    name: Option<lexer::token::Span>,
) -> Option<&'static dialect::SystemRoutine> {
    let written = ir::utils::slice_span(sql, name?)?;
    documented_routine_named(&ir::lower::routine_name(written))
}

/// The routine the dialect documents of the name with the parts `name`, where
/// it is one.
pub(crate) fn documented_routine_named(
    name: &[IdentKey],
) -> Option<&'static dialect::SystemRoutine> {
    let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
    ir::normalize::dialect_in_force().system_routine(&parts)
}

/// The types of `params`, a routine's parameters or the arguments a `DROP`
/// of one lists, that tell it from another of its name, as the dialect
/// says which do ([`dialect::Dialect::routine_signature`]): none where a
/// name alone names a routine ([`ParamType`]). PostgreSQL: "parenthesized
/// type modifiers (e.g., the precision field for type numeric) are
/// discarded by CREATE FUNCTION. Thus for example CREATE FUNCTION foo
/// (varchar(10)) ... is exactly the same as CREATE FUNCTION foo (varchar)
/// ..." (CREATE FUNCTION, Notes). The other dialects do not state it: two
/// types that differ only in them may or may not be one. `None` where a
/// type is not written.
pub fn param_types(
    params: &[ast::AstProcedureParam],
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<Vec<ParamType>> {
    let out_counts = match dialect.routine_signature() {
        dialect::RoutineSignature::NameOnly => return Some(Vec::new()),
        dialect::RoutineSignature::InputTypes => false,
        dialect::RoutineSignature::EveryType => true,
    };
    types_of(params, out_counts, sql, dialect)
}

/// The types of every one of `params`, an `OUT` one's included
/// ([`param_types`]): a `DROP PROCEDURE` that writes no mode may list them
/// ([`dialect::Dialect::unmarked_procedure_drop`]).
pub fn every_param_type(
    params: &[ast::AstProcedureParam],
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<Vec<ParamType>> {
    types_of(params, true, sql, dialect)
}

/// The types of `params`, an `OUT` one's where `out_counts`.
fn types_of(
    params: &[ast::AstProcedureParam],
    out_counts: bool,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<Vec<ParamType>> {
    params
        .iter()
        .filter(|param| match param.mode {
            ast::ProcedureParamMode::In
            | ast::ProcedureParamMode::InOut
            | ast::ProcedureParamMode::Variadic => true,
            ast::ProcedureParamMode::Out => out_counts,
        })
        .map(|param| {
            let written = ir::utils::slice_span(sql, param.type_span?)?;
            let with_modifiers = match dialect.signature_type_modifiers() {
                dialect::SignatureTypeModifiers::Discarded => None,
                dialect::SignatureTypeModifiers::NotStated => {
                    Some(written_type_key(written, dialect, Modifiers::Kept))
                }
            };
            Some(ParamType {
                name: written_type_key(written, dialect, Modifiers::Dropped),
                with_modifiers,
            })
        })
        .collect()
}

/// A parameter type of a routine's signature ([`param_types`]), as
/// [`type_key`] reads it: without the length, precision or scale written in
/// parentheses after its name, and with them where the dialect does not
/// state that they are discarded.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParamType {
    pub name: String,
    with_modifiers: Option<String>,
}

/// The type `written` names, as a routine's signature or a comparison of
/// two versions of a statement compares it: as written, its letters
/// folded and its spaces gone; of a type the dialect gives other names,
/// its name, then its length or precision as written (a precision written
/// alone with the scale the name implies for it), else the one the name
/// implies, and its array bounds as written
/// ([`dialect::Dialect::type_synonyms`]).
pub fn type_key(written: &str, dialect: &dyn dialect::Dialect) -> String {
    written_type_key(written, dialect, Modifiers::Kept)
}

/// The numbers a [`type_key`] gives its type, `max` past any: 38 and 0 of
/// `number(38,0)`. `None` for a type given none, or not numbers.
pub(crate) fn type_key_numbers(key: &str) -> Option<Vec<u64>> {
    let given = key.split_once('(')?.1.strip_suffix(')')?;
    given
        .split(',')
        .map(|one| match one {
            "max" => Some(u64::MAX),
            number => number.parse().ok(),
        })
        .collect()
}

/// [`type_key`] without the length, precision or scale written after its name.
pub(crate) fn type_name_key(written: &str, dialect: &dyn dialect::Dialect) -> String {
    written_type_key(written, dialect, Modifiers::Dropped)
}

/// Whether a type's key keeps the modifiers written in parentheses after
/// its name ([`written_type_key`]).
#[derive(Clone, Copy)]
enum Modifiers {
    Kept,
    /// Read as not written.
    Dropped,
}

/// `written`, a type as a statement or a catalog writes it, with its name
/// written bare where that names the same type: without the quotes around a
/// part ([`dialect::Dialect::quoted_type_reads_bare`]), and without the
/// schema of the dialect's own types
/// ([`dialect::Dialect::builtin_type_schema`]). T-SQL `[sys].[nvarchar](50)`
/// is `nvarchar(50)`, `[dbo].[Flag]` is `dbo.Flag`.
pub(crate) fn plain_type<'a>(
    written: &'a str,
    dialect: &dyn dialect::Dialect,
) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    if !written.contains(['.', '"', '[', '`']) {
        return Cow::Borrowed(written);
    }
    let name = match written.trim_end().ends_with(')') {
        true => ir::utils::name_before_argument_list(written).unwrap_or(written),
        false => written,
    };
    let segments = ir::utils::dotted_name_segments(name, 0);
    let parts: Vec<Cow<'_, str>> = segments
        .iter()
        .filter_map(|&segment| ir::utils::slice_span(name, segment))
        .map(|part| {
            dialect::identifier_quoted_inner(part.trim())
                .filter(|inner| dialect.quoted_type_reads_bare(inner))
                .unwrap_or(Cow::Borrowed(part))
        })
        .collect();
    let in_own_schema = |schema: &str| {
        dialect
            .builtin_type_schema()
            .is_some_and(|own| own.eq_ignore_ascii_case(schema.trim()))
    };
    let named = match parts.as_slice() {
        [schema, own] if in_own_schema(schema) => std::slice::from_ref(own),
        all => all,
    };
    Cow::Owned(named.join(".") + &written[name.len()..])
}

/// [`type_key`], with the modifiers written as `modifiers` says.
fn written_type_key(written: &str, dialect: &dyn dialect::Dialect, modifiers: Modifiers) -> String {
    let folded = plain_type(written, dialect).to_ascii_lowercase();
    // The words of the name, apart from what `(…)` and `[…]` hold.
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let (mut modifier, mut bounds) = (String::new(), String::new());
    let (mut parens, mut brackets) = (0usize, 0usize);
    for c in folded.chars() {
        if parens > 0 || c == '(' {
            parens = match c {
                '(' => parens + 1,
                ')' => parens.saturating_sub(1),
                _ => parens,
            };
            if !c.is_whitespace() {
                modifier.push(c);
            }
        } else if brackets > 0 || c == '[' {
            brackets = match c {
                '[' => brackets + 1,
                ']' => brackets.saturating_sub(1),
                _ => brackets,
            };
            if !c.is_whitespace() {
                bounds.push(c);
            }
        } else if c.is_whitespace() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    match modifiers {
        Modifiers::Kept => {}
        Modifiers::Dropped => modifier.clear(),
    }
    match dialect.type_synonym(&words.join(" ")) {
        Some(synonyms) => {
            let name: String = synonyms
                .name
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            // A precision written alone, of a type that takes a scale.
            let precision_alone = modifier
                .strip_prefix('(')
                .and_then(|inner| inner.strip_suffix(')'))
                .filter(|inner| !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()));
            let modifier = match (modifier.is_empty(), precision_alone) {
                (true, _) => synonyms.implied.to_string(),
                (false, Some(precision)) if !synonyms.scale.is_empty() => {
                    format!("({precision},{})", synonyms.scale)
                }
                (false, Some(_) | None) => modifier,
            };
            name + &modifier + &bounds
        }
        None => match modifiers {
            Modifiers::Kept => folded.chars().filter(|c| !c.is_whitespace()).collect(),
            Modifiers::Dropped => words.concat() + &bounds,
        },
    }
}

/// Whether a parameter of `mode` gives the caller's argument the value it
/// holds where the routine returns (`OUT`, `INOUT`, T-SQL `OUTPUT`).
pub fn passes_back(mode: ast::ProcedureParamMode) -> bool {
    match mode {
        ast::ProcedureParamMode::Out | ast::ProcedureParamMode::InOut => true,
        ast::ProcedureParamMode::In | ast::ProcedureParamMode::Variadic => false,
    }
}

/// The own name, the last part, of the routine name written at `span`,
/// with the span of that part.
pub(crate) fn routine_own_name(span: lexer::token::Span, sql: &str) -> facts::IdentName {
    let written = ir::utils::slice_span(sql, span).unwrap_or("");
    let own = ir::utils::dotted_name_segments(written, span.start)
        .pop()
        .unwrap_or(span);
    let raw = ir::utils::slice_span(sql, own).unwrap_or("").trim();
    facts::IdentName::routine_written(raw, own)
}

/// The parts of the routine name written at `span` ([`ir::lower::routine_name`]).
pub fn routine_name(span: lexer::token::Span, sql: &str) -> Vec<IdentKey> {
    sql.get(span.start as usize..span.end as usize)
        .map(ir::lower::routine_name)
        .unwrap_or_default()
}

/// The identity the parts of a routine's name write: its own name last,
/// then its schema and its database where they are written.
pub fn routine_parts_identity(parts: &[IdentKey]) -> Option<facts::reasoning::TableIdentity> {
    let (name, qualifiers) = parts.split_last()?;
    let mut qualifiers = qualifiers
        .iter()
        .rev()
        .map(|part| Some(part.clone()).filter(|part| !part.as_str().is_empty()));
    Some(facts::reasoning::TableIdentity {
        schema: qualifiers.next().flatten(),
        database: qualifiers.next().flatten(),
        name: name.clone(),
    })
}

/// The synonyms `stmts`, the statements of a script of `sql`, create, every
/// statement at every depth read ([`flatten_stmts_for_rules`]): each in force
/// from the end of its `CREATE` until a `DROP SYNONYM` of it, or the end of
/// the body of the procedure, function or trigger that holds it, which
/// creates it only when that body runs.
pub fn script_synonyms(stmts: &[ast::AstStmt], sql: &str) -> ir::dynamic_sql::ScriptSynonyms {
    let mut flat = Vec::new();
    for stmt in stmts {
        flatten_stmts_for_rules(stmt, &mut flat);
    }
    let parts = |span: lexer::token::Span| {
        ir::lower::routine_name(ir::utils::slice_span(sql, span).unwrap_or(""))
    };
    let mut synonyms: Vec<ir::dynamic_sql::Synonym> = Vec::new();
    for (i, stmt) in flat.iter().enumerate() {
        let span = stmt.span();
        if let ast::AstStmt::CreateSynonym(created) = stmt {
            // The routine body that holds it: the innermost statement
            // before it, holding it, whose body runs as a routine.
            let to = flat[..i]
                .iter()
                .rev()
                .filter(|holder| holder.span().start <= span.start && span.end <= holder.span().end)
                .find(|holder| holding_body(holder, sql).is_some_and(|body| runs_as_routine(&body)))
                .map_or(u32::MAX, |holder| holder.span().end);
            synonyms.push(ir::dynamic_sql::Synonym {
                name: parts(created.name_span),
                target: parts(created.target_span),
                target_written: ir::utils::slice_span(sql, created.target_span)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                from: span.end,
                to,
            });
        }
        if let ast::AstStmt::Drop(dropped) = stmt {
            if dropped.object_kind != ast::AstObjectKind::Synonym {
                continue;
            }
            let names = dropped
                .targets
                .iter()
                .map(|target| target.name.span)
                .chain(dropped.target_name.as_ref().map(|name| name.span))
                .map(parts);
            for name in names.collect::<Vec<_>>() {
                let ended = synonyms.iter_mut().rev().find(|synonym| {
                    synonym.from <= span.start
                        && span.start < synonym.to
                        && ir::lower::routine_names_agree(&synonym.name, &name)
                });
                if let Some(ended) = ended {
                    ended.to = span.start;
                }
            }
        }
    }
    ir::dynamic_sql::ScriptSynonyms::new(synonyms)
}

/// A parameter of a routine as a call binds an argument to it
/// ([`bound_argument`]).
pub struct ParameterPlace<'k> {
    /// Its key; `None` for one with no name.
    pub name: Option<&'k IdentKey>,
    /// Whether it takes a place among the arguments written to no name
    /// ([`dialect::ParameterBinding::place`]).
    pub place: dialect::ArgumentPlace,
}

/// The argument a call binds to a parameter ([`bound_argument`]).
#[derive(Debug, Clone, Copy)]
pub enum BoundArgument<A> {
    /// This one.
    At(A),
    /// This one and each after it written to no name, gathered into the
    /// parameter's value.
    From(A),
    /// None: the parameter binds its `DEFAULT`, where it has one.
    Unbound,
    /// Not known: whether a parameter takes a place is not stated.
    NotKnown,
}

impl BoundArgument<usize> {
    /// The places of the arguments, `names` the parameter each is written
    /// to by name, the call may bind: every one written to no name where
    /// it is not known.
    pub fn candidates(self, names: &[Option<&IdentKey>]) -> Vec<usize> {
        match self {
            BoundArgument::At(at) => vec![at],
            BoundArgument::Unbound => Vec::new(),
            BoundArgument::From(first) => unnamed_from(first, names),
            BoundArgument::NotKnown => unnamed_from(0, names),
        }
    }
}

/// Whether a call must give `param` an argument: it takes a value in and has no
/// `DEFAULT`.
pub fn needs_argument(param: &ast::AstProcedureParam) -> bool {
    match param.mode {
        ast::ProcedureParamMode::In | ast::ProcedureParamMode::InOut => {
            param.default_expr.is_none()
        }
        ast::ProcedureParamMode::Out | ast::ProcedureParamMode::Variadic => false,
    }
}

/// Whether a call can run the routine of `parameters`, `needed` those it must
/// give an argument ([`needs_argument`]) and `names` the parameter each of its
/// arguments is written to by name: each argument may be bound to a parameter
/// ([`bound_argument`]), and one to each parameter that needs it.
pub fn takes_call(
    parameters: &[ParameterPlace<'_>],
    needed: impl IntoIterator<Item = bool>,
    names: &[Option<&IdentKey>],
) -> bool {
    let bound: Vec<Vec<usize>> = (0..parameters.len())
        .map(|position| bound_argument(parameters, position, names).candidates(names))
        .collect();
    let given = |argument: usize| bound.iter().any(|taken| taken.contains(&argument));
    (0..names.len()).all(given)
        && bound
            .iter()
            .zip(needed)
            .all(|(taken, needed)| !needed || !taken.is_empty())
}

/// The places from `first` on whose argument is written to no name.
fn unnamed_from(first: usize, names: &[Option<&IdentKey>]) -> Vec<usize> {
    (first..names.len())
        .filter(|at| names.get(*at).is_some_and(Option::is_none))
        .collect()
}

/// The argument, by its place among a call's, that the call binds to the
/// parameter at `position` of `parameters`, `names` the parameter each
/// argument is written to by name: the one written to the parameter's
/// name, else, where the parameter takes a place, the one at its place
/// among those that do, written by none.
pub fn bound_argument(
    parameters: &[ParameterPlace<'_>],
    position: usize,
    names: &[Option<&IdentKey>],
) -> BoundArgument<usize> {
    let Some(parameter) = parameters.get(position) else {
        return BoundArgument::Unbound;
    };
    let named = parameter
        .name
        .and_then(|name| names.iter().position(|written| *written == Some(name)));
    if let Some(at) = named {
        return BoundArgument::At(at);
    }
    let bound = match parameter.place {
        dialect::ArgumentPlace::Taken => BoundArgument::At,
        dialect::ArgumentPlace::Rest => BoundArgument::From,
        dialect::ArgumentPlace::NotTaken => return BoundArgument::Unbound,
        dialect::ArgumentPlace::NotStated => return BoundArgument::NotKnown,
    };
    let mut place = 0usize;
    for earlier in parameters.get(..position).unwrap_or_default() {
        match earlier.place {
            dialect::ArgumentPlace::Taken => place += 1,
            // It leaves none to a later one.
            dialect::ArgumentPlace::Rest => return BoundArgument::Unbound,
            dialect::ArgumentPlace::NotTaken => {}
            dialect::ArgumentPlace::NotStated => return BoundArgument::NotKnown,
        }
    }
    match names.get(place) {
        Some(None) => bound(place),
        Some(Some(_)) | None => BoundArgument::Unbound,
    }
}
