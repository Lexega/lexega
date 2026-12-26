// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a statement does to the routines in force: each routine it
//! defines, renames, drops or alters, and where a routine is defined.

use crate::context_fold::bodies::{BodyStatement, Identity, Replaces};
use crate::context_fold::touches::Leaves;
use crate::routines::{
    every_param_type, param_types, routine_name, routine_parts_identity, ParamType,
};
use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// Where a routine the paths hold is defined: a statement of the script, by
/// its place among the script's routines; SQL text the script runs, by its
/// place among the routines that text defines; another script of the run,
/// in force where this one starts, by its place among those carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoutinePlace {
    Script(usize),
    Text(usize),
    Carried(usize),
}

impl RoutinePlace {
    /// Its place among the script's own routines, for one the script defines.
    pub fn script(self) -> Option<usize> {
        match self {
            Self::Script(place) => Some(place),
            Self::Text(_) | Self::Carried(_) => None,
        }
    }
}

/// What a statement does to the routines in force
/// ([`StatementStep::routine_change`](crate::context_fold::steps::StatementStep::routine_change)).
#[derive(Debug, Clone)]
pub enum RoutineChange {
    /// It defines the routine at `place`, its name as written, of the
    /// parameter types `signature` gives where they are written. With
    /// `OR REPLACE`, `OR ALTER` or T-SQL `ALTER` the routine of its identity
    /// in force is this one; a plain `CREATE` (or `IF NOT EXISTS`) of an
    /// identity in force is refused, and the routine standing stays.
    Define {
        place: RoutinePlace,
        written: facts::reasoning::TableIdentity,
        signature: Option<Vec<ParamType>>,
        replaces: Replaces,
    },
    /// It drops the routine each target names; `if_exists`: one that is
    /// not there is no failure.
    Drop {
        routines: Vec<DroppedRoutine>,
        if_exists: bool,
    },
    /// It moves the routine `from` names, of the parameter types written
    /// where they are (`signature_read` where the list written was read),
    /// to `to`: what it ran, the moved routine runs.
    Rename {
        from: facts::reasoning::TableIdentity,
        signature: Option<Vec<ParamType>>,
        signature_read: bool,
        to: RenamedTo,
    },
    /// It may move any routine to a name not read (T-SQL `sp_rename` of an
    /// `objname` not a literal).
    MoveAny,
    /// It gives the routine `from` names, of the parameter types written
    /// where they are, the rights that leave its callers `rights`
    /// (`ALTER PROCEDURE … EXECUTE AS`).
    Rights {
        from: facts::reasoning::TableIdentity,
        signature: Option<Vec<ParamType>>,
        signature_read: bool,
        rights: Leaves,
    },
}

/// Where a rename moves a routine ([`RoutineChange::Rename`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RenamedTo {
    /// The name as written; a part it leaves out is the routine's own.
    Name(RoutineName),
    /// Its schema (PostgreSQL `SET SCHEMA`).
    Schema(IdentKey),
    /// The name the text of the variable written at these bytes writes
    /// (T-SQL `sp_rename` of a `newname` variable), read where a path runs
    /// the statement.
    Value((u32, u32)),
    /// A name not read (T-SQL `sp_rename` of a `newname` not a literal).
    NotRead,
}

impl RenamedTo {
    /// The name `from`, a routine's, comes to; `None` where it is not read
    /// here.
    pub fn of(&self, from: &RoutineName) -> Option<RoutineName> {
        match self {
            Self::Name(to) => Some(to.over(from)),
            Self::Schema(schema) => Some(RoutineName {
                schema: Some(schema.clone()),
                ..from.clone()
            }),
            Self::Value(_) | Self::NotRead => None,
        }
    }
}

impl RoutineName {
    /// The name this one writes for a routine named `from`: each part it
    /// leaves out, `from`'s.
    pub fn over(&self, from: &RoutineName) -> RoutineName {
        RoutineName {
            database: self.database.clone().or_else(|| from.database.clone()),
            schema: self.schema.clone().or_else(|| from.schema.clone()),
            name: self.name.clone(),
        }
    }
}

/// A routine a `DROP` names ([`RoutineChange::Drop`]).
#[derive(Debug, Clone)]
pub enum DroppedRoutine {
    /// Its name as written, of the parameter types written where they are:
    /// every routine of its name where none are. `every`: the same types,
    /// where they may instead be those of every argument of the procedure
    /// it names ([`dialect::Dialect::unmarked_procedure_drop`]).
    Named {
        written: facts::reasoning::TableIdentity,
        signature: Option<Vec<ParamType>>,
        every: Option<Vec<ParamType>>,
    },
    /// A name not read: it may be any routine.
    Unread,
}

/// A procedure's or a function's name as the session fills it, each part
/// normalized: in order by its own name, so those a name may be stand
/// together.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutineName {
    pub name: IdentKey,
    pub schema: Option<IdentKey>,
    pub database: Option<IdentKey>,
}

impl RoutineName {
    pub fn of(identity: &facts::reasoning::TableIdentity) -> Self {
        Self {
            database: identity.database.clone(),
            schema: identity.schema.clone(),
            name: identity.name.clone(),
        }
    }
}

/// A routine in force, by its name as the session at its definition fills
/// it, the types of its parameters where they are written, and whether no
/// part the session filled was one it did not know.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutineKey {
    pub name: RoutineName,
    pub signature: Option<Vec<ParamType>>,
    pub identity: Identity,
}

impl RoutineKey {}

/// What `stmt`, which creates the routine at `place` where it creates one,
/// does to the routines in force: a procedure's or a function's definition
/// defines it; a `DROP` or a rename does what `bodies`, the statement read
/// for what it does to bodies in force, says.
pub(super) fn routine_change(
    stmt: &ast::AstStmt,
    bodies: &BodyStatement,
    place: Option<usize>,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<RoutineChange> {
    if let Some(change) = &bodies.routines {
        return Some(change.clone());
    }
    let created = ir::dynamic_sql::created_routine_parts(stmt)?;
    Some(RoutineChange::Define {
        place: RoutinePlace::Script(place?),
        written: routine_parts_identity(&routine_name(created.name, sql))?,
        signature: param_types(created.params, sql, dialect),
        replaces: Replaces::defined(created.verb, created.or_clause),
    })
}

/// The routines `drop` drops, where it drops procedures or functions: each
/// it names, of the parameter types written where they are; any where it
/// names none the parser read.
pub fn dropped_routines(
    drop: &ast::AstDrop,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<RoutineChange> {
    if !drop.object_kind.is_routine() {
        return None;
    }
    let both_ways = drop.object_kind == ast::AstObjectKind::Procedure
        && match dialect.unmarked_procedure_drop() {
            dialect::UnmarkedProcedureDrop::Signature => false,
            dialect::UnmarkedProcedureDrop::SignatureOrEveryType => true,
        };
    let mut dropped: Vec<DroppedRoutine> = drop
        .targets
        .iter()
        .map(
            |target| match routine_parts_identity(&routine_name(target.name.span, sql)) {
                Some(written) => DroppedRoutine::Named {
                    written,
                    signature: target
                        .signature
                        .and_then(|_| param_types(&target.params, sql, dialect)),
                    every: target
                        .signature
                        .filter(|_| {
                            both_ways && target.params.iter().all(|param| param.mode_span.is_none())
                        })
                        .and_then(|_| every_param_type(&target.params, sql, dialect)),
                },
                None => DroppedRoutine::Unread,
            },
        )
        .collect();
    if dropped.is_empty() {
        dropped.push(DroppedRoutine::Unread);
    }
    Some(RoutineChange::Drop {
        routines: dropped,
        if_exists: drop.if_exists_span.is_some(),
    })
}

/// What an `ALTER PROCEDURE` or `ALTER FUNCTION` changes of the routine it
/// names, as written: its name, its schema, or its rights.
pub enum AlterRead {
    Name(lexer::token::Span),
    Schema(lexer::token::Span),
    /// `EXECUTE AS`: what its runs leave their callers from then on.
    Rights(Leaves),
}

/// The change `alter` makes to the routine named at `name`, of the
/// signature written at `signature` with its arguments `params` where read.
pub fn altered_routine(
    name: lexer::token::Span,
    signature: Option<lexer::token::Span>,
    params: Option<&[ast::AstProcedureParam]>,
    alter: AlterRead,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<RoutineChange> {
    let (signature, read) = match (signature, params) {
        (None, _) => (None, true),
        (Some(_), Some(params)) => (param_types(params, sql, dialect), true),
        (Some(_), None) => (None, false),
    };
    let from = routine_parts_identity(&routine_name(name, sql))?;
    let to = match alter {
        AlterRead::Name(span) => RenamedTo::Name(RoutineName::of(&routine_parts_identity(
            &routine_name(span, sql),
        )?)),
        AlterRead::Schema(span) => RenamedTo::Schema(routine_name(span, sql).pop()?),
        AlterRead::Rights(rights) => {
            return Some(RoutineChange::Rights {
                from,
                signature,
                signature_read: read,
                rights,
            })
        }
    };
    Some(RoutineChange::Rename {
        from,
        signature,
        signature_read: read,
        to,
    })
}
